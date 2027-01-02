/* conformance.c — check a live NeuroMZ server against PROTOCOL.md 2.0.
 *
 *   nmz-conformance --host HOST[:PORT] [--token T] [--read-token T]
 *                   [--prefix P] [--verbose]
 *
 * --token needs the train permission (admin is fine); --read-token, if
 * given, is a token with only `read` (the permission checks). Every model
 * and dataset it creates is named PREFIX-... (default: a random prefix)
 * and deleted at the end, so it can run against a shared server. It
 * checks the protocol itself — the greeting, the handshake and its proofs,
 * refusals of bad magic, versions, tokens, frames and payloads, requests
 * in flight together, aborts, uploads and downloads with their hashes,
 * disconnects in the middle of a stream — and then every operation. Output
 * is TAP-like ("ok N - what", "not ok N - what: why"); the exit status is 0
 * only if every check passed. The suite brings its own tiny datasets. */
#include "nmzp.h"
#include "nmzp_json.h"

#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char g_host[256], g_token[512], g_rtoken[512], g_user[65];
static const char *g_password = ""; /* (as given: of any length) */
static int g_port, g_have_read, g_verbose, g_auth = 1;
static int g_n, g_pass, g_fail, g_skip;
static char g_prefix[48];
static char *g_why; /* the first reason the test failed (whole: it may hold the server's words); NULL = none */
#define WHY (g_why ? g_why : "")
static char g_no_memory[] = "out of memory";
/* an error of a test's own: its message is freed where it goes out of scope, on an early return too */
#if defined(__GNUC__)
#define OWN_ERROR __attribute__((cleanup(nmzp_error_clear)))
#else
#define OWN_ERROR
#endif
static int g_allow_client = 1, g_allow_server = 1, g_trace_enabled = 1;
static long long g_max_epochs = 1000, g_max_frame = 65536, g_idle = 0;
static nmzp_client g_c; /* the main connection (train token) */

/* ---------------------------------------------------------- reporting */

static int failf(const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 1, 2)))
#endif
    ;
static int failf(const char *fmt, ...) {
    va_list ap;
    int n;
    if (g_why) return 0; /* keep the first reason */
    va_start(ap, fmt);
    n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0 || !(g_why = malloc((size_t)n + 1))) {
        g_why = g_no_memory; /* (never freed) */
        return 0;
    }
    va_start(ap, fmt);
    vsnprintf(g_why, (size_t)n + 1, fmt, ap);
    va_end(ap);
    return 0;
}

#define EXPECT(cond, ...)                                                                                              \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            failf(__VA_ARGS__);                                                                                        \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

typedef void (*test_fn)(void);

static void run(const char *name, test_fn fn) {
    g_why = NULL;
    g_n++;
    fn();
    if (!strcmp(WHY, "SKIP")) {
        g_skip++;
        printf("ok %d - %s # SKIP\n", g_n, name);
    } else if (g_why) {
        g_fail++;
        printf("not ok %d - %s: %s\n", g_n, name, WHY);
    } else {
        g_pass++;
        printf("ok %d - %s\n", g_n, name);
    }
    if (g_why != g_no_memory) free(g_why);
    g_why = NULL;
    fflush(stdout);
}

static void skip(void) {
    if (!g_why) failf("SKIP");
}

static const char *nm(const char *suffix) {
    static char b[8][128];
    static int k;
    k = (k + 1) % 8;
    snprintf(b[k], sizeof b[k], "%s-%s", g_prefix, suffix);
    return b[k];
}

/* -------------------------------------------------------- requests */

/* a request map: op and key/value pairs built by the caller */
typedef struct req {
    nmzp_buf b;
    nmzp_mw w;
} req;

static void req_begin(req *r, const char *op) {
    nmzp_buf_init(&r->b);
    nmzp_mw_init(&r->w, &r->b);
    nmzp_mw_map(&r->w);
    nmzp_mw_kstr(&r->w, "op", op);
}

static const nmzp_buf *req_end(req *r) {
    nmzp_mw_end_map(&r->w);
    return &r->b;
}

typedef struct reply {
    int status; /* 0 = RESPONSE, 1 = ERROR, -1 = the connection failed */
    nmzp_val *v;
    nmzp_error e;
} reply;

static void reply_free(reply *rp) {
    nmzp_val_free(rp->v);
    nmzp_error_clear(&rp->e);
    memset(rp, 0, sizeof *rp);
}

static int call_on(nmzp_client *c, req *r, reply *rp) {
    memset(rp, 0, sizeof *rp);
    rp->status = nmzp_call(c, req_end(r), &rp->v, &rp->e);
    if (g_verbose) fprintf(stderr, "  -> %d %s %s\n", rp->status, rp->e.name, nmzp_error_message(&rp->e));
    nmzp_buf_free(&r->b);
    return rp->status;
}

static int call(req *r, reply *rp) { return call_on(&g_c, r, rp); }

/* an ERROR with this name (and its code from the table) */
static int is_error(const reply *rp, const char *name) {
    if (rp->status != 1) return failf("expected the error %s, got %s", name, rp->status == 0 ? "an answer" : nmzp_error_message(&rp->e));
    if (strcmp(rp->e.name, name)) return failf("expected %s, got %s (%s)", name, rp->e.name, nmzp_error_message(&rp->e));
    if (rp->e.code != nmzp_error_code(name)) return failf("%s with code %d, not %d", name, rp->e.code, nmzp_error_code(name));
    if (!nmzp_error_message(&rp->e)[0]) return failf("%s without a message", name);
    return 1;
}

static int simple(const char *op, const char *key, const char *value, reply *rp) {
    req r;
    req_begin(&r, op);
    if (key) nmzp_mw_kstr(&r.w, key, value);
    return call(&r, rp);
}

static int upload_on(nmzp_client *c, const char *op, const char *name, const char *format, const void *data, size_t n,
                     const char *extra_key, int overwrite, reply *rp) {
    req r;
    memset(rp, 0, sizeof *rp);
    req_begin(&r, op);
    nmzp_mw_kstr(&r.w, "name", name);
    if (format) nmzp_mw_kstr(&r.w, "format", format);
    if (extra_key) nmzp_mw_kstr(&r.w, extra_key, g_allow_server ? "server" : "client");
    if (overwrite) nmzp_mw_kbool(&r.w, "overwrite", 1);
    nmzp_mw_kint(&r.w, "size", (long long)n);
    rp->status = nmzp_call_upload_mem(c, req_end(&r), data, n, &rp->v, &rp->e);
    nmzp_buf_free(&r.b);
    return rp->status;
}

/* ------------------------------------------------------- raw frames */

typedef struct raw {
    nmzp_socket s;
    nmzp_buf rx;
    nmzp_val *greeting;
    unsigned char ns[32];
} raw;

/* the next frame within ms: 1 = one (h, payload), 0 = closed, -2 = nothing in time */
static int raw_frame(raw *r, nmzp_frame_head *h, nmzp_buf *payload, int ms) {
    double end = nmzp_clock() + ms / 1000.0;
    for (;;) {
        const unsigned char *p;
        size_t used;
        int code, k = nmzp_frame_next(r->rx.data ? r->rx.data : "", r->rx.len, 0x7fffffffu, h, &p, &used, &code);
        char tmp[65536];
        int64_t got;
        if (k == 1) {
            nmzp_buf_clear(payload);
            nmzp_buf_add(payload, p, h->length);
            nmzp_buf_consume(&r->rx, used);
            return 1;
        }
        if (k < 0) return 0;
        if (nmzp_clock() > end) return -2;
        got = nmzp_recv(r->s, tmp, sizeof tmp, 200);
        if (got == -2) continue;
        if (got <= 0) return 0;
        nmzp_buf_add(&r->rx, tmp, (size_t)got);
    }
}

/* connect and read the greeting */
static int raw_open(raw *r) {
    char err[200];
    nmzp_frame_head h;
    nmzp_buf p;
    memset(r, 0, sizeof *r);
    nmzp_buf_init(&r->rx);
    r->s = nmzp_connect(g_host, g_port, 10000, err, sizeof err);
    if (r->s == NMZP_NO_SOCKET) return failf("connect: %s", err);
    nmzp_buf_init(&p);
    if (raw_frame(r, &h, &p, 10000) != 1 || h.type != NMZP_GREETING || nmzp_prefix_get(p.data, p.len, NULL, NULL)) {
        nmzp_buf_free(&p);
        return failf("no greeting");
    }
    r->greeting = nmzp_decode(p.data + NMZP_PREFIX, p.len - NMZP_PREFIX, NULL, 0);
    if (r->greeting) {
        size_t n = 0;
        const unsigned char *ns = nmzp_bin(nmzp_get(r->greeting, "nonce"), &n);
        if (ns && n == 32) memcpy(r->ns, ns, 32);
    }
    nmzp_buf_free(&p);
    return r->greeting != NULL;
}

static void raw_close(raw *r) {
    if (r->s != NMZP_NO_SOCKET) nmzp_close(r->s);
    nmzp_buf_free(&r->rx);
    nmzp_val_free(r->greeting);
    memset(r, 0, sizeof *r);
}

static void raw_send(raw *r, int type, int flags, uint32_t id, const void *p, size_t n) {
    nmzp_buf f;
    nmzp_buf_init(&f);
    nmzp_frame_put(&f, type, flags, id, p, n);
    nmzp_send_all(r->s, f.data, f.len);
    nmzp_buf_free(&f);
}

/* the next frame is an ERROR with this name; with closes: then the connection closes */
static int raw_expect_error(raw *r, uint32_t id, const char *name, int closes) {
    nmzp_frame_head h;
    nmzp_buf p;
    nmzp_val *v;
    int k;
    nmzp_buf_init(&p);
    k = raw_frame(r, &h, &p, 15000);
    if (k != 1) {
        nmzp_buf_free(&p);
        return failf("expected ERROR %s, got %s", name, k == 0 ? "the connection closed" : "nothing");
    }
    v = nmzp_decode(p.data, p.len, NULL, 0);
    nmzp_buf_free(&p);
    if (h.type != NMZP_ERROR || h.id != id || !v || !nmzp_get_str(v, "name") || strcmp(nmzp_get_str(v, "name"), name)) {
        failf("expected ERROR %s on id %lu, got %s id %lu %s", name, (unsigned long)id,
              nmzp_frame_name(h.type) ? nmzp_frame_name(h.type) : "?", (unsigned long)h.id,
              v && nmzp_get_str(v, "name") ? nmzp_get_str(v, "name") : "");
        nmzp_val_free(v);
        return 0;
    }
    {
        long long code = 0;
        if (!nmzp_get_int(v, "code", &code) || code != nmzp_error_code(name) || !nmzp_get_str(v, "message")) {
            nmzp_val_free(v);
            return failf("ERROR %s without its code %d or a message", name, nmzp_error_code(name));
        }
    }
    nmzp_val_free(v);
    if (closes) {
        nmzp_frame_head h2;
        nmzp_buf p2;
        nmzp_buf_init(&p2);
        k = raw_frame(r, &h2, &p2, 5000);
        nmzp_buf_free(&p2);
        if (k != 0) return failf("the connection did not close after ERROR %s", name);
    }
    return 1;
}

/* a HELLO: magic (or not), a version, the proof of token (or none) */
static void raw_hello(raw *r, int good_magic, int major, const char *token, int bad_proof) {
    nmzp_buf p;
    nmzp_mw w;
    unsigned char pre[NMZP_PREFIX];
    nmzp_buf_init(&p);
    nmzp_prefix_put(pre, major, 0);
    if (!good_magic) pre[2] = 'X';
    nmzp_buf_add(&p, pre, sizeof pre);
    nmzp_mw_init(&w, &p);
    nmzp_mw_map(&w);
    nmzp_mw_kstr(&w, "client", "nmz-conformance");
    nmzp_mw_kstr(&w, "version", NMZP_VERSION);
    if (token) {
        unsigned char key[32], kid[8], nc[32], proof[32];
        nmzp_auth_key(token, strlen(token), key);
        nmzp_auth_key_id(key, kid);
        nmzp_random(nc, 32);
        nmzp_auth_proof(key, 0, r->ns, nc, proof);
        if (bad_proof) proof[0] ^= 1;
        nmzp_mw_kstr(&w, "auth", "hmac-sha256");
        nmzp_mw_kbin(&w, "key_id", kid, 8);
        nmzp_mw_kbin(&w, "nonce", nc, 32);
        nmzp_mw_kbin(&w, "proof", proof, 32);
    } else {
        nmzp_mw_kstr(&w, "auth", "none");
    }
    nmzp_mw_end_map(&w);
    raw_send(r, NMZP_HELLO, 0, 0, p.data, p.len);
    nmzp_buf_free(&p);
}

/* the server still answers (a new connection, health) */
static int alive(void) {
    nmzp_client c;
    req r;
    reply rp;
    int ok;
    nmzp_client_init(&c, g_host, g_port, g_token);
    nmzp_client_program(&c, "nmz-conformance", NULL);
    c.allow_no_auth = 1;
    req_begin(&r, "health");
    ok = call_on(&c, &r, &rp) == 0 && nmzp_get_str(rp.v, "status");
    reply_free(&rp);
    nmzp_client_free(&c);
    return ok ? 1 : failf("the server does not answer any more");
}

/* ------------------------------------------------------------- data */

static const char k_xor[] = "0,0,0\n0,1,1\n1,0,1\n1,1,0\n";
static const char *const k_names[] = {
    "Anna", "Ben", "Clara", "David", "Emma", "Felix", "Greta", "Hugo", "Ida", "Jonas", "Klara", "Leon", "Mia",
    "Noah", "Olga", "Paul", "Rosa", "Simon", "Tara", "Ugo", "Vera", "Wim", "Xenia", "Yann", "Zoe", "Alma",
    "Bruno", "Cleo", "Dora", "Emil", "Frida", "Gustav", "Hanna", "Igor", "Jana", "Karl", "Lena", "Max", "Nina",
    "Oskar", "Pia", "Quirin", "Rita", "Sven", "Tilda", "Udo", "Viktor", "Wanda", "Yara", "Zeno", NULL};

static void names_text(nmzp_buf *b) {
    int i, r;
    for (r = 0; r < 6; r++)
        for (i = 0; k_names[i]; i++) nmzp_buf_printf(b, "%s\n", k_names[i]);
}

/* --------------------------------------------------- the protocol itself */

static void t_greeting(void) {
    raw r;
    const nmzp_val *g;
    long long mf = 0, mm = 0;
    size_t n = 0;
    const char *auth;
    if (!raw_open(&r)) return;
    g = r.greeting;
    EXPECT(nmzp_get_str(g, "server") && nmzp_get_str(g, "version"), "the greeting lacks server or version");
    EXPECT(nmzp_get_int(g, "min_major", &mm) && mm >= 1 && mm <= NMZP_PROTOCOL_MAJOR, "min_major missing or not 1 (%lld)",
           mm);
    auth = nmzp_get_str(g, "auth");
    EXPECT(auth && (!strcmp(auth, "hmac-sha256") || !strcmp(auth, "none")), "auth is %s", auth ? auth : "missing");
    g_auth = !strcmp(auth, "hmac-sha256");
    EXPECT(nmzp_bin(nmzp_get(g, "nonce"), &n) && n == 32, "the nonce is not 32 bytes");
    EXPECT(nmzp_get_int(g, "max_frame", &mf) && mf >= 65536, "max_frame missing or below 65536");
    EXPECT(nmzp_get(g, "capabilities") && nmzp_get(g, "capabilities")->type == NMZP_ARRAY, "capabilities missing");
    EXPECT(nmzp_get_str(g, "status"), "status missing");
    g_max_frame = mf;
    { /* every connection gets a fresh nonce */
        raw r2;
        unsigned char first[32];
        memcpy(first, r.ns, 32);
        raw_close(&r);
        if (!raw_open(&r2)) return;
        EXPECT(memcmp(first, r2.ns, 32) != 0, "two connections got the same nonce");
        raw_close(&r2);
    }
}

static void t_handshake(void) {
    nmzp_client c;
    OWN_ERROR nmzp_error e = {0};
    nmzp_client_init(&c, g_host, g_port, g_token);
    nmzp_client_program(&c, "nmz-conformance", NULL);
    c.allow_no_auth = 1;
    EXPECT(nmzp_client_connect(&c, &e) == 0, "the handshake: %s", c.err);
    EXPECT(c.major == NMZP_PROTOCOL_MAJOR && c.user[0] && c.permissions[0] && c.max_inflight >= 1,
           "WELCOME lacks user, permissions or max_inflight, or the major is not %d", NMZP_PROTOCOL_MAJOR);
    g_idle = c.idle_timeout;
    EXPECT(c.max_frame >= 65536 && c.max_frame_out >= 65536, "max_frame below 65536");
    /* the server's proof was checked by nmzp_client_connect */
    nmzp_client_free(&c);
}

static void t_auth(void) {
    raw r;
    if (!g_auth) {
        skip();
        return;
    }
    if (!raw_open(&r)) return;
    raw_hello(&r, 1, NMZP_PROTOCOL_MAJOR, "not-a-real-token-0123456789", 0);
    EXPECT(raw_expect_error(&r, 0, "unauthorized", 1), "an unknown token: %s", WHY);
    raw_close(&r);
    if (!raw_open(&r)) return;
    raw_hello(&r, 1, NMZP_PROTOCOL_MAJOR, g_token, 1);
    EXPECT(raw_expect_error(&r, 0, "unauthorized", 1), "the right key id with a wrong proof: %s", WHY);
    raw_close(&r);
    if (!raw_open(&r)) return;
    raw_hello(&r, 1, NMZP_PROTOCOL_MAJOR, NULL, 0);
    EXPECT(raw_expect_error(&r, 0, "unauthorized", 1), "no proof at all: %s", WHY);
    raw_close(&r);
    if (!raw_open(&r)) return;
    { /* a replayed proof: one made for another connection's nonce */
        raw r2;
        unsigned char ns[32];
        memcpy(ns, r.ns, 32);
        if (!raw_open(&r2)) return;
        memcpy(r2.ns, ns, 32); /* the old nonce */
        raw_hello(&r2, 1, NMZP_PROTOCOL_MAJOR, g_token, 0);
        EXPECT(raw_expect_error(&r2, 0, "unauthorized", 1), "a proof for another connection's nonce: %s", WHY);
        raw_close(&r2);
    }
    raw_close(&r);
}

static void t_magic_version(void) {
    raw r;
    if (!raw_open(&r)) return;
    raw_hello(&r, 0, NMZP_PROTOCOL_MAJOR, g_token[0] ? g_token : NULL, 0);
    EXPECT(raw_expect_error(&r, 0, "bad_magic", 1), "a hello without the magic: %s", WHY);
    raw_close(&r);
    if (!raw_open(&r)) return;
    raw_hello(&r, 1, 9, g_token[0] ? g_token : NULL, 0);
    {
        nmzp_frame_head h;
        nmzp_buf p;
        nmzp_val *v;
        long long mm = 0;
        nmzp_buf_init(&p);
        EXPECT(raw_frame(&r, &h, &p, 15000) == 1 && h.type == NMZP_ERROR, "protocol 9: no ERROR");
        v = nmzp_decode(p.data, p.len, NULL, 0);
        nmzp_buf_free(&p);
        EXPECT(v && nmzp_get_str(v, "name") && !strcmp(nmzp_get_str(v, "name"), "unsupported_version"),
               "protocol 9: not unsupported_version");
        EXPECT(nmzp_get_int(nmzp_get(v, "details"), "min_major", &mm) && mm == 1, "unsupported_version without details");
        nmzp_val_free(v);
    }
    raw_close(&r);
    if (!raw_open(&r)) return;
    {
        static const char http[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        nmzp_send_all(r.s, http, sizeof http - 1);
        EXPECT(raw_expect_error(&r, 0, "protocol_error", 1), "an HTTP request: %s", WHY);
    }
    raw_close(&r);
    if (!raw_open(&r)) return;
    raw_send(&r, NMZP_REQUEST, 0, 1, "\x81\xa2op\xa6health", 11); /* a request before the hello */
    EXPECT(raw_expect_error(&r, 0, "protocol_error", 1), "a REQUEST before HELLO: %s", WHY);
    raw_close(&r);
}

/* an open connection, through the client's handshake, for raw frames */
static int session(nmzp_client *c) {
    nmzp_client_init(c, g_host, g_port, g_token);
    nmzp_client_program(c, "nmz-conformance", NULL);
    c->allow_no_auth = 1;
    c->ping_ms = 0; /* raw frames: no heartbeat of the client's own (the idle timeout is checked) */
    c->split_in = 0; /* (round 6a) raw frames: nothing split, as a program of round 5e reads them */
    if (nmzp_client_connect(c, NULL)) return failf("connect: %s", c->err);
    return 1;
}

/* the next frame on a client connection, as a raw one */
static int next(nmzp_client *c, nmzp_frame *f, int ms) { return nmzp_client_recv(c, f, ms); }

static int expect_error_on(nmzp_client *c, uint32_t id, const char *name, int closes) {
    nmzp_frame f;
    nmzp_val *v;
    int k;
    nmzp_frame_init(&f);
    k = next(c, &f, 15000);
    if (k != 1) {
        nmzp_frame_free(&f);
        return failf("expected ERROR %s, got %s", name, k == 0 ? "nothing" : c->err);
    }
    v = nmzp_decode(f.payload.data, f.payload.len, NULL, 0);
    if (f.h.type != NMZP_ERROR || f.h.id != id || !nmzp_get_str(v, "name") || strcmp(nmzp_get_str(v, "name"), name)) {
        failf("expected ERROR %s on id %lu, got %s id %lu %s", name, (unsigned long)id,
              nmzp_frame_name(f.h.type) ? nmzp_frame_name(f.h.type) : "?", (unsigned long)f.h.id,
              nmzp_get_str(v, "name") ? nmzp_get_str(v, "name") : "");
        nmzp_val_free(v);
        nmzp_frame_free(&f);
        return 0;
    }
    nmzp_val_free(v);
    if (closes && next(c, &f, 5000) != -1) {
        nmzp_frame_free(&f);
        return failf("the connection did not close after ERROR %s", name);
    }
    nmzp_frame_free(&f);
    return 1;
}

static void t_frames(void) {
    nmzp_client c;
    unsigned char h[NMZP_FRAME_HEADER];
    /* too large: refused from the header */
    if (!session(&c)) return;
    nmzp_head_encode(h, NMZP_REQUEST, 0, 1, (uint32_t)c.max_frame + 1);
    nmzp_send_all(c.sock, h, sizeof h);
    EXPECT(expect_error_on(&c, 0, "frame_too_large", 1), "a frame over max_frame: %s", WHY);
    nmzp_client_free(&c);
    /* unknown type, reserved type */
    if (!session(&c)) return;
    nmzp_client_send(&c, 0x7f, 0, 1, "", 0);
    EXPECT(expect_error_on(&c, 0, "unknown_frame", 1), "frame type 0x7f: %s", WHY);
    nmzp_client_free(&c);
    if (!session(&c)) return;
    nmzp_client_send(&c, 0x04, 0, 0, "", 0);
    EXPECT(expect_error_on(&c, 0, "unknown_frame", 1), "frame type 0x04 (reserved): %s", WHY);
    nmzp_client_free(&c);
    /* flags and reserved bits */
    if (!session(&c)) return;
    nmzp_client_send(&c, NMZP_PING, 0x04, 0, "", 0);
    EXPECT(expect_error_on(&c, 0, "protocol_error", 1), "an undefined flag: %s", WHY);
    nmzp_client_free(&c);
    if (!session(&c)) return;
    nmzp_head_encode(h, NMZP_PING, 0, 0, 0);
    h[7] = 1;
    nmzp_send_all(c.sock, h, sizeof h);
    EXPECT(expect_error_on(&c, 0, "protocol_error", 1), "reserved bits: %s", WHY);
    nmzp_client_free(&c);
    /* request id 0, a frame of the wrong direction */
    if (!session(&c)) return;
    nmzp_client_send(&c, NMZP_REQUEST, 0, 0, "\x81\xa2op\xa6health", 11);
    EXPECT(expect_error_on(&c, 0, "protocol_error", 1), "a REQUEST with id 0: %s", WHY);
    nmzp_client_free(&c);
    if (!session(&c)) return;
    nmzp_client_send(&c, NMZP_RESPONSE, 0, 5, "\x80", 1);
    EXPECT(expect_error_on(&c, 0, "protocol_error", 1), "a RESPONSE from the client: %s", WHY);
    nmzp_client_free(&c);
    /* truncated: half a frame, then the client goes; the server is still there */
    if (!session(&c)) return;
    nmzp_head_encode(h, NMZP_REQUEST, 0, 1, 100);
    nmzp_send_all(c.sock, h, sizeof h);
    nmzp_send_all(c.sock, "\x81\xa2op", 4);
    nmzp_client_free(&c);
    EXPECT(alive(), "after a truncated frame: %s", WHY);
    /* PING / PONG, and DATA / END / ABORT for ids not in flight are ignored */
    if (!session(&c)) return;
    nmzp_client_send(&c, NMZP_DATA, NMZP_MORE, 77, "x", 1);
    nmzp_client_send(&c, NMZP_ABORT, 0, 78, "", 0);
    nmzp_client_send(&c, NMZP_PING, 0, 42, "hello", 5);
    {
        nmzp_frame f;
        nmzp_frame_init(&f);
        /* nmzp_client_recv answers PINGs, not PONGs: the PONG arrives as a frame */
        EXPECT(next(&c, &f, 10000) == 1 && f.h.type == NMZP_PONG && f.h.id == 42 && f.payload.len == 5 &&
                   !memcmp(f.payload.data, "hello", 5),
               "PING 42 \"hello\": no PONG with the same id and payload");
        nmzp_frame_free(&f);
    }
    nmzp_client_free(&c);
}

static void t_requests(void) {
    nmzp_client c;
    if (!session(&c)) return;
    nmzp_client_send(&c, NMZP_REQUEST, 0, 1, "\x81\xa2op", 4); /* cut short */
    EXPECT(expect_error_on(&c, 1, "bad_request", 0), "an invalid payload: %s", WHY);
    nmzp_client_send(&c, NMZP_REQUEST, 0, 2, "\x92\x01\x02", 3); /* an array */
    EXPECT(expect_error_on(&c, 2, "bad_request", 0), "a payload that is not a map: %s", WHY);
    nmzp_client_send(&c, NMZP_REQUEST, 0, 3, "\x81\xa1x\x01", 4); /* no op */
    EXPECT(expect_error_on(&c, 3, "bad_request", 0), "a request without op: %s", WHY);
    nmzp_client_send(&c, NMZP_REQUEST, 0, 4, "\x81\xa2op\xa8no.such!", 13);
    EXPECT(expect_error_on(&c, 4, "unknown_operation", 0), "an unknown op: %s", WHY);
    nmzp_client_send(&c, NMZP_REQUEST, NMZP_MORE, 5, "\x81\xa2op\xa6health", 11); /* MORE on an op without a stream */
    EXPECT(expect_error_on(&c, 5, "bad_request", 0), "MORE on health: %s", WHY);
    {
        req r;
        req_begin(&r, "datasets.upload");
        nmzp_mw_kstr(&r.w, "name", nm("nomore"));
        nmzp_mw_kstr(&r.w, "format", "csv");
        nmzp_mw_kint(&r.w, "size", 3);
        req_end(&r);
        nmzp_client_send(&c, NMZP_REQUEST, 0, 6, r.b.data, r.b.len); /* an upload without MORE */
        nmzp_buf_free(&r.b);
        EXPECT(expect_error_on(&c, 6, "bad_request", 0), "an upload without MORE: %s", WHY);
    }
    { /* the connection is still fine */
        reply rp;
        req r;
        req_begin(&r, "health");
        EXPECT(call_on(&c, &r, &rp) == 0, "health after refused requests: %s", nmzp_error_message(&rp.e));
        reply_free(&rp);
    }
    nmzp_client_free(&c);
}

/* REQUEST MORE of an upload, left open */
static void open_upload(nmzp_client *c, uint32_t id, const char *name, long long size) {
    req r;
    req_begin(&r, "datasets.upload");
    nmzp_mw_kstr(&r.w, "name", name);
    nmzp_mw_kstr(&r.w, "format", "csv");
    nmzp_mw_kbool(&r.w, "overwrite", 1);
    nmzp_mw_kint(&r.w, "size", size);
    req_end(&r);
    nmzp_client_send(c, NMZP_REQUEST, NMZP_MORE, id, r.b.data, r.b.len);
    nmzp_buf_free(&r.b);
}

static void end_frame(nmzp_buf *b, const void *data, size_t n, long long size) {
    unsigned char d[32];
    nmzp_mw w;
    nmzp_sha256_of(data, n, d);
    nmzp_buf_init(b);
    nmzp_mw_init(&w, b);
    nmzp_mw_map(&w);
    nmzp_mw_kint(&w, "size", size);
    nmzp_mw_kbin(&w, "sha256", d, 32);
    nmzp_mw_end_map(&w);
}

static void t_interleaved(void) {
    nmzp_client c;
    nmzp_frame f;
    nmzp_buf end;
    int got[4] = {0, 0, 0, 0}, i, order[4], k = 0;
    static const uint32_t ids[4] = {7, 3, 11, 20};
    if (!session(&c)) return;
    /* an upload in pieces, with other requests between its frames */
    open_upload(&c, 20, nm("inter"), (long long)strlen(k_xor));
    nmzp_client_send(&c, NMZP_DATA, NMZP_MORE, 20, k_xor, 6);
    nmzp_client_send(&c, NMZP_REQUEST, 0, 7, "\x81\xa2op\xa6health", 11);
    nmzp_client_send(&c, NMZP_REQUEST, 0, 3, "\x81\xa2op\xabserver.info", 16);
    nmzp_client_send(&c, NMZP_DATA, NMZP_MORE, 20, k_xor + 6, strlen(k_xor) - 6);
    nmzp_client_send(&c, NMZP_REQUEST, 0, 11, "\x81\xa2op\xabmodels.list", 16);
    end_frame(&end, k_xor, strlen(k_xor), (long long)strlen(k_xor));
    nmzp_client_send(&c, NMZP_END, 0, 20, end.data, end.len);
    nmzp_buf_free(&end);
    nmzp_frame_init(&f);
    while (k < 4) {
        int r = next(&c, &f, 30000);
        EXPECT(r == 1, "fewer answers than requests (%d of 4): %s", k, r < 0 ? c.err : "nothing in time");
        for (i = 0; i < 4; i++)
            if (f.h.id == ids[i]) break;
        EXPECT(i < 4, "an answer to request id %lu, which was not sent", (unsigned long)f.h.id);
        EXPECT(f.h.type == NMZP_RESPONSE && !(f.h.flags & NMZP_MORE), "request %lu: %s, not one RESPONSE",
               (unsigned long)f.h.id, nmzp_frame_name(f.h.type) ? nmzp_frame_name(f.h.type) : "?");
        EXPECT(!got[i], "two answers to request %lu", (unsigned long)f.h.id);
        got[i] = 1;
        order[k++] = (int)f.h.id;
    }
    nmzp_frame_free(&f);
    if (g_verbose) fprintf(stderr, "  answers in the order %d %d %d %d\n", order[0], order[1], order[2], order[3]);
    nmzp_client_free(&c);
    { /* the interleaved upload arrived whole */
        reply rp;
        char hex[65];
        simple("datasets.describe", "name", nm("inter"), &rp);
        nmzp_sha256_hex(k_xor, strlen(k_xor), hex);
        EXPECT(rp.status == 0 && nmzp_get_str(rp.v, "sha256") && !strcmp(nmzp_get_str(rp.v, "sha256"), hex),
               "the interleaved upload is not the file");
        reply_free(&rp);
        simple("datasets.delete", "name", nm("inter"), &rp);
        reply_free(&rp);
    }
}

static void t_inflight_abort(void) {
    nmzp_client c;
    uint32_t i, n;
    if (!session(&c)) return;
    if (c.max_inflight > 64) { /* (checked before it is narrowed: max_inflight is a uint64_t since round 5d) */
        skip();
        nmzp_client_free(&c);
        return;
    }
    n = (uint32_t)c.max_inflight;
    for (i = 0; i < n; i++) open_upload(&c, 100 + i, nm("open"), 10);
    nmzp_client_send(&c, NMZP_REQUEST, 0, 999, "\x81\xa2op\xa6health", 11);
    EXPECT(expect_error_on(&c, 999, "too_many_requests", 0), "one request over max_inflight (%lu): %s", (unsigned long)n,
           WHY);
    for (i = 0; i < n; i++) {
        nmzp_client_send(&c, NMZP_ABORT, 0, 100 + i, "", 0);
        EXPECT(expect_error_on(&c, 100 + i, "cancelled", 0), "ABORT of upload %lu: %s", (unsigned long)(100 + i), WHY);
    }
    { /* a duplicate id in flight closes the connection */
        open_upload(&c, 500, nm("dup"), 10);
        open_upload(&c, 500, nm("dup"), 10);
        EXPECT(expect_error_on(&c, 0, "protocol_error", 1), "a request id already in flight: %s", WHY);
    }
    nmzp_client_free(&c);
}

static void t_integrity(void) {
    nmzp_client c;
    nmzp_buf end;
    if (!session(&c)) return;
    open_upload(&c, 1, nm("hash"), (long long)strlen(k_xor));
    nmzp_client_send(&c, NMZP_DATA, NMZP_MORE, 1, k_xor, strlen(k_xor));
    end_frame(&end, "something else", 14, (long long)strlen(k_xor));
    nmzp_client_send(&c, NMZP_END, 0, 1, end.data, end.len);
    nmzp_buf_free(&end);
    EXPECT(expect_error_on(&c, 1, "integrity_error", 0), "an upload whose SHA-256 differs: %s", WHY);
    open_upload(&c, 2, nm("hash"), 4);
    nmzp_client_send(&c, NMZP_DATA, NMZP_MORE, 2, k_xor, strlen(k_xor)); /* more than announced */
    EXPECT(expect_error_on(&c, 2, "integrity_error", 0), "more bytes than the size: %s", WHY);
    open_upload(&c, 3, nm("hash"), (long long)strlen(k_xor));
    nmzp_client_send(&c, NMZP_DATA, NMZP_MORE, 3, k_xor, 5);
    end_frame(&end, k_xor, 5, 5);
    nmzp_client_send(&c, NMZP_END, 0, 3, end.data, end.len);
    nmzp_buf_free(&end);
    EXPECT(expect_error_on(&c, 3, "integrity_error", 0), "fewer bytes than the size: %s", WHY);
    nmzp_client_free(&c);
    {
        reply rp;
        simple("datasets.describe", "name", nm("hash"), &rp);
        EXPECT(is_error(&rp, "not_found"), "a refused upload was stored: %s", WHY);
        reply_free(&rp);
    }
}

/* ------------------------------------------------------- operations */

static void t_server(void) {
    reply rp;
    const nmzp_val *u;
    long long up = -1, started = 0;
    EXPECT(simple("health", NULL, NULL, &rp) == 0 && nmzp_get_str(rp.v, "status") && !strcmp(nmzp_get_str(rp.v, "status"), "ok"),
           "health: %s", nmzp_error_message(&rp.e));
    { /* the version both sides speak on this connection: the smaller minor of the two (§5.4) */
        char agreed[16];
        snprintf(agreed, sizeof agreed, "%d.%d", g_c.major, g_c.minor);
        EXPECT(nmzp_get_str(rp.v, "protocol") && !strcmp(nmzp_get_str(rp.v, "protocol"), agreed),
               "health: protocol is not %s, the version of this connection", agreed);
    }
    reply_free(&rp);
    EXPECT(simple("server.info", NULL, NULL, &rp) == 0, "server.info: %s", nmzp_error_message(&rp.e));
    EXPECT(nmzp_get_str(rp.v, "name") && nmzp_get_str(rp.v, "version") && nmzp_get_str(rp.v, "library"),
           "name, version or library missing");
    EXPECT(nmzp_get_int(rp.v, "started", &started) && started > 1000000000 && nmzp_get_int(rp.v, "uptime_s", &up) && up >= 0,
           "started/uptime_s missing (times are ints)");
    u = nmzp_get(rp.v, "user");
    EXPECT(u && nmzp_get_str(u, "name") && nmzp_get(u, "permissions"), "user missing");
    reply_free(&rp);
}

static void t_capabilities(void) {
    reply rp;
    const nmzp_val *b, *sv, *al, *tr, *lim;
    size_t i;
    int cpu = 0, auth = 1;
    EXPECT(simple("server.capabilities", NULL, NULL, &rp) == 0, "server.capabilities: %s", nmzp_error_message(&rp.e));
    EXPECT(nmzp_get_bool(rp.v, "auth", &auth), "auth missing");
    b = nmzp_get(rp.v, "backends");
    EXPECT(b && b->type == NMZP_ARRAY && b->n > 0, "backends missing");
    for (i = 0; i < b->n; i++) {
        const char *n = nmzp_get_str(b->items[i], "name");
        int av = 0;
        EXPECT(n && nmzp_get_bool(b->items[i], "available", &av), "a backend without name/available");
        if (!strcmp(n, "cpu") && av) cpu = 1;
    }
    EXPECT(cpu, "the cpu backend is not available");
    EXPECT(nmzp_get_str(rp.v, "default_device"), "default_device missing");
    sv = nmzp_get(rp.v, "save");
    al = nmzp_get(sv, "allowed");
    EXPECT(sv && nmzp_get_str(sv, "default") && al && al->n > 0, "save.default/allowed missing");
    g_allow_client = g_allow_server = 0;
    for (i = 0; i < al->n; i++) {
        if (nmzp_str(al->items[i]) && !strcmp(nmzp_str(al->items[i]), "client")) g_allow_client = 1;
        if (nmzp_str(al->items[i]) && !strcmp(nmzp_str(al->items[i]), "server")) g_allow_server = 1;
    }
    lim = nmzp_get(rp.v, "limits");
    EXPECT(lim, "limits missing");
    if (nmzp_get_int(lim, "max_epochs", &g_max_epochs) && g_max_epochs < 1) g_max_epochs = 1000;
    tr = nmzp_get(rp.v, "trace");
    EXPECT(tr && nmzp_get_bool(tr, "enabled", &g_trace_enabled), "trace.enabled missing");
    EXPECT(nmzp_get(rp.v, "capabilities") && nmzp_get(rp.v, "capabilities")->type == NMZP_ARRAY, "capabilities missing");
    reply_free(&rp);
}

static void t_errors(void) {
    reply rp;
    req r;
    req_begin(&r, "models.create");
    nmzp_mw_kstr(&r.w, "name", "../evil");
    nmzp_mw_key(&r.w, "args");
    nmzp_mw_arr(&r.w);
    nmzp_mw_str(&r.w, "2");
    nmzp_mw_str(&r.w, "1");
    nmzp_mw_end_arr(&r.w);
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_name"), "name ../evil: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "models.create");
    nmzp_mw_kstr(&r.w, "name", "CON");
    nmzp_mw_key(&r.w, "args");
    nmzp_mw_arr(&r.w);
    nmzp_mw_str(&r.w, "2");
    nmzp_mw_str(&r.w, "1");
    nmzp_mw_end_arr(&r.w);
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_name"), "name CON: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "models.create");
    nmzp_mw_kint(&r.w, "name", 5);
    call(&r, &rp);
    EXPECT(is_error(&rp, "bad_request"), "a name that is an int: %s", WHY);
    reply_free(&rp);
    simple("models.describe", "name", "no-such-model-0042", &rp);
    EXPECT(is_error(&rp, "not_found"), "unknown model: %s", WHY);
    reply_free(&rp);
    simple("jobs.status", "id", "j999999999", &rp);
    EXPECT(is_error(&rp, "not_found"), "unknown job: %s", WHY);
    reply_free(&rp);
}

static void t_datasets(void) {
    reply rp;
    char hex[65];
    nmzp_buf names;
    EXPECT(upload_on(&g_c, "datasets.upload", nm("xor"), "csv", k_xor, strlen(k_xor), NULL, 0, &rp) == 0,
           "upload a CSV dataset: %s", nmzp_error_message(&rp.e));
    nmzp_sha256_hex(k_xor, strlen(k_xor), hex);
    {
        const nmzp_val *d = nmzp_get(rp.v, "dataset");
        int created = 0;
        EXPECT(nmzp_get_str(d, "sha256") && !strcmp(nmzp_get_str(d, "sha256"), hex), "the dataset's sha256 is wrong");
        EXPECT(nmzp_get_str(d, "format") && !strcmp(nmzp_get_str(d, "format"), "csv"), "format not csv");
        EXPECT(nmzp_get_bool(rp.v, "created", &created) && created, "created is not true");
    }
    reply_free(&rp);
    upload_on(&g_c, "datasets.upload", nm("xor"), "csv", k_xor, strlen(k_xor), NULL, 0, &rp);
    EXPECT(is_error(&rp, "conflict"), "the same name again: %s", WHY);
    reply_free(&rp);
    EXPECT(upload_on(&g_c, "datasets.upload", nm("xor"), "csv", k_xor, strlen(k_xor), NULL, 1, &rp) == 0,
           "overwrite: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    upload_on(&g_c, "datasets.upload", nm("noformat"), NULL, k_xor, strlen(k_xor), NULL, 0, &rp);
    EXPECT(is_error(&rp, "bad_request"), "no format: %s", WHY);
    reply_free(&rp);
    nmzp_buf_init(&names);
    names_text(&names);
    EXPECT(upload_on(&g_c, "datasets.upload", nm("names"), "text", names.data, names.len, NULL, 0, &rp) == 0,
           "upload a text dataset: %s", nmzp_error_message(&rp.e));
    nmzp_buf_free(&names);
    reply_free(&rp);
    EXPECT(simple("datasets.list", NULL, NULL, &rp) == 0 && nmzp_get(rp.v, "items"), "datasets.list");
    {
        const nmzp_val *it = nmzp_get(rp.v, "items");
        size_t i;
        int found = 0;
        for (i = 0; i < it->n; i++)
            found += nmzp_get_str(it->items[i], "name") && !strcmp(nmzp_get_str(it->items[i], "name"), nm("xor"));
        EXPECT(found == 1, "the uploaded dataset is not listed");
    }
    reply_free(&rp);
    EXPECT(simple("datasets.describe", "name", nm("names"), &rp) == 0 && nmzp_get_str(rp.v, "owner"), "datasets.describe");
    reply_free(&rp);
}

/* XOR's 2 4 1 with a fixed seed: the same first weights and (the generator is the model's) the same order of the
 * samples on every server, so the training job checks the server trains and does not fail by chance (an unseeded
 * start can end in XOR's local minimum, predicting 0.5 for two of the four rows). Seed 6 converges after 146 of
 * the default 1000 epochs with the reference CPU kernels, the fast ones and the GPU alike. */
static void create_xor(req *r, const char *name, const char *save) {
    static const char *const args[] = {"2", "4", "1", "--seed", "6"};
    size_t i;
    req_begin(r, "models.create");
    nmzp_mw_kstr(&r->w, "name", name);
    nmzp_mw_key(&r->w, "args");
    nmzp_mw_arr(&r->w);
    for (i = 0; i < sizeof args / sizeof *args; i++) nmzp_mw_str(&r->w, args[i]);
    nmzp_mw_end_arr(&r->w);
    if (save) nmzp_mw_kstr(&r->w, "save", save);
}

static void t_models(void) {
    reply rp;
    req r;
    const nmzp_val *m, *ex;
    long long params = 0;
    size_t i;
    int created = 0;
    create_xor(&r, nm("xor"), g_allow_server ? "server" : "client");
    EXPECT(call(&r, &rp) == 0, "models.create 2 4 1: %s", nmzp_error_message(&rp.e));
    m = nmzp_get(rp.v, "model");
    ex = nmzp_get(rp.v, "explanation");
    EXPECT(m && nmzp_get_int(m, "params", &params) && params == 17, "params is not 17");
    EXPECT(ex && ex->type == NMZP_ARRAY, "no explanation");
    for (i = 0; i < ex->n; i++)
        if (nmzp_str(ex->items[i]) && strstr(nmzp_str(ex->items[i]), "Created a network with 17 parameters")) created = 1;
    EXPECT(created, "the explanation lacks 'Created a network with 17 parameters.'");
    reply_free(&rp);
    create_xor(&r, nm("xor"), g_allow_server ? "server" : "client");
    call(&r, &rp);
    EXPECT(is_error(&rp, "conflict"), "a second create: %s", WHY);
    reply_free(&rp);
    EXPECT(simple("models.describe", "name", nm("xor"), &rp) == 0, "models.describe: %s", nmzp_error_message(&rp.e));
    EXPECT(nmzp_get(rp.v, "layers") && nmzp_get(rp.v, "layers")->n >= 2, "no layers");
    EXPECT(nmzp_get_str(rp.v, "storage") && nmzp_get_int(rp.v, "version", NULL) && nmzp_get_int(rp.v, "created", NULL),
           "storage/version/created missing");
    reply_free(&rp);
    req_begin(&r, "models.create");
    nmzp_mw_kstr(&r.w, "name", nm("bad"));
    nmzp_mw_key(&r.w, "args");
    nmzp_mw_arr(&r.w);
    nmzp_mw_str(&r.w, "2");
    nmzp_mw_str(&r.w, "x");
    nmzp_mw_str(&r.w, "1");
    nmzp_mw_end_arr(&r.w);
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument"), "a bad layer spec: %s", WHY);
    EXPECT(strstr(nmzp_error_message(&rp.e), "'x'"), "the library's message (naming the layer) is not passed on: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    { /* a model beyond any memory is refused before it is built, saying what it needs (§15) */
        int k;
        req_begin(&r, "models.create");
        nmzp_mw_kstr(&r.w, "name", nm("huge"));
        nmzp_mw_key(&r.w, "args");
        nmzp_mw_arr(&r.w);
        nmzp_mw_str(&r.w, "2");
        for (k = 0; k < 13; k++) nmzp_mw_str(&r.w, "46000:relu"); /* about 380 GiB with its gradients and moments */
        nmzp_mw_str(&r.w, "1");
        nmzp_mw_end_arr(&r.w);
        call(&r, &rp);
        EXPECT(is_error(&rp, "out_of_memory") && strstr(nmzp_error_message(&rp.e), "available"),
               "a model beyond the memory available: %s", WHY);
        reply_free(&rp);
        simple("models.describe", "name", nm("huge"), &rp);
        EXPECT(is_error(&rp, "not_found"), "a refused model was stored: %s", WHY);
        reply_free(&rp);
    }
    req_begin(&r, "models.create"); /* the structured form, options of each type */
    nmzp_mw_kstr(&r.w, "name", nm("fields"));
    nmzp_mw_kstr(&r.w, "input", "4");
    nmzp_mw_key(&r.w, "layers");
    nmzp_mw_arr(&r.w);
    nmzp_mw_str(&r.w, "8:relu");
    nmzp_mw_str(&r.w, "3:softmax");
    nmzp_mw_end_arr(&r.w);
    nmzp_mw_key(&r.w, "options");
    nmzp_mw_map(&r.w);
    nmzp_mw_kfloat(&r.w, "lr", 0.02);
    nmzp_mw_kint(&r.w, "epochs", 5);
    nmzp_mw_kbool(&r.w, "shuffle", 0);
    nmzp_mw_end_map(&r.w);
    EXPECT(call(&r, &rp) == 0, "the structured form: %s", nmzp_error_message(&rp.e));
    {
        double lr = 0;
        EXPECT(nmzp_get_num(nmzp_get(nmzp_get(rp.v, "model"), "config"), "lr", &lr) && lr > 0.0199 && lr < 0.0201,
               "options.lr did not reach the model's config");
    }
    reply_free(&rp);
    req_begin(&r, "models.create");
    nmzp_mw_kstr(&r.w, "name", nm("badopt"));
    nmzp_mw_kstr(&r.w, "input", "2");
    nmzp_mw_key(&r.w, "layers");
    nmzp_mw_arr(&r.w);
    nmzp_mw_str(&r.w, "4");
    nmzp_mw_str(&r.w, "1");
    nmzp_mw_end_arr(&r.w);
    nmzp_mw_key(&r.w, "options");
    nmzp_mw_map(&r.w);
    nmzp_mw_kint(&r.w, "lr", -1);
    nmzp_mw_end_map(&r.w);
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument"), "options.lr = -1: %s", WHY);
    EXPECT(strstr(nmzp_error_message(&rp.e), "--lr"), "the option's message: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    req_begin(&r, "models.create"); /* a text model on a dataset: its 44 characters are the vocabulary */
    nmzp_mw_kstr(&r.w, "name", nm("names"));
    nmzp_mw_kstr(&r.w, "input", "text");
    nmzp_mw_key(&r.w, "layers");
    nmzp_mw_arr(&r.w);
    nmzp_mw_str(&r.w, "16");
    nmzp_mw_str(&r.w, "16:embed");
    nmzp_mw_str(&r.w, "128:rnn");
    nmzp_mw_str(&r.w, "44:out");
    nmzp_mw_end_arr(&r.w);
    nmzp_mw_kstr(&r.w, "dataset", nm("names"));
    nmzp_mw_key(&r.w, "options");
    nmzp_mw_map(&r.w);
    nmzp_mw_kint(&r.w, "epochs", 1);
    nmzp_mw_end_map(&r.w);
    EXPECT(call(&r, &rp) == 0, "a text model with a dataset: %s", nmzp_error_message(&rp.e));
    {
        int seq = 0;
        long long v = 0;
        m = nmzp_get(rp.v, "model");
        EXPECT(nmzp_get_bool(m, "sequence", &seq) && seq, "a text model is not a sequence");
        EXPECT(nmzp_get_int(m, "vocab_size", &v) && v > 10, "no vocabulary");
    }
    reply_free(&rp);
    EXPECT(simple("models.list", NULL, NULL, &rp) == 0 && nmzp_get(rp.v, "items"), "models.list");
    reply_free(&rp);
}

static void t_model_files(void) {
    reply rp;
    req r;
    nmzp_val *head = NULL;
    OWN_ERROR nmzp_error e = {0};
    nmzp_buf file;
    long long size = 0;
    nmzp_buf_init(&file);
    req_begin(&r, "models.download");
    nmzp_mw_kstr(&r.w, "name", nm("xor"));
    EXPECT(nmzp_call_download(&g_c, req_end(&r), &head, nmzp_write_to_buf, &file, &e) == 0, "models.download: %s", nmzp_error_message(&e));
    nmzp_buf_free(&r.b);
    EXPECT(file.len > 16 && !memcmp(file.data + 1, "NMZ", 3), "not a model file (no 0x89 NMZ magic)");
    EXPECT(nmzp_get_int(head, "size", &size) && (size_t)size == file.len, "the head's size differs from the file");
    EXPECT(nmzp_get_int(head, "version", NULL), "the head has no version");
    nmzp_val_free(head);
    { /* without the optimizer state (§12.2): a model file, no larger, and the head says so */
        nmzp_buf slim;
        int has = 1;
        nmzp_buf_init(&slim);
        head = NULL;
        req_begin(&r, "models.download");
        nmzp_mw_kstr(&r.w, "name", nm("xor"));
        nmzp_mw_kbool(&r.w, "optimizer", 0);
        EXPECT(nmzp_call_download(&g_c, req_end(&r), &head, nmzp_write_to_buf, &slim, &e) == 0,
               "models.download without the optimizer: %s", nmzp_error_message(&e));
        nmzp_buf_free(&r.b);
        EXPECT(slim.len > 16 && !memcmp(slim.data + 1, "NMZ", 3) && slim.len <= file.len,
               "without the optimizer: %llu bytes, not a model file no larger than %llu", (unsigned long long)slim.len,
               (unsigned long long)file.len);
        EXPECT(nmzp_get_bool(head, "optimizer", &has) && !has, "the head does not say \"optimizer\": false");
        nmzp_val_free(head);
        nmzp_buf_free(&slim);
        head = NULL;
        req_begin(&r, "models.download");
        nmzp_mw_kstr(&r.w, "name", nm("xor"));
        nmzp_mw_kstr(&r.w, "optimizer", "no");
        EXPECT(nmzp_call_download(&g_c, req_end(&r), &head, nmzp_write_to_buf, &slim, &e) != 0 &&
                   e.code == NMZP_E_BAD_REQUEST, "\"optimizer\": \"no\" is not bad_request");
        nmzp_buf_free(&r.b);
        nmzp_val_free(head);
        nmzp_buf_free(&slim);
    }
    EXPECT(upload_on(&g_c, "models.upload", nm("copy"), NULL, file.data, file.len, "save", 0, &rp) == 0,
           "upload under another name: %s", nmzp_error_message(&rp.e));
    {
        long long p = 0;
        EXPECT(nmzp_get_int(nmzp_get(rp.v, "model"), "params", &p) && p == 17, "the uploaded model has %lld parameters", p);
    }
    reply_free(&rp);
    if (nmzp_client_has(&g_c, "model-dedupe")) { /* the uploaded file's SHA-256, so a client need not send it again */
        char hex[65];
        const char *had;
        nmzp_sha256_hex(file.data, file.len, hex);
        EXPECT(simple("models.describe", "name", nm("copy"), &rp) == 0, "models.describe of the upload: %s", nmzp_error_message(&rp.e));
        had = nmzp_get_str(rp.v, "upload_sha256");
        EXPECT(had && !strcmp(had, hex), "upload_sha256 is %s, the file's is %s", had ? had : "absent", hex);
        reply_free(&rp);
        EXPECT(simple("models.describe", "name", nm("xor"), &rp) == 0 && !nmzp_get(rp.v, "upload_sha256"),
               "a model made by models.create has an upload_sha256");
        reply_free(&rp);
    }
    upload_on(&g_c, "models.upload", nm("copy"), NULL, file.data, file.len, "save", 0, &rp);
    EXPECT(is_error(&rp, "conflict"), "a second upload without overwrite: %s", WHY);
    reply_free(&rp);
    { /* a model file cut short, or with a byte changed, is refused as it is checked, saying why */
        char *bad = malloc(file.len);
        if (bad) {
            memcpy(bad, file.data, file.len);
            upload_on(&g_c, "models.upload", nm("cut"), NULL, bad, file.len - 7, "save", 0, &rp);
            EXPECT(is_error(&rp, "invalid_argument") && strstr(nmzp_error_message(&rp.e), "end of file"),
                   "a model file cut short: %s", WHY);
            reply_free(&rp);
            bad[file.len / 2] ^= 0x10;
            upload_on(&g_c, "models.upload", nm("cut"), NULL, bad, file.len, "save", 0, &rp);
            EXPECT(is_error(&rp, "invalid_argument"), "a model file with a byte changed: %s", WHY);
            reply_free(&rp);
            free(bad);
        }
    }
    { /* the stored upload is a model: it predicts */
        req_begin(&r, "models.predict");
        nmzp_mw_kstr(&r.w, "name", nm("copy"));
        nmzp_mw_key(&r.w, "inputs");
        nmzp_mw_arr(&r.w);
        nmzp_mw_int(&r.w, 1);
        nmzp_mw_int(&r.w, 0);
        nmzp_mw_end_arr(&r.w);
        EXPECT(call(&r, &rp) == 0 && nmzp_get(rp.v, "outputs"), "models.predict of the upload: %s", nmzp_error_message(&rp.e));
        reply_free(&rp);
    }
    nmzp_buf_free(&file);
    upload_on(&g_c, "models.upload", nm("garbage"), NULL, "not a model", 11, "save", 0, &rp);
    EXPECT(is_error(&rp, "invalid_argument"), "a file that is not a model: %s", WHY);
    reply_free(&rp);
}

/* ------------------------------------------------------------ jobs */

typedef struct events {
    int states, epochs, batches, ended, order_ok;
    long long last_seq;
    char final_state[32];
} events;

static int on_event(void *user, const char *event, long long seq, const nmzp_val *data) {
    events *s = (events *)user;
    if (seq) {
        if (seq <= s->last_seq) s->order_ok = 0;
        s->last_seq = seq;
    }
    if (!strcmp(event, "state")) s->states++;
    if (!strcmp(event, "epoch")) s->epochs++;
    if (!strcmp(event, "batch")) s->batches++;
    if (!strcmp(event, "end")) {
        snprintf(s->final_state, sizeof s->final_state, "%s", nmzp_get_str(data, "state") ? nmzp_get_str(data, "state") : "?");
        s->ended = 1;
    }
    return 0;
}

static char g_job_xor[32];

static void wait_state(const char *id, const char *want, double seconds, char *got, size_t gotn) {
    double t0 = nmzp_clock();
    got[0] = '\0';
    while (nmzp_clock() - t0 < seconds) {
        reply rp;
        if (simple("jobs.status", "id", id, &rp) == 0 && nmzp_get_str(rp.v, "state"))
            snprintf(got, gotn, "%s", nmzp_get_str(rp.v, "state"));
        reply_free(&rp);
        if (!strcmp(got, want) || !strcmp(got, "failed") || !strcmp(got, "succeeded") || !strcmp(got, "cancelled")) return;
        nmzp_sleep_ms(100);
    }
}

static int submit_req(req *r, char *jid, size_t n, reply *rp);
static int has_cap(const char *cap);

static int submit(const char *model, const char *dataset, const char *save, long long epochs, int batch1, char *id,
                  size_t idn, reply *rp) {
    req r;
    req_begin(&r, "jobs.train");
    nmzp_mw_kstr(&r.w, "model", model);
    nmzp_mw_kstr(&r.w, "dataset", dataset);
    nmzp_mw_kstr(&r.w, "device", "auto");
    nmzp_mw_kstr(&r.w, "save", save);
    nmzp_mw_key(&r.w, "options");
    nmzp_mw_map(&r.w);
    if (epochs) nmzp_mw_kint(&r.w, "epochs", epochs);
    if (batch1) {
        nmzp_mw_kint(&r.w, "batch", 1);
        nmzp_mw_kint(&r.w, "patience", 0);
    }
    nmzp_mw_end_map(&r.w);
    if (call(&r, rp) != 0) return -1;
    snprintf(id, idn, "%s", nmzp_get_str(rp->v, "id") ? nmzp_get_str(rp->v, "id") : "");
    return 0;
}

static void t_train_job(void) {
    reply rp;
    req r;
    events ev;
    nmzp_val *head = NULL;
    OWN_ERROR nmzp_error e = {0};
    long long steps = 0, v0 = 0, v1 = 0;
    int conv = 0;
    EXPECT(simple("models.describe", "name", nm("xor"), &rp) == 0, "the xor model");
    nmzp_get_int(rp.v, "version", &v0);
    reply_free(&rp);
    EXPECT(submit(nm("xor"), nm("xor"), g_allow_server ? "server" : "client", 0, 0, g_job_xor, sizeof g_job_xor, &rp) == 0,
           "jobs.train: %s", nmzp_error_message(&rp.e));
    EXPECT(nmzp_get_str(rp.v, "id") && nmzp_get_str(rp.v, "state"), "no id/state");
    reply_free(&rp);
    memset(&ev, 0, sizeof ev);
    ev.order_ok = 1;
    req_begin(&r, "jobs.subscribe");
    nmzp_mw_kstr(&r.w, "id", g_job_xor);
    EXPECT(nmzp_call_events(&g_c, req_end(&r), &head, on_event, &ev, &e) == 0, "jobs.subscribe: %s", nmzp_error_message(&e));
    nmzp_buf_free(&r.b);
    EXPECT(nmzp_get(head, "job"), "the subscription's RESPONSE has no job");
    nmzp_val_free(head);
    EXPECT(ev.ended && ev.states >= 1 && ev.epochs >= 1, "the events: %d state, %d epoch, end %d", ev.states, ev.epochs,
           ev.ended);
    EXPECT(ev.order_ok, "numbered events out of order");
    EXPECT(!strcmp(ev.final_state, "succeeded"), "the job ended %s", ev.final_state);
    EXPECT(simple("jobs.status", "id", g_job_xor, &rp) == 0, "jobs.status");
    EXPECT(nmzp_get_bool(nmzp_get(rp.v, "result"), "converged", &conv) && conv, "XOR did not converge");
    EXPECT(nmzp_get_str(rp.v, "device") && nmzp_get_str(rp.v, "config"), "device/config missing");
    reply_free(&rp);
    EXPECT(simple("models.describe", "name", nm("xor"), &rp) == 0, "the xor model after training");
    nmzp_get_int(rp.v, "train_steps", &steps);
    nmzp_get_int(rp.v, "version", &v1);
    EXPECT(steps > 0 && v1 > v0, "the trained model was not stored (steps %lld, version %lld -> %lld)", steps, v0, v1);
    reply_free(&rp);
    /* a late subscriber gets the history, then end; "after" skips what it has */
    {
        long long all;
        memset(&ev, 0, sizeof ev);
        ev.order_ok = 1;
        req_begin(&r, "jobs.subscribe");
        nmzp_mw_kstr(&r.w, "id", g_job_xor);
        EXPECT(nmzp_call_events(&g_c, req_end(&r), NULL, on_event, &ev, &e) == 0 && ev.ended && ev.epochs >= 1,
               "replay of a finished job: %d epochs, end %d (%s)", ev.epochs, ev.ended, nmzp_error_message(&e));
        nmzp_buf_free(&r.b);
        all = ev.last_seq;
        memset(&ev, 0, sizeof ev);
        req_begin(&r, "jobs.subscribe");
        nmzp_mw_kstr(&r.w, "id", g_job_xor);
        nmzp_mw_kint(&r.w, "after", all - 1);
        EXPECT(nmzp_call_events(&g_c, req_end(&r), NULL, on_event, &ev, &e) == 0 && ev.ended && ev.epochs == 0 &&
                   ev.states == 0,
               "after = the last but one: only the end should come");
        nmzp_buf_free(&r.b);
    }
}

static int stop_at_first(void *user, const char *event, long long seq, const nmzp_val *data) {
    (void)seq, (void)data;
    (*(int *)user)++;
    return !strcmp(event, "state") || !strcmp(event, "epoch") || !strcmp(event, "batch"); /* unsubscribe at once */
}

static void t_cancel(void) {
    reply rp;
    char state[32], jid[32];
    EXPECT(submit(nm("names"), nm("names"), g_allow_server ? "server" : "client", g_max_epochs, 1, jid, sizeof jid, &rp) == 0,
           "a long job: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    wait_state(jid, "running", 60, state, sizeof state);
    EXPECT(!strcmp(state, "running"), "the long job is %s, not running", state);
    { /* a subscription answered while the job runs: an unsubscribe (ABORT) ends it */
        req r;
        OWN_ERROR nmzp_error e = {0};
        int seen = 0;
        req_begin(&r, "jobs.subscribe");
        nmzp_mw_kstr(&r.w, "id", jid);
        EXPECT(nmzp_call_events(&g_c, req_end(&r), NULL, stop_at_first, &seen, &e) == 0 && seen >= 1,
               "unsubscribing from a running job: %s", nmzp_error_message(&e));
        nmzp_buf_free(&r.b);
    }
    { /* the subscription of a running job, a request beside it on the same connection */
        nmzp_client c;
        nmzp_frame f;
        req r;
        int answered = 0, i;
        if (!session(&c)) return;
        req_begin(&r, "jobs.subscribe");
        nmzp_mw_kstr(&r.w, "id", jid);
        req_end(&r);
        nmzp_client_send(&c, NMZP_REQUEST, 0, 1, r.b.data, r.b.len);
        nmzp_buf_free(&r.b);
        nmzp_client_send(&c, NMZP_REQUEST, 0, 2, "\x81\xa2op\xa6health", 11);
        nmzp_frame_init(&f);
        for (i = 0; i < 200 && !answered; i++) {
            if (next(&c, &f, 10000) != 1) break;
            if (f.h.id == 2 && f.h.type == NMZP_RESPONSE) answered = 1;
        }
        nmzp_frame_free(&f);
        nmzp_client_free(&c); /* closes in the middle of the subscription */
        EXPECT(answered, "health was not answered beside an open subscription");
    }
    EXPECT(simple("jobs.cancel", "id", jid, &rp) == 0, "jobs.cancel: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    wait_state(jid, "cancelled", 60, state, sizeof state);
    EXPECT(!strcmp(state, "cancelled"), "after cancel the job is %s", state);
    simple("jobs.cancel", "id", jid, &rp);
    EXPECT(is_error(&rp, "conflict"), "cancelling a finished job: %s", WHY);
    reply_free(&rp);
    EXPECT(alive(), "after a disconnect in a subscription: %s", WHY);
}

static void t_disconnects(void) {
    nmzp_client c;
    nmzp_frame f;
    req r;
    /* an upload, cut in the middle */
    if (!session(&c)) return;
    open_upload(&c, 1, nm("cut"), 1000);
    nmzp_client_send(&c, NMZP_DATA, NMZP_MORE, 1, k_xor, 10);
    nmzp_client_free(&c);
    EXPECT(alive(), "after an upload cut short: %s", WHY);
    /* a download, left after its head */
    if (!session(&c)) return;
    req_begin(&r, "models.download");
    nmzp_mw_kstr(&r.w, "name", nm("xor"));
    req_end(&r);
    nmzp_client_send(&c, NMZP_REQUEST, 0, 1, r.b.data, r.b.len);
    nmzp_buf_free(&r.b);
    nmzp_frame_init(&f);
    EXPECT(next(&c, &f, 10000) == 1 && f.h.type == NMZP_RESPONSE && (f.h.flags & NMZP_MORE), "no download head");
    nmzp_frame_free(&f);
    nmzp_client_free(&c);
    EXPECT(alive(), "after a download left half-way: %s", WHY);
    {
        reply rp;
        simple("datasets.describe", "name", nm("cut"), &rp);
        EXPECT(is_error(&rp, "not_found"), "a cut upload was stored: %s", WHY);
        reply_free(&rp);
    }
}

static void t_job_list(void) {
    reply rp;
    req r;
    const nmzp_val *it;
    size_t i;
    int found = 0;
    req_begin(&r, "jobs.list");
    nmzp_mw_kstr(&r.w, "state", "succeeded");
    EXPECT(call(&r, &rp) == 0, "jobs.list state=succeeded: %s", nmzp_error_message(&rp.e));
    it = nmzp_get(rp.v, "items");
    EXPECT(it && it->type == NMZP_ARRAY, "no items");
    for (i = 0; i < it->n; i++) {
        const char *st = nmzp_get_str(it->items[i], "state");
        EXPECT(st && !strcmp(st, "succeeded"), "the filter let a %s job through", st ? st : "?");
        if (nmzp_get_str(it->items[i], "id") && !strcmp(nmzp_get_str(it->items[i], "id"), g_job_xor)) found = 1;
    }
    EXPECT(found || !g_job_xor[0], "the finished job %s is not listed", g_job_xor);
    reply_free(&rp);
}

static void t_save_policy(void) {
    reply rp;
    req r;
    char state[32], jid[32];
    const char *out;
    long long v0 = 0, v1 = 0;
    if (!g_allow_client) {
        create_xor(&r, nm("cl"), "client");
        call(&r, &rp);
        EXPECT(is_error(&rp, "save_not_allowed"), "save=client on a server that does not allow it: %s", WHY);
        reply_free(&rp);
        return;
    }
    create_xor(&r, nm("cl"), "client");
    EXPECT(call(&r, &rp) == 0, "save=client: %s", nmzp_error_message(&rp.e));
    EXPECT(nmzp_get_str(nmzp_get(rp.v, "model"), "storage") && !strcmp(nmzp_get_str(nmzp_get(rp.v, "model"), "storage"), "client"),
           "storage is not client");
    /* capability storage: client models are kept by default, so they may have no expiry */
    EXPECT(nmzp_client_has(&g_c, "storage") || nmzp_get_int(nmzp_get(rp.v, "model"), "expires", NULL),
           "a client model without expires");
    reply_free(&rp);
    if (!g_allow_server) return;
    EXPECT(simple("models.describe", "name", nm("xor"), &rp) == 0, "the xor model");
    nmzp_get_int(rp.v, "version", &v0);
    reply_free(&rp);
    EXPECT(submit(nm("xor"), nm("xor"), "client", 5, 0, jid, sizeof jid, &rp) == 0, "a save=client job: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    wait_state(jid, "succeeded", 60, state, sizeof state);
    EXPECT(!strcmp(state, "succeeded"), "the save=client job: %s", state);
    EXPECT(simple("jobs.status", "id", jid, &rp) == 0, "the job");
    out = nmzp_get_str(rp.v, "output_model");
    if (has_cap("train-updates")) /* 1.2.0: training updates the model it trains, whatever save says */
        EXPECT(out && !strcmp(out, nm("xor")), "save=client training of a server model must update it (output_model %s)",
               out ? out : "nil");
    else
        EXPECT(out && strcmp(out, nm("xor")), "save=client on a server model must not overwrite it (output_model %s)",
               out ? out : "nil");
    reply_free(&rp);
    EXPECT(simple("models.describe", "name", nm("xor"), &rp) == 0, "the xor model again");
    nmzp_get_int(rp.v, "version", &v1);
    if (has_cap("train-updates")) {
        const char *storage = nmzp_get_str(rp.v, "storage");
        EXPECT(v1 == v0 + 1, "the trained model is not a new version (version %lld -> %lld)", v0, v1);
        EXPECT(!storage || !strcmp(storage, "server"), "save=client moved a stored model out of the store (%s)", storage);
    } else {
        EXPECT(v1 == v0, "the stored model changed (version %lld -> %lld)", v0, v1);
    }
    reply_free(&rp);
    if (has_cap("train-updates")) { /* output_model: a copy trained, the model left as it was */
        long long v2 = 0;
        char cjid[32];
        req_begin(&r, "jobs.train");
        nmzp_mw_kstr(&r.w, "model", nm("xor"));
        nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
        nmzp_mw_kstr(&r.w, "save", "client");
        nmzp_mw_kstr(&r.w, "output_model", nm("xcopy"));
        nmzp_mw_key(&r.w, "options");
        nmzp_mw_map(&r.w);
        nmzp_mw_kint(&r.w, "epochs", 3);
        nmzp_mw_end_map(&r.w);
        EXPECT(submit_req(&r, cjid, sizeof cjid, &rp) == 0, "output_model: %s", nmzp_error_message(&rp.e));
        reply_free(&rp);
        wait_state(cjid, "succeeded", 60, state, sizeof state);
        EXPECT(!strcmp(state, "succeeded"), "the output_model job: %s", state);
        EXPECT(simple("jobs.status", "id", cjid, &rp) == 0, "the output_model job");
        EXPECT(nmzp_get_str(rp.v, "model") && !strcmp(nmzp_get_str(rp.v, "model"), nm("xcopy")),
               "the job trains %s, not the copy", nmzp_get_str(rp.v, "model") ? nmzp_get_str(rp.v, "model") : "nil");
        EXPECT(nmzp_get_str(rp.v, "from_model") && !strcmp(nmzp_get_str(rp.v, "from_model"), nm("xor")),
               "the job's from_model is not the model copied");
        reply_free(&rp);
        EXPECT(simple("models.describe", "name", nm("xor"), &rp) == 0, "the xor model after the copy trained");
        nmzp_get_int(rp.v, "version", &v2);
        EXPECT(v2 == v1, "training the copy changed the model (version %lld -> %lld)", v1, v2);
        reply_free(&rp);
        EXPECT(simple("models.describe", "name", nm("xcopy"), &rp) == 0, "the copy %s: %s", nm("xcopy"), nmzp_error_message(&rp.e));
        reply_free(&rp);
        req_begin(&r, "jobs.train"); /* the name is taken now */
        nmzp_mw_kstr(&r.w, "model", nm("xor"));
        nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
        nmzp_mw_kstr(&r.w, "output_model", nm("xcopy"));
        call(&r, &rp);
        EXPECT(is_error(&rp, "conflict"), "output_model of an existing model: not conflict (%s)", WHY);
        reply_free(&rp);
        simple("models.delete", "name", nm("xcopy"), &rp);
        reply_free(&rp);
    }
    {
        nmzp_buf file;
        OWN_ERROR nmzp_error e = {0};
        nmzp_buf_init(&file);
        req_begin(&r, "jobs.model");
        nmzp_mw_kstr(&r.w, "id", jid);
        EXPECT(nmzp_call_download(&g_c, req_end(&r), NULL, nmzp_write_to_buf, &file, &e) == 0 && file.len > 16,
               "jobs.model: %s", nmzp_error_message(&e));
        nmzp_buf_free(&r.b);
        nmzp_buf_free(&file);
    }
}

static void t_inference(void) {
    reply rp;
    req r;
    size_t n = 0;
    const unsigned char *out;
    float y[4];
    req_begin(&r, "models.predict");
    nmzp_mw_kstr(&r.w, "name", nm("xor"));
    nmzp_mw_key(&r.w, "inputs");
    nmzp_mw_arr(&r.w);
    {
        int a, b;
        for (a = 0; a < 2; a++)
            for (b = 0; b < 2; b++) {
                nmzp_mw_arr(&r.w);
                nmzp_mw_int(&r.w, a);
                nmzp_mw_int(&r.w, b);
                nmzp_mw_end_arr(&r.w);
            }
    }
    nmzp_mw_end_arr(&r.w);
    EXPECT(call(&r, &rp) == 0, "models.predict: %s", nmzp_error_message(&rp.e));
    out = nmzp_bin(nmzp_get(rp.v, "outputs"), &n);
    EXPECT(out && n == 16, "outputs are not a bin of 4 float32");
    {
        long long s0 = 0, s1 = 0;
        EXPECT(nmzp_int(nmzp_at(nmzp_get(rp.v, "shape"), 0), &s0) && s0 == 4 &&
                   nmzp_int(nmzp_at(nmzp_get(rp.v, "shape"), 1), &s1) && s1 == 1,
               "shape is not [4, 1]");
    }
    nmzp_f32_read(out, 4, y);
    EXPECT(y[0] < 0.5f && y[1] > 0.5f && y[2] > 0.5f && y[3] < 0.5f, "the trained XOR predicts %g %g %g %g", y[0], y[1],
           y[2], y[3]);
    EXPECT(nmzp_get_str(rp.v, "device"), "no device in the answer");
    reply_free(&rp);
    { /* the same inputs as float32 */
        static const float in[8] = {0, 0, 0, 1, 1, 0, 1, 1};
        float y2[4];
        req_begin(&r, "models.predict");
        nmzp_mw_kstr(&r.w, "name", nm("xor"));
        nmzp_mw_key(&r.w, "inputs");
        nmzp_mw_f32(&r.w, in, 8);
        EXPECT(call(&r, &rp) == 0, "models.predict with a bin of float32: %s", nmzp_error_message(&rp.e));
        out = nmzp_bin(nmzp_get(rp.v, "outputs"), &n);
        EXPECT(out && n == 16, "float32 inputs: outputs are not 4 float32");
        nmzp_f32_read(out, 4, y2);
        EXPECT(!memcmp(y, y2, sizeof y), "float32 inputs give other outputs than numbers");
        reply_free(&rp);
    }
    req_begin(&r, "models.predict");
    nmzp_mw_kstr(&r.w, "name", nm("xor"));
    nmzp_mw_key(&r.w, "inputs");
    nmzp_mw_arr(&r.w);
    nmzp_mw_int(&r.w, 1);
    nmzp_mw_int(&r.w, 2);
    nmzp_mw_int(&r.w, 3);
    nmzp_mw_end_arr(&r.w);
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument"), "3 inputs for a 2-input model: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "models.test");
    nmzp_mw_kstr(&r.w, "name", nm("xor"));
    nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
    EXPECT(call(&r, &rp) == 0, "models.test: %s", nmzp_error_message(&rp.e));
    {
        long long samples = 0;
        double acc = 0;
        EXPECT(nmzp_get_int(rp.v, "samples", &samples) && samples == 4, "test samples: %lld", samples);
        EXPECT(nmzp_get_num(rp.v, "accuracy", &acc) && acc > 0.99, "accuracy %g", acc);
        EXPECT(nmzp_get_num(rp.v, "loss", NULL), "no loss");
    }
    reply_free(&rp);
    if (nmzp_client_has(&g_c, "generate-settings")) { /* no length in the request or the model: refused */
        req_begin(&r, "models.generate");
        nmzp_mw_kstr(&r.w, "name", nm("names"));
        nmzp_mw_kint(&r.w, "count", 1);
        call(&r, &rp);
        EXPECT(is_error(&rp, "invalid_argument"), "generate with no length: %s", WHY);
        reply_free(&rp);
    }
    req_begin(&r, "models.generate");
    nmzp_mw_kstr(&r.w, "name", nm("names"));
    nmzp_mw_kint(&r.w, "count", 3);
    nmzp_mw_kint(&r.w, "seed", 5);
    nmzp_mw_kint(&r.w, "length", 16);
    EXPECT(call(&r, &rp) == 0, "models.generate: %s", nmzp_error_message(&rp.e));
    EXPECT(nmzp_get_str(rp.v, "kind") && !strcmp(nmzp_get_str(rp.v, "kind"), "items"), "kind is not items");
    EXPECT(nmzp_get(rp.v, "items") && nmzp_get(rp.v, "items")->type == NMZP_ARRAY && nmzp_get(rp.v, "items")->n <= 3, "items");
    reply_free(&rp);
    req_begin(&r, "models.predict");
    nmzp_mw_kstr(&r.w, "name", nm("names"));
    nmzp_mw_kstr(&r.w, "text", "An");
    EXPECT(call(&r, &rp) == 0, "predict text: %s", nmzp_error_message(&rp.e));
    EXPECT(nmzp_get(rp.v, "next") && nmzp_get(rp.v, "next")->n > 0, "no next characters");
    reply_free(&rp);
    req_begin(&r, "models.generate");
    nmzp_mw_kstr(&r.w, "name", nm("xor"));
    nmzp_mw_kint(&r.w, "count", 1);
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument"), "generate on a model that is not a text model: %s", WHY);
    reply_free(&rp);
}

static void t_trace(void) {
    req r;
    nmzp_val *head = NULL;
    OWN_ERROR nmzp_error e = {0};
    nmzp_buf lines;
    int st;
    long long n_events = 0;
    req_begin(&r, "models.trace");
    nmzp_mw_kstr(&r.w, "name", nm("xor"));
    nmzp_mw_key(&r.w, "inputs");
    nmzp_mw_arr(&r.w);
    nmzp_mw_int(&r.w, 1);
    nmzp_mw_int(&r.w, 0);
    nmzp_mw_end_arr(&r.w);
    nmzp_mw_key(&r.w, "target");
    nmzp_mw_arr(&r.w);
    nmzp_mw_int(&r.w, 1);
    nmzp_mw_end_arr(&r.w);
    nmzp_buf_init(&lines);
    st = nmzp_call_download(&g_c, req_end(&r), &head, nmzp_write_to_buf, &lines, &e);
    nmzp_buf_free(&r.b);
    if (!g_trace_enabled) {
        EXPECT(st == 1 && !strcmp(e.name, "forbidden"), "trace on a server that disables it: %s", nmzp_error_message(&e));
        nmzp_buf_free(&lines);
        return;
    }
    EXPECT(st == 0, "models.trace: %s", nmzp_error_message(&e));
    EXPECT(nmzp_get_int(head, "events", &n_events) && n_events > 0, "the trace's head has no events");
    EXPECT(nmzp_get_str(head, "format") && !strcmp(nmzp_get_str(head, "format"), "jsonl"), "the format is not jsonl");
    {
        const char *p = lines.data;
        int n = 0, fwd = 0, bwd = 0;
        while (p && *p) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            nmzp_json *j = nmzp_json_parse(p, len, 64, NULL, 0);
            const char *ph = nmzp_json_get_str(j, "phase");
            if (!j || !ph || !nmzp_json_get(j, "items")) {
                nmzp_json_free(j);
                nmzp_val_free(head);
                nmzp_buf_free(&lines);
                EXPECT(0, "trace line %d is not an event", n + 1);
            }
            fwd += !strcmp(ph, "forward");
            bwd += !strcmp(ph, "backward");
            nmzp_json_free(j);
            n++;
            p = nl ? nl + 1 : NULL;
        }
        nmzp_val_free(head);
        nmzp_buf_free(&lines);
        EXPECT(n == (int)n_events && fwd > 0 && bwd > 0, "%d lines (%d forward, %d backward), the head says %lld", n, fwd, bwd,
               n_events);
    }
}

/* capability model-ops: models.step changes the current version in place, models.set too; models.reinit
 * makes a new version; models.gradcheck reads the model */
static void t_model_ops(void) {
    req r;
    reply rp;
    nmzp_val *head = NULL;
    OWN_ERROR nmzp_error e = {0};
    nmzp_buf lines;
    long long v0 = 0, v = 0, step = 0, checked = 0;
    double L = 0, La = 0;
    int st, passed = 0;
    if (!nmzp_client_has(&g_c, "model-ops")) return;
    create_xor(&r, nm("ops"), g_allow_server ? "server" : "client");
    nmzp_mw_kbool(&r.w, "overwrite", 1);
    EXPECT(call(&r, &rp) == 0, "models.create: %s", nmzp_error_message(&rp.e));
    nmzp_get_int(nmzp_get(rp.v, "model"), "version", &v0);
    reply_free(&rp);
    req_begin(&r, "models.step");
    nmzp_mw_kstr(&r.w, "name", nm("ops"));
    nmzp_mw_key(&r.w, "inputs");
    nmzp_mw_arr(&r.w);
    nmzp_mw_int(&r.w, 1);
    nmzp_mw_int(&r.w, 0);
    nmzp_mw_end_arr(&r.w);
    nmzp_mw_key(&r.w, "target");
    nmzp_mw_arr(&r.w);
    nmzp_mw_int(&r.w, 1);
    nmzp_mw_end_arr(&r.w);
    nmzp_buf_init(&lines);
    st = nmzp_call_download(&g_c, req_end(&r), &head, nmzp_write_to_buf, &lines, &e);
    nmzp_buf_free(&r.b);
    nmzp_buf_free(&lines);
    EXPECT(st == 0, "models.step: %s", nmzp_error_message(&e));
    nmzp_get_int(head, "step", &step);
    EXPECT(nmzp_get_num(head, "loss", &L) && nmzp_get_num(head, "loss_after", &La) && step == 1,
           "the step's head: step %lld, loss and loss_after", step);
    nmzp_val_free(head);
    EXPECT(simple("models.describe", "name", nm("ops"), &rp) == 0, "models.describe: %s", nmzp_error_message(&rp.e));
    nmzp_get_int(rp.v, "version", &v);
    reply_free(&rp);
    EXPECT(v == v0, "a step changed the version from %lld to %lld (it changes the current one in place)", v0, v);
    req_begin(&r, "models.set");
    nmzp_mw_kstr(&r.w, "name", nm("ops"));
    nmzp_mw_key(&r.w, "options");
    nmzp_mw_map(&r.w);
    nmzp_mw_kfloat(&r.w, "lr", 0.25);
    nmzp_mw_end_map(&r.w);
    EXPECT(call(&r, &rp) == 0 && nmzp_get_str(rp.v, "config") && strstr(nmzp_get_str(rp.v, "config"), "lr 0.25"),
           "models.set lr 0.25: %s", rp.status ? nmzp_error_message(&rp.e) : "no config");
    nmzp_get_int(nmzp_get(rp.v, "model"), "version", &v);
    reply_free(&rp);
    EXPECT(v == v0, "models.set changed the version (%lld)", v);
    if (nmzp_client_has(&g_c, "training-settings")) { /* the settings by name, as `set` writes them */
        const nmzp_val *tv;
        req_begin(&r, "models.set");
        nmzp_mw_kstr(&r.w, "name", nm("ops"));
        nmzp_mw_key(&r.w, "settings");
        nmzp_mw_map(&r.w);
        nmzp_mw_kstr(&r.w, "lr", "0.125");
        nmzp_mw_kstr(&r.w, "batch", "2");
        nmzp_mw_kstr(&r.w, "shuffle", "off");
        nmzp_mw_end_map(&r.w);
        EXPECT(call(&r, &rp) == 0, "models.set settings: %s", nmzp_error_message(&rp.e));
        tv = nmzp_get(rp.v, "training");
        EXPECT(nmzp_get_str(tv, "lr") && !strcmp(nmzp_get_str(tv, "lr"), "0.125") && nmzp_get_str(tv, "batch") &&
                   !strcmp(nmzp_get_str(tv, "batch"), "2") && nmzp_get_str(tv, "shuffle") &&
                   !strcmp(nmzp_get_str(tv, "shuffle"), "off") && nmzp_get_str(tv, "optimizer") && nmzp_get_str(tv, "loss"),
               "models.set settings: the reply's training is not every setting with the new values");
        reply_free(&rp);
        req_begin(&r, "models.set"); /* all or nothing: a bad value changes none */
        nmzp_mw_kstr(&r.w, "name", nm("ops"));
        nmzp_mw_key(&r.w, "settings");
        nmzp_mw_map(&r.w);
        nmzp_mw_kstr(&r.w, "batch", "4");
        nmzp_mw_kstr(&r.w, "lr", "-1");
        nmzp_mw_end_map(&r.w);
        call(&r, &rp);
        EXPECT(is_error(&rp, "invalid_argument") && strstr(nmzp_error_message(&rp.e), "lr"), "models.set lr -1: %s", WHY);
        reply_free(&rp);
        req_begin(&r, "models.set");
        nmzp_mw_kstr(&r.w, "name", nm("ops"));
        nmzp_mw_key(&r.w, "settings");
        nmzp_mw_map(&r.w);
        nmzp_mw_kstr(&r.w, "speed", "1");
        nmzp_mw_end_map(&r.w);
        call(&r, &rp);
        EXPECT(is_error(&rp, "invalid_argument") && strstr(nmzp_error_message(&rp.e), "speed"), "models.set speed: %s", WHY);
        reply_free(&rp);
        req_begin(&r, "models.set");
        nmzp_mw_kstr(&r.w, "name", nm("ops"));
        nmzp_mw_key(&r.w, "settings");
        nmzp_mw_map(&r.w);
        nmzp_mw_kstr(&r.w, "epochs", "3");
        nmzp_mw_end_map(&r.w);
        EXPECT(call(&r, &rp) == 0 && nmzp_get_str(nmzp_get(rp.v, "training"), "batch") &&
                   !strcmp(nmzp_get_str(nmzp_get(rp.v, "training"), "batch"), "2"),
               "models.set: a refused request changed a setting");
        reply_free(&rp);
    }
    req_begin(&r, "models.gradcheck");
    nmzp_mw_kstr(&r.w, "name", nm("ops"));
    nmzp_mw_key(&r.w, "inputs");
    nmzp_mw_arr(&r.w);
    nmzp_mw_float(&r.w, 0.3);
    nmzp_mw_float(&r.w, 0.7);
    nmzp_mw_end_arr(&r.w);
    nmzp_mw_key(&r.w, "target");
    nmzp_mw_arr(&r.w);
    nmzp_mw_int(&r.w, 1);
    nmzp_mw_end_arr(&r.w);
    EXPECT(call(&r, &rp) == 0, "models.gradcheck: %s", nmzp_error_message(&rp.e));
    nmzp_get_int(rp.v, "checked", &checked);
    nmzp_get_bool(rp.v, "passed", &passed);
    reply_free(&rp);
    EXPECT(checked > 0 && passed, "gradcheck: %lld checked, passed %d", checked, passed);
    req_begin(&r, "models.reinit");
    nmzp_mw_kstr(&r.w, "name", nm("ops"));
    nmzp_mw_kint(&r.w, "seed", 3);
    EXPECT(call(&r, &rp) == 0, "models.reinit: %s", nmzp_error_message(&rp.e));
    nmzp_get_int(nmzp_get(rp.v, "model"), "version", &v);
    reply_free(&rp);
    EXPECT(v == v0 + 1, "models.reinit made version %lld (a new one: %lld)", v, v0 + 1);
    if (nmzp_client_has(&g_c, "download-resume")) { /* from an offset, the rest; the head has the whole hash */
        nmzp_buf whole, tail;
        nmzp_val *h1 = NULL, *h2 = NULL;
        char hex[65];
        nmzp_buf_init(&whole);
        nmzp_buf_init(&tail);
        req_begin(&r, "models.download");
        nmzp_mw_kstr(&r.w, "name", nm("ops"));
        st = nmzp_call_download(&g_c, req_end(&r), &h1, nmzp_write_to_buf, &whole, &e);
        nmzp_buf_free(&r.b);
        req_begin(&r, "models.download");
        nmzp_mw_kstr(&r.w, "name", nm("ops"));
        nmzp_mw_kint(&r.w, "offset", 10);
        if (st == 0) st = nmzp_call_download(&g_c, req_end(&r), &h2, nmzp_write_to_buf, &tail, &e);
        nmzp_buf_free(&r.b);
        nmzp_sha256_hex(whole.data, whole.len, hex);
        passed = st == 0 && whole.len > 10 && tail.len == whole.len - 10 && !memcmp(tail.data, whole.data + 10, tail.len) &&
                 nmzp_get_str(h2, "sha256") && !strcmp(nmzp_get_str(h2, "sha256"), hex);
        nmzp_val_free(h1);
        nmzp_val_free(h2);
        nmzp_buf_free(&whole);
        nmzp_buf_free(&tail);
        EXPECT(passed, "a download from offset 10 is the rest of the file, its head the whole file's sha256 (%s)", nmzp_error_message(&e));
    }
    simple("models.delete", "name", nm("ops"), &rp);
    reply_free(&rp);
}

/* capability job-tags: a job's tags, and jobs.list's tag filter */
static void t_job_tags(void) {
    req r;
    reply rp;
    const nmzp_val *it, *tg;
    char tag[64];
    if (!nmzp_client_has(&g_c, "job-tags")) return;
    snprintf(tag, sizeof tag, "%s", nm("tag")); /* this run's own: a server may keep older runs' jobs */
    req_begin(&r, "jobs.train");
    nmzp_mw_kstr(&r.w, "model", nm("xor"));
    nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
    nmzp_mw_key(&r.w, "options");
    nmzp_mw_map(&r.w);
    nmzp_mw_kint(&r.w, "epochs", 1);
    nmzp_mw_end_map(&r.w);
    nmzp_mw_key(&r.w, "tags");
    nmzp_mw_arr(&r.w);
    nmzp_mw_str(&r.w, tag);
    nmzp_mw_end_arr(&r.w);
    EXPECT(call(&r, &rp) == 0, "jobs.train with tags: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    req_begin(&r, "jobs.list");
    nmzp_mw_kstr(&r.w, "tag", tag);
    EXPECT(call(&r, &rp) == 0, "jobs.list tag: %s", nmzp_error_message(&rp.e));
    it = nmzp_get(rp.v, "items");
    tg = it && it->n ? nmzp_get(it->items[0], "tags") : NULL;
    EXPECT(it && it->n == 1 && tg && tg->n == 1 && nmzp_str(tg->items[0]) && !strcmp(nmzp_str(tg->items[0]), tag),
           "jobs.list tag lists the one job, with its tags");
    reply_free(&rp);
    req_begin(&r, "jobs.train");
    nmzp_mw_kstr(&r.w, "model", nm("xor"));
    nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
    nmzp_mw_key(&r.w, "tags");
    nmzp_mw_arr(&r.w);
    nmzp_mw_str(&r.w, "bad tag");
    nmzp_mw_end_arr(&r.w);
    call(&r, &rp);
    EXPECT(is_error(&rp, "bad_request"), "a tag that is not a name: %s", WHY);
    reply_free(&rp);
}

static void t_model_versions(void) {
    req r;
    reply rp;
    char jid[32] = "", got[32] = "", ver[80];
    if (!nmzp_client_has(&g_c, "model-versions")) return;
    snprintf(ver, sizeof ver, "%s@confv", nm("xor"));
    req_begin(&r, "jobs.train");
    nmzp_mw_kstr(&r.w, "model", nm("xor"));
    nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
    nmzp_mw_kstr(&r.w, "as", "confv");
    nmzp_mw_key(&r.w, "options");
    nmzp_mw_map(&r.w);
    nmzp_mw_kint(&r.w, "epochs", 1);
    nmzp_mw_end_map(&r.w);
    EXPECT(call(&r, &rp) == 0, "jobs.train as: %s", nmzp_error_message(&rp.e));
    if (rp.v && nmzp_get_str(rp.v, "id")) snprintf(jid, sizeof jid, "%s", nmzp_get_str(rp.v, "id"));
    reply_free(&rp);
    if (!jid[0]) return;
    wait_state(jid, "succeeded", 120, got, sizeof got);
    EXPECT(!strcmp(got, "succeeded"), "the job saving a version: %s", got);
    EXPECT(simple("models.describe", "name", ver, &rp) == 0, "models.describe %s: %s", ver, nmzp_error_message(&rp.e));
    reply_free(&rp);
    req_begin(&r, "jobs.train");
    nmzp_mw_kstr(&r.w, "model", ver);
    nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument"), "training a saved version: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "models.reinit");
    nmzp_mw_kstr(&r.w, "name", ver);
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument"), "models.reinit of a saved version: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "jobs.predict");
    nmzp_mw_kstr(&r.w, "model", ver);
    nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
    EXPECT(call(&r, &rp) == 0, "jobs.predict on a saved version: %s", nmzp_error_message(&rp.e));
    if (rp.v && nmzp_get_str(rp.v, "id")) snprintf(jid, sizeof jid, "%s", nmzp_get_str(rp.v, "id"));
    reply_free(&rp);
    wait_state(jid, "succeeded", 120, got, sizeof got); /* the version is deleted below: not while a job reads it */
    req_begin(&r, "jobs.train");
    nmzp_mw_kstr(&r.w, "model", nm("xor"));
    nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
    nmzp_mw_kstr(&r.w, "as", "not a name");
    call(&r, &rp);
    EXPECT(is_error(&rp, "bad_request"), "an \"as\" that is not a name: %s", WHY);
    reply_free(&rp);
    EXPECT(simple("models.delete", "name", ver, &rp) == 0, "models.delete %s: %s", ver, nmzp_error_message(&rp.e));
    reply_free(&rp);
}

static void t_train_validations(void) {
    req r;
    reply rp;
    char jid[32] = "", got[32] = "";
    const nmzp_val *v;
    if (!nmzp_client_has(&g_c, "train-validations")) return;
    req_begin(&r, "jobs.train");
    nmzp_mw_kstr(&r.w, "model", nm("xor"));
    nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
    nmzp_mw_key(&r.w, "validations");
    nmzp_mw_arr(&r.w);
    nmzp_mw_str(&r.w, nm("xor"));
    nmzp_mw_str(&r.w, nm("xor"));
    nmzp_mw_end_arr(&r.w);
    nmzp_mw_key(&r.w, "options");
    nmzp_mw_map(&r.w);
    nmzp_mw_kint(&r.w, "epochs", 1);
    nmzp_mw_end_map(&r.w);
    EXPECT(call(&r, &rp) == 0, "jobs.train validations: %s", nmzp_error_message(&rp.e));
    if (rp.v && nmzp_get_str(rp.v, "id")) snprintf(jid, sizeof jid, "%s", nmzp_get_str(rp.v, "id"));
    v = rp.v ? nmzp_get(rp.v, "validations") : NULL;
    EXPECT(v && v->n == 2 && nmzp_get_str(rp.v, "validation"), "the job's object: validations (2) and validation (the first)");
    reply_free(&rp);
    if (jid[0]) wait_state(jid, "succeeded", 120, got, sizeof got);
    EXPECT(!strcmp(got, "succeeded"), "the job with two validation datasets: %s", got);
    req_begin(&r, "jobs.train");
    nmzp_mw_kstr(&r.w, "model", nm("xor"));
    nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
    nmzp_mw_kstr(&r.w, "validation", nm("xor"));
    nmzp_mw_key(&r.w, "validations");
    nmzp_mw_arr(&r.w);
    nmzp_mw_str(&r.w, nm("xor"));
    nmzp_mw_end_arr(&r.w);
    call(&r, &rp);
    EXPECT(is_error(&rp, "bad_request"), "validation and validations together: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "jobs.train");
    nmzp_mw_kstr(&r.w, "model", nm("xor"));
    nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
    nmzp_mw_key(&r.w, "validations");
    nmzp_mw_arr(&r.w);
    nmzp_mw_str(&r.w, nm("xor"));
    nmzp_mw_str(&r.w, nm("no-such-set"));
    nmzp_mw_end_arr(&r.w);
    call(&r, &rp);
    EXPECT(is_error(&rp, "not_found"), "a validation dataset that does not exist: %s", WHY);
    reply_free(&rp);
}

/* capability no-fixed-limits (1.3): tags, validation datasets, an import's files and names of any number and length;
 * a name that becomes a file name on the server is bounded by its file system's limit, refused as invalid_name with
 * a message that says so (an older server took 4 tags of 24 characters, 1-64 validations, 16 files, names of 64) */
static void t_no_fixed_limits(void) {
    req r;
    reply rp;
    char jid[32] = "", got[32] = "", as[101], *tags = NULL, longname[301], ver[256];
    const nmzp_val *v;
    int k;
    if (!nmzp_client_has(&g_c, "no-fixed-limits")) return;
    /* 100 tags of 300 characters, and an "as" of 100 */
    if (!(tags = malloc(100 * 301))) {
        failf("out of memory");
        return;
    }
    for (k = 0; k < 100; k++) {
        char *t = tags + k * 301;
        int n = snprintf(t, 301, "%s-%03d-", nm("t"), k);
        memset(t + n, 'a', (size_t)(300 - n));
        t[300] = '\0';
    }
    memset(as, 'v', 100);
    as[100] = '\0';
    snprintf(ver, sizeof ver, "%s@%s", nm("xor"), as);
    req_begin(&r, "jobs.train");
    nmzp_mw_kstr(&r.w, "model", nm("xor"));
    nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
    if (nmzp_client_has(&g_c, "model-versions")) nmzp_mw_kstr(&r.w, "as", as);
    nmzp_mw_key(&r.w, "options");
    nmzp_mw_map(&r.w);
    nmzp_mw_kint(&r.w, "epochs", 1);
    nmzp_mw_end_map(&r.w);
    nmzp_mw_key(&r.w, "tags");
    nmzp_mw_arr(&r.w);
    for (k = 0; k < 100; k++) nmzp_mw_str(&r.w, tags + k * 301);
    nmzp_mw_end_arr(&r.w);
    EXPECT(call(&r, &rp) == 0, "jobs.train with 100 tags of 300 characters and an \"as\" of 100: %s",
           nmzp_error_message(&rp.e));
    if (rp.v && nmzp_get_str(rp.v, "id")) snprintf(jid, sizeof jid, "%s", nmzp_get_str(rp.v, "id"));
    v = rp.v ? nmzp_get(rp.v, "tags") : NULL;
    EXPECT(v && v->n == 100 && nmzp_str(v->items[99]) && !strcmp(nmzp_str(v->items[99]), tags + 99 * 301),
           "the job's object has the 100 tags whole (%d)", v ? (int)v->n : -1);
    reply_free(&rp);
    if (jid[0]) {
        wait_state(jid, "succeeded", 120, got, sizeof got);
        EXPECT(!strcmp(got, "succeeded"), "the job with 100 tags: %s", got);
        req_begin(&r, "jobs.list");
        nmzp_mw_kstr(&r.w, "tag", tags + 99 * 301);
        EXPECT(call(&r, &rp) == 0 && (v = nmzp_get(rp.v, "items")) != NULL && v->n == 1,
               "jobs.list by a tag of 300 characters lists the job: %s", rp.status ? nmzp_error_message(&rp.e) : "not 1");
        reply_free(&rp);
        if (nmzp_client_has(&g_c, "model-versions")) {
            EXPECT(simple("models.describe", "name", ver, &rp) == 0, "the version %s: %s", as, nmzp_error_message(&rp.e));
            reply_free(&rp);
            if (nmzp_client_has(&g_c, "model-delete")) simple("models.delete", "name", ver, &rp), reply_free(&rp);
        }
    }
    free(tags);
    /* 200 validation datasets */
    if (nmzp_client_has(&g_c, "train-validations")) {
        jid[0] = '\0';
        req_begin(&r, "jobs.train");
        nmzp_mw_kstr(&r.w, "model", nm("xor"));
        nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
        nmzp_mw_key(&r.w, "validations");
        nmzp_mw_arr(&r.w);
        for (k = 0; k < 200; k++) nmzp_mw_str(&r.w, nm("xor"));
        nmzp_mw_end_arr(&r.w);
        nmzp_mw_key(&r.w, "options");
        nmzp_mw_map(&r.w);
        nmzp_mw_kint(&r.w, "epochs", 1);
        nmzp_mw_end_map(&r.w);
        EXPECT(call(&r, &rp) == 0, "jobs.train with 200 validation datasets: %s", nmzp_error_message(&rp.e));
        if (rp.v && nmzp_get_str(rp.v, "id")) snprintf(jid, sizeof jid, "%s", nmzp_get_str(rp.v, "id"));
        v = rp.v ? nmzp_get(rp.v, "validations") : NULL;
        EXPECT(v && v->n == 200, "the job's object: validations (%d of 200)", v ? (int)v->n : -1);
        reply_free(&rp);
        if (jid[0]) {
            wait_state(jid, "succeeded", 120, got, sizeof got);
            EXPECT(!strcmp(got, "succeeded"), "the job with 200 validation datasets: %s", got);
        }
    }
    /* a model's name of 200 characters; one of 300, longer than a file name takes, refused with the reason */
    memset(longname, 'm', 300);
    longname[300] = '\0';
    k = snprintf(longname, sizeof longname, "%s-", nm("long"));
    longname[k] = 'm';
    longname[200] = '\0';
    req_begin(&r, "models.create");
    nmzp_mw_kstr(&r.w, "name", longname);
    nmzp_mw_key(&r.w, "args");
    nmzp_mw_arr(&r.w);
    nmzp_mw_str(&r.w, "2");
    nmzp_mw_str(&r.w, "1");
    nmzp_mw_end_arr(&r.w);
    nmzp_mw_kbool(&r.w, "overwrite", 1);
    EXPECT(call(&r, &rp) == 0, "models.create with a name of 200 characters: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    EXPECT(simple("models.describe", "name", longname, &rp) == 0 && nmzp_get_str(rp.v, "name") &&
               !strcmp(nmzp_get_str(rp.v, "name"), longname),
           "models.describe of the name of 200: %s", rp.status ? nmzp_error_message(&rp.e) : "another name");
    reply_free(&rp);
    if (nmzp_client_has(&g_c, "model-delete")) {
        EXPECT(simple("models.delete", "name", longname, &rp) == 0, "models.delete of the name of 200: %s",
               nmzp_error_message(&rp.e));
        reply_free(&rp);
    }
    memset(longname + 200, 'm', 100);
    longname[300] = '\0';
    req_begin(&r, "models.create");
    nmzp_mw_kstr(&r.w, "name", longname);
    nmzp_mw_key(&r.w, "args");
    nmzp_mw_arr(&r.w);
    nmzp_mw_str(&r.w, "2");
    nmzp_mw_str(&r.w, "1");
    nmzp_mw_end_arr(&r.w);
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_name") && strstr(nmzp_error_message(&rp.e), "300 characters") &&
               strstr(nmzp_error_message(&rp.e), "file system"),
           "a model's name of 300 characters: %s", WHY);
    reply_free(&rp);
    EXPECT(upload_on(&g_c, "datasets.upload", longname, "csv", "a,y\n1,0\n", 8, NULL, 1, &rp) == 1 &&
               is_error(&rp, "invalid_name") && strstr(nmzp_error_message(&rp.e), "file system"),
           "a dataset's name of 300 characters: %s", WHY);
    reply_free(&rp);
    /* an import of 40 files (the one file of t_import's, at 40 paths): past the count, the library's message */
    if (nmzp_client_has(&g_c, "model-import")) {
        static const char cfg[] = "{\"model_type\": \"gpt2\"}\n";
        char sha[65];
        nmzp_sha256_hex(cfg, sizeof cfg - 1, sha);
        req_begin(&r, "models.import");
        nmzp_mw_kstr(&r.w, "name", nm("imp"));
        nmzp_mw_kstr(&r.w, "import", ".");
        nmzp_mw_key(&r.w, "files");
        nmzp_mw_arr(&r.w);
        for (k = 0; k < 40; k++) {
            char p[32];
            if (k) snprintf(p, sizeof p, "extra/f%02d.json", k);
            else snprintf(p, sizeof p, "config.json");
            nmzp_mw_map(&r.w);
            nmzp_mw_kstr(&r.w, "path", p);
            nmzp_mw_kstr(&r.w, "sha256", sha);
            nmzp_mw_kint(&r.w, "size", (long long)(sizeof cfg - 1));
            nmzp_mw_end_map(&r.w);
        }
        nmzp_mw_end_arr(&r.w);
        call(&r, &rp);
        EXPECT(is_error(&rp, "invalid_argument") && strstr(nmzp_error_message(&rp.e), "weights"),
               "models.import of 40 files: taken, then the library's \"no weights\": %s", WHY);
        reply_free(&rp);
    }
}

static void t_hold_limits(void) {
    req r;
    reply rp;
    const nmzp_val *b;
    long long ex = 0;
    if (!nmzp_client_has(&g_c, "hold-limits")) return;
    req_begin(&r, "batches.create");
    nmzp_mw_kstr(&r.w, "label", nm("hl"));
    nmzp_mw_kint(&r.w, "jobs", 1);
    EXPECT(call(&r, &rp) == 0, "batches.create jobs 1: %s", nmzp_error_message(&rp.e));
    b = rp.v ? nmzp_get(rp.v, "batch") : NULL;
    EXPECT(b && nmzp_get_int(b, "expected", &ex) && ex == 1, "the batch's \"expected\": 1");
    if (b && nmzp_get_str(b, "id")) {
        char id[32];
        snprintf(id, sizeof id, "%s", nmzp_get_str(b, "id"));
        reply_free(&rp);
        simple("batches.delete", "id", id, &rp);
    }
    reply_free(&rp);
    req_begin(&r, "batches.create");
    nmzp_mw_kint(&r.w, "jobs", 0);
    call(&r, &rp);
    EXPECT(is_error(&rp, "bad_request"), "batches.create jobs 0: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "batches.create");
    nmzp_mw_kint(&r.w, "jobs", 100000);
    if (call(&r, &rp) == 0) { /* a server whose limits hold 100000 jobs: nothing to refuse */
        b = rp.v ? nmzp_get(rp.v, "batch") : NULL;
        if (b && nmzp_get_str(b, "id")) {
            char id[32];
            snprintf(id, sizeof id, "%s", nmzp_get_str(b, "id"));
            reply_free(&rp);
            simple("batches.delete", "id", id, &rp);
        }
    } else {
        EXPECT(is_error(&rp, "queue_full") && nmzp_error_message(&rp.e)[0] && strstr(nmzp_error_message(&rp.e), "fit"),
               "a batch of 100000 jobs is refused whole, saying how many fit: %s", WHY);
    }
    reply_free(&rp);
}

/* a "warnings" array that has code */
static int has_warning(const nmzp_val *wa, const char *code) {
    size_t i;
    for (i = 0; wa && i < wa->n; i++)
        if (nmzp_get_str(wa->items[i], "code") && !strcmp(nmzp_get_str(wa->items[i], "code"), code) &&
            nmzp_get_str(wa->items[i], "message"))
            return 1;
    return 0;
}

static void t_job_warnings(void) {
    static const char k_huge[] = "100000,200000,1\n-150000,50000,0\n120000,-90000,1\n-80000,-70000,0\n";
    req r;
    reply rp;
    char jid[32] = "", got[32] = "";
    const nmzp_val *h;
    size_t i;
    int in_event = 0;
    if (!nmzp_client_has(&g_c, "job-warnings")) return;
    EXPECT(upload_on(&g_c, "datasets.upload", nm("huge"), "csv", k_huge, strlen(k_huge), NULL, 1, &rp) == 0, "upload %s: %s",
           nm("huge"), nmzp_error_message(&rp.e));
    reply_free(&rp);
    req_begin(&r, "models.create");
    nmzp_mw_kstr(&r.w, "name", nm("huge"));
    nmzp_mw_key(&r.w, "args");
    nmzp_mw_arr(&r.w);
    nmzp_mw_str(&r.w, "2");
    nmzp_mw_str(&r.w, "4:tanh");
    nmzp_mw_str(&r.w, "1");
    nmzp_mw_str(&r.w, "--normalize");
    nmzp_mw_str(&r.w, "none");
    nmzp_mw_end_arr(&r.w);
    if (g_allow_server) nmzp_mw_kstr(&r.w, "save", "server");
    else nmzp_mw_kstr(&r.w, "save", "client");
    EXPECT(call(&r, &rp) == 0, "models.create %s (no normalization): %s", nm("huge"), nmzp_error_message(&rp.e));
    reply_free(&rp);
    req_begin(&r, "jobs.train");
    nmzp_mw_kstr(&r.w, "model", nm("huge"));
    nmzp_mw_kstr(&r.w, "dataset", nm("huge"));
    nmzp_mw_key(&r.w, "options");
    nmzp_mw_map(&r.w);
    nmzp_mw_kint(&r.w, "epochs", 1);
    nmzp_mw_end_map(&r.w);
    if (call(&r, &rp) == 0 && nmzp_get_str(rp.v, "id")) snprintf(jid, sizeof jid, "%s", nmzp_get_str(rp.v, "id"));
    reply_free(&rp);
    EXPECT(jid[0], "jobs.train on inputs of 100000");
    if (!jid[0]) return;
    wait_state(jid, "succeeded", 120, got, sizeof got);
    EXPECT(!strcmp(got, "succeeded"), "the job: %s", got);
    req_begin(&r, "jobs.status");
    nmzp_mw_kstr(&r.w, "id", jid);
    nmzp_mw_kbool(&r.w, "history", 1);
    EXPECT(call(&r, &rp) == 0, "jobs.status history: %s", nmzp_error_message(&rp.e));
    EXPECT(rp.v && has_warning(nmzp_get(rp.v, "warnings"), "large_preactivation"),
           "the job's object: warnings has large_preactivation with a message");
    h = rp.v ? nmzp_get(rp.v, "history") : NULL;
    for (i = 0; h && i < h->n; i++) in_event |= has_warning(nmzp_get(h->items[i], "warnings"), "large_preactivation");
    EXPECT(in_event, "the epoch event that found it carries it in \"warnings\"");
    reply_free(&rp);
    simple("models.delete", "name", nm("huge"), &rp);
    reply_free(&rp);
    simple("datasets.delete", "name", nm("huge"), &rp);
    reply_free(&rp);
}

/* datasets.derive: the request with "from", the column file as the stream */
static int derive(const char *name, const char *from, const char *cols, reply *rp) {
    req r;
    memset(rp, 0, sizeof *rp);
    req_begin(&r, "datasets.derive");
    nmzp_mw_kstr(&r.w, "name", name);
    nmzp_mw_kstr(&r.w, "from", from);
    nmzp_mw_kbool(&r.w, "overwrite", 1);
    nmzp_mw_kint(&r.w, "size", (long long)strlen(cols));
    rp->status = nmzp_call_upload_mem(&g_c, req_end(&r), cols, strlen(cols), &rp->v, &rp->e);
    nmzp_buf_free(&r.b);
    return rp->status;
}

/* capability chat: a session keeps the model and its cache between turns (the second turn reuses the first's
 * positions), a turn streams its answer as a download, a closed session is gone, and the chat format is a model
 * setting (models.set chat_user, chat_agent) */
static int chat_turn(const char *sid, const char *prime, nmzp_buf *text, long long *reused, nmzp_error *e) {
    req r;
    nmzp_val *head = NULL, *end = NULL;
    int st;
    req_begin(&r, "chat.turn");
    nmzp_mw_kstr(&r.w, "session", sid);
    nmzp_mw_kstr(&r.w, "prime", prime);
    nmzp_mw_kint(&r.w, "length", 6);
    nmzp_mw_kint(&r.w, "seed", 1);
    nmzp_mw_key(&r.w, "stop");
    nmzp_mw_arr(&r.w);
    nmzp_mw_str(&r.w, "U:");
    nmzp_mw_end_arr(&r.w);
    st = nmzp_call_download_end(&g_c, req_end(&r), &head, nmzp_write_to_buf, text, &end, e);
    nmzp_buf_free(&r.b);
    *reused = -1;
    nmzp_get_int(end, "reused", reused);
    nmzp_val_free(head);
    nmzp_val_free(end);
    return st;
}

/* capability model-import: a file held by content and resumable, what models.import refuses, and that a failed
 * import keeps the files (a whole import is the program's smoke test, with a checkpoint's files) */
static void t_import(void) {
    static const char cfg[] = "{\"model_type\": \"gpt2\"}\n";
    char sha[65];
    req r;
    reply rp;
    long long off = -1;
    if (!nmzp_client_has(&g_c, "model-import")) return;
    nmzp_sha256_hex(cfg, sizeof cfg - 1, sha);
    req_begin(&r, "models.import_offset");
    nmzp_mw_kstr(&r.w, "name", nm("imp"));
    nmzp_mw_kstr(&r.w, "sha256", sha);
    nmzp_mw_kint(&r.w, "size", (long long)(sizeof cfg - 1));
    EXPECT(call(&r, &rp) == 0 && nmzp_get_int(rp.v, "offset", &off) && off == 0, "models.import_offset of a new file: %s",
           rp.status ? nmzp_error_message(&rp.e) : "not 0");
    reply_free(&rp);
    req_begin(&r, "models.import_upload"); /* the first 5 bytes, then the rest from there */
    nmzp_mw_kstr(&r.w, "name", nm("imp"));
    nmzp_mw_kstr(&r.w, "sha256", sha);
    nmzp_mw_kint(&r.w, "offset", 0);
    nmzp_mw_kint(&r.w, "size", (long long)(sizeof cfg - 1));
    {
        OWN_ERROR nmzp_error e = {0};
        nmzp_val *out = NULL;
        int st;
        /* a whole stream of 5 bytes for a file of more: refused, the 5 bytes kept */
        st = nmzp_call_upload_mem(&g_c, req_end(&r), cfg, 5, &out, &e);
        nmzp_buf_free(&r.b);
        nmzp_val_free(out);
        EXPECT(st != 0, "models.import_upload: a stream shorter than size - offset was taken");
    }
    req_begin(&r, "models.import_offset");
    nmzp_mw_kstr(&r.w, "name", nm("imp"));
    nmzp_mw_kstr(&r.w, "sha256", sha);
    nmzp_mw_kint(&r.w, "size", (long long)(sizeof cfg - 1));
    off = -1;
    call(&r, &rp);
    nmzp_get_int(rp.v, "offset", &off);
    reply_free(&rp);
    req_begin(&r, "models.import_upload");
    nmzp_mw_kstr(&r.w, "name", nm("imp"));
    nmzp_mw_kstr(&r.w, "sha256", sha);
    nmzp_mw_kint(&r.w, "offset", off >= 0 && off <= 5 ? off : 0);
    nmzp_mw_kint(&r.w, "size", (long long)(sizeof cfg - 1));
    {
        OWN_ERROR nmzp_error e = {0};
        nmzp_val *out = NULL;
        long long from = off >= 0 && off <= 5 ? off : 0;
        EXPECT(nmzp_call_upload_mem(&g_c, req_end(&r), cfg + from, sizeof cfg - 1 - (size_t)from, &out, &e) == 0 &&
                   nmzp_get_str(out, "sha256") && !strcmp(nmzp_get_str(out, "sha256"), sha),
               "models.import_upload from offset %lld: %s", from, nmzp_error_message(&e));
        nmzp_buf_free(&r.b);
        nmzp_val_free(out);
    }
    req_begin(&r, "models.import_offset");
    nmzp_mw_kstr(&r.w, "name", nm("imp"));
    nmzp_mw_kstr(&r.w, "sha256", sha);
    nmzp_mw_kint(&r.w, "size", (long long)(sizeof cfg - 1));
    off = -1;
    EXPECT(call(&r, &rp) == 0 && nmzp_get_int(rp.v, "offset", &off) && off == (long long)(sizeof cfg - 1),
           "models.import_offset of a whole file: %lld", off);
    reply_free(&rp);
#define IMPORT_REQ(PATH, IMPORT, SHA)                                                                                  \
    do {                                                                                                               \
        req_begin(&r, "models.import");                                                                                \
        nmzp_mw_kstr(&r.w, "name", nm("imp"));                                                                         \
        nmzp_mw_kstr(&r.w, "import", IMPORT);                                                                          \
        nmzp_mw_key(&r.w, "files");                                                                                    \
        nmzp_mw_arr(&r.w);                                                                                             \
        nmzp_mw_map(&r.w);                                                                                             \
        nmzp_mw_kstr(&r.w, "path", PATH);                                                                              \
        nmzp_mw_kstr(&r.w, "sha256", SHA);                                                                             \
        nmzp_mw_kint(&r.w, "size", (long long)(sizeof cfg - 1));                                                       \
        nmzp_mw_end_map(&r.w);                                                                                         \
        nmzp_mw_end_arr(&r.w);                                                                                         \
        call(&r, &rp);                                                                                                 \
    } while (0)
    IMPORT_REQ("../config.json", ".", sha);
    EXPECT(is_error(&rp, "bad_request"), "models.import of a path outside the folder: %s", WHY);
    reply_free(&rp);
    IMPORT_REQ("config.json", ".", "0000000000000000000000000000000000000000000000000000000000000000");
    EXPECT(is_error(&rp, "invalid_argument") && strstr(nmzp_error_message(&rp.e), "config.json"), "models.import of a file the server "
           "does not hold: %s", WHY);
    reply_free(&rp);
    IMPORT_REQ("config.json", ".", sha); /* no weights there: the library's message, and the file kept */
    EXPECT(is_error(&rp, "invalid_argument") && strstr(nmzp_error_message(&rp.e), "weights"), "models.import without weights: %s", WHY);
    reply_free(&rp);
#undef IMPORT_REQ
    req_begin(&r, "models.import_offset");
    nmzp_mw_kstr(&r.w, "name", nm("imp"));
    nmzp_mw_kstr(&r.w, "sha256", sha);
    nmzp_mw_kint(&r.w, "size", (long long)(sizeof cfg - 1));
    off = -1;
    EXPECT(call(&r, &rp) == 0 && nmzp_get_int(rp.v, "offset", &off) && off == (long long)(sizeof cfg - 1),
           "a failed import did not keep its file (%lld bytes held)", off);
    reply_free(&rp);
    if (nmzp_client_has(&g_c, "storage")) { /* the kept file counts against the quotas, as an import's */
        long long imports = -1;
        req_begin(&r, "storage.usage");
        EXPECT(call(&r, &rp) == 0 && nmzp_get_int(rp.v, "imports", &imports) && imports >= (long long)(sizeof cfg - 1),
               "storage.usage: a failed import's file is not counted in \"imports\" (%lld)", imports);
        reply_free(&rp);
    }
}

/* models.gates, models.attention: a text model's statistics over a text, and over its training data (the
 * dataset its job trained on), computed by the server: the numbers, never the model */
static void make_text_model(const char *name, const char *block) {
    req r;
    reply rp;
    req_begin(&r, "models.create");
    nmzp_mw_kstr(&r.w, "name", name);
    nmzp_mw_key(&r.w, "args");
    nmzp_mw_arr(&r.w);
    nmzp_mw_str(&r.w, "text");
    nmzp_mw_str(&r.w, "32");
    nmzp_mw_str(&r.w, "8:embed");
    nmzp_mw_str(&r.w, block);
    nmzp_mw_str(&r.w, "96:out");
    nmzp_mw_str(&r.w, "--seed");
    nmzp_mw_str(&r.w, "1");
    nmzp_mw_end_arr(&r.w);
    EXPECT(call(&r, &rp) == 0, "models.create %s: %s", name, nmzp_error_message(&rp.e));
    reply_free(&rp);
}

/* 1.2.0: jobs of a model deleted since, checkpoints by the clock, generation past the window, ABORT of a
 * generation (a stream's, a computation's) */
static int stop_at_once(void *user, const void *p, size_t n) {
    (void)user;
    (void)p;
    return n > 0; /* the first piece: enough (ABORT) */
}

static void t_updates(void) {
    static volatile sig_atomic_t interrupt;
    req r;
    reply rp;
    char jid[32], state[32];
    const char *save = g_allow_server ? "server" : "client";
    long long window = 0;
    int gone = 0, st;
    double t0;
    nmzp_buf text;
    OWN_ERROR nmzp_error e = {0};
    if (!has_cap("train-updates")) {
        skip();
        return;
    }
    /* a job of a model deleted and made again is not the new model's */
    create_xor(&r, nm("gone"), save);
    EXPECT(call(&r, &rp) == 0, "models.create %s: %s", nm("gone"), nmzp_error_message(&rp.e));
    reply_free(&rp);
    EXPECT(submit(nm("gone"), nm("xor"), save, 1, 0, jid, sizeof jid, &rp) == 0, "jobs.train: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    wait_state(jid, "succeeded", 60, state, sizeof state);
    EXPECT(!strcmp(state, "succeeded"), "the job: %s", state);
    EXPECT(simple("models.delete", "name", nm("gone"), &rp) == 0, "models.delete: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    create_xor(&r, nm("gone"), save);
    EXPECT(call(&r, &rp) == 0, "models.create %s again: %s", nm("gone"), nmzp_error_message(&rp.e));
    reply_free(&rp);
    EXPECT(simple("jobs.status", "id", jid, &rp) == 0 && nmzp_get_bool(rp.v, "model_gone", &gone) && gone,
           "a job of the deleted model has no model_gone");
    reply_free(&rp);
    simple("models.delete", "name", nm("gone"), &rp);
    reply_free(&rp);
    if (has_cap("checkpoint-minutes")) {
        req_begin(&r, "jobs.train");
        nmzp_mw_kstr(&r.w, "model", nm("xor"));
        nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
        nmzp_mw_kint(&r.w, "checkpoint_minutes", -1);
        call(&r, &rp);
        EXPECT(is_error(&rp, "bad_request"), "checkpoint_minutes -1: %s", WHY);
        reply_free(&rp);
    }
    /* past the window (32 positions): said; within it: not */
    make_text_model(nm("win"), "8:heads=2");
    req_begin(&r, "models.generate");
    nmzp_mw_kstr(&r.w, "name", nm("win"));
    nmzp_mw_kstr(&r.w, "prime", "ab");
    nmzp_mw_kint(&r.w, "length", 40);
    EXPECT(call(&r, &rp) == 0 && nmzp_get_int(rp.v, "window", &window) && window == 32,
           "generation past the window: no window 32 (%s)", rp.status ? nmzp_error_message(&rp.e) : "");
    reply_free(&rp);
    req_begin(&r, "models.generate");
    nmzp_mw_kstr(&r.w, "name", nm("win"));
    nmzp_mw_kstr(&r.w, "prime", "ab");
    nmzp_mw_kint(&r.w, "length", 10);
    EXPECT(call(&r, &rp) == 0 && !nmzp_get(rp.v, "window"), "generation within the window: a window");
    reply_free(&rp);
    /* ABORT of a stream: it ends with ERROR cancelled, and the connection goes on */
    if (has_cap("generate-stream")) {
        req_begin(&r, "models.generate_stream");
        nmzp_mw_kstr(&r.w, "name", nm("win"));
        nmzp_mw_kint(&r.w, "length", 1000000);
        nmzp_buf_init(&text);
        t0 = nmzp_clock();
        st = nmzp_call_download(&g_c, req_end(&r), NULL, stop_at_once, NULL, &e);
        nmzp_buf_free(&r.b);
        nmzp_buf_free(&text);
        EXPECT(st == 1 && e.code == NMZP_E_CANCELLED && nmzp_clock() - t0 < 20,
               "an aborted stream: %d %s after %.1f s", st, e.name, nmzp_clock() - t0);
    }
    /* the client's interrupt flag: ABORT of a computation, which ends at its next step */
    req_begin(&r, "models.generate");
    nmzp_mw_kstr(&r.w, "name", nm("win"));
    nmzp_mw_kint(&r.w, "count", 4);
    nmzp_mw_kint(&r.w, "length", 1000000);
    interrupt = 1;
    g_c.interrupt = &interrupt;
    t0 = nmzp_clock();
    call(&r, &rp);
    g_c.interrupt = NULL;
    EXPECT(is_error(&rp, "cancelled") && nmzp_clock() - t0 < 20, "an interrupted generation: %s after %.1f s", WHY,
           nmzp_clock() - t0);
    reply_free(&rp);
    EXPECT(simple("models.describe", "name", nm("win"), &rp) == 0, "the connection after ABORT: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    simple("models.delete", "name", nm("win"), &rp);
    reply_free(&rp);
}

/* (round 6b, capability predict-ids) step-by-step generation: models.predict over a text, then over the answer's
 * ids with a chosen unit appended; each unit's id, bytes and label; top up to the vocabulary; a sequence past the
 * context read as its last window; an empty sequence or text after the end of a text; the refusals */
#define STEP_MAX 128
static void predict_ids_req(req *r, const char *name, const int32_t *ids, size_t n, long long top) {
    req_begin(r, "models.predict");
    nmzp_mw_kstr(&r->w, "name", name);
    nmzp_mw_key(&r->w, "ids");
    nmzp_mw_i32(&r->w, ids, n);
    if (top > 0) nmzp_mw_kint(&r->w, "top", top);
}

/* an answer's ids (at most STEP_MAX) and its next units' ids and probabilities; the number of each, -1 if malformed */
static int step_read(const reply *rp, int32_t *ids, long long *n_ids, int32_t *next, double *p, int max) {
    const nmzp_val *nx = rp->v ? nmzp_get(rp->v, "next") : NULL;
    size_t nb = 0, k;
    const unsigned char *b = rp->v ? nmzp_bin(nmzp_get(rp->v, "ids"), &nb) : NULL;
    *n_ids = -1;
    if (!b || nb % 4 || nb / 4 > STEP_MAX || !nx || nx->type != NMZP_ARRAY) return -1;
    nmzp_i32_read(b, nb / 4, ids);
    *n_ids = (long long)(nb / 4);
    for (k = 0; k < nx->n && (int)k < max; k++) {
        const nmzp_val *u = nx->items[k];
        long long id = -1;
        size_t bl = 0;
        if (!nmzp_get_int(u, "id", &id) || !nmzp_get_num(u, "p", &p[k]) || !nmzp_bin(nmzp_get(u, "bytes"), &bl) || !bl ||
            !nmzp_get_str(u, "label") || !nmzp_get_str(u, "label")[0])
            return -1;
        next[k] = (int32_t)id;
        if (k && !(p[k - 1] > p[k] || (p[k - 1] == p[k] && next[k - 1] < next[k]))) return -1; /* the likeliest first */
    }
    return (int)nx->n;
}

static void t_predict_ids(void) {
    req r;
    reply rp;
    int32_t ids[STEP_MAX], ids2[STEP_MAX], next[STEP_MAX], next2[STEP_MAX], seq[STEP_MAX];
    double p[STEP_MAX], p2[STEP_MAX];
    long long n = 0, n2 = 0, k;
    int m, m2;
    char text[STEP_MAX + 8];
    if (!nmzp_client_has(&g_c, "predict-ids")) {
        skip();
        return;
    }
    make_text_model(nm("steps"), "8:heads=2"); /* characters (96), a context of 32 */
    if (g_why) return;
    req_begin(&r, "models.predict"); /* the prime as text */
    nmzp_mw_kstr(&r.w, "name", nm("steps"));
    nmzp_mw_kstr(&r.w, "text", "Hello");
    nmzp_mw_kint(&r.w, "top", 5);
    EXPECT(call(&r, &rp) == 0, "models.predict of a text: %s", nmzp_error_message(&rp.e));
    m = step_read(&rp, ids, &n, next, p, STEP_MAX);
    EXPECT(m == 5 && n == 5, "models.predict of \"Hello\": %d next units (5), %lld ids (5), each with id, p, bytes, label, "
                             "the likeliest first", m, n);
    {
        const nmzp_val *u0 = nmzp_at(nmzp_get(rp.v, "next"), 0);
        size_t bl = 0;
        const unsigned char *b = nmzp_bin(nmzp_get(u0, "bytes"), &bl);
        const char *c = nmzp_get_str(u0, "char");
        EXPECT(b && c && bl == strlen(c) && !memcmp(b, c, bl), "a character's bytes are its char");
        snprintf(text, sizeof text, "Hello%.*s", (int)bl, (const char *)b);
    }
    EXPECT(nmzp_get_str(rp.v, "revision") && nmzp_get_str(rp.v, "revision")[0], "no revision in the answer");
    {
        char rev[128];
        snprintf(rev, sizeof rev, "%s", nmzp_get_str(rp.v, "revision"));
        reply_free(&rp);
        req_begin(&r, "models.predict"); /* the model unchanged: the same revision */
        nmzp_mw_kstr(&r.w, "name", nm("steps"));
        nmzp_mw_kstr(&r.w, "text", "Hello");
        EXPECT(call(&r, &rp) == 0, "models.predict again: %s", nmzp_error_message(&rp.e));
        EXPECT(nmzp_get_str(rp.v, "revision") && !strcmp(nmzp_get_str(rp.v, "revision"), rev),
               "the revision of an unchanged model changed: '%s', then '%s'", rev, nmzp_get_str(rp.v, "revision"));
        reply_free(&rp);
    }
    memcpy(seq, ids, (size_t)n * sizeof *seq); /* the next step: the ids and the likeliest unit */
    seq[n] = next[0];
    predict_ids_req(&r, nm("steps"), seq, (size_t)n + 1, 5);
    EXPECT(call(&r, &rp) == 0, "models.predict of ids: %s", nmzp_error_message(&rp.e));
    m = step_read(&rp, ids, &n, next, p, STEP_MAX);
    EXPECT(m == 5 && n == 6 && !memcmp(ids, seq, 6 * sizeof *ids), "models.predict of 6 ids: %d units, the ids back (%lld)",
           m, n);
    reply_free(&rp);
    req_begin(&r, "models.predict"); /* a character model: the same as the text with the unit's bytes appended */
    nmzp_mw_kstr(&r.w, "name", nm("steps"));
    nmzp_mw_kstr(&r.w, "text", text);
    nmzp_mw_kint(&r.w, "top", 5);
    EXPECT(call(&r, &rp) == 0, "models.predict of a text: %s", nmzp_error_message(&rp.e));
    m2 = step_read(&rp, ids2, &n2, next2, p2, STEP_MAX);
    EXPECT(m2 == 5 && n2 == 6 && !memcmp(ids, ids2, 6 * sizeof *ids) && !memcmp(next, next2, 5 * sizeof *next) &&
               !memcmp(p, p2, 5 * sizeof *p),
           "the ids and the text they stand for give other next units");
    reply_free(&rp);
    predict_ids_req(&r, nm("steps"), seq, 6, 1000); /* top past the vocabulary: every unit once */
    EXPECT(call(&r, &rp) == 0, "models.predict top 1000: %s", nmzp_error_message(&rp.e));
    m = step_read(&rp, ids, &n, next, p, STEP_MAX);
    EXPECT(m == 96, "top 1000 of 96 characters: %d", m);
    {
        double sum = 0;
        for (k = 0; k < m; k++) sum += p[k];
        EXPECT((sum > 1 ? sum - 1 : 1 - sum) < 1e-3, "every unit's probability: they add up to %g", sum);
    }
    reply_free(&rp);
    for (k = 0; k < 100; k++) seq[k] = (int32_t)(1 + (k * 13) % 95); /* past the context of 32: its last window */
    predict_ids_req(&r, nm("steps"), seq, 100, 5);
    EXPECT(call(&r, &rp) == 0, "models.predict of 100 ids: %s", nmzp_error_message(&rp.e));
    m = step_read(&rp, ids, &n, next, p, STEP_MAX);
    EXPECT(m == 5 && n == 100, "100 ids: %d units, %lld ids", m, n);
    reply_free(&rp);
    predict_ids_req(&r, nm("steps"), seq + 68, 32, 5);
    EXPECT(call(&r, &rp) == 0, "models.predict of 32 ids: %s", nmzp_error_message(&rp.e));
    m2 = step_read(&rp, ids2, &n2, next2, p2, STEP_MAX);
    EXPECT(m2 == 5 && !memcmp(next, next2, 5 * sizeof *next) && !memcmp(p, p2, 5 * sizeof *p),
           "100 ids and their last 32 give other next units");
    reply_free(&rp);
    seq[1] = 96; /* refusals */
    predict_ids_req(&r, nm("steps"), seq, 3, 5);
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument"), "an id outside the vocabulary: %s", WHY);
    reply_free(&rp);
    seq[1] = -1;
    predict_ids_req(&r, nm("steps"), seq, 3, 5);
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument"), "an id of -1: %s", WHY);
    reply_free(&rp);
    predict_ids_req(&r, nm("steps"), seq, 0, 5); /* empty: after the end of a text, a character model's line break */
    EXPECT(call(&r, &rp) == 0, "models.predict of an empty sequence: %s", nmzp_error_message(&rp.e));
    m = step_read(&rp, ids, &n, next, p, STEP_MAX);
    reply_free(&rp);
    EXPECT(m == 5 && n == 1, "an empty sequence: %d units, %lld ids (the end of a text)", m, n);
    seq[0] = ids[0];
    req_begin(&r, "models.predict");
    nmzp_mw_kstr(&r.w, "name", nm("steps"));
    nmzp_mw_kstr(&r.w, "text", "\n");
    EXPECT(call(&r, &rp) == 0, "models.predict of a line break: %s", nmzp_error_message(&rp.e));
    m2 = step_read(&rp, ids2, &n2, next2, p2, STEP_MAX);
    reply_free(&rp);
    EXPECT(n2 == 1 && ids2[0] == seq[0], "an empty sequence begins after a line break (%d, not %d)", (int)seq[0],
           n2 == 1 ? (int)ids2[0] : -1);
    req_begin(&r, "models.predict");
    nmzp_mw_kstr(&r.w, "name", nm("steps"));
    nmzp_mw_kstr(&r.w, "text", "");
    nmzp_mw_kint(&r.w, "top", 5);
    EXPECT(call(&r, &rp) == 0, "models.predict of an empty text: %s", nmzp_error_message(&rp.e));
    m2 = step_read(&rp, ids2, &n2, next2, p2, STEP_MAX);
    reply_free(&rp);
    EXPECT(m2 == 5 && n2 == 1 && ids2[0] == seq[0], "an empty text begins where an empty sequence does (%d units, %lld ids)",
           m2, n2);
    req_begin(&r, "models.predict");
    nmzp_mw_kstr(&r.w, "name", nm("steps"));
    nmzp_mw_key(&r.w, "ids");
    nmzp_mw_bin(&r.w, "abcdef", 6);
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument"), "ids of 6 bytes: %s", WHY);
    reply_free(&rp);
    seq[1] = 2;
    predict_ids_req(&r, nm("steps"), seq, 3, 5);
    nmzp_mw_kstr(&r.w, "text", "Hi");
    call(&r, &rp);
    EXPECT(is_error(&rp, "bad_request"), "both text and ids: %s", WHY);
    reply_free(&rp);
    predict_ids_req(&r, nm("xor"), seq, 3, 5);
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument"), "ids for a model that reads no text: %s", WHY);
    reply_free(&rp);
}

/* (round 6c, capability explore) the network explorer: models.stages, models.stage_weights (slices equal to the
 * parts of the whole, at the edges), models.stage_values (Z = W·(the source's A) + b for a dense stage, the same from
 * a text and its ids, the window, a non-text model's input), the refusals; a server without the capability answers
 * the three operations unknown_operation */
static const char *const k_explore_ops[3] = {"models.stages", "models.stage_weights", "models.stage_values"};

/* the stage called `name` in a models.stages answer, its number (or -1) */
static int stage_named(const nmzp_val *stages, const char *name, const nmzp_val **out) {
    size_t i;
    for (i = 0; stages && i < stages->n; i++) {
        const char *s = nmzp_get_str(stages->items[i], "name");
        if (s && !strcmp(s, name)) {
            if (out) *out = stages->items[i];
            return (int)i;
        }
    }
    return -1;
}

static void weights_req(req *r, const char *model, long long stage, long long from, long long count, long long in_from,
                        long long in_count) {
    req_begin(r, "models.stage_weights");
    nmzp_mw_kstr(&r->w, "name", model);
    nmzp_mw_kint(&r->w, "stage", stage);
    nmzp_mw_kint(&r->w, "from", from);
    nmzp_mw_kint(&r->w, "count", count);
    if (in_from >= 0) nmzp_mw_kint(&r->w, "in_from", in_from);
    if (in_count >= 0) nmzp_mw_kint(&r->w, "in_count", in_count);
}

/* a weights answer's floats into w (n of them) and b (nb), 1 when both are those sizes */
static int weights_read(const reply *rp, float *w, size_t n, float *b, size_t nb) {
    size_t lw = 0, lb = 0;
    const unsigned char *pw = rp->v ? nmzp_bin(nmzp_get(rp->v, "weights"), &lw) : NULL,
                        *pb = rp->v ? nmzp_bin(nmzp_get(rp->v, "bias"), &lb) : NULL;
    if (lw != 4 * n || lb != 4 * nb || (n && !pw) || (nb && !pb)) return failf("weights of %zu bytes (%zu), bias of %zu (%zu)", lw, 4 * n, lb, 4 * nb);
    if (n) nmzp_f32_read(pw, n, w);
    if (nb) nmzp_f32_read(pb, nb, b);
    return 1;
}

static void values_begin(req *r, const char *model, long long pos) {
    req_begin(r, "models.stage_values");
    nmzp_mw_kstr(&r->w, "name", model);
    nmzp_mw_kint(&r->w, "pos", pos);
}

static void values_asks(req *r, int n, const long long *stage, const long long *from, const long long *count) {
    int k;
    nmzp_mw_key(&r->w, "asks");
    nmzp_mw_arr(&r->w);
    for (k = 0; k < n; k++) {
        nmzp_mw_map(&r->w);
        nmzp_mw_kint(&r->w, "stage", stage[k]);
        nmzp_mw_kint(&r->w, "from", from[k]);
        nmzp_mw_kint(&r->w, "count", count[k]);
        nmzp_mw_end_map(&r->w);
    }
    nmzp_mw_end_arr(&r->w);
}

/* ask k's item ("input", "z", "a") of a values answer into out (n floats), 1 when it is there and that size */
static int value_read(const reply *rp, int k, const char *item, float *out, size_t n) {
    const nmzp_val *vs = rp->v ? nmzp_get(rp->v, "values") : NULL, *v = vs ? nmzp_at(vs, (size_t)k) : NULL;
    size_t l = 0;
    const unsigned char *b = v ? nmzp_bin(nmzp_get(v, item), &l) : NULL;
    if (!b || l != 4 * n) return failf("ask %d's %s: %zu bytes, not %zu", k, item, l, 4 * n);
    nmzp_f32_read(b, n, out);
    return 1;
}

static void t_explore(void) {
    req r;
    reply rp;
    const nmzp_val *stages, *st;
    long long units = 0, inputs = 0, n = 0, v = 0;
    int hid, ln2, ctx, emb, k, j, i, ok;
    float W[32 * 8], B[32], w[8], b[8], x[8], z[32], in[32], a[32];
    if (!has_cap("explore")) { /* an older server: the three operations are unknown to it */
        for (k = 0; k < 3; k++) {
            req_begin(&r, k_explore_ops[k]);
            nmzp_mw_kstr(&r.w, "name", nm("xor"));
            call(&r, &rp);
            EXPECT(is_error(&rp, "unknown_operation"), "%s on a server without explore: %s", k_explore_ops[k], WHY);
            reply_free(&rp);
        }
        return;
    }
    make_text_model(nm("explore"), "8:heads=2"); /* characters (96), a context of 32, one block of width 8 */
    if (g_why) return;
    EXPECT(simple("models.stages", "name", nm("explore"), &rp) == 0, "models.stages: %s", nmzp_error_message(&rp.e));
    stages = rp.v ? nmzp_get(rp.v, "stages") : NULL;
    EXPECT(stages && stages->type == NMZP_ARRAY && stages->n >= 14, "models.stages: %zu stages", stages ? stages->n : 0);
    for (i = 0, ok = 1; stages && i < (int)stages->n; i++) {
        const nmzp_val *s = stages->items[i];
        long long src = -2, kern = -1, lay = -1;
        int bias = -1, vals = -1;
        const char *links = nmzp_get_str(s, "links"), *name = nmzp_get_str(s, "name");
        ok &= name && name[0] && stage_named(stages, name, NULL) == i && links && nmzp_get_int(s, "layer", &lay) &&
              lay >= 0 && nmzp_get_int(s, "source", &src) && src >= -1 && src < i && nmzp_get_int(s, "units", &units) &&
              units > 0 && nmzp_get_int(s, "inputs", &inputs) && inputs > 0 && nmzp_get_int(s, "kernel", &kern) &&
              (kern == 0) == !strcmp(links, "none") && nmzp_get_bool(s, "bias", &bias) && nmzp_get_bool(s, "values", &vals);
    }
    EXPECT(ok, "a stage without its name (unique), layer, source (an earlier stage, or -1), units, inputs, links, kernel, "
               "bias and values");
    hid = stage_named(stages, "block 1 \xC2\xB7 ffn hidden", &st);
    EXPECT(hid > 0 && nmzp_get_int(st, "units", &units) && units == 32 && nmzp_get_int(st, "inputs", &inputs) && inputs == 8 &&
               !strcmp(nmzp_get_str(st, "links"), "dense") && nmzp_get_str(st, "activation") &&
               !strcmp(nmzp_get_str(st, "activation"), "gelu"),
           "no stage 'block 1 · ffn hidden' of 32 units reading 8, dense, gelu");
    ln2 = stage_named(stages, "block 1 \xC2\xB7 ln2", &st);
    EXPECT(ln2 > 0 && !strcmp(nmzp_get_str(st, "links"), "one_to_one") && hid > 0 &&
               nmzp_get_int(stages->items[hid], "source", &v) && v == ln2,
           "ffn hidden does not read ln2, a one_to_one stage");
    ctx = stage_named(stages, "block 1 \xC2\xB7 attention context", &st);
    EXPECT(ctx > 0 && !strcmp(nmzp_get_str(st, "links"), "none"), "no stage 'block 1 · attention context' without weights");
    emb = stage_named(stages, "layer 1 \xC2\xB7 embedding", &st);
    EXPECT(emb == 0 && !strcmp(nmzp_get_str(st, "links"), "table") && nmzp_get_int(st, "inputs", &v) && v == 96 &&
               nmzp_get_int(st, "source", &v) && v == -1,
           "the first stage is not the embedding, a table of 96 read from the input");
    EXPECT(nmzp_get_str(rp.v, "revision") && nmzp_get_str(rp.v, "revision")[0], "models.stages without a revision");
    reply_free(&rp);
    if (g_why || hid < 0 || ln2 < 0 || ctx < 0) return;

    weights_req(&r, nm("explore"), hid, 0, 32, -1, -1); /* the whole stage: every source unit by default */
    EXPECT(call(&r, &rp) == 0, "models.stage_weights: %s", nmzp_error_message(&rp.e));
    EXPECT(weights_read(&rp, W, 32 * 8, B, 32) && nmzp_get_int(rp.v, "in_count", &v) && v == 8 && nmzp_get_int(rp.v, "kernel", &v) &&
               v == 1,
           "the whole of ffn hidden: %s", WHY);
    reply_free(&rp);
    weights_req(&r, nm("explore"), hid, 29, 3, 7, 1); /* the last units and the last source unit */
    EXPECT(call(&r, &rp) == 0, "models.stage_weights of a corner: %s", nmzp_error_message(&rp.e));
    EXPECT(weights_read(&rp, w, 3, b, 3) && w[0] == W[29 * 8 + 7] && w[1] == W[30 * 8 + 7] && w[2] == W[31 * 8 + 7] &&
               b[0] == B[29] && b[2] == B[31],
           "a slice at the edge is not that part of the whole: %s", WHY);
    reply_free(&rp);
    weights_req(&r, nm("explore"), hid, 4, 2, 2, 3);
    EXPECT(call(&r, &rp) == 0, "models.stage_weights inside: %s", nmzp_error_message(&rp.e));
    EXPECT(weights_read(&rp, w, 6, b, 2) && w[0] == W[4 * 8 + 2] && w[2] == W[4 * 8 + 4] && w[3] == W[5 * 8 + 2] && w[5] == W[5 * 8 + 4],
           "a slice inside is not that part of the whole: %s", WHY);
    reply_free(&rp);
    weights_req(&r, nm("explore"), hid, 32, 0, 8, 0); /* empty */
    EXPECT(call(&r, &rp) == 0 && weights_read(&rp, w, 0, b, 0), "an empty slice at the end: %s %s", nmzp_error_message(&rp.e), WHY);
    reply_free(&rp);
    weights_req(&r, nm("explore"), ln2, 2, 3, -1, -1); /* one to one: its gains */
    EXPECT(call(&r, &rp) == 0 && weights_read(&rp, w, 3, b, 3), "ln2's gains: %s %s", nmzp_error_message(&rp.e), WHY);
    reply_free(&rp);
    weights_req(&r, nm("explore"), ctx, 0, 4, -1, -1); /* no weights: none travel, the biases are zeros */
    EXPECT(call(&r, &rp) == 0 && weights_read(&rp, w, 0, b, 4) && b[0] == 0 && b[3] == 0, "the context's slice: %s %s",
           nmzp_error_message(&rp.e), WHY);
    reply_free(&rp);
    weights_req(&r, nm("explore"), 0, 0, 8, 72, 1); /* the embedding: a character's row */
    EXPECT(call(&r, &rp) == 0 && weights_read(&rp, w, 8, b, 8), "the embedding's row of 'h': %s %s", nmzp_error_message(&rp.e), WHY);
    reply_free(&rp);
    { /* refusals */
        static const long long bad[6][5] = {{9999, 0, 1, 0, 1}, {-1, 0, 1, 0, 1}, {0, 7, 2, 0, 1}, {0, -1, 1, 0, 1}, {0, 0, 1, 96, 1}, {0, 0, 1, 90, 7}};
        for (k = 0; k < 6; k++) {
            weights_req(&r, nm("explore"), k == 0 || k == 1 ? bad[k][0] : 0, bad[k][1], bad[k][2], bad[k][3], bad[k][4]);
            call(&r, &rp);
            EXPECT(is_error(&rp, "invalid_argument"), "stage_weights %lld %lld %lld %lld %lld: %s", bad[k][0], bad[k][1],
                   bad[k][2], bad[k][3], bad[k][4], WHY);
            reply_free(&rp);
        }
        weights_req(&r, nm("explore"), ln2, 2, 3, 0, 3); /* one to one: no other source range */
        call(&r, &rp);
        EXPECT(is_error(&rp, "invalid_argument"), "ln2 with another source range: %s", WHY);
        reply_free(&rp);
        weights_req(&r, nm("no-such-model"), 0, 0, 1, 0, 1);
        call(&r, &rp);
        EXPECT(is_error(&rp, "not_found"), "stage_weights of no model: %s", WHY);
        reply_free(&rp);
    }

    { /* values: ffn hidden's Z = W · (ln2's A) + b, Input = Z - b, A = gelu(Z) */
        long long sa[2], fa[2] = {0, 0}, ca[2] = {8, 32}, pos = -2;
        const nmzp_val *lb;
        float z2[32];
        int32_t hello[5] = {0, 0, 0, 0, 0};
        char rev[128] = "";
        sa[0] = ln2;
        sa[1] = hid;
        values_begin(&r, nm("explore"), -1);
        nmzp_mw_kstr(&r.w, "text", "Hello");
        values_asks(&r, 2, sa, fa, ca);
        EXPECT(call(&r, &rp) == 0, "models.stage_values: %s", nmzp_error_message(&rp.e));
        lb = rp.v ? nmzp_get(rp.v, "labels") : NULL;
        {
            size_t nb = 0;
            const unsigned char *bi = nmzp_bin(rp.v ? nmzp_get(rp.v, "ids") : NULL, &nb);
            n = (long long)nb / 4;
            if (bi && n == 5) nmzp_i32_read(bi, 5, hello);
        }
        EXPECT(rp.v && nmzp_get_int(rp.v, "pos", &pos) && pos == 4 && n == 5 && lb && lb->n == 5 && nmzp_get_str(rp.v, "device") &&
                   nmzp_get_str(rp.v, "revision"),
               "the values of \"Hello\" at -1: pos %lld (4), %lld ids (5), labels, device, revision", pos, n);
        if (rp.v && nmzp_get_str(rp.v, "revision")) snprintf(rev, sizeof rev, "%s", nmzp_get_str(rp.v, "revision"));
        EXPECT(value_read(&rp, 0, "a", x, 8) && value_read(&rp, 1, "input", in, 32) && value_read(&rp, 1, "z", z, 32) &&
                   value_read(&rp, 1, "a", a, 32),
               "the values' items: %s", WHY);
        for (j = 0, ok = 1; j < 32; j++) {
            double s = B[j], g;
            for (i = 0; i < 8; i++) s += (double)W[j * 8 + i] * x[i];
            g = 0.5 * z[j] * (1.0 + erf(z[j] / sqrt(2.0)));
            ok &= fabs(s - z[j]) < 1e-4 * (1 + fabs(s)) && fabs((double)in[j] - (z[j] - B[j])) < 1e-4 && fabs(g - a[j]) < 1e-4;
        }
        EXPECT(ok, "ffn hidden's Z is not W · (ln2's A) + b, its Input Z - b or its A gelu(Z)");
        reply_free(&rp);
        EXPECT(simple("models.stages", "name", nm("explore"), &rp) == 0 && nmzp_get_str(rp.v, "revision") &&
                   !strcmp(nmzp_get_str(rp.v, "revision"), rev),
               "models.stages and models.stage_values of the same model give other revisions");
        reply_free(&rp);
        { /* the same from its ids (the answer's) */
            values_begin(&r, nm("explore"), 4);
            nmzp_mw_key(&r.w, "ids");
            nmzp_mw_i32(&r.w, hello, 5);
            values_asks(&r, 2, sa, fa, ca);
            EXPECT(call(&r, &rp) == 0, "models.stage_values of ids: %s", nmzp_error_message(&rp.e));
            EXPECT(value_read(&rp, 1, "z", z2, 32) && !memcmp(z, z2, sizeof z), "a text and its ids give other values");
            reply_free(&rp);
        }
    }
    { /* a slice of units, the window and the refusals */
        int32_t ids[40];
        long long s1 = hid, f1 = 30, c1 = 2;
        for (k = 0; k < 40; k++) ids[k] = (int32_t)(1 + (k * 7) % 95);
        values_begin(&r, nm("explore"), 39);
        nmzp_mw_key(&r.w, "ids");
        nmzp_mw_i32(&r.w, ids, 40);
        values_asks(&r, 1, &s1, &f1, &c1);
        EXPECT(call(&r, &rp) == 0 && value_read(&rp, 0, "a", a, 2), "the values at the end of 40 ids: %s %s",
               nmzp_error_message(&rp.e), WHY);
        reply_free(&rp);
        values_begin(&r, nm("explore"), 3); /* before the window of 32 */
        nmzp_mw_key(&r.w, "ids");
        nmzp_mw_i32(&r.w, ids, 40);
        values_asks(&r, 1, &s1, &f1, &c1);
        call(&r, &rp);
        EXPECT(is_error(&rp, "invalid_argument"), "a position before the window: %s", WHY);
        reply_free(&rp);
        values_begin(&r, nm("explore"), 5); /* past the text */
        nmzp_mw_kstr(&r.w, "text", "Hello");
        values_asks(&r, 1, &s1, &f1, &c1);
        call(&r, &rp);
        EXPECT(is_error(&rp, "invalid_argument"), "a position past the text: %s", WHY);
        reply_free(&rp);
        c1 = 3; /* past the stage's units */
        values_begin(&r, nm("explore"), 0);
        nmzp_mw_kstr(&r.w, "text", "Hello");
        values_asks(&r, 1, &s1, &f1, &c1);
        call(&r, &rp);
        EXPECT(is_error(&rp, "invalid_argument"), "units past the stage: %s", WHY);
        reply_free(&rp);
        values_begin(&r, nm("explore"), 0); /* no asks */
        nmzp_mw_kstr(&r.w, "text", "Hello");
        call(&r, &rp);
        EXPECT(is_error(&rp, "invalid_argument"), "no asks: %s", WHY);
        reply_free(&rp);
        c1 = 2;
        values_begin(&r, nm("explore"), 0); /* both */
        nmzp_mw_kstr(&r.w, "text", "Hello");
        nmzp_mw_key(&r.w, "ids");
        nmzp_mw_i32(&r.w, ids, 3);
        values_asks(&r, 1, &s1, &f1, &c1);
        call(&r, &rp);
        EXPECT(is_error(&rp, "bad_request"), "both text and ids: %s", WHY);
        reply_free(&rp);
        ids[1] = 96;
        values_begin(&r, nm("explore"), 0);
        nmzp_mw_key(&r.w, "ids");
        nmzp_mw_i32(&r.w, ids, 3);
        values_asks(&r, 1, &s1, &f1, &c1);
        call(&r, &rp);
        EXPECT(is_error(&rp, "invalid_argument"), "an id outside the vocabulary: %s", WHY);
        reply_free(&rp);
    }
    { /* a model that reads numbers: its first stage's Z = W·x + b */
        static const float xin[2] = {1.0f, 0.0f};
        long long s0 = 0, f0 = 0, c0 = 0;
        EXPECT(simple("models.stages", "name", nm("xor"), &rp) == 0, "models.stages of xor: %s", nmzp_error_message(&rp.e));
        stages = rp.v ? nmzp_get(rp.v, "stages") : NULL;
        st = stages ? nmzp_at(stages, 0) : NULL;
        EXPECT(st && nmzp_get_int(st, "units", &c0) && c0 == 4 && nmzp_get_int(st, "inputs", &v) && v == 2 &&
                   !strcmp(nmzp_get_str(st, "links"), "dense"),
               "xor's first stage: 4 units reading 2, dense");
        reply_free(&rp);
        if (c0 == 4) {
            weights_req(&r, nm("xor"), 0, 0, 4, -1, -1);
            EXPECT(call(&r, &rp) == 0 && weights_read(&rp, W, 8, B, 4), "xor's weights: %s %s", nmzp_error_message(&rp.e), WHY);
            reply_free(&rp);
            values_begin(&r, nm("xor"), 0);
            nmzp_mw_key(&r.w, "inputs");
            nmzp_mw_f32(&r.w, xin, 2);
            values_asks(&r, 1, &s0, &f0, &c0);
            EXPECT(call(&r, &rp) == 0 && value_read(&rp, 0, "z", z, 4), "xor's values: %s %s", nmzp_error_message(&rp.e), WHY);
            for (j = 0, ok = 1; j < 4; j++) ok &= fabs((double)z[j] - (W[j * 2] * 1.0 + B[j])) < 1e-5;
            EXPECT(ok, "xor's first Z is not W·x + b");
            reply_free(&rp);
            values_begin(&r, nm("explore"), 0); /* inputs to a text model */
            nmzp_mw_key(&r.w, "inputs");
            nmzp_mw_f32(&r.w, xin, 2);
            values_asks(&r, 1, &s0, &f0, &c0);
            call(&r, &rp);
            EXPECT(is_error(&rp, "bad_request"), "inputs to a text model: %s", WHY);
            reply_free(&rp);
        }
    }
    simple("models.delete", "name", nm("explore"), &rp);
    reply_free(&rp);
}

static void t_inspect(void) {
    req r;
    reply rp;
    const nmzp_val *ls, *l0, *h;
    long long n = -1, steps = -1, units = -1, k, total;
    char jid[32], state[32];
    if (!nmzp_client_has(&g_c, "model-inspect")) return;
    make_text_model(nm("gates"), "8:lstm");
    req_begin(&r, "models.gates");
    nmzp_mw_kstr(&r.w, "name", nm("gates"));
    nmzp_mw_kstr(&r.w, "text", "Hello world\r\nagain");
    EXPECT(call(&r, &rp) == 0, "models.gates over a text: %s", nmzp_error_message(&rp.e));
    ls = rp.v ? nmzp_get(rp.v, "layers") : NULL;
    l0 = ls && ls->n == 1 ? ls->items[0] : NULL;
    h = l0 ? nmzp_get(l0, "hist") : NULL;
    EXPECT(rp.v && nmzp_get_int(rp.v, "characters", &n) && n == 17 && nmzp_is_nil(nmzp_get(rp.v, "dataset")) && l0 &&
               nmzp_get_int(l0, "steps", &steps) && steps == 17 && nmzp_get_int(l0, "units", &units) && units == 8 &&
               nmzp_get(l0, "sums") && nmzp_get(l0, "sums")->n == 32 && h && h->n == 4,
           "models.gates: 17 characters (CRLF read as LF), one lstm layer of 8 units, its sums and bins");
    for (k = 0, total = 0; h && k < 4; k++) { /* the i f o gates' values, each in one bin */
        size_t b;
        for (b = 0; k != 2 && b < h->items[k]->n; b++) {
            long long v = 0;
            nmzp_int(h->items[k]->items[b], &v);
            total += v;
        }
    }
    EXPECT(total == 3 * steps * units, "models.gates: the bins hold every gate value once (%lld)", total);
    reply_free(&rp);
    req_begin(&r, "models.gates");
    nmzp_mw_kstr(&r.w, "name", nm("gates"));
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument") && strstr(nmzp_error_message(&rp.e), "training data"),
           "models.gates of an untrained model without a text: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "models.gates");
    nmzp_mw_kstr(&r.w, "name", nm("gates"));
    nmzp_mw_kstr(&r.w, "text", "Hello \x7f");
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument") && strstr(nmzp_error_message(&rp.e), "U+007F"), "a character outside the vocabulary: %s",
           WHY);
    reply_free(&rp);
    /* trained one epoch on the names: their first characters without a text */
    EXPECT(submit(nm("gates"), nm("names"), g_allow_server ? "server" : "client", 1, 0, jid, sizeof jid, &rp) == 0,
           "jobs.train (a text model): %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    wait_state(jid, "succeeded", 120, state, sizeof state);
    EXPECT(!strcmp(state, "succeeded"), "the text model's job: %s", state);
    req_begin(&r, "models.gates");
    nmzp_mw_kstr(&r.w, "name", nm("gates"));
    nmzp_mw_kint(&r.w, "chars", 40);
    EXPECT(call(&r, &rp) == 0 && nmzp_get_str(rp.v, "dataset") && !strcmp(nmzp_get_str(rp.v, "dataset"), nm("names")) &&
               nmzp_get_int(rp.v, "characters", &n) && n == 40,
           "models.gates over the training data: %s", rp.status ? nmzp_error_message(&rp.e) : "not the names' 40 characters");
    reply_free(&rp);
    make_text_model(nm("attn"), "8:heads=2");
    req_begin(&r, "models.attention");
    nmzp_mw_kstr(&r.w, "name", nm("attn"));
    nmzp_mw_kstr(&r.w, "text", "the cat sat on the mat");
    nmzp_mw_kint(&r.w, "head", 2);
    EXPECT(call(&r, &rp) == 0, "models.attention over a text: %s", nmzp_error_message(&rp.e));
    ls = rp.v ? nmzp_get(rp.v, "layers") : NULL;
    l0 = ls && ls->n == 1 ? ls->items[0] : NULL;
    {
        size_t wn = 0;
        long long heads = -1, window = -1, q = -1;
        const void *wb = nmzp_bin(nmzp_get(rp.v, "weights"), &wn);
        EXPECT(rp.v && nmzp_get_int(rp.v, "heads", &heads) && heads == 2 && nmzp_get_int(rp.v, "window", &window) &&
                   window == 32 && nmzp_get(rp.v, "ids") && nmzp_get(rp.v, "ids")->n == 22 && wb && wn == 22 * 22 * 4 && l0 &&
                   nmzp_get_int(l0, "queries", &q) && q == 20 && nmzp_get(l0, "mass")->n == 18 &&
                   nmzp_get(l0, "entropy")->n == 2,
               "models.attention: 2 heads, the first window's ids and one head's weights (22 x 22), 20 queries");
    }
    reply_free(&rp);
    req_begin(&r, "models.attention");
    nmzp_mw_kstr(&r.w, "name", nm("attn"));
    nmzp_mw_kstr(&r.w, "text", "the cat");
    nmzp_mw_kint(&r.w, "layer", 2);
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument") && strstr(nmzp_error_message(&rp.e), "fewer attention layers"),
           "models.attention layer 2 of a one-block model: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "models.gates");
    nmzp_mw_kstr(&r.w, "name", nm("attn"));
    nmzp_mw_kstr(&r.w, "text", "the cat");
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument") && strstr(nmzp_error_message(&rp.e), "no gated layer"), "models.gates without lstm: %s",
           WHY);
    reply_free(&rp);
    simple("models.delete", "name", nm("gates"), &rp);
    reply_free(&rp);
    simple("models.delete", "name", nm("attn"), &rp);
    reply_free(&rp);
}

/* trace-views: the program's views of a trace and a step made by the server from the program's sample (only the
 * lines come back), and a comparison's numbers for one model */
static void tensor_arg(nmzp_mw *w, const char *k, const int *shape, int rank, const float *v, size_t n) {
    int i;
    nmzp_mw_key(w, k);
    nmzp_mw_map(w);
    nmzp_mw_key(w, "shape");
    nmzp_mw_arr(w);
    for (i = 0; i < rank; i++) nmzp_mw_int(w, shape[i]);
    nmzp_mw_end_arr(w);
    nmzp_mw_key(w, "data");
    nmzp_mw_f32(w, v, n);
    nmzp_mw_end_map(w);
}

/* the bytes of needle somewhere in p[0..n) (memmem is not everywhere) */
static int has_bytes(const char *p, size_t n, const char *needle) {
    size_t k = strlen(needle), i;
    for (i = 0; p && i + k <= n; i++)
        if (!memcmp(p + i, needle, k)) return 1;
    return 0;
}

static void t_trace_views(void) {
    static const float x[2] = {1, 0}, t[1] = {1};
    static const int xs[2] = {1, 2}, ts[2] = {1, 1};
    req r;
    reply rp;
    nmzp_val *head = NULL;
    OWN_ERROR nmzp_error e = {0};
    nmzp_buf text;
    long long size = -1;
    int st;
    if (!nmzp_client_has(&g_c, "trace-views")) return;
    req_begin(&r, "models.trace");
    nmzp_mw_kstr(&r.w, "name", nm("xor"));
    nmzp_mw_key(&r.w, "view");
    nmzp_mw_map(&r.w);
    nmzp_mw_kbool(&r.w, "ascii", 1);
    nmzp_mw_end_map(&r.w);
    tensor_arg(&r.w, "x", xs, 2, x, 2);
    tensor_arg(&r.w, "t", ts, 2, t, 1);
    nmzp_buf_init(&text);
    st = nmzp_call_download(&g_c, req_end(&r), &head, nmzp_write_to_buf, &text, &e);
    nmzp_buf_free(&r.b);
    EXPECT(st == 0, "models.trace view: %s", nmzp_error_message(&e));
    EXPECT(head && nmzp_get_str(head, "format") && !strcmp(nmzp_get_str(head, "format"), "text") &&
               nmzp_get_int(head, "size", &size) && size == (long long)text.len && nmzp_get(head, "loss"),
           "models.trace view: the head says the text, its size and the loss");
    EXPECT(text.len > 0 && has_bytes(text.data, text.len, "FORWARD PASS") && text.data[text.len - 1] == '\n' &&
               !has_bytes(text.data, text.len, "\xe2"),
           "models.trace view: the lines of the program's view (ASCII asked: no Unicode)");
    nmzp_val_free(head);
    head = NULL;
    nmzp_buf_free(&text);
    req_begin(&r, "models.trace"); /* a sample of the wrong size */
    nmzp_mw_kstr(&r.w, "name", nm("xor"));
    nmzp_mw_key(&r.w, "view");
    nmzp_mw_map(&r.w);
    nmzp_mw_end_map(&r.w);
    tensor_arg(&r.w, "x", xs, 2, x, 1);
    tensor_arg(&r.w, "t", ts, 2, t, 1);
    nmzp_buf_init(&text);
    st = nmzp_call_download(&g_c, req_end(&r), &head, nmzp_write_to_buf, &text, &e);
    nmzp_buf_free(&r.b);
    EXPECT(st == 1 && !strcmp(e.name, "bad_request"), "a view's x of the wrong size: %s", e.name);
    nmzp_val_free(head);
    head = NULL;
    nmzp_buf_free(&text);
    make_text_model(nm("surv"), "8:lstm");
    { /* a text model's target as classes: the view of the same pass as with the one-hot target */
        static const int32_t next_ids[3] = {41, 42, 43};
        static const float ids[3] = {40, 41, 42};
        static const int xs3[2] = {1, 3}, ts3[3] = {1, 3, 96}; /* make_text_model's vocabulary: 96 */
        float *onehot = calloc(3 * 96, sizeof *onehot);
        nmzp_buf text2;
        int k, ok;
        EXPECT(onehot != NULL, "out of memory");
        for (k = 0; k < 3; k++) onehot[k * 96 + next_ids[k]] = 1.0f;
        req_begin(&r, "models.trace");
        nmzp_mw_kstr(&r.w, "name", nm("surv"));
        nmzp_mw_key(&r.w, "view");
        nmzp_mw_map(&r.w);
        nmzp_mw_kbool(&r.w, "ascii", 1);
        nmzp_mw_end_map(&r.w);
        tensor_arg(&r.w, "x", xs3, 2, ids, 3);
        tensor_arg(&r.w, "t", ts3, 3, onehot, 3 * 96);
        free(onehot);
        nmzp_buf_init(&text);
        st = nmzp_call_download(&g_c, req_end(&r), &head, nmzp_write_to_buf, &text, &e);
        nmzp_buf_free(&r.b);
        nmzp_val_free(head);
        head = NULL;
        req_begin(&r, "models.trace");
        nmzp_mw_kstr(&r.w, "name", nm("surv"));
        nmzp_mw_key(&r.w, "view");
        nmzp_mw_map(&r.w);
        nmzp_mw_kbool(&r.w, "ascii", 1);
        nmzp_mw_end_map(&r.w);
        tensor_arg(&r.w, "x", xs3, 2, ids, 3);
        nmzp_mw_key(&r.w, "t");
        nmzp_mw_map(&r.w);
        nmzp_mw_key(&r.w, "shape");
        nmzp_mw_arr(&r.w);
        nmzp_mw_int(&r.w, 1);
        nmzp_mw_int(&r.w, 3);
        nmzp_mw_end_arr(&r.w);
        nmzp_mw_key(&r.w, "ids");
        nmzp_mw_i32(&r.w, next_ids, 3);
        nmzp_mw_end_map(&r.w);
        nmzp_buf_init(&text2);
        ok = st == 0 && nmzp_call_download(&g_c, req_end(&r), &head, nmzp_write_to_buf, &text2, &e) == 0;
        nmzp_buf_free(&r.b);
        nmzp_val_free(head);
        head = NULL;
        k = ok && text.len > 0 && text.len == text2.len && !memcmp(text.data, text2.data, text.len);
        nmzp_buf_free(&text);
        nmzp_buf_free(&text2);
        EXPECT(ok, "models.trace view of a text model: %s", nmzp_error_message(&e));
        EXPECT(k, "models.trace view: a target as classes gives another view than the same target one-hot");
    }
    req_begin(&r, "models.survival");
    nmzp_mw_kstr(&r.w, "name", nm("surv"));
    {
        static const int32_t ids[4] = {40, 41, 42, 43};
        nmzp_mw_key(&r.w, "ids");
        nmzp_mw_i32(&r.w, ids, 4);
    }
    {
        long long steps = -1;
        size_t hn = 0, cn = 0;
        EXPECT(call(&r, &rp) == 0, "models.survival: %s", nmzp_error_message(&rp.e));
        EXPECT(rp.v && nmzp_get_str(rp.v, "kind") && !strcmp(nmzp_get_str(rp.v, "kind"), "lstm") &&
                   nmzp_get_int(rp.v, "steps", &steps) && steps == 3 && nmzp_bin(nmzp_get(rp.v, "h"), &hn) &&
                   hn == 3 * 8 && nmzp_get(rp.v, "loss") && nmzp_bin(nmzp_get(rp.v, "c"), &cn) && cn == 3 * 8,
               "models.survival: an lstm's numbers over 3 steps (h and c: bin (f64) of 3)");
        reply_free(&rp);
    }
    simple("models.delete", "name", nm("surv"), &rp);
    reply_free(&rp);
}

/* §4.5 (capability wide-sizes): the server reads sizes of data past 2^31-1 whole, says so in the greeting and in
 * server.capabilities, and serves a client that says it reads them (HELLO's wide_sizes) and one that does not. A
 * shape past 2^31 and past 2^32 is refused as the shape it is: a server that cut it to 32 bits would read [1, 2] and
 * answer. */
static void t_wide_sizes(void) {
    static const float x[2] = {1, 0}, t[1] = {1};
    static const long long dims[2] = {2147483650LL, 4294967298LL}; /* 2^31 + 2 and 2^32 + 2 (2 when cut to 32 bits) */
    static const int ts[2] = {1, 1};
    nmzp_client c;
    req r;
    reply rp;
    const nmzp_val *caps;
    size_t i;
    int listed = 0, k;
    if (!nmzp_client_has(&g_c, "wide-sizes")) {
        skip();
        return;
    }
    EXPECT(g_c.wide_sizes, "the greeting names wide-sizes, but the client did not see it");
    EXPECT(simple("server.capabilities", NULL, NULL, &rp) == 0, "server.capabilities: %s", nmzp_error_message(&rp.e));
    caps = nmzp_get(rp.v, "capabilities");
    for (i = 0; caps && i < caps->n; i++)
        if (nmzp_str(caps->items[i]) && !strcmp(nmzp_str(caps->items[i]), "wide-sizes")) listed = 1;
    reply_free(&rp);
    EXPECT(listed, "server.capabilities does not list wide-sizes, which the greeting names");
    for (k = 0; k < 2; k++) { /* HELLO without wide_sizes (an older client), then with it */
        nmzp_client_init(&c, g_host, g_port, g_token);
        nmzp_client_program(&c, "nmz-conformance", NULL);
        c.allow_no_auth = 1;
        c.wide_sizes_in = k;
        if (nmzp_client_connect(&c, NULL)) {
            failf("a HELLO %s wide_sizes: connect: %s", k ? "with" : "without", c.err);
            nmzp_client_free(&c);
            return;
        }
        req_begin(&r, "health");
        call_on(&c, &r, &rp);
        nmzp_client_free(&c);
        EXPECT(rp.status == 0, "health after a HELLO %s wide_sizes: %s", k ? "with" : "without",
               nmzp_error_message(&rp.e));
        reply_free(&rp);
    }
    if (!nmzp_client_has(&g_c, "trace-views")) return;
    for (k = 0; k < 2; k++) {
        nmzp_val *head = NULL;
        OWN_ERROR nmzp_error e = {0};
        nmzp_buf text;
        int st;
        req_begin(&r, "models.trace");
        nmzp_mw_kstr(&r.w, "name", nm("xor"));
        nmzp_mw_key(&r.w, "view");
        nmzp_mw_map(&r.w);
        nmzp_mw_end_map(&r.w);
        nmzp_mw_key(&r.w, "x");
        nmzp_mw_map(&r.w);
        nmzp_mw_key(&r.w, "shape");
        nmzp_mw_arr(&r.w);
        nmzp_mw_int(&r.w, 1);
        nmzp_mw_int(&r.w, dims[k]);
        nmzp_mw_end_arr(&r.w);
        nmzp_mw_key(&r.w, "data");
        nmzp_mw_f32(&r.w, x, 2);
        nmzp_mw_end_map(&r.w);
        tensor_arg(&r.w, "t", ts, 2, t, 1);
        nmzp_buf_init(&text);
        st = nmzp_call_download(&g_c, req_end(&r), &head, nmzp_write_to_buf, &text, &e);
        nmzp_buf_free(&r.b);
        nmzp_val_free(head);
        nmzp_buf_free(&text);
        EXPECT(st == 1 && e.code >= 200 && e.code < 600,
               "x of shape [1, %lld] with 2 values: %s (a shape cut to 32 bits is [1, 2])", dims[k],
               st == 0 ? "answered" : nmzp_error_message(&e));
    }
    EXPECT(alive(), "the server does not answer after shapes past 2^31");
}

/* xor's predictions of k samples (the four inputs in turn), checked: 1 = right */
static int xor_right(const reply *rp, int k) {
    size_t n = 0;
    const unsigned char *out = nmzp_bin(nmzp_get(rp->v, "outputs"), &n);
    float *y;
    int i, ok;
    if (!out || n != (size_t)k * 4 || !(y = malloc(n))) return 0;
    nmzp_f32_read(out, (size_t)k, y);
    for (i = 0, ok = 1; i < k; i++) ok &= (y[i] > 0.5f) == (i % 4 == 1 || i % 4 == 2);
    free(y);
    return ok;
}

static void xor_request(req *r, int k, size_t padding) {
    float *in = malloc((size_t)k * 2 * sizeof *in);
    unsigned char *pad = calloc(padding ? padding : 1, 1);
    int i;
    req_begin(r, "models.predict");
    nmzp_mw_kstr(&r->w, "name", nm("xor"));
    for (i = 0; in && i < k; i++) {
        in[2 * i] = (float)((i % 4) / 2);
        in[2 * i + 1] = (float)(i % 2);
    }
    nmzp_mw_key(&r->w, "inputs");
    if (in) nmzp_mw_f32(&r->w, in, (size_t)k * 2);
    else nmzp_mw_nil(&r->w);
    if (padding) { /* an argument the operation ignores (§7.1): the request's size */
        nmzp_mw_key(&r->w, "padding");
        if (pad) nmzp_mw_bin(&r->w, pad, padding);
        else nmzp_mw_nil(&r->w);
    }
    free(in);
    free(pad);
}

/* messages larger than a frame (§8.3, capability large-messages): a request past the server's max_frame travels as a
 * stream of its map and is answered as one in a frame is; an answer past the client's frame comes as a stream to a
 * client that takes one, and is payload_too_large to one that does not; a stream whose map names another operation
 * than its head is bad_request, one over max_message payload_too_large before its bytes */
static void t_large_messages(void) {
    nmzp_client c;
    req r;
    reply rp;
    if (!nmzp_client_has(&g_c, "large-messages")) return;
    EXPECT(g_c.max_message > g_c.max_frame && g_c.max_message_out > g_c.max_frame_out,
           "WELCOME gives no max_message above max_frame, or no max_message_out to a client that gave max_message");
    xor_request(&r, 4, (size_t)g_max_frame + 1000);
    EXPECT(r.b.len > (size_t)g_max_frame, "the request is not larger than the greeting's max_frame");
    EXPECT(call(&r, &rp) == 0, "models.predict sent as a stream: %s", nmzp_error_message(&rp.e));
    EXPECT(xor_right(&rp, 4), "models.predict sent as a stream: not XOR's answers");
    reply_free(&rp);
    /* an answer larger than the client's frames: 20000 samples' outputs and predictions to a 64 KiB frame */
    nmzp_client_init(&c, g_host, g_port, g_token);
    nmzp_client_program(&c, "nmz-conformance", NULL);
    c.allow_no_auth = 1;
    c.max_frame_in = 65536;
    EXPECT(nmzp_client_connect(&c, NULL) == 0, "connect: %s", c.err);
    EXPECT(c.max_frame_out == 65536 && c.max_message_out > 65536,
           "a client's max_frame 65536: max_frame_out %lu, max_message_out %llu", (unsigned long)c.max_frame_out,
           (unsigned long long)c.max_message_out);
    xor_request(&r, 20000, 0);
    call_on(&c, &r, &rp);
    nmzp_client_free(&c);
    EXPECT(rp.status == 0, "models.predict answered as a stream: %s", nmzp_error_message(&rp.e));
    EXPECT(xor_right(&rp, 20000), "models.predict answered as a stream: not XOR's answers");
    reply_free(&rp);
    nmzp_client_init(&c, g_host, g_port, g_token); /* the same to a client that takes no answer as a stream */
    nmzp_client_program(&c, "nmz-conformance", NULL);
    c.allow_no_auth = 1;
    c.max_frame_in = 65536;
    c.max_message_in = 0;
    c.split_in = 0; /* (round 6a: one that splits takes it whatever max_message says: t_split_messages) */
    EXPECT(nmzp_client_connect(&c, NULL) == 0, "connect: %s", c.err);
    xor_request(&r, 20000, 0);
    call_on(&c, &r, &rp);
    nmzp_client_free(&c);
    EXPECT(rp.status == 1 && is_error(&rp, "payload_too_large"),
           "an answer larger than a frame to a client without max_message: %s", rp.e.name);
    reply_free(&rp);
    { /* raw: a map that names another operation than the head; a size over max_message */
        nmzp_buf head, end;
        nmzp_mw w;
        unsigned char digest[32];
        size_t at;
        int ok;
        if (!session(&c)) return;
        xor_request(&r, 4, (size_t)g_max_frame + 1000);
        req_end(&r);
        nmzp_buf_init(&head);
        nmzp_mw_init(&w, &head);
        nmzp_mw_map(&w);
        nmzp_mw_kstr(&w, "op", "models.describe");
        nmzp_mw_kint(&w, "request_size", (long long)r.b.len);
        nmzp_mw_end_map(&w);
        nmzp_client_send(&c, NMZP_REQUEST, NMZP_MORE, 1, head.data, head.len);
        for (at = 0; at < r.b.len; at += 65536)
            nmzp_client_send(&c, NMZP_DATA, NMZP_MORE, 1, r.b.data + at, r.b.len - at < 65536 ? r.b.len - at : 65536);
        nmzp_sha256_of(r.b.data, r.b.len, digest);
        nmzp_buf_init(&end);
        nmzp_mw_init(&w, &end);
        nmzp_mw_map(&w);
        nmzp_mw_kint(&w, "size", (long long)r.b.len);
        nmzp_mw_kbin(&w, "sha256", digest, 32);
        nmzp_mw_end_map(&w);
        nmzp_client_send(&c, NMZP_END, 0, 1, end.data, end.len);
        nmzp_buf_free(&end);
        nmzp_buf_free(&r.b);
        nmzp_buf_free(&head);
        if (!expect_error_on(&c, 1, "bad_request", 0)) {
            nmzp_client_free(&c);
            EXPECT(0, "a stream whose map names another operation: %s", WHY);
        }
        nmzp_buf_init(&head);
        nmzp_mw_init(&w, &head);
        nmzp_mw_map(&w);
        nmzp_mw_kstr(&w, "op", "models.predict");
        nmzp_mw_kint(&w, "request_size", (long long)c.max_message + 1);
        nmzp_mw_end_map(&w);
        nmzp_client_send(&c, NMZP_REQUEST, NMZP_MORE, 2, head.data, head.len);
        nmzp_buf_free(&head);
        ok = expect_error_on(&c, 2, "payload_too_large", 0);
        nmzp_client_free(&c);
        EXPECT(ok, "a request over max_message: %s", WHY);
    }
}

/* (round 6a, capability split-messages) HELLO's and WELCOME's "split": a request past the server's payload limits goes
 * split and is read whole; an answer past a frame comes split to a client that takes no answer as a §8.3 stream
 * (max_message 0); without "split" the server keeps its limits (t_large_messages) */
static void t_split_messages(void) {
    nmzp_client c;
    req r;
    reply rp;
    int k;
    if (!nmzp_client_has(&g_c, "split-messages")) {
        EXPECT(g_c.split == 0, "a server without split-messages said split in its WELCOME");
        return;
    }
    EXPECT(g_c.split == 1, "a server with split-messages did not say split to a HELLO with it");
    req_begin(&r, "server.info"); /* 300000 values: more than a payload holds by default */
    nmzp_mw_key(&r.w, "pad");
    nmzp_mw_arr(&r.w);
    for (k = 0; k < 300000; k++) nmzp_mw_int(&r.w, k & 7);
    nmzp_mw_end_arr(&r.w);
    EXPECT(call(&r, &rp) == 0, "a request of 300000 values, split: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    nmzp_client_init(&c, g_host, g_port, g_token);
    nmzp_client_program(&c, "nmz-conformance", NULL);
    c.allow_no_auth = 1;
    c.max_frame_in = 65536;
    c.max_message_in = 0;
    EXPECT(nmzp_client_connect(&c, NULL) == 0, "connect: %s", c.err);
    EXPECT(c.split == 1, "no split in the WELCOME to a HELLO with it");
    xor_request(&r, 20000, 0);
    call_on(&c, &r, &rp);
    nmzp_client_free(&c);
    EXPECT(rp.status == 0, "an answer larger than a frame, split to a client of max_message 0: %s",
           nmzp_error_message(&rp.e));
    EXPECT(xor_right(&rp, 20000), "the split answer: not XOR's answers");
    reply_free(&rp);
    nmzp_client_init(&c, g_host, g_port, g_token); /* a request past the server's values, from one that does not split */
    nmzp_client_program(&c, "nmz-conformance", NULL);
    c.allow_no_auth = 1;
    c.split_in = 0;
    EXPECT(nmzp_client_connect(&c, NULL) == 0, "connect: %s", c.err);
    EXPECT(c.split == 0, "split in the WELCOME to a HELLO without it");
    req_begin(&r, "server.info");
    nmzp_mw_key(&r.w, "pad");
    nmzp_mw_arr(&r.w);
    for (k = 0; k < 300000; k++) nmzp_mw_int(&r.w, k & 7);
    nmzp_mw_end_arr(&r.w);
    call_on(&c, &r, &rp);
    nmzp_client_free(&c);
    EXPECT(rp.status == 1 && !strcmp(rp.e.name, "payload_too_large"),
           "a client that does not split sent a request past the server's values (%s)", rp.e.name);
    reply_free(&rp);
}

static void t_chat(void) {
    req r;
    reply rp;
    OWN_ERROR nmzp_error e = {0};
    nmzp_buf a1, a2;
    char sid[64] = "", prime[256];
    long long reused1 = -1, reused2 = -1;
    if (!nmzp_client_has(&g_c, "chat")) return;
    req_begin(&r, "models.create");
    nmzp_mw_kstr(&r.w, "name", nm("chat"));
    nmzp_mw_key(&r.w, "args");
    nmzp_mw_arr(&r.w);
    nmzp_mw_str(&r.w, "text");
    nmzp_mw_str(&r.w, "64");
    nmzp_mw_str(&r.w, "8:embed");
    nmzp_mw_str(&r.w, "8");
    nmzp_mw_str(&r.w, "96:out");
    nmzp_mw_str(&r.w, "--seed");
    nmzp_mw_str(&r.w, "1");
    nmzp_mw_end_arr(&r.w);
    EXPECT(call(&r, &rp) == 0, "models.create (a text model): %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    req_begin(&r, "chat.open");
    nmzp_mw_kstr(&r.w, "name", nm("chat"));
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument") && strstr(nmzp_error_message(&rp.e), "chat format"), "chat.open without a format: %s",
           WHY);
    reply_free(&rp);
    req_begin(&r, "models.set");
    nmzp_mw_kstr(&r.w, "name", nm("chat"));
    nmzp_mw_kstr(&r.w, "chat_user", "U: ");
    nmzp_mw_kstr(&r.w, "chat_agent", "A: ");
    EXPECT(call(&r, &rp) == 0 && nmzp_get_str(nmzp_get(rp.v, "chat"), "user") &&
               !strcmp(nmzp_get_str(nmzp_get(rp.v, "chat"), "user"), "U: "),
           "models.set chat_user, chat_agent: %s", rp.status ? nmzp_error_message(&rp.e) : "no chat in the reply");
    reply_free(&rp);
    req_begin(&r, "chat.open");
    nmzp_mw_kstr(&r.w, "name", nm("chat"));
    EXPECT(call(&r, &rp) == 0 && nmzp_get_str(rp.v, "session"), "chat.open: %s", nmzp_error_message(&rp.e));
    snprintf(sid, sizeof sid, "%s", nmzp_get_str(rp.v, "session") ? nmzp_get_str(rp.v, "session") : "");
    reply_free(&rp);
    nmzp_buf_init(&a1);
    nmzp_buf_init(&a2);
    EXPECT(chat_turn(sid, "U: hello\nA: ", &a1, &reused1, &e) == 0, "chat.turn: %s", nmzp_error_message(&e));
    EXPECT(reused1 == 0, "the first turn reused %lld positions (a new session has none)", reused1);
    snprintf(prime, sizeof prime, "U: hello\nA: %.*s\nU: and now?\nA: ", (int)a1.len, a1.data ? a1.data : "");
    EXPECT(chat_turn(sid, prime, &a2, &reused2, &e) == 0, "the second chat.turn: %s", nmzp_error_message(&e));
    EXPECT(reused2 >= 10, "the second turn reused %lld positions: the session's cache was not kept", reused2);
    nmzp_buf_free(&a1);
    nmzp_buf_free(&a2);
    nmzp_buf_init(&a1);
    EXPECT(chat_turn("0123456789abcdef", "U: x\nA: ", &a1, &reused1, &e) != 0 && !strcmp(e.name, "not_found"),
           "chat.turn of a session that does not exist: %s", nmzp_error_message(&e));
    nmzp_buf_free(&a1);
    req_begin(&r, "chat.close");
    nmzp_mw_kstr(&r.w, "session", sid);
    EXPECT(call(&r, &rp) == 0, "chat.close: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    nmzp_buf_init(&a1);
    EXPECT(chat_turn(sid, "U: x\nA: ", &a1, &reused1, &e) != 0 && !strcmp(e.name, "not_found"),
           "chat.turn after chat.close: %s", nmzp_error_message(&e));
    nmzp_buf_free(&a1);
    simple("models.delete", "name", nm("chat"), &rp);
    reply_free(&rp);
}

static void t_derive(void) {
    static const char k_base[] = "x,y\n1,2\n3,4\n", k_cols[] = "y,z\n5,6\n7,8\n", k_short[] = "z\n1\n";
    reply rp;
    char base_sha[65] = "", old_sha[65] = "";
    const nmzp_val *d, *a, *rr;
    long long rows = 0;
    if (!nmzp_client_has(&g_c, "datasets-derive")) return;
    EXPECT(upload_on(&g_c, "datasets.upload", nm("dbase"), "csv", k_base, strlen(k_base), NULL, 1, &rp) == 0, "upload: %s",
           nmzp_error_message(&rp.e));
    d = rp.v ? nmzp_get(rp.v, "dataset") : NULL;
    if (d && nmzp_get_str(d, "sha256")) snprintf(base_sha, sizeof base_sha, "%s", nmzp_get_str(d, "sha256"));
    reply_free(&rp);
    EXPECT(derive(nm("dnew"), nm("dbase"), k_cols, &rp) == 0, "datasets.derive: %s", nmzp_error_message(&rp.e));
    d = rp.v ? nmzp_get(rp.v, "dataset") : NULL;
    a = rp.v ? nmzp_get(rp.v, "added") : NULL;
    rr = rp.v ? nmzp_get(rp.v, "replaced") : NULL;
    EXPECT(rp.v && nmzp_get_int(rp.v, "rows", &rows) && rows == 2, "rows: 2");
    EXPECT(rr && rr->n == 1 && nmzp_str(rr->items[0]) && !strcmp(nmzp_str(rr->items[0]), "y"), "replaced: [\"y\"]");
    EXPECT(a && a->n == 1 && nmzp_str(a->items[0]) && !strcmp(nmzp_str(a->items[0]), "z"), "added: [\"z\"]");
    {
        char want[65];
        nmzp_sha256_hex("x,y,z\n1,5,6\n3,7,8\n", strlen("x,y,z\n1,5,6\n3,7,8\n"), want);
        EXPECT(d && nmzp_get_str(d, "sha256") && !strcmp(nmzp_get_str(d, "sha256"), want),
               "the new dataset is x,y,z / 1,5,6 / 3,7,8 (its own SHA-256)");
    }
    reply_free(&rp);
    EXPECT(simple("datasets.describe", "name", nm("dbase"), &rp) == 0 && rp.v && nmzp_get_str(rp.v, "sha256"),
           "the old dataset is still there: %s", nmzp_error_message(&rp.e));
    if (rp.v && nmzp_get_str(rp.v, "sha256")) snprintf(old_sha, sizeof old_sha, "%s", nmzp_get_str(rp.v, "sha256"));
    EXPECT(!strcmp(old_sha, base_sha), "the old dataset is unchanged");
    reply_free(&rp);
    derive(nm("dnew2"), nm("dbase"), k_short, &rp);
    EXPECT(is_error(&rp, "invalid_argument"), "a column file of another row count: %s", WHY);
    reply_free(&rp);
    derive(nm("dnew2"), nm("no-such-set"), k_cols, &rp);
    EXPECT(is_error(&rp, "not_found"), "from a dataset that does not exist: %s", WHY);
    reply_free(&rp);
    derive(nm("dbase"), nm("dbase"), k_cols, &rp);
    EXPECT(is_error(&rp, "invalid_argument"), "the old dataset's own name: %s", WHY);
    reply_free(&rp);
    simple("datasets.delete", "name", nm("dnew"), &rp);
    reply_free(&rp);
    simple("datasets.delete", "name", nm("dbase"), &rp);
    reply_free(&rp);
}

/* train MODEL as LABEL for one epoch and wait for it; 0 = it succeeded */
static int train_as(const char *model, const char *label) {
    req r;
    reply rp;
    char jid[32] = "", got[32] = "";
    req_begin(&r, "jobs.train");
    nmzp_mw_kstr(&r.w, "model", model);
    nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
    nmzp_mw_kstr(&r.w, "as", label);
    nmzp_mw_key(&r.w, "options");
    nmzp_mw_map(&r.w);
    nmzp_mw_kint(&r.w, "epochs", 1);
    nmzp_mw_end_map(&r.w);
    if (call(&r, &rp) == 0 && nmzp_get_str(rp.v, "id")) snprintf(jid, sizeof jid, "%s", nmzp_get_str(rp.v, "id"));
    reply_free(&rp);
    if (jid[0]) wait_state(jid, "succeeded", 120, got, sizeof got);
    return strcmp(got, "succeeded") ? -1 : 0;
}

/* the names in a models.delete reply's "deleted" */
static int deleted_has(const reply *rp, const char *name) {
    const nmzp_val *d = rp->v ? nmzp_get(rp->v, "deleted") : NULL;
    size_t i;
    for (i = 0; d && i < d->n; i++)
        if (nmzp_str(d->items[i]) && !strcmp(nmzp_str(d->items[i]), name)) return 1;
    return 0;
}

static void t_model_delete(void) {
    req r;
    reply rp;
    char model[80], v1[96], v2[96], a[32] = "", got[32] = "", *big;
    const nmzp_val *d;
    size_t n = 0;
    int i;
    if (!nmzp_client_has(&g_c, "model-delete")) return;
    snprintf(model, sizeof model, "%s", nm("del"));
    snprintf(v1, sizeof v1, "%s@v1", model);
    snprintf(v2, sizeof v2, "%s@v2", model);
    create_xor(&r, model, g_allow_server ? "server" : "client");
    EXPECT(call(&r, &rp) == 0, "models.create %s: %s", model, nmzp_error_message(&rp.e));
    reply_free(&rp);
    EXPECT(train_as(model, "v1") == 0 && train_as(model, "v2") == 0, "two versions saved (v1, v2)");
    /* a long training job on the model: nothing it uses is deleted */
    if (!(big = malloc(4000 * 4 * 6 + 1))) return;
    for (i = 0; i < 4000 * 4; i++) n += (size_t)sprintf(big + n, "%d,%d,%d\n", (i >> 1) & 1, i & 1, ((i >> 1) ^ i) & 1);
    EXPECT(upload_on(&g_c, "datasets.upload", nm("dbig"), "csv", big, n, NULL, 1, &rp) == 0, "upload %s: %s", nm("dbig"),
           nmzp_error_message(&rp.e));
    reply_free(&rp);
    free(big);
    req_begin(&r, "jobs.train");
    nmzp_mw_kstr(&r.w, "model", model);
    nmzp_mw_kstr(&r.w, "dataset", nm("dbig"));
    nmzp_mw_key(&r.w, "options");
    nmzp_mw_map(&r.w);
    nmzp_mw_kint(&r.w, "epochs", 10000);
    nmzp_mw_kfloat(&r.w, "target_loss", 0);
    nmzp_mw_end_map(&r.w);
    if (call(&r, &rp) == 0 && nmzp_get_str(rp.v, "id")) snprintf(a, sizeof a, "%s", nmzp_get_str(rp.v, "id"));
    reply_free(&rp);
    EXPECT(a[0], "a long training job on %s", model);
    simple("models.delete", "name", model, &rp);
    EXPECT(is_error(&rp, "conflict"), "models.delete of a model a job uses: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "models.delete");
    nmzp_mw_kstr(&r.w, "name", model);
    nmzp_mw_kbool(&r.w, "latest", 1);
    call(&r, &rp);
    EXPECT(is_error(&rp, "conflict"), "models.delete latest of a model a job uses: %s", WHY);
    reply_free(&rp);
    EXPECT(simple("models.delete", "name", v1, &rp) == 0 && deleted_has(&rp, v1) &&
               (d = nmzp_get(rp.v, "deleted")) != NULL && d->n == 1,
           "models.delete %s deletes that version alone: %s", v1, nmzp_error_message(&rp.e));
    reply_free(&rp);
    if (a[0]) {
        simple("jobs.cancel", "id", a, &rp);
        reply_free(&rp);
        wait_state(a, "cancelled", 60, got, sizeof got);
    }
    /* latest: the model continues from its newest version, which stays */
    req_begin(&r, "models.delete");
    nmzp_mw_kstr(&r.w, "name", model);
    nmzp_mw_kbool(&r.w, "latest", 1);
    EXPECT(call(&r, &rp) == 0 && nmzp_get_str(rp.v, "restored_from") && !strcmp(nmzp_get_str(rp.v, "restored_from"), v2) &&
               nmzp_get(rp.v, "model"),
           "models.delete latest: restored_from %s and the model: %s", v2, nmzp_error_message(&rp.e));
    reply_free(&rp);
    EXPECT(simple("models.describe", "name", model, &rp) == 0, "the model is there after latest: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    EXPECT(simple("models.describe", "name", v2, &rp) == 0, "its version stays: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    req_begin(&r, "models.delete");
    nmzp_mw_kstr(&r.w, "name", v2);
    nmzp_mw_kbool(&r.w, "latest", 1);
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument"), "latest with a version's name: %s", WHY);
    reply_free(&rp);
    /* the model's name: the model and every version */
    EXPECT(simple("models.delete", "name", model, &rp) == 0 && deleted_has(&rp, model) && deleted_has(&rp, v2),
           "models.delete NAME deletes the model and its versions: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    simple("models.describe", "name", v2, &rp);
    EXPECT(is_error(&rp, "not_found"), "the version went with its model: %s", WHY);
    reply_free(&rp);
    /* latest without a version: the model goes */
    create_xor(&r, model, g_allow_server ? "server" : "client");
    call(&r, &rp);
    reply_free(&rp);
    req_begin(&r, "models.delete");
    nmzp_mw_kstr(&r.w, "name", model);
    nmzp_mw_kbool(&r.w, "latest", 1);
    EXPECT(call(&r, &rp) == 0 && deleted_has(&rp, model) && !nmzp_get_str(rp.v, "restored_from"),
           "models.delete latest without a version deletes the model: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    simple("datasets.delete", "name", nm("dbig"), &rp);
    reply_free(&rp);
}

/* the storage of a model, by models.describe ("" when it is not found) */
static void storage_of(const char *name, char *out, size_t n) {
    reply rp;
    out[0] = '\0';
    if (simple("models.describe", "name", name, &rp) == 0 && nmzp_get_str(rp.v, "storage"))
        snprintf(out, n, "%s", nmzp_get_str(rp.v, "storage"));
    reply_free(&rp);
}

static void t_model_rename(void) {
    req r;
    reply rp;
    char model[80], to[80], v1[96], v1_to[96], other[80], got[16];
    const char *first = g_allow_client ? "client" : "server", *then = g_allow_server ? "server" : "client";
    if (!nmzp_client_has(&g_c, "model-rename")) return;
    snprintf(model, sizeof model, "%s", nm("ren"));
    snprintf(to, sizeof to, "%s", nm("ren2"));
    snprintf(other, sizeof other, "%s", nm("ren3"));
    snprintf(v1, sizeof v1, "%s@v1", model);
    snprintf(v1_to, sizeof v1_to, "%s@v1", to);
    create_xor(&r, model, first);
    EXPECT(call(&r, &rp) == 0, "models.create %s: %s", model, nmzp_error_message(&rp.e));
    reply_free(&rp);
    create_xor(&r, other, then);
    EXPECT(call(&r, &rp) == 0, "models.create %s: %s", other, nmzp_error_message(&rp.e));
    reply_free(&rp);
    EXPECT(train_as(model, "v1") == 0, "a version saved (v1)");
    /* the model and its version under the new name, kept where save says */
    req_begin(&r, "models.rename");
    nmzp_mw_kstr(&r.w, "name", model);
    nmzp_mw_kstr(&r.w, "new_name", to);
    nmzp_mw_kstr(&r.w, "save", then);
    EXPECT(call(&r, &rp) == 0 && nmzp_get(rp.v, "renamed") && nmzp_get(rp.v, "renamed")->n == 2 &&
               nmzp_get_str(nmzp_get(rp.v, "model"), "name") && !strcmp(nmzp_get_str(nmzp_get(rp.v, "model"), "name"), to),
           "models.rename %s %s: the model and its version, and the model's object: %s", model, to, nmzp_error_message(&rp.e));
    reply_free(&rp);
    storage_of(to, got, sizeof got);
    EXPECT(!strcmp(got, then), "the renamed model is kept where save says (%s): %s", then, got);
    storage_of(v1_to, got, sizeof got);
    EXPECT(got[0], "its version has the new name (%s)", v1_to);
    simple("models.describe", "name", model, &rp);
    EXPECT(is_error(&rp, "not_found"), "the old name is gone: %s", WHY);
    reply_free(&rp);
    simple("models.describe", "name", v1, &rp);
    EXPECT(is_error(&rp, "not_found"), "the old version's name is gone: %s", WHY);
    reply_free(&rp);
    /* refused: a name in use, a version, the same name, no such model */
    req_begin(&r, "models.rename");
    nmzp_mw_kstr(&r.w, "name", to);
    nmzp_mw_kstr(&r.w, "new_name", other);
    call(&r, &rp);
    EXPECT(is_error(&rp, "conflict"), "models.rename onto an existing model: %s", WHY);
    reply_free(&rp);
    storage_of(to, got, sizeof got);
    EXPECT(got[0], "a refused rename changes nothing (%s is there)", to);
    req_begin(&r, "models.rename");
    nmzp_mw_kstr(&r.w, "name", v1_to);
    nmzp_mw_kstr(&r.w, "new_name", nm("ren4"));
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument"), "models.rename of a version: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "models.rename");
    nmzp_mw_kstr(&r.w, "name", to);
    nmzp_mw_kstr(&r.w, "new_name", to);
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument"), "models.rename to its own name: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "models.rename");
    nmzp_mw_kstr(&r.w, "name", nm("ren-none"));
    nmzp_mw_kstr(&r.w, "new_name", nm("ren5"));
    call(&r, &rp);
    EXPECT(is_error(&rp, "not_found"), "models.rename of no model: %s", WHY);
    reply_free(&rp);
    simple("models.delete", "name", to, &rp);
    reply_free(&rp);
    simple("models.delete", "name", other, &rp);
    reply_free(&rp);
}

/* models.grow (model-grow): Transformer blocks added, a new version or a new model; add 0, a model without blocks,
 * a taken name refused */
static long long grow_call(const char *name, long long add, const char *to, reply *rp) {
    req r;
    long long v = 0;
    req_begin(&r, "models.grow");
    nmzp_mw_kstr(&r.w, "name", name);
    nmzp_mw_kint(&r.w, "add", add);
    if (to) nmzp_mw_kstr(&r.w, "new_name", to);
    if (call(&r, rp) == 0) nmzp_get_int(nmzp_get(rp->v, "model"), "version", &v);
    return v;
}

static void t_model_grow(void) {
    reply rp;
    req r;
    char model[80], to[80], xor[80];
    long long p0 = 0, p1 = 0, p2 = 0, v;
    if (!nmzp_client_has(&g_c, "model-grow")) return;
    snprintf(model, sizeof model, "%s", nm("gr"));
    snprintf(to, sizeof to, "%s", nm("gr2"));
    snprintf(xor, sizeof xor, "%s", nm("gr-xor"));
    make_text_model(model, "8");
    simple("models.describe", "name", model, &rp);
    nmzp_get_int(rp.v, "params", &p0);
    reply_free(&rp);
    v = grow_call(model, 2, NULL, &rp);
    nmzp_get_int(nmzp_get(rp.v, "model"), "params", &p1);
    EXPECT(v == 2 && p1 > p0 && nmzp_get_str(rp.v, "line") && strstr(nmzp_get_str(rp.v, "line"), "block 8 x3"),
           "models.grow %s by 2: version 2, more parameters, three blocks: %s", model, nmzp_error_message(&rp.e));
    reply_free(&rp);
    v = grow_call(model, 1, to, &rp);
    nmzp_get_int(nmzp_get(rp.v, "model"), "params", &p2);
    EXPECT(v == 1 && p2 - p1 == (p1 - p0) / 2, "models.grow %s by 1 as %s: a new model: %s", model, to, nmzp_error_message(&rp.e));
    reply_free(&rp);
    simple("models.describe", "name", model, &rp);
    EXPECT(rp.v && nmzp_get_int(rp.v, "version", &v) && v == 2, "the source stays at version 2: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    grow_call(model, 1, to, &rp);
    EXPECT(is_error(&rp, "conflict"), "models.grow onto an existing model: %s", WHY);
    reply_free(&rp);
    grow_call(model, 0, NULL, &rp);
    EXPECT(is_error(&rp, "bad_request"), "models.grow add 0: %s", WHY);
    reply_free(&rp);
    create_xor(&r, xor, g_allow_server ? "server" : "client");
    EXPECT(call(&r, &rp) == 0, "models.create %s: %s", xor, nmzp_error_message(&rp.e));
    reply_free(&rp);
    grow_call(xor, 1, NULL, &rp);
    EXPECT(is_error(&rp, "invalid_argument"), "models.grow of a model without blocks: %s", WHY);
    reply_free(&rp);
    simple("models.delete", "name", xor, &rp);
    reply_free(&rp);
    simple("models.delete", "name", to, &rp);
    reply_free(&rp);
    simple("models.delete", "name", model, &rp);
    reply_free(&rp);
}

/* models.copy (model-copy): a saved version as a new, writable model; a taken name and a version refused */
static void t_model_copy(void) {
    req r;
    reply rp;
    char model[80], v1[96], to[80], bad[96];
    if (!nmzp_client_has(&g_c, "model-copy")) return;
    snprintf(model, sizeof model, "%s", nm("cp"));
    snprintf(to, sizeof to, "%s", nm("cp2"));
    snprintf(v1, sizeof v1, "%s@v1", model);
    snprintf(bad, sizeof bad, "%s@x", to);
    create_xor(&r, model, g_allow_server ? "server" : "client");
    EXPECT(call(&r, &rp) == 0, "models.create %s: %s", model, nmzp_error_message(&rp.e));
    reply_free(&rp);
    EXPECT(train_as(model, "v1") == 0, "a version saved (v1)");
    req_begin(&r, "models.copy");
    nmzp_mw_kstr(&r.w, "name", v1);
    nmzp_mw_kstr(&r.w, "new_name", to);
    EXPECT(call(&r, &rp) == 0 && nmzp_get_str(rp.v, "copied_from") && !strcmp(nmzp_get_str(rp.v, "copied_from"), v1) &&
               nmzp_get_str(nmzp_get(rp.v, "model"), "name") && !strcmp(nmzp_get_str(nmzp_get(rp.v, "model"), "name"), to),
           "models.copy %s %s: the new model's object: %s", v1, to, nmzp_error_message(&rp.e));
    reply_free(&rp);
    simple("models.describe", "name", v1, &rp);
    EXPECT(rp.v && !nmzp_error_message(&rp.e)[0], "the version stays: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    req_begin(&r, "models.copy");
    nmzp_mw_kstr(&r.w, "name", model);
    nmzp_mw_kstr(&r.w, "new_name", to);
    call(&r, &rp);
    EXPECT(is_error(&rp, "conflict"), "models.copy onto an existing model: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "models.copy");
    nmzp_mw_kstr(&r.w, "name", model);
    nmzp_mw_kstr(&r.w, "new_name", bad);
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_argument"), "models.copy as a version: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "models.copy");
    nmzp_mw_kstr(&r.w, "name", nm("cp-none"));
    nmzp_mw_kstr(&r.w, "new_name", nm("cp3"));
    call(&r, &rp);
    EXPECT(is_error(&rp, "not_found"), "models.copy of no model: %s", WHY);
    reply_free(&rp);
    simple("models.delete", "name", to, &rp);
    reply_free(&rp);
    simple("models.delete", "name", model, &rp);
    reply_free(&rp);
}

static int submit_xor(const char *dataset, int epochs, char *id, size_t n) {
    req r;
    reply rp;
    int ok;
    req_begin(&r, "jobs.train");
    nmzp_mw_kstr(&r.w, "model", nm("xor"));
    nmzp_mw_kstr(&r.w, "dataset", dataset);
    nmzp_mw_key(&r.w, "options");
    nmzp_mw_map(&r.w);
    nmzp_mw_kint(&r.w, "epochs", epochs);
    if (epochs > 1) nmzp_mw_kfloat(&r.w, "target_loss", 0); /* it runs its epochs: no early stop */
    nmzp_mw_end_map(&r.w);
    ok = call(&r, &rp) == 0 && nmzp_get_str(rp.v, "id");
    snprintf(id, n, "%s", ok ? nmzp_get_str(rp.v, "id") : "");
    reply_free(&rp);
    return ok;
}

static void t_job_queue(void) {
    req r;
    reply rp;
    char a[32], b[32], *big;
    int paused = 0, i;
    size_t n = 0;
    if (!nmzp_client_has(&g_c, "job-queue")) return;
    /* a job that runs for a while (cancelled below): xor's rows, 4000 times */
    if (!(big = malloc(4000 * 4 * 6 + 1))) return;
    for (i = 0; i < 4000 * 4; i++) n += (size_t)sprintf(big + n, "%d,%d,%d\n", (i >> 1) & 1, i & 1, ((i >> 1) ^ i) & 1);
    EXPECT(upload_on(&g_c, "datasets.upload", nm("qbig"), "csv", big, n, NULL, 1, &rp) == 0, "upload %s: %s", nm("qbig"),
           nmzp_error_message(&rp.e));
    reply_free(&rp);
    free(big);
    EXPECT(submit_xor(nm("qbig"), 10000, a, sizeof a) && submit_xor(nm("xor"), 1, b, sizeof b), "two training jobs on one model");
    if (!a[0] || !b[0]) return;
    /* b waits behind a (its model's queue): it pauses, moves, resumes */
    EXPECT(simple("jobs.pause", "id", b, &rp) == 0, "jobs.pause of a waiting job: %s", nmzp_error_message(&rp.e));
    EXPECT(rp.v && nmzp_bool(nmzp_get(rp.v, "paused"), &paused) && paused, "a paused job's object has \"paused\": true");
    EXPECT(rp.v && nmzp_get(rp.v, "order"), "a waiting job's object has \"order\"");
    reply_free(&rp);
    req_begin(&r, "jobs.move");
    nmzp_mw_kstr(&r.w, "id", b);
    nmzp_mw_kbool(&r.w, "first", 1);
    EXPECT(call(&r, &rp) == 0, "jobs.move first: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    req_begin(&r, "jobs.move");
    nmzp_mw_kstr(&r.w, "id", b);
    call(&r, &rp);
    EXPECT(is_error(&rp, "bad_request"), "jobs.move without before or first: %s", WHY);
    reply_free(&rp);
    EXPECT(simple("jobs.resume", "id", b, &rp) == 0, "jobs.resume: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    simple("jobs.resume", "id", b, &rp);
    EXPECT(is_error(&rp, "conflict"), "jobs.resume of a job not paused: %s", WHY);
    reply_free(&rp);
    simple("jobs.cancel", "id", a, &rp);
    reply_free(&rp);
    simple("jobs.cancel", "id", b, &rp);
    reply_free(&rp);
    { /* a stops after its batch: until then a new job on the model would wait for it, and go with it */
        char got[32] = "";
        wait_state(a, "cancelled", 60, got, sizeof got);
    }
    simple("jobs.pause", "id", a, &rp);
    EXPECT(is_error(&rp, "conflict"), "jobs.pause of a finished job: %s", WHY);
    reply_free(&rp);    simple("datasets.delete", "name", nm("qbig"), &rp);
    reply_free(&rp);
}

static void t_job_metrics(void) {
    req r;
    reply rp;
    char jid[32] = "", got[32] = "", ver[80];
    const nmzp_val *h, *ck;
    long long ep = 0;
    if (!nmzp_client_has(&g_c, "job-metrics")) return;
    snprintf(ver, sizeof ver, "%s@checkpoint", nm("xor"));
    req_begin(&r, "jobs.train");
    nmzp_mw_kstr(&r.w, "model", nm("xor"));
    nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
    nmzp_mw_kint(&r.w, "checkpoint_every", 2);
    nmzp_mw_key(&r.w, "options");
    nmzp_mw_map(&r.w);
    nmzp_mw_kint(&r.w, "epochs", 4);
    nmzp_mw_kfloat(&r.w, "target_loss", 0);
    nmzp_mw_end_map(&r.w);
    EXPECT(call(&r, &rp) == 0, "jobs.train checkpoint_every: %s", nmzp_error_message(&rp.e));
    if (rp.v && nmzp_get_str(rp.v, "id")) snprintf(jid, sizeof jid, "%s", nmzp_get_str(rp.v, "id"));
    reply_free(&rp);
    if (!jid[0]) return;
    wait_state(jid, "succeeded", 120, got, sizeof got);
    EXPECT(!strcmp(got, "succeeded"), "the job with checkpoints: %s", got);
    req_begin(&r, "jobs.status");
    nmzp_mw_kstr(&r.w, "id", jid);
    nmzp_mw_kbool(&r.w, "history", 1);
    EXPECT(call(&r, &rp) == 0, "jobs.status history: %s", nmzp_error_message(&rp.e));
    h = rp.v ? nmzp_get(rp.v, "history") : NULL;
    EXPECT(h && h->n == 4 && nmzp_get_int(h->items[3], "epoch", &ep) && ep == 4, "history: the 4 epochs' events, in order");
    ck = rp.v ? nmzp_get(rp.v, "checkpoint") : NULL;
    EXPECT(ck && nmzp_get_str(ck, "model") && !strcmp(nmzp_get_str(ck, "model"), ver) && nmzp_get_int(ck, "epoch", &ep) && ep == 4,
           "the job's checkpoint: %s at epoch 4", ver);
    reply_free(&rp);
    EXPECT(simple("models.describe", "name", ver, &rp) == 0, "models.describe %s: %s", ver, nmzp_error_message(&rp.e));
    reply_free(&rp);
    req_begin(&r, "jobs.train");
    nmzp_mw_kstr(&r.w, "model", nm("xor"));
    nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
    nmzp_mw_kint(&r.w, "checkpoint_every", -1);
    call(&r, &rp);
    EXPECT(is_error(&rp, "bad_request"), "checkpoint_every -1: %s", WHY);
    reply_free(&rp);
    simple("models.delete", "name", ver, &rp);
    reply_free(&rp);
}

static void t_storage(void) {
    req r;
    reply rp;
    const nmzp_val *it;
    long long used = -1, m = -1, d = -1, j = -1, up = -1, im = -1, cm = -1;
    char hex[65];
    if (!nmzp_client_has(&g_c, "storage")) return;
    req_begin(&r, "storage.usage");
    nmzp_mw_kbool(&r.w, "detail", 1);
    EXPECT(call(&r, &rp) == 0, "storage.usage: %s", nmzp_error_message(&rp.e));
    EXPECT(rp.v && nmzp_get_int(rp.v, "used", &used) && nmzp_get_int(rp.v, "models", &m) && nmzp_get_int(rp.v, "datasets", &d) &&
               nmzp_get_int(rp.v, "jobs", &j) && nmzp_get_int(rp.v, "uploads", &up) && nmzp_get_int(rp.v, "imports", &im) &&
               nmzp_get_int(rp.v, "client_models", &cm) && cm <= m && used == m + d + j + up + im &&
               nmzp_get(rp.v, "quota_mb"),
           "storage.usage: used = models (client models among them) + datasets + jobs + uploads + imports, and quota_mb");
    it = rp.v ? nmzp_get(rp.v, "items") : NULL;
    EXPECT(it && it->n > 0 && nmzp_get_str(it->items[0], "kind"), "storage.usage detail: the items");
    reply_free(&rp);
    nmzp_sha256_hex(k_xor, strlen(k_xor), hex);
    req_begin(&r, "datasets.list");
    nmzp_mw_kstr(&r.w, "sha256", hex);
    EXPECT(call(&r, &rp) == 0, "datasets.list sha256: %s", nmzp_error_message(&rp.e));
    it = rp.v ? nmzp_get(rp.v, "items") : NULL;
    EXPECT(it && it->n >= 1 && nmzp_get_str(it->items[0], "sha256") && !strcmp(nmzp_get_str(it->items[0], "sha256"), hex),
           "datasets.list sha256 finds the xor dataset");
    reply_free(&rp);
}

static void t_permissions(void) {
    nmzp_client c;
    reply rp;
    req r;
    if (!g_have_read) {
        skip();
        return;
    }
    nmzp_client_init(&c, g_host, g_port, g_rtoken);
    nmzp_client_program(&c, "nmz-conformance", NULL);
    req_begin(&r, "models.list");
    EXPECT(call_on(&c, &r, &rp) == 0, "read token: models.list %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    create_xor(&r, nm("ro"), NULL);
    call_on(&c, &r, &rp);
    EXPECT(is_error(&rp, "forbidden"), "a read token creating a model: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "models.delete");
    nmzp_mw_kstr(&r.w, "name", nm("xor"));
    call_on(&c, &r, &rp);
    EXPECT(is_error(&rp, "forbidden"), "a read token deleting a model: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "models.predict");
    nmzp_mw_kstr(&r.w, "name", nm("xor"));
    nmzp_mw_key(&r.w, "inputs");
    nmzp_mw_arr(&r.w);
    nmzp_mw_int(&r.w, 0);
    nmzp_mw_int(&r.w, 1);
    nmzp_mw_end_arr(&r.w);
    EXPECT(call_on(&c, &r, &rp) == 0, "a read token predicting: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    nmzp_client_free(&c);
}

/* ------------------------------- data jobs: several files, columns, windows, predict, importance */

static int has_cap(const char *cap);

static uint32_t crc32_of(const unsigned char *p, size_t n) {
    uint32_t c = 0xFFFFFFFFu;
    size_t i;
    int k;
    for (i = 0; i < n; i++) {
        c ^= p[i];
        for (k = 0; k < 8; k++) c = (c & 1u) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
    }
    return c ^ 0xFFFFFFFFu;
}

static void put_le32(nmzp_buf *b, uint32_t v) {
    unsigned char x[4];
    x[0] = (unsigned char)v;
    x[1] = (unsigned char)(v >> 8);
    x[2] = (unsigned char)(v >> 16);
    x[3] = (unsigned char)(v >> 24);
    nmzp_buf_add(b, x, 4);
}

/* .nmzd (PROTOCOL §13.8): XOR as a, b, y */
static void xor_nmzd(nmzp_buf *b) {
    static const unsigned char magic[8] = {0x89, 'N', 'M', 'Z', 'D', '\r', '\n', 0x1a};
    static const float v[12] = {0, 0, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0};
    static const char *const names[3] = {"a", "b", "y"};
    int k;
    nmzp_buf_add(b, magic, 8);
    put_le32(b, 1); /* version */
    put_le32(b, 0); /* flags */
    put_le32(b, 4); /* rows, u64 */
    put_le32(b, 0);
    put_le32(b, 3); /* cols */
    put_le32(b, 1); /* float32 */
    for (k = 0; k < 3; k++) {
        put_le32(b, 1);
        nmzp_buf_add(b, names[k], 1);
        put_le32(b, 0); /* no classes */
    }
    put_le32(b, 0); /* no sections */
    for (k = 0; k < 12; k++) {
        uint32_t u;
        memcpy(&u, &v[k], 4);
        put_le32(b, u);
    }
    put_le32(b, crc32_of((const unsigned char *)b->data, b->len));
}

/* a job to its end: its final state into got */
static void job_end(const char *jid, char *got, size_t n) { wait_state(jid, "succeeded", 120, got, n); }

static int submit_req(req *r, char *jid, size_t n, reply *rp) {
    if (call(r, rp) != 0) return -1;
    snprintf(jid, n, "%s", nmzp_get_str(rp->v, "id") ? nmzp_get_str(rp->v, "id") : "");
    return 0;
}

static void t_studies(void) {
    reply rp;
    req r;
    char jid[32], state[32];
    const char *save = g_allow_server ? "server" : "client";
    if (!has_cap("datasets-nmzd") && !has_cap("predict-jobs")) {
        skip();
        return;
    }
    req_begin(&r, "models.create");
    nmzp_mw_kstr(&r.w, "name", nm("st"));
    nmzp_mw_key(&r.w, "args");
    nmzp_mw_arr(&r.w);
    nmzp_mw_str(&r.w, "2");
    nmzp_mw_str(&r.w, "4");
    nmzp_mw_str(&r.w, "1");
    nmzp_mw_end_arr(&r.w);
    nmzp_mw_kbool(&r.w, "overwrite", 1);
    EXPECT(call(&r, &rp) == 0, "models.create st: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    if (has_cap("datasets-nmzd")) { /* a binary dataset, checked whole */
        nmzp_buf b;
        nmzp_buf_init(&b);
        xor_nmzd(&b);
        EXPECT(upload_on(&g_c, "datasets.upload", nm("xorbin"), "nmzd", b.data, b.len, NULL, 1, &rp) == 0,
               "datasets.upload nmzd: %s", nmzp_error_message(&rp.e));
        reply_free(&rp);
        ((unsigned char *)b.data)[b.len - 1] ^= 0xFF; /* the CRC no longer matches */
        upload_on(&g_c, "datasets.upload", nm("xorbad"), "nmzd", b.data, b.len, NULL, 1, &rp);
        EXPECT(is_error(&rp, "invalid_argument"), "a damaged nmzd: %s", WHY);
        reply_free(&rp);
        nmzp_buf_free(&b);
    }
    if (has_cap("train-datasets") && has_cap("datasets-nmzd")) { /* one run over two datasets, a new order each epoch */
        req_begin(&r, "jobs.train");
        nmzp_mw_kstr(&r.w, "model", nm("st"));
        nmzp_mw_key(&r.w, "datasets");
        nmzp_mw_arr(&r.w);
        nmzp_mw_str(&r.w, nm("xor"));
        nmzp_mw_str(&r.w, nm("xorbin"));
        nmzp_mw_end_arr(&r.w);
        nmzp_mw_kbool(&r.w, "shuffle_files", 1);
        nmzp_mw_kint(&r.w, "seed", 3);
        nmzp_mw_kstr(&r.w, "save", save);
        nmzp_mw_key(&r.w, "options");
        nmzp_mw_map(&r.w);
        nmzp_mw_kint(&r.w, "epochs", 3);
        nmzp_mw_end_map(&r.w);
        EXPECT(submit_req(&r, jid, sizeof jid, &rp) == 0, "jobs.train datasets: %s", nmzp_error_message(&rp.e));
        if (rp.status == 0) {
            const nmzp_val *ds = nmzp_get(rp.v, "datasets");
            EXPECT(ds && ds->type == NMZP_ARRAY && ds->n == 2, "the job object has no datasets array of 2");
        }
        reply_free(&rp);
        job_end(jid, state, sizeof state);
        EXPECT(!strcmp(state, "succeeded"), "a two-dataset run ended %s", state);
        req_begin(&r, "jobs.train"); /* dataset and datasets together: bad_request */
        nmzp_mw_kstr(&r.w, "model", nm("st"));
        nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
        nmzp_mw_key(&r.w, "datasets");
        nmzp_mw_arr(&r.w);
        nmzp_mw_str(&r.w, nm("xor"));
        nmzp_mw_end_arr(&r.w);
        call(&r, &rp);
        EXPECT(is_error(&rp, "bad_request"), "dataset and datasets together: %s", WHY);
        reply_free(&rp);
    }
    if (has_cap("data-columns") && has_cap("datasets-nmzd")) { /* columns by name; a missing one fails the job */
        req_begin(&r, "jobs.train");
        nmzp_mw_kstr(&r.w, "model", nm("st"));
        nmzp_mw_kstr(&r.w, "dataset", nm("xorbin"));
        nmzp_mw_kstr(&r.w, "inputs", "a,b");
        nmzp_mw_kstr(&r.w, "targets", "y");
        nmzp_mw_kstr(&r.w, "save", save);
        EXPECT(submit_req(&r, jid, sizeof jid, &rp) == 0, "jobs.train with columns: %s", nmzp_error_message(&rp.e));
        reply_free(&rp);
        job_end(jid, state, sizeof state);
        EXPECT(!strcmp(state, "succeeded"), "a run with columns ended %s", state);
        req_begin(&r, "jobs.train");
        nmzp_mw_kstr(&r.w, "model", nm("st"));
        nmzp_mw_kstr(&r.w, "dataset", nm("xorbin"));
        nmzp_mw_kstr(&r.w, "inputs", "a,nope");
        nmzp_mw_kstr(&r.w, "save", save);
        EXPECT(submit_req(&r, jid, sizeof jid, &rp) == 0, "jobs.train with a bad column: %s", nmzp_error_message(&rp.e));
        reply_free(&rp);
        job_end(jid, state, sizeof state);
        EXPECT(!strcmp(state, "failed"), "a run with an unknown column ended %s, not failed", state);
    }
    if (has_cap("data-windows")) { /* windows of 2 rows of x: 2 inputs */
        static const char series[] = "s,x,t\nA,1,0\nA,2,1\nA,3,0\nA,4,1\nB,5,0\nB,6,1\nB,7,0\n";
        upload_on(&g_c, "datasets.upload", nm("series"), "csv", series, sizeof series - 1, NULL, 1, &rp);
        EXPECT(rp.status == 0, "the series: %s", nmzp_error_message(&rp.e));
        reply_free(&rp);
        req_begin(&r, "jobs.train");
        nmzp_mw_kstr(&r.w, "model", nm("st"));
        nmzp_mw_kstr(&r.w, "dataset", nm("series"));
        nmzp_mw_kstr(&r.w, "inputs", "x");
        nmzp_mw_kstr(&r.w, "targets", "t");
        nmzp_mw_key(&r.w, "window");
        nmzp_mw_map(&r.w);
        nmzp_mw_kint(&r.w, "size", 2);
        nmzp_mw_kstr(&r.w, "series", "s");
        nmzp_mw_kstr(&r.w, "scale", "minmax");
        nmzp_mw_end_map(&r.w);
        nmzp_mw_kstr(&r.w, "save", save);
        EXPECT(submit_req(&r, jid, sizeof jid, &rp) == 0, "jobs.train with windows: %s", nmzp_error_message(&rp.e));
        reply_free(&rp);
        job_end(jid, state, sizeof state);
        EXPECT(!strcmp(state, "succeeded"), "a run with windows ended %s", state);
        req_begin(&r, "jobs.train");
        nmzp_mw_kstr(&r.w, "model", nm("st"));
        nmzp_mw_kstr(&r.w, "dataset", nm("series"));
        nmzp_mw_kint(&r.w, "window", 2); /* a map, not an int */
        call(&r, &rp);
        EXPECT(rp.status == 0 || is_error(&rp, "bad_request"), "window as an int: %s", WHY);
        if (rp.status == 0) { /* accepted at submit: the job must fail with bad_request */
            snprintf(jid, sizeof jid, "%s", nmzp_get_str(rp.v, "id") ? nmzp_get_str(rp.v, "id") : "");
            reply_free(&rp);
            job_end(jid, state, sizeof state);
            EXPECT(!strcmp(state, "failed"), "a run with window 2 (an int) ended %s", state);
        } else {
            reply_free(&rp);
        }
    }
    if (has_cap("predict-jobs")) { /* every row as CSV, downloaded */
        nmzp_buf file;
        nmzp_val *head = NULL;
        OWN_ERROR nmzp_error e = {0};
        size_t lines = 0, k;
        req_begin(&r, "jobs.predict");
        nmzp_mw_kstr(&r.w, "model", nm("st"));
        nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
        nmzp_mw_kbool(&r.w, "with_targets", 1);
        EXPECT(submit_req(&r, jid, sizeof jid, &rp) == 0, "jobs.predict: %s", nmzp_error_message(&rp.e));
        if (rp.status == 0) EXPECT(!strcmp(nmzp_get_str(rp.v, "type") ? nmzp_get_str(rp.v, "type") : "", "predict"),
                                   "the job's type is not predict");
        reply_free(&rp);
        job_end(jid, state, sizeof state);
        EXPECT(!strcmp(state, "succeeded"), "the predict job ended %s", state);
        EXPECT(simple("jobs.status", "id", jid, &rp) == 0, "jobs.status of the predict job");
        {
            long long rows = 0;
            EXPECT(nmzp_get_int(nmzp_get(rp.v, "result"), "rows", &rows) && rows == 4, "the result says %lld rows", rows);
        }
        reply_free(&rp);
        nmzp_buf_init(&file);
        req_begin(&r, "jobs.output");
        nmzp_mw_kstr(&r.w, "id", jid);
        EXPECT(nmzp_call_download(&g_c, req_end(&r), &head, nmzp_write_to_buf, &file, &e) == 0, "jobs.output: %s",
               nmzp_error_message(&e));
        nmzp_buf_free(&r.b);
        nmzp_val_free(head);
        for (k = 0; k < file.len; k++) lines += ((const char *)file.data)[k] == '\n';
        EXPECT(lines == 5 && file.len > 10 && !memcmp(file.data, "out0,target0\n", 13), "the rows: %lu lines",
               (unsigned long)lines);
        nmzp_buf_free(&file);
        req_begin(&r, "jobs.output"); /* a training job has no rows */
        nmzp_mw_kstr(&r.w, "id", g_job_xor);
        nmzp_buf_init(&file);
        EXPECT(nmzp_call_download(&g_c, req_end(&r), &head, nmzp_write_to_buf, &file, &e) != 0 && e.code == NMZP_E_NOT_FOUND,
               "jobs.output of a training job is not not_found");
        nmzp_buf_free(&r.b);
        nmzp_buf_free(&file);
    }
    if (has_cap("importance-jobs")) {
        req_begin(&r, "jobs.importance");
        nmzp_mw_kstr(&r.w, "model", nm("st"));
        nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
        nmzp_mw_kint(&r.w, "repeats", 2);
        EXPECT(submit_req(&r, jid, sizeof jid, &rp) == 0, "jobs.importance: %s", nmzp_error_message(&rp.e));
        reply_free(&rp);
        job_end(jid, state, sizeof state);
        EXPECT(!strcmp(state, "succeeded"), "the importance job ended %s", state);
        EXPECT(simple("jobs.status", "id", jid, &rp) == 0, "jobs.status of the importance job");
        {
            const nmzp_val *g = nmzp_get(nmzp_get(rp.v, "result"), "groups"), *res = nmzp_get(rp.v, "result");
            long long tot = 0;
            EXPECT(g && g->type == NMZP_ARRAY && g->n == 2 && nmzp_get_str(g->items[0], "name"),
                   "the importance result has no 2 groups");
            if (has_cap("importance-outputs")) /* a seed per repeat, each repeat, a term per target */
                EXPECT(nmzp_get(res, "seeds") && nmzp_get(res, "seeds")->n == 2 && nmzp_get(res, "target_base") &&
                           g && g->n == 2 && nmzp_get(g->items[0], "repeats") && nmzp_get(g->items[0], "targets"),
                       "importance-outputs: seeds, repeats and targets in the result");
            if (has_cap("importance-partial")) /* each target's interval in the result */
                EXPECT(g && g->n == 2 && nmzp_get(g->items[0], "targets_ci95"), "importance-partial: targets_ci95 in the result");
            if (has_cap("job-preparing")) /* an importance job counts its passes over the data */
                EXPECT(nmzp_get_str(rp.v, "unit") && !strcmp(nmzp_get_str(rp.v, "unit"), "passes") &&
                           nmzp_get_int(rp.v, "total", &tot) && tot == 1 + 2 * 2 && nmzp_get(rp.v, "setup_s"),
                       "job-preparing: an importance job's unit passes, total 5, setup_s (got total %lld)", tot);
        }
        reply_free(&rp);
        if (has_cap("importance-partial")) { /* sample, rows drawn at random */
            req_begin(&r, "jobs.importance");
            nmzp_mw_kstr(&r.w, "model", nm("st"));
            nmzp_mw_kstr(&r.w, "dataset", nm("xor"));
            nmzp_mw_kint(&r.w, "repeats", 1);
            nmzp_mw_kint(&r.w, "sample", 2);
            {
                char sj[32] = "", sst[32] = "";
                long long ns = 0;
                EXPECT(submit_req(&r, sj, sizeof sj, &rp) == 0, "jobs.importance sample: %s", nmzp_error_message(&rp.e));
                reply_free(&rp);
                job_end(sj, sst, sizeof sst);
                EXPECT(simple("jobs.status", "id", sj, &rp) == 0 && nmzp_get_int(nmzp_get(rp.v, "result"), "samples", &ns) &&
                           ns == 2,
                       "importance sample 2: the result counts %lld samples", ns);
                reply_free(&rp);
            }
        }
        if (has_cap("jobs-delete")) { /* a finished job is deleted; then it is gone */
            EXPECT(simple("jobs.delete", "id", jid, &rp) == 0, "jobs.delete of a finished job: %s", nmzp_error_message(&rp.e));
            reply_free(&rp);
            simple("jobs.status", "id", jid, &rp);
            EXPECT(is_error(&rp, "not_found"), "a deleted job is not_found: %s", WHY);
            reply_free(&rp);
            simple("jobs.delete", "id", "j999999999", &rp);
            EXPECT(is_error(&rp, "not_found"), "jobs.delete of no job: %s", WHY);
            reply_free(&rp);
            simple("batches.delete", "id", "b999999999", &rp);
            EXPECT(is_error(&rp, "not_found"), "batches.delete of no batch: %s", WHY);
            reply_free(&rp);
        }
    }
    if (has_cap("upload-resume")) { /* a resumable upload names its file; the server holds nothing yet */
        static const char data[] = "0,0,0\n0,1,1\n1,0,1\n1,1,0\n";
        char sha[65], bad[65];
        size_t n = sizeof data - 1;
        int k;
        long long off = -1;
        nmzp_sha256_hex(data, n, sha);
        req_begin(&r, "datasets.upload_offset");
        nmzp_mw_kstr(&r.w, "name", nm("resume"));
        nmzp_mw_kint(&r.w, "size", (long long)n);
        nmzp_mw_kstr(&r.w, "sha256", sha);
        EXPECT(call(&r, &rp) == 0 && nmzp_get_int(rp.v, "offset", &off) && off == 0,
               "datasets.upload_offset of a new file: offset 0 (got %lld): %s", off, nmzp_error_message(&rp.e));
        reply_free(&rp);
        for (k = 0; k < 2; k++) {
            snprintf(bad, sizeof bad, "%s", sha);
            if (k) bad[0] = bad[0] == 'a' ? 'b' : 'a';
            req_begin(&r, "datasets.upload");
            nmzp_mw_kstr(&r.w, "name", nm("resume"));
            nmzp_mw_kstr(&r.w, "format", "csv");
            nmzp_mw_kbool(&r.w, "overwrite", 1);
            nmzp_mw_kint(&r.w, "size", (long long)n);
            nmzp_mw_kbool(&r.w, "resume", 1);
            nmzp_mw_kint(&r.w, "offset", 0);
            nmzp_mw_kstr(&r.w, "sha256", bad);
            memset(&rp, 0, sizeof rp);
            rp.status = nmzp_call_upload_mem(&g_c, req_end(&r), data, n, &rp.v, &rp.e);
            nmzp_buf_free(&r.b);
            if (!k) EXPECT(rp.status == 0, "a resumable upload from 0: %s", nmzp_error_message(&rp.e));
            else EXPECT(is_error(&rp, "integrity_error"), "a resumable upload with another SHA-256: %s", WHY);
            reply_free(&rp);
        }
        simple("datasets.delete", "name", nm("resume"), &rp);
        reply_free(&rp);
    }
    if (has_cap("gpu-release")) { /* keep_alive is a duration; release is an admin's */
        req_begin(&r, "models.predict");
        nmzp_mw_kstr(&r.w, "name", nm("st"));
        nmzp_mw_key(&r.w, "inputs");
        nmzp_mw_arr(&r.w);
        nmzp_mw_float(&r.w, 1.0);
        nmzp_mw_float(&r.w, 0.0);
        nmzp_mw_end_arr(&r.w);
        nmzp_mw_kstr(&r.w, "keep_alive", "soon");
        call(&r, &rp);
        EXPECT(is_error(&rp, "bad_request"), "keep_alive \"soon\": %s", WHY);
        reply_free(&rp);
        req_begin(&r, "models.predict");
        nmzp_mw_kstr(&r.w, "name", nm("st"));
        nmzp_mw_key(&r.w, "inputs");
        nmzp_mw_arr(&r.w);
        nmzp_mw_float(&r.w, 1.0);
        nmzp_mw_float(&r.w, 0.0);
        nmzp_mw_end_arr(&r.w);
        nmzp_mw_kstr(&r.w, "keep_alive", "1m");
        EXPECT(call(&r, &rp) == 0, "keep_alive \"1m\": %s", nmzp_error_message(&rp.e));
        reply_free(&rp);
        req_begin(&r, "server.release");
        call(&r, &rp);
        EXPECT(rp.status == 0 || (rp.status == 1 && (!strcmp(rp.e.name, "forbidden") || !strcmp(rp.e.name, "unavailable"))),
               "server.release: %s %s", rp.e.name, nmzp_error_message(&rp.e));
        reply_free(&rp);
    }
    {
        static const char *const sets[] = {"xorbin", "series", NULL};
        int k;
        for (k = 0; sets[k]; k++) {
            simple("datasets.delete", "name", nm(sets[k]), &rp);
            reply_free(&rp);
        }
        simple("models.delete", "name", nm("st"), &rp);
        reply_free(&rp);
    }
}

static void t_idle(void) {
    nmzp_client c;
    if (!g_idle || g_idle > 15) { /* the reference server's 300 s is too long to wait for here */
        skip();
        return;
    }
    if (!session(&c)) return;
    EXPECT(expect_error_on(&c, 0, "timeout", 1), "an idle connection (idle_timeout %lld s): %s", g_idle, WHY);
    nmzp_client_free(&c);
    /* the main connection idled as long: the server times it out too, but checks each connection on its
     * own second, so it may close it just after this one, under the next request. Start it again */
    nmzp_client_close(&g_c);
}

static void t_cleanup(void) {
    static const char *const models[] = {"xor", "fields", "names", "copy", "cl", NULL};
    static const char *const sets[] = {"xor", "names", NULL};
    int i;
    for (i = 0; models[i]; i++) {
        reply rp;
        int st = simple("models.delete", "name", nm(models[i]), &rp);
        EXPECT(st == 0 || (st == 1 && !strcmp(rp.e.name, "not_found")), "models.delete %s: %s", nm(models[i]), nmzp_error_message(&rp.e));
        reply_free(&rp);
    }
    for (i = 0; sets[i]; i++) {
        reply rp;
        int st = simple("datasets.delete", "name", nm(sets[i]), &rp);
        EXPECT(st == 0, "datasets.delete %s: %s", nm(sets[i]), nmzp_error_message(&rp.e));
        reply_free(&rp);
    }
    {
        reply rp;
        simple("models.describe", "name", nm("xor"), &rp);
        EXPECT(is_error(&rp, "not_found"), "a deleted model is still there: %s", WHY);
        reply_free(&rp);
    }
}

/* (1.3.0, round 6d) collections: embeddings, a collection's texts and vectors, search, a file's collect job */
static const char *const k_coll_ops[12] = {"models.embed",        "collections.create", "collections.list",
                                           "collections.describe", "collections.sources", "collections.items",
                                           "collections.add",     "collections.upload_offset", "collections.remove",
                                           "collections.search",  "collections.delete", "collections.upload"};

static long long int_of(const nmzp_val *v, const char *key) {
    long long x = -1;
    return nmzp_get_int(v, key, &x) ? x : -1;
}

static void coll_texts(req *r, int n, const char *const *t) {
    int k;
    nmzp_mw_key(&r->w, "texts");
    nmzp_mw_arr(&r->w);
    for (k = 0; k < n; k++) nmzp_mw_str(&r->w, t[k]);
    nmzp_mw_end_arr(&r->w);
}

static void t_collections(void) {
    static const char *const texts[3] = {"the cat sat on the mat", "a dog ran in the park", "stocks fell on monday"};
    req r;
    reply rp;
    const nmzp_val *h, *it;
    float vec[8];
    double norm = 0, prev = 2, sc = 0;
    long long added = 0, n;
    char jid[64] = "", got[32] = "", file[4096];
    size_t fn = 0, nb = 0, k;
    const unsigned char *b;
    int i;
    if (!has_cap("collections")) { /* an older server: the operations are unknown to it */
        for (k = 0; k < 11; k++) {
            req_begin(&r, k_coll_ops[k]);
            nmzp_mw_kstr(&r.w, "name", nm("coll"));
            call(&r, &rp);
            EXPECT(is_error(&rp, "unknown_operation"), "%s on a server without collections: %s", k_coll_ops[k], WHY);
            reply_free(&rp);
        }
        return;
    }
    make_text_model(nm("coll"), "8:heads=2"); /* characters (96), a context of 32, one block of width 8 */
    if (g_why) return;
    /* models.embed */
    req_begin(&r, "models.embed");
    nmzp_mw_kstr(&r.w, "name", nm("coll"));
    nmzp_mw_kstr(&r.w, "text", "the cat sat");
    EXPECT(call(&r, &rp) == 0, "models.embed: %s", nmzp_error_message(&rp.e));
    b = nmzp_bin(nmzp_get(rp.v, "vector"), &nb);
    EXPECT(b && nb == 32 && int_of(rp.v, "dim") == 8 && int_of(rp.v, "tokens") == 11 && nmzp_get_str(rp.v, "pool") &&
               !strcmp(nmzp_get_str(rp.v, "pool"), "mean") && nmzp_get_str(rp.v, "fingerprint") &&
               strlen(nmzp_get_str(rp.v, "fingerprint")) == 16,
           "models.embed: dim %lld (8), tokens %lld (11), a vector of %zu bytes (32), pool mean, a fingerprint",
           int_of(rp.v, "dim"), int_of(rp.v, "tokens"), nb);
    nmzp_f32_read(b, 8, vec);
    for (k = 0; k < 8; k++) norm += (double)vec[k] * vec[k];
    EXPECT(fabs(norm - 1) < 1e-4, "the vector's length is %g, not 1", sqrt(norm));
    reply_free(&rp);
    req_begin(&r, "models.embed");
    nmzp_mw_kstr(&r.w, "name", nm("coll"));
    nmzp_mw_kstr(&r.w, "text", "x");
    nmzp_mw_kstr(&r.w, "pool", "max");
    call(&r, &rp);
    EXPECT(is_error(&rp, "bad_request"), "pool max: %s", WHY);
    reply_free(&rp);
    /* create */
    simple("collections.delete", "name", nm("docs"), &rp); /* (an earlier run's) */
    reply_free(&rp);
    req_begin(&r, "collections.create");
    nmzp_mw_kstr(&r.w, "name", nm("docs"));
    nmzp_mw_kstr(&r.w, "model", nm("coll"));
    EXPECT(call(&r, &rp) == 0, "collections.create: %s", nmzp_error_message(&rp.e));
    h = nmzp_get(rp.v, "collection");
    EXPECT(h && int_of(h, "items") == 0 && int_of(h, "dim") == 8 && nmzp_get_str(h, "model") &&
               !strcmp(nmzp_get_str(h, "model"), nm("coll")) && nmzp_get_str(h, "name") && !strcmp(nmzp_get_str(h, "name"), nm("docs")),
           "the new collection: 0 items of 8 values, its model, its name");
    reply_free(&rp);
    req_begin(&r, "collections.create");
    nmzp_mw_kstr(&r.w, "name", nm("docs"));
    nmzp_mw_kstr(&r.w, "model", nm("coll"));
    call(&r, &rp);
    EXPECT(is_error(&rp, "conflict"), "created again: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "collections.create");
    nmzp_mw_kstr(&r.w, "name", "42");
    nmzp_mw_kstr(&r.w, "model", nm("coll"));
    call(&r, &rp);
    EXPECT(is_error(&rp, "invalid_name"), "a collection named 42: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "collections.create");
    nmzp_mw_kstr(&r.w, "name", nm("none"));
    nmzp_mw_kstr(&r.w, "model", nm("no-such-model"));
    call(&r, &rp);
    EXPECT(is_error(&rp, "not_found"), "a collection of no model: %s", WHY);
    reply_free(&rp);
    /* add, search */
    req_begin(&r, "collections.add");
    nmzp_mw_kstr(&r.w, "name", nm("docs"));
    coll_texts(&r, 3, texts);
    EXPECT(call(&r, &rp) == 0, "collections.add: %s", nmzp_error_message(&rp.e));
    it = nmzp_get(rp.v, "ids");
    EXPECT(it && it->n == 3 && it->items[0]->i == 0 && it->items[2]->i == 2 && int_of(nmzp_get(rp.v, "collection"), "items") == 3,
           "collections.add: ids 0, 1, 2 and 3 items");
    reply_free(&rp);
    req_begin(&r, "collections.search");
    nmzp_mw_kstr(&r.w, "name", nm("docs"));
    nmzp_mw_kstr(&r.w, "text", texts[1]);
    nmzp_mw_kint(&r.w, "k", 10);
    EXPECT(call(&r, &rp) == 0, "collections.search: %s", nmzp_error_message(&rp.e));
    h = nmzp_get(rp.v, "hits");
    EXPECT(h && h->n == 3 && nmzp_get_str(rp.v, "method") && !strcmp(nmzp_get_str(rp.v, "method"), "exact") &&
               int_of(h->items[0], "id") == 1 && nmzp_get_str(h->items[0], "text") &&
               !strcmp(nmzp_get_str(h->items[0], "text"), texts[1]),
           "collections.search k 10 of 3 items: %zu hits, exact, the text itself first", h ? h->n : 0);
    for (k = 0; k < h->n; k++) {
        EXPECT(nmzp_get_num(h->items[k], "score", &sc) && sc <= prev && sc <= 1.0001 && sc >= -1.0001,
               "hit %zu: score %g after %g (best first, within [-1, 1])", k, sc, prev);
        prev = sc;
    }
    nmzp_get_num(h->items[0], "score", &sc);
    EXPECT(sc > 0.999, "the text itself scores %g, not 1", sc);
    reply_free(&rp);
    /* a file: its collect job */
    for (i = 0; fn < sizeof file - 100; i++)
        fn += (size_t)snprintf(file + fn, sizeof file - fn, "line %d of the file says something.%s", i, i % 3 ? " " : "\n");
    req_begin(&r, "collections.upload");
    nmzp_mw_kstr(&r.w, "name", nm("docs"));
    nmzp_mw_kstr(&r.w, "file", "notes.txt");
    nmzp_mw_kint(&r.w, "size", (long long)fn);
    nmzp_mw_kint(&r.w, "chunk", 24);
    nmzp_mw_kint(&r.w, "overlap", 4);
    memset(&rp, 0, sizeof rp);
    rp.status = nmzp_call_upload_mem(&g_c, req_end(&r), file, fn, &rp.v, &rp.e);
    nmzp_buf_free(&r.b);
    EXPECT(rp.status == 0 && nmzp_get_str(nmzp_get(rp.v, "job"), "id"), "collections.upload: %s", nmzp_error_message(&rp.e));
    snprintf(jid, sizeof jid, "%s", nmzp_get_str(nmzp_get(rp.v, "job"), "id"));
    EXPECT(nmzp_get_str(nmzp_get(rp.v, "job"), "type") && !strcmp(nmzp_get_str(nmzp_get(rp.v, "job"), "type"), "collect"),
           "the upload's job is not of type collect");
    reply_free(&rp);
    job_end(jid, got, sizeof got);
    EXPECT(!strcmp(got, "succeeded"), "the collect job %s: %s", jid, got);
    EXPECT(simple("jobs.status", "id", jid, &rp) == 0, "jobs.status: %s", nmzp_error_message(&rp.e));
    added = int_of(nmzp_get(rp.v, "result"), "added");
    EXPECT(added > 5 && int_of(rp.v, "total") == (long long)fn && int_of(rp.v, "done") == (long long)fn &&
               nmzp_get_str(rp.v, "unit") && !strcmp(nmzp_get_str(rp.v, "unit"), "bytes") && nmzp_get_str(rp.v, "collection") &&
               !strcmp(nmzp_get_str(rp.v, "collection"), nm("docs")),
           "the collect job: %lld chunks added, %lld of %lld (%zu) %s", added, int_of(rp.v, "done"), int_of(rp.v, "total"), fn,
           nmzp_get_str(rp.v, "unit") ? nmzp_get_str(rp.v, "unit") : "?");
    reply_free(&rp);
    EXPECT(simple("collections.describe", "name", nm("docs"), &rp) == 0, "collections.describe: %s", nmzp_error_message(&rp.e));
    EXPECT(int_of(rp.v, "items") == 3 + added && int_of(rp.v, "sources") == 1 && int_of(rp.v, "size") > 0,
           "collections.describe: %lld items (%lld), %lld sources (1)", int_of(rp.v, "items"), 3 + added, int_of(rp.v, "sources"));
    reply_free(&rp);
    req_begin(&r, "collections.items");
    nmzp_mw_kstr(&r.w, "name", nm("docs"));
    nmzp_mw_kstr(&r.w, "source", "notes.txt");
    nmzp_mw_kint(&r.w, "limit", 2);
    EXPECT(call(&r, &rp) == 0, "collections.items: %s", nmzp_error_message(&rp.e));
    it = nmzp_get(rp.v, "items");
    EXPECT(it && it->n == 2 && nmzp_get_str(rp.v, "next"), "a page of 2 items of notes.txt and a next page");
    for (k = 0; k < it->n; k++) {
        long long s = int_of(it->items[k], "start"), e = int_of(it->items[k], "end");
        const nmzp_val *t = nmzp_get(it->items[k], "text");
        EXPECT(t && s >= 0 && e > s && (size_t)e <= fn && t->len == (size_t)(e - s) && !memcmp(t->s, file + s, t->len) &&
                   int_of(it->items[k], "line") >= 1,
               "item %zu: its text is not the file's bytes from start %lld to end %lld, on a line", k, s, e);
    }
    reply_free(&rp);
    EXPECT(simple("collections.sources", "name", nm("docs"), &rp) == 0, "collections.sources: %s", nmzp_error_message(&rp.e));
    it = nmzp_get(rp.v, "items");
    EXPECT(it && it->n == 1 && nmzp_get_str(it->items[0], "source") && !strcmp(nmzp_get_str(it->items[0], "source"), "notes.txt") &&
               int_of(it->items[0], "items") == added,
           "collections.sources: notes.txt with its %lld items", added);
    reply_free(&rp);
    req_begin(&r, "collections.upload_offset");
    nmzp_mw_kstr(&r.w, "name", nm("docs"));
    nmzp_mw_kint(&r.w, "size", 100);
    nmzp_mw_kstr(&r.w, "sha256", "0000000000000000000000000000000000000000000000000000000000000000");
    EXPECT(call(&r, &rp) == 0 && int_of(rp.v, "offset") == 0, "collections.upload_offset of nothing held: %s",
           nmzp_error_message(&rp.e));
    reply_free(&rp);
    EXPECT(simple("collections.list", NULL, NULL, &rp) == 0, "collections.list: %s", nmzp_error_message(&rp.e));
    it = nmzp_get(rp.v, "items");
    for (k = 0, n = 0; it && k < it->n; k++) n += nmzp_get_str(it->items[k], "name") && !strcmp(nmzp_get_str(it->items[k], "name"), nm("docs"));
    EXPECT(n == 1, "collections.list does not list %s", nm("docs"));
    reply_free(&rp);
    /* remove */
    req_begin(&r, "collections.remove");
    nmzp_mw_kstr(&r.w, "name", nm("docs"));
    nmzp_mw_key(&r.w, "ids");
    nmzp_mw_arr(&r.w);
    nmzp_mw_int(&r.w, 0);
    nmzp_mw_int(&r.w, 100000);
    nmzp_mw_end_arr(&r.w);
    EXPECT(call(&r, &rp) == 0 && int_of(rp.v, "removed") == 1 && nmzp_get(rp.v, "missing") && nmzp_get(rp.v, "missing")->n == 1,
           "collections.remove ids 0 and 100000: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
    req_begin(&r, "collections.remove");
    nmzp_mw_kstr(&r.w, "name", nm("docs"));
    nmzp_mw_kstr(&r.w, "source", "notes.txt");
    EXPECT(call(&r, &rp) == 0 && int_of(rp.v, "removed") == added, "collections.remove source notes.txt: %s",
           nmzp_error_message(&rp.e));
    reply_free(&rp);
    req_begin(&r, "collections.remove");
    nmzp_mw_kstr(&r.w, "name", nm("docs"));
    nmzp_mw_kstr(&r.w, "source", "notes.txt");
    call(&r, &rp);
    EXPECT(is_error(&rp, "not_found"), "removed again: %s", WHY);
    reply_free(&rp);
    if (has_cap("storage")) {
        EXPECT(simple("storage.usage", NULL, NULL, &rp) == 0 && int_of(rp.v, "collections") > 0,
               "storage.usage: collections %lld", int_of(rp.v, "collections"));
        reply_free(&rp);
    }
    /* delete: a dry run, then */
    for (i = 0; i < 2; i++) {
        req_begin(&r, "collections.delete");
        nmzp_mw_kstr(&r.w, "name", nm("docs"));
        if (!i) nmzp_mw_kbool(&r.w, "dry_run", 1);
        EXPECT(call(&r, &rp) == 0 && nmzp_get(rp.v, "deleted") && nmzp_get(rp.v, "deleted")->n == 1 && int_of(rp.v, "freed") > 0,
               "collections.delete%s: %s", i ? "" : " (dry run)", nmzp_error_message(&rp.e));
        reply_free(&rp);
        simple("collections.describe", "name", nm("docs"), &rp);
        if (i) EXPECT(is_error(&rp, "not_found"), "a deleted collection: %s", WHY);
        else EXPECT(rp.status == 0, "after a dry run the collection is gone");
        reply_free(&rp);
    }
    simple("models.delete", "name", nm("coll"), &rp);
    reply_free(&rp);
    /* a numeric model's stage_values: the position read (was -1) */
    if (has_cap("explore") && simple("models.describe", "name", nm("xor"), &rp) == 0) {
        reply_free(&rp);
        req_begin(&r, "models.stage_values");
        nmzp_mw_kstr(&r.w, "name", nm("xor"));
        nmzp_mw_key(&r.w, "inputs");
        nmzp_mw_arr(&r.w);
        nmzp_mw_float(&r.w, 1.0);
        nmzp_mw_float(&r.w, 0.0);
        nmzp_mw_end_arr(&r.w);
        nmzp_mw_kint(&r.w, "pos", -1);
        nmzp_mw_key(&r.w, "asks");
        nmzp_mw_arr(&r.w);
        nmzp_mw_map(&r.w);
        nmzp_mw_kint(&r.w, "stage", 0);
        nmzp_mw_kint(&r.w, "from", 0);
        nmzp_mw_kint(&r.w, "count", 1);
        nmzp_mw_end_map(&r.w);
        nmzp_mw_end_arr(&r.w);
        EXPECT(call(&r, &rp) == 0, "models.stage_values of xor: %s", nmzp_error_message(&rp.e));
        EXPECT(int_of(rp.v, "pos") == 0 && int_of(nmzp_at(nmzp_get(rp.v, "values"), 0), "pos") == 0,
               "a numeric model's pos -1: %lld in the answer (0)", int_of(rp.v, "pos"));
    }
    reply_free(&rp);
}

/* ------------------------- users, projects, settings, paging, the heartbeat, persistent jobs */

static int has_cap(const char *cap) { return nmzp_client_has(&g_c, cap); }

static void t_paging(void) {
    reply rp;
    req r;
    long long total = -1;
    const nmzp_val *it;
    if (!has_cap("paging")) {
        skip();
        return;
    }
    req_begin(&r, "jobs.list");
    nmzp_mw_kint(&r.w, "limit", 1);
    EXPECT(call(&r, &rp) == 0, "jobs.list limit 1: %s", nmzp_error_message(&rp.e));
    it = nmzp_get(rp.v, "items");
    EXPECT(it && it->type == NMZP_ARRAY && it->n <= 1, "jobs.list limit 1: more than one item");
    EXPECT(nmzp_get_int(rp.v, "total", &total) && total >= 0, "jobs.list: no total");
    EXPECT(nmzp_get(rp.v, "next") && (nmzp_is_nil(nmzp_get(rp.v, "next")) || nmzp_str(nmzp_get(rp.v, "next"))),
           "jobs.list: next is a str or nil");
    EXPECT(total <= 1 || nmzp_get_str(rp.v, "next"), "jobs.list: %lld jobs, one shown, but no next", total);
    if (total > 1) {
        char first[32];
        const char *cursor = nmzp_get_str(rp.v, "next"); /* (as it is: a cursor has no length) */
        reply r2;
        snprintf(first, sizeof first, "%s", nmzp_get_str(nmzp_at(it, 0), "id"));
        req_begin(&r, "jobs.list");
        nmzp_mw_kint(&r.w, "limit", 1);
        nmzp_mw_kstr(&r.w, "cursor", cursor);
        EXPECT(call(&r, &r2) == 0, "jobs.list with the cursor: %s", nmzp_error_message(&r2.e));
        EXPECT(nmzp_get(r2.v, "items")->n == 1 && strcmp(nmzp_get_str(nmzp_at(nmzp_get(r2.v, "items"), 0), "id"), first),
               "the next page repeats the first");
        reply_free(&r2);
    }
    reply_free(&rp);
    req_begin(&r, "jobs.list");
    nmzp_mw_kint(&r.w, "limit", 0);
    call(&r, &rp);
    EXPECT(is_error(&rp, "bad_request"), "limit 0: %s", WHY);
    reply_free(&rp);
    req_begin(&r, "models.list");
    nmzp_mw_kint(&r.w, "limit", 1);
    EXPECT(call(&r, &rp) == 0 && nmzp_get(rp.v, "items")->n <= 1, "models.list limit 1: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
}

static void t_heartbeat(void) {
    nmzp_client c;
    nmzp_frame_head h;
    nmzp_buf p;
    int k, hb;
    double t0;
    if (!has_cap("heartbeat")) {
        skip();
        return;
    }
    hb = g_c.heartbeat_s;
    EXPECT(hb > 0, "a server with the heartbeat says heartbeat_s in WELCOME");
    EXPECT(session(&c), "connect");
    t0 = nmzp_clock();
    nmzp_client_send(&c, NMZP_PING, 0, 0, "conformance", 11);
    nmzp_buf_init(&p);
    {
        nmzp_frame f;
        nmzp_frame_init(&f);
        c.ping_ms = 0;
        k = nmzp_client_recv(&c, &f, hb * 1000 + 500);
        h = f.h;
        nmzp_frame_free(&f);
    }
    nmzp_buf_free(&p);
    nmzp_client_free(&c);
    EXPECT(k == 1 && h.type == NMZP_PONG, "no PONG within heartbeat_s (%d s)", hb);
    EXPECT(nmzp_clock() - t0 <= hb + 0.5, "the PONG came after %.1f s, more than heartbeat_s", nmzp_clock() - t0);
}

/* a password hello for name; *salt and *iterations from the CHALLENGE; 1 = got one */
static int pw_challenge(raw *r, const char *name, unsigned char nc[32], unsigned char salt[64], size_t *sn, long long *it) {
    nmzp_buf p;
    nmzp_mw w;
    unsigned char pre[NMZP_PREFIX];
    nmzp_frame_head h;
    nmzp_val *v;
    const unsigned char *sp;
    int ok;
    if (!raw_open(r)) return 0;
    nmzp_random(nc, 32);
    nmzp_buf_init(&p);
    nmzp_prefix_put(pre, NMZP_PROTOCOL_MAJOR, 0);
    nmzp_buf_add(&p, pre, sizeof pre);
    nmzp_mw_init(&w, &p);
    nmzp_mw_map(&w);
    nmzp_mw_kstr(&w, "client", "nmz-conformance");
    nmzp_mw_kstr(&w, "version", NMZP_VERSION);
    nmzp_mw_kstr(&w, "auth", "password");
    nmzp_mw_kbin(&w, "nonce", nc, 32);
    nmzp_mw_kstr(&w, "user", name);
    nmzp_mw_end_map(&w);
    raw_send(r, NMZP_HELLO, 0, 0, p.data, p.len);
    nmzp_buf_clear(&p);
    if (raw_frame(r, &h, &p, 10000) != 1 || h.type != NMZP_CHALLENGE || h.id != 0) {
        nmzp_buf_free(&p);
        return failf("a password hello for '%s' got no CHALLENGE", name);
    }
    v = nmzp_decode(p.data, p.len, NULL, 0);
    nmzp_buf_free(&p);
    sp = nmzp_bin(nmzp_get(v, "salt"), sn);
    ok = sp && *sn >= NMZP_PW_SALT_MIN && *sn <= NMZP_PW_SALT_MAX && nmzp_get_int(v, "iterations", it) &&
         *it >= (long long)NMZP_PW_MIN_ITERATIONS && *it <= (long long)NMZP_PW_MAX_ITERATIONS;
    if (ok) memcpy(salt, sp, *sn);
    nmzp_val_free(v);
    return ok ? 1 : failf("the CHALLENGE's salt (16-64 bytes) or iterations (4096-10000000) are outside the limits");
}

static void t_password(void) {
    raw r;
    unsigned char nc[32], s1[64], s2[64];
    size_t n1 = 0, n2 = 0;
    long long i1 = 0, i2 = 0;
    char ghost[80];
    if (!strstr(g_c.auth_methods, "password")) {
        skip();
        return;
    }
    snprintf(ghost, sizeof ghost, "%s-nobody", g_prefix);
    EXPECT(pw_challenge(&r, ghost, nc, s1, &n1, &i1), "first challenge: %s", WHY);
    { /* a wrong proof: unauthorized, and the connection closes */
        nmzp_buf p;
        nmzp_mw w;
        unsigned char proof[32];
        nmzp_random(proof, sizeof proof);
        nmzp_buf_init(&p);
        nmzp_mw_init(&w, &p);
        nmzp_mw_map(&w);
        nmzp_mw_kbin(&w, "proof", proof, 32);
        nmzp_mw_end_map(&w);
        raw_send(&r, NMZP_PROOF, 0, 0, p.data, p.len);
        nmzp_buf_free(&p);
        EXPECT(raw_expect_error(&r, 0, "unauthorized", 1), "a wrong PROOF: %s", WHY);
    }
    raw_close(&r);
    EXPECT(pw_challenge(&r, ghost, nc, s2, &n2, &i2), "second challenge: %s", WHY);
    raw_close(&r);
    EXPECT(n1 == n2 && !memcmp(s1, s2, n1) && i1 == i2,
           "an unknown name gets the same salt and iterations every time (so names cannot be told apart)");
    if (g_user[0]) { /* a known account: the client's whole login, the server's proof checked */
        nmzp_client c;
        OWN_ERROR nmzp_error e = {0};
        nmzp_client_init(&c, g_host, g_port, "");
        nmzp_client_login(&c, g_user, g_password);
        EXPECT(nmzp_client_connect(&c, &e) == 0, "login as %s: %s", g_user, c.err);
        EXPECT(!strcmp(c.auth_used, "password") && c.default_project[0], "WELCOME: auth password and the default project");
        nmzp_client_free(&c);
    }
}

static void t_projects_settings(void) {
    reply rp;
    req r;
    if (!has_cap("settings") && !has_cap("projects")) {
        skip();
        return;
    }
    req_begin(&r, "projects.list");
    EXPECT(call(&r, &rp) == 0 && nmzp_get(rp.v, "items") && nmzp_get(rp.v, "items")->n >= 1,
           "projects.list: at least the default project (%s)", nmzp_error_message(&rp.e));
    reply_free(&rp);
    req_begin(&r, "models.list");
    nmzp_mw_kstr(&r.w, "project", nm("no-such-project"));
    call(&r, &rp);
    EXPECT(is_error(&rp, "not_found"), "a project one is no member of: %s", WHY);
    reply_free(&rp);
    if (has_cap("settings")) {
        const nmzp_val *q;
        req_begin(&r, "settings.show");
        EXPECT(call(&r, &rp) == 0, "settings.show: %s", nmzp_error_message(&rp.e));
        q = nmzp_get(nmzp_get(rp.v, "settings"), "quota_mb");
        EXPECT(q && nmzp_get(q, "value") && nmzp_get_str(q, "source"), "settings.show: quota_mb with its value and source");
        reply_free(&rp);
        req_begin(&r, "settings.set");
        nmzp_mw_kstr(&r.w, "key", "no_such_setting");
        nmzp_mw_kint(&r.w, "value", 1);
        call(&r, &rp);
        EXPECT(is_error(&rp, "bad_request"), "an unknown setting: %s", WHY);
        reply_free(&rp);
    }
}

static void t_batches_errors(void) {
    reply rp;
    req r;
    char id[32] = "";
    req_begin(&r, "jobs.status");
    nmzp_mw_kstr(&r.w, "id", "j999999999");
    call(&r, &rp);
    EXPECT(is_error(&rp, "not_found"), "an unknown job: %s", WHY);
    EXPECT(!strcmp(nmzp_error_job(&rp.e), "j999999999"), "the error names the job in details.job (got '%s')",
           nmzp_error_job(&rp.e));
    reply_free(&rp);
    if (!has_cap("batches")) {
        skip();
        return;
    }
    req_begin(&r, "batches.create");
    nmzp_mw_kstr(&r.w, "label", nm("batch"));
    EXPECT(call(&r, &rp) == 0 && nmzp_get_str(nmzp_get(rp.v, "batch"), "id"), "batches.create: %s", nmzp_error_message(&rp.e));
    snprintf(id, sizeof id, "%s", nmzp_get_str(nmzp_get(rp.v, "batch"), "id"));
    reply_free(&rp);
    req_begin(&r, "batches.status");
    nmzp_mw_kstr(&r.w, "id", id);
    EXPECT(call(&r, &rp) == 0, "batches.status: %s", nmzp_error_message(&rp.e));
    {
        long long jobs = -1, done = -1, total = -1;
        nmzp_get_int(rp.v, "jobs", &jobs);
        nmzp_get_int(rp.v, "done", &done);
        nmzp_get_int(rp.v, "total", &total);
        EXPECT(jobs == 0 && done == 0 && total == 0 && nmzp_get_str(rp.v, "state"), "a new batch: no jobs, done 0 of 0");
    }
    reply_free(&rp);
    req_begin(&r, "batches.list");
    EXPECT(call(&r, &rp) == 0 && nmzp_get(rp.v, "items") && nmzp_get(rp.v, "items")->n >= 1, "batches.list: %s", nmzp_error_message(&rp.e));
    reply_free(&rp);
}

/* -------------------------------------------------------------- main */

static int usage(void) {
    fprintf(stderr, "usage: nmz-conformance --host HOST[:PORT] [--token T] [--read-token T] [--user U --password P]\n"
                    "                       [--prefix P] [--verbose]\n"
                    "  (--password - reads it from NMZP_PASSWORD; a known account checks the whole password login)\n");
    return 2;
}

int main(int argc, char **argv) {
    const char *host = NULL;
    int i;
    unsigned char rnd[4];
    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--host") && i + 1 < argc) host = argv[++i];
        else if (!strcmp(argv[i], "--token") && i + 1 < argc) snprintf(g_token, sizeof g_token, "%s", argv[++i]);
        else if (!strcmp(argv[i], "--read-token") && i + 1 < argc) {
            snprintf(g_rtoken, sizeof g_rtoken, "%s", argv[++i]);
            g_have_read = 1;
        } else if (!strcmp(argv[i], "--prefix") && i + 1 < argc) snprintf(g_prefix, sizeof g_prefix, "%s", argv[++i]);
        else if (!strcmp(argv[i], "--verbose")) g_verbose = 1;
        else if (!strcmp(argv[i], "--user") && i + 1 < argc) snprintf(g_user, sizeof g_user, "%s", argv[++i]);
        else if (!strcmp(argv[i], "--password") && i + 1 < argc) {
            const char *pw = argv[++i];
            if (!strcmp(pw, "-")) pw = getenv("NMZP_PASSWORD") ? getenv("NMZP_PASSWORD") : "";
            g_password = pw;
        }
        else return usage();
    }
    if (!host || nmzp_parse_hostport(host, g_host, sizeof g_host, &g_port)) return usage();
    if (nmzp_net_init()) {
        fprintf(stderr, "error: the socket library did not start\n");
        return 2;
    }
    if (!g_prefix[0]) {
        char hex[9];
        nmzp_random(rnd, sizeof rnd);
        nmzp_hex(rnd, sizeof rnd, hex);
        snprintf(g_prefix, sizeof g_prefix, "cf%s", hex);
    }
    nmzp_client_init(&g_c, g_host, g_port, g_token);
    nmzp_client_program(&g_c, "nmz-conformance", NULL);
    g_c.timeout_ms = 120000;
    g_c.allow_no_auth = 1;
    printf("# NeuroMZ protocol %s conformance: %s:%d (names %s-*)\n", NMZP_PROTOCOL, g_host, g_port, g_prefix);
    run("greeting", t_greeting);
    run("handshake", t_handshake);
    run("authentication", t_auth);
    run("bad magic, versions, HTTP", t_magic_version);
    run("frames", t_frames);
    run("requests", t_requests);
    run("interleaved requests", t_interleaved);
    run("in flight, abort", t_inflight_abort);
    run("upload integrity", t_integrity);
    run("server", t_server);
    run("capabilities", t_capabilities);
    run("errors", t_errors);
    run("datasets", t_datasets);
    run("models", t_models);
    run("model files", t_model_files);
    run("training job and events", t_train_job);
    run("cancelling a job, unsubscribing", t_cancel);
    run("disconnects in streams", t_disconnects);
    run("listing jobs", t_job_list);
    run("save policy", t_save_policy);
    run("inference", t_inference);
    run("trace", t_trace);
    run("model ops", t_model_ops);
    run("job tags", t_job_tags);
    run("saved versions", t_model_versions);
    run("deleting models and versions", t_model_delete);
    run("renaming models with their versions", t_model_rename);
    run("copying a model or a version", t_model_copy);
    run("growing a model by blocks", t_model_grow);
    run("several validation datasets", t_train_validations);
    run("hold limits, batches refused whole", t_hold_limits);
    run("collapse warnings of training jobs", t_job_warnings);
    run("datasets derived with columns added or replaced", t_derive);
    run("chat sessions", t_chat);
    run("a text model's gates and attention, computed by the server", t_inspect);
    run("step-by-step generation: the next units after a sequence of ids (predict-ids)", t_predict_ids);
    run("the network explorer: stages, weights slices, a pass's values (explore)", t_explore);
    run("collections: embeddings, texts and vectors, search, a file's collect job (collections)", t_collections);
    run("training updates its model; jobs of a model gone; generation past its window and stopped", t_updates);
    run("views of a trace and a step, and a comparison's numbers, computed by the server", t_trace_views);
    run("requests and answers larger than a frame, as streams", t_large_messages);
    run("messages past the limits, split (split-messages)", t_split_messages);
    run("sizes past 2^31-1 (wide-sizes)", t_wide_sizes);
    run("imports", t_import);
    run("no fixed limits: tags, validations, an import's files, names", t_no_fixed_limits);
    run("queue: pause, resume, move", t_job_queue);
    run("metrics: checkpoints, history", t_job_metrics);
    run("storage", t_storage);
    run("permissions", t_permissions);
    run("paging", t_paging);
    run("heartbeat", t_heartbeat);
    run("password login", t_password);
    run("projects, settings", t_projects_settings);
    run("batches, errors naming the job", t_batches_errors);
    run("datasets parsed once, several files, columns, windows, predict and importance jobs", t_studies);
    run("idle timeout", t_idle);
    run("cleanup", t_cleanup);
    printf("1..%d\n# %d passed, %d failed, %d skipped\n", g_n, g_pass, g_fail, g_skip);
    nmzp_client_free(&g_c);
    return g_fail ? 1 : 0;
}
