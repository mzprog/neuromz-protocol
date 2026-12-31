/* client.c — a client of the NeuroMZ protocol: the handshake and its authentication
 * (PROTOCOL §5, §6), frames in and out, and calls — one request and its
 * answer, uploads and downloads in DATA frames with their END (§8), and
 * subscriptions (§9). One request at a time per nmzp_client; frames of
 * other requests are dropped. PING is answered as frames are read. */
#include "nmzp.h"

#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHUNK (256u * 1024u) /* DATA frames we send */
#define OLD_NAME_MAX 64 /* a server before no-fixed-limits (2.3's round 5c): its names (§1), a user's too, had at most 64 */
#define HEARTBEAT "nmzp heartbeat" /* the payload of our heartbeat's PINGs: only their PONGs are taken here */

void nmzp_frame_init(nmzp_frame *f) {
    memset(f, 0, sizeof *f);
    nmzp_buf_init(&f->payload);
}

void nmzp_frame_free(nmzp_frame *f) { nmzp_buf_free(&f->payload); }

/* ------------------------------------------------- texts of any length */

static char empty[1]; /* what a text without memory of its own points to ("") */
static char lost[1];  /* ... and a program's text that found no memory ("" too): connecting then fails, "out of memory" */

/* the formatted text in memory of its own (NULL without it); an argument may be the text it replaces */
static char *format_text(const char *fmt, va_list ap) {
    va_list again;
    char *t;
    int n;
    va_copy(again, ap);
    n = vsnprintf(NULL, 0, fmt, again);
    va_end(again);
    if (n < 0 || !(t = malloc((size_t)n + 1))) return NULL;
    vsnprintf(t, (size_t)n + 1, fmt, ap);
    return t;
}

/* *at = t, freeing what it was ("" for NULL: no memory) */
static void put_text(char **at, char *t) {
    if (*at && *at != empty && *at != lost) free(*at);
    *at = t ? t : empty;
}

/* a text the program gives, whole: without memory for it, `lost` (and the next connection fails) */
static void given_text(char **at, const char *s) {
    size_t n = strlen(s ? s : "");
    char *t = n ? malloc(n + 1) : NULL;
    if (t) memcpy(t, s, n + 1);
    put_text(at, t);
    if (n && !t) *at = lost;
}

static void text_of(char **at, const char *s) {
    size_t n = strlen(s ? s : "");
    char *t = malloc(n + 1);
    if (t) memcpy(t, s ? s : "", n + 1);
    put_text(at, t);
}

const char *nmzp_error_message(const nmzp_error *e) { return e && e->text ? e->text : ""; }
const char *nmzp_error_job(const nmzp_error *e) { return e && e->job_id ? e->job_id : ""; }

void nmzp_error_clear(nmzp_error *e) {
    if (!e) return;
    if (e->text && e->text != empty) free(e->text);
    free(e->job_id);
    memset(e, 0, sizeof *e);
}

static void error_v(nmzp_error *e, int code, const char *name, const char *fmt, va_list ap) {
    char *t = format_text(fmt, ap);
    if (e->text && e->text != empty) free(e->text);
    e->text = t ? t : NULL;
    if (!t) text_of(&e->text, "out of memory");
    e->code = code;
    snprintf(e->name, sizeof e->name, "%s", name); /* (§11's names: the longest is 20 bytes) */
    free(e->job_id);
    e->job_id = NULL;
    e->retry_after_s = 0;
}

void nmzp_error_say(nmzp_error *e, const char *fmt, ...) {
    va_list ap;
    char *t;
    if (!e) return;
    va_start(ap, fmt);
    t = format_text(fmt, ap);
    va_end(ap);
    if (e->text && e->text != empty) free(e->text);
    e->text = t;
    if (!t) text_of(&e->text, "out of memory");
}

void nmzp_error_set(nmzp_error *e, int code, const char *name, const char *fmt, ...) {
    va_list ap;
    if (!e) return;
    va_start(ap, fmt);
    error_v(e, code, name, fmt, ap);
    va_end(ap);
}

/* why the call failed, in c->err */
static void client_err(nmzp_client *c, const char *fmt, ...)
#if defined(__GNUC__) || defined(__clang__)
    __attribute__((format(printf, 2, 3)))
#endif
    ;
static void client_err(nmzp_client *c, const char *fmt, ...) {
    va_list ap;
    char *t;
    va_start(ap, fmt);
    t = format_text(fmt, ap);
    va_end(ap);
    if (t) put_text(&c->err, t);
    else text_of(&c->err, "out of memory");
}

void nmzp_client_init(nmzp_client *c, const char *host, int port, const char *token) {
    memset(c, 0, sizeof *c);
    snprintf(c->host, sizeof c->host, "%s", host ? host : "127.0.0.1"); /* (a DNS name: at most 253 bytes) */
    c->port = port > 0 ? port : NMZP_DEFAULT_PORT;
    c->password = c->server = c->server_version = c->session = empty;
    c->permissions = c->capabilities = c->auth_methods = c->err = empty;
    c->token = c->login = c->client_name = c->client_version = c->user = c->default_project = empty;
    given_text(&c->token, token);
    given_text(&c->client_name, "nmzp");
    given_text(&c->client_version, NMZP_VERSION);
    c->timeout_ms = 30000;
    c->connect_timeout_ms = 10000; /* a host that does not answer is said in 10 s, not after the reply timeout */
    c->ping_ms = 2000;
    c->lost_ms = 10000;
    c->send_stall_ms = 10000;
    c->max_message_in = NMZP_MAX_MESSAGE;
    c->wide_sizes_in = 1; /* nmzp reads every int whole (long long); a program that cuts sizes clears it */
    c->max_values_in = c->max_values_out = NMZP_MAX_VALUES; /* (1.3.0: payload-limits) */
    c->max_depth_in = c->max_depth_out = NMZP_MAX_DEPTH;
    c->split_in = 1; /* (1.3.0 of round 6a: split-messages) nmzp joins split messages */
    c->sock = NMZP_NO_SOCKET;
    nmzp_buf_init(&c->rx);
}

void nmzp_client_set_limits(nmzp_client *c, uint64_t max_values, int64_t max_depth) {
    c->max_values_in = max_values > 0 ? max_values : NMZP_MAX_VALUES;
    c->max_depth_in = max_depth > 0 ? max_depth : NMZP_MAX_DEPTH;
}

void nmzp_client_limits_out(const nmzp_client *c, uint64_t *max_values, int64_t *max_depth) {
    if (max_values) *max_values = c->max_values_out > 0 ? c->max_values_out : NMZP_MAX_VALUES;
    if (max_depth) *max_depth = c->max_depth_out > 0 ? c->max_depth_out : NMZP_MAX_DEPTH;
}

/* the connection is no more (what c knows stays, for reconnecting) */
static void drop(nmzp_client *c) {
    if (c->sock != NMZP_NO_SOCKET) nmzp_close(c->sock);
    c->sock = NMZP_NO_SOCKET;
    c->connected = 0;
    c->split = 0; /* (said again by the next WELCOME) */
    nmzp_buf_free(&c->rx);
}

void nmzp_client_close(nmzp_client *c) { drop(c); }

void nmzp_client_free(nmzp_client *c) {
    char **all[] = {&c->password, &c->server, &c->server_version, &c->session, &c->permissions, &c->capabilities,
                    &c->auth_methods, &c->err, &c->token, &c->login, &c->client_name, &c->client_version, &c->user,
                    &c->default_project};
    size_t i;
    drop(c);
    for (i = 0; i < sizeof all / sizeof *all; i++) put_text(all[i], NULL);
}

uint32_t nmzp_client_id(nmzp_client *c) {
    if (++c->next_id == 0) c->next_id = 1;
    return c->next_id;
}

static void set_err(nmzp_client *c, nmzp_error *e, const char *msg) {
    if (e) nmzp_error_set(e, -1, "connection", "%s", msg); /* (first: msg may be c->err) */
    client_err(c, "%s", msg);
}

/* the connection failed: close it (the next call reconnects) */
static int broken(nmzp_client *c, nmzp_error *e, const char *msg) {
    set_err(c, e, msg);
    drop(c);
    return -1;
}

/* bytes out: a send the server does not take waits while the server shows it lives, what it sends read into rx
 * meanwhile (a server whose reader waits on its disk sends PING, §10). Nothing out and nothing in for send_stall_ms is
 * a lost connection (-2). While rx holds a frame's worth unread, what comes waits in the system. */
static int send_out(nmzp_client *c, const void *p, size_t n) {
    const char *b = (const char *)p;
    double quiet = nmzp_clock();
    size_t hold = (size_t)(c->max_frame_out > NMZP_MIN_FRAME ? c->max_frame_out : NMZP_MIN_FRAME) + NMZP_FRAME_HEADER;
    while (n > 0) {
        int heard = 0;
        int64_t k = nmzp_send_some(c->sock, b, n, 250, c->rx.len < hold ? &heard : NULL);
        double now = nmzp_clock();
        if (k < 0) return -1;
        if (k > 0) {
            b += k;
            n -= (size_t)k;
            quiet = now;
            continue;
        }
        if (heard) {
            char tmp[65536];
            int64_t got = nmzp_recv(c->sock, tmp, sizeof tmp, 0);
            if (got == 0 || got == -1) return -1; /* closed */
            if (got > 0) {
                if (nmzp_buf_add(&c->rx, tmp, (size_t)got)) return -1;
                c->last_rx = quiet = now;
            }
            continue;
        }
        if (c->send_stall_ms > 0 && (now - quiet) * 1000.0 >= c->send_stall_ms) return -2;
    }
    return 0;
}

int nmzp_client_send(nmzp_client *c, int type, int flags, uint32_t id, const void *p, size_t n) {
    unsigned char small[NMZP_FRAME_HEADER + 4096];
    int r;
    if (c->sock == NMZP_NO_SOCKET || n > 0xffffffffu) return -1;
    nmzp_head_encode(small, type, flags, id, (uint32_t)n);
    if (n <= sizeof small - NMZP_FRAME_HEADER) { /* one write: header and payload in one segment */
        if (n) memcpy(small + NMZP_FRAME_HEADER, p, n);
        r = send_out(c, small, NMZP_FRAME_HEADER + n);
    } else {
        r = send_out(c, small, NMZP_FRAME_HEADER);
        if (r == 0) r = send_out(c, p, n);
    }
    if (r == -2) {
        client_err(c,
                 "sending to %s:%d stalled: nothing went out and nothing came in for %d s, so the connection is lost "
                 "(the network, or the server)",
                 c->host, c->port, (c->send_stall_ms + 999) / 1000);
        return -1;
    }
    if (r) {
        client_err(c, "sending to %s:%d failed: the connection is gone", c->host, c->port);
        return -1;
    }
    return 0;
}

int nmzp_client_recv(nmzp_client *c, nmzp_frame *f, int timeout_ms) {
    double entered = nmzp_clock(), deadline = entered + timeout_ms / 1000.0;
    uint32_t max = c->connected ? (c->max_frame_out > NMZP_MIN_FRAME ? c->max_frame_out : NMZP_MIN_FRAME) : NMZP_HANDSHAKE_MAX;
    if (c->sock == NMZP_NO_SOCKET) {
        client_err(c, "not connected");
        return -1;
    }
    for (;;) {
        nmzp_frame_head h;
        const unsigned char *payload;
        size_t used;
        int code = 0, r = nmzp_frame_next(c->rx.data ? c->rx.data : "", c->rx.len, max, &h, &payload, &used, &code);
        if (r < 0) {
            client_err(c, "%s:%d sent a bad frame (%s)", c->host, c->port,
                     nmzp_error_name(code) ? nmzp_error_name(code) : "?");
            return -1;
        }
        if (r == 1) {
            f->h = h;
            nmzp_buf_clear(&f->payload);
            if (nmzp_buf_add(&f->payload, payload, h.length)) {
                client_err(c, "out of memory");
                return -1;
            }
            nmzp_buf_consume(&c->rx, used);
            if (h.type == NMZP_PING && c->connected) { /* §10: answered at once, not returned */
                if (nmzp_client_send(c, NMZP_PONG, 0, h.id, f->payload.data, f->payload.len)) return -1;
                continue;
            }
            if (h.type == NMZP_PONG && c->connected && h.id == 0 && f->payload.len == sizeof HEARTBEAT - 1 &&
                !memcmp(f->payload.data, HEARTBEAT, sizeof HEARTBEAT - 1))
                continue; /* the answer to our own heartbeat: it arrived, that is all */
            return 1;
        }
        {
            char tmp[65536];
            /* silence counts from the last frame, or from when this wait began: an idle spell before is not silence */
            double now = nmzp_clock(), left = deadline - now, quiet = now - (c->last_rx > entered ? c->last_rx : entered);
            int64_t k;
            int wait;
            /* §10, the heartbeat: after ping_ms of silence a PING, and silence for lost_ms is a lost connection
             * (a server, however busy, answers PING at once) */
            int beat = c->connected && c->ping_ms > 0 && timeout_ms != 0;
            if (beat && quiet * 1000 >= c->lost_ms) {
                client_err(c,
                         "the connection to %s:%d was lost: nothing arrived for %.0f s, not even an answer to PING (the "
                         "network, or the server's machine, is down)",
                         c->host, c->port, quiet);
                return -1;
            }
            if (beat && quiet * 1000 >= c->ping_ms && now - c->last_ping >= c->ping_ms / 1000.0) {
                if (nmzp_client_send(c, NMZP_PING, 0, 0, HEARTBEAT, sizeof HEARTBEAT - 1)) return -1;
                c->last_ping = now;
            }
            if (c->interrupt && timeout_ms != 0) { /* Ctrl-C: said once each time the flag is set (to a wait, not a poll) */
                if (!*c->interrupt) c->interrupted = 0;
                else if (!c->interrupted) return c->interrupted = 1, 2;
            }
            /* timeout 0 still looks once at the socket (a poll) */
            wait = timeout_ms < 0 ? 3600000 : left > 0 ? (int)(left * 1000) + 1 : 0;
            if (beat && wait > c->ping_ms / 2) wait = c->ping_ms / 2 > 0 ? c->ping_ms / 2 : 1; /* wake up to beat */
            if (c->interrupt && wait > 100) wait = 100; /* wake up to look at the flag */
            k = nmzp_recv(c->sock, tmp, sizeof tmp, wait);
            if (k == -2) {
                if (timeout_ms < 0 || nmzp_clock() < deadline) continue;
                return 0;
            }
            c->last_rx = nmzp_clock();
            if (k <= 0) {
                client_err(c, "%s:%d closed the connection%s", c->host, c->port,
                         c->rx.len ? " in the middle of a frame" : "");
                return -1;
            }
            if (nmzp_buf_add(&c->rx, tmp, (size_t)k)) {
                client_err(c, "out of memory");
                return -1;
            }
        }
    }
}

/* an ERROR payload into e */
static void read_error(const nmzp_buf *payload, nmzp_error *e) {
    nmzp_val *v = nmzp_decode(payload->data, payload->len, NULL, 0);
    long long code = 0;
    int c = v && nmzp_get_int(v, "code", &code) ? (int)code : NMZP_E_INTERNAL;
    nmzp_error_set(e, c, nmzp_get_str(v, "name") ? nmzp_get_str(v, "name") : nmzp_error_name(c) ? nmzp_error_name(c) : "?",
                   "%s", nmzp_get_str(v, "message") ? nmzp_get_str(v, "message") : "");
    { /* details the protocol defines (§11): the job it is about, when to try again */
        const nmzp_val *d = nmzp_get(v, "details");
        long long ra = 0;
        const char *job = nmzp_get_str(d, "job");
        if (job && job[0]) { /* (whole: it was cut at 23 bytes) */
            size_t n = strlen(job);
            free(e->job_id);
            if ((e->job_id = malloc(n + 1)) != NULL) memcpy(e->job_id, job, n + 1);
        }
        if (nmzp_get_int(d, "retry_after_s", &ra) && ra > 0) e->retry_after_s = (int64_t)ra;
    }
    nmzp_val_free(v);
}

/* ------------------------------------------------------- the handshake */

/* the array's words, "a,b,c", in *out (whole; "" without memory) */
static int join_strs(const nmzp_val *arr, char **out) {
    size_t i, n = 1, w = 0;
    char *t;
    put_text(out, NULL);
    if (!arr || arr->type != NMZP_ARRAY) return 0;
    for (i = 0; i < arr->n; i++)
        if (nmzp_str(arr->items[i])) n += strlen(nmzp_str(arr->items[i])) + 1;
    if (!(t = malloc(n))) return 1;
    t[0] = '\0';
    for (i = 0; i < arr->n; i++) {
        const char *s = nmzp_str(arr->items[i]);
        size_t l;
        if (!s) continue;
        if (w) t[w++] = ',';
        l = strlen(s);
        memcpy(t + w, s, l + 1);
        w += l;
    }
    put_text(out, t);
    return 1;
}

/* word in a comma-separated list: 1 */
static int has_word(const char *list, const char *word) {
    size_t n = strlen(word);
    const char *p = list;
    while (p && *p) {
        const char *comma = strchr(p, ',');
        size_t l = comma ? (size_t)(comma - p) : strlen(p);
        if (l == n && !strncmp(p, word, n)) return 1;
        p = comma ? comma + 1 : NULL;
    }
    return 0;
}

int nmzp_client_has(const nmzp_client *c, const char *capability) { return has_word(c->capabilities, capability); }

int nmzp_client_size_fits(nmzp_client *c, const char *what, long long v, nmzp_error *e) {
    if (c->wide_sizes || (v <= NMZP_NARROW_MAX && v >= -NMZP_NARROW_MAX - 1)) return 1;
    client_err(c,
               "%s of %lld is past 2^31-1 (2147483647), which the server at %s:%d (%s %s) cannot read: the server does "
               "not have the capability wide-sizes",
               what && what[0] ? what : "a size", v, c->host, c->port, c->server[0] ? c->server : "?",
               c->server_version[0] ? c->server_version : "?");
    if (e) nmzp_error_set(e, NMZP_E_PAYLOAD_TOO_LARGE, "payload_too_large", "%s", c->err);
    return 0;
}

void nmzp_client_login(nmzp_client *c, const char *user, const char *password) {
    given_text(&c->login, user); /* (whole: it was cut at 64 bytes) */
    given_text(&c->password, password);
    memset(&c->pw_key, 0, sizeof c->pw_key); /* the keys belong to the old password */
    c->pw_salt_n = 0;
    c->pw_iterations = 0;
}

void nmzp_client_program(nmzp_client *c, const char *name, const char *version) {
    if (name) given_text(&c->client_name, name); /* (whole: they were cut at 64 and 32 bytes; a server before 2.3 cuts
                                                  * them in its log, and takes the HELLO) */
    if (version) given_text(&c->client_version, version);
}

/* *m = the formatted text (NULL without memory), freeing what it was */
static void say(char **m, const char *fmt, ...)
#if defined(__GNUC__) || defined(__clang__)
    __attribute__((format(printf, 2, 3)))
#endif
    ;
static void say(char **m, const char *fmt, ...) {
    va_list ap;
    char *t;
    va_start(ap, fmt);
    t = format_text(fmt, ap);
    va_end(ap);
    free(*m);
    *m = t;
}

static int nmzp_client_connect_in(nmzp_client *c, nmzp_error *e) {
    char err[400], *msg = NULL; /* (the message has its own memory: the server's words in it are whole) */
    nmzp_frame f;
    nmzp_val *g = NULL, *wv = NULL;
    nmzp_buf hello;
    nmzp_mw w;
    unsigned char key[32], kid[8], nc[32], proof[32], expect[32], ns[32], prefix[NMZP_PREFIX];
    const unsigned char *nonce;
    size_t nn = 0;
    const char *auth;
    long long mf = 0, minmaj = 2, v;
    int major = 0, minor = 0, r, use_auth, method = 0;
    nmzp_error_clear(e);
    drop(c);
    if (c->token == lost || c->login == lost || c->password == lost || c->client_name == lost ||
        c->client_version == lost) { /* (a text the program gave found no memory) */
        set_err(c, e, "out of memory");
        return -1;
    }
    nmzp_buf_init(&c->rx);
    c->sock = nmzp_connect(c->host, c->port, c->connect_timeout_ms > 0 ? c->connect_timeout_ms : c->timeout_ms, err,
                           sizeof err);
    c->last_rx = c->last_ping = nmzp_clock();
    if (c->sock == NMZP_NO_SOCKET) {
        say(&msg, "cannot connect to %s:%d: %s", c->host, c->port, err);
        set_err(c, e, msg ? msg : "out of memory");
        free(msg);
        return -1;
    }
    nmzp_frame_init(&f);
    nmzp_buf_init(&hello);
    /* the greeting */
    r = nmzp_client_recv(c, &f, c->timeout_ms);
    if (r != 1) {
        if (r == 0)
            say(&msg,
                     "%s:%d sent no greeting within %d s: it is not a NeuroMZ server",
                     c->host, c->port, c->timeout_ms / 1000);
        else say(&msg, "%s", r == 2 ? "interrupted" : c->err);
        goto fail;
    }
    if (f.h.type == NMZP_ERROR && f.h.id == 0) {
        read_error(&f.payload, e);
        client_err(c, "%s:%d refused the connection: %s: %s", c->host, c->port, e->name, nmzp_error_message(e));
        nmzp_frame_free(&f);
        drop(c);
        return -1;
    }
    if (f.h.type != NMZP_GREETING || nmzp_prefix_get(f.payload.data, f.payload.len, &major, &minor)) {
        say(&msg, "%s:%d is not a NeuroMZ server (no protocol greeting)", c->host, c->port);
        goto fail;
    }
    g = nmzp_decode(f.payload.data + NMZP_PREFIX, f.payload.len - NMZP_PREFIX, err, sizeof err);
    if (!g) {
        say(&msg, "%s:%d sent a greeting this client cannot read: %s", c->host, c->port, err);
        goto fail;
    }
    nmzp_get_int(g, "min_major", &minmaj);
    if (NMZP_PROTOCOL_MAJOR < minmaj || NMZP_PROTOCOL_MAJOR > major) {
        say(&msg, "the server at %s:%d speaks protocol %lld.x to %d.%d; this client speaks %s", c->host,
                 c->port, minmaj, major, minor, NMZP_PROTOCOL);
        goto fail;
    }
    c->major = NMZP_PROTOCOL_MAJOR;
    c->minor = major == NMZP_PROTOCOL_MAJOR && minor < NMZP_PROTOCOL_MINOR ? minor : NMZP_PROTOCOL_MINOR;
    text_of(&c->server, nmzp_get_str(g, "server") ? nmzp_get_str(g, "server") : "?");
    text_of(&c->server_version, nmzp_get_str(g, "version") ? nmzp_get_str(g, "version") : "?");
    join_strs(nmzp_get(g, "capabilities"), &c->capabilities);
    c->wide_sizes = nmzp_client_has(c, "wide-sizes"); /* §4.5: it reads sizes of data past 2^31-1 whole */
    if (!nmzp_get_int(g, "max_frame", &mf) || mf < (long long)NMZP_MIN_FRAME || mf > 0xffffffffLL) mf = NMZP_MIN_FRAME;
    c->max_frame = (uint32_t)mf;
    auth = nmzp_get_str(g, "auth");
    nonce = nmzp_bin(nmzp_get(g, "nonce"), &nn);
    if (nmzp_get(g, "auth_methods")) join_strs(nmzp_get(g, "auth_methods"), &c->auth_methods);
    else text_of(&c->auth_methods, auth && strcmp(auth, "none") ? auth : "");
    if (!auth || (c->auth_methods[0] && (!nonce || nn != 32))) {
        say(&msg, "%s:%d sent a greeting without auth or nonce", c->host, c->port);
        goto fail;
    }
    /* the method (§6): a token, else a password, else none */
    if (c->token[0] && has_word(c->auth_methods, "hmac-sha256")) method = 1;
    else if (!c->token[0] && c->login[0] && has_word(c->auth_methods, "password")) method = 2;
    else if (!c->auth_methods[0]) method = 0;
    else {
        if (c->login[0] && !c->token[0])
            say(&msg, "%s:%d does not take passwords (it authenticates with tokens only): use `token =`", c->host,
                     c->port);
        else if (c->token[0] && has_word(c->auth_methods, "password"))
            say(&msg, "%s:%d takes passwords only, not tokens: use `user =`", c->host, c->port);
        else if (c->auth_methods[0] && !has_word(c->auth_methods, "hmac-sha256") && !has_word(c->auth_methods, "password"))
            say(&msg, "%s:%d asks for authentication by '%s', which this client does not know", c->host,
                     c->port, c->auth_methods);
        else
            say(&msg, "%s:%d needs a token or a user (`token =` or `user =` in the profile)", c->host, c->port);
        goto fail;
    }
    if (method == 0 && (c->token[0] || c->login[0]) && !c->allow_no_auth) {
        say(&msg,
                 "%s:%d does not authenticate clients (auth = none), but this client has a %s: it stops, since "
                 "anyone on the path could pose as that server. Remove the %s to use it.",
                 c->host, c->port, c->token[0] ? "token" : "password", c->token[0] ? "token" : "user");
        goto fail;
    }
    if (method == 2 && strlen(c->login) > OLD_NAME_MAX && !nmzp_client_has(c, "no-fixed-limits")) {
        /* a server before no-fixed-limits (2.3's round 5c) takes a user name of at most 64 characters: a longer one is
         * not sent, and refused as that server would refuse it (it refused the HELLO: "not a valid name") */
        nmzp_error ue = {0};
        nmzp_error_set(&ue, NMZP_E_BAD_REQUEST, "bad_request",
                       "the user name '%s' has %zu characters, more than the server at %s:%d (%s %s) takes (a name of at "
                       "most 64 characters): the server does not have the capability no-fixed-limits",
                       c->login, strlen(c->login), c->host, c->port, c->server, c->server_version);
        client_err(c, "%s:%d: %s: %s", c->host, c->port, ue.name, nmzp_error_message(&ue));
        if (e) {
            nmzp_error_clear(e);
            *e = ue;
        } else {
            nmzp_error_clear(&ue);
        }
        nmzp_val_free(g);
        nmzp_buf_free(&hello);
        nmzp_frame_free(&f);
        drop(c);
        return -1;
    }
    c->server_auth = method != 0;
    use_auth = method;
    snprintf(c->auth_used, sizeof c->auth_used, "%s", method == 1 ? "hmac-sha256" : method == 2 ? "password" : "none");
    /* the hello */
    nmzp_prefix_put(prefix, c->major, c->minor);
    nmzp_buf_add(&hello, prefix, sizeof prefix);
    nmzp_mw_init(&w, &hello);
    nmzp_mw_map(&w);
    nmzp_mw_kstr(&w, "client", c->client_name); /* (whole: a server before 2.3 cuts them in its log, and takes them) */
    nmzp_mw_kstr(&w, "version", c->client_version);
    nmzp_mw_kstr(&w, "auth", c->auth_used);
    if (method) {
        memcpy(ns, nonce, 32);
        if (nmzp_random(nc, sizeof nc)) {
            say(&msg, "the system's random generator failed");
            goto fail;
        }
        nmzp_mw_kbin(&w, "nonce", nc, 32);
    }
    if (method == 1) {
        nmzp_auth_key(c->token, strlen(c->token), key);
        nmzp_auth_key_id(key, kid);
        nmzp_auth_proof(key, 0, ns, nc, proof);
        nmzp_mw_kbin(&w, "key_id", kid, 8);
        nmzp_mw_kbin(&w, "proof", proof, 32);
    } else if (method == 2) {
        nmzp_mw_kstr(&w, "user", c->login);
    }
    if (c->max_frame_in >= (int)NMZP_MIN_FRAME) nmzp_mw_kint(&w, "max_frame", c->max_frame_in);
    if (c->max_message_in > 0 && c->max_message_in <= INT64_MAX && nmzp_client_has(c, "large-messages"))
        nmzp_mw_kint(&w, "max_message", (long long)c->max_message_in);
    if (c->wide_sizes_in && c->wide_sizes) nmzp_mw_kbool(&w, "wide_sizes", 1); /* §4.5: so may its answers */
    if (nmzp_client_has(c, "payload-limits")) { /* (1.3.0) more than the defaults: said, so the server may send them */
        if (c->max_values_in > NMZP_MAX_VALUES && c->max_values_in <= INT64_MAX)
            nmzp_mw_kint(&w, "max_values", (long long)c->max_values_in);
        if (c->max_depth_in > NMZP_MAX_DEPTH) nmzp_mw_kint(&w, "max_depth", (long long)c->max_depth_in);
    }
    if (c->split_in && nmzp_client_has(c, "split-messages")) nmzp_mw_kbool(&w, "split", 1); /* (1.3.0 of round 6a) */
    nmzp_mw_end_map(&w);
    if (nmzp_mw_done(&w) || nmzp_client_send(c, NMZP_HELLO, 0, 0, hello.data, hello.len)) {
        say(&msg, "%s", c->err[0] ? c->err : "cannot send the hello");
        goto fail;
    }
    /* the challenge and the proof (password, §5.5) */
    if (method == 2) {
        nmzp_val *cv;
        size_t sn = 0;
        const unsigned char *salt;
        long long it = 0;
        nmzp_buf pb;
        nmzp_mw pw;
        r = nmzp_client_recv(c, &f, c->timeout_ms);
        if (r != 1) {
            say(&msg, "%s", r == 2 ? "interrupted" : r == 0 ? "no answer to the hello in time" : c->err);
            goto fail;
        }
        if (f.h.type == NMZP_ERROR) goto refused;
        if (f.h.type != NMZP_CHALLENGE || f.h.id != 0 || !(cv = nmzp_decode(f.payload.data, f.payload.len, err, sizeof err))) {
            say(&msg, "%s:%d answered a password hello with a %s frame, not a CHALLENGE", c->host, c->port,
                     nmzp_frame_name(f.h.type) ? nmzp_frame_name(f.h.type) : "bad");
            goto fail;
        }
        salt = nmzp_bin(nmzp_get(cv, "salt"), &sn);
        if (!salt || sn < NMZP_PW_SALT_MIN || sn > NMZP_PW_SALT_MAX || !nmzp_get_int(cv, "iterations", &it) ||
            it < (long long)NMZP_PW_MIN_ITERATIONS || it > (long long)NMZP_PW_MAX_ITERATIONS) {
            nmzp_val_free(cv);
            say(&msg,
                     "%s:%d sent a password challenge outside the protocol's limits (salt 16-64 bytes, 4096 to 10000000 "
                     "iterations): it is refused",
                     c->host, c->port);
            goto fail;
        }
        if (c->pw_iterations != (uint32_t)it || c->pw_salt_n != sn || memcmp(c->pw_salt, salt, sn)) {
            nmzp_pw_keys(c->password, strlen(c->password), salt, sn, (uint32_t)it, &c->pw_key); /* the slow part */
            memcpy(c->pw_salt, salt, sn);
            c->pw_salt_n = sn;
            c->pw_iterations = (uint32_t)it; /* (at most NMZP_PW_MAX_ITERATIONS: checked above) */
        }
        nmzp_val_free(cv);
        nmzp_pw_proof(&c->pw_key, ns, nc, c->pw_salt, c->pw_salt_n, c->pw_iterations, c->login, proof);
        nmzp_buf_init(&pb);
        nmzp_mw_init(&pw, &pb);
        nmzp_mw_map(&pw);
        nmzp_mw_kbin(&pw, "proof", proof, 32);
        nmzp_mw_end_map(&pw);
        r = nmzp_mw_done(&pw) || nmzp_client_send(c, NMZP_PROOF, 0, 0, pb.data, pb.len);
        nmzp_buf_free(&pb);
        if (r) {
            say(&msg, "%s", c->err[0] ? c->err : "cannot send the proof");
            goto fail;
        }
    }
    /* the welcome */
    r = nmzp_client_recv(c, &f, c->timeout_ms);
    if (r != 1) {
        say(&msg, "%s", r == 2 ? "interrupted" : r == 0 ? "no answer to the hello in time" : c->err);
        goto fail;
    }
    if (f.h.type == NMZP_ERROR) {
    refused:
        read_error(&f.payload, e);
        client_err(c, "%s:%d: %s: %s", c->host, c->port, e->name, nmzp_error_message(e));
        nmzp_val_free(g);
        nmzp_buf_free(&hello);
        nmzp_frame_free(&f);
        drop(c);
        return -1;
    }
    if (f.h.type != NMZP_WELCOME || !(wv = nmzp_decode(f.payload.data, f.payload.len, err, sizeof err))) {
        say(&msg, "%s:%d answered the hello with a %s frame", c->host, c->port,
                 nmzp_frame_name(f.h.type) ? nmzp_frame_name(f.h.type) : "bad");
        goto fail;
    }
    if (use_auth) {
        size_t pn = 0;
        const unsigned char *sp = nmzp_bin(nmzp_get(wv, "proof"), &pn);
        if (method == 1) nmzp_auth_proof(key, 1, ns, nc, expect);
        else nmzp_pw_server_proof(c->pw_key.server_key, ns, nc, c->pw_salt, c->pw_salt_n, c->pw_iterations, c->login, expect);
        if (!sp || pn != 32 || !nmzp_ct_equal(sp, expect, 32)) {
            say(&msg,
                     method == 1 ? "%s:%d could not prove that it holds this token's key: it is not the server the token belongs to"
                                 : "%s:%d could not prove that it holds this user's key: it is not the server the account belongs to",
                     c->host, c->port);
            goto fail;
        }
    }
    text_of(&c->default_project, nmzp_get_str(wv, "project")); /* (whole: it was cut at 64) */
    c->heartbeat_s = nmzp_get_int(wv, "heartbeat_s", &v) && v > 0 && v <= INT_MAX ? (int)v : 0;
    text_of(&c->user, nmzp_get_str(wv, "user") ? nmzp_get_str(wv, "user") : "?");
    text_of(&c->session, nmzp_get_str(wv, "session"));
    join_strs(nmzp_get(wv, "permissions"), &c->permissions);
    if (nmzp_get_int(wv, "max_frame", &v) && v >= (long long)NMZP_MIN_FRAME && v <= 0xffffffffLL) c->max_frame = (uint32_t)v;
    c->max_frame_out = c->max_frame;
    if (nmzp_get_int(wv, "max_frame_out", &v) && v >= (long long)NMZP_MIN_FRAME && v <= 0xffffffffLL)
        c->max_frame_out = (uint32_t)v;
    c->max_message = nmzp_get_int(wv, "max_message", &v) && v > (long long)c->max_frame ? (uint64_t)v : 0;
    c->max_message_out = nmzp_get_int(wv, "max_message_out", &v) && v > (long long)c->max_frame_out ? (uint64_t)v : 0;
    c->max_inflight = nmzp_get_int(wv, "max_inflight", &v) && v > 0 ? (uint64_t)v : 1;
    c->idle_timeout = nmzp_get_int(wv, "idle_timeout", &v) && v > 0 ? (uint64_t)v : 0;
    /* (1.3.0) what the server reads; the defaults from one that does not say (every server reads those) */
    c->max_values_out = nmzp_get_int(wv, "max_values", &v) && v > 0 ? (uint64_t)v : NMZP_MAX_VALUES;
    c->max_depth_out = nmzp_get_int(wv, "max_depth", &v) && v > 0 ? (int64_t)v : NMZP_MAX_DEPTH;
    { /* (1.3.0 of round 6a) both sides split what is past the other's limits (§8.3) */
        int sp = 0;
        c->split = c->split_in && nmzp_get_bool(wv, "split", &sp) && sp;
    }
    c->connected = 1;
    put_text(&c->err, NULL);
    memset(key, 0, sizeof key);
    nmzp_val_free(g);
    nmzp_val_free(wv);
    nmzp_buf_free(&hello);
    nmzp_frame_free(&f);
    free(msg);
    return 0;
fail:
    memset(key, 0, sizeof key);
    nmzp_val_free(g);
    nmzp_val_free(wv);
    nmzp_buf_free(&hello);
    nmzp_frame_free(&f);
    r = broken(c, e, msg ? msg : "out of memory");
    free(msg);
    return r;
}

int nmzp_client_connect(nmzp_client *c, nmzp_error *e) {
    nmzp_error tmp = {0}; /* (for a caller that gives none: freed here) */
    int r = nmzp_client_connect_in(c, e ? e : &tmp);
    nmzp_error_clear(&tmp);
    return r;
}

/* connected and still open: an idle server may have closed us (its ERROR
 * timeout, or the end of the stream, waits unread) — then connect again */
static int ready(nmzp_client *c, nmzp_error *e) {
    if (c->connected && c->sock != NMZP_NO_SOCKET) {
        nmzp_frame f;
        int r;
        nmzp_frame_init(&f);
        r = nmzp_client_recv(c, &f, 0);
        while (r == 1 && f.h.id != 0) r = nmzp_client_recv(c, &f, 0); /* late frames of an old request */
        nmzp_frame_free(&f);
        if (r == 0) return 0;
        drop(c); /* an ERROR on id 0, or closed: start again */
    }
    return nmzp_client_connect(c, e);
}

/* the next frame of request id (others dropped); 1 = got one, -1 = broken */
static int next_of(nmzp_client *c, uint32_t id, nmzp_frame *f, int timeout_ms, nmzp_error *e) {
    for (;;) {
        int r = nmzp_client_recv(c, f, timeout_ms);
        if (r == 2) { /* c->interrupt: the request is stopped; its last frame still ends it */
            if (nmzp_client_send(c, NMZP_ABORT, 0, id, NULL, 0)) return broken(c, e, c->err);
            continue;
        }
        if (r == 0) return broken(c, e, "the server did not answer in time");
        if (r < 0) return broken(c, e, c->err);
        if (f->h.type == NMZP_ERROR && f->h.id == 0) { /* about the connection: it closes */
            read_error(&f->payload, e);
            client_err(c, "%s: %s", e->name, nmzp_error_message(e));
            drop(c);
            return 0;
        }
        if (f->h.id == id) return 1;
    }
}

/* after ABORT: read until the request's last frame */
static int drain(nmzp_client *c, uint32_t id, nmzp_frame *f, nmzp_error *e) {
    for (;;) {
        int r = next_of(c, id, f, c->timeout_ms, e);
        if (r != 1) return r;
        if (!(f->h.flags & NMZP_MORE)) return 1;
    }
}

typedef struct mem_src {
    const unsigned char *p;
    size_t left;
} mem_src;

static int64_t mem_read(void *user, void *buf, size_t max) {
    mem_src *m = (mem_src *)user;
    size_t k = m->left < max ? m->left : max;
    memcpy(buf, m->p, k);
    m->p += k;
    m->left -= k;
    return (int64_t)k; /* (k <= max: a chunk) */
}

/* a stream out (§8): `size` bytes from rd(user) in DATA frames of at most max_frame, then END with their size and
 * SHA-256. The server may refuse it before its end (too large, forbidden): sending stops. 0 = sent, 1 = refused or
 * the source gave up (*e), -1 = broken */
static int send_stream(nmzp_client *c, uint32_t id, uint64_t size, nmzp_read_fn rd, void *user, nmzp_frame *f,
                       nmzp_error *e) {
    size_t csize = c->max_frame < CHUNK ? c->max_frame : CHUNK;
    char *chunk = malloc(csize);
    nmzp_sha256 sh;
    unsigned char digest[32];
    nmzp_buf end;
    nmzp_mw w;
    uint64_t sent = 0;
    int r;
    if (!chunk) return broken(c, e, "out of memory");
    nmzp_sha256_init(&sh);
    while (sent < size) {
        size_t want = size - sent < csize ? (size_t)(size - sent) : csize;
        int64_t k = rd(user, chunk, want);
        if (k <= 0) { /* the source gave up: abort the upload */
            free(chunk);
            nmzp_client_send(c, NMZP_ABORT, 0, id, NULL, 0);
            r = next_of(c, id, f, c->timeout_ms, e);
            set_err(c, NULL, "reading the file to upload failed");
            if (r < 0) return -1;
            nmzp_error_set(e, NMZP_E_CANCELLED, "cancelled", "reading the file to upload failed");
            return 1;
        }
        nmzp_sha256_update(&sh, chunk, (size_t)k);
        if (nmzp_client_send(c, NMZP_DATA, NMZP_MORE, id, chunk, (size_t)k)) {
            free(chunk);
            return broken(c, e, c->err);
        }
        sent += (uint64_t)k;
        { /* an early refusal (too large, forbidden): stop sending */
            int q = nmzp_client_recv(c, f, 0);
            if (q < 0) {
                free(chunk);
                return broken(c, e, c->err);
            }
            if (q == 1 && f->h.type == NMZP_ERROR && (f->h.id == id || f->h.id == 0)) {
                read_error(&f->payload, e);
                if (f->h.id == 0) drop(c);
                free(chunk);
                return 1;
            }
        }
    }
    free(chunk);
    nmzp_sha256_final(&sh, digest);
    nmzp_buf_init(&end);
    nmzp_mw_init(&w, &end);
    nmzp_mw_map(&w);
    nmzp_mw_kint(&w, "size", (long long)size);
    nmzp_mw_kbin(&w, "sha256", digest, 32);
    nmzp_mw_end_map(&w);
    r = nmzp_mw_done(&w) || nmzp_client_send(c, NMZP_END, 0, id, end.data, end.len);
    nmzp_buf_free(&end);
    return r ? broken(c, e, c->err[0] ? c->err : "out of memory") : 0;
}

/* a stream in (§8): its DATA frames to wr(user) (non-zero: stop, ABORT) and its END, whose size and SHA-256 are
 * checked. what: "the download", for the messages. 0 = whole (*end: END's map, if end), 1 = an ERROR, a stop or a
 * mismatch (*e), -1 = broken */
static int read_stream(nmzp_client *c, uint32_t id, nmzp_frame *f, nmzp_write_fn wr, void *user, nmzp_val **end,
                       const char *what, nmzp_error *e) {
    nmzp_sha256 sh;
    uint64_t got = 0;
    char msg[100];
    nmzp_sha256_init(&sh);
    for (;;) {
        int r = next_of(c, id, f, c->timeout_ms, e);
        if (r != 1) return r == 0 ? 1 : r;
        if (f->h.type == NMZP_ERROR) {
            read_error(&f->payload, e);
            return 1;
        }
        if (f->h.type == NMZP_DATA) {
            nmzp_sha256_update(&sh, f->payload.data, f->payload.len);
            got += f->payload.len;
            if (wr && wr(user, f->payload.data, f->payload.len)) { /* the caller stops: ABORT */
                nmzp_client_send(c, NMZP_ABORT, 0, id, NULL, 0);
                r = drain(c, id, f, e);
                nmzp_error_set(e, NMZP_E_CANCELLED, "cancelled", "%s was stopped (writing it failed)", what);
                return r < 0 ? r : 1;
            }
            continue;
        }
        if (f->h.type == NMZP_END) {
            nmzp_val *v = nmzp_decode(f->payload.data, f->payload.len, NULL, 0);
            long long size = -1;
            size_t hn = 0;
            const unsigned char *hash = nmzp_bin(nmzp_get(v, "sha256"), &hn);
            unsigned char digest[32];
            nmzp_sha256_final(&sh, digest);
            nmzp_get_int(v, "size", &size);
            if (size < 0 || (uint64_t)size != got || !hash || hn != 32 || memcmp(hash, digest, 32)) {
                nmzp_val_free(v);
                nmzp_error_set(e, NMZP_E_INTEGRITY, "integrity_error",
                         "%s does not match its END (%llu bytes received, %lld announced, or another SHA-256)", what,
                         (unsigned long long)got, size);
                return 1;
            }
            if (end) *end = v; /* the caller's */
            else nmzp_val_free(v);
            return 0;
        }
        snprintf(msg, sizeof msg, "an unexpected frame in %s", what);
        return broken(c, e, msg);
    }
}

/* an answer's map decoded into *out (NULL: dropped), within what this program reads (1.3.0: payload-limits) */
static int decode_answer(nmzp_client *c, const void *p, size_t n, nmzp_val **out, nmzp_error *e) {
    char err[200];
    nmzp_val *v = nmzp_decode_ex(p, n, c->max_values_in, c->max_depth_in, err, sizeof err);
    if (!v) {
        char msg[300];
        snprintf(msg, sizeof msg, "the server's answer cannot be read: %s", err);
        return broken(c, e, msg);
    }
    if (out) *out = v;
    else nmzp_val_free(v);
    return 0;
}

/* a RESPONSE payload decoded into *out */
static int response(nmzp_client *c, const nmzp_frame *f, nmzp_val **out, nmzp_error *e) {
    return decode_answer(c, f->payload.data, f->payload.len, out, e);
}

typedef struct body_sink { /* an answer's map as it arrives (§8.3): at most its response_size */
    nmzp_buf b;
    size_t max;
    int over;
} body_sink;

static int to_body(void *user, const void *p, size_t n) {
    body_sink *s = (body_sink *)user;
    if (n > s->max - s->b.len) return s->over = 1, -1;
    return nmzp_buf_add(&s->b, p, n);
}

static void no_memory(nmzp_error *e, const char *msg) {
    nmzp_error_set(e, NMZP_E_OUT_OF_MEMORY, "out_of_memory", "%s", msg);
}

/* A message that comes as a stream of its map (§8.3): f holds its head, RESPONSE MORE {"response_size"} or (1.3.0 of
 * round 6a: split-messages) EVENT MORE {"event_size"}, key naming which; the map follows in DATA frames and END. In a
 * split session it is bounded by memory only (checked before its first byte and once it is in), else by this
 * program's max_message and its payload limits. *more: END had MORE (more frames of the request follow). 0 = *out,
 * 1 = an ERROR, a mismatch or no memory (*e; the request ended: ABORTed when more would follow), -1 = broken */
static int joined(nmzp_client *c, uint32_t id, nmzp_frame *f, const char *key, nmzp_val **out, int *more,
                  nmzp_error *e) {
    nmzp_val *h = nmzp_decode(f->payload.data, f->payload.len, NULL, 0);
    long long size = -1;
    body_sink s;
    int r;
    *more = 0;
    nmzp_get_int(h, key, &size);
    nmzp_val_free(h);
    if (size < 0 || (!c->split && (uint64_t)size > c->max_message_in))
        return broken(c, e, "the server's answer as a stream has no size within this client's max_message");
    if (c->split || (uint64_t)size > (uint64_t)SIZE_MAX) { /* the bytes, and as much again while they are read */
        uint64_t avail = nmzp_memory_available();
        if ((uint64_t)size > (uint64_t)SIZE_MAX || (avail > 0 && (uint64_t)size > avail / 2)) {
            char msg[200];
            nmzp_client_send(c, NMZP_ABORT, 0, id, NULL, 0);
            r = drain(c, id, f, e);
            if (r < 0) return r;
            snprintf(msg, sizeof msg, "the server's answer (%.1f MiB) needs %.1f MiB of memory here to be read, and "
                     "%.1f MiB are available", (double)size / 1048576.0, 2.0 * (double)size / 1048576.0,
                     (double)avail / 1048576.0);
            no_memory(e, msg);
            return 1;
        }
    }
    memset(&s, 0, sizeof s);
    nmzp_buf_init(&s.b);
    s.max = (size_t)size;
    r = read_stream(c, id, f, to_body, &s, NULL, "the answer", e);
    if (r == 0 && s.b.len != s.max) r = 1, s.over = 1;
    if (r == 1 && s.over) {
        nmzp_error_set(e, NMZP_E_INTEGRITY, "integrity_error", "the answer is not of its announced size (%lld bytes)",
                       size);
    }
    if (r == 0) {
        *more = (f->h.flags & NMZP_MORE) != 0;
        if (c->split) {
            char err[300];
            int nomem = 0;
            nmzp_val *v = nmzp_decode_joined(s.b.data, s.b.len, c->max_depth_in, &nomem, err, sizeof err);
            if (v) {
                if (out) *out = v;
                else nmzp_val_free(v);
            } else if (nomem) {
                if (*more) { /* the rest of the request is not wanted either */
                    nmzp_client_send(c, NMZP_ABORT, 0, id, NULL, 0);
                    r = drain(c, id, f, e);
                    *more = 0;
                }
                if (r >= 0) no_memory(e, err), r = 1;
            } else {
                char msg[400];
                snprintf(msg, sizeof msg, "the server's answer cannot be read: %s", err);
                r = broken(c, e, msg);
            }
        } else {
            r = decode_answer(c, s.b.data, s.b.len, out, e);
        }
    }
    nmzp_buf_free(&s.b);
    return r;
}

/* a RESPONSE MORE f: 1 when it is the head of a message that comes as a stream (§8.3: "response_size") */
static int stream_head(const nmzp_frame *f, const char *key) {
    nmzp_val *h = nmzp_decode(f->payload.data, f->payload.len, NULL, 0);
    int r = h && nmzp_get(h, key) && (strcmp(key, "event_size") || !nmzp_get(h, "event"));
    nmzp_val_free(h);
    return r;
}

/* the answer to a request (§7.2): RESPONSE, or one larger than a frame or than this program's payload limits as a
 * stream (§8.3). 0 = *out, 1 = ERROR (*e), -1 = broken */
static int answer(nmzp_client *c, uint32_t id, nmzp_frame *f, nmzp_val **out, nmzp_error *e) {
    int more = 0, r = next_of(c, id, f, c->timeout_ms, e);
    if (r != 1) return r == 0 ? 1 : r; /* 0: the server's ERROR about the connection, in e */
    if (f->h.type == NMZP_ERROR) {
        read_error(&f->payload, e);
        return 1;
    }
    if (f->h.type != NMZP_RESPONSE) return broken(c, e, "an unexpected frame where the answer was due");
    if (!(f->h.flags & NMZP_MORE)) return response(c, f, out, e);
    if ((c->split || c->max_message_out > 0) && stream_head(f, "response_size")) {
        r = joined(c, id, f, "response_size", out, &more, e);
        if (r == 0 && more) {
            if (out) nmzp_val_free(*out), *out = NULL;
            return broken(c, e, "the server's answer went on after its end");
        }
        return r;
    }
    return broken(c, e, "the server answered a plain request with a stream");
}

/* the head of a download or a subscription, RESPONSE MORE f: one frame, or (1.3.0 of round 6a) split, with more
 * frames of the request after it. 0 = *out, 1 = ERROR (*e), -1 = broken */
static int head_of(nmzp_client *c, uint32_t id, nmzp_frame *f, nmzp_val **out, nmzp_error *e) {
    int more = 0, r;
    if (!c->split || !stream_head(f, "response_size")) return response(c, f, out, e);
    r = joined(c, id, f, "response_size", out, &more, e);
    if (r == 0 && !more) {
        if (out) nmzp_val_free(*out), *out = NULL;
        return broken(c, e, "the server's answer ended after its head");
    }
    return r;
}

static int too_large(nmzp_client *c, nmzp_error *e, const char *msg) {
    set_err(c, e, msg);
    e->code = NMZP_E_PAYLOAD_TOO_LARGE;
    snprintf(e->name, sizeof e->name, "payload_too_large");
    return 1;
}

/* a request out (flags: MORE, an upload's head): in one frame, or a larger one as a stream of its map to a server
 * with large-messages (§8.3). 0 = sent (*id), 1 = refused (*e: too large, or the server's early ERROR), -1 = broken */
static int send_request(nmzp_client *c, const nmzp_buf *req, int flags, uint32_t *id, nmzp_error *e) {
    nmzp_frame f;
    nmzp_buf head;
    nmzp_mw w;
    nmzp_val *v;
    mem_src m;
    char err[200], msg[300];
    int r, split;
    if (ready(c, e)) return -1;
    { /* (1.3.0) more than the server reads in one payload (counted only when it could be: a byte holds a value):
       * split (round 6a) to a server that joins them, else refused here */
        int ns = nmzp_needs_split(req->data, req->len, 0, c->max_values_out, c->max_depth_out);
        if (ns == 2) {
            snprintf(msg, sizeof msg, "the request nests deeper than the %lld levels the server reads",
                     (long long)c->max_depth_out);
            return too_large(c, e, msg);
        }
        if (ns == 1 && !c->split) {
            snprintf(msg, sizeof msg, "the request holds more than the %llu values the server reads at once",
                     (unsigned long long)c->max_values_out);
            return too_large(c, e, msg);
        }
        split = ns == 1;
    }
    if (req->len <= c->max_frame && !split) {
        *id = nmzp_client_id(c);
        if (nmzp_client_send(c, NMZP_REQUEST, flags, *id, req->data, req->len)) return broken(c, e, c->err);
        return 0;
    }
    if (flags) { /* an upload's head is a frame (§8.1) */
        snprintf(msg, sizeof msg, "the request (%llu bytes) is larger than the server takes with a file (%llu bytes)",
                 (unsigned long long)req->len, (unsigned long long)c->max_frame);
        return too_large(c, e, msg);
    }
    if (!c->split && req->len > c->max_message) {
        snprintf(msg, sizeof msg, "the request (%llu bytes) is larger than the server takes (%llu bytes)",
                 (unsigned long long)req->len, (unsigned long long)(c->max_message ? c->max_message : c->max_frame));
        return too_large(c, e, msg);
    }
    if (!(v = nmzp_decode_ex(req->data, req->len, 0, 0, err, sizeof err)) || !nmzp_get_str(v, "op")) {
        snprintf(msg, sizeof msg, "the request cannot be sent: %s", v ? "it has no \"op\"" : err);
        nmzp_val_free(v);
        set_err(c, e, msg);
        e->code = NMZP_E_BAD_REQUEST;
        snprintf(e->name, sizeof e->name, "bad_request");
        return 1;
    }
    nmzp_buf_init(&head); /* the head: the operation and the map's size; then the map */
    nmzp_mw_init(&w, &head);
    nmzp_mw_map(&w);
    nmzp_mw_kstr(&w, "op", nmzp_get_str(v, "op"));
    nmzp_mw_kint(&w, "request_size", (long long)req->len);
    nmzp_mw_end_map(&w);
    nmzp_val_free(v);
    *id = nmzp_client_id(c);
    r = nmzp_mw_done(&w) || nmzp_client_send(c, NMZP_REQUEST, NMZP_MORE, *id, head.data, head.len);
    nmzp_buf_free(&head);
    if (r) return broken(c, e, c->err[0] ? c->err : "out of memory");
    m.p = (const unsigned char *)req->data;
    m.left = req->len;
    nmzp_frame_init(&f);
    r = send_stream(c, *id, req->len, mem_read, &m, &f, e);
    nmzp_frame_free(&f);
    return r;
}

static int nmzp_call_in(nmzp_client *c, const nmzp_buf *req, nmzp_val **out, nmzp_error *e) {
    nmzp_frame f;
    uint32_t id;
    int r;
    nmzp_error_clear(e);
    if (out) *out = NULL;
    if ((r = send_request(c, req, 0, &id, e)) != 0) return r;
    nmzp_frame_init(&f);
    r = answer(c, id, &f, out, e);
    nmzp_frame_free(&f);
    return r;
}

int nmzp_call(nmzp_client *c, const nmzp_buf *req, nmzp_val **out, nmzp_error *e) {
    nmzp_error tmp = {0}; /* (for a caller that gives none: freed here) */
    int r = nmzp_call_in(c, req, out, e ? e : &tmp);
    nmzp_error_clear(&tmp);
    return r;
}

/* ------------------------------------------------------------ uploads */

int nmzp_call_upload_mem(nmzp_client *c, const nmzp_buf *req, const void *data, size_t n, nmzp_val **out, nmzp_error *e) {
    mem_src m;
    m.p = (const unsigned char *)data;
    m.left = n;
    return nmzp_call_upload(c, req, n, mem_read, &m, out, e);
}

static int nmzp_call_upload_in(nmzp_client *c, const nmzp_buf *req, uint64_t size, nmzp_read_fn rd, void *user, nmzp_val **out,
                     nmzp_error *e) {
    nmzp_frame f;
    uint32_t id;
    int r;
    nmzp_error_clear(e);
    if (out) *out = NULL;
    if (size > (uint64_t)INT64_MAX) { /* END's size is an int (§4.2) */
        char msg[160];
        snprintf(msg, sizeof msg, "an upload of %llu bytes is larger than the protocol carries (2^63-1)",
                 (unsigned long long)size);
        return too_large(c, e, msg);
    }
    if ((r = send_request(c, req, NMZP_MORE, &id, e)) != 0) return r;
    nmzp_frame_init(&f);
    r = send_stream(c, id, size, rd, user, &f, e);
    if (r == 0) r = answer(c, id, &f, out, e);
    nmzp_frame_free(&f);
    return r;
}

int nmzp_call_upload(nmzp_client *c, const nmzp_buf *req, uint64_t size, nmzp_read_fn rd, void *user, nmzp_val **out,
                     nmzp_error *e) {
    nmzp_error tmp = {0}; /* (for a caller that gives none: freed here) */
    int r = nmzp_call_upload_in(c, req, size, rd, user, out, e ? e : &tmp);
    nmzp_error_clear(&tmp);
    return r;
}

/* a compressed upload (§8.1): the file's bytes read, compressed as one zstd frame and sent as it grows */
static int nmzp_call_upload_zstd_in(nmzp_client *c, const nmzp_buf *req, uint64_t count, int level, nmzp_read_fn rd, void *user,
                          nmzp_val **out, nmzp_error *e, uint64_t *wire) {
    nmzp_frame f;
    nmzp_sha256 sh;
    unsigned char digest[32];
    nmzp_buf end, z;
    nmzp_mw w;
    nmzp_zenc *enc = NULL;
    char *chunk = NULL, zerr[200];
    uint32_t id;
    uint64_t read_n = 0, sent = 0;
    size_t csize, zpos = 0;
    int r, last = 0;
    nmzp_error_clear(e);
    if (out) *out = NULL;
    if (wire) *wire = 0;
    nmzp_frame_init(&f);
    nmzp_buf_init(&end);
    nmzp_buf_init(&z);
    if (!(enc = nmzp_zenc_new(level, NMZP_ZSTD_WINDOW_LOG, count, zerr, sizeof zerr))) {
        set_err(c, e, zerr);
        snprintf(e->name, sizeof e->name, "internal");
        e->code = NMZP_E_INTERNAL;
        return 1;
    }
    if ((r = send_request(c, req, NMZP_MORE, &id, e)) != 0) goto done;
    csize = c->max_frame < CHUNK ? c->max_frame : CHUNK;
    nmzp_sha256_init(&sh);
    if (!(chunk = malloc(csize))) {
        r = broken(c, e, "out of memory");
        goto done;
    }
    while (!last) {
        /* read and compress until a frame's worth of compressed bytes is ready, or the file ends */
        while (z.len - zpos < csize && !last) {
            size_t want = count - read_n < csize ? (size_t)(count - read_n) : csize;
            int64_t k = want ? rd(user, chunk, want) : 0;
            if (want && k <= 0) { /* the source gave up: abort the upload */
                nmzp_client_send(c, NMZP_ABORT, 0, id, NULL, 0);
                r = next_of(c, id, &f, c->timeout_ms, e);
                set_err(c, NULL, "reading the file to upload failed");
                nmzp_error_set(e, NMZP_E_CANCELLED, "cancelled", "reading the file to upload failed");
                r = r < 0 ? r : 1;
                goto done;
            }
            read_n += (uint64_t)k;
            last = read_n == count;
            if (zpos > (1u << 20)) { /* drop what was sent, now and then */
                memmove(z.data, z.data + zpos, z.len - zpos);
                z.len -= zpos;
                zpos = 0;
            }
            if (nmzp_zenc_feed(enc, chunk, (size_t)k, last, &z, zerr, sizeof zerr)) {
                nmzp_client_send(c, NMZP_ABORT, 0, id, NULL, 0);
                next_of(c, id, &f, c->timeout_ms, e);
                set_err(c, e, zerr);
                e->code = NMZP_E_INTERNAL;
                snprintf(e->name, sizeof e->name, "internal");
                r = 1;
                goto done;
            }
        }
        while (z.len - zpos >= (last ? 1 : csize)) { /* whole frames, then (at the end) the rest */
            size_t n = z.len - zpos < csize ? z.len - zpos : csize;
            nmzp_sha256_update(&sh, z.data + zpos, n);
            if (nmzp_client_send(c, NMZP_DATA, NMZP_MORE, id, z.data + zpos, n)) {
                r = broken(c, e, c->err);
                goto done;
            }
            zpos += n;
            sent += n;
            { /* an early refusal (too large, forbidden, a bad stream): stop sending */
                int q = nmzp_client_recv(c, &f, 0);
                if (q < 0) {
                    r = broken(c, e, c->err);
                    goto done;
                }
                if (q == 1 && f.h.type == NMZP_ERROR && (f.h.id == id || f.h.id == 0)) {
                    read_error(&f.payload, e);
                    if (f.h.id == 0) drop(c);
                    r = 1;
                    goto done;
                }
            }
        }
    }
    if (wire) *wire = sent;
    nmzp_sha256_final(&sh, digest);
    nmzp_mw_init(&w, &end);
    nmzp_mw_map(&w);
    nmzp_mw_kint(&w, "size", (long long)sent);
    nmzp_mw_kbin(&w, "sha256", digest, 32);
    nmzp_mw_end_map(&w);
    if (nmzp_client_send(c, NMZP_END, 0, id, end.data, end.len)) {
        r = broken(c, e, c->err);
        goto done;
    }
    r = answer(c, id, &f, out, e);
done:
    nmzp_zenc_free(enc);
    free(chunk);
    nmzp_buf_free(&z);
    nmzp_buf_free(&end);
    nmzp_frame_free(&f);
    return r;
}

int nmzp_call_upload_zstd(nmzp_client *c, const nmzp_buf *req, uint64_t count, int level, nmzp_read_fn rd, void *user,
                          nmzp_val **out, nmzp_error *e, uint64_t *wire) {
    nmzp_error tmp = {0}; /* (for a caller that gives none: freed here) */
    int r = nmzp_call_upload_zstd_in(c, req, count, level, rd, user, out, e ? e : &tmp, wire);
    nmzp_error_clear(&tmp);
    return r;
}

/* ---------------------------------------------------------- downloads */

int nmzp_write_to_buf(void *user, const void *p, size_t n) { return nmzp_buf_add((nmzp_buf *)user, p, n); }

int nmzp_call_download(nmzp_client *c, const nmzp_buf *req, nmzp_val **head, nmzp_write_fn wr, void *user,
                       nmzp_error *e) {
    return nmzp_call_download_end(c, req, head, wr, user, NULL, e);
}

static int nmzp_call_download_end_in(nmzp_client *c, const nmzp_buf *req, nmzp_val **head, nmzp_write_fn wr, void *user,
                           nmzp_val **end, nmzp_error *e) {
    nmzp_frame f;
    uint32_t id;
    int r;
    nmzp_error_clear(e);
    if (head) *head = NULL;
    if (end) *end = NULL;
    if ((r = send_request(c, req, 0, &id, e)) != 0) return r;
    nmzp_frame_init(&f);
    r = next_of(c, id, &f, c->timeout_ms, e);
    if (r != 1) {
        r = r == 0 ? 1 : r;
    } else if (f.h.type == NMZP_ERROR) {
        read_error(&f.payload, e);
        r = 1;
    } else if (f.h.type != NMZP_RESPONSE || !(f.h.flags & NMZP_MORE)) {
        r = broken(c, e, "the server answered a download without a stream");
    } else if ((r = head_of(c, id, &f, head, e)) == 0) {
        r = read_stream(c, id, &f, wr, user, end, "the download", e);
    }
    if (r != 0 && head) {
        nmzp_val_free(*head);
        *head = NULL;
    }
    nmzp_frame_free(&f);
    return r;
}

int nmzp_call_download_end(nmzp_client *c, const nmzp_buf *req, nmzp_val **head, nmzp_write_fn wr, void *user,
                           nmzp_val **end, nmzp_error *e) {
    nmzp_error tmp = {0}; /* (for a caller that gives none: freed here) */
    int r = nmzp_call_download_end_in(c, req, head, wr, user, end, e ? e : &tmp);
    nmzp_error_clear(&tmp);
    return r;
}

/* ------------------------------------------------------- subscriptions */

static int nmzp_call_events_in(nmzp_client *c, const nmzp_buf *req, nmzp_val **head, nmzp_event_fn fn, void *user,
                     nmzp_error *e) {
    nmzp_frame f;
    uint32_t id;
    /* with the heartbeat, a subscription waits until the job's end, however long it waits in the queue or
     * between epochs (a lost connection is still noticed: lost_ms of silence, not even a PONG); without it, the
     * longest wait for one event as before */
    int r, wait = c->ping_ms > 0 ? -1 : c->timeout_ms > 120000 ? c->timeout_ms : 120000;
    nmzp_error_clear(e);
    if (head) *head = NULL;
    if ((r = send_request(c, req, 0, &id, e)) != 0) return r;
    nmzp_frame_init(&f);
    r = next_of(c, id, &f, c->timeout_ms, e);
    if (r != 1) {
        nmzp_frame_free(&f);
        return r == 0 ? 1 : r;
    }
    if (f.h.type == NMZP_ERROR) {
        read_error(&f.payload, e);
        nmzp_frame_free(&f);
        return 1;
    }
    if (f.h.type != NMZP_RESPONSE || !(f.h.flags & NMZP_MORE)) {
        nmzp_frame_free(&f);
        return broken(c, e, "the server answered a subscription without events");
    }
    if ((r = head_of(c, id, &f, head, e)) != 0) {
        nmzp_frame_free(&f);
        return r;
    }
    for (;;) {
        nmzp_val *v;
        long long seq = 0;
        int stop, last;
        r = next_of(c, id, &f, wait, e);
        if (r != 1) {
            r = r == 0 ? 1 : r;
            break;
        }
        if (f.h.type == NMZP_ERROR) {
            read_error(&f.payload, e);
            r = 1;
            break;
        }
        if (f.h.type != NMZP_EVENT) {
            r = broken(c, e, "an unexpected frame in a subscription");
            break;
        }
        last = !(f.h.flags & NMZP_MORE);
        if (c->split && !last && stream_head(&f, "event_size")) { /* (1.3.0 of round 6a) an event split (§8.3) */
            int more = 0;
            v = NULL;
            if ((r = joined(c, id, &f, "event_size", &v, &more, e)) != 0) break;
            last = !more;
        } else {
            v = nmzp_decode_ex(f.payload.data, f.payload.len, c->max_values_in, c->max_depth_in, NULL, 0);
        }
        nmzp_get_int(v, "seq", &seq);
        stop = fn && v ? fn(user, nmzp_get_str(v, "event") ? nmzp_get_str(v, "event") : "", seq, nmzp_get(v, "data")) : 0;
        nmzp_val_free(v);
        if (last) {
            r = 0;
            break;
        }
        if (stop) { /* unsubscribe */
            nmzp_client_send(c, NMZP_ABORT, 0, id, NULL, 0);
            r = drain(c, id, &f, e);
            r = r < 0 ? r : 0;
            nmzp_error_clear(e);
            break;
        }
    }
    if (r != 0 && head) {
        nmzp_val_free(*head);
        *head = NULL;
    }
    nmzp_frame_free(&f);
    return r;
}

int nmzp_call_events(nmzp_client *c, const nmzp_buf *req, nmzp_val **head, nmzp_event_fn fn, void *user,
                     nmzp_error *e) {
    nmzp_error tmp = {0}; /* (for a caller that gives none: freed here) */
    int r = nmzp_call_events_in(c, req, head, fn, user, e ? e : &tmp);
    nmzp_error_clear(&tmp);
    return r;
}

/* ---------------------------------------------------------- addresses */

int nmzp_parse_hostport(const char *s, char *host, size_t hostn, int *port) {
    const char *p = s, *colon;
    size_t hl;
    if (!s || !*s) return -1;
    if (strstr(p, "://")) return -1; /* no URLs: host or host:port */
    if (*p == '[') { /* [::1]:6769 */
        const char *close = strchr(p, ']');
        if (!close) return -1;
        hl = (size_t)(close - p - 1);
        if (!hl || hl + 1 > hostn) return -1;
        memcpy(host, p + 1, hl);
        host[hl] = '\0';
        p = close + 1;
        if (*p && *p != ':') return -1;
        colon = *p == ':' ? p : NULL;
    } else {
        colon = strchr(p, ':');
        if (colon && strchr(colon + 1, ':')) return -1; /* a bare IPv6 address needs [ ] */
        hl = colon ? (size_t)(colon - p) : strlen(p);
        if (!hl || hl + 1 > hostn || strpbrk(p, "/ ")) return -1;
        memcpy(host, p, hl);
        host[hl] = '\0';
    }
    if (colon) {
        int v = 0; /* (a port: at most 65535) */
        const char *d = colon + 1;
        if (!*d) return -1;
        for (; *d; d++) {
            if (*d < '0' || *d > '9') return -1;
            v = v * 10 + (*d - '0');
            if (v > 65535) return -1;
        }
        if (v < 1) return -1;
        *port = (int)v;
    } else {
        *port = NMZP_DEFAULT_PORT;
    }
    return 0;
}
