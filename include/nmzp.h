/* nmzp.h — the NeuroMZ protocol (PROTOCOL.md) in C11: frames, the
 * payload codec (a MessagePack subset), the handshake and its HMAC-SHA256
 * authentication, a client, sockets, SHA-256 and the protocol's name
 * rules. Used by neuromz-server and by the `neuromz` program's remote mode;
 * no dependencies beyond the C library and the system's sockets (Winsock on
 * Windows). Every function is safe to call from several threads on
 * different objects. JSON (for trace lines and files, not for the wire) is
 * in nmzp_json.h. */
#ifndef NMZP_H
#define NMZP_H

#include <signal.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The protocol this library speaks: protocol 1. Its number is the major of
 * the handshake; it changes only when the bytes on the wire change
 * incompatibly (PROTOCOL §5.4, §16), and this repository's MAJOR with it.
 * The minor counts the additive releases of a major (1.0 with NeuroMZ 2.0,
 * 1.1 with 2.1); two peers speak the smaller of their minors. */
#define NMZP_PROTOCOL "1.2" /* major.minor: the highest this library speaks */
#define NMZP_PROTOCOL_MAJOR 1
#define NMZP_PROTOCOL_MINOR 2
/* This library, the repository's version: a -dev suffix until the release;
 * its MAJOR is the protocol's number (docs/DESIGN.md). */
#define NMZP_VERSION "1.3.0-dev"
#define NMZP_VERSION_MAJOR 1
#define NMZP_VERSION_MINOR 3
#define NMZP_VERSION_PATCH 0
/* this library's build: "SHA DATE" (git short SHA, "-dirty" for a modified tree; UTC date) */
const char *nmzp_build_id(void);
#define NMZP_DEFAULT_PORT 6769 /* N-R-M-Z on a phone keypad (PROTOCOL §2) */

/* ------------------------------------------------------------ buffers */

/* A growing byte buffer, always NUL-terminated (data[len] == 0). After an
 * allocation failure `oom` is set and further appends do nothing. */
typedef struct nmzp_buf {
    char *data;
    size_t len, cap;
    int oom;
} nmzp_buf;

void nmzp_buf_init(nmzp_buf *b);
void nmzp_buf_free(nmzp_buf *b);
void nmzp_buf_clear(nmzp_buf *b);
int nmzp_buf_add(nmzp_buf *b, const void *p, size_t n); /* 0 ok, -1 out of memory */
int nmzp_buf_str(nmzp_buf *b, const char *s);
int nmzp_buf_printf(nmzp_buf *b, const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 2, 3)))
#endif
    ;
/* drop the first n bytes */
void nmzp_buf_consume(nmzp_buf *b, size_t n);

/* -------------------------------------------- payload values (PROTOCOL §4) */

typedef enum nmzp_type {
    NMZP_NIL,
    NMZP_BOOL,
    NMZP_INT,
    NMZP_FLOAT,
    NMZP_STR,
    NMZP_BIN,
    NMZP_ARRAY,
    NMZP_MAP
} nmzp_type;

typedef struct nmzp_val nmzp_val;
struct nmzp_val {
    nmzp_type type;
    int b;             /* BOOL                                              */
    long long i;       /* INT                                               */
    double f;          /* FLOAT                                             */
    int f32;           /* FLOAT: it arrived as float 32                     */
    char *s;           /* STR: UTF-8, NUL-terminated; BIN: the bytes        */
    size_t len;        /* STR, BIN: bytes                                   */
    char *key;         /* the member's key, for the values of a MAP         */
    nmzp_val **items;  /* ARRAY elements, MAP values (keys in ->key)        */
    size_t n;
};

/* What every peer reads in one payload unless it said it reads more (§4.2; capability payload-limits, 1.3: a
 * HELLO's and a WELCOME's "max_values" and "max_depth"): containers nested 32 deep, 262144 values (a bin is one) */
#define NMZP_MAX_DEPTH 32
#define NMZP_MAX_VALUES 262144

/* Decode one payload (§4.2: one map, the subset, UTF-8, depth 32, no
 * duplicate keys, at most 262144 values, no trailing bytes). NULL on
 * error, with a message. */
nmzp_val *nmzp_decode(const void *p, size_t n, char *err, size_t errn);
/* (1.3) the same within other limits: max_values values and containers max_depth deep (0: no limit; the decoder
 * recurses once a level, so a depth takes that much of the thread's stack) */
nmzp_val *nmzp_decode_ex(const void *p, size_t n, uint64_t max_values, int64_t max_depth, char *err, size_t errn);
/* the same for any top-level value (test vectors) */
nmzp_val *nmzp_decode_value(const void *p, size_t n, char *err, size_t errn);
/* (1.3, round 6a) any top-level value, within max_values and max_depth (0: no limit), each str that is not valid
 * UTF-8 repaired (U+FFFD for each maximal bad subpart) instead of refused: for bytes a program stored itself before
 * its writer repaired them (a server's kept events), never for what a peer sends */
nmzp_val *nmzp_decode_repair(const void *p, size_t n, uint64_t max_values, int64_t max_depth, char *err, size_t errn);
/* (1.3) a payload's values and depth, counted without decoding it (nothing allocated), as far as needed: 1 =
 * within max_values and max_depth (0: no limit), 0 = past one (*values and *depth: how far it got), -1 = not
 * well formed (cut short, a byte not in the subset). values and depth may be NULL */
int nmzp_payload_within(const void *p, size_t n, uint64_t max_values, int64_t max_depth, uint64_t *values,
                        int64_t *depth);
void nmzp_val_free(nmzp_val *v);
/* (1.3.0 of round 6a: split-messages, PROTOCOL §8.3) a message joined from a split stream: bounded by memory only.
 * Its values are counted first (nothing allocated) and the decoded tree's memory checked against
 * nmzp_memory_available; its depth stays within max_depth (0: no limit), a stack guard. NULL on error: *no_memory
 * (may be NULL) = 1 when it did not fit the memory available, with a message in err */
nmzp_val *nmzp_decode_joined(const void *p, size_t n, int64_t max_depth, int *no_memory, char *err, size_t errn);
/* the memory a decoded tree of these bytes and values takes, about (the joined message's check) */
uint64_t nmzp_decoded_cost(uint64_t bytes, uint64_t values);
const nmzp_val *nmzp_get(const nmzp_val *map, const char *key); /* NULL if absent or not a map */
const nmzp_val *nmzp_at(const nmzp_val *arr, size_t i);
const char *nmzp_str(const nmzp_val *v);                       /* NULL unless a str */
int nmzp_num(const nmzp_val *v, double *out);                  /* int or float: 1 */
int nmzp_int(const nmzp_val *v, long long *out);               /* int, or a whole float: 1 */
int nmzp_bool(const nmzp_val *v, int *out);                    /* 1 = a bool */
const unsigned char *nmzp_bin(const nmzp_val *v, size_t *n);   /* NULL unless a bin */
int nmzp_is_nil(const nmzp_val *v);                            /* absent or nil */
const char *nmzp_get_str(const nmzp_val *map, const char *key);
int nmzp_get_num(const nmzp_val *map, const char *key, double *out);
int nmzp_get_int(const nmzp_val *map, const char *key, long long *out);
int nmzp_get_bool(const nmzp_val *map, const char *key, int *out);
const char *nmzp_type_name(nmzp_type t);

/* Writing (canonical form, §4.3): the writer counts the members of maps and
 * arrays and writes their headers when they end. Keys and values alternate
 * inside maps. */
struct nmzp_mw_level; /* (1.3) a container past depth 32: held on the heap */
typedef struct nmzp_mw {
    nmzp_buf *b;
    int depth;
    size_t start[NMZP_MAX_DEPTH + 1];
    uint64_t count[NMZP_MAX_DEPTH + 1]; /* members so far (a map's pairs): at most 2^32-1, the format's (§4.1) */
    unsigned char map[NMZP_MAX_DEPTH + 1], expect_value[NMZP_MAX_DEPTH + 1];
    int bad; /* a map key that is not a str, a length or a count past the format's u32, or out of memory */
    /* (1.3) the containers past depth 32 (any depth: deeper was refused), freed as the writer comes back to depth
     * 32: only a writer left unfinished deeper than that holds them (nmzp_mw_free) */
    struct nmzp_mw_level *deep;
    int deep_cap;
} nmzp_mw;

void nmzp_mw_init(nmzp_mw *w, nmzp_buf *b);
void nmzp_mw_map(nmzp_mw *w);
void nmzp_mw_end_map(nmzp_mw *w);
void nmzp_mw_arr(nmzp_mw *w);
void nmzp_mw_end_arr(nmzp_mw *w);
void nmzp_mw_key(nmzp_mw *w, const char *k);
void nmzp_mw_str(nmzp_mw *w, const char *s); /* NULL: nil */
void nmzp_mw_strn(nmzp_mw *w, const char *s, size_t n);
void nmzp_mw_int(nmzp_mw *w, long long v);
void nmzp_mw_float(nmzp_mw *w, double v); /* float 64; not finite: nil */
void nmzp_mw_float32(nmzp_mw *w, float v); /* float 32 (test vectors; canonical writers use float 64) */
void nmzp_mw_bool(nmzp_mw *w, int v);
void nmzp_mw_nil(nmzp_mw *w);
void nmzp_mw_bin(nmzp_mw *w, const void *p, size_t n);
void nmzp_mw_f32(nmzp_mw *w, const float *v, size_t n); /* a bin of little-endian float32 (§4.4) */
void nmzp_mw_f64(nmzp_mw *w, const double *v, size_t n); /* ... of float64 */
void nmzp_mw_i32(nmzp_mw *w, const int32_t *v, size_t n); /* ... of int32 */
void nmzp_mw_raw(nmzp_mw *w, const void *encoded, size_t n); /* one value, already encoded */
void nmzp_mw_kstr(nmzp_mw *w, const char *k, const char *s);
void nmzp_mw_kint(nmzp_mw *w, const char *k, long long v);
void nmzp_mw_kfloat(nmzp_mw *w, const char *k, double v);
void nmzp_mw_kbool(nmzp_mw *w, const char *k, int v);
void nmzp_mw_knil(nmzp_mw *w, const char *k);
void nmzp_mw_kbin(nmzp_mw *w, const char *k, const void *p, size_t n);
/* the members of an encoded map, added to the map being written */
void nmzp_mw_members(nmzp_mw *w, const void *encoded_map, size_t n);
/* 0 = the payload is complete and well formed (not so when a str or bin is longer, or a map or array has more
 * members, than the format's u32 holds: 2^32-1) */
int nmzp_mw_done(const nmzp_mw *w);
/* (1.3) what a writer holds past depth 32, given back: for a writer left unfinished (harmless on any other) */
void nmzp_mw_free(nmzp_mw *w);
/* a decoded value written again (canonical form) */
void nmzp_mw_val(nmzp_mw *w, const nmzp_val *v);

/* float32 values from a bin (§4.4): n = len / 4 values into out */
void nmzp_f32_read(const void *bin, size_t n_values, float *out);
void nmzp_f32_write(const float *v, size_t n_values, void *out);
/* the same of float64 (n = len / 8) and int32 (n = len / 4) */
void nmzp_f64_read(const void *bin, size_t n_values, double *out);
void nmzp_f64_write(const double *v, size_t n_values, void *out);
void nmzp_i32_read(const void *bin, size_t n_values, int32_t *out);
void nmzp_i32_write(const int32_t *v, size_t n_values, void *out);

/* (1.3.0 of round 6a: split-messages, PROTOCOL §8.3) A structured payload for a peer: 0 = it fits one frame
 * (max_frame bytes, max_values values, max_depth deep; 0: no such limit), 1 = it must be split (more bytes or
 * values), 2 = it nests deeper than max_depth (splitting does not help), -1 = not well formed */
int nmzp_needs_split(const void *p, size_t n, uint32_t max_frame, uint64_t max_values, int64_t max_depth);
/* A payload of frame type (NMZP_REQUEST, NMZP_RESPONSE or NMZP_EVENT) sent split for request id: the type with MORE
 * and its head ({"op", "request_size"}, {"response_size"} or {"event_size"}: op is a request's operation), the
 * encoded map in DATA frames of at most max_frame bytes (and at most 256 KiB), then END {"size", "sha256"}, with
 * MORE when more_after (more frames of the request follow). send(user, type, flags, id, p, n): 0 = sent. abort
 * (may be NULL) turning non-zero stops it between frames. 0 = sent, 1 = stopped by abort (the caller ends the
 * request: ERROR cancelled), -1 = a send failed */
typedef int (*nmzp_send_fn)(void *user, int type, int flags, uint32_t id, const void *p, size_t n);
int nmzp_send_split(nmzp_send_fn send, void *user, int type, uint32_t id, int more_after, const char *op,
                    const void *p, size_t n, uint32_t max_frame, const volatile int *abort);

/* Valid UTF-8 (no overlong forms, no surrogates, at most U+10FFFF): 1 */
int nmzp_utf8_valid(const char *s, size_t n);
/* (1.3, round 6a) the bytes of a sequence at p that are one unit: *ok = 1 and its length when it is a valid UTF-8
 * character, else *ok = 0 and the length of its maximal bad subpart (at least 1: what one U+FFFD replaces) */
size_t nmzp_utf8_unit(const char *p, const char *end, int *ok);
/* (1.3, round 6a) s added to b as valid UTF-8: each maximal bad subpart replaced by U+FFFD (EF BF BD) */
void nmzp_utf8_fix(nmzp_buf *b, const char *s, size_t n);

/* ----------------------------------------------------- frames (PROTOCOL §3) */

#define NMZP_FRAME_HEADER 12
#define NMZP_HANDSHAKE_MAX 65536u /* frame payloads before WELCOME */
#define NMZP_MIN_FRAME 65536u     /* the smallest max_frame a peer may announce */
#define NMZP_MAX_MESSAGE (1ull << 30) /* the reference client's limit for an answer as a stream (§8.3): 1 GiB */
/* The largest size of data (a dimension, a count of rows, elements or parameters, an index) a peer that did not say
 * it reads wider ones takes: 2^31-1 (PROTOCOL §4.5, capability wide-sizes). Since 1.3.0 */
#define NMZP_NARROW_MAX 2147483647LL
#define NMZP_MORE 0x01

enum {
    NMZP_GREETING = 0x01,
    NMZP_HELLO = 0x02,
    NMZP_WELCOME = 0x03,
    NMZP_CHALLENGE = 0x05, /* password login: the salt and iterations (§5.5) */
    NMZP_PROOF = 0x06,     /* password login: the client's proof (§5.5) */
    NMZP_REQUEST = 0x10,
    NMZP_RESPONSE = 0x11,
    NMZP_ERROR = 0x12,
    NMZP_DATA = 0x13,
    NMZP_END = 0x14,
    NMZP_EVENT = 0x15,
    NMZP_ABORT = 0x16,
    NMZP_PING = 0x20,
    NMZP_PONG = 0x21
};

typedef struct nmzp_frame_head {
    uint32_t length;
    uint8_t type, flags;
    uint16_t reserved;
    uint32_t id;
} nmzp_frame_head;

void nmzp_head_encode(unsigned char out[NMZP_FRAME_HEADER], int type, int flags, uint32_t id, uint32_t length);
void nmzp_head_decode(const unsigned char in[NMZP_FRAME_HEADER], nmzp_frame_head *h);
/* §3's checks of a header: 0 = fine; else the error code (frame_too_large,
 * unknown_frame, protocol_error for flags or reserved bits) */
int nmzp_head_check(const nmzp_frame_head *h, uint32_t max_payload);
const char *nmzp_frame_name(int type); /* "REQUEST", ...; NULL if unknown */
/* append a whole frame to b: 0 = ok */
int nmzp_frame_put(nmzp_buf *b, int type, int flags, uint32_t id, const void *payload, size_t n);
/* a whole frame to a socket (small frames in one write): 0 = ok (declared
 * here, nmzp_socket below) */
typedef intptr_t nmzp_socket;
int nmzp_frame_send(nmzp_socket s, int type, int flags, uint32_t id, const void *payload, size_t n);
/* The next frame at the start of buf[0..n): 1 = a frame (*h, *payload,
 * *consumed = its whole size), 0 = incomplete, -1 = a bad header (*code). */
int nmzp_frame_next(const void *buf, size_t n, uint32_t max_payload, nmzp_frame_head *h, const unsigned char **payload,
                    size_t *consumed, int *code);

/* ------------------------------------------------- errors (PROTOCOL §11) */

enum {
    NMZP_E_PROTOCOL = 100,
    NMZP_E_BAD_MAGIC = 101,
    NMZP_E_VERSION = 102,
    NMZP_E_FRAME_TOO_LARGE = 103,
    NMZP_E_UNKNOWN_FRAME = 104,
    NMZP_E_TIMEOUT = 105,
    NMZP_E_TOO_MANY_CONNECTIONS = 106,
    NMZP_E_SHUTTING_DOWN = 107,
    NMZP_E_UNAUTHORIZED = 108,
    NMZP_E_TOO_MANY_FAILURES = 109,
    NMZP_E_BAD_REQUEST = 200,
    NMZP_E_UNKNOWN_OPERATION = 201,
    NMZP_E_INVALID_NAME = 202,
    NMZP_E_INVALID_ARGUMENT = 203,
    NMZP_E_PAYLOAD_TOO_LARGE = 204,
    NMZP_E_INTEGRITY = 205,
    NMZP_E_TOO_MANY_REQUESTS = 206,
    NMZP_E_CANCELLED = 207,
    NMZP_E_FORBIDDEN = 300,
    NMZP_E_SAVE_NOT_ALLOWED = 301,
    NMZP_E_NOT_FOUND = 400,
    NMZP_E_CONFLICT = 401,
    NMZP_E_QUEUE_FULL = 402,
    NMZP_E_QUOTA_EXCEEDED = 403,
    NMZP_E_BUDGET_EXCEEDED = 404,
    NMZP_E_INTERNAL = 500,
    NMZP_E_UNAVAILABLE = 501,
    NMZP_E_OUT_OF_MEMORY = 502,
    NMZP_E_NUMERIC = 503
};

const char *nmzp_error_name(int code); /* "invalid_argument"; NULL if unknown */
int nmzp_error_code(const char *name); /* 0 if unknown */
/* an ERROR frame's payload: {"code", "name", "message"} (details: NULL, or an encoded map) */
int nmzp_error_payload(nmzp_buf *b, int code, const char *message, const void *details, size_t details_n);

/* ---------------------------------------------- handshake (PROTOCOL §5, §6) */

extern const unsigned char NMZP_MAGIC[8]; /* 4e 4d 5a 50 0d 0a 1a 0a */
#define NMZP_PREFIX 12                    /* magic, u16 major, u16 minor */

void nmzp_prefix_put(unsigned char out[NMZP_PREFIX], int major, int minor);
/* 0 = the magic and a version (*major, *minor); -1 = too short or not the magic */
int nmzp_prefix_get(const void *p, size_t n, int *major, int *minor);

/* HMAC-SHA256 (RFC 2104) */
typedef struct nmzp_sha256 {
    uint32_t h[8];
    uint64_t bytes;
    unsigned char block[64];
    size_t used;
} nmzp_sha256;

typedef struct nmzp_hmac {
    nmzp_sha256 inner, outer;
} nmzp_hmac;

void nmzp_hmac_init(nmzp_hmac *h, const void *key, size_t kn);
void nmzp_hmac_update(nmzp_hmac *h, const void *p, size_t n);
void nmzp_hmac_final(nmzp_hmac *h, unsigned char out[32]);
void nmzp_hmac_sha256(const void *key, size_t kn, const void *msg, size_t n, unsigned char out[32]);

/* §6.1: K = SHA-256(token); key_id; the proofs (server = 1: proof_s) */
void nmzp_auth_key(const char *token, size_t n, unsigned char key[32]);
void nmzp_auth_key_id(const unsigned char key[32], unsigned char id[8]);
void nmzp_auth_proof(const unsigned char key[32], int server, const unsigned char ns[32], const unsigned char nc[32],
                     unsigned char out[32]);

/* §6.2: passwords. PBKDF2-HMAC-SHA256 (RFC 8018) of the password (its UTF-8
 * bytes, not normalised) with the salt; from it, as in SCRAM (RFC 5802):
 * ClientKey = HMAC(SP, "neuromz client key"), StoredKey = SHA-256(ClientKey),
 * ServerKey = HMAC(SP, "neuromz server key"). The server keeps StoredKey and
 * ServerKey (the verifier), never the password or ClientKey. */
#define NMZP_PW_MIN_ITERATIONS 4096UL     /* a client refuses fewer (RFC 7677's minimum) */
#define NMZP_PW_MAX_ITERATIONS 10000000UL /* ... and more */
#define NMZP_PW_SALT_MIN 16
#define NMZP_PW_SALT_MAX 64
typedef struct nmzp_pw_key {
    unsigned char client_key[32], stored_key[32], server_key[32];
} nmzp_pw_key;

void nmzp_pbkdf2_sha256(const void *password, size_t pn, const void *salt, size_t sn, uint32_t iterations,
                        unsigned char *out, size_t outn);
void nmzp_pw_keys(const char *password, size_t pn, const unsigned char *salt, size_t sn, uint32_t iterations,
                  nmzp_pw_key *k);
/* (the iterations are a uint32_t since 1.3.0 of round 5d, the u32 they are on the wire: an unsigned long before)
 * AuthMessage = "neuromz password" || Ns || Nc || u8 salt length || salt || u32 le iterations || user;
 * proof_c = ClientKey ^ HMAC(StoredKey, AuthMessage); proof_s = HMAC(ServerKey, AuthMessage) */
void nmzp_pw_proof(const nmzp_pw_key *k, const unsigned char ns[32], const unsigned char nc[32], const unsigned char *salt,
                   size_t sn, uint32_t iterations, const char *user, unsigned char proof[32]);
void nmzp_pw_server_proof(const unsigned char server_key[32], const unsigned char ns[32], const unsigned char nc[32],
                          const unsigned char *salt, size_t sn, uint32_t iterations, const char *user,
                          unsigned char out[32]);
/* the server's check of proof_c against StoredKey, in constant time: 1 = right */
int nmzp_pw_check(const unsigned char stored_key[32], const unsigned char ns[32], const unsigned char nc[32],
                  const unsigned char *salt, size_t sn, uint32_t iterations, const char *user,
                  const unsigned char proof[32]);

/* ------------------------------------------------------------ sockets */

/* nmzp_socket: an intptr_t (declared with the frames above) */
#define NMZP_NO_SOCKET ((nmzp_socket)-1)

int nmzp_net_init(void); /* once per process (Winsock); 0 = ok */
/* Connect (TCP keepalive on, §10). */
nmzp_socket nmzp_connect(const char *host, int port, int timeout_ms, char *err, size_t errn);
/* TCP keepalive on s: probes after idle_s seconds of silence, every
 * interval_s, count of them unanswered = the connection is dead. 0 = set
 * (as far as the system allows). nmzp_connect and nmzp_accept call it with
 * 10, 5, 3. */
int nmzp_keepalive(nmzp_socket s, int idle_s, int interval_s, int count);
/* Listen on bind:port (port 0 = any free port, *bound tells which). */
nmzp_socket nmzp_listen(const char *bind, int port, int backlog, int *bound, char *err, size_t errn);
/* Wait up to timeout_ms for a connection: the socket, or NMZP_NO_SOCKET
 * (*timed_out = 1 when nothing came). peer: "address:port". */
nmzp_socket nmzp_accept(nmzp_socket s, int timeout_ms, int *timed_out, char *peer, size_t peern);
int nmzp_send_all(nmzp_socket s, const void *p, size_t n); /* 0 = ok, -2 = no progress for the send timeout */
/* Of p[0..n), what s takes now, waiting no more than timeout_ms for room: the bytes sent (> 0), 0 when none went, -1
 * an error. With heard, it waits for the peer's bytes too: *heard = 1 when some are waiting to be read (the peer
 * lives, though it takes nothing now). */
int64_t nmzp_send_some(nmzp_socket s, const void *p, size_t n, int timeout_ms, int *heard); /* (since 1.3.0 of round 5d
                                                    * an int64_t: it was a long, 32 bits on Windows) */
int nmzp_socket_send_timeout(nmzp_socket s, int ms); /* SO_SNDTIMEO: sending that makes no progress for ms fails */
/* > 0 bytes, 0 = closed by the peer, -1 = error, -2 = nothing within timeout_ms (an int64_t since 1.3.0 of round 5d:
 * it was a long, 32 bits on Windows) */
int64_t nmzp_recv(nmzp_socket s, void *p, size_t n, int timeout_ms);
void nmzp_close(nmzp_socket s);
/* close after the peer has read what was sent: stop sending, discard what
 * the peer still sends (at most ms milliseconds), then close (a plain close
 * with unread input makes the system reset the connection, and the peer
 * may lose the last frame) */
void nmzp_close_graceful(nmzp_socket s, int ms);
/* stop both directions now: a thread blocked in nmzp_recv on s returns */
void nmzp_shutdown(nmzp_socket s);
const char *nmzp_sock_error(char *buf, size_t n); /* the last socket error, as text */
/* (1.3.0 of round 6a) the memory this program can use now without swapping, in bytes (Linux MemAvailable, Windows'
 * available physical memory, macOS' free, inactive and purgeable pages); 0 = not known (no check is made) */
uint64_t nmzp_memory_available(void);

/* ------------------------------------------------------------ client */

/* The outcome of a call: the server's ERROR (code > 0), or a broken
 * connection (code -1, the message says why). */
typedef struct nmzp_error {
    int code;
    char name[40];      /* one of §11's stable words (the longest is 20 bytes); a client knows a code by its range */
    char *text;         /* the message, whole, as the server wrote it: read it with nmzp_error_message; NULL = none.
                           Since 2.3.0 it has its own memory (it was message[1024], cut to fit): start each nmzp_error
                           as {0}, and free it with nmzp_error_clear. A call that fills it frees what it had. */
    char *job_id;       /* details.job: the job the error is about, whole (NULL = none): read it with nmzp_error_job.
                           Since 1.3.0 of round 5d its own memory, freed with the message (it was job[24], cut to fit) */
    int64_t retry_after_s; /* details.retry_after_s (too_many_failures): 0 = not given (a long before 1.3.0's round 5d) */
} nmzp_error;

/* e's message ("" = none) */
const char *nmzp_error_message(const nmzp_error *e);
/* the job e is about ("" = none) */
const char *nmzp_error_job(const nmzp_error *e);
/* free e's message and job, and make e as {0} again */
void nmzp_error_clear(nmzp_error *e);
/* fill e: the code, the name and the message (printf's format; an argument may be e's message), freeing what it had;
 * without memory for the message it is "out of memory" */
void nmzp_error_set(nmzp_error *e, int code, const char *name, const char *fmt, ...)
#if defined(__GNUC__) || defined(__clang__)
    __attribute__((format(printf, 4, 5)))
#endif
    ;
/* only e's message (the same, the code, the name and the job as they are) */
void nmzp_error_say(nmzp_error *e, const char *fmt, ...)
#if defined(__GNUC__) || defined(__clang__)
    __attribute__((format(printf, 2, 3)))
#endif
    ;

typedef struct nmzp_frame {
    nmzp_frame_head h;
    nmzp_buf payload;
} nmzp_frame;

typedef struct nmzp_client {
    /* set before connecting (nmzp_client_init sets defaults) */
    char host[256];    /* a DNS name (at most 253 bytes) or an address: nmzp_parse_hostport refuses a longer one */
    int port;
    /* Since 1.3.0 of round 5d the texts a program gives are whole, in memory of their own, freed by nmzp_client_free
     * (they were token[512], login[65], name[65], version[33], cut to fit; project[65], which nothing read, is gone) */
    char *token;       /* "" = no token (nmzp_client_init copies it; a server may keep tokens of any form, §6) */
    char *login;       /* password login (§5.5): the user name, of any length; "" = none (nmzp_client_login). A server
                          without no-fixed-limits takes at most 64 characters: a longer one is refused before it is
                          sent (bad_request) */
    char *password;    /* ... and its password, of any length (nmzp_client_login; kept for reconnecting until
                          nmzp_client_free). Since 2.3.0 a pointer (it was password[512], cut to fit) */
    char *client_name;    /* the client program, for the server's log, whole (nmzp_client_program; "nmzp") */
    char *client_version; /* ... and its version (NMZP_VERSION) */
    int timeout_ms;    /* connect, the handshake, and each wait for a frame (default 30000) */
    int connect_timeout_ms; /* making the TCP connection (default 10000; 0 = timeout_ms) */
    int allow_no_auth; /* accept a server without authentication though a token is set */
    int max_frame_in;  /* announced in HELLO (0: the server's) */
    uint64_t max_message_in; /* the largest answer taken as a stream (§8.3), announced in HELLO to a server with
                                large-messages (default NMZP_MAX_MESSAGE; 0 = none) */
    int ping_ms;       /* §10 heartbeat: PING after this much silence while waiting (default 2000; 0 = off) */
    int lost_ms;       /* ... and the connection is lost after this much (default 10000) */
    int send_stall_ms; /* sending that makes no progress for this long, while nothing comes from the server
                          either, is a lost connection (default 10000: a link lost during an upload is said in
                          seconds; 0 = never). A server that takes nothing for a while (its disk) sends PING
                          meanwhile (§10), read as it arrives. */
    /* a flag a signal handler sets (Ctrl-C), or NULL: while a call waits for its request's frames, the flag
     * turning non-zero sends ABORT for the request once (§7.4) and the call reads on to the request's last
     * frame, as the server ends it (ERROR cancelled, mostly); waits wake every 100 ms to look. Since 1.2.0 */
    const volatile sig_atomic_t *interrupt;
    int interrupted; /* the flag was seen set (nmzp_client_recv returned 2 for it); 0 again when it is cleared */
    /* from the handshake */
    int connected, major, minor;
    /* Since 2.3.0 the server's words are whole, in memory of their own ("" before connecting; it was fixed arrays that
     * cut them: capabilities[1024], ...), freed by nmzp_client_free. */
    char *server, *server_version, *session;
    char *user;             /* WELCOME's "user" (whole since 1.3.0 of round 5d: it was user[65]) */
    char *permissions;      /* "read,train" */
    char *capabilities;     /* "events,generate,..." */
    char *auth_methods;     /* the greeting's: "hmac-sha256,password" */
    char auth_used[16];     /* "hmac-sha256", "password", "none": §6's method names (the longest is 11 bytes) */
    char *default_project;  /* WELCOME's "project" (whole since 1.3.0 of round 5d: it was default_project[65]) */
    int heartbeat_s;        /* WELCOME's "heartbeat_s" (0: the server did not say) */
    uint32_t max_frame;     /* the limit for what we send */
    uint32_t max_frame_out; /* the limit the server keeps to */
    uint64_t max_message;     /* a larger request goes as a stream of at most this (§8.3; 0: the server takes none) */
    uint64_t max_message_out; /* ... and a larger answer comes as one of at most this (0: none) */
    uint64_t max_inflight, idle_timeout; /* (64-bit since 1.3.0 of round 5d: the server's numbers, whole) */
    int server_auth; /* 1 = hmac-sha256, 0 = none */
    /* state */
    nmzp_socket sock;
    uint32_t next_id;
    nmzp_buf rx;
    char *err; /* why the last call failed (also in its nmzp_error), whole ("" = nothing); since 2.3.0 a pointer */
    /* password keys of the last login (salt, iterations), so reconnecting does not run PBKDF2 again */
    unsigned char pw_salt[NMZP_PW_SALT_MAX];
    size_t pw_salt_n;
    uint32_t pw_iterations; /* (at most NMZP_PW_MAX_ITERATIONS; an unsigned long before 1.3.0's round 5d) */
    nmzp_pw_key pw_key;
    double last_rx, last_ping; /* when the last bytes arrived, the last PING went (the heartbeat's clock) */
    /* Since 1.3.0: sizes of data past 2^31-1 (PROTOCOL §4.5, capability wide-sizes) */
    int wide_sizes_in; /* set before connecting: this program reads such sizes whole, so its HELLO says
                          "wide_sizes": true to a server that announces wide-sizes (nmzp_client_init sets 1) */
    int wide_sizes;    /* from the greeting: the server announced wide-sizes, so it reads them whole; without it a
                          request must not carry one (nmzp_client_size_fits) */
    /* Since 1.3.0 of round 5e (capability payload-limits): what one payload may hold. _in: what this program reads
     * (nmzp_client_set_limits; the defaults NMZP_MAX_VALUES and NMZP_MAX_DEPTH), said in HELLO when more than them.
     * _out: what the server reads, from WELCOME (the defaults from a server that does not say) */
    uint64_t max_values_in, max_values_out;
    int64_t max_depth_in, max_depth_out;
    /* Since 1.3.0 of round 6a (capability split-messages, PROTOCOL §8.3): split_in, set before connecting
     * (nmzp_client_init: 1): this program joins split messages, so its HELLO says "split": true to a server with the
     * capability. split: the server's WELCOME said "split": true: answers and events past this program's limits come
     * split (joined here, bounded by memory only), and a request past the server's goes split (bounded by memory
     * only: max_message does not apply) */
    int split_in, split;
} nmzp_client;

void nmzp_client_init(nmzp_client *c, const char *host, int port, const char *token);
/* password login instead of a token (§5.5): copies both, whole; "" clears */
void nmzp_client_login(nmzp_client *c, const char *user, const char *password);
/* the program's name and version for HELLO (§5.3), copied whole (NULL: as it was). Since 1.3.0 of round 5d */
void nmzp_client_program(nmzp_client *c, const char *name, const char *version);
/* (1.3.0 of round 5e) what this program reads in one payload, set before connecting: values and depth (0 or
 * less: the defaults, NMZP_MAX_VALUES and NMZP_MAX_DEPTH). Its HELLO says them to a server with payload-limits when
 * they are more than the defaults, and its answers are read within them */
void nmzp_client_set_limits(nmzp_client *c, uint64_t max_values, int64_t max_depth);
/* (1.3.0 of round 5e) what the server reads in one payload, once connected: its WELCOME's max_values and
 * max_depth, or the defaults from a server that does not say them; a request past them is refused before it is
 * sent (payload_too_large). Either pointer may be NULL */
void nmzp_client_limits_out(const nmzp_client *c, uint64_t *max_values, int64_t *max_depth);
/* 1 = the greeting (or server.capabilities) named this capability */
int nmzp_client_has(const nmzp_client *c, const char *capability);
/* A size of data (what: its name in the message, e.g. "a dimension") for a request (PROTOCOL §4.5): 1 = it may go to
 * this server (it is at most NMZP_NARROW_MAX, or the server has wide-sizes); 0 = it may not, and e (if given) and
 * c->err say so: payload_too_large, the server does not have the capability wide-sizes (since 1.3.0 of round 5d: it
 * said the server needs a newer NeuroMZ, a version). Since 1.3.0 */
int nmzp_client_size_fits(nmzp_client *c, const char *what, long long v, nmzp_error *e);
/* connect and do the handshake: 0 = ok; -1 = failed (c->err; e, if given, gets the server's ERROR) */
int nmzp_client_connect(nmzp_client *c, nmzp_error *e);
/* close the connection; c keeps the login and what the server said, and the next call connects again */
void nmzp_client_close(nmzp_client *c);
/* close it and free what c keeps (the password and the server's words, text of their own since 2.3.0), when it is
 * not used any more or before nmzp_client_init makes it new again: a client that is not freed keeps that memory */
void nmzp_client_free(nmzp_client *c);
uint32_t nmzp_client_id(nmzp_client *c); /* a new request id */
/* one frame out: 0 = ok */
int nmzp_client_send(nmzp_client *c, int type, int flags, uint32_t id, const void *p, size_t n);
/* the next frame in (PING is answered here and not returned): 1 = a frame,
 * 0 = nothing within timeout_ms, -1 = the connection failed (c->err), 2 = c->interrupt was just set (once
 * each time it is set; a wait, timeout_ms not 0, looks at it). Free f with nmzp_frame_free. */
int nmzp_client_recv(nmzp_client *c, nmzp_frame *f, int timeout_ms);
void nmzp_frame_init(nmzp_frame *f);
void nmzp_frame_free(nmzp_frame *f);

/* Calls. req is an encoded request map (with "op"). They return 0 = the
 * answer arrived (*out: the RESPONSE map, free with nmzp_val_free), 1 = the
 * server answered with ERROR (*e), -1 = the connection failed (*e: code -1,
 * c->err); a connection that failed is closed, and the next call
 * reconnects. Frames of other requests that arrive meanwhile are dropped. */
int nmzp_call(nmzp_client *c, const nmzp_buf *req, nmzp_val **out, nmzp_error *e);
/* an upload (§8.1): req gets "size"; the bytes come from read(user, buf,
 * max) (> 0 bytes, 0 at the end, < 0 to give up); size is any up to 2^63-1. (An int64_t since 1.3.0 of round 5d: it
 * was a long, 32 bits on Windows) */
typedef int64_t (*nmzp_read_fn)(void *user, void *buf, size_t max);
int nmzp_call_upload(nmzp_client *c, const nmzp_buf *req, uint64_t size, nmzp_read_fn read, void *user, nmzp_val **out,
                     nmzp_error *e);
int nmzp_call_upload_mem(nmzp_client *c, const nmzp_buf *req, const void *data, size_t n, nmzp_val **out, nmzp_error *e);
/* a download (§8.2): *head = the RESPONSE map, set before the first write (a write
 * callback may read it); the bytes to write(user, p, n) (non-zero: stop, ABORT); the
 * size and SHA-256 are checked (integrity_error) */
typedef int (*nmzp_write_fn)(void *user, const void *p, size_t n);
int nmzp_call_download(nmzp_client *c, const nmzp_buf *req, nmzp_val **head, nmzp_write_fn write, void *user,
                       nmzp_error *e);
/* the same, with the END map (*end, free with nmzp_val_free; NULL on an error): what a stream reports at its end,
 * e.g. chat.turn's "reused" */
int nmzp_call_download_end(nmzp_client *c, const nmzp_buf *req, nmzp_val **head, nmzp_write_fn write, void *user,
                           nmzp_val **end, nmzp_error *e);
int nmzp_write_to_buf(void *user, const void *p, size_t n); /* user = an nmzp_buf */

/* Compressed uploads (§8.1, capability "upload-zstd"): one zstd frame per
 * upload stream (zstd 1.5.7, vendored: third_party/zstd). A window of
 * 2^NMZP_ZSTD_WINDOW_LOG bytes (128 MiB, as `zstd --long=27`) with
 * long-distance matching; the frame records its content size. */
#define NMZP_ZSTD_WINDOW_LOG 27
#define NMZP_ZSTD_LEVEL 9 /* the program's default level (86-89% smaller on the measured CSVs, 30+ MB/s) */
const char *nmzp_zstd_version(void); /* "1.5.7" */
typedef struct nmzp_zenc nmzp_zenc;
/* a compressor for one frame of `total` bytes (level 1..19; err: why, on NULL) */
nmzp_zenc *nmzp_zenc_new(int level, int window_log, uint64_t total, char *err, size_t errn);
/* in[0..n) compressed, appended to out (end: these are the last bytes, the frame is closed); 0 ok, -1 err */
int nmzp_zenc_feed(nmzp_zenc *z, const void *in, size_t n, int end, nmzp_buf *out, char *err, size_t errn);
void nmzp_zenc_free(nmzp_zenc *z);
typedef struct nmzp_zdec nmzp_zdec;
/* a decompressor for one frame, bounded: a window of at most 2^window_log_max bytes, at most `limit` bytes out */
nmzp_zdec *nmzp_zdec_new(int window_log_max, uint64_t limit);
/* in[0..n) decoded, each piece to write(user, p, k); -1 (err) for a damaged stream, a window or output past the
 * bounds, data after the frame, or write failing */
int nmzp_zdec_feed(nmzp_zdec *z, const void *in, size_t n, nmzp_write_fn write, void *user, char *err, size_t errn);
int nmzp_zdec_done(const nmzp_zdec *z);     /* 1: the frame ended */
uint64_t nmzp_zdec_out(const nmzp_zdec *z); /* bytes decoded so far */
void nmzp_zdec_free(nmzp_zdec *z);
/* a compressed upload: req has the upload's fields ("size": the file's bytes, for a resume "offset", and
 * "encoding": "zstd"); `count` bytes (size - offset) are read from read(), compressed at `level` and
 * sent as one frame; END's size and SHA-256 are the compressed stream's. *wire (if not NULL): the bytes sent. */
int nmzp_call_upload_zstd(nmzp_client *c, const nmzp_buf *req, uint64_t count, int level, nmzp_read_fn read,
                          void *user, nmzp_val **out, nmzp_error *e, uint64_t *wire);
/* a subscription (§9): *head = the RESPONSE map; each event to fn (non-zero:
 * unsubscribe, ABORT); 0 when the subscription ended with its last event
 * (or after fn stopped it) */
typedef int (*nmzp_event_fn)(void *user, const char *event, long long seq, const nmzp_val *data);
int nmzp_call_events(nmzp_client *c, const nmzp_buf *req, nmzp_val **head, nmzp_event_fn fn, void *user,
                     nmzp_error *e);

/* "host", "host:port", "[v6]:port" -> host and port (default if absent); 0 = ok */
int nmzp_parse_hostport(const char *s, char *host, size_t hostn, int *port);

/* ------------------------------------------------------------ SHA-256 */

void nmzp_sha256_init(nmzp_sha256 *s);
void nmzp_sha256_update(nmzp_sha256 *s, const void *p, size_t n);
void nmzp_sha256_final(nmzp_sha256 *s, unsigned char out[32]);
void nmzp_sha256_of(const void *p, size_t n, unsigned char out[32]);
void nmzp_sha256_hex(const void *p, size_t n, char out[65]);
void nmzp_hex(const unsigned char *p, size_t n, char *out); /* 2n+1 bytes */
/* compare without an early exit: 1 = equal */
int nmzp_ct_equal(const void *a, const void *b, size_t n);
/* n random bytes from the operating system: 0 = ok */
int nmzp_random(void *p, size_t n);

/* ----------------------------------------------------- names and time */

/* A model or dataset name by PROTOCOL.md §1: 1 = valid. (1.3) Of any length: the 64 is gone; a server bounds a
 * name that becomes a file name by its file system (invalid_name), and a client facing a server without the
 * capability no-fixed-limits applies the old 64 itself */
int nmzp_name_valid(const char *name);
void nmzp_time_rfc3339(long long unix_seconds, char out[32]);
long long nmzp_now(void); /* seconds since 1970 (UTC) */
double nmzp_clock(void);  /* seconds, monotonic */
void nmzp_sleep_ms(int ms);

#ifdef __cplusplus
}
#endif

#endif /* NMZP_H */
