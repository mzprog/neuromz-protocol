/* test_wire.c — unit tests of nmzp: the payload codec (MessagePack subset),
 * frames, the handshake prefix, HMAC-SHA256 and the key derivation, UTF-8,
 * SHA-256, JSON, names, times and addresses. The shared vectors are
 * checked by nmz-vectors (tests/vectors.c). */
#include "nmzp.h"
#include "nmzp_json.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

static int g_checks, g_fails;

#define CHECK(c)                                                                                                       \
    do {                                                                                                               \
        g_checks++;                                                                                                    \
        if (!(c)) {                                                                                                    \
            g_fails++;                                                                                                 \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                                               \
        }                                                                                                              \
    } while (0)

static int hex_is(const nmzp_buf *b, const char *hex) {
    char *h = malloc(b->len * 2 + 1);
    int r;
    nmzp_hex((const unsigned char *)b->data, b->len, h);
    r = !strcmp(h, hex);
    if (!r) fprintf(stderr, "  got %s\n  want %s\n", h, hex);
    free(h);
    return r;
}

static size_t unhex(const char *hex, unsigned char *out) {
    size_t len = strlen(hex) / 2, j;
    for (j = 0; j < len; j++) {
        unsigned x = 0;
        sscanf(hex + 2 * j, "%2x", &x);
        out[j] = (unsigned char)x;
    }
    return len;
}

static nmzp_json *parse(const char *s) { return nmzp_json_parse(s, strlen(s), 0, NULL, 0); }

static void test_json(void) {
    nmzp_json *j;
    char err[128];
    double d;
    int b;
    nmzp_buf out;
    nmzp_jw w;
    j = parse("{\"a\": [1, -2.5e3, true, null, \"x\\u00e9\\ud83d\\ude00\\n\"], \"b\": {}, \"c\": false}");
    CHECK(j && j->type == NMZP_JSON_OBJECT && j->n == 3);
    CHECK(nmzp_json_num(nmzp_json_at(nmzp_json_get(j, "a"), 1), &d) && d == -2500);
    CHECK(nmzp_json_bool(nmzp_json_at(nmzp_json_get(j, "a"), 2), &b) && b == 1);
    CHECK(nmzp_json_at(nmzp_json_get(j, "a"), 3)->type == NMZP_JSON_NULL);
    CHECK(!strcmp(nmzp_json_str(nmzp_json_at(nmzp_json_get(j, "a"), 4)), "x\xc3\xa9\xf0\x9f\x98\x80\n"));
    { /* a number of any length (round 5a: one of 64 characters or more was refused) */
        char text[400] = "[0.";
        nmzp_json *k;
        memset(text + 3, '0', 300);
        snprintf(text + 303, sizeof text - 303, "125]");
        k = parse(text);
        CHECK(k && nmzp_json_num(nmzp_json_at(k, 0), &d) && d > 1.24e-301 && d < 1.26e-301);
        nmzp_json_free(k);
    }
    CHECK(nmzp_json_get_bool(j, "c", &b) && b == 0);
    CHECK(nmzp_json_get(j, "missing") == NULL && nmzp_json_get_str(j, "a") == NULL);
    nmzp_json_free(j);
    /* invalid inputs: never a crash, always a message */
    {
        static const char *const bad[] = {"", "{", "[1,]", "{\"a\" 1}", "01", "1.", "-", "\"\\x\"", "\"\x01\"", "tru",
                                          "[1 2]", "{\"a\":1,}", "\"\\ud800\"",
                                          "1e", "nul", "\"abc", "[[[]", "1 2", "{1:2}", NULL};
        int i;
        for (i = 0; bad[i]; i++) {
            err[0] = '\0';
            j = nmzp_json_parse(bad[i], strlen(bad[i]), 0, err, sizeof err);
            CHECK(j == NULL && err[0]);
            if (j) fprintf(stderr, "  accepted: %s\n", bad[i]);
            nmzp_json_free(j);
        }
    }
    { /* (1.3, round 6a) bad UTF-8 in a string is read as U+FFFD for each maximal bad subpart, not refused: a file
       * written before the writers repaired it (a BPE sample cut inside a character) is read with the rest */
        static const char *const in[] = {"\"\xc3\x28\"", "\"\xed\xa0\x80\"", "\"ab\xe4\xb8\"", "\"\xf0\x9f\x98\"", NULL};
        static const char *const want[] = {"\xef\xbf\xbd(", "\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd", "ab\xef\xbf\xbd",
                                          "\xef\xbf\xbd", NULL};
        int i;
        for (i = 0; in[i]; i++) {
            j = nmzp_json_parse(in[i], strlen(in[i]), 0, err, sizeof err);
            CHECK(j && nmzp_json_str(j) && !strcmp(nmzp_json_str(j), want[i]));
            nmzp_json_free(j);
        }
    }
    {
        char deep[200];
        int i;
        for (i = 0; i < 100; i++) deep[i] = '[';
        for (i = 100; i < 200; i++) deep[i] = ']';
        CHECK(nmzp_json_parse(deep, 200, 64, err, sizeof err) == NULL && strstr(err, "deeply"));
        j = nmzp_json_parse(deep + 40, 120, 64, err, sizeof err); /* 60 deep: fine */
        CHECK(j != NULL);
        nmzp_json_free(j);
    }
    /* writing, and back */
    nmzp_buf_init(&out);
    nmzp_jw_init(&w, &out);
    nmzp_jw_obj(&w);
    nmzp_jw_kstr(&w, "s", "q\"\\\n\t\x01");
    nmzp_jw_knum(&w, "n", 0.1);
    nmzp_jw_kint(&w, "i", -42);
    nmzp_jw_knum(&w, "nan", NAN);
    nmzp_jw_kbool(&w, "t", 1);
    nmzp_jw_key(&w, "a");
    nmzp_jw_arr(&w);
    nmzp_jw_num(&w, 3);
    nmzp_jw_str(&w, NULL);
    nmzp_jw_obj(&w);
    nmzp_jw_end_obj(&w);
    nmzp_jw_end_arr(&w);
    nmzp_jw_end_obj(&w);
    CHECK(!strcmp(out.data, "{\"s\":\"q\\\"\\\\\\n\\t\\u0001\",\"n\":0.1,\"i\":-42,\"nan\":null,\"t\":true,\"a\":[3,null,{}]}"));
    j = parse(out.data);
    CHECK(j && !strcmp(nmzp_json_get_str(j, "s"), "q\"\\\n\t\x01"));
    nmzp_json_free(j);
    nmzp_buf_free(&out);
}



static void test_mpack_write(void) {
    nmzp_buf b;
    nmzp_mw w;
    nmzp_buf_init(&b);
    nmzp_mw_init(&w, &b);
    nmzp_mw_map(&w);
    nmzp_mw_kint(&w, "a", 200);
    nmzp_mw_kint(&w, "b", -33);
    nmzp_mw_kint(&w, "c", 65536);
    nmzp_mw_kfloat(&w, "d", 1.5);
    nmzp_mw_kfloat(&w, "e", NAN); /* not finite: nil */
    nmzp_mw_kbool(&w, "f", 1);
    nmzp_mw_kstr(&w, "g", NULL);
    nmzp_mw_end_map(&w);
    CHECK(nmzp_mw_done(&w) == 0);
    CHECK(hex_is(&b, "87a161ccc8a162d0dfa163ce00010000a164cb3ff8000000000000a165c0a166c3a167c0"));
    /* headers grow with the counts and shrink back: 16 elements are an array 16 */
    nmzp_buf_clear(&b);
    nmzp_mw_init(&w, &b);
    nmzp_mw_arr(&w);
    {
        int i;
        for (i = 0; i < 16; i++) nmzp_mw_int(&w, i);
    }
    nmzp_mw_end_arr(&w);
    CHECK(b.len == 3 + 16 && (unsigned char)b.data[0] == 0xdc && b.data[1] == 0 && b.data[2] == 16);
    /* nested: the inner header shrinks first, then the outer */
    nmzp_buf_clear(&b);
    nmzp_mw_init(&w, &b);
    nmzp_mw_map(&w);
    nmzp_mw_key(&w, "x");
    nmzp_mw_arr(&w);
    nmzp_mw_arr(&w);
    nmzp_mw_end_arr(&w);
    nmzp_mw_int(&w, -1);
    nmzp_mw_end_arr(&w);
    nmzp_mw_end_map(&w);
    CHECK(hex_is(&b, "81a1789290ff"));
    /* misuse is noticed */
    nmzp_buf_clear(&b);
    nmzp_mw_init(&w, &b);
    nmzp_mw_map(&w);
    nmzp_mw_int(&w, 1); /* a value where a key belongs */
    nmzp_mw_end_map(&w);
    CHECK(nmzp_mw_done(&w) != 0);
    nmzp_buf_clear(&b);
    nmzp_mw_init(&w, &b);
    nmzp_mw_map(&w);
    nmzp_mw_key(&w, "k"); /* a key without its value */
    nmzp_mw_end_map(&w);
    CHECK(nmzp_mw_done(&w) != 0);
    nmzp_buf_clear(&b);
    nmzp_mw_init(&w, &b);
    nmzp_mw_arr(&w); /* not closed */
    CHECK(nmzp_mw_done(&w) != 0);
    { /* f32 */
        float v[2] = {1.0f, -2.0f}, back[2];
        nmzp_buf_clear(&b);
        nmzp_mw_init(&w, &b);
        nmzp_mw_f32(&w, v, 2);
        CHECK(hex_is(&b, "c4080000803f000000c0"));
        nmzp_f32_read(b.data + 2, 2, back);
        CHECK(back[0] == 1.0f && back[1] == -2.0f);
    }
    { /* f64 and i32 (§4.4, 1.1) */
        double v[2] = {1.0, -2.0}, back[2];
        int32_t iv[3] = {1, -2, INT32_MIN}, iback[3];
        nmzp_buf_clear(&b);
        nmzp_mw_init(&w, &b);
        nmzp_mw_f64(&w, v, 2);
        CHECK(hex_is(&b, "c410000000000000f03f00000000000000c0"));
        nmzp_f64_read(b.data + 2, 2, back);
        CHECK(back[0] == 1.0 && back[1] == -2.0);
        nmzp_buf_clear(&b);
        nmzp_mw_init(&w, &b);
        nmzp_mw_i32(&w, iv, 3);
        CHECK(hex_is(&b, "c40c01000000feffffff00000080"));
        nmzp_i32_read(b.data + 2, 3, iback);
        CHECK(iback[0] == 1 && iback[1] == -2 && iback[2] == INT32_MIN);
    }
    nmzp_buf_free(&b);
}

/* Sizes past 2^31 and 2^32 (round 5b, PROTOCOL §4.5): ints carry them whole both ways, the writer never cuts a
 * length or a count to 32 bits (a str, bin, array or map past the format's u32 makes the payload bad), and a count
 * past what is there is refused. Nothing of that size is allocated: the oversized calls are refused before they read
 * their argument's bytes. */
static void test_wide_payloads(void) {
    static const long long ints[] = {2147483647LL, 2147483648LL, 4294967295LL, 4294967296LL, 4294967297LL,
                                     -2147483648LL, -2147483649LL, 9007199254740993LL, INT64_MAX, INT64_MIN};
    char err[200];
    nmzp_buf b;
    nmzp_mw w;
    nmzp_val *v;
    long long i;
    size_t k;
    nmzp_buf_init(&b);
    nmzp_mw_init(&w, &b);
    nmzp_mw_map(&w);
    for (k = 0; k < sizeof ints / sizeof *ints; k++) {
        char key[8];
        snprintf(key, sizeof key, "k%u", (unsigned)k);
        nmzp_mw_kint(&w, key, ints[k]);
    }
    nmzp_mw_kfloat(&w, "f", 8589934592.0); /* 2^33 as a whole float: an int (§4.3) */
    nmzp_mw_end_map(&w);
    CHECK(nmzp_mw_done(&w) == 0);
    v = nmzp_decode(b.data, b.len, err, sizeof err);
    CHECK(v != NULL);
    for (k = 0; v && k < sizeof ints / sizeof *ints; k++) {
        char key[8];
        snprintf(key, sizeof key, "k%u", (unsigned)k);
        CHECK(nmzp_get_int(v, key, &i) && i == ints[k]);
    }
    CHECK(nmzp_get_int(v, "f", &i) && i == 8589934592LL);
    nmzp_val_free(v);
    /* the shortest forms past 32 bits (§4.3) */
    nmzp_buf_clear(&b);
    nmzp_mw_init(&w, &b);
    nmzp_mw_arr(&w);
    nmzp_mw_int(&w, 2147483648LL);
    nmzp_mw_int(&w, 4294967296LL);
    nmzp_mw_int(&w, -2147483649LL);
    nmzp_mw_end_arr(&w);
    CHECK(hex_is(&b, "93ce80000000cf0000000100000000d3ffffffff7fffffff"));
    if (sizeof(size_t) > 4) { /* a length or a count past the format's u32: bad, never cut */
        static const char one = 0;
        const size_t past = (size_t)1 << 32; /* (never read: refused before) */
        size_t at;
        nmzp_buf_clear(&b);
        nmzp_mw_init(&w, &b);
        nmzp_mw_arr(&w);
        at = b.len;
        nmzp_mw_bin(&w, &one, past);
        CHECK(nmzp_mw_done(&w) != 0 && b.len == at);
        nmzp_buf_clear(&b);
        nmzp_mw_init(&w, &b);
        nmzp_mw_arr(&w);
        at = b.len;
        nmzp_mw_strn(&w, &one, past);
        CHECK(nmzp_mw_done(&w) != 0 && b.len == at);
        nmzp_buf_clear(&b);
        nmzp_mw_init(&w, &b);
        nmzp_mw_arr(&w);
        at = b.len;
        nmzp_mw_f32(&w, (const float *)NULL, past / 4); /* 2^32 bytes */
        nmzp_mw_f64(&w, (const double *)NULL, SIZE_MAX / 4); /* a byte size that overflows */
        nmzp_mw_i32(&w, (const int32_t *)NULL, (SIZE_MAX / 4) + 1);
        CHECK(nmzp_mw_done(&w) != 0 && b.len == at);
        nmzp_buf_clear(&b); /* 2^32-1 members is the most an array 32 holds: one more is bad */
        nmzp_mw_init(&w, &b);
        nmzp_mw_arr(&w);
        w.count[1] = 0xfffffffeu;
        nmzp_mw_int(&w, 1);
        CHECK(!w.bad && w.count[1] == 0xffffffffu);
        nmzp_mw_int(&w, 2);
        CHECK(w.bad && w.count[1] == 0xffffffffu);
        nmzp_buf_clear(&b); /* ... and of a map's pairs, members added whole */
        nmzp_mw_init(&w, &b);
        nmzp_mw_map(&w);
        w.count[1] = 0xfffffff0u;
        nmzp_mw_members(&w, "\xdf\x00\x00\x00\x10", 5);
        CHECK(w.bad);
    }
    /* counts and lengths of 2^32-1 claimed by a few bytes: cut short, nothing allocated (§4.2) */
    v = nmzp_decode_value("\xdd\xff\xff\xff\xff\x01", 6, err, sizeof err);
    CHECK(v == NULL && strstr(err, "more values than the payload holds"));
    v = nmzp_decode_value("\xdf\xff\xff\xff\xff\xa1k\x01", 8, err, sizeof err);
    CHECK(v == NULL && strstr(err, "more pairs than the payload holds"));
    v = nmzp_decode_value("\xc6\xff\xff\xff\xff\x01", 6, err, sizeof err);
    CHECK(v == NULL && strstr(err, "ends inside a value"));
    v = nmzp_decode_value("\xdb\xff\xff\xff\xff\x61", 6, err, sizeof err);
    CHECK(v == NULL && strstr(err, "ends inside a value"));
    nmzp_buf_free(&b);
}

static void test_mpack_read(void) {
    unsigned char doc[64];
    size_t dn = unhex("83a26f70a66865616c7468a16ed1ff00a17892cb3ff8000000000000c40107", doc);
    char err[200];
    nmzp_val *v = nmzp_decode(doc, dn, err, sizeof err);
    long long i = 0;
    double d = 0;
    size_t n = 0;
    CHECK(v && v->type == NMZP_MAP && v->n == 3);
    CHECK(v && !strcmp(nmzp_get_str(v, "op"), "health"));
    CHECK(nmzp_get_int(v, "n", &i) && i == -256);
    CHECK(nmzp_num(nmzp_at(nmzp_get(v, "x"), 0), &d) && d == 1.5);
    CHECK(nmzp_bin(nmzp_at(nmzp_get(v, "x"), 1), &n) && n == 1 && nmzp_bin(nmzp_at(nmzp_get(v, "x"), 1), NULL)[0] == 7);
    CHECK(nmzp_get(v, "missing") == NULL && nmzp_is_nil(nmzp_get(v, "missing")) && nmzp_get_str(v, "n") == NULL);
    CHECK(nmzp_int(nmzp_at(nmzp_get(v, "x"), 0), &i) == 0); /* 1.5 is not a whole number */
    { /* written again, it is the same bytes (they are canonical) */
        nmzp_buf b;
        nmzp_mw w;
        nmzp_buf_init(&b);
        nmzp_mw_init(&w, &b);
        nmzp_mw_val(&w, v);
        CHECK(b.len == dn && !memcmp(b.data, doc, dn));
        nmzp_buf_free(&b);
    }
    nmzp_val_free(v);
    /* whole floats count as ints, ints as floats */
    dn = unhex("82a161cb4000000000000000a16205", doc);
    v = nmzp_decode(doc, dn, NULL, 0);
    CHECK(v && nmzp_get_int(v, "a", &i) && i == 2 && nmzp_get_num(v, "b", &d) && d == 5);
    nmzp_val_free(v);
    /* refusals, with a reason */
    {
        static const struct {
            const char *hex, *why;
        } bad[] = {{"", "empty"},
                   {"01", "not a map"},
                   {"81a16101ff", "trailing"},
                   {"82a16101a16102", "twice"},
                   {"81a2006101", "U+0000"},
                   {"8101a161", "not a str"},
                   {"81a161c1", "c1"},
                   {"81a161d40000", "extension"},
                   {"81a161a2c328", "UTF-8"},
                   {"81a161cf8000000000000000", "2^63"},
                   {"81a161ddffffffff", "claims more"},
                   {"81a161dbffffffff", "ends inside"},
                   {NULL, NULL}};
        int k;
        for (k = 0; bad[k].hex; k++) {
            unsigned char raw[64];
            size_t len = unhex(bad[k].hex, raw);
            err[0] = '\0';
            v = nmzp_decode(raw, len, err, sizeof err);
            CHECK(v == NULL && strstr(err, bad[k].why));
            if (v || !strstr(err, bad[k].why)) fprintf(stderr, "  %s: %s\n", bad[k].hex, err);
            nmzp_val_free(v);
        }
    }
    { /* depth: 31 arrays in the top map are fine, 32 are too deep */
        unsigned char deep[40];
        int k;
        deep[0] = 0x81;
        deep[1] = 0xa1;
        deep[2] = 'a';
        for (k = 0; k < 31; k++) deep[3 + k] = 0x91;
        deep[3 + 31] = 0x01;
        v = nmzp_decode(deep, 35, err, sizeof err);
        CHECK(v != NULL);
        nmzp_val_free(v);
        for (k = 0; k < 32; k++) deep[3 + k] = 0x91;
        deep[3 + 32] = 0x01;
        v = nmzp_decode(deep, 36, err, sizeof err);
        CHECK(v == NULL && strstr(err, "deeper"));
        nmzp_val_free(v);
    }
    { /* a large map: its keys are checked for duplicates by hashing */
        nmzp_buf b;
        nmzp_mw w;
        int k;
        nmzp_buf_init(&b);
        nmzp_mw_init(&w, &b);
        nmzp_mw_map(&w);
        for (k = 0; k < 5000; k++) {
            char key[16];
            snprintf(key, sizeof key, "k%04d", k);
            nmzp_mw_kint(&w, key, k);
        }
        nmzp_mw_end_map(&w);
        v = nmzp_decode(b.data, b.len, err, sizeof err);
        CHECK(v && v->n == 5000 && nmzp_get_int(v, "k4999", &i) && i == 4999);
        nmzp_val_free(v);
        /* the last key made equal to the first: "k4999" -> "k0000" */
        {
            char *last = b.data + b.len - 3 - 5; /* the key's bytes, before its value cd 13 87 */
            CHECK(!memcmp(last, "k4999", 5));
            memcpy(last, "k0000", 5);
            v = nmzp_decode(b.data, b.len, err, sizeof err);
            CHECK(v == NULL && strstr(err, "twice"));
            nmzp_val_free(v);
        }
        nmzp_buf_free(&b);
    }
    { /* the value limit: a map, its key, an array of 262144 ints = 262147 values */
        size_t n2 = 8 + NMZP_MAX_VALUES;
        unsigned char *big = calloc(n2, 1);
        if (big) {
            memcpy(big, "\x81\xa1" "a" "\xdd\x00\x04\x00\x00", 8);
            v = nmzp_decode(big, n2, err, sizeof err);
            CHECK(v == NULL && strstr(err, "262144"));
            nmzp_val_free(v);
            free(big);
        }
    }
}

static void test_utf8(void) {
    CHECK(nmzp_utf8_valid("", 0) && nmzp_utf8_valid("a\0b", 3));
    CHECK(nmzp_utf8_valid("\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80", 9));
    CHECK(!nmzp_utf8_valid("\xc0\x80", 2) && !nmzp_utf8_valid("\xe0\x80\x80", 3) && !nmzp_utf8_valid("\xed\xa0\x80", 3));
    CHECK(!nmzp_utf8_valid("\xf4\x90\x80\x80", 4) && !nmzp_utf8_valid("\x80", 1) && !nmzp_utf8_valid("\xc3", 1));
    CHECK(!nmzp_utf8_valid("\xff", 1) && !nmzp_utf8_valid("\xe2\x82", 2));
}

static void test_frames(void) {
    unsigned char h[12], two[40];
    nmzp_frame_head fh;
    const unsigned char *payload;
    size_t used;
    int code = 0, major = 0, minor = 0;
    nmzp_buf b;
    nmzp_head_encode(h, NMZP_REQUEST, NMZP_MORE, 0x01020304u, 5);
    CHECK(!memcmp(h, "\x05\x00\x00\x00\x10\x01\x00\x00\x04\x03\x02\x01", 12));
    nmzp_head_decode(h, &fh);
    CHECK(fh.length == 5 && fh.type == NMZP_REQUEST && fh.flags == NMZP_MORE && fh.id == 0x01020304u && !fh.reserved);
    CHECK(nmzp_head_check(&fh, 65536) == 0 && nmzp_head_check(&fh, 4) == NMZP_E_FRAME_TOO_LARGE);
    fh.flags = 0x80;
    CHECK(nmzp_head_check(&fh, 65536) == NMZP_E_PROTOCOL);
    fh.flags = 0;
    fh.reserved = 1;
    CHECK(nmzp_head_check(&fh, 65536) == NMZP_E_PROTOCOL);
    fh.reserved = 0;
    fh.type = 0x04;
    CHECK(nmzp_head_check(&fh, 65536) == NMZP_E_UNKNOWN_FRAME);
    /* two frames back to back, then a partial one */
    nmzp_buf_init(&b);
    nmzp_frame_put(&b, NMZP_PING, 0, 0, "ab", 2);
    nmzp_frame_put(&b, NMZP_DATA, NMZP_MORE, 7, "xyz", 3);
    CHECK(b.len == 29);
    memcpy(two, b.data, b.len);
    CHECK(nmzp_frame_next(two, b.len, 65536, &fh, &payload, &used, &code) == 1 && used == 14 && fh.type == NMZP_PING &&
          !memcmp(payload, "ab", 2));
    CHECK(nmzp_frame_next(two + 14, b.len - 14, 65536, &fh, &payload, &used, &code) == 1 && fh.id == 7 && fh.length == 3);
    CHECK(nmzp_frame_next(two, 11, 65536, &fh, &payload, &used, &code) == 0);
    CHECK(nmzp_frame_next(two + 14, 14, 65536, &fh, &payload, &used, &code) == 0); /* 14 of the 15 bytes */
    CHECK(nmzp_frame_next("GET / HTTP/1.1\r\n", 16, 65536, &fh, &payload, &used, &code) == -1 &&
          code == NMZP_E_FRAME_TOO_LARGE);
    nmzp_buf_free(&b);
    /* the handshake prefix */
    nmzp_prefix_put(h, 2, 1);
    CHECK(!memcmp(h, "NMZP\r\n\x1a\n\x02\x00\x01\x00", 12));
    CHECK(nmzp_prefix_get(h, 12, &major, &minor) == 0 && major == 2 && minor == 1);
    CHECK(nmzp_prefix_get(h, 11, &major, &minor) == -1);
    h[3] = 'Q';
    CHECK(nmzp_prefix_get(h, 12, &major, &minor) == -1);
    /* errors */
    CHECK(!strcmp(nmzp_error_name(203), "invalid_argument") && nmzp_error_code("queue_full") == 402);
    CHECK(nmzp_error_name(999) == NULL && nmzp_error_code("nope") == 0);
    {
        nmzp_val *v;
        long long c = 0;
        nmzp_buf_init(&b);
        CHECK(nmzp_error_payload(&b, NMZP_E_NOT_FOUND, "no model named 'x'", NULL, 0) == 0);
        v = nmzp_decode(b.data, b.len, NULL, 0);
        CHECK(v && nmzp_get_int(v, "code", &c) && c == 400 && !strcmp(nmzp_get_str(v, "name"), "not_found") &&
              !strcmp(nmzp_get_str(v, "message"), "no model named 'x'"));
        nmzp_val_free(v);
        nmzp_buf_free(&b);
    }
}

/* PBKDF2-HMAC-SHA256 (RFC 8018) against published vectors: RFC 7914 §11 and
 * the RFC 6070 inputs with SHA-256; then the password proofs (§6.2) */
static void test_pbkdf2_password(void) {
    static const struct {
        const char *p;
        size_t pn;
        const char *s;
        size_t sn;
        unsigned long c;
        size_t dk;
        const char *hex;
    } v[] = {
        {"passwd", 6, "salt", 4, 1, 64,
         "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"},
        {"Password", 8, "NaCl", 4, 80000, 64,
         "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d"},
        {"password", 8, "salt", 4, 1, 32, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"},
        {"password", 8, "salt", 4, 2, 32, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"},
        {"password", 8, "salt", 4, 4096, 32, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"},
        {"passwordPASSWORDpassword", 24, "saltSALTsaltSALTsaltSALTsaltSALTsalt", 36, 4096, 40,
         "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9"},
        {"pass\0word", 9, "sa\0lt", 5, 4096, 16, "89b69d0516f829893c696226650a8687"}};
    unsigned char dk[64], salt[16], ns[32], nc[32], proof[32], sp[32], sp2[32];
    char hex[129];
    size_t i;
    nmzp_pw_key k, k2;
    for (i = 0; i < sizeof v / sizeof v[0]; i++) {
        nmzp_pbkdf2_sha256(v[i].p, v[i].pn, v[i].s, v[i].sn, v[i].c, dk, v[i].dk);
        nmzp_hex(dk, v[i].dk, hex);
        CHECK(!strcmp(hex, v[i].hex));
    }
    /* the keys: StoredKey = SHA-256(ClientKey) */
    for (i = 0; i < 16; i++) salt[i] = (unsigned char)(0x40 + i);
    for (i = 0; i < 32; i++) ns[i] = (unsigned char)i, nc[i] = (unsigned char)(255 - i);
    nmzp_pw_keys("correct horse", 13, salt, 16, 4096, &k);
    nmzp_sha256_of(k.client_key, 32, dk);
    CHECK(!memcmp(dk, k.stored_key, 32));
    CHECK(memcmp(k.client_key, k.server_key, 32) != 0);
    /* the right password passes, a wrong one, another nonce or another user do not */
    nmzp_pw_proof(&k, ns, nc, salt, 16, 4096, "alice", proof);
    CHECK(nmzp_pw_check(k.stored_key, ns, nc, salt, 16, 4096, "alice", proof));
    CHECK(!nmzp_pw_check(k.stored_key, ns, nc, salt, 16, 4096, "alicf", proof));
    CHECK(!nmzp_pw_check(k.stored_key, nc, ns, salt, 16, 4096, "alice", proof));
    CHECK(!nmzp_pw_check(k.stored_key, ns, nc, salt, 16, 4097, "alice", proof));
    nmzp_pw_keys("correct horsf", 13, salt, 16, 4096, &k2);
    nmzp_pw_proof(&k2, ns, nc, salt, 16, 4096, "alice", proof);
    CHECK(!nmzp_pw_check(k.stored_key, ns, nc, salt, 16, 4096, "alice", proof));
    /* the server's proof needs ServerKey: StoredKey alone does not make it */
    nmzp_pw_server_proof(k.server_key, ns, nc, salt, 16, 4096, "alice", sp);
    nmzp_pw_server_proof(k.stored_key, ns, nc, salt, 16, 4096, "alice", sp2);
    CHECK(memcmp(sp, sp2, 32) != 0);
}

static void test_hmac_auth(void) {
    unsigned char mac[32], key[32], id[8], ns[32], nc[32], pc[32], ps[32];
    char hex[65];
    int i;
    /* RFC 4231 test case 2 */
    nmzp_hmac_sha256("Jefe", 4, "what do ya want for nothing?", 28, mac);
    nmzp_hex(mac, 32, hex);
    CHECK(!strcmp(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    { /* case 6: a key longer than the block */
        unsigned char k[131];
        memset(k, 0xaa, sizeof k);
        nmzp_hmac_sha256(k, sizeof k, "Test Using Larger Than Block-Size Key - Hash Key First", 54, mac);
        nmzp_hex(mac, 32, hex);
        CHECK(!strcmp(hex, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));
    }
    { /* incremental equals one-shot */
        nmzp_hmac h;
        unsigned char m2[32];
        nmzp_hmac_init(&h, "Jefe", 4);
        nmzp_hmac_update(&h, "what do ya want ", 16);
        nmzp_hmac_update(&h, "for nothing?", 12);
        nmzp_hmac_final(&h, m2);
        nmzp_hmac_sha256("Jefe", 4, "what do ya want for nothing?", 28, mac);
        CHECK(!memcmp(mac, m2, 32));
    }
    /* the derivation: K is what the tokens file keeps (sha256:...) */
    nmzp_auth_key("abc", 3, key);
    nmzp_hex(key, 32, hex);
    CHECK(!strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    nmzp_auth_key_id(key, id);
    nmzp_hmac_sha256(key, 32, "neuromz key id", 14, mac);
    CHECK(!memcmp(id, mac, 8));
    for (i = 0; i < 32; i++) ns[i] = (unsigned char)i, nc[i] = (unsigned char)(255 - i);
    nmzp_auth_proof(key, 0, ns, nc, pc);
    nmzp_auth_proof(key, 1, ns, nc, ps);
    CHECK(memcmp(pc, ps, 32) != 0);
    {
        unsigned char msg[20 + 64];
        memcpy(msg, "neuromz client proof", 20);
        memcpy(msg + 20, ns, 32);
        memcpy(msg + 52, nc, 32);
        nmzp_hmac_sha256(key, 32, msg, sizeof msg, mac);
        CHECK(!memcmp(mac, pc, 32));
    }
    nc[0] ^= 1; /* another nonce, another proof */
    nmzp_auth_proof(key, 0, ns, nc, mac);
    CHECK(memcmp(mac, pc, 32) != 0);
}

static void test_sha256(void) {
    char hex[65];
    nmzp_sha256 s;
    unsigned char d[32];
    int i;
    nmzp_sha256_hex("", 0, hex);
    CHECK(!strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    nmzp_sha256_hex("abc", 3, hex);
    CHECK(!strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    nmzp_sha256_init(&s);
    for (i = 0; i < 1000000; i++) nmzp_sha256_update(&s, "a", 1);
    nmzp_sha256_final(&s, d);
    nmzp_hex(d, 32, hex);
    CHECK(!strcmp(hex, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
    CHECK(nmzp_ct_equal("abcd", "abcd", 4) && !nmzp_ct_equal("abcd", "abce", 4));
    {
        unsigned char r1[16], r2[16];
        CHECK(nmzp_random(r1, 16) == 0 && nmzp_random(r2, 16) == 0 && memcmp(r1, r2, 16) != 0);
    }
}

static void test_names_time_hosts(void) {
    char t[32], host[64];
    int port = 0;
    CHECK(nmzp_name_valid("xor") && nmzp_name_valid("mnist-cnn.v2") && nmzp_name_valid("A_1"));
    CHECK(nmzp_name_valid("console") && nmzp_name_valid("com10") && nmzp_name_valid("xor.j12"));
    CHECK(!nmzp_name_valid("") && !nmzp_name_valid(".hidden") && !nmzp_name_valid("-x") && !nmzp_name_valid("a/b"));
    CHECK(!nmzp_name_valid("a\\b") && !nmzp_name_valid("..") && !nmzp_name_valid("x.") && !nmzp_name_valid("a b"));
    CHECK(!nmzp_name_valid("CON") && !nmzp_name_valid("nul.txt") && !nmzp_name_valid("Com1") && !nmzp_name_valid("lpt9.x"));
    CHECK(!nmzp_name_valid("x\xc3\xa9"));
    { /* (1.3) any length: 64 was the most before */
        static char longname[5001];
        memset(longname, 'a', 5000);
        longname[5000] = '\0';
        CHECK(nmzp_name_valid(longname));
        longname[65] = '\0';
        CHECK(nmzp_name_valid(longname));
        longname[64] = '\0';
        CHECK(nmzp_name_valid(longname));
        longname[4999] = '.';
        longname[5000] = '\0';
        memset(longname + 64, 'b', 4935);
        CHECK(!nmzp_name_valid(longname)); /* (the other rules still: not ending in ".") */
    }
    nmzp_time_rfc3339(0, t);
    CHECK(!strcmp(t, "1970-01-01T00:00:00Z"));
    nmzp_time_rfc3339(951782400, t); /* a leap day */
    CHECK(!strcmp(t, "2000-02-29T00:00:00Z"));
    nmzp_time_rfc3339(1764252309, t);
    CHECK(!strcmp(t, "2025-11-27T14:05:09Z"));
    CHECK(nmzp_parse_hostport("10.0.0.2:9000", host, sizeof host, &port) == 0 && !strcmp(host, "10.0.0.2") && port == 9000);
    CHECK(nmzp_parse_hostport("http://10.0.0.2:9000", host, sizeof host, &port) != 0); /* URLs are not addresses */
    CHECK(nmzp_parse_hostport("gpu-box", host, sizeof host, &port) == 0 && port == NMZP_DEFAULT_PORT);
    CHECK(nmzp_parse_hostport("[::1]:81", host, sizeof host, &port) == 0 && !strcmp(host, "::1") && port == 81);
    CHECK(nmzp_parse_hostport("h:0", host, sizeof host, &port) != 0 && nmzp_parse_hostport("h:x", host, sizeof host, &port) != 0);
    CHECK(nmzp_parse_hostport("https://h", host, sizeof host, &port) != 0);
    CHECK(nmzp_parse_hostport("::1", host, sizeof host, &port) != 0 && nmzp_parse_hostport("h:1:2", host, sizeof host, &port) != 0);
}


/* a connection that cannot be made says why and what to check: a
 * refused port at once; the client's own connect timeout, not the reply's */
static void test_connect_errors(void) {
    char err[600];
    nmzp_socket s;
    /* 5 s: Windows retries a SYN answered by a reset twice, so a refusal takes
     * about 2 s there even on 127.0.0.1 (at once elsewhere) */
    s = nmzp_connect("127.0.0.1", 1, 5000, err, sizeof err);
    CHECK(s == NMZP_NO_SOCKET);
    CHECK(strstr(err, "nothing listens on that port") != NULL);
    CHECK(strstr(err, "progress") == NULL); /* never "Operation now in progress" */
    {
        nmzp_client c;
        nmzp_error e = {0};
        nmzp_client_init(&c, "127.0.0.1", 1, "0123456789abcdef0123456789abcdef");
        CHECK(c.connect_timeout_ms == 10000);
        c.timeout_ms = 600000; /* a long wait for replies does not make connecting slow */
        CHECK(nmzp_client_connect(&c, &e) != 0);
        CHECK(strstr(nmzp_error_message(&e), "cannot connect to 127.0.0.1:1: ") != NULL);
        CHECK(strstr(strstr(nmzp_error_message(&e), ": ") + 2, "cannot connect") == NULL); /* said once */
        nmzp_client_free(&c);
        nmzp_error_clear(&e);
    }
}


#ifndef _WIN32
/* Texts of any length (round 5a): a greeting with more than 1024 bytes of capabilities, and a refusal whose message
 * is 5000 bytes (they were cut at 1023), come through whole, and so does a password of 2000 bytes. A child process is
 * the server. */
static void test_long_texts(void) {
    char err[600], peer[64], *caps = malloc(20000), *said = malloc(5001), *pw = malloc(2001);
    int port = 0, to = 0, i;
    nmzp_socket ls = nmzp_listen("127.0.0.1", 0, 4, &port, err, sizeof err);
    pid_t child;
    CHECK(ls != NMZP_NO_SOCKET && caps && said && pw);
    if (ls == NMZP_NO_SOCKET || !caps || !said || !pw) return;
    for (i = 0; i < 5000; i++) said[i] = (char)('a' + i % 26);
    said[5000] = '\0';
    memset(pw, 'p', 2000);
    pw[2000] = '\0';
    fflush(stdout);
    child = fork();
    if (child == 0) { /* the server: a greeting, then (after the hello) an ERROR about the connection */
        unsigned char pre[NMZP_PREFIX], hello[65536];
        nmzp_socket as = nmzp_accept(ls, 5000, &to, peer, sizeof peer);
        nmzp_buf out, frame;
        nmzp_mw w;
        nmzp_buf_init(&out);
        nmzp_buf_init(&frame);
        nmzp_prefix_put(pre, NMZP_PROTOCOL_MAJOR, NMZP_PROTOCOL_MINOR);
        nmzp_buf_add(&out, pre, sizeof pre);
        nmzp_mw_init(&w, &out);
        nmzp_mw_map(&w);
        nmzp_mw_kstr(&w, "server", "long-texts");
        nmzp_mw_kstr(&w, "version", "0");
        nmzp_mw_kint(&w, "min_major", NMZP_PROTOCOL_MAJOR);
        nmzp_mw_kstr(&w, "auth", "none");
        nmzp_mw_key(&w, "capabilities");
        nmzp_mw_arr(&w);
        for (i = 0; i < 300; i++) {
            char word[32];
            snprintf(word, sizeof word, "capability-%03d", i);
            nmzp_mw_str(&w, word);
        }
        nmzp_mw_end_arr(&w);
        nmzp_mw_end_map(&w);
        if (nmzp_mw_done(&w) || nmzp_frame_put(&frame, NMZP_GREETING, 0, 0, out.data, out.len) ||
            nmzp_send_all(as, frame.data, frame.len))
            _exit(1);
        if (nmzp_recv(as, hello, sizeof hello, 5000) <= 0) _exit(2); /* the hello */
        out.len = frame.len = 0;
        if (nmzp_error_payload(&out, NMZP_E_UNAUTHORIZED, said, NULL, 0) ||
            nmzp_frame_put(&frame, NMZP_ERROR, 0, 0, out.data, out.len) || nmzp_send_all(as, frame.data, frame.len))
            _exit(3);
        nmzp_recv(as, hello, sizeof hello, 2000); /* until the client closes */
        _exit(0);
    }
    CHECK(child > 0);
    if (child > 0) {
        nmzp_client c;
        nmzp_error e = {0};
        int status = 0;
        nmzp_client_init(&c, "127.0.0.1", port, NULL);
        nmzp_client_login(&c, "", pw);
        CHECK(strlen(c.password) == 2000);
        CHECK(nmzp_client_connect(&c, &e) != 0);
        CHECK(strlen(c.capabilities) > 1024 && nmzp_client_has(&c, "capability-000") &&
              nmzp_client_has(&c, "capability-299"));
        CHECK(e.code == NMZP_E_UNAUTHORIZED && !strcmp(nmzp_error_message(&e), said));
        CHECK(strstr(c.err, said) != NULL);
        nmzp_client_close(&c); /* (it keeps what it knows, for connecting again) */
        CHECK(strlen(c.password) == 2000 && nmzp_client_has(&c, "capability-299") && strstr(c.err, said));
        nmzp_client_free(&c);
        CHECK(!c.capabilities[0] && !c.password[0] && !c.err[0]); /* (freed) */
        nmzp_error_clear(&e);
        CHECK(e.text == NULL);
        nmzp_error_set(&e, 1, "x", "%s", said); /* an argument may be its own message */
        nmzp_error_say(&e, "%s and more", nmzp_error_message(&e));
        CHECK(strlen(nmzp_error_message(&e)) == 5009 && !strcmp(nmzp_error_message(&e) + 5000, " and more"));
        nmzp_error_clear(&e);
        CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    nmzp_close(ls);
    free(caps);
    free(said);
    free(pw);
}
#endif

#ifndef _WIN32
/* a fake server's side of a connection: frames in, whole */
typedef struct fake {
    nmzp_socket s;
    nmzp_buf rx;
} fake;

static int fake_frame(fake *f, nmzp_frame_head *h, nmzp_buf *p) {
    for (;;) {
        const unsigned char *pl;
        size_t used;
        int code, k = nmzp_frame_next(f->rx.data ? f->rx.data : "", f->rx.len, 0xffffffffu, h, &pl, &used, &code);
        char tmp[65536];
        long got;
        if (k == 1) {
            nmzp_buf_clear(p);
            nmzp_buf_add(p, pl, h->length);
            nmzp_buf_consume(&f->rx, used);
            return 1;
        }
        if (k < 0) return 0;
        got = nmzp_recv(f->s, tmp, sizeof tmp, 5000);
        if (got <= 0) return 0;
        nmzp_buf_add(&f->rx, tmp, (size_t)got);
    }
}

static int fake_send(fake *f, int type, int flags, uint32_t id, const nmzp_buf *b) {
    return nmzp_frame_send(f->s, type, flags, id, b ? b->data : NULL, b ? b->len : 0);
}

#define BIG (4294967296ULL + 10) /* 2^32 + 10: 10 when cut to 32 bits */

/* One connection of the fake server: a greeting (with wide-sizes or not), the client's HELLO, a WELCOME with
 * max_message 2^33, then requests: "hello?" answers what the HELLO said of wide_sizes; "big" an answer as a stream
 * whose response_size is 2^32 + 10 with 10 bytes; "download" a download whose END says 2^32 + 10 bytes for 10; an
 * upload is refused after its first DATA frame. 0 = the connection went as it should. */
static int fake_conn(nmzp_socket ls, int wide) {
    static const char ten[10] = "0123456789";
    char peer[64];
    int to = 0, said = 0, r = 0;
    unsigned char pre[NMZP_PREFIX], digest[32];
    fake f;
    nmzp_frame_head h;
    nmzp_buf out, p;
    nmzp_mw w;
    nmzp_val *v;
    f.s = nmzp_accept(ls, 10000, &to, peer, sizeof peer);
    if (f.s == NMZP_NO_SOCKET) return 1;
    nmzp_buf_init(&f.rx);
    nmzp_buf_init(&out);
    nmzp_buf_init(&p);
    nmzp_sha256_of(ten, sizeof ten, digest);
    nmzp_prefix_put(pre, NMZP_PROTOCOL_MAJOR, NMZP_PROTOCOL_MINOR);
    nmzp_buf_add(&out, pre, sizeof pre);
    nmzp_mw_init(&w, &out);
    nmzp_mw_map(&w);
    nmzp_mw_kstr(&w, "server", "fake-wide");
    nmzp_mw_kstr(&w, "version", "0");
    nmzp_mw_kint(&w, "min_major", NMZP_PROTOCOL_MAJOR);
    nmzp_mw_kstr(&w, "auth", "none");
    nmzp_mw_key(&w, "auth_methods");
    nmzp_mw_arr(&w);
    nmzp_mw_end_arr(&w);
    nmzp_mw_kint(&w, "max_frame", 65536);
    nmzp_mw_key(&w, "capabilities");
    nmzp_mw_arr(&w);
    nmzp_mw_str(&w, "large-messages");
    if (wide) nmzp_mw_str(&w, "wide-sizes");
    nmzp_mw_end_arr(&w);
    nmzp_mw_kstr(&w, "status", "ok");
    nmzp_mw_end_map(&w);
    if (nmzp_mw_done(&w) || fake_send(&f, NMZP_GREETING, 0, 0, &out)) r = 2;
    if (!r && (!fake_frame(&f, &h, &p) || h.type != NMZP_HELLO || p.len < NMZP_PREFIX)) r = 3;
    if (!r) {
        v = nmzp_decode(p.data + NMZP_PREFIX, p.len - NMZP_PREFIX, NULL, 0);
        if (!v) r = 4;
        if (v && nmzp_get(v, "wide_sizes") && !nmzp_get_bool(v, "wide_sizes", &said)) r = 5; /* a bool, if there */
        nmzp_val_free(v);
    }
    if (!r) {
        nmzp_buf_clear(&out);
        nmzp_mw_init(&w, &out);
        nmzp_mw_map(&w);
        nmzp_mw_kstr(&w, "protocol", NMZP_PROTOCOL);
        nmzp_mw_kstr(&w, "user", "anonymous");
        nmzp_mw_kstr(&w, "auth", "none");
        nmzp_mw_kint(&w, "max_frame", 65536);
        nmzp_mw_kint(&w, "max_frame_out", 65536);
        nmzp_mw_kint(&w, "max_message", 1LL << 33);
        nmzp_mw_kint(&w, "max_message_out", 1LL << 33);
        nmzp_mw_kint(&w, "max_inflight", 4);
        nmzp_mw_end_map(&w);
        if (nmzp_mw_done(&w) || fake_send(&f, NMZP_WELCOME, 0, 0, &out)) r = 6;
    }
    while (!r && fake_frame(&f, &h, &p)) {
        const char *op;
        uint32_t id = h.id;
        if (h.type != NMZP_REQUEST) continue; /* the DATA of a refused upload, PING, ABORT */
        v = nmzp_decode(p.data, p.len, NULL, 0);
        op = nmzp_get_str(v, "op") ? nmzp_get_str(v, "op") : "";
        nmzp_buf_clear(&out);
        nmzp_mw_init(&w, &out);
        nmzp_mw_map(&w);
        if (!strcmp(op, "hello?")) {
            nmzp_mw_kbool(&w, "wide_sizes", said);
            nmzp_mw_end_map(&w);
            if (fake_send(&f, NMZP_RESPONSE, 0, id, &out)) r = 7;
        } else if (!strcmp(op, "big") || !strcmp(op, "download")) {
            int big = !strcmp(op, "big");
            nmzp_buf data, end;
            nmzp_mw ew;
            nmzp_mw_kint(&w, big ? "response_size" : "size", (long long)BIG);
            nmzp_mw_end_map(&w);
            nmzp_buf_init(&data);
            nmzp_buf_add(&data, ten, sizeof ten);
            nmzp_buf_init(&end);
            nmzp_mw_init(&ew, &end);
            nmzp_mw_map(&ew);
            nmzp_mw_kint(&ew, "size", big ? (long long)sizeof ten : (long long)BIG);
            nmzp_mw_kbin(&ew, "sha256", digest, 32);
            nmzp_mw_end_map(&ew);
            if (fake_send(&f, NMZP_RESPONSE, NMZP_MORE, id, &out) || fake_send(&f, NMZP_DATA, NMZP_MORE, id, &data) ||
                fake_send(&f, NMZP_END, 0, id, &end))
                r = 8;
            nmzp_buf_free(&data);
            nmzp_buf_free(&end);
        } else if (!strcmp(op, "upload")) { /* its first DATA, then a refusal */
            while (fake_frame(&f, &h, &p) && !(h.type == NMZP_DATA && h.id == id)) {
            }
            nmzp_buf_clear(&out);
            if (nmzp_error_payload(&out, NMZP_E_QUOTA_EXCEEDED, "too large", NULL, 0) ||
                fake_send(&f, NMZP_ERROR, 0, id, &out))
                r = 9;
        } else {
            r = 10;
        }
        nmzp_val_free(v);
    }
    nmzp_close(f.s);
    nmzp_buf_free(&f.rx);
    nmzp_buf_free(&out);
    nmzp_buf_free(&p);
    return r;
}

typedef struct zero_src {
    uint64_t asked;
    size_t first, most;
} zero_src;

/* an upload's source of zeros: what it is asked for, it gives */
static long zero_read(void *user, void *buf, size_t max) {
    zero_src *z = (zero_src *)user;
    if (!z->first) z->first = max;
    if (max > z->most) z->most = max;
    z->asked += max;
    memset(buf, 0, max);
    return (long)max;
}

static void op_req(nmzp_buf *b, const char *op, long long size) {
    nmzp_mw w;
    nmzp_buf_init(b);
    nmzp_mw_init(&w, b);
    nmzp_mw_map(&w);
    nmzp_mw_kstr(&w, "op", op);
    if (size >= 0) nmzp_mw_kint(&w, "size", size);
    nmzp_mw_end_map(&w);
}

static int said_wide(nmzp_client *c) {
    nmzp_buf q;
    nmzp_val *out = NULL;
    nmzp_error e = {0};
    int b = -1;
    op_req(&q, "hello?", -1);
    if (nmzp_call(c, &q, &out, &e) == 0 && !nmzp_get_bool(out, "wide_sizes", &b)) b = -1;
    nmzp_val_free(out);
    nmzp_buf_free(&q);
    nmzp_error_clear(&e);
    return b;
}

static nmzp_client *fake_client(nmzp_client *c, int port, int wide_in) {
    nmzp_client_init(c, "127.0.0.1", port, NULL);
    c->ping_ms = 0;
    c->wide_sizes_in = wide_in;
    c->max_message_in = 1ULL << 33;
    return c;
}

/* Round 5b (PROTOCOL §4.5): the HELLO's wide_sizes goes to a server that announces wide-sizes (and not to one that
 * does not, nor from a program that clears wide_sizes_in); nmzp_client_size_fits refuses a size past 2^31-1 for a
 * server without it; and the sizes of streams past 2^31 and 2^32 are carried whole: an upload's chunks, a download's
 * END, an answer's response_size. Gigabytes are announced, never sent. A child process is the server. */
static void test_wide_client(void) {
    char err[600];
    int port = 0, k;
    nmzp_socket ls = nmzp_listen("127.0.0.1", 0, 4, &port, err, sizeof err);
    pid_t child;
    CHECK(ls != NMZP_NO_SOCKET);
    if (ls == NMZP_NO_SOCKET) return;
    fflush(stdout);
    fflush(stderr);
    child = fork();
    if (child == 0) { /* three connections: without wide-sizes, with it, with it to a client that says nothing */
        int r = fake_conn(ls, 0);
        if (!r) r = fake_conn(ls, 1);
        if (!r) r = fake_conn(ls, 1);
        _exit(r ? 10 + r : 0);
    }
    CHECK(child > 0);
    if (child > 0) {
        nmzp_client c;
        nmzp_error e = {0};
        nmzp_buf q, got;
        nmzp_val *out = NULL, *head = NULL;
        int status = 0;
        /* 1: a server without wide-sizes (an older one): nothing past 2^31-1 goes to it */
        CHECK(nmzp_client_connect(fake_client(&c, port, 1), &e) == 0);
        CHECK(c.wide_sizes == 0 && said_wide(&c) == 0);
        CHECK(nmzp_client_size_fits(&c, "a dimension", NMZP_NARROW_MAX, &e) == 1);
        CHECK(nmzp_client_size_fits(&c, "an index", -NMZP_NARROW_MAX - 1, &e) == 1);
        CHECK(nmzp_client_size_fits(&c, "a dimension", 2147483648LL, &e) == 0 && e.code == NMZP_E_PAYLOAD_TOO_LARGE &&
              !strcmp(e.name, "payload_too_large") && strstr(nmzp_error_message(&e), "a dimension of 2147483648") &&
              strstr(nmzp_error_message(&e), "fake-wide 0") && strstr(nmzp_error_message(&e), "the server does not have the capability wide-sizes") &&
              !strstr(nmzp_error_message(&e), "newer NeuroMZ") && /* (round 5d: the capability, not a version) */
              strstr(c.err, "2147483648"));
        CHECK(nmzp_client_size_fits(&c, "rows", 4294967297LL, NULL) == 0 && strstr(c.err, "rows of 4294967297"));
        CHECK(nmzp_client_size_fits(&c, "an offset", -2147483649LL, &e) == 0);
        nmzp_error_clear(&e);
        nmzp_client_free(&c);
        /* 2: a server with wide-sizes: the client says it, and sizes of any width go */
        CHECK(nmzp_client_connect(fake_client(&c, port, 1), &e) == 0);
        CHECK(c.wide_sizes == 1 && said_wide(&c) == 1);
        CHECK(nmzp_client_size_fits(&c, "a dimension", 4294967297LL, &e) == 1 &&
              nmzp_client_size_fits(&c, "a count", INT64_MAX, &e) == 1);
        CHECK(c.max_message == (1ULL << 33) && c.max_message_out == (1ULL << 33));
        op_req(&q, "big", -1); /* response_size 2^32 + 10, 10 bytes: not read as 10 */
        CHECK(nmzp_call(&c, &q, &out, &e) == 1 && e.code == NMZP_E_INTEGRITY &&
              strstr(nmzp_error_message(&e), "announced size (4294967306 bytes)") && out == NULL);
        nmzp_buf_free(&q);
        op_req(&q, "download", -1); /* END's size 2^32 + 10 for 10 bytes: not read as 10 */
        nmzp_buf_init(&got);
        CHECK(nmzp_call_download(&c, &q, &head, nmzp_write_to_buf, &got, &e) == 1 && e.code == NMZP_E_INTEGRITY &&
              strstr(nmzp_error_message(&e), "10 bytes received, 4294967306 announced") && got.len == 10 && !head);
        nmzp_buf_free(&got);
        nmzp_buf_free(&q);
        for (k = 0; k < 2; k++) { /* uploads of 2^31 + 5 and 2^32 + 5 bytes: chunks of a frame, not of 5 bytes */
            const uint64_t size = (k ? 4294967296ULL : 2147483648ULL) + 5;
            zero_src z = {0, 0, 0};
            op_req(&q, "upload", (long long)size);
            CHECK(nmzp_call_upload(&c, &q, size, zero_read, &z, &out, &e) == 1 && e.code == NMZP_E_QUOTA_EXCEEDED &&
                  out == NULL);
            CHECK(z.first == 65536 && z.most == 65536 && z.asked >= 65536 && z.asked < size);
            nmzp_buf_free(&q);
        }
        nmzp_client_free(&c);
        /* 3: the same server to a program that cut sizes (wide_sizes_in 0): its HELLO says nothing */
        CHECK(nmzp_client_connect(fake_client(&c, port, 0), &e) == 0);
        CHECK(c.wide_sizes == 1 && said_wide(&c) == 0);
        nmzp_client_free(&c);
        /* an upload larger than an int says: refused before it connects */
        fake_client(&c, 1, 1);
        op_req(&q, "upload", -1);
        CHECK(nmzp_call_upload(&c, &q, (uint64_t)INT64_MAX + 1, zero_read, NULL, &out, &e) == 1 &&
              e.code == NMZP_E_PAYLOAD_TOO_LARGE && strstr(nmzp_error_message(&e), "9223372036854775808 bytes") &&
              c.sock == NMZP_NO_SOCKET);
        nmzp_buf_free(&q);
        nmzp_client_free(&c);
        nmzp_error_clear(&e);
        CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        if (WIFEXITED(status) && WEXITSTATUS(status))
            fprintf(stderr, "the fake server ended with %d\n", WEXITSTATUS(status));
    }
    nmzp_close(ls);
}
#endif

/* a peer that takes nothing more (a lost link): sending fails within
 * the send timeout instead of waiting for the system's retransmissions */
static void test_send_stall(void) {
    char err[600], peer[64];
    int port = 0, to = 0, r;
    double t0;
    nmzp_socket ls = nmzp_listen("127.0.0.1", 0, 4, &port, err, sizeof err), cs, as;
    static char block[1 << 20];
    size_t sent = 0;
    CHECK(ls != NMZP_NO_SOCKET);
    if (ls == NMZP_NO_SOCKET) return;
    cs = nmzp_connect("127.0.0.1", port, 5000, err, sizeof err);
    as = nmzp_accept(ls, 5000, &to, peer, sizeof peer); /* accepted, and never read */
    CHECK(cs != NMZP_NO_SOCKET && as != NMZP_NO_SOCKET);
    if (cs == NMZP_NO_SOCKET || as == NMZP_NO_SOCKET) return;
    CHECK(nmzp_socket_send_timeout(cs, 300) == 0);
    t0 = nmzp_clock();
    for (r = 0; r == 0 && sent < ((size_t)1 << 30);) { /* the buffers fill, then nothing moves */
        r = nmzp_send_all(cs, block, sizeof block);
        if (r == 0) sent += sizeof block;
    }
    CHECK(r == -2);
    CHECK(nmzp_clock() - t0 < 20.0);
    nmzp_close(cs);
    nmzp_close(as);
    nmzp_close(ls);
}

/* a peer that takes nothing (its buffers full) but sends (a server whose disk holds its reader, §10): sending says
 * it heard it; one that neither takes nor sends: nothing within the wait; once it reads, sending goes on */
static void test_send_some(void) {
    char err[600], peer[64], tmp[65536];
    int port = 0, to = 0, heard = -1;
    long r = 1, k;
    nmzp_socket ls = nmzp_listen("127.0.0.1", 0, 4, &port, err, sizeof err), cs, as;
    static char block[1 << 20];
    size_t sent = 0;
    double t0;
    CHECK(ls != NMZP_NO_SOCKET);
    if (ls == NMZP_NO_SOCKET) return;
    cs = nmzp_connect("127.0.0.1", port, 5000, err, sizeof err);
    as = nmzp_accept(ls, 5000, &to, peer, sizeof peer);
    CHECK(cs != NMZP_NO_SOCKET && as != NMZP_NO_SOCKET);
    if (cs == NMZP_NO_SOCKET || as == NMZP_NO_SOCKET) return;
    while (r > 0 && sent < ((size_t)1 << 30)) { /* the buffers fill: then nothing goes within the wait */
        r = nmzp_send_some(cs, block, sizeof block, 200, &heard);
        if (r > 0) sent += (size_t)r;
    }
    CHECK(r == 0 && heard == 0 && sent > 0);
    t0 = nmzp_clock();
    CHECK(nmzp_send_some(cs, block, sizeof block, 300, NULL) == 0);
    CHECK(nmzp_clock() - t0 >= 0.2);
    CHECK(nmzp_send_all(as, "PING", 4) == 0); /* the peer sends: heard at once, though it takes nothing */
    t0 = nmzp_clock();
    CHECK(nmzp_send_some(cs, block, sizeof block, 5000, &heard) == 0 && heard == 1);
    CHECK(nmzp_clock() - t0 < 2.0);
    CHECK(nmzp_recv(cs, tmp, sizeof tmp, 1000) == 4 && !memcmp(tmp, "PING", 4));
    while ((k = nmzp_recv(as, tmp, sizeof tmp, 200)) > 0) sent -= (size_t)k; /* the peer reads it all */
    CHECK(sent == 0);
    CHECK(nmzp_send_some(cs, block, 100, 1000, &heard) == 100 && heard == 0);
    nmzp_close(cs);
    nmzp_close(as);
    nmzp_close(ls);
}

/* zstd for uploads: round trips in any chunking, and the decoder's bounds */
static int zsink(void *user, const void *p, size_t n) { return nmzp_buf_add((nmzp_buf *)user, p, n); }

static void test_zstd(void) {
    const size_t n = 3u << 20; /* 3 MiB: a CSV-like text, compressible */
    char *src = malloc(n), err[200];
    nmzp_buf z, out;
    nmzp_zenc *enc;
    nmzp_zdec *dec;
    size_t i, at, step;
    CHECK(src != NULL);
    if (!src) return;
    for (i = 0, at = 0; at < n; i++) { /* rows of prices */
        int k = snprintf(src + at, n - at, "%zu,%.3f,%.3f,%d\n", i, 2650.0 + (double)(i % 997) * 0.013,
                         2649.0 + (double)(i * 7 % 389) * 0.011, (int)(i % 3));
        if (k <= 0 || (size_t)k >= n - at) break;
        at += (size_t)k;
    }
    memset(src + at, '\n', n - at);
    CHECK(!strcmp(nmzp_zstd_version(), "1.5.7"));
    for (step = 1000; step <= n; step *= 37) { /* the compressor fed in pieces of any size */
        nmzp_buf_init(&z);
        nmzp_buf_init(&out);
        enc = nmzp_zenc_new(NMZP_ZSTD_LEVEL, NMZP_ZSTD_WINDOW_LOG, n, err, sizeof err);
        CHECK(enc != NULL);
        for (at = 0; enc && at < n; at += step) {
            size_t k = n - at < step ? n - at : step;
            CHECK(nmzp_zenc_feed(enc, src + at, k, at + k == n, &z, err, sizeof err) == 0);
        }
        nmzp_zenc_free(enc);
        CHECK(z.len > 0 && z.len < n / 2);
        if (step == 1000) printf("  zstd level %d: %zu bytes of rows -> %zu (%.1f%%)\n", NMZP_ZSTD_LEVEL, n, z.len, 100.0 * (double)z.len / (double)n);
        dec = nmzp_zdec_new(NMZP_ZSTD_WINDOW_LOG, n);
        for (at = 0; dec && at < z.len; at += 777) { /* and the decoder in other pieces */
            size_t k = z.len - at < 777 ? z.len - at : 777;
            CHECK(nmzp_zdec_feed(dec, z.data + at, k, zsink, &out, err, sizeof err) == 0);
        }
        CHECK(dec && nmzp_zdec_done(dec) && nmzp_zdec_out(dec) == n);
        CHECK(out.len == n && !memcmp(out.data, src, n));
        /* nothing may follow the frame */
        CHECK(dec && nmzp_zdec_feed(dec, "x", 1, zsink, &out, err, sizeof err) == -1 && strstr(err, "after the end"));
        nmzp_zdec_free(dec);
        /* a limit below the content: refused once the output would pass it, never written past it */
        nmzp_buf_clear(&out);
        dec = nmzp_zdec_new(NMZP_ZSTD_WINDOW_LOG, n - 1);
        CHECK(dec && nmzp_zdec_feed(dec, z.data, z.len, zsink, &out, err, sizeof err) == -1 && strstr(err, "more than"));
        CHECK(out.len <= n - 1);
        nmzp_zdec_free(dec);
        /* a damaged byte */
        if (z.len > 100) {
            nmzp_buf_clear(&out);
            z.data[z.len / 2] ^= 0x55;
            dec = nmzp_zdec_new(NMZP_ZSTD_WINDOW_LOG, n);
            CHECK(dec && (nmzp_zdec_feed(dec, z.data, z.len, zsink, &out, err, sizeof err) == -1 || !nmzp_zdec_done(dec) ||
                          out.len != n || memcmp(out.data, src, n)));
            nmzp_zdec_free(dec);
        }
        nmzp_buf_free(&z);
        nmzp_buf_free(&out);
    }
    { /* a bomb: 256 MiB of zeros in a few KiB, against the limit an upload of 1 MiB announces */
        const size_t big = 256u << 20, piece = 1u << 20;
        char *zeros = calloc(1, piece);
        nmzp_buf_init(&z);
        nmzp_buf_init(&out);
        enc = nmzp_zenc_new(1, NMZP_ZSTD_WINDOW_LOG, big, err, sizeof err);
        for (at = 0; enc && zeros && at < big; at += piece) CHECK(nmzp_zenc_feed(enc, zeros, piece, at + piece == big, &z, err, sizeof err) == 0);
        nmzp_zenc_free(enc);
        CHECK(z.len < 64u << 10);
        dec = nmzp_zdec_new(NMZP_ZSTD_WINDOW_LOG, 1u << 20);
        CHECK(dec && nmzp_zdec_feed(dec, z.data, z.len, zsink, &out, err, sizeof err) == -1 && strstr(err, "more than"));
        CHECK(out.len <= 1u << 20);
        nmzp_zdec_free(dec);
        /* the same frame against a smaller window limit: refused for its window, before any output */
        nmzp_buf_clear(&out);
        dec = nmzp_zdec_new(20, big);
        CHECK(dec && nmzp_zdec_feed(dec, z.data, z.len, zsink, &out, err, sizeof err) == -1 && strstr(err, "window"));
        CHECK(out.len == 0);
        nmzp_zdec_free(dec);
        nmzp_buf_free(&z);
        nmzp_buf_free(&out);
        free(zeros);
    }
    free(src);
}

/* (1.3, payload-limits) a reader's own limits: past 262144 values and depth 32 when it says so, the defaults with
 * nmzp_decode; nmzp_payload_within counts without decoding; a writer nests past 32; a client's limits */
static void test_payload_limits(void) {
    nmzp_buf b;
    nmzp_mw w;
    nmzp_val *v;
    char err[200];
    uint64_t values = 0;
    int64_t depth = 0;
    int k;
    nmzp_client c;
    nmzp_buf_init(&b);
    nmzp_mw_init(&w, &b);
    nmzp_mw_map(&w);
    nmzp_mw_key(&w, "a");
    nmzp_mw_arr(&w);
    for (k = 0; k < 300000; k++) nmzp_mw_int(&w, k & 7);
    nmzp_mw_end_arr(&w);
    nmzp_mw_end_map(&w);
    CHECK(!nmzp_mw_done(&w));
    err[0] = '\0';
    v = nmzp_decode(b.data, b.len, err, sizeof err);
    CHECK(v == NULL && strstr(err, "262144") != NULL); /* the default */
    nmzp_val_free(v);
    v = nmzp_decode_ex(b.data, b.len, 400000, 0, err, sizeof err);
    CHECK(v && nmzp_get(v, "a") && nmzp_get(v, "a")->n == 300000);
    nmzp_val_free(v);
    v = nmzp_decode_ex(b.data, b.len, 300000, 0, err, sizeof err); /* 300002 values: the map, its key, the array */
    CHECK(v == NULL);
    nmzp_val_free(v);
    v = nmzp_decode_ex(b.data, b.len, 0, 0, err, sizeof err); /* no limit */
    CHECK(v != NULL);
    nmzp_val_free(v);
    CHECK(nmzp_payload_within(b.data, b.len, 0, 0, &values, &depth) == 1 && values == 300003 && depth == 2);
    CHECK(nmzp_payload_within(b.data, b.len, 262144, 32, &values, NULL) == 0);
    CHECK(nmzp_payload_within(b.data, b.len - 1, 0, 0, NULL, NULL) == -1); /* cut short */
    nmzp_buf_free(&b);
    /* 40 levels: the writer nests past 32; the default reader refuses it, one of depth 64 reads it */
    nmzp_buf_init(&b);
    nmzp_mw_init(&w, &b);
    nmzp_mw_map(&w);
    nmzp_mw_key(&w, "deep");
    for (k = 1; k < 40; k++) nmzp_mw_arr(&w);
    for (k = 1; k < 40; k++) nmzp_mw_end_arr(&w);
    nmzp_mw_end_map(&w);
    CHECK(!nmzp_mw_done(&w));
    v = nmzp_decode(b.data, b.len, err, sizeof err);
    CHECK(v == NULL);
    nmzp_val_free(v);
    v = nmzp_decode_ex(b.data, b.len, 0, 64, err, sizeof err);
    CHECK(v != NULL);
    nmzp_val_free(v);
    CHECK(nmzp_payload_within(b.data, b.len, 0, 0, NULL, &depth) == 1 && depth == 40);
    CHECK(nmzp_payload_within(b.data, b.len, 0, 39, NULL, NULL) == 0);
    nmzp_buf_free(&b);
    /* a writer left unfinished deep down frees what it holds */
    nmzp_buf_init(&b);
    nmzp_mw_init(&w, &b);
    nmzp_mw_map(&w);
    for (k = 0; k < 50; k++) nmzp_mw_kstr(&w, "k", "v"), nmzp_mw_key(&w, "m"), nmzp_mw_map(&w);
    nmzp_mw_free(&w);
    nmzp_buf_free(&b);
    /* a client's limits: the defaults, then its own (told to a server that announces payload-limits) */
    nmzp_client_init(&c, "127.0.0.1", 1, NULL);
    nmzp_client_limits_out(&c, &values, &depth);
    CHECK(values == 262144 && depth == 32); /* before a WELCOME: the defaults */
    nmzp_client_set_limits(&c, 2000000, 100);
    CHECK(c.max_values_in == 2000000 && c.max_depth_in == 100);
    nmzp_client_free(&c);
}

/* (round 6a: split-messages) a message past the other's limits: nmzp_needs_split says so, nmzp_send_split sends
 * it as head, DATA and END (the joined bytes are the message), nmzp_decode_joined reads it bounded by memory only */
static int split_put(void *user, int type, int flags, uint32_t id, const void *p, size_t n) {
    return nmzp_frame_put((nmzp_buf *)user, type, flags, id, p, n);
}

/* (1.3, round 6a) the writers send valid UTF-8 whatever they are given: each maximal bad subpart as U+FFFD */
static void test_utf8_repair(void) {
    static const char *const in[] = {"hello", "hello\xe4\xb8", "\xc0\xaf", "\xed\xa0\x80x", "a\xf0\x9f\x98", "\xff",
                                     "\xf4\x90\x80\x80", "\xe2\x82\xac\xf0\x9f\x98\x80", "\x80\x80", NULL};
    static const char *const out[] = {"hello", "hello\xef\xbf\xbd", "\xef\xbf\xbd\xef\xbf\xbd",
                                      "\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbdx", "a\xef\xbf\xbd", "\xef\xbf\xbd",
                                      "\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd\xef\xbf\xbd",
                                      "\xe2\x82\xac\xf0\x9f\x98\x80", "\xef\xbf\xbd\xef\xbf\xbd", NULL};
    int i;
    for (i = 0; in[i]; i++) {
        nmzp_buf b, jb;
        nmzp_mw w;
        nmzp_jw jw;
        nmzp_val *v;
        nmzp_json *j;
        char err[128];
        nmzp_buf_init(&b);
        nmzp_mw_init(&w, &b);
        nmzp_mw_map(&w);
        nmzp_mw_kstr(&w, "text", in[i]);
        nmzp_mw_kstr(&w, in[i], "as a key");
        nmzp_mw_end_map(&w);
        v = nmzp_decode(b.data, b.len, err, sizeof err);
        CHECK(v && nmzp_get_str(v, "text") && !strcmp(nmzp_get_str(v, "text"), out[i]) &&
              nmzp_get_str(v, out[i]) && !strcmp(nmzp_get_str(v, out[i]), "as a key"));
        if (!v) fprintf(stderr, "  not decoded (%d): %s\n", i, err);
        nmzp_val_free(v);
        nmzp_buf_free(&b);
        nmzp_buf_init(&jb);
        nmzp_jw_init(&jw, &jb);
        nmzp_jw_obj(&jw);
        nmzp_jw_key(&jw, "text");
        nmzp_jw_str(&jw, in[i]);
        nmzp_jw_end_obj(&jw);
        CHECK(nmzp_utf8_valid(jb.data, jb.len));
        j = nmzp_json_parse(jb.data, jb.len, 0, err, sizeof err);
        CHECK(j && nmzp_json_get_str(j, "text") && !strcmp(nmzp_json_get_str(j, "text"), out[i]));
        nmzp_json_free(j);
        nmzp_buf_free(&jb);
    }
    { /* bytes stored before the writers repaired them: refused by the decoder, read by nmzp_decode_repair */
        static const unsigned char raw[] = {0x81, 0xa1, 't', 0xa3, 'a', 0xe4, 0xb8};
        nmzp_val *v = nmzp_decode(raw, sizeof raw, NULL, 0);
        CHECK(v == NULL);
        v = nmzp_decode_repair(raw, sizeof raw, 0, 0, NULL, 0);
        CHECK(v && nmzp_get_str(v, "t") && !strcmp(nmzp_get_str(v, "t"), "a\xef\xbf\xbd"));
        nmzp_val_free(v);
    }
    { /* a long text cut inside a character: the rest whole */
        static char big[70000];
        nmzp_buf b;
        nmzp_mw w;
        nmzp_val *v;
        memset(big, 'a', sizeof big - 2);
        big[sizeof big - 2] = '\xe4';
        nmzp_buf_init(&b);
        nmzp_mw_init(&w, &b);
        nmzp_mw_map(&w);
        nmzp_mw_key(&w, "t");
        nmzp_mw_strn(&w, big, sizeof big - 1);
        nmzp_mw_end_map(&w);
        v = nmzp_decode(b.data, b.len, NULL, 0);
        {
            const nmzp_val *t = nmzp_get(v, "t");
            CHECK(t && t->type == NMZP_STR && t->len == sizeof big - 2 + 3 && !memcmp(t->s + t->len - 3, "\xef\xbf\xbd", 3));
        }
        nmzp_val_free(v);
        nmzp_buf_free(&b);
    }
}

static void test_split(void) {
    nmzp_buf b, out, joined;
    nmzp_mw w;
    nmzp_val *v, *hv;
    char err[200];
    int k, code = 0, frames = 0, nomem = 0, ends = 0;
    size_t at = 0, used = 0;
    const unsigned char *pl;
    nmzp_frame_head h;
    unsigned char digest[32];
    volatile int stop = 1;
    nmzp_buf_init(&b);
    nmzp_mw_init(&w, &b);
    nmzp_mw_map(&w);
    nmzp_mw_kstr(&w, "op", "jobs.train");
    nmzp_mw_key(&w, "tags");
    nmzp_mw_arr(&w);
    for (k = 0; k < 300000; k++) nmzp_mw_str(&w, "t");
    nmzp_mw_end_arr(&w);
    nmzp_mw_end_map(&w);
    CHECK(!nmzp_mw_done(&w));
    CHECK(nmzp_needs_split(b.data, b.len, 1u << 20, 262144, 32) == 1); /* values over */
    CHECK(nmzp_needs_split(b.data, b.len, 1u << 20, 0, 32) == 0);      /* within (a frame holds it) */
    CHECK(nmzp_needs_split(b.data, b.len, 1000, 0, 32) == 1);          /* bytes over a frame */
    CHECK(nmzp_needs_split(b.data, 5, 1u << 20, 262144, 32) == 0);      /* (a short one is not read) */
    nmzp_buf_init(&out);
    CHECK(nmzp_send_split(split_put, &out, NMZP_REQUEST, 7, 0, "jobs.train", b.data, b.len, 65536, NULL) == 0);
    nmzp_buf_init(&joined);
    while (nmzp_frame_next(out.data + at, out.len - at, 1u << 20, &h, &pl, &used, &code) == 1) {
        CHECK(h.id == 7 && h.length <= 65536);
        if (frames == 0) {
            CHECK(h.type == NMZP_REQUEST && (h.flags & NMZP_MORE));
            hv = nmzp_decode(pl, h.length, err, sizeof err);
            CHECK(hv && !strcmp(nmzp_get_str(hv, "op"), "jobs.train") && nmzp_get(hv, "request_size"));
            {
                long long rs = 0;
                CHECK(nmzp_get_int(hv, "request_size", &rs) && rs == (long long)b.len);
            }
            nmzp_val_free(hv);
        } else if (h.type == NMZP_DATA) {
            CHECK(h.flags & NMZP_MORE);
            nmzp_buf_add(&joined, pl, h.length);
        } else {
            size_t dn = 0;
            const unsigned char *d;
            long long sz = 0;
            CHECK(h.type == NMZP_END && !(h.flags & NMZP_MORE));
            hv = nmzp_decode(pl, h.length, err, sizeof err);
            nmzp_sha256_of(b.data, b.len, digest);
            d = nmzp_bin(nmzp_get(hv, "sha256"), &dn);
            CHECK(hv && nmzp_get_int(hv, "size", &sz) && sz == (long long)b.len && d && dn == 32 && !memcmp(d, digest, 32));
            nmzp_val_free(hv);
            ends++;
        }
        frames++;
        at += used;
    }
    CHECK(at == out.len && ends == 1 && frames > 3);
    CHECK(joined.len == b.len && !memcmp(joined.data, b.data, b.len));
    v = nmzp_decode(joined.data, joined.len, err, sizeof err); /* the frame limits refuse it */
    CHECK(v == NULL);
    nmzp_val_free(v);
    v = nmzp_decode_joined(joined.data, joined.len, 32, &nomem, err, sizeof err); /* memory bounds it, not values */
    CHECK(v && !nomem && nmzp_get(v, "tags") && nmzp_get(v, "tags")->n == 300000);
    nmzp_val_free(v);
    CHECK(nmzp_decoded_cost(100, 10) > 100);
    /* an EVENT's head says event_size, an answer's response_size; END has MORE when frames of it follow */
    nmzp_buf_free(&out);
    nmzp_buf_init(&out);
    CHECK(nmzp_send_split(split_put, &out, NMZP_EVENT, 9, 1, NULL, b.data, b.len, 0, NULL) == 0);
    at = 0;
    frames = 0;
    while (nmzp_frame_next(out.data + at, out.len - at, 1u << 20, &h, &pl, &used, &code) == 1) {
        if (frames == 0) {
            hv = nmzp_decode(pl, h.length, err, sizeof err);
            CHECK(h.type == NMZP_EVENT && hv && nmzp_get(hv, "event_size") && !nmzp_get(hv, "event"));
            nmzp_val_free(hv);
        }
        if (h.type == NMZP_END) CHECK(h.flags & NMZP_MORE);
        frames++;
        at += used;
    }
    nmzp_buf_free(&out);
    nmzp_buf_init(&out);
    CHECK(nmzp_send_split(split_put, &out, NMZP_RESPONSE, 3, 0, NULL, b.data, b.len, 0, &stop) == 1); /* aborted */
    CHECK(nmzp_frame_next(out.data, out.len, 1u << 20, &h, &pl, &used, &code) == 1 && h.type == NMZP_RESPONSE &&
          used == out.len); /* only the head went */
    /* depth: still bounded by max_depth when joined */
    nmzp_buf_free(&b);
    nmzp_buf_init(&b);
    nmzp_mw_init(&w, &b);
    nmzp_mw_map(&w);
    nmzp_mw_key(&w, "deep");
    for (k = 1; k < 40; k++) nmzp_mw_arr(&w);
    for (k = 1; k < 40; k++) nmzp_mw_end_arr(&w);
    nmzp_mw_end_map(&w);
    CHECK(nmzp_needs_split(b.data, b.len, 1u << 20, 262144, 32) == 2);
    v = nmzp_decode_joined(b.data, b.len, 32, &nomem, err, sizeof err);
    CHECK(v == NULL && !nomem);
    nmzp_val_free(v);
    v = nmzp_decode_joined(b.data, b.len, 64, &nomem, err, sizeof err);
    CHECK(v != NULL);
    nmzp_val_free(v);
    CHECK(nmzp_memory_available() > 0);
    nmzp_buf_free(&b);
    nmzp_buf_free(&out);
    nmzp_buf_free(&joined);
}

int main(void) {
    test_connect_errors();
    test_send_stall();
    test_send_some();
    test_mpack_write();
    test_mpack_read();
    test_wide_payloads();
    test_payload_limits();
    test_split();
    test_utf8_repair();
    test_utf8();
    test_frames();
    test_hmac_auth();
    test_pbkdf2_password();
    test_sha256();
    test_json();
    test_names_time_hosts();
    test_zstd();
#ifndef _WIN32
    test_long_texts();
    test_wide_client();
#endif
    printf("%d checks, %d failed\n", g_checks, g_fails);
    return g_fails ? 1 : 0;
}
