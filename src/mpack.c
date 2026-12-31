/* mpack.c — the payload codec of PROTOCOL §4: a MessagePack subset (nil,
 * bool, int, float, str, bin, array, map; no extension types), decoded
 * into a tree and written in canonical form. The decoder never reads past
 * n bytes, never recurses deeper than its depth limit (32 unless the caller
 * says another, 1.3), checks UTF-8 and duplicate keys, and never trusts a
 * count before the bytes are there (fuzzed in CI). */
#include "nmzp.h"

#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------- values */

void nmzp_val_free(nmzp_val *v) {
    size_t i;
    if (!v) return;
    for (i = 0; i < v->n; i++) nmzp_val_free(v->items[i]);
    free(v->items);
    free(v->s);
    free(v->key);
    free(v);
}

const nmzp_val *nmzp_get(const nmzp_val *map, const char *key) {
    size_t i;
    if (!map || map->type != NMZP_MAP || !key) return NULL;
    for (i = 0; i < map->n; i++)
        if (!strcmp(map->items[i]->key, key)) return map->items[i];
    return NULL;
}

const nmzp_val *nmzp_at(const nmzp_val *arr, size_t i) {
    if (!arr || arr->type != NMZP_ARRAY || i >= arr->n) return NULL;
    return arr->items[i];
}

const char *nmzp_str(const nmzp_val *v) { return v && v->type == NMZP_STR ? v->s : NULL; }

int nmzp_num(const nmzp_val *v, double *out) {
    double d;
    if (!v) return 0;
    if (v->type == NMZP_INT) d = (double)v->i;
    else if (v->type == NMZP_FLOAT) d = v->f;
    else return 0;
    if (out) *out = d;
    return 1;
}

int nmzp_int(const nmzp_val *v, long long *out) {
    if (!v) return 0;
    if (v->type == NMZP_INT) {
        if (out) *out = v->i;
        return 1;
    }
    /* a whole float within the range a long long holds exactly enough */
    if (v->type == NMZP_FLOAT && isfinite(v->f) && v->f == floor(v->f) && fabs(v->f) <= 9007199254740992.0) {
        if (out) *out = (long long)v->f;
        return 1;
    }
    return 0;
}

int nmzp_bool(const nmzp_val *v, int *out) {
    if (!v || v->type != NMZP_BOOL) return 0;
    if (out) *out = v->b;
    return 1;
}

const unsigned char *nmzp_bin(const nmzp_val *v, size_t *n) {
    if (!v || v->type != NMZP_BIN) return NULL;
    if (n) *n = v->len;
    return v->s ? (const unsigned char *)v->s : (const unsigned char *)"";
}

int nmzp_is_nil(const nmzp_val *v) { return !v || v->type == NMZP_NIL; }

const char *nmzp_get_str(const nmzp_val *map, const char *key) { return nmzp_str(nmzp_get(map, key)); }
int nmzp_get_num(const nmzp_val *map, const char *key, double *out) { return nmzp_num(nmzp_get(map, key), out); }
int nmzp_get_int(const nmzp_val *map, const char *key, long long *out) { return nmzp_int(nmzp_get(map, key), out); }
int nmzp_get_bool(const nmzp_val *map, const char *key, int *out) { return nmzp_bool(nmzp_get(map, key), out); }

const char *nmzp_type_name(nmzp_type t) {
    static const char *const names[] = {"nil", "bool", "int", "float", "str", "bin", "array", "map"};
    return (unsigned)t < 8 ? names[t] : "?";
}

/* ------------------------------------------------------------- decoding */

typedef struct dec {
    const unsigned char *p, *end, *start;
    char *err;
    size_t errn;
    uint64_t values;     /* decoded so far: at most max_values */
    uint64_t max_values; /* (1.3) 0: no limit */
    int64_t max_depth;   /* (1.3) 0: no limit */
    int64_t deepest;
    int fix;             /* (1.3, round 6a) a str that is not UTF-8: repaired (U+FFFD), not refused */
} dec;

static int failf(dec *d, const char *what) {
    if (d->err && d->errn && !d->err[0])
        snprintf(d->err, d->errn, "%s at byte %llu", what, (unsigned long long)(d->p - d->start));
    return -1;
}

static int need(dec *d, size_t k) {
    if ((size_t)(d->end - d->p) < k) return failf(d, "the payload ends inside a value");
    return 0;
}

static uint64_t be(const unsigned char *p, int k) {
    uint64_t v = 0;
    int i;
    for (i = 0; i < k; i++) v = (v << 8) | p[i];
    return v;
}

static nmzp_val *node(nmzp_type t) {
    nmzp_val *v = calloc(1, sizeof *v);
    if (v) v->type = t;
    return v;
}

/* FNV-1a, for finding duplicate keys in large maps */
static uint32_t fnv(const char *s, size_t n) {
    uint32_t h = 2166136261u;
    size_t i;
    for (i = 0; i < n; i++) h = (h ^ (unsigned char)s[i]) * 16777619u;
    return h;
}

/* 1 = the key is already in the map: a linear look for small maps, a
 * hash set (slots: indexes + 1, 0 = free) for large ones */
static int seen_key(const nmzp_val *map, const char *k, size_t kn, uint32_t *slots, size_t nslots) {
    size_t j;
    if (!slots) {
        for (j = 0; j < map->n; j++)
            if (strlen(map->items[j]->key) == kn && !memcmp(map->items[j]->key, k, kn)) return 1;
        return 0;
    }
    for (j = fnv(k, kn) & (nslots - 1);; j = (j + 1) & (nslots - 1)) {
        const char *o;
        if (!slots[j]) return 0;
        o = map->items[slots[j] - 1]->key;
        if (strlen(o) == kn && !memcmp(o, k, kn)) return 1;
    }
}

static void add_key(uint32_t *slots, size_t nslots, const char *k, size_t kn, uint32_t index) {
    size_t j;
    if (!slots) return;
    for (j = fnv(k, kn) & (nslots - 1); slots[j]; j = (j + 1) & (nslots - 1)) {
    }
    slots[j] = index + 1;
}

/* the bytes of a str or bin: copied, NUL-terminated */
static int take(dec *d, nmzp_val *v, size_t n, int is_str) {
    if (need(d, n)) return -1;
    if (is_str && !nmzp_utf8_valid((const char *)d->p, n)) {
        nmzp_buf fixed;
        if (!d->fix) return failf(d, "a str that is not valid UTF-8");
        nmzp_buf_init(&fixed);
        nmzp_utf8_fix(&fixed, (const char *)d->p, n);
        nmzp_buf_add(&fixed, "", 1);
        if (fixed.oom) {
            nmzp_buf_free(&fixed);
            return failf(d, "out of memory");
        }
        v->s = fixed.data; /* (the buffer's memory, NUL-terminated) */
        v->len = fixed.len - 1;
        d->p += n;
        return 0;
    }
    if (!(v->s = malloc(n + 1))) return failf(d, "out of memory");
    if (n) memcpy(v->s, d->p, n);
    v->s[n] = '\0';
    v->len = n;
    d->p += n;
    return 0;
}

static void too_many(dec *d) {
    char m[96];
    snprintf(m, sizeof m, "more values than a payload may hold (%llu)", (unsigned long long)d->max_values);
    failf(d, m);
}

static nmzp_val *value(dec *d, int64_t depth);

static nmzp_val *container(dec *d, nmzp_val *v, uint64_t count, int64_t depth) {
    uint64_t k;
    int is_map = v->type == NMZP_MAP;
    uint32_t *slots = NULL;
    size_t nslots = 0;
    if (depth > d->deepest) d->deepest = depth;
    if (d->max_depth > 0 && depth > d->max_depth) {
        char m[96];
        snprintf(m, sizeof m, "containers nested deeper than %lld", (long long)d->max_depth);
        failf(d, m);
        nmzp_val_free(v);
        return NULL;
    }
    /* every value takes a byte at least (a pair two): a count cannot be more than what is left */
    if (count > (uint64_t)(d->end - d->p) / (is_map ? 2u : 1u)) {
        failf(d, is_map ? "a map that claims more pairs than the payload holds"
                        : "an array that claims more values than the payload holds");
        nmzp_val_free(v);
        return NULL;
    }
    if (d->max_values > 0 && count > d->max_values) {
        too_many(d);
        nmzp_val_free(v);
        return NULL;
    }
    if (count) {
        if (!(v->items = calloc((size_t)count, sizeof *v->items))) {
            failf(d, "out of memory");
            nmzp_val_free(v);
            return NULL;
        }
    }
    if (is_map && count > 16) {
        for (nslots = 64; nslots < 2 * count; nslots *= 2) {
        }
        if (!(slots = calloc(nslots, sizeof *slots))) {
            failf(d, "out of memory");
            nmzp_val_free(v);
            return NULL;
        }
    }
    for (k = 0; k < count; k++) {
        char *key = NULL;
        nmzp_val *item;
        if (is_map) {
            nmzp_val *kv = value(d, depth + 1);
            const char *why = NULL;
            if (!kv) goto fail;
            if (kv->type != NMZP_STR) why = "a map key that is not a str";
            else if (memchr(kv->s, 0, kv->len)) why = "a map key with a U+0000 character";
            else if (seen_key(v, kv->s, kv->len, slots, nslots)) why = "a key that occurs twice in one map";
            if (why) {
                nmzp_val_free(kv);
                failf(d, why);
                goto fail;
            }
            add_key(slots, nslots, kv->s, kv->len, (uint32_t)v->n); /* (v->n < count <= NMZP_MAX_VALUES) */
            key = kv->s;
            kv->s = NULL;
            nmzp_val_free(kv);
        }
        item = value(d, depth + 1);
        if (!item) {
            free(key);
            goto fail;
        }
        item->key = key ? key : NULL;
        if (is_map && !item->key) { /* keep the invariant: every map value has its key */
            nmzp_val_free(item);
            goto fail;
        }
        v->items[v->n++] = item;
    }
    free(slots);
    return v;
fail:
    free(slots);
    nmzp_val_free(v);
    return NULL;
}

static nmzp_val *value(dec *d, int64_t depth) {
    unsigned c;
    nmzp_val *v;
    if (need(d, 1)) return NULL;
    if (++d->values > d->max_values && d->max_values > 0) return too_many(d), NULL;
    c = *d->p++;
    if (c <= 0x7f || c >= 0xe0) {
        if (!(v = node(NMZP_INT))) return failf(d, "out of memory"), NULL;
        v->i = c <= 0x7f ? (long long)c : (long long)c - 256;
        return v;
    }
    if (c >= 0x80 && c <= 0x8f) {
        if (!(v = node(NMZP_MAP))) return failf(d, "out of memory"), NULL;
        return container(d, v, c & 0x0f, depth);
    }
    if (c >= 0x90 && c <= 0x9f) {
        if (!(v = node(NMZP_ARRAY))) return failf(d, "out of memory"), NULL;
        return container(d, v, c & 0x0f, depth);
    }
    if (c >= 0xa0 && c <= 0xbf) {
        if (!(v = node(NMZP_STR))) return failf(d, "out of memory"), NULL;
        if (take(d, v, c & 0x1f, 1)) return nmzp_val_free(v), NULL;
        return v;
    }
    switch (c) {
    case 0xc0: return node(NMZP_NIL);
    case 0xc2:
    case 0xc3:
        if (!(v = node(NMZP_BOOL))) return failf(d, "out of memory"), NULL;
        v->b = c == 0xc3;
        return v;
    case 0xc4:
    case 0xc5:
    case 0xc6:
    case 0xd9:
    case 0xda:
    case 0xdb: {
        int k = c == 0xc4 || c == 0xd9 ? 1 : c == 0xc5 || c == 0xda ? 2 : 4, is_str = c >= 0xd9;
        uint64_t n;
        if (need(d, (size_t)k)) return NULL;
        n = be(d->p, k);
        d->p += k;
        if (!(v = node(is_str ? NMZP_STR : NMZP_BIN))) return failf(d, "out of memory"), NULL;
        if (n > (uint64_t)(d->end - d->p)) {
            failf(d, "the payload ends inside a value");
            nmzp_val_free(v);
            return NULL;
        }
        if (take(d, v, (size_t)n, is_str)) return nmzp_val_free(v), NULL;
        return v;
    }
    case 0xca: {
        uint32_t bits;
        float f;
        if (need(d, 4)) return NULL;
        bits = (uint32_t)be(d->p, 4);
        d->p += 4;
        memcpy(&f, &bits, 4);
        if (!(v = node(NMZP_FLOAT))) return failf(d, "out of memory"), NULL;
        v->f = f;
        v->f32 = 1;
        return v;
    }
    case 0xcb: {
        uint64_t bits;
        double f;
        if (need(d, 8)) return NULL;
        bits = be(d->p, 8);
        d->p += 8;
        memcpy(&f, &bits, 8);
        if (!(v = node(NMZP_FLOAT))) return failf(d, "out of memory"), NULL;
        v->f = f;
        return v;
    }
    case 0xcc:
    case 0xcd:
    case 0xce:
    case 0xcf: {
        int k = 1 << (c - 0xcc);
        uint64_t u;
        if (need(d, (size_t)k)) return NULL;
        u = be(d->p, k);
        if (u > (uint64_t)INT64_MAX) return failf(d, "a uint 64 above 2^63-1"), NULL;
        d->p += k;
        if (!(v = node(NMZP_INT))) return failf(d, "out of memory"), NULL;
        v->i = (long long)u;
        return v;
    }
    case 0xd0:
    case 0xd1:
    case 0xd2:
    case 0xd3: {
        int k = 1 << (c - 0xd0);
        uint64_t u;
        long long s;
        if (need(d, (size_t)k)) return NULL;
        u = be(d->p, k);
        d->p += k;
        if (k < 8 && (u >> (8 * k - 1)) & 1) u |= ~(uint64_t)0 << (8 * k); /* sign extension */
        memcpy(&s, &u, sizeof s);
        if (!(v = node(NMZP_INT))) return failf(d, "out of memory"), NULL;
        v->i = s;
        return v;
    }
    case 0xdc:
    case 0xdd:
    case 0xde:
    case 0xdf: {
        int k = c == 0xdc || c == 0xde ? 2 : 4;
        uint64_t n;
        if (need(d, (size_t)k)) return NULL;
        n = be(d->p, k);
        d->p += k;
        if (!(v = node(c <= 0xdd ? NMZP_ARRAY : NMZP_MAP))) return failf(d, "out of memory"), NULL;
        return container(d, v, n, depth);
    }
    default:
        d->p--;
        failf(d, c == 0xc1 ? "the byte c1 (never used)" : "an extension type (not in the subset)");
        return NULL;
    }
}

static nmzp_val *decode_fix(const void *p, size_t n, int want_map, uint64_t max_values, int64_t max_depth, int fix,
                            char *err, size_t errn) {
    dec d;
    nmzp_val *v;
    memset(&d, 0, sizeof d);
    d.fix = fix;
    d.p = d.start = (const unsigned char *)p;
    d.end = d.p + n;
    d.err = err;
    d.errn = errn;
    d.max_values = max_values;
    d.max_depth = max_depth;
    if (err && errn) err[0] = '\0';
    if (!p && n) return NULL;
    if (want_map && (n == 0 || !((d.p[0] >= 0x80 && d.p[0] <= 0x8f) || d.p[0] == 0xde || d.p[0] == 0xdf))) {
        failf(&d, n == 0 ? "an empty payload (it must be a map)" : "the payload is not a map");
        return NULL;
    }
    if (!(v = value(&d, 1))) return NULL;
    if (d.p != d.end) {
        failf(&d, "trailing bytes after the value");
        nmzp_val_free(v);
        return NULL;
    }
    return v;
}

static nmzp_val *decode(const void *p, size_t n, int want_map, uint64_t max_values, int64_t max_depth, char *err,
                        size_t errn) {
    return decode_fix(p, n, want_map, max_values, max_depth, 0, err, errn);
}

nmzp_val *nmzp_decode_repair(const void *p, size_t n, uint64_t max_values, int64_t max_depth, char *err, size_t errn) {
    return decode_fix(p, n, 0, max_values, max_depth, 1, err, errn);
}

nmzp_val *nmzp_decode(const void *p, size_t n, char *err, size_t errn) {
    return decode(p, n, 1, NMZP_MAX_VALUES, NMZP_MAX_DEPTH, err, errn);
}
nmzp_val *nmzp_decode_ex(const void *p, size_t n, uint64_t max_values, int64_t max_depth, char *err, size_t errn) {
    return decode(p, n, 1, max_values, max_depth, err, errn);
}
nmzp_val *nmzp_decode_value(const void *p, size_t n, char *err, size_t errn) {
    return decode(p, n, 0, NMZP_MAX_VALUES, NMZP_MAX_DEPTH, err, errn);
}

/* (1.3.0 of round 6a) a decoded tree's memory, about: each value a node, its place in its container and the
 * allocator's own words, and the bytes again (strings, keys and bins are copied out of the payload) */
uint64_t nmzp_decoded_cost(uint64_t bytes, uint64_t values) {
    const uint64_t per = (uint64_t)sizeof(nmzp_val) + 2 * (uint64_t)sizeof(void *) + 32;
    if (values > (UINT64_MAX - bytes) / per) return UINT64_MAX;
    return bytes + values * per;
}

/* (1.3.0 of round 6a: split-messages) a joined message: no bound on its values but the memory */
nmzp_val *nmzp_decode_joined(const void *p, size_t n, int64_t max_depth, int *no_memory, char *err, size_t errn) {
    uint64_t values = 0, avail, need;
    int64_t depth = 0;
    int w;
    if (no_memory) *no_memory = 0;
    if (err && errn) err[0] = '\0';
    w = nmzp_payload_within(p, n, 0, max_depth, &values, &depth);
    if (w < 0) return decode(p, n, 1, 0, max_depth, err, errn); /* (its own message: where it is cut short) */
    if (w == 0) {
        if (err && errn)
            snprintf(err, errn, "the message nests deeper than the %lld levels read here", (long long)max_depth);
        return NULL;
    }
    avail = nmzp_memory_available();
    need = nmzp_decoded_cost(n, values);
    if (avail > 0 && need > avail) {
        if (no_memory) *no_memory = 1;
        if (err && errn)
            snprintf(err, errn, "the message (%.1f MiB, %llu values) needs about %.1f MiB of memory to be read, and %.1f "
                     "MiB are available", (double)n / 1048576.0, (unsigned long long)values, (double)need / 1048576.0,
                     (double)avail / 1048576.0);
        return NULL;
    }
    return decode(p, n, 1, 0, max_depth, err, errn);
}

/* (1.3) a value's bytes passed over, its values counted (an explicit stack: no recursion, whatever the depth) */
int nmzp_payload_within(const void *p, size_t n, uint64_t max_values, int64_t max_depth, uint64_t *values,
                        int64_t *depth) {
    const unsigned char *q = (const unsigned char *)p, *end = q + n;
    uint64_t *left = NULL, vals = 0; /* left[k]: the values still to come in the container at depth k + 1 */
    int64_t cap = 0, d = 0, deepest = 0;
    int r = 1;
    if (!p && n) return -1;
    for (;;) {
        unsigned c;
        uint64_t items = 0, skip = 0;
        int container = 0, k;
        while (d > 0 && left[d - 1] == 0) d--; /* the containers that ended */
        if (d == 0 && vals > 0) break;
        if (q >= end) {
            r = -1;
            break;
        }
        if (++vals > max_values && max_values > 0) {
            r = 0;
            break;
        }
        if (d > 0) left[d - 1]--;
        c = *q++;
        if (c <= 0x7f || c >= 0xe0 || c == 0xc0 || c == 0xc2 || c == 0xc3) {
        } else if (c >= 0x80 && c <= 0x8f) {
            container = 2, items = c & 0x0f;
        } else if (c >= 0x90 && c <= 0x9f) {
            container = 1, items = c & 0x0f;
        } else if (c >= 0xa0 && c <= 0xbf) {
            skip = c & 0x1f;
        } else if (c == 0xc4 || c == 0xc5 || c == 0xc6 || c == 0xd9 || c == 0xda || c == 0xdb) {
            k = c == 0xc4 || c == 0xd9 ? 1 : c == 0xc5 || c == 0xda ? 2 : 4;
            if ((size_t)(end - q) < (size_t)k) {
                r = -1;
                break;
            }
            skip = be(q, k);
            q += k;
        } else if (c == 0xca) {
            skip = 4;
        } else if (c == 0xcb) {
            skip = 8;
        } else if (c >= 0xcc && c <= 0xcf) {
            skip = 1u << (c - 0xcc);
        } else if (c >= 0xd0 && c <= 0xd3) {
            skip = 1u << (c - 0xd0);
        } else if (c >= 0xdc && c <= 0xdf) {
            k = c == 0xdc || c == 0xde ? 2 : 4;
            if ((size_t)(end - q) < (size_t)k) {
                r = -1;
                break;
            }
            items = be(q, k);
            q += k;
            container = c <= 0xdd ? 1 : 2;
        } else {
            r = -1;
            break;
        }
        if (skip > (uint64_t)(end - q)) {
            r = -1;
            break;
        }
        q += skip;
        if (container) {
            if (container == 2) {
                if (items > UINT64_MAX / 2) {
                    r = -1;
                    break;
                }
                items *= 2;
            }
            if (items > (uint64_t)(end - q)) { /* every value takes a byte at least */
                r = -1;
                break;
            }
            if (++d > deepest) deepest = d;
            if (max_depth > 0 && d > max_depth) {
                r = 0;
                break;
            }
            if (d > cap) {
                int64_t nc = cap ? cap * 2 : 64;
                uint64_t *nl = realloc(left, (size_t)nc * sizeof *nl);
                if (!nl) {
                    r = -1;
                    break;
                }
                left = nl;
                cap = nc;
            }
            left[d - 1] = items;
        }
    }
    if (r == 1 && q != end) r = -1; /* trailing bytes */
    free(left);
    if (values) *values = vals;
    if (depth) *depth = deepest;
    return r;
}

/* ------------------------------------------------------------- writing */

static void put_be(nmzp_buf *b, int lead, uint64_t v, int k) {
    unsigned char t[9];
    int i, n = 0;
    if (lead >= 0) t[n++] = (unsigned char)lead;
    for (i = k - 1; i >= 0; i--) t[n++] = (unsigned char)(v >> (8 * i));
    nmzp_buf_add(b, t, (size_t)n);
}

void nmzp_mw_init(nmzp_mw *w, nmzp_buf *b) {
    memset(w, 0, sizeof *w);
    w->b = b;
}

/* the largest count or length the format's headers hold (map 32, array 32, str 32, bin 32) */
#define U32_MAX 0xffffffffu

/* (1.3) a container past depth 32 */
struct nmzp_mw_level {
    size_t start;
    uint64_t count;
    unsigned char map, expect_value;
};

/* the container at depth d's fields: in the writer up to depth 32, on the heap past it */
#define LV_START(w, d) (*((d) <= NMZP_MAX_DEPTH ? &(w)->start[d] : &(w)->deep[(d) - NMZP_MAX_DEPTH - 1].start))
#define LV_COUNT(w, d) (*((d) <= NMZP_MAX_DEPTH ? &(w)->count[d] : &(w)->deep[(d) - NMZP_MAX_DEPTH - 1].count))
#define LV_MAP(w, d) (*((d) <= NMZP_MAX_DEPTH ? &(w)->map[d] : &(w)->deep[(d) - NMZP_MAX_DEPTH - 1].map))
#define LV_EXPECT(w, d)                                                                                                \
    (*((d) <= NMZP_MAX_DEPTH ? &(w)->expect_value[d] : &(w)->deep[(d) - NMZP_MAX_DEPTH - 1].expect_value))

void nmzp_mw_free(nmzp_mw *w) {
    free(w->deep);
    w->deep = NULL;
    w->deep_cap = 0;
}

/* one more member of the container at depth d: past U32_MAX the payload is bad, never a header cut to 32 bits */
static void count_one(nmzp_mw *w, int d) {
    if (LV_COUNT(w, d) >= U32_MAX) w->bad = 1;
    else LV_COUNT(w, d)++;
}

/* a value is about to be written at the current depth */
static void before(nmzp_mw *w, int is_key) {
    int d = w->depth;
    if (d == 0) return;
    if (LV_MAP(w, d)) {
        if (is_key == LV_EXPECT(w, d)) w->bad = 1; /* a key where a value belongs, or the other way round */
        if (is_key) count_one(w, d);
        LV_EXPECT(w, d) = (unsigned char)is_key;
    } else {
        if (is_key) w->bad = 1;
        count_one(w, d);
    }
}

static void open_(nmzp_mw *w, int is_map) {
    static const unsigned char room[5] = {0, 0, 0, 0, 0};
    before(w, 0);
    if (w->depth >= NMZP_MAX_DEPTH + w->deep_cap) { /* (1.3) deeper than 32: the levels past it on the heap */
        int nc = w->deep_cap ? w->deep_cap * 2 : 32;
        struct nmzp_mw_level *nd = w->deep_cap < INT_MAX / 2 ? realloc(w->deep, (size_t)nc * sizeof *nd) : NULL;
        if (!nd) {
            w->bad = 1;
            return;
        }
        w->deep = nd;
        w->deep_cap = nc;
    }
    w->depth++;
    LV_START(w, w->depth) = w->b->len;
    LV_COUNT(w, w->depth) = 0;
    LV_MAP(w, w->depth) = (unsigned char)is_map;
    LV_EXPECT(w, w->depth) = 0;
    nmzp_buf_add(w->b, room, 5); /* the largest header; the real one is written at the end */
}

static void close_(nmzp_mw *w, int is_map) {
    unsigned char h[5];
    size_t hn, start, body;
    uint64_t n;
    if (w->depth == 0 || LV_MAP(w, w->depth) != is_map || w->b->oom) {
        w->bad = 1;
        return;
    }
    if (is_map && LV_EXPECT(w, w->depth)) w->bad = 1; /* a key without its value */
    n = LV_COUNT(w, w->depth);
    start = LV_START(w, w->depth);
    if (n > U32_MAX) w->bad = 1, n = U32_MAX; /* (count_one and nmzp_mw_members never let it come here) */
    if (n <= 15) {
        h[0] = (unsigned char)((is_map ? 0x80 : 0x90) | n);
        hn = 1;
    } else if (n <= 0xffff) {
        h[0] = is_map ? 0xde : 0xdc;
        h[1] = (unsigned char)(n >> 8);
        h[2] = (unsigned char)n;
        hn = 3;
    } else {
        h[0] = is_map ? 0xdf : 0xdd;
        h[1] = (unsigned char)(n >> 24);
        h[2] = (unsigned char)(n >> 16);
        h[3] = (unsigned char)(n >> 8);
        h[4] = (unsigned char)n;
        hn = 5;
    }
    body = w->b->len - start - 5;
    memcpy(w->b->data + start, h, hn);
    if (hn < 5) {
        memmove(w->b->data + start + hn, w->b->data + start + 5, body);
        w->b->len -= 5 - hn;
        w->b->data[w->b->len] = '\0';
    }
    w->depth--;
    if (w->depth == NMZP_MAX_DEPTH && w->deep) nmzp_mw_free(w); /* back within the writer's own levels */
}

void nmzp_mw_map(nmzp_mw *w) { open_(w, 1); }
void nmzp_mw_end_map(nmzp_mw *w) { close_(w, 1); }
void nmzp_mw_arr(nmzp_mw *w) { open_(w, 0); }
void nmzp_mw_end_arr(nmzp_mw *w) { close_(w, 0); }

/* a str of n bytes (at most U32_MAX: the caller checks) */
static void put_str(nmzp_buf *b, const char *s, size_t n) {
    if (n <= 31) put_be(b, (int)(0xa0 | n), 0, 0);
    else if (n <= 0xff) put_be(b, 0xd9, n, 1);
    else if (n <= 0xffff) put_be(b, 0xda, n, 2);
    else put_be(b, 0xdb, n, 4);
    nmzp_buf_add(b, s, n);
}

/* a str or bin longer than its u32 length holds: the payload is bad (nothing written) */
static int too_long(nmzp_mw *w, size_t n) {
    if ((uint64_t)n <= U32_MAX) return 0;
    w->bad = 1;
    return 1;
}

/* (1.3, round 6a) a str's bytes as valid UTF-8, always: text a model made (a BPE model can stop inside a character)
 * or a file held is sent with each bad sequence as U+FFFD (PROTOCOL §4.1), never as a payload the other side
 * refuses whole */
static void put_text(nmzp_mw *w, int key, const char *s, size_t n) {
    nmzp_buf fixed;
    if (too_long(w, n)) return; /* (its bytes not read) */
    if (nmzp_utf8_valid(s, n)) {
        before(w, key);
        put_str(w->b, s, n);
        return;
    }
    nmzp_buf_init(&fixed);
    nmzp_utf8_fix(&fixed, s, n);
    if (fixed.oom) { /* (out of memory) */
        w->bad = 1;
        return;
    }
    if (!too_long(w, fixed.len)) {
        before(w, key);
        put_str(w->b, fixed.data ? (const char *)fixed.data : "", fixed.len);
    }
    nmzp_buf_free(&fixed);
}

void nmzp_mw_key(nmzp_mw *w, const char *k) { put_text(w, 1, k, strlen(k)); }

void nmzp_mw_strn(nmzp_mw *w, const char *s, size_t n) { put_text(w, 0, s, n); }

void nmzp_mw_str(nmzp_mw *w, const char *s) {
    if (!s) nmzp_mw_nil(w);
    else nmzp_mw_strn(w, s, strlen(s));
}

void nmzp_mw_int(nmzp_mw *w, long long v) {
    before(w, 0);
    if (v >= 0) {
        uint64_t u = (uint64_t)v;
        if (u <= 0x7f) put_be(w->b, (int)u, 0, 0);
        else if (u <= 0xff) put_be(w->b, 0xcc, u, 1);
        else if (u <= 0xffff) put_be(w->b, 0xcd, u, 2);
        else if (u <= 0xffffffffu) put_be(w->b, 0xce, u, 4);
        else put_be(w->b, 0xcf, u, 8);
    } else {
        uint64_t u;
        memcpy(&u, &v, sizeof u);
        if (v >= -32) put_be(w->b, (int)(u & 0xff), 0, 0);
        else if (v >= -128) put_be(w->b, 0xd0, u & 0xff, 1);
        else if (v >= -32768) put_be(w->b, 0xd1, u & 0xffff, 2);
        else if (v >= -2147483647LL - 1) put_be(w->b, 0xd2, u & 0xffffffffu, 4);
        else put_be(w->b, 0xd3, u, 8);
    }
}

void nmzp_mw_float(nmzp_mw *w, double v) {
    uint64_t bits;
    if (!isfinite(v)) {
        nmzp_mw_nil(w);
        return;
    }
    before(w, 0);
    memcpy(&bits, &v, 8);
    put_be(w->b, 0xcb, bits, 8);
}

void nmzp_mw_float32(nmzp_mw *w, float v) {
    uint32_t bits;
    before(w, 0);
    memcpy(&bits, &v, 4);
    put_be(w->b, 0xca, bits, 4);
}

void nmzp_mw_bool(nmzp_mw *w, int v) {
    before(w, 0);
    put_be(w->b, v ? 0xc3 : 0xc2, 0, 0);
}

void nmzp_mw_nil(nmzp_mw *w) {
    before(w, 0);
    put_be(w->b, 0xc0, 0, 0);
}

/* a bin's header for n bytes (at most U32_MAX: the caller checks) */
static void bin_head(nmzp_buf *b, size_t n) {
    if (n <= 0xff) put_be(b, 0xc4, n, 1);
    else if (n <= 0xffff) put_be(b, 0xc5, n, 2);
    else put_be(b, 0xc6, n, 4);
}

void nmzp_mw_bin(nmzp_mw *w, const void *p, size_t n) {
    if (too_long(w, n)) return;
    before(w, 0);
    bin_head(w->b, n);
    nmzp_buf_add(w->b, p, n);
}

void nmzp_f32_write(const float *v, size_t n, void *out) {
    unsigned char *o = (unsigned char *)out;
    size_t i;
    for (i = 0; i < n; i++) {
        uint32_t bits;
        memcpy(&bits, &v[i], 4);
        o[4 * i] = (unsigned char)bits;
        o[4 * i + 1] = (unsigned char)(bits >> 8);
        o[4 * i + 2] = (unsigned char)(bits >> 16);
        o[4 * i + 3] = (unsigned char)(bits >> 24);
    }
}

void nmzp_f32_read(const void *bin, size_t n, float *out) {
    const unsigned char *p = (const unsigned char *)bin;
    size_t i;
    for (i = 0; i < n; i++) {
        uint32_t bits = (uint32_t)p[4 * i] | (uint32_t)p[4 * i + 1] << 8 | (uint32_t)p[4 * i + 2] << 16 |
                        (uint32_t)p[4 * i + 3] << 24;
        memcpy(&out[i], &bits, 4);
    }
}

void nmzp_i32_write(const int32_t *v, size_t n, void *out) {
    unsigned char *o = (unsigned char *)out;
    size_t i;
    for (i = 0; i < n; i++) {
        uint32_t bits = (uint32_t)v[i];
        o[4 * i] = (unsigned char)bits;
        o[4 * i + 1] = (unsigned char)(bits >> 8);
        o[4 * i + 2] = (unsigned char)(bits >> 16);
        o[4 * i + 3] = (unsigned char)(bits >> 24);
    }
}

void nmzp_i32_read(const void *bin, size_t n, int32_t *out) {
    const unsigned char *p = (const unsigned char *)bin;
    size_t i;
    for (i = 0; i < n; i++) {
        uint32_t bits = (uint32_t)p[4 * i] | (uint32_t)p[4 * i + 1] << 8 | (uint32_t)p[4 * i + 2] << 16 |
                        (uint32_t)p[4 * i + 3] << 24;
        memcpy(&out[i], &bits, 4); /* int32_t is two's complement */
    }
}

void nmzp_f64_write(const double *v, size_t n, void *out) {
    unsigned char *o = (unsigned char *)out;
    size_t i;
    int k;
    for (i = 0; i < n; i++) {
        uint64_t bits;
        memcpy(&bits, &v[i], 8);
        for (k = 0; k < 8; k++) o[8 * i + (size_t)k] = (unsigned char)(bits >> (8 * k));
    }
}

void nmzp_f64_read(const void *bin, size_t n, double *out) {
    const unsigned char *p = (const unsigned char *)bin;
    size_t i;
    int k;
    for (i = 0; i < n; i++) {
        uint64_t bits = 0;
        for (k = 0; k < 8; k++) bits |= (uint64_t)p[8 * i + (size_t)k] << (8 * k);
        memcpy(&out[i], &bits, 8);
    }
}

/* a bin of count values of `each` bytes, zeroed: where its bytes start in the buffer; (size_t)-1 when there is no
 * room (out of memory) or the bin would be longer than its u32 length holds (the payload is bad) */
static size_t bin_room(nmzp_mw *w, size_t count, size_t each) {
    static const unsigned char zero[256] = {0};
    size_t at, n;
    if (count > SIZE_MAX / each) return w->bad = 1, (size_t)-1;
    n = count * each;
    if (too_long(w, n)) return (size_t)-1;
    before(w, 0);
    bin_head(w->b, n);
    at = w->b->len;
    while (n) {
        size_t k = n < sizeof zero ? n : sizeof zero;
        if (nmzp_buf_add(w->b, zero, k)) return (size_t)-1;
        n -= k;
    }
    return w->b->oom ? (size_t)-1 : at;
}

void nmzp_mw_f32(nmzp_mw *w, const float *v, size_t n) {
    size_t at = bin_room(w, n, 4);
    if (at != (size_t)-1) nmzp_f32_write(v, n, w->b->data + at);
}

void nmzp_mw_f64(nmzp_mw *w, const double *v, size_t n) {
    size_t at = bin_room(w, n, 8);
    if (at != (size_t)-1) nmzp_f64_write(v, n, w->b->data + at);
}

void nmzp_mw_i32(nmzp_mw *w, const int32_t *v, size_t n) {
    size_t at = bin_room(w, n, 4);
    if (at != (size_t)-1) nmzp_i32_write(v, n, w->b->data + at);
}

void nmzp_mw_raw(nmzp_mw *w, const void *encoded, size_t n) {
    before(w, 0);
    nmzp_buf_add(w->b, encoded, n);
}

void nmzp_mw_kstr(nmzp_mw *w, const char *k, const char *s) {
    nmzp_mw_key(w, k);
    nmzp_mw_str(w, s);
}
void nmzp_mw_kint(nmzp_mw *w, const char *k, long long v) {
    nmzp_mw_key(w, k);
    nmzp_mw_int(w, v);
}
void nmzp_mw_kfloat(nmzp_mw *w, const char *k, double v) {
    nmzp_mw_key(w, k);
    nmzp_mw_float(w, v);
}
void nmzp_mw_kbool(nmzp_mw *w, const char *k, int v) {
    nmzp_mw_key(w, k);
    nmzp_mw_bool(w, v);
}
void nmzp_mw_knil(nmzp_mw *w, const char *k) {
    nmzp_mw_key(w, k);
    nmzp_mw_nil(w);
}
void nmzp_mw_kbin(nmzp_mw *w, const char *k, const void *p, size_t n) {
    nmzp_mw_key(w, k);
    nmzp_mw_bin(w, p, n);
}

void nmzp_mw_members(nmzp_mw *w, const void *encoded_map, size_t n) {
    const unsigned char *p = (const unsigned char *)encoded_map;
    uint64_t count;
    size_t h;
    int d = w->depth;
    if (!n) return;
    if (d == 0 || !LV_MAP(w, d) || LV_EXPECT(w, d)) {
        w->bad = 1;
        return;
    }
    if (p[0] >= 0x80 && p[0] <= 0x8f) count = p[0] & 0x0f, h = 1;
    else if (p[0] == 0xde && n >= 3) count = be(p + 1, 2), h = 3;
    else if (p[0] == 0xdf && n >= 5) count = be(p + 1, 4), h = 5;
    else {
        w->bad = 1;
        return;
    }
    if (count > U32_MAX - LV_COUNT(w, d)) { /* more pairs than a map 32 holds */
        w->bad = 1;
        return;
    }
    LV_COUNT(w, d) += count;
    nmzp_buf_add(w->b, p + h, n - h);
}

int nmzp_mw_done(const nmzp_mw *w) { return w->bad || w->depth != 0 || w->b->oom ? -1 : 0; }

void nmzp_mw_val(nmzp_mw *w, const nmzp_val *v) {
    size_t i;
    if (!v) {
        nmzp_mw_nil(w);
        return;
    }
    switch (v->type) {
    case NMZP_NIL: nmzp_mw_nil(w); break;
    case NMZP_BOOL: nmzp_mw_bool(w, v->b); break;
    case NMZP_INT: nmzp_mw_int(w, v->i); break;
    case NMZP_FLOAT:
        if (isfinite(v->f)) nmzp_mw_float(w, v->f);
        else { /* a NaN or an infinity that arrived: written as it came, not as nil */
            uint64_t bits;
            before(w, 0);
            memcpy(&bits, &v->f, 8);
            put_be(w->b, 0xcb, bits, 8);
        }
        break;
    case NMZP_STR: nmzp_mw_strn(w, v->s, v->len); break;
    case NMZP_BIN: nmzp_mw_bin(w, v->s, v->len); break;
    case NMZP_ARRAY:
        nmzp_mw_arr(w);
        for (i = 0; i < v->n; i++) nmzp_mw_val(w, v->items[i]);
        nmzp_mw_end_arr(w);
        break;
    case NMZP_MAP:
        nmzp_mw_map(w);
        for (i = 0; i < v->n; i++) {
            nmzp_mw_key(w, v->items[i]->key);
            nmzp_mw_val(w, v->items[i]);
        }
        nmzp_mw_end_map(w);
        break;
    }
}
