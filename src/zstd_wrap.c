/* zstd_wrap.c — compressed uploads (PROTOCOL.md §8.1, P77): one zstd frame
 * per upload stream, compressed by the client as it reads the file and
 * decompressed by the server as the DATA frames arrive.
 *
 * zstd 1.5.7 is vendored (third_party/zstd/VENDORED.md); this is the only
 * file that includes it. The compressor uses a long window (windowLog 27,
 * 128 MiB, as `zstd --long=27`) with long-distance matching, and records the
 * frame's content size, so a decoder's window buffer is never larger than
 * the file. The decompressor is bounded: windowLogMax (the memory a frame
 * may ask for) and `limit` (the bytes it may produce: the size the upload
 * announced), so a small hostile stream cannot make the server allocate or
 * write more than the upload's own limits allow. */
#include "nmzp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "zstd.h"
#include "zstd_errors.h"

struct nmzp_zenc {
    ZSTD_CCtx *cc;
};

struct nmzp_zdec {
    ZSTD_DCtx *dc;
    uint64_t limit, out;
    int done, window_log_max;
    void *buf;
    size_t buf_size;
};

static void say(char *err, size_t errn, const char *what, size_t code) {
    if (err && errn) snprintf(err, errn, "%s: %s", what, ZSTD_getErrorName(code));
}

const char *nmzp_zstd_version(void) { return ZSTD_versionString(); }

nmzp_zenc *nmzp_zenc_new(int level, int window_log, uint64_t total, char *err, size_t errn) {
    nmzp_zenc *z = calloc(1, sizeof *z);
    size_t r = 0;
    if (!z || !(z->cc = ZSTD_createCCtx())) {
        free(z);
        if (err && errn) snprintf(err, errn, "zstd: out of memory");
        return NULL;
    }
    if (level < 1) level = 1;
    if (level > ZSTD_maxCLevel()) level = ZSTD_maxCLevel();
    if (window_log < 10) window_log = 10; /* ZSTD_WINDOWLOG_MIN (static-linking-only in zstd.h) */
    if (ZSTD_isError(r = ZSTD_CCtx_setParameter(z->cc, ZSTD_c_compressionLevel, level)) ||
        ZSTD_isError(r = ZSTD_CCtx_setParameter(z->cc, ZSTD_c_windowLog, window_log)) ||
        ZSTD_isError(r = ZSTD_CCtx_setParameter(z->cc, ZSTD_c_enableLongDistanceMatching, 1)) ||
        ZSTD_isError(r = ZSTD_CCtx_setParameter(z->cc, ZSTD_c_checksumFlag, 1)) ||
        ZSTD_isError(r = ZSTD_CCtx_setPledgedSrcSize(z->cc, (unsigned long long)total))) {
        say(err, errn, "zstd", r);
        nmzp_zenc_free(z);
        return NULL;
    }
    return z;
}

int nmzp_zenc_feed(nmzp_zenc *z, const void *in, size_t n, int end, nmzp_buf *out, char *err, size_t errn) {
    ZSTD_inBuffer ib;
    ib.src = in;
    ib.size = n;
    ib.pos = 0;
    for (;;) {
        char tmp[1 << 16];
        ZSTD_outBuffer ob;
        size_t left;
        ob.dst = tmp;
        ob.size = sizeof tmp;
        ob.pos = 0;
        left = ZSTD_compressStream2(z->cc, &ob, &ib, end ? ZSTD_e_end : ZSTD_e_continue);
        if (ZSTD_isError(left)) {
            say(err, errn, "zstd compression", left);
            return -1;
        }
        if (ob.pos && nmzp_buf_add(out, tmp, ob.pos)) {
            if (err && errn) snprintf(err, errn, "zstd: out of memory");
            return -1;
        }
        /* continue: done when the input is used up; end: when the frame is flushed whole */
        if (end ? left == 0 : ib.pos == ib.size) return 0;
    }
}

void nmzp_zenc_free(nmzp_zenc *z) {
    if (!z) return;
    ZSTD_freeCCtx(z->cc);
    free(z);
}

nmzp_zdec *nmzp_zdec_new(int window_log_max, uint64_t limit) {
    nmzp_zdec *z = calloc(1, sizeof *z);
    if (!z) return NULL;
    z->buf_size = ZSTD_DStreamOutSize();
    if (!(z->dc = ZSTD_createDCtx()) || !(z->buf = malloc(z->buf_size)) ||
        ZSTD_isError(ZSTD_DCtx_setParameter(z->dc, ZSTD_d_windowLogMax, window_log_max))) {
        nmzp_zdec_free(z);
        return NULL;
    }
    z->limit = limit;
    z->window_log_max = window_log_max;
    return z;
}

int nmzp_zdec_feed(nmzp_zdec *z, const void *in, size_t n, nmzp_write_fn write, void *user, char *err, size_t errn) {
    ZSTD_inBuffer ib;
    ib.src = in;
    ib.size = n;
    ib.pos = 0;
    for (;;) { /* until the input is used up and zstd holds no more output (the last buffer was not full) */
        ZSTD_outBuffer ob;
        size_t r;
        if (z->done) { /* one frame per stream: nothing may follow it */
            if (ib.pos == ib.size) break;
            if (err && errn) snprintf(err, errn, "data after the end of the zstd frame");
            return -1;
        }
        ob.dst = z->buf;
        ob.size = z->buf_size;
        ob.pos = 0;
        r = ZSTD_decompressStream(z->dc, &ob, &ib);
        if (ZSTD_isError(r)) {
            if (ZSTD_getErrorCode(r) == ZSTD_error_frameParameter_windowTooLarge) {
                if (err && errn)
                    snprintf(err, errn, "the zstd frame needs a window larger than %llu MiB (the limit here)",
                             (unsigned long long)1 << (z->window_log_max > 20 ? z->window_log_max - 20 : 0));
            } else {
                say(err, errn, "a damaged zstd stream", r);
            }
            return -1;
        }
        if (ob.pos > z->limit - z->out) { /* never more than the upload announced */
            if (err && errn)
                snprintf(err, errn, "the zstd stream decodes to more than the %llu bytes the upload announced",
                         (unsigned long long)z->limit);
            return -1;
        }
        if (ob.pos && write(user, z->buf, ob.pos)) {
            if (err && errn) snprintf(err, errn, "the decoded bytes could not be kept");
            return -1;
        }
        z->out += ob.pos;
        if (r == 0) z->done = 1;
        else if (ib.pos == ib.size && ob.pos < ob.size) break; /* all taken in, all given out: more input is needed */
    }
    return 0;
}

int nmzp_zdec_done(const nmzp_zdec *z) { return z && z->done; }

uint64_t nmzp_zdec_out(const nmzp_zdec *z) { return z ? z->out : 0; }

void nmzp_zdec_free(nmzp_zdec *z) {
    if (!z) return;
    ZSTD_freeDCtx(z->dc);
    free(z->buf);
    free(z);
}
