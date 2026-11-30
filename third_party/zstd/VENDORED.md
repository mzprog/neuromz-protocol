# Vendored: Zstandard (zstd) 1.5.7

The compression of uploads (PROTOCOL.md §8.1, P77, capability `upload-zstd`)
uses zstd's library, kept here so that building NeuroMZ needs no system
library. Only the parts that compress and decompress are kept; nothing here
is changed.

| | |
|---|---|
| Version | 1.5.7 (not 1.6.0, which was only days old) |
| Source | https://github.com/facebook/zstd/releases/download/v1.5.7/zstd-1.5.7.tar.gz |
| SHA-256 of the tarball | `eb33e51f49a15e023950cd7825ca74a4a2b43db8354825ac24fc1b7ee09e6fa3` (as published beside it, `zstd-1.5.7.tar.gz.sha256`) |
| License | BSD (`LICENSE`, the tarball's own); zstd is dual-licensed BSD or GPLv2, and NeuroMZ uses it under the BSD license |
| Vendored | 2026-11-30 |

How it is built (`CMakeLists.txt`, the `nmzp_zstd` target):

- `ZSTD_DISABLE_ASM`: `lib/decompress/huf_decompress_amd64.S` cannot be
  built by MSVC, so every platform runs the same C code, and the `.S` file
  is not kept.
- No `ZSTD_MULTITHREAD`: one thread, as the program and the server call it.
- Its own warning flags (none): the project's `-Werror` and `/W4 /WX`
  apply to NeuroMZ's code, never to vendored code.
- Only `src/zstd_wrap.c` includes `zstd.h`; the rest of NeuroMZ uses
  `nmzp_zenc_*` and `nmzp_zdec_*` from `nmzp.h`.

To update it: download the new release and its `.sha256`, check the hash,
replace `lib/` with the same parts (the list below), update this file and
the CHANGELOG, and run the whole check.

## Files kept (from the tarball's `lib/`, plus `LICENSE`)

- `lib/common/allocations.h`
- `lib/common/bits.h`
- `lib/common/bitstream.h`
- `lib/common/compiler.h`
- `lib/common/cpu.h`
- `lib/common/debug.c`
- `lib/common/debug.h`
- `lib/common/entropy_common.c`
- `lib/common/error_private.c`
- `lib/common/error_private.h`
- `lib/common/fse_decompress.c`
- `lib/common/fse.h`
- `lib/common/huf.h`
- `lib/common/mem.h`
- `lib/common/pool.c`
- `lib/common/pool.h`
- `lib/common/portability_macros.h`
- `lib/common/threading.c`
- `lib/common/threading.h`
- `lib/common/xxhash.c`
- `lib/common/xxhash.h`
- `lib/common/zstd_common.c`
- `lib/common/zstd_deps.h`
- `lib/common/zstd_internal.h`
- `lib/common/zstd_trace.h`
- `lib/compress/clevels.h`
- `lib/compress/fse_compress.c`
- `lib/compress/hist.c`
- `lib/compress/hist.h`
- `lib/compress/huf_compress.c`
- `lib/compress/zstd_compress.c`
- `lib/compress/zstd_compress_internal.h`
- `lib/compress/zstd_compress_literals.c`
- `lib/compress/zstd_compress_literals.h`
- `lib/compress/zstd_compress_sequences.c`
- `lib/compress/zstd_compress_sequences.h`
- `lib/compress/zstd_compress_superblock.c`
- `lib/compress/zstd_compress_superblock.h`
- `lib/compress/zstd_cwksp.h`
- `lib/compress/zstd_double_fast.c`
- `lib/compress/zstd_double_fast.h`
- `lib/compress/zstd_fast.c`
- `lib/compress/zstd_fast.h`
- `lib/compress/zstd_lazy.c`
- `lib/compress/zstd_lazy.h`
- `lib/compress/zstd_ldm.c`
- `lib/compress/zstd_ldm_geartab.h`
- `lib/compress/zstd_ldm.h`
- `lib/compress/zstdmt_compress.c`
- `lib/compress/zstdmt_compress.h`
- `lib/compress/zstd_opt.c`
- `lib/compress/zstd_opt.h`
- `lib/compress/zstd_preSplit.c`
- `lib/compress/zstd_preSplit.h`
- `lib/decompress/huf_decompress.c`
- `lib/decompress/zstd_ddict.c`
- `lib/decompress/zstd_ddict.h`
- `lib/decompress/zstd_decompress_block.c`
- `lib/decompress/zstd_decompress_block.h`
- `lib/decompress/zstd_decompress.c`
- `lib/decompress/zstd_decompress_internal.h`
- `lib/zstd_errors.h`
- `lib/zstd.h`
- `LICENSE`
