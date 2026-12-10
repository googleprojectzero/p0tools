# ZForge `DeflateIL` Fuzzer

Coverage-guided, intermediate-language fuzzer (`zforge-fuzz`) and standalone
CLI mutator (`zforge-mutator`) for DEFLATE (RFC 1951), zlib (RFC 1950), and
gzip (RFC 1952) decoders — the IL fuzzer accompanying the ZForge blog post and
**CVE-2026-28920** (past-`whave` sliding-window uninitialized memory disclosure
in `apple-zlib`; see `tests/il_bug_triggers.rs` and `generator::seed_templates`).

Inputs are lifted into a typed `DeflateIL` IR, mutated structurally across
envelopes, blocks, Huffman trees, code-length tables, and RLE programs, and
lowered back to wire bytes without panicking. Corpus and crash files are
persisted atomically as canonical wire bytes so they feed directly into C
harnesses and companion AFL++ instances; seed loaders also accept RON-serialized
`DeflateInput` files.

Requires **Rust 1.89+** (`libafl 0.15.4`). `zforge-fuzz` uses a Unix
shared-memory AFL++ persistent/deferred forkserver; MSan harness targets are
Linux-only.

## Architecture

```text
wire bytes ──► il::lift ──► DeflateIL (envelope, blocks, tokens, Huffman tables)
                                │
                                ├── generator (random IL + seed templates)
                                ├── mutators  (block, Huffman/CL, and envelope mutators)
                                │
                                ▼
                           il::lower ──► wire bytes ──► forkserver / harness
```

## Quickstart

```bash
cargo test
cargo build --release

# Score byte-exact round-trip over exported Python scenario seeds
# (exported via `python3 ../run_scenarios.py --export-dir /tmp/zforge_seeds`)
ZFORGE_SCENARIOS_DIR=/tmp/zforge_seeds \
  cargo test test_external_scenario_corpus_roundtrip -- --nocapture

# Build sanitizer / AFL++ harnesses (point APPLE_*_DIR to any zlib.h + libz.a)
make -C harness asan     APPLE_ASAN_DIR=/path/to/zlib-asan
make -C harness msan     APPLE_MSAN_DIR=/path/to/zlib-msan
make -C harness afl-asan APPLE_AFL_ASAN_DIR=/path/to/zlib-afl-asan
make -C harness afl-msan APPLE_AFL_MSAN_DIR=/path/to/zlib-afl-msan

# Run harness integration tests (expects patched apple-zlib or stock zlib)
cargo test --test il_bug_triggers -- --ignored --nocapture

# Fuzz loop & standalone external mutator (see --help for all flags)
./target/release/zforge-fuzz -x harness/build/afl-apple-smallbuf-msan -s /tmp/zforge_seeds
./target/release/zforge-mutator -i sample.bin -o mutated.bin
```

## Building Instrumented `libz.a`

The `harness/Makefile` targets link [`harness/harness_zlib.c`](harness/harness_zlib.c)
(4 KiB heap output chunks, exact-size heap input buffers, MSan output poisoning,
and both `wbits = 15 + 32` concatenated-gzip and `-15` raw passes) against a
pre-built static `libz.a` plus `zlib.h`.

### Stock `zlib` (AFL++ ASan example)

```bash
cd /path/to/zlib
CC=afl-clang-fast AFL_USE_ASAN=1 \
  CFLAGS="-O1 -g1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize=function -fno-sanitize-recover=address,undefined" \
  ./configure --static
make libz.a
```

### Apple `zlib` with `zopt_inffast.c` (AFL++ MSan on Linux)

```bash
# Point SRC at a checkout of apple-oss-distributions/zlib (e.g. ../zforge/harness/deps/src/apple-zlib@06673bf7cb40)
OUT=/tmp/apple-zlib-afl-msan
mkdir -p "$OUT"
cp "$SRC"/zlib/zlib.h "$OUT"/
cp "$SRC"/zlib/zconf.h "$OUT"/ 2>/dev/null || cp "$SRC"/zlib/zconf.in.h "$OUT"/zconf.h
CFLAGS="-O1 -g1 -fno-omit-frame-pointer -fsanitize-memory-track-origins=2 -Wno-deprecated-non-prototype \
  -DINFFAST_OPT -DZ_ALLOC_WRAPPER=0 -DZ_HAVE_UNISTD_H=1 -D__API_AVAILABLE(...)= \
  -mssse3 -include stdint.h -include unistd.h -I$OUT -I$SRC/zlib -I$SRC/AddOn \
  -include $SRC/zlib/zutil.h -include $SRC/AddOn/zopt_defs.h"
for c in "$SRC"/zlib/*.c; do
  case "$(basename "$c")" in example.c|minigzip.c|infcover.c|maketree.c|inffast.c|*test*) continue ;; esac
  AFL_USE_MSAN=1 afl-clang-fast $CFLAGS -c "$c" -o "$OUT/$(basename "$c" .c).o"
done
AFL_USE_MSAN=1 afl-clang-fast $CFLAGS -c "$SRC/AddOn/zopt_inffast.c" -o "$OUT/zopt_inffast.o"
ar rcs "$OUT/libz.a" "$OUT"/*.o

make -C harness afl-msan APPLE_AFL_MSAN_DIR="$OUT"
```

## License

Apache-2.0. See [LICENSE](LICENSE).
