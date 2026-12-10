# ZForge

A Python toolkit and Rust IL fuzzer for constructing and mutating DEFLATE, zlib, and gzip test streams (RFC 1951 / 1950 / 1952) with fine-grained control over every header field, Huffman table, code-length RLE sequence, and back-reference. Designed for security testing, fuzzing, and exercising edge-case code paths in **Mark Adler's zlib**, **Apple's zlib**, and **Chromium's zlib**.

ZForge follows an **invalid-but-constructible** policy: semantically illegal RFC values (bad `CINFO`, wrong `FCHECK`, oversubscribed trees, reserved `BTYPE=11`) never raise and integer overrides mask to wire bit widths; only unrepresentable wire values raise `ValueError`.

## Install

```bash
pip install -e ".[dev]"
```

## Quick start

```python
from zforge import (
    BackRef, GzipExtraSubfield, GzipHeader, Literal, ZBuilder,
    ZlibHeader, ZlibTrailer, constants,
)

# Custom zlib header and explicit blocks
data = (
    ZBuilder(fmt="zlib")
    .set_zlib_header(ZlibHeader(cinfo=constants.CINFO_4K, flevel=constants.FLEVEL_FASTEST))
    .add_stored_block(b"hello ", final=False)
    .add_fixed_block([Literal(ord("A")), BackRef(3, 1)], final=False)
    .add_dynamic_block([Literal(ord("!"))], final=True).build()
)

# Gzip with structured FEXTRA subfields
gz = (
    ZBuilder(fmt="gzip")
    .add_dynamic_block(list(b"hello ZForge!"), final=True)
    .set_gzip_header(
        GzipHeader(
            fname="sample.txt",
            extra=[GzipExtraSubfield(ord("Z"), ord("F"), b"meta")],
        )
    ).build()
)

# Deliberately malformed stream (illegal CINFO=15, reserved BTYPE=11, bad Adler-32)
bad = (
    ZBuilder(fmt="zlib")
    .set_zlib_header(ZlibHeader(cinfo=15))
    .add_reserved_block(final=True)
    .set_zlib_trailer(ZlibTrailer(adler32_override=0xDEADBEEF)).build()
)
```

## Scenarios

[zforge/scenarios/scenarios.py](zforge/scenarios/scenarios.py) contains 60 curated stream generators covering valid streams, worst-case Huffman tables, historical decoder bugs, malformed RFC invariants, and differential edge cases.

```bash
# List all scenarios (with harness and expected outcome)
python3 run_scenarios.py --list

# Run all scenarios that define a harness (requires compiled harnesses below; MSan is Linux-only)
python3 run_scenarios.py

# Dump a single scenario to stdout
python3 run_scenarios.py --scenario max_huffman_table --dump > /tmp/sample.zlib

# Export all 60 scenarios as fuzzer seeds
python3 run_scenarios.py --export-dir /tmp/zforge_seeds
```

## Decoder Harnesses

Minimal C11 decoder harnesses live under [zforge/harness/](zforge/harness/) and are fetched and compiled by [build.py](zforge/harness/build.py) (requires Clang and `git`; MSan targets are Linux-only; cached in `zforge/harness/deps/`, binaries written to `zforge/harness/build/`):

```bash
# Fetch and build pinned zlib, apple-zlib (patched + vulnerable), and chromium-zlib
python3 zforge/harness/build.py

# Or build a single decoder / offline from pre-cloned repos
python3 zforge/harness/build.py apple-zlib-100
python3 zforge/harness/build.py --src-dir /path/to/repos
```

Set `ZFORGE_HARNESS_DIR=/path/to/build` at runtime when running from an installed wheel (point it at `zforge/harness/build`, not `fuzzer/harness/build`).

| Binary | Library | Mode | Sanitizer |
|--------|---------|------|-----------|
| `harness-zlib-1.4.0.1-{asan,raw-asan}` | `madler/zlib` `1.4.0.1` | zlib+gzip / raw | ASan + UBSan |
| `harness-apple-zlib-100.120.1-{asan,raw-asan}` | Apple `zlib-100.120.1` (patched) + `zopt_inffast` | zlib+gzip / raw | ASan + UBSan |
| `harness-apple-zlib-100.120.1-{msan,raw-msan}` | Apple `zlib-100.120.1` (patched) + `zopt_inffast` | zlib+gzip / raw | MSan (Linux) |
| `harness-apple-zlib-100-{asan,raw-asan}` | Apple `zlib-100` (CVE-2026-28920) + `zopt_inffast` | zlib+gzip / raw | ASan + UBSan |
| `harness-apple-zlib-100-{msan,raw-msan}` | Apple `zlib-100` (CVE-2026-28920) + `zopt_inffast` | zlib+gzip / raw | MSan (Linux) |
| `harness-chromium-zlib-1.4-{asan,raw-asan}` | Chromium `zlib` `1.4` + `inffast_chunk` | zlib+gzip / raw | ASan + UBSan |

All binaries compile from [harness.c](zforge/harness/harness.c), reading stdin into a buffer and inflate in 4,096-byte chunks. 

## IL Fuzzer

[fuzzer/](fuzzer/) contains a Rust/LibAFL coverage-guided intermediate-language fuzzer (`zforge-fuzz`) and standalone CLI mutator (`zforge-mutator`). Inputs are lifted into a typed `DeflateIL` representation, mutated structurally across envelopes, blocks, Huffman trees, CL RLE sequences, and back-references, and lowered back to wire bytes without panicking.

```bash
cd fuzzer
cargo build --release
./target/release/zforge-fuzz -x harness/build/afl-apple-smallbuf-msan -s /tmp/zforge_seeds
```

See [fuzzer/README.md](fuzzer/README.md) for prerequisites, instrumented `libz.a` build recipes, and test commands.

## License

Apache-2.0. See [LICENSE](LICENSE).
