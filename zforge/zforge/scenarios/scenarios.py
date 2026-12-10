# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Curated 60-scenario DEFLATE, zlib, and gzip corpus.

Five sections:
  1. Valid Streams & Builder Showcase (17 valid scenarios)
  2. Huffman Table & Fast-Path Extremes (4 scenarios: stock ENOUGH, Apple OPT, PKZIP)
  3. Historical Decoder Bug Patterns (16 bug scenarios across zlib, apple-zlib, chromium-zlib)
  4. Malformed Streams & RFC Invariants (20 invalid scenarios)
  5. Differential Edge Cases (3 policy-dependent scenarios)

To add a scenario, decorate a ``() -> bytes`` function with ``@scenario(...)``
(always passing ``name=``, plus either ``harness=``/``expected=`` or
``export_only=True``; the first docstring line becomes the ``--list``
description) and update ``zforge/tests/data/scenario_sha256.json``.
"""

from __future__ import annotations

from zforge import (
    BackRef,
    Bits,
    CLToken,
    GzipExtraSubfield,
    GzipHeader,
    GzipTrailer,
    Symbol,
    Token,
    ZBuilder,
    ZlibHeader,
    ZlibTrailer,
    bits_from_histogram,
    cl_literal,
    cl_repeat_prev,
    cl_repeat_zero_long,
    cl_repeat_zero_short,
    constants,
)
from zforge.scenarios import scenario


def _pattern_bytes(length: int, mult: int = 37, add: int = 13) -> bytes:
    """Return a deterministic byte pattern ``(i * mult + add) & 0xFF``."""
    return bytes(((i * mult + add) & 0xFF) for i in range(length))


def _sparse_lens(size: int, entries: dict[int, int]) -> list[int]:
    """Expand ``{symbol: bit_length}`` into a zero-padded code-length list of length ``size``."""
    lengths = [0] * size
    for symbol, bit_length in entries.items():
        lengths[symbol] = bit_length
    return lengths


def _repeat_tokens(seed: bytes, total: int) -> list[Token]:
    """Emit ``total`` bytes compactly by writing ``seed`` then repeating via ``BackRef``."""
    if total <= len(seed):
        return list(seed[:total])
    dist = len(seed)
    tokens: list[Token] = list(seed)
    remaining = total - dist
    while remaining >= constants.DEFLATE_MAX_LENGTH:
        tokens.append(BackRef(constants.DEFLATE_MAX_LENGTH, dist))
        remaining -= constants.DEFLATE_MAX_LENGTH
    if remaining >= constants.DEFLATE_MIN_LENGTH:
        tokens.append(BackRef(remaining, dist))
    else:
        tokens.extend(seed[idx % dist] for idx in range(remaining))
    return tokens


# ==============================================================================
# 1. Valid Streams & Builder Showcase
# ==============================================================================


@scenario(
    name="minimal_zlib",
    harness="harness-zlib-1.4.0.1-asan",
    expected="ok",
)
def minimal_zlib() -> bytes:
    """Smallest valid zlib stream (single literal byte in a fixed-Huffman block)."""
    return (
        ZBuilder(fmt="zlib")
        .add_fixed_block([ord("A")], final=True).build()
    )


@scenario(
    name="minimal_gzip",
    harness="harness-zlib-1.4.0.1-asan",
    expected="ok",
)
def minimal_gzip() -> bytes:
    """Smallest valid RFC 1952 gzip member (single literal byte in a fixed block)."""
    return (
        ZBuilder(fmt="gzip")
        .add_fixed_block([ord("A")], final=True).build()
    )


@scenario(
    name="window_size_zero",
    harness="harness-zlib-1.4.0.1-asan",
    expected="ok",
)
def window_size_zero() -> bytes:
    """Minimum sliding-window header (CINFO=0, 256 B) with all back-references in range."""
    # Emits b"ABCD1234" * 24 + b"WXYZ" * 16 (256 B) with distances 8 and 4 <= 256.
    tokens: list[Token] = [
        *b"ABCD1234",
        BackRef(184, 8),
        *b"WXYZ",
        BackRef(60, 4),
    ]
    return (
        ZBuilder()
        .set_zlib_header(ZlibHeader(cinfo=0))
        .add_fixed_block(tokens, final=True).build()
    )


@scenario(
    name="max_stored_block",
    harness="harness-zlib-1.4.0.1-asan",
    expected="ok",
)
def max_stored_block() -> bytes:
    """Maximum single uncompressed stored block (LEN=65535, NLEN=0x0000)."""
    return (
        ZBuilder()
        .add_stored_block(b"\x00" * constants.STORED_MAX_LEN, final=True).build()
    )


@scenario(
    name="multi_stored_blocks",
    harness="harness-zlib-1.4.0.1-asan",
    expected="ok",
)
def multi_stored_blocks() -> bytes:
    """Sixteen consecutive 1-byte stored blocks exercising block-boundary transitions."""
    builder = ZBuilder()
    for offset in range(16):
        builder.add_stored_block(bytes([ord("A") + offset]), final=(offset == 15))
    return builder.build()


@scenario(
    name="fixed_huffman_all_bytes",
    harness="harness-zlib-1.4.0.1-asan",
    expected="ok",
)
def fixed_huffman_all_bytes() -> bytes:
    """Fixed-Huffman stream exercising every literal byte value (0x00..0xFF)."""
    all_bytes = bytes(range(constants.DEFLATE_MAX_LITERAL + 1))
    return ZBuilder(all_bytes).build()


@scenario(
    name="fixed_all_length_and_dist_codes",
    harness="harness-zlib-1.4.0.1-asan",
    expected="ok",
)
def fixed_all_length_and_dist_codes() -> bytes:
    """Every valid RFC 1951 length code (257..285) and distance code (0..29).

    Seeds a 32 KiB stored block first so every distance up to 32,768 is valid.
    """
    history = _pattern_bytes(constants.WINDOW_SIZE_32K, mult=43, add=7)
    tokens: list[Token] = [
        BackRef(length=base_len, distance=constants.DISTANCE_TABLE[idx][0])
        for idx, (base_len, _, _) in enumerate(constants.LENGTH_TABLE)
    ]
    tokens.append(BackRef(constants.DEFLATE_MAX_LENGTH, constants.DEFLATE_MAX_DISTANCE))
    return (
        ZBuilder()
        .add_stored_block(history)
        .add_fixed_block(tokens, final=True).build()
    )


@scenario(
    name="fixed_overlap_rle",
    harness="harness-zlib-1.4.0.1-asan",
    expected="ok",
)
def fixed_overlap_rle() -> bytes:
    """Overlapping LZ77 RLE back-references where match length exceeds distance."""
    cases = ((b"A", 10), (b"BC", 12), (b"XYZ", 15), (b"12345", 20))
    tokens: list[Token] = []
    for seed, match_len in cases:
        tokens.extend(seed)
        tokens.append(BackRef(match_len, len(seed)))
    return (
        ZBuilder()
        .add_fixed_block(tokens, final=True).build()
    )


@scenario(
    name="auto_mixed_compression",
    harness="harness-zlib-1.4.0.1-asan",
    expected="ok",
)
def auto_mixed_compression() -> bytes:
    """Mixed dynamic-Huffman and stored blocks over repetitive plus high-entropy data."""
    repetitive = b"ZForge auto compression! " * 80
    noise = _pattern_bytes(512, mult=73, add=19)
    return (
        ZBuilder()
        .add_dynamic_block(list(repetitive))
        .add_stored_block(noise, final=True).build()
    )


@scenario(
    name="dynamic_rle_cross_boundary",
    harness="harness-zlib-1.4.0.1-asan",
    expected="ok",
)
def dynamic_rle_cross_boundary() -> bytes:
    """Code-length repeat (symbol 16) spanning across the lit/len to distance boundary.

    RFC 1951 §3.2.7 allows a single repeat operator to cross from lit/len into
    dist lengths; decoders reading the two tables separately reject this stream.
    """
    lit_lengths = _sparse_lens(
        constants.DEFLATE_FIRST_LENGTH_CODE + 1,
        {
            0: 2,
            1: 2,
            constants.DEFLATE_END_OF_BLOCK: 2,
            constants.DEFLATE_FIRST_LENGTH_CODE: 2,
        },
    )
    cl_tokens = [
        cl_literal(2),
        cl_literal(2),
        cl_repeat_zero_long(138),  # 138 + 116 = 254 zeros covering symbols 2..255
        cl_repeat_zero_long(116),
        cl_literal(2),
        cl_repeat_prev(5),         # spans lit[257] and dist[0..3]
    ]
    tokens: list[Token] = [0, 1, 0, 1, BackRef(3, 4), BackRef(3, 2)]
    return (
        ZBuilder()
        .add_dynamic_block(
            tokens,
            lit_lengths=lit_lengths,
            dist_lengths=[2, 2, 2, 2],
            cl_tokens=cl_tokens,
            final=True,
        ).build()
    )


@scenario(
    name="dynamic_zero_dist_tree",
    harness="harness-zlib-1.4.0.1-asan",
    expected="ok",
)
def dynamic_zero_dist_tree() -> bytes:
    """Dynamic block with a literal-only empty distance tree (RFC 1951 §3.2.7)."""
    tokens = list(b"LITERALS ONLY NO BACKREFS")
    return (
        ZBuilder()
        .add_dynamic_block(tokens, dist_lengths=[0], final=True).build()
    )


@scenario(
    name="dynamic_single_dist_tree",
    harness="harness-zlib-1.4.0.1-asan",
    expected="ok",
)
def dynamic_single_dist_tree() -> bytes:
    """Dynamic block with an RFC-legal incomplete 1-symbol distance tree."""
    tokens: list[Token] = [ord("Z"), BackRef(15, 1), ord("!"), BackRef(8, 1)]
    return (
        ZBuilder()
        .add_dynamic_block(tokens, dist_lengths=[1], final=True).build()
    )


@scenario(
    name="mixed_multiblock_chain",
    harness="harness-zlib-1.4.0.1-asan",
    expected="ok",
)
def mixed_multiblock_chain() -> bytes:
    """Five-block chain (stored -> fixed -> dynamic -> stored -> dynamic) with cross-block refs."""
    header = b"HEADER:"
    tail = b"TAIL"
    return (
        ZBuilder()
        .add_stored_block(header)
        .add_fixed_block([BackRef(len(header), len(header)), ord("|")])
        .add_dynamic_block([BackRef(len(header) + 1, len(header) + 1), ord("!")])
        .add_stored_block(tail)
        .add_dynamic_block([BackRef(len(tail), len(tail))], final=True).build()
    )


@scenario(
    name="nonzero_alignment_pad_bits",
    harness="harness-zlib-1.4.0.1-asan",
    expected="ok",
)
def nonzero_alignment_pad_bits() -> bytes:
    """Non-zero ignored alignment pad bits before a stored block and at stream end."""
    return (
        ZBuilder()
        .add_stored_block(b"pad-before", pad_value=0b11111)
        .add_fixed_block(list(b"pad-after"), final=True)
        .set_trailing_pad_value(0xFF).build()
    )


@scenario(
    name="gzip_all_header_fields",
    harness="harness-zlib-1.4.0.1-asan",
    expected="ok",
)
def gzip_all_header_fields() -> bytes:
    """Gzip member exercising FTEXT, MTIME, XFL, OS, FEXTRA subfields, FNAME, FCOMMENT, FHCRC."""
    subfields = [
        GzipExtraSubfield(ord("Z"), ord("F"), b"extra1"),
        GzipExtraSubfield(ord("A"), ord("P"), b"\x01\x02\x03\x04"),
    ]
    header = GzipHeader(
        ftext=True,
        mtime=1_700_000_000,  # 2023-11-14T22:13:20Z
        xfl=constants.GZIP_XFL_MAX_COMPRESSION,
        os=constants.GZIP_OS_UNIX,
        extra=subfields,
        fname="zforge_test.txt",
        fcomment="ZForge RFC 1952 full header test",
        fhcrc=True,
    )
    payload = b"All RFC 1952 optional header fields exercised!\n" * 4
    return (
        ZBuilder(fmt="gzip")
        .add_dynamic_block(list(payload), final=True)
        .set_gzip_header(header).build()
    )


@scenario(
    name="gzip_multimember",
    harness="harness-zlib-1.4.0.1-asan",
    expected="ok",
)
def gzip_multimember() -> bytes:
    """Concatenated 3-member gzip stream combining stored, fixed, and dynamic members."""
    m1 = (
        ZBuilder(fmt="gzip")
        .add_stored_block(b"Member-1-Stored|", final=True)
        .set_gzip_header(GzipHeader(fname="m1")).build()
    )
    m2 = (
        ZBuilder(fmt="gzip")
        .add_fixed_block(list(b"Member-2-Fixed|" * 3), final=True)
        .set_gzip_header(GzipHeader(fname="m2")).build()
    )
    m3 = (
        ZBuilder(fmt="gzip")
        .add_dynamic_block(list(b"Member-3-Dynamic|" * 4), final=True)
        .set_gzip_header(GzipHeader(fname="m3")).build()
    )
    return m1 + m2 + m3


@scenario(
    name="raw_deflate_multiblock",
    harness="harness-zlib-1.4.0.1-raw-asan",
    expected="ok",
)
def raw_deflate_multiblock() -> bytes:
    """Unframed multi-block raw DEFLATE chain combining stored, fixed, and dynamic blocks."""
    seed = b"raw-fixed|"
    return (
        ZBuilder(fmt="raw")
        .add_stored_block(b"raw-stored|")
        .add_fixed_block([*seed, BackRef(len(seed), len(seed))])
        .add_dynamic_block(list(b"raw-dynamic"), final=True).build()
    )


# ==============================================================================
# 2. Huffman Table & Fast-Path Extremes
# ==============================================================================


@scenario(
    name="max_huffman_table",
    harness="harness-zlib-1.4.0.1-asan",
    expected="ok",
)
def max_huffman_table() -> bytes:
    """Worst-case canonical Huffman tables reaching stock zlib's ENOUGH=1444 ceiling.

    Combines 852 lit/len (root=9) and 592 dist (root=6) table entries (CVE-2005-1849
    overflowed zlib 1.2.2's ENOUGH=1440 by 4 structs) and decodes a 15-bit sym 285.
    """
    # Derived with zlib's examples/enough.c (Kraft sum = 1, max 15 bits):
    #   ./enough 286 9 15 -> 852 lit/len entries
    #   ./enough 30 6 15  -> 592 dist entries
    lit_lengths = bits_from_histogram((0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 229, 49, 1, 1, 2))
    dist_lengths = bits_from_histogram((0, 1, 1, 1, 1, 0, 0, 1, 9, 9, 1, 1, 1, 1, 1, 2))
    tokens: list[Token] = [
        0, 1, 2, ord("A"), 0x7F, BackRef(3, 1), BackRef(4, 2), BackRef(258, 1),
    ]
    return (
        ZBuilder()
        .add_dynamic_block(
            tokens,
            lit_lengths=lit_lengths,
            dist_lengths=dist_lengths,
            final=True,
        ).build()
    )


@scenario(
    name="max_huffman_table_opt",
    harness="harness-apple-zlib-100.120.1-asan",
    expected="ok",
)
def max_huffman_table_opt() -> bytes:
    """Worst-case root-10/7 histograms forcing Apple INFFAST_OPT table fallback.

    Needs 1,332 + 400 = 1,732 slots at root 10/7 (> ENOUGH=1444), forcing
    apple-zlib to fall back to standard root 9/6 tables.
    """
    # Derived with zlib's examples/enough.c (Apple INFFAST_OPT root=10/7):
    #   ./enough 286 10 15 -> 1,332 lit/len entries
    #   ./enough 30 7 15   -> 400 dist entries
    lit_lengths = bits_from_histogram((0, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 229, 49, 1, 2))
    dist_lengths = bits_from_histogram((0, 1, 1, 1, 1, 1, 0, 0, 1, 9, 9, 1, 1, 1, 1, 2))
    tokens: list[Token] = [0, ord("A"), ord("B"), BackRef(3, 2), BackRef(5, 1)]
    return (
        ZBuilder()
        .add_dynamic_block(
            tokens,
            lit_lengths=lit_lengths,
            dist_lengths=dist_lengths,
            final=True,
        ).build()
    )


@scenario(
    name="two_level_pullbyte_then_fast",
    harness="harness-zlib-1.4.0.1-raw-asan",
    expected="ok",
)
def two_level_pullbyte_then_fast() -> bytes:
    """11-bit literal codes forcing 2-level root-9 table lookup before inflate_fast.

    Triggering the slow-to-fast handoff requires a 2-phase input feed (1 byte at
    a time so have < 6, then the bulk remainder).
    """
    # ./enough 286 9 15 -> 852 lit/len entries (229 codes at 11 bits > root=9).
    lit_lengths = bits_from_histogram((0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 229, 49, 1, 1, 2))
    tokens: list[Token] = [ord("A")] * 100
    return (
        ZBuilder(fmt="raw")
        .add_dynamic_block(
            tokens,
            lit_lengths=lit_lengths,
            dist_lengths=[1],
            final=True,
        ).build()
    )


@scenario(
    name="pkzip_max_huffman_table",
    export_only=True,
)
def pkzip_max_huffman_table() -> bytes:
    """Over-limit 288/32-symbol trees (854 + 594 slots) for PKZIP_BUG_WORKAROUND.

    Default zlib rejects HLIT/HDIST=31; under -DPKZIP_BUG_WORKAROUND, zlib prior
    to commit 63a623c hit the runtime ENOUGH_LENS guard (854 > 852) and returned
    Z_DATA_ERROR instead of decoding cleanly.
    """
    # Derived with zlib's examples/enough.c (PKZIP_BUG_WORKAROUND allows 288/32 symbols):
    #   ./enough 288 9 15 -> 854 lit/len entries
    #   ./enough 32 6 15  -> 594 dist entries
    lit_lengths = bits_from_histogram((0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 231, 49, 1, 0, 3, 2))
    dist_lengths = bits_from_histogram((0, 1, 1, 1, 0, 0, 0, 11, 9, 1, 1, 1, 1, 0, 3, 2))
    tokens: list[Token] = [ord("A"), BackRef(3, 1)]
    return (
        ZBuilder(fmt="raw")
        .add_dynamic_block(
            tokens,
            lit_lengths=lit_lengths,
            dist_lengths=dist_lengths,
            hlit_override=31,   # 288 literal/length symbols (> RFC 1951 max of 286)
            hdist_override=31,  # 32 distance symbols (> RFC 1951 max of 30)
            final=True,
        ).build()
    )


# ==============================================================================
# 3. Historical Decoder Bug Patterns
# ==============================================================================


@scenario(
    name="distance_past_whave",
    harness="harness-apple-zlib-100-msan",
    expected="msan",
)
def distance_past_whave() -> bytes:
    """Back-reference reaching past initialized sliding-window history (zlib framing).

    Triggers apple-zlib's zopt_inffast.c missing whave check (CVE-2026-28920):
    block 1 emits 5,000 B so a 4 KiB output buffer triggers updatewindow() with
    whave=4096, block 2 references distance 10,000 (> 5,001), and the trailing
    30 B stored block provides INFLATE_MIN_INPUT slack to enter zopt_inffast.
    """
    return (
        ZBuilder()
        .add_stored_block(b"A" * 5000)
        .add_fixed_block([ord("B"), BackRef(3, 10_000)])
        .add_stored_block(b"A" * 30, final=True).build()
    )


@scenario(
    name="distance_past_whave_raw",
    harness="harness-apple-zlib-100-raw-msan",
    expected="msan",
)
def distance_past_whave_raw() -> bytes:
    """Back-reference reaching past initialized sliding-window history (raw DEFLATE).

    Raw-DEFLATE variant of distance_past_whave (CVE-2026-28920) with a trailing
    30 B stored block providing lookahead slack so zopt_inffast stays in its
    fast loop and copies uninitialized window memory.
    """
    return (
        ZBuilder(fmt="raw")
        .add_stored_block(b"A" * 5000)
        .add_fixed_block([ord("B"), BackRef(3, 10_000)])
        .add_stored_block(b"A" * 30, final=True).build()
    )


@scenario(
    name="apple_zopt_simd_uninit_window",
    harness="harness-apple-zlib-100-raw-msan",
    expected="msan",
)
def apple_zopt_simd_uninit_window() -> bytes:
    """Compact 4 KiB window fill followed by a wide SIMD match past whave.

    Triggers apple-zlib zopt_inffast.c wide SIMD window copy (CVE-2026-28920)
    on a 4,096 B output chunk (whave=4096), leaking uninitialized heap bytes.
    """
    probe: list[Token] = [*[ord("X")] * 16, BackRef(258, 5000), *[ord("Y")] * 64]
    return (
        ZBuilder(fmt="raw")
        .add_fixed_block(_repeat_tokens(b"A", 4096))  # fills 4 KiB output chunk -> whave=4096
        .add_fixed_block(probe, final=True).build()
    )


@scenario(
    name="apple_zopt_edge_wrap_uninit_window",
    harness="harness-apple-zlib-100-raw-msan",
    expected="msan",
)
def apple_zopt_edge_wrap_uninit_window() -> bytes:
    """Window-wrap match probing match_copy_edge_cases() past whave.

    Triggers apple-zlib zopt_inffast.c edge-wrap copy (CVE-2026-28920) after a
    4,096 B first chunk, leaking uninitialized window memory under MSan.
    """
    probe: list[Token] = [ord("X"), BackRef(200, 4200), *[ord("Z")] * 64]
    return (
        ZBuilder(fmt="raw")
        .add_fixed_block(_repeat_tokens(b"B", 4096))  # fills 4 KiB output chunk -> whave=4096
        .add_fixed_block(probe, final=True).build()
    )


@scenario(
    name="apple_zopt_simd_copy_overshoot",
    export_only=True,
)
def apple_zopt_simd_copy_overshoot() -> bytes:
    """Short non-overlapping match probing wide 64 B SIMD destination overshoot.

    Targets apple-zlib zopt_inffast.c wide store path; reproducing the overshoot
    requires a tight heap output buffer (< 23 + 64 B) under ASan/GuardMalloc.
    """
    tokens: list[Token] = [ord("A") + (i % 16) for i in range(20)]
    tokens.append(BackRef(3, 20))
    builder = (
        ZBuilder(fmt="raw")
        .add_fixed_block(tokens, final=False)
    )
    for i in range(8):  # empty stored blocks keep zopt_inffast in its fast loop
        builder.add_stored_block(b"", final=(i == 7))
    return builder.build()


@scenario(
    name="apple_zopt_overlap_simd_overshoot",
    export_only=True,
)
def apple_zopt_overlap_simd_overshoot() -> bytes:
    """Short overlapping match probing 48 B SIMD overlap destination overshoot.

    Targets apple-zlib zopt_inffast.c overlapping SIMD copy; reproducing requires
    a tight heap output buffer (< 30 + 48 B) under ASan/GuardMalloc.
    """
    tokens: list[Token] = [ord("A") + (i % 16) for i in range(20)]
    tokens.append(BackRef(10, 3))
    builder = (
        ZBuilder(fmt="raw")
        .add_fixed_block(tokens, final=False)
    )
    for i in range(8):  # empty stored blocks keep zopt_inffast in its fast loop
        builder.add_stored_block(b"", final=(i == 7))
    return builder.build()


@scenario(
    name="apple_zopt_window_copy_overshoot",
    export_only=True,
)
def apple_zopt_window_copy_overshoot() -> bytes:
    """Cross-window short match probing SIMD window-copy destination overshoot.

    Populates a 4,096 B window, then issues a 5 B window match with fast-loop
    padding; requires a 4,096 B first chunk + tight second buffer (< 6 + 64 B).
    """
    tile = bytes(ord("A") + (i % 26) for i in range(64))
    builder = (
        ZBuilder(fmt="raw")
        .add_fixed_block(_repeat_tokens(tile, 4096))  # fills 4 KiB window (whave=4096)
        .add_fixed_block([ord("!"), BackRef(5, 200)])
    )
    for i in range(8):  # empty stored blocks keep zopt_inffast in its fast loop
        builder.add_stored_block(b"", final=(i == 7))
    return builder.build()


@scenario(
    name="apple_zopt_src_buffer_underflow",
    export_only=True,
)
def apple_zopt_src_buffer_underflow() -> bytes:
    """1-bit dynamic end-of-block targeting src_buffer rewind past src_begin.

    Requires a 2-phase input feed with a fresh heap buffer starting at the EOB
    byte to observe apple-zlib zopt_inffast.c rewinding past src_begin.
    """
    lit_lengths = _sparse_lens(
        constants.DEFLATE_MIN_LITLEN_SYMS,
        {0: 1, constants.DEFLATE_END_OF_BLOCK: 1},
    )
    return (
        ZBuilder(fmt="raw")
        .add_dynamic_block(
            tokens=[],  # empty block: emits only the 1-bit EOB code
            lit_lengths=lit_lengths,
            dist_lengths=[0],
        )
        .add_stored_block(b"B" * 40, final=True).build()
    )


@scenario(
    name="chromium_inffast_chunk_overlap",
    harness="harness-chromium-zlib-1.4-asan",
    expected="ok",
)
def chromium_inffast_chunk_overlap() -> bytes:
    """Cross-window overlapping matches near 4/8 KiB chunk boundaries.

    Targets Chromium zlib chunkcopy_safe() overlap aliasing; the middle filler
    uses period 29 (coprime to distances 3, 5, 6, 9) so aliasing stays visible.
    """
    prefix = _pattern_bytes(4096, mult=19, add=5)
    middle = _repeat_tokens(_pattern_bytes(29, mult=31, add=3), 3060)
    tokens: list[Token] = [
        BackRef(258, 5),
        BackRef(258, 7),
        BackRef(258, 11),
        *middle,
        BackRef(258, 3),
        BackRef(258, 6),
        BackRef(258, 9),
        BackRef(128, 5),
    ]
    return (
        ZBuilder()
        .add_stored_block(prefix)
        .add_fixed_block(tokens, final=True).build()
    )


@scenario(
    name="chromium_inflatecopy_simd_window_edge",
    export_only=True,
)
def chromium_inflatecopy_simd_window_edge() -> bytes:
    """Full 32 KiB window with near-end back-references (SIMD padding edge).

    Targets Chromium zlib inflateCopy() missing SIMD trailer padding; triggering
    requires calling inflateCopy() mid-stream right after the 32 KiB stored block.
    """
    window = _pattern_bytes(constants.WINDOW_SIZE_32K, mult=41, add=17)
    tokens: list[Token] = [BackRef(5, 5), BackRef(11, 16), BackRef(258, 12), *[ord("X")] * 64]
    return (
        ZBuilder()
        .add_stored_block(window)
        .add_fixed_block(tokens, final=True).build()
    )


@scenario(
    name="gzip_fextra_chunked_overflow",
    export_only=True,
)
def gzip_fextra_chunked_overflow() -> bytes:
    """Gzip stream with 200-byte FEXTRA subfield (CVE-2022-37434 pattern).

    Reproducing the heap overflow requires calling inflateGetHeader() with
    extra_max < 200 and chunking input inside FEXTRA.
    """
    subfield = GzipExtraSubfield(ord("Z"), ord("F"), b"X" * 196)
    return (
        ZBuilder(b"gzip FEXTRA chunked header probe", fmt="gzip")
        .set_gzip_header(GzipHeader(extra=[subfield])).build()
    )


@scenario(
    name="dynamic_rle_stack_oob",
    export_only=True,
)
def dynamic_rle_stack_oob() -> bytes:
    """Code-length RLE tokens overflowing declared HLIT+HDIST=303 (CVE-2004-0797).

    In zlib 1.2.0-1.2.1, CODELENS RLE overflow exited the inner loop without
    checking mode == BAD and fell through into inflate_table() on uninit lens[].
    """
    cl_lengths = _sparse_lens(
        constants.DEFLATE_MAX_CL_SYMS,
        {1: 3, 4: 3, 10: 3, 13: 3, 17: 2, 18: 2},
    )
    # Expands to 300 entries before the final 70-zero repeat, overflowing 303 to 370.
    cl_tokens: list[CLToken] = [
        cl_repeat_zero_short(3),
        *(cl_repeat_zero_long(12),) * 4,
        cl_repeat_zero_short(5),
        cl_repeat_zero_short(3),
        cl_literal(10),
        cl_repeat_zero_short(3),
        *(cl_repeat_zero_long(12),) * 3,
        cl_repeat_zero_long(130),
        cl_repeat_zero_long(70),
        cl_literal(13),
        cl_repeat_zero_long(70),
    ]
    return (
        ZBuilder(fmt="gzip")
        .add_dynamic_block(
            tokens=(),  # no encoded symbols; body_bits below supplies raw bits
            lit_lengths=[0] * 286,
            dist_lengths=[0] * 17,
            cl_lengths=cl_lengths,
            cl_tokens=cl_tokens,
            hlit_override=29,   # 286 lit/len symbols
            hdist_override=16,  # 17 dist symbols (total 303)
            hclen_override=14,  # 18 code-length symbols
            body_bits=Bits(0, 32),
            final=True,
        ).build()
    )


@scenario(
    name="single_len11_dist_code",
    export_only=True,
)
def single_len11_dist_code() -> bytes:
    """Incomplete single length-11 distance code (legacy inftrees OOB write).

    Supplies a valid complete lit/len tree so decoders reach inflate_table(DISTS).
    """
    lit_lengths = _sparse_lens(
        constants.DEFLATE_MIN_LITLEN_SYMS,
        {ord("A"): 1, constants.DEFLATE_END_OF_BLOCK: 1},
    )
    dist_lengths = _sparse_lens(17, {0: 11})
    return (
        ZBuilder(fmt="gzip")
        .add_dynamic_block(
            tokens=(),  # no encoded symbols; body_bits below supplies raw bits
            lit_lengths=lit_lengths,
            dist_lengths=dist_lengths,
            trim_trailing_zeros=False,
            body_bits=Bits(0, 32),
            final=True,
        ).build()
    )


@scenario(
    name="dynamic_many_huft_double_free",
    export_only=True,
)
def dynamic_many_huft_double_free() -> bytes:
    """Incomplete dynamic tree shaped to exhaust zlib 1.1.3's 1,440-entry huft pool.

    Targets CVE-2002-0059 (infblock.c double-free on Z_MEM_ERROR); modern
    decoders reject early due to missing EOB / incomplete table.
    """
    return (
        ZBuilder()
        .add_dynamic_block(
            tokens=(),  # no encoded symbols; body_bits below supplies raw bits
            lit_lengths=[0] * 281 + [1, 13, 13, 13, 13],
            dist_lengths=[0] * 15 + [1, 1],
            body_bits=Bits(0, 32),
            final=True,
        ).build()
    )


@scenario(
    name="incomplete_tree_huft_build_uninit",
    export_only=True,
)
def incomplete_tree_huft_build_uninit() -> bytes:
    """Untrimmed incomplete distance tree targeting zlib 1.0.4 huft_build() stack read."""
    lit_lengths = _sparse_lens(
        constants.DEFLATE_MIN_LITLEN_SYMS,
        {ord("A"): 1, constants.DEFLATE_END_OF_BLOCK: 1},
    )
    return (
        ZBuilder()
        .add_dynamic_block(
            tokens=(),  # no encoded symbols; body_bits below supplies raw bits
            lit_lengths=lit_lengths,
            dist_lengths=[2] + [0] * 29,
            trim_trailing_zeros=False,
            body_bits=Bits(0, 32),
            final=True,
        ).build()
    )


@scenario(
    name="small_window_distance_underflow",
    export_only=True,
)
def small_window_distance_underflow() -> bytes:
    """CINFO=0 (256 B window) paired with a max-distance (32,768) back-reference."""
    tokens: list[Token] = [ord("A"), BackRef(16, constants.DEFLATE_MAX_DISTANCE), *[ord("B")] * 32]
    return (
        ZBuilder()
        .set_zlib_header(ZlibHeader(cinfo=0))
        .add_fixed_block(tokens, final=True).build()
    )


# ==============================================================================
# 4. Malformed Streams & RFC Invariants
# ==============================================================================


@scenario(
    name="reserved_btype_11",
    harness="harness-zlib-1.4.0.1-asan",
    expected="reject",
)
def reserved_btype_11() -> bytes:
    """Reserved DEFLATE block type (BTYPE=11) inside a valid zlib container."""
    return (
        ZBuilder()
        .add_reserved_block(final=True).build()
    )


@scenario(
    name="stored_nlen_mismatch",
    harness="harness-zlib-1.4.0.1-asan",
    expected="reject",
)
def stored_nlen_mismatch() -> bytes:
    """Stored block whose NLEN disagrees with ~LEN by one bit."""
    data = b"hello world"
    bad_nlen = (len(data) ^ 0xFFFF) ^ 1
    return (
        ZBuilder()
        .add_stored_block(data, final=True, nlen_override=bad_nlen).build()
    )


@scenario(
    name="stored_truncated_payload",
    harness="harness-zlib-1.4.0.1-asan",
    expected="reject",
)
def stored_truncated_payload() -> bytes:
    """Stored block declaring LEN=200 with only 10 payload bytes."""
    declared_len = 200
    return (
        ZBuilder()
        .add_stored_block(
            b"0123456789",
            final=True,
            len_override=declared_len,
            nlen_override=declared_len ^ 0xFFFF,
        ).build()
    )


@scenario(
    name="fixed_illegal_litlen_286",
    harness="harness-zlib-1.4.0.1-asan",
    expected="reject",
)
def fixed_illegal_litlen_286() -> bytes:
    """Fixed-Huffman block emitting reserved literal/length symbol 286."""
    return (
        ZBuilder()
        .add_fixed_block([ord("A"), Symbol(286)], final=True).build()
    )


@scenario(
    name="fixed_illegal_dist_30",
    harness="harness-zlib-1.4.0.1-asan",
    expected="reject",
)
def fixed_illegal_dist_30() -> bytes:
    """Fixed-Huffman block emitting reserved distance code 30."""
    bad_ref = Symbol(constants.DEFLATE_FIRST_LENGTH_CODE, dist_code=30)
    return (
        ZBuilder()
        .add_fixed_block([ord("A"), bad_ref], final=True).build()
    )


@scenario(
    name="dynamic_oversubscribed_litlen",
    harness="harness-zlib-1.4.0.1-asan",
    expected="reject",
)
def dynamic_oversubscribed_litlen() -> bytes:
    """Dynamic block with an oversubscribed lit/len Huffman tree (Kraft sum = 3/2)."""
    lit_lengths = _sparse_lens(
        constants.DEFLATE_MIN_LITLEN_SYMS,
        {0: 1, 1: 1, constants.DEFLATE_END_OF_BLOCK: 1},
    )
    return (
        ZBuilder()
        .add_dynamic_block(
            tokens=(),  # no encoded symbols; body_bits below supplies raw bits
            lit_lengths=lit_lengths,
            dist_lengths=[0],
            body_bits=Bits(0, 8),
            final=True,
        ).build()
    )


@scenario(
    name="dynamic_undersubscribed_litlen",
    harness="harness-zlib-1.4.0.1-asan",
    expected="reject",
)
def dynamic_undersubscribed_litlen() -> bytes:
    """Dynamic block with an incomplete lit/len Huffman tree (Kraft sum = 1/2)."""
    lit_lengths = _sparse_lens(
        constants.DEFLATE_MIN_LITLEN_SYMS,
        {ord("A"): 2, constants.DEFLATE_END_OF_BLOCK: 2},
    )
    return (
        ZBuilder()
        .add_dynamic_block(
            [ord("A")],
            lit_lengths=lit_lengths,
            dist_lengths=[0],
            final=True,
        ).build()
    )


@scenario(
    name="dynamic_missing_eob",
    harness="harness-zlib-1.4.0.1-raw-asan",
    expected="reject",
)
def dynamic_missing_eob() -> bytes:
    """Complete dynamic lit/len tree omitting end-of-block symbol 256."""
    lit_lengths = _sparse_lens(constants.DEFLATE_MIN_LITLEN_SYMS, {ord("A"): 1, ord("B"): 1})
    return (
        ZBuilder(fmt="raw")
        .add_dynamic_block(
            tokens=(),  # no encoded symbols; body_bits below supplies raw bits
            lit_lengths=lit_lengths,
            dist_lengths=[1],
            body_bits=Bits(0xAAAAAAAA, 32),
            final=True,
        ).build()
    )


@scenario(
    name="dynamic_rle16_at_start",
    harness="harness-zlib-1.4.0.1-asan",
    expected="reject",
)
def dynamic_rle16_at_start() -> bytes:
    """Dynamic code-length sequence starting with repeat-previous (symbol 16)."""
    cl_lengths = _sparse_lens(constants.DEFLATE_MAX_CL_SYMS, {0: 1, constants.CL_REPEAT_PREV: 1})
    return (
        ZBuilder()
        .add_dynamic_block(
            tokens=(),  # no encoded symbols; body_bits below supplies raw bits
            lit_lengths=[0] * constants.DEFLATE_MIN_LITLEN_SYMS,
            dist_lengths=[0],
            cl_lengths=cl_lengths,
            cl_tokens=[cl_repeat_prev(3)],
            body_bits=Bits(0, 8),
            final=True,
        ).build()
    )


@scenario(
    name="dynamic_all_zero_cl_tree",
    harness="harness-zlib-1.4.0.1-raw-asan",
    expected="reject",
)
def dynamic_all_zero_cl_tree() -> bytes:
    """Dynamic block declaring an all-zero code-length tree (HCLEN=0).

    Historically caused a negative decode() stack OOB write in contrib/puff.
    """
    return (
        ZBuilder(fmt="raw")
        .add_dynamic_block(
            tokens=(),  # no encoded symbols; body_bits below supplies raw bits
            lit_lengths=[0] * constants.DEFLATE_MIN_LITLEN_SYMS,
            dist_lengths=[0],
            cl_lengths=[0] * constants.DEFLATE_MAX_CL_SYMS,
            hclen_override=0,
            cl_bits=Bits(0, 64),
            body_bits=Bits(0, 16),
            final=True,
        ).build()
    )


@scenario(
    name="dynamic_single_dist_unused_code1",
    harness="harness-zlib-1.4.0.1-asan",
    expected="reject",
)
def dynamic_single_dist_unused_code1() -> bytes:
    """Single-symbol distance tree receiving its unassigned complementary bit '1'."""
    lit_lengths = _sparse_lens(
        constants.DEFLATE_FIRST_LENGTH_CODE + 1,
        {
            ord("A"): 2,
            constants.DEFLATE_END_OF_BLOCK: 2,
            constants.DEFLATE_FIRST_LENGTH_CODE: 1,
        },
    )
    # Length 257 has 0 extra bits (RFC 1951 §3.2.5), so extra_bits=1 injects bit '1'
    # directly where the decoder reads the 1-bit distance codeword.
    bad_ref = Symbol(constants.DEFLATE_FIRST_LENGTH_CODE, extra_bits=1, extra_value=1)
    return (
        ZBuilder()
        .add_dynamic_block(
            [ord("A"), bad_ref],
            lit_lengths=lit_lengths,
            dist_lengths=[1],
            final=True,
        )
        .set_checksum_data(b"AAAA").build()
    )


@scenario(
    name="dynamic_zero_dist_with_backref",
    harness="harness-zlib-1.4.0.1-asan",
    expected="reject",
)
def dynamic_zero_dist_with_backref() -> bytes:
    """Empty distance tree paired with a back-reference in the block body."""
    lit_lengths = _sparse_lens(
        constants.DEFLATE_FIRST_LENGTH_CODE + 1,
        {
            ord("A"): 2,
            constants.DEFLATE_END_OF_BLOCK: 2,
            constants.DEFLATE_FIRST_LENGTH_CODE: 1,
        },
    )
    # Length 257 has 0 extra bits, so extra_bits=1 injects a 1-bit '0' distance codeword.
    bad_ref = Symbol(constants.DEFLATE_FIRST_LENGTH_CODE, extra_bits=1, extra_value=0)
    return (
        ZBuilder()
        .add_dynamic_block(
            [ord("A"), bad_ref],
            lit_lengths=lit_lengths,
            dist_lengths=[0],
            final=True,
        )
        .set_checksum_data(b"AAAA").build()
    )


@scenario(
    name="zlib_bad_fcheck",
    harness="harness-zlib-1.4.0.1-asan",
    expected="reject",
)
def zlib_bad_fcheck() -> bytes:
    """Zlib header failing the (CMF * 256 + FLG) % 31 == 0 parity check."""
    return (
        ZBuilder(b"bad fcheck")
        .set_zlib_header(ZlibHeader(fcheck_override=0)).build()
    )


@scenario(
    name="zlib_cinfo_15",
    harness="harness-zlib-1.4.0.1-asan",
    expected="reject",
)
def zlib_cinfo_15() -> bytes:
    """Illegal zlib CINFO=15 with valid FCHECK (sticky-wbits probe).

    Observing sticky wbits on affected decoders requires reusing the same
    z_stream via inflateReset().
    """
    return (
        ZBuilder(b"illegal cinfo")
        .set_zlib_header(ZlibHeader(cinfo=15)).build()
    )


@scenario(
    name="zlib_bad_adler32",
    harness="harness-zlib-1.4.0.1-asan",
    expected="reject",
)
def zlib_bad_adler32() -> bytes:
    """Valid DEFLATE payload with a corrupted Adler-32 trailer."""
    return (
        ZBuilder(b"bad checksum")
        .set_zlib_trailer(ZlibTrailer(adler32_override=0xDEADBEEF)).build()
    )


@scenario(
    name="zlib_fdict_without_dictionary",
    harness="harness-zlib-1.4.0.1-asan",
    expected="reject",
)
def zlib_fdict_without_dictionary() -> bytes:
    """Valid zlib FDICT=1 stream requiring a preset dictionary not given to the decoder."""
    return (
        ZBuilder(b"needs dict")
        .set_preset_dict(b"preset-dictionary").build()
    )


@scenario(
    name="gzip_bad_crc32",
    harness="harness-zlib-1.4.0.1-asan",
    expected="reject",
)
def gzip_bad_crc32() -> bytes:
    """Valid gzip member with a corrupted CRC-32 trailer."""
    return (
        ZBuilder(b"bad gzip crc", fmt="gzip")
        .set_gzip_trailer(GzipTrailer(crc32_override=0xCAFEBABE)).build()
    )


@scenario(
    name="gzip_bad_isize_max",
    harness="harness-zlib-1.4.0.1-asan",
    expected="reject",
)
def gzip_bad_isize_max() -> bytes:
    """Gzip stream declaring ISIZE=0xFFFFFFFF (4 GiB pre-allocation probe)."""
    return (
        ZBuilder(b"gzip ISIZE probe", fmt="gzip")
        .set_gzip_trailer(GzipTrailer(isize_override=0xFFFFFFFF)).build()
    )


@scenario(
    name="gzip_bad_fhcrc",
    harness="harness-zlib-1.4.0.1-asan",
    expected="reject",
)
def gzip_bad_fhcrc() -> bytes:
    """Gzip member with FHCRC=1 and a corrupted 16-bit header CRC."""
    return (
        ZBuilder(b"bad fhcrc", fmt="gzip")
        .set_gzip_header(GzipHeader(fhcrc=True, hcrc_override=0xBEEF)).build()
    )


@scenario(
    name="distance_too_large",
    harness="harness-zlib-1.4.0.1-asan",
    expected="reject",
)
def distance_too_large() -> bytes:
    """Back-reference distance 32,768 after emitting only a single literal byte."""
    far_ref = BackRef(3, constants.DEFLATE_MAX_DISTANCE)
    return (
        ZBuilder()
        .add_fixed_block([ord("A"), far_ref], final=True).build()
    )


# ==============================================================================
# 5. Differential Edge Cases
# ==============================================================================


@scenario(
    name="noncanonical_len_258_via_code_284",
    export_only=True,
)
def noncanonical_len_258_via_code_284() -> bytes:
    """Non-canonical length 258 encoded via code 284 + extra 31 instead of code 285.

    Permissive decoders emit 259 'A' bytes; strict decoders reject it.
    """
    ref = Symbol(284, extra_bits=5, extra_value=31, dist_code=0)
    return (
        ZBuilder()
        .add_fixed_block([ord("A"), ref], final=True)
        .set_checksum_data(b"A" * 259).build()
    )


@scenario(
    name="distance_exceeds_cinfo_window",
    export_only=True,
)
def distance_exceeds_cinfo_window() -> bytes:
    """CINFO=0 (256 B window) with 512 B output then back-reference at distance 400.

    Decoders allocating a fixed 32 KiB window accept this; strict ones reject it.
    """
    return (
        ZBuilder()
        .set_zlib_header(ZlibHeader(cinfo=0))
        .add_stored_block(b"A" * 512)
        .add_fixed_block([BackRef(4, 400)], final=True).build()
    )


@scenario(
    name="zlib_trailing_garbage",
    export_only=True,
)
def zlib_trailing_garbage() -> bytes:
    """Valid zlib stream followed by 16 trailing garbage bytes.

    Streaming inflate() stops at Z_STREAM_END; whole-buffer wrappers may reject.
    """
    return ZBuilder(b"clean payload").build() + (b"\xDE\xAD" * 8)
