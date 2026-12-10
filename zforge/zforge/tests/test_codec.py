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

"""Unit tests for bitstream, Huffman coding, and DEFLATE block serialization."""

from __future__ import annotations

import struct
import zlib

import pytest

from zforge import constants
from zforge.bitstream import BitWriter, reverse_bits
from zforge.deflate import (
    BackRef,
    Bits,
    DynamicBlock,
    FixedBlock,
    Literal,
    ReservedBlock,
    StoredBlock,
    Symbol,
    encode_blocks,
    encode_distance,
    encode_length,
    simulate_blocks_output,
)
from zforge.huffman import (
    FIXED_DIST_CODES,
    FIXED_LIT_CODES,
    CLToken,
    HuffmanCode,
    bits_from_histogram,
    canonical_codes,
    cl_literal,
    cl_repeat_prev,
    cl_repeat_zero_long,
    cl_repeat_zero_short,
    complete_code_lengths,
    trim_code_lengths,
    write_symbol,
)

RAW_WBITS = -15


def _read_bits_lsb(data: bytes, bit_offset: int, width: int) -> int:
    return (int.from_bytes(data, "little") >> bit_offset) & ((1 << width) - 1)


# -- Bitstream --


def test_reverse_bits() -> None:
    assert reverse_bits(0b10110, 5) == 0b01101
    assert reverse_bits(0b11101, 3) == 0b101
    assert reverse_bits(0b10110, 0) == 0


def test_bitwriter_packing_alignment_and_padding() -> None:
    w = BitWriter()
    w.write_block_header(constants.BTYPE_FIXED, final=True)
    w.write_bits(0b10101, 5)
    assert w.to_bytes() == bytes([0b10101011])

    w2 = BitWriter()
    w2.write_bits(0b101, 3)
    w2.write_bytes(b"\xAB")
    assert w2.to_bytes() == bytes([0b01011101, 0b00000101])
    assert w2.to_bytes(0b11111) == bytes([0b01011101, 0b11111101])

    w2.align_to_byte(0b10101)
    assert w2.to_bytes() == bytes([0b01011101, 0b10101101])

    with pytest.raises(ValueError):
        BitWriter().write_bits(0, -1)


# -- Huffman & CL tokens --


def test_canonical_and_fixed_huffman_tables() -> None:
    codes = canonical_codes([2, 1, 3, 3])
    assert codes == [
        HuffmanCode(reverse_bits(0b10, 2), 2),
        HuffmanCode(reverse_bits(0b0, 1), 1),
        HuffmanCode(reverse_bits(0b110, 3), 3),
        HuffmanCode(reverse_bits(0b111, 3), 3),
    ]
    assert canonical_codes([0, 0, 0]) == [HuffmanCode(0, 0)] * 3

    for table, sym, msb, width in (
        (FIXED_LIT_CODES, 0, 0b00110000, 8),
        (FIXED_LIT_CODES, 143, 0b10111111, 8),
        (FIXED_LIT_CODES, 144, 0b110010000, 9),
        (FIXED_LIT_CODES, 255, 0b111111111, 9),
        (FIXED_LIT_CODES, 256, 0b0000000, 7),
        (FIXED_LIT_CODES, 279, 0b0010111, 7),
        (FIXED_LIT_CODES, 280, 0b11000000, 8),
        (FIXED_LIT_CODES, 287, 0b11000111, 8),
        (FIXED_DIST_CODES, 0, 0b00000, 5),
        (FIXED_DIST_CODES, 31, 0b11111, 5),
    ):
        assert table[sym] == HuffmanCode(reverse_bits(msb, width), width)

    w = BitWriter()
    write_symbol(w, codes, 2, "litlen")
    assert w.to_bytes() == bytes([0b011])
    for bad_sym in (-1, 4, 1):
        with pytest.raises(ValueError):
            write_symbol(BitWriter(), canonical_codes([1, 0, 1]), bad_sym, "litlen")

    assert bits_from_histogram((99, 1, 2)) == [1, 2, 2]


def test_complete_code_lengths_and_cl_tokens() -> None:
    for n in (1, 2, 3, 5, 19, 257, 288):
        lens = complete_code_lengths(range(n), max(n, 2))
        assert sum(2**-k for k in lens if k) == 1
    assert max(complete_code_lengths(range(288), 288)) <= 9
    assert max(complete_code_lengths(range(19), 19)) <= 5
    assert complete_code_lengths([2], 4, ensure_complete=False) == [0, 0, 1, 0]
    assert complete_code_lengths([], 4) == [0, 0, 0, 0]

    assert cl_literal(8) == CLToken(8, 0, 0)
    assert cl_repeat_prev(5) == CLToken(16, 2, 2)
    assert cl_repeat_zero_short(6) == CLToken(17, 3, 3)
    assert cl_repeat_zero_long(138) == CLToken(18, 7, 127)
    for fn, bad in (
        (cl_repeat_prev, 2), (cl_repeat_prev, 7),
        (cl_repeat_zero_short, 2), (cl_repeat_zero_short, 11),
        (cl_repeat_zero_long, 10), (cl_repeat_zero_long, 139),
    ):
        with pytest.raises(ValueError):
            fn(bad)

    assert trim_code_lengths([1, 2], min_count=4) == [1, 2, 0, 0]
    assert trim_code_lengths([1, 2, 0, 0, 0], min_count=3) == [1, 2, 0]


# -- DEFLATE tables, blocks, dynamic headers, and simulator --


def test_encode_length_and_distance_exhaustive() -> None:
    for length in range(constants.DEFLATE_MIN_LENGTH, constants.DEFLATE_MAX_LENGTH + 1):
        sym, eb, ev = encode_length(length)
        base, spec_eb, spec_sym = constants.LENGTH_TABLE[sym - constants.DEFLATE_FIRST_LENGTH_CODE]
        assert (sym, eb, base + ev) == (spec_sym, spec_eb, length)
    for dist in range(constants.DEFLATE_MIN_DISTANCE, constants.DEFLATE_MAX_DISTANCE + 1):
        code, eb, ev = encode_distance(dist)
        base, spec_eb = constants.DISTANCE_TABLE[code]
        assert (eb, base + ev) == (spec_eb, dist)
    for bad in (2, 259):
        with pytest.raises(ValueError):
            encode_length(bad)
    for bad in (0, 32769):
        with pytest.raises(ValueError):
            encode_distance(bad)


def test_block_serialization_roundtrip_and_overrides() -> None:
    # Stored + Fixed + Dynamic multiblock round-trip (mixing Literal and plain int)
    raw = encode_blocks([
        StoredBlock(b"hello ", pad_value=0b10101, final=False),
        FixedBlock([Literal(ord("A")), BackRef(3, 1)], final=False),
        DynamicBlock([Literal(ord("!")), ord("?"), BackRef(4, 2)], final=True),
    ])
    assert zlib.decompress(raw, RAW_WBITS) == b"hello AAAA!?!?!?"
    assert raw[0] == (0b10101 << 3)  # non-zero stored pad preserved

    # Non-canonical length 258 via Symbol(284, extra_bits=5, extra_value=31, dist_code=0)
    noncanon = encode_blocks(
        [FixedBlock([ord("A"), Symbol(284, extra_bits=5, extra_value=31, dist_code=0)], final=True)]
    )
    assert zlib.decompress(noncanon, RAW_WBITS) == b"A" * 259

    # Hostile stored block: LEN/NLEN overrides
    corrupt_stored = encode_blocks(
        [StoredBlock(b"abc", len_override=9, nlen_override=0, final=True)]
    )
    assert struct.unpack_from("<HH", corrupt_stored, 1) == (9, 0)
    assert corrupt_stored[5:] == b"abc"

    # Reserved BTYPE=11 with body bits
    res = encode_blocks([ReservedBlock(final=True, body_bits=Bits(0b10101, 5))])
    assert res == bytes([(0b10101 << 3) | (constants.BTYPE_RESERVED << 1) | 1])

    with pytest.raises(ValueError):
        encode_blocks([FixedBlock(["bad"])])  # type: ignore[list-item]


def test_dynamic_header_overrides_and_errors() -> None:
    lit_lens = [8] * 257
    dist_lens = [1]
    blk = DynamicBlock(
        lit_lengths=lit_lens,
        dist_lengths=dist_lens,
        hlit_override=31,
        hdist_override=31,
        hclen_override=0,
        cl_lengths=[1] * 19,
        cl_bits=Bits(0b101, 3),
        body_bits=Bits(0b11, 2),
        final=True,
    )
    raw = encode_blocks([blk])
    assert _read_bits_lsb(raw, 3, 5) == 31
    assert _read_bits_lsb(raw, 8, 5) == 31
    assert _read_bits_lsb(raw, 13, 4) == 0

    # Illegal wire slots 286 / dist 30 derived automatically when referenced
    illegal = encode_blocks(
        [DynamicBlock([Symbol(286), Symbol(257, dist_code=30)], final=True)]
    )
    assert _read_bits_lsb(illegal, 3, 5) == 30
    assert _read_bits_lsb(illegal, 8, 5) == 30

    with pytest.raises(ValueError):
        DynamicBlock(lit_lengths=[1] * 289, dist_lengths=[1]).write(BitWriter())
    with pytest.raises(ValueError):
        DynamicBlock(lit_lengths=[16] * 257, dist_lengths=[1]).write(BitWriter())
    with pytest.raises(ValueError):
        DynamicBlock(lit_lengths=[1] * 257, dist_lengths=[1], cl_lengths=[8]).write(BitWriter())


def test_simulate_blocks_output() -> None:
    assert simulate_blocks_output(
        [FixedBlock([BackRef(6, 6), Literal(ord("!"))], final=True)], history=b"hello "
    ) == b"hello !"
    assert simulate_blocks_output([
        StoredBlock(b"ok", final=True),
        StoredBlock(b"ignored", final=True),
    ]) == b"ok"
    assert simulate_blocks_output([
        FixedBlock([ord("A"), Symbol(256), ord("B")], final=False),
        ReservedBlock(final=False),
        StoredBlock(b"never", final=True),
    ]) == b"A"
    assert simulate_blocks_output([
        DynamicBlock([ord("Z")], body_bits=Bits(0, 8), final=True)
    ]) == b""
