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

"""Canonical Huffman codes, balanced complete tables, and CL tokens (RFC 1951)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import NamedTuple

from . import constants
from .bitstream import BitWriter, reverse_bits


class HuffmanCode(NamedTuple):
    """Bit-reversed canonical Huffman codeword ready for ``BitWriter.write_bits``."""

    reversed_code: int  # canonical codeword bit-reversed so MSB is bit 0
    length: int         # codeword width in bits (0 = unused symbol)


@dataclass(frozen=True, slots=True)
class CLToken:
    """One symbol in a dynamic Huffman code-length sequence (RFC 1951 §3.2.7)."""

    symbol: int           # 0..15 literal, 16 repeat prev, 17/18 zero runs
    extra_bits: int = 0   # extra-bit width (0 for literals; 2, 3, or 7 for 16, 17, 18)
    extra_value: int = 0  # unsigned repeat payload


def canonical_codes(code_lengths: Sequence[int]) -> list[HuffmanCode]:
    """Compute canonical ``HuffmanCode(reversed_code, length)`` per symbol (RFC 1951 §3.2.2).

    Over- and under-subscribed tables are accepted without raising so invalid trees
    remain constructible.
    """
    max_len = max((n for n in code_lengths if n > 0), default=0)
    bl_count = [0] * (max_len + 1)
    for n in code_lengths:
        if n > 0:
            bl_count[n] += 1

    next_code = [0] * (max_len + 1)
    code = 0
    for bits in range(1, max_len + 1):
        code = (code + bl_count[bits - 1]) << 1
        next_code[bits] = code

    codes: list[HuffmanCode] = []
    for n in code_lengths:
        if n > 0:
            codes.append(HuffmanCode(reverse_bits(next_code[n], n), n))
            next_code[n] += 1
        else:
            codes.append(HuffmanCode(0, 0))
    return codes


def write_symbol(
    writer: BitWriter, codes: Sequence[HuffmanCode], symbol: int, alphabet: str
) -> None:
    """Emit one Huffman-coded ``symbol`` from ``codes``."""
    if not (0 <= symbol < len(codes)):
        raise ValueError(f"{alphabet} symbol {symbol} out of range [0, {len(codes) - 1}]")
    reversed_code, bit_length = codes[symbol]
    if bit_length <= 0:
        raise ValueError(f"{alphabet} symbol {symbol} has code length 0")
    writer.write_bits(reversed_code, bit_length)


def bits_from_histogram(histogram: Sequence[int]) -> list[int]:
    """Expand ``histogram[bit_length] = count`` (ignoring index 0) into per-symbol lengths."""
    lengths: list[int] = []
    for bit_length, count in enumerate(histogram):
        if bit_length > 0 and count > 0:
            lengths.extend([bit_length] * count)
    return lengths


def complete_code_lengths(
    used_symbols: Sequence[int], size: int, *, ensure_complete: bool = True
) -> list[int]:
    """Assign minimal balanced depths ``k - 1`` and ``k`` (Kraft sum 1) to ``used_symbols``."""
    used = sorted(set(used_symbols))
    lengths = [0] * size
    n = len(used)
    if n == 0:
        return lengths
    if n == 1:
        sym = used[0]
        lengths[sym] = 1
        if ensure_complete and size >= 2:
            lengths[0 if sym != 0 else 1] = 1
        return lengths
    k = (n - 1).bit_length()
    short_count = (1 << k) - n
    for i, sym in enumerate(used):
        lengths[sym] = k - 1 if i < short_count else k
    return lengths


def cl_literal(length: int) -> CLToken:
    """Return a literal code-length ``CLToken`` (RFC 1951 range 0..15)."""
    return CLToken(length)


def _cl_repeat(symbol: int, extra_bits: int, lo: int, hi: int, count: int) -> CLToken:
    if not (lo <= count <= hi):
        raise ValueError(f"CL symbol {symbol} repeat count {count} outside [{lo}, {hi}]")
    return CLToken(symbol, extra_bits, count - lo)


def cl_repeat_prev(count: int) -> CLToken:
    """Return CL symbol 16 repeating the previous length ``count`` times (3..6)."""
    return _cl_repeat(constants.CL_REPEAT_PREV, 2, 3, 6, count)


def cl_repeat_zero_short(count: int) -> CLToken:
    """Return CL symbol 17 repeating code length 0 ``count`` times (3..10)."""
    return _cl_repeat(constants.CL_REPEAT_ZERO_SHORT, 3, 3, 10, count)


def cl_repeat_zero_long(count: int) -> CLToken:
    """Return CL symbol 18 repeating code length 0 ``count`` times (11..138)."""
    return _cl_repeat(constants.CL_REPEAT_ZERO_LONG, 7, 11, 138, count)


def trim_code_lengths(lengths: Sequence[int], *, min_count: int) -> list[int]:
    """Pad up to ``min_count`` or strip trailing zeros down to ``min_count``."""
    trimmed = list(lengths)
    if len(trimmed) < min_count:
        trimmed.extend([0] * (min_count - len(trimmed)))
    while len(trimmed) > min_count and trimmed[-1] == 0:
        trimmed.pop()
    return trimmed


FIXED_LIT_CODES = tuple(canonical_codes(constants.FIXED_LIT_LENGTHS))
FIXED_DIST_CODES = tuple(canonical_codes(constants.FIXED_DIST_LENGTHS))
