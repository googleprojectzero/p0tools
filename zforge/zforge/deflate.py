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

"""RFC 1951 DEFLATE tokens, blocks, block serializer, and plaintext simulator."""

from __future__ import annotations

import bisect
import struct
from collections.abc import Sequence
from dataclasses import KW_ONLY, dataclass

from . import constants
from .bitstream import BitWriter
from .constants import BytesLike
from .huffman import (
    FIXED_DIST_CODES,
    FIXED_LIT_CODES,
    CLToken,
    HuffmanCode,
    canonical_codes,
    complete_code_lengths,
    trim_code_lengths,
    write_symbol,
)

# -- Tokens (RFC 1951 §3.2.5) --


@dataclass(frozen=True, slots=True)
class Literal:
    """Literal byte symbol (0..255)."""

    value: int


@dataclass(frozen=True, slots=True)
class BackRef:
    """LZ77 back-reference copying ``length`` (3..258) bytes from ``distance`` (1..32768)."""

    length: int
    distance: int


@dataclass(frozen=True, slots=True)
class Symbol:
    """Explicit wire-level lit/len symbol with optional extra bits and distance code."""

    litlen_code: int
    _: KW_ONLY
    extra_bits: int = 0
    extra_value: int = 0
    dist_code: int | None = None
    dist_extra_bits: int = 0
    dist_extra_value: int = 0


@dataclass(frozen=True, slots=True)
class Bits:
    """Verbatim LSB-first bits injected into a token stream, header, or block list."""

    value: int
    width: int

    def write(self, writer: BitWriter) -> None:
        writer.write_bits(self.value, self.width)


Token = int | Literal | BackRef | Symbol | Bits


def encode_length(length: int) -> tuple[int, int, int]:
    """Map match length 3..258 to ``(symbol, extra_bits, extra_value)``."""
    if not (constants.DEFLATE_MIN_LENGTH <= length <= constants.DEFLATE_MAX_LENGTH):
        raise ValueError(
            f"match length {length} outside "
            f"[{constants.DEFLATE_MIN_LENGTH}, {constants.DEFLATE_MAX_LENGTH}]"
        )
    index = bisect.bisect_right(constants.LENGTH_BASES, length) - 1
    base, extra_bits, symbol = constants.LENGTH_TABLE[index]
    return symbol, extra_bits, length - base


def encode_distance(distance: int) -> tuple[int, int, int]:
    """Map match distance 1..32768 to ``(dist_code, extra_bits, extra_value)``."""
    if not (constants.DEFLATE_MIN_DISTANCE <= distance <= constants.DEFLATE_MAX_DISTANCE):
        raise ValueError(
            f"match distance {distance} outside "
            f"[{constants.DEFLATE_MIN_DISTANCE}, {constants.DEFLATE_MAX_DISTANCE}]"
        )
    index = bisect.bisect_right(constants.DISTANCE_BASES, distance) - 1
    base, extra_bits = constants.DISTANCE_TABLE[index]
    return index, extra_bits, distance - base


# -- Blocks (RFC 1951 §3.2.3-§3.2.7) --


@dataclass(frozen=True, slots=True)
class StoredBlock:
    """Uncompressed ``BTYPE=00`` block (RFC 1951 §3.2.4)."""

    data: BytesLike = b""
    _: KW_ONLY
    final: bool = False
    len_override: int | None = None
    nlen_override: int | None = None
    pad_value: int = 0

    def write(self, writer: BitWriter) -> None:
        writer.write_block_header(constants.BTYPE_STORED, final=self.final)
        writer.align_to_byte(self.pad_value)
        n = (len(self.data) if self.len_override is None else self.len_override) & 0xFFFF
        nlen = ((n ^ 0xFFFF) if self.nlen_override is None else self.nlen_override) & 0xFFFF
        writer.write_bytes(struct.pack("<HH", n, nlen))
        writer.write_bytes(self.data)


@dataclass(frozen=True, slots=True)
class FixedBlock:
    """Fixed-Huffman ``BTYPE=01`` block (RFC 1951 §3.2.6)."""

    tokens: Sequence[Token] = ()
    _: KW_ONLY
    final: bool = False
    omit_eob: bool = False

    def write(self, writer: BitWriter) -> None:
        writer.write_block_header(constants.BTYPE_FIXED, final=self.final)
        _write_tokens(
            writer, self.tokens, FIXED_LIT_CODES, FIXED_DIST_CODES, omit_eob=self.omit_eob
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class ReservedBlock:
    """Block with RFC 1951 §3.2.3 reserved ``BTYPE=11`` (or custom 2-bit ``BTYPE``)."""

    final: bool = False
    btype: int = constants.BTYPE_RESERVED
    body_bits: Bits = Bits(0, 0)

    def write(self, writer: BitWriter) -> None:
        writer.write_block_header(self.btype, final=self.final)
        self.body_bits.write(writer)


@dataclass(frozen=True, slots=True)
class DynamicBlock:
    """Dynamic-Huffman ``BTYPE=10`` block (RFC 1951 §3.2.7)."""

    tokens: Sequence[Token] = ()
    _: KW_ONLY
    lit_lengths: Sequence[int] | None = None           # explicit lit/len code lengths (None = auto)
    dist_lengths: Sequence[int] | None = None          # explicit dist code lengths (None = auto)
    cl_lengths: Sequence[int] | None = None            # explicit 3-bit CL lengths (<= 19 entries)
    cl_tokens: Sequence[CLToken | int] | None = None   # explicit CL tokens (None = raw lengths)
    hlit_override: int | None = None                   # raw 5-bit HLIT field (count - 257)
    hdist_override: int | None = None                  # raw 5-bit HDIST field (count - 1)
    hclen_override: int | None = None                  # raw 4-bit HCLEN field (count - 4)
    trim_trailing_zeros: bool = True                   # trim trailing zero lengths to 257 / 1
    cl_bits: Bits | None = None                        # verbatim bits replacing CL-coded lengths
    body_bits: Bits | None = None                      # verbatim bits replacing tokens + EOB
    final: bool = False                                # BFINAL bit
    omit_eob: bool = False                             # suppress automatic EOB (256)

    def write(self, writer: BitWriter) -> None:
        writer.write_block_header(constants.BTYPE_DYNAMIC, final=self.final)
        lit_lengths, dist_lengths = _derive_tables(self)

        # 1. Lit/len and distance table sizes -> 5-bit HLIT / HDIST.
        if self.trim_trailing_zeros:
            lit = trim_code_lengths(lit_lengths, min_count=257)
            dist = trim_code_lengths(dist_lengths, min_count=1)
        else:
            lit, dist = lit_lengths, dist_lengths
        hlit = len(lit) - 257 if self.hlit_override is None else self.hlit_override
        hdist = len(dist) - 1 if self.hdist_override is None else self.hdist_override
        if self.hlit_override is None and not (0 <= hlit <= 31):
            raise ValueError(f"HLIT {hlit} ({len(lit)} symbols) outside [0, 31]")
        if self.hdist_override is None and not (0 <= hdist <= 31):
            raise ValueError(f"HDIST {hdist} ({len(dist)} symbols) outside [0, 31]")

        # 2. Code-length (CL) token stream & 19-entry CL code table.
        if self.cl_tokens is not None:
            cl_tokens = [t if isinstance(t, CLToken) else CLToken(t) for t in self.cl_tokens]
        elif self.cl_lengths is None or self.cl_bits is None:
            combined = (*lit, *dist)
            if any(not (0 <= n <= 15) for n in combined):
                raise ValueError("code lengths must be in [0, 15]")
            cl_tokens = [CLToken(n) for n in combined]
        else:
            cl_tokens = []

        if self.cl_lengths is None:
            cl_used = [t.symbol for t in cl_tokens if 0 <= t.symbol < 19]
            cl_lengths = complete_code_lengths(cl_used, 19)
        else:
            cl_lengths = list(self.cl_lengths)
            if len(cl_lengths) > 19 or any(not (0 <= n <= 7) for n in cl_lengths):
                raise ValueError("cl_lengths must have <= 19 entries in [0, 7]")
            cl_lengths += [0] * (19 - len(cl_lengths))

        # 3. Emit HLIT, HDIST, HCLEN, 3-bit CL lengths, and CL-encoded lit/dist lengths.
        cl_ordered = [cl_lengths[s] for s in constants.CL_ORDER]
        hclen = (
            self.hclen_override & 0xF
            if self.hclen_override is not None
            else len(trim_code_lengths(cl_ordered, min_count=4)) - 4
        )

        writer.write_bits(hlit, 5)
        writer.write_bits(hdist, 5)
        writer.write_bits(hclen, 4)
        for length in cl_ordered[: hclen + 4]:
            writer.write_bits(length, 3)

        if self.cl_bits is not None:
            self.cl_bits.write(writer)
        else:
            cl_codes = canonical_codes(cl_lengths)
            for tok in cl_tokens:
                write_symbol(writer, cl_codes, tok.symbol, "CL")
                writer.write_bits(tok.extra_value, tok.extra_bits)

        # 4. Emit block body (verbatim bits or Huffman-coded tokens + EOB).
        if self.body_bits is not None:
            self.body_bits.write(writer)
        else:
            _write_tokens(
                writer,
                self.tokens,
                canonical_codes(lit_lengths),
                canonical_codes(dist_lengths),
                omit_eob=self.omit_eob,
            )


DeflateBlock = StoredBlock | FixedBlock | DynamicBlock | ReservedBlock | Bits


def encode_blocks(blocks: Sequence[DeflateBlock], *, trailing_pad_value: int = 0) -> bytes:
    """Serialize DEFLATE blocks into a raw DEFLATE bitstream."""
    writer = BitWriter()
    for block in blocks:
        block.write(writer)
    return writer.to_bytes(trailing_pad_value)


def _derive_tables(block: DynamicBlock) -> tuple[list[int], list[int]]:
    if block.lit_lengths is not None and block.dist_lengths is not None:
        return list(block.lit_lengths), list(block.dist_lengths)

    lit_used: set[int] = set()
    dist_used: set[int] = set()
    for tok in block.tokens:
        if isinstance(tok, Literal):
            lit_used.add(tok.value)
        elif isinstance(tok, int):
            lit_used.add(tok)
        elif isinstance(tok, BackRef):
            lit_used.add(encode_length(tok.length)[0])
            dist_used.add(encode_distance(tok.distance)[0])
        elif isinstance(tok, Symbol):
            lit_used.add(tok.litlen_code)
            if tok.dist_code is not None:
                dist_used.add(tok.dist_code)
    if not block.omit_eob:
        lit_used.add(constants.DEFLATE_END_OF_BLOCK)

    if block.lit_lengths is not None:
        lit_lengths = list(block.lit_lengths)
    else:
        valid_lit = [s for s in lit_used if 0 <= s < constants.DEFLATE_MAX_WIRE_LITLEN_SYMS]
        size = max(max(valid_lit, default=0) + 1, constants.DEFLATE_MIN_LITLEN_SYMS)
        lit_lengths = complete_code_lengths(valid_lit, size)

    if block.dist_lengths is not None:
        dist_lengths = list(block.dist_lengths)
    else:
        valid_dist = [s for s in dist_used if 0 <= s < constants.DEFLATE_MAX_WIRE_DIST_SYMS]
        dist_lengths = complete_code_lengths(
            valid_dist, max(valid_dist, default=0) + 1, ensure_complete=False
        )
    return lit_lengths, dist_lengths


def _write_tokens(
    writer: BitWriter,
    tokens: Sequence[Token],
    lit_codes: Sequence[HuffmanCode],
    dist_codes: Sequence[HuffmanCode],
    *,
    omit_eob: bool,
) -> None:
    for token in tokens:
        if isinstance(token, Literal):
            write_symbol(writer, lit_codes, token.value, "lit/len")
        elif isinstance(token, int):
            write_symbol(writer, lit_codes, token, "lit/len")
        elif isinstance(token, BackRef):
            l_code, l_eb, l_ev = encode_length(token.length)
            write_symbol(writer, lit_codes, l_code, "lit/len")
            writer.write_bits(l_ev, l_eb)
            d_code, d_eb, d_ev = encode_distance(token.distance)
            write_symbol(writer, dist_codes, d_code, "distance")
            writer.write_bits(d_ev, d_eb)
        elif isinstance(token, Symbol):
            write_symbol(writer, lit_codes, token.litlen_code, "lit/len")
            writer.write_bits(token.extra_value, token.extra_bits)
            if token.dist_code is not None:
                write_symbol(writer, dist_codes, token.dist_code, "distance")
                writer.write_bits(token.dist_extra_value, token.dist_extra_bits)
        elif isinstance(token, Bits):
            token.write(writer)
        else:
            raise ValueError(f"Unsupported DEFLATE token type: {type(token).__name__}")
    if not omit_eob:
        write_symbol(writer, lit_codes, constants.DEFLATE_END_OF_BLOCK, "lit/len")


# -- Plaintext simulation --


def simulate_blocks_output(blocks: Sequence[DeflateBlock], *, history: bytes = b"") -> bytes:
    """Best-effort plaintext simulation for automatic trailers; never raises on hostile blocks."""
    out = bytearray(history)
    for block in blocks:
        if isinstance(block, Bits):
            continue
        if isinstance(block, ReservedBlock):
            break
        if isinstance(block, StoredBlock):
            out.extend(block.data)
        elif isinstance(block, FixedBlock) or block.body_bits is None:
            for tok in block.tokens:
                if isinstance(tok, (int, Literal)):
                    val = tok.value if isinstance(tok, Literal) else tok
                    if val == constants.DEFLATE_END_OF_BLOCK:
                        break
                    if 0 <= val <= constants.DEFLATE_MAX_LITERAL:
                        out.append(val)
                elif isinstance(tok, BackRef) and 0 < tok.distance <= len(out):
                    for _ in range(tok.length):
                        out.append(out[-tok.distance])
                elif isinstance(tok, Symbol) and tok.litlen_code == constants.DEFLATE_END_OF_BLOCK:
                    break
        if block.final:
            break
    return bytes(out[len(history) :])
