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

"""LSB-first DEFLATE bit writer and bit-reversal helper (RFC 1951 §3.1.1)."""

from __future__ import annotations

from .constants import BytesLike


def reverse_bits(value: int, width: int) -> int:
    """Reverse the lowest ``width`` bits of ``value`` (MSB <-> LSB)."""
    out = 0
    for _ in range(width):
        out = (out << 1) | (value & 1)
        value >>= 1
    return out


class BitWriter:
    """Accumulates bit fields LSB-first into bytes with configurable tail padding."""

    __slots__ = ("_buffer", "_pending", "_pending_bits")

    def __init__(self) -> None:
        self._buffer = bytearray()
        self._pending = 0
        self._pending_bits = 0

    def write_bits(self, value: int, width: int) -> None:
        """Append the lowest ``width`` bits of ``value`` LSB-first."""
        if width == 0:
            return
        pending = self._pending | ((value & ((1 << width) - 1)) << self._pending_bits)
        pending_bits = self._pending_bits + width
        while pending_bits >= 8:
            self._buffer.append(pending & 0xFF)
            pending >>= 8
            pending_bits -= 8
        self._pending = pending
        self._pending_bits = pending_bits

    def write_bytes(self, data: BytesLike) -> None:
        """Append ``data`` bytes at the current bit offset."""
        if self._pending_bits == 0:
            self._buffer.extend(data)
        else:
            for byte in data:
                self.write_bits(byte, 8)

    def write_block_header(self, btype: int, *, final: bool) -> None:
        """Append a 3-bit RFC 1951 §3.2.3 block header (BFINAL + 2-bit BTYPE)."""
        self.write_bits((1 if final else 0) | ((btype & 0b11) << 1), 3)

    def align_to_byte(self, pad_value: int = 0) -> None:
        """Pad to the next byte boundary using the low bits of ``pad_value``."""
        if self._pending_bits:
            self.write_bits(pad_value, 8 - self._pending_bits)

    def to_bytes(self, pad_value: int = 0) -> bytes:
        """Return all written bits as ``bytes`` without mutating the writer."""
        if not self._pending_bits:
            return bytes(self._buffer)
        pad = pad_value & ((1 << (8 - self._pending_bits)) - 1)
        trailing = (self._pending | (pad << self._pending_bits)) & 0xFF
        return bytes(self._buffer) + bytes([trailing])
