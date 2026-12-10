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

"""Builder for RFC 1950 zlib, RFC 1952 gzip, and RFC 1951 raw DEFLATE streams."""

from __future__ import annotations

from typing import Any, Literal, Self, get_args

from .constants import BytesLike
from .deflate import (
    DeflateBlock,
    DynamicBlock,
    FixedBlock,
    ReservedBlock,
    StoredBlock,
    encode_blocks,
    simulate_blocks_output,
)
from .framing import (
    GzipHeader,
    GzipTrailer,
    ZlibHeader,
    ZlibTrailer,
    wrap_gzip,
    wrap_zlib,
)

Format = Literal["zlib", "gzip", "raw"]


class ZBuilder:
    """Builder for valid and malformed zlib, gzip, and raw DEFLATE streams.

    Basic usage:
        >>> import zlib
        >>> from zforge import BackRef, Literal, ZBuilder
        >>> stream = (
        ...     ZBuilder(fmt="zlib")
        ...     .add_stored_block(b"hello ", final=False)
        ...     .add_fixed_block([Literal(ord("A")), BackRef(3, 1)], final=False)
        ...     .add_dynamic_block([Literal(ord("!"))], final=True).build()
        ... )
        >>> zlib.decompress(stream)
        b'hello AAAA!'
    """

    def __init__(self, data: BytesLike = b"", *, fmt: Format = "zlib") -> None:
        valid = get_args(Format)
        if fmt not in valid:
            raise ValueError(f"Unsupported container format {fmt!r}; choose from {valid}")
        self._format: Format = fmt
        self._data: bytes = bytes(data)
        self._preset_dict: bytes | None = None
        self._trailing_pad_value: int = 0
        self._blocks: list[DeflateBlock] = []
        self._zlib_header: ZlibHeader | BytesLike = ZlibHeader()
        self._gzip_header: GzipHeader | BytesLike = GzipHeader()
        self._zlib_trailer: ZlibTrailer | BytesLike = ZlibTrailer()
        self._gzip_trailer: GzipTrailer | BytesLike = GzipTrailer()
        self._checksum_data: bytes | None = None

    def set_preset_dict(self, dictionary: BytesLike) -> Self:
        """Set the RFC 1950 preset dictionary (used for FDICT/DICTID and simulation history)."""
        self._preset_dict = bytes(dictionary)
        return self

    def set_trailing_pad_value(self, pad_value: int) -> Self:
        """Set the low bits used to pad the final partial DEFLATE byte."""
        self._trailing_pad_value = pad_value
        return self

    def add_block(self, block: DeflateBlock) -> Self:
        """Append any ``DeflateBlock`` value (or verbatim ``Bits``) to the stream."""
        self._blocks.append(block)
        return self

    def add_stored_block(self, data: BytesLike = b"", **kwargs: Any) -> Self:
        """Append an uncompressed ``StoredBlock`` (BTYPE=00)."""
        return self.add_block(StoredBlock(bytes(data), **kwargs))

    def add_fixed_block(self, *args: Any, **kwargs: Any) -> Self:
        """Append a fixed-Huffman ``FixedBlock`` (BTYPE=01)."""
        return self.add_block(FixedBlock(*args, **kwargs))

    def add_dynamic_block(self, *args: Any, **kwargs: Any) -> Self:
        """Append a dynamic-Huffman ``DynamicBlock`` (BTYPE=10)."""
        return self.add_block(DynamicBlock(*args, **kwargs))

    def add_reserved_block(self, **kwargs: Any) -> Self:
        """Append a ``ReservedBlock`` (default BTYPE=11)."""
        return self.add_block(ReservedBlock(**kwargs))

    def set_zlib_header(self, header: ZlibHeader | BytesLike) -> Self:
        """Replace the RFC 1950 zlib header (``ZlibHeader`` or verbatim bytes)."""
        self._zlib_header = header
        return self

    def set_gzip_header(self, header: GzipHeader | BytesLike) -> Self:
        """Replace the RFC 1952 gzip header (``GzipHeader`` or verbatim bytes)."""
        self._gzip_header = header
        return self

    def set_zlib_trailer(self, trailer: ZlibTrailer | BytesLike) -> Self:
        """Replace the RFC 1950 zlib trailer (``ZlibTrailer`` or verbatim bytes)."""
        self._zlib_trailer = trailer
        return self

    def set_gzip_trailer(self, trailer: GzipTrailer | BytesLike) -> Self:
        """Replace the RFC 1952 gzip trailer (``GzipTrailer`` or verbatim bytes)."""
        self._gzip_trailer = trailer
        return self

    def set_checksum_data(self, data: BytesLike) -> Self:
        """Override the plaintext used for automatic Adler-32 / CRC-32 and gzip ISIZE."""
        self._checksum_data = bytes(data)
        return self

    def build_deflate(self) -> bytes:
        """Serialize only the DEFLATE payload (without container framing)."""
        blocks = self._blocks or [FixedBlock(list(self._data), final=True)]
        return encode_blocks(blocks, trailing_pad_value=self._trailing_pad_value)

    def build(self) -> bytes:
        """Serialize the configured zlib, gzip, or raw DEFLATE stream."""
        payload = self.build_deflate()
        if self._format == "raw":
            return payload
        if self._checksum_data is not None:
            plaintext = self._checksum_data
        elif self._blocks:
            history = self._preset_dict if (self._format == "zlib" and self._preset_dict) else b""
            plaintext = simulate_blocks_output(self._blocks, history=history)
        else:
            plaintext = self._data
        if self._format == "zlib":
            return wrap_zlib(
                payload,
                plaintext,
                header=self._zlib_header,
                trailer=self._zlib_trailer,
                preset_dict=self._preset_dict,
            )
        return wrap_gzip(payload, plaintext, header=self._gzip_header, trailer=self._gzip_trailer)
