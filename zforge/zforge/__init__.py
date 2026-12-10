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

"""Pure-Python DEFLATE, zlib, and gzip bitstream synthesizer (RFC 1951/1950/1952).

Basic usage:
    >>> import zlib
    >>> from zforge import BackRef, Literal, ZBuilder
    >>> stream = ZBuilder().add_fixed_block([Literal(ord("A")), BackRef(3, 1)], final=True).build()
    >>> zlib.decompress(stream)
    b'AAAA'
"""

from __future__ import annotations

from . import constants
from .builder import ZBuilder
from .deflate import (
    BackRef,
    Bits,
    DeflateBlock,
    DynamicBlock,
    FixedBlock,
    Literal,
    ReservedBlock,
    StoredBlock,
    Symbol,
    Token,
)
from .framing import (
    GzipExtraSubfield,
    GzipHeader,
    GzipTrailer,
    ZlibHeader,
    ZlibTrailer,
)
from .huffman import (
    CLToken,
    bits_from_histogram,
    cl_literal,
    cl_repeat_prev,
    cl_repeat_zero_long,
    cl_repeat_zero_short,
)

__all__ = [
    "BackRef",
    "Bits",
    "CLToken",
    "DeflateBlock",
    "DynamicBlock",
    "FixedBlock",
    "GzipExtraSubfield",
    "GzipHeader",
    "GzipTrailer",
    "Literal",
    "ReservedBlock",
    "StoredBlock",
    "Symbol",
    "Token",
    "ZBuilder",
    "ZlibHeader",
    "ZlibTrailer",
    "bits_from_histogram",
    "cl_literal",
    "cl_repeat_prev",
    "cl_repeat_zero_long",
    "cl_repeat_zero_short",
    "constants",
]
