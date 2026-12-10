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

"""RFC 1950 (zlib), RFC 1951 (DEFLATE), and RFC 1952 (gzip) constants and wire tables."""

from __future__ import annotations

BytesLike = bytes | bytearray | memoryview

# -- RFC 1950 (zlib) --

CM_DEFLATE = 8
CINFO_4K = 4
CINFO_32K = 7
WINDOW_SIZE_32K = 32768

FLEVEL_FASTEST = 0
FLEVEL_FAST = 1
FLEVEL_DEFAULT = 2
FLEVEL_SLOWEST = 3

# -- RFC 1951 (DEFLATE) --

BTYPE_STORED = 0b00
BTYPE_FIXED = 0b01
BTYPE_DYNAMIC = 0b10
BTYPE_RESERVED = 0b11

STORED_MAX_LEN = 65535

DEFLATE_MAX_LITERAL = 255
DEFLATE_END_OF_BLOCK = 256
DEFLATE_FIRST_LENGTH_CODE = 257
DEFLATE_MIN_LENGTH = 3
DEFLATE_MAX_LENGTH = 258
DEFLATE_MIN_DISTANCE = 1
DEFLATE_MAX_DISTANCE = 32768

DEFLATE_MIN_LITLEN_SYMS = 257
DEFLATE_MAX_WIRE_LITLEN_SYMS = 288
DEFLATE_MAX_WIRE_DIST_SYMS = 32
DEFLATE_MAX_CL_SYMS = 19

CL_REPEAT_PREV = 16        # repeat previous length 3..6 times (2 extra bits)
CL_REPEAT_ZERO_SHORT = 17  # repeat zero length 3..10 times (3 extra bits)
CL_REPEAT_ZERO_LONG = 18   # repeat zero length 11..138 times (7 extra bits)

CL_ORDER = (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15)

# RFC 1951 §3.2.5: (base_length, extra_bits, symbol) for symbols 257..285.
LENGTH_TABLE = (
    (3, 0, 257), (4, 0, 258), (5, 0, 259), (6, 0, 260), (7, 0, 261),
    (8, 0, 262), (9, 0, 263), (10, 0, 264), (11, 1, 265), (13, 1, 266),
    (15, 1, 267), (17, 1, 268), (19, 2, 269), (23, 2, 270), (27, 2, 271),
    (31, 2, 272), (35, 3, 273), (43, 3, 274), (51, 3, 275), (59, 3, 276),
    (67, 4, 277), (83, 4, 278), (99, 4, 279), (115, 4, 280), (131, 5, 281),
    (163, 5, 282), (195, 5, 283), (227, 5, 284), (258, 0, 285),
)
LENGTH_BASES = tuple(base for base, _, _ in LENGTH_TABLE)

# RFC 1951 §3.2.5: (base_distance, extra_bits) for distance codes 0..29.
DISTANCE_TABLE = (
    (1, 0), (2, 0), (3, 0), (4, 0), (5, 1), (7, 1),
    (9, 2), (13, 2), (17, 3), (25, 3), (33, 4), (49, 4),
    (65, 5), (97, 5), (129, 6), (193, 6), (257, 7), (385, 7),
    (513, 8), (769, 8), (1025, 9), (1537, 9), (2049, 10), (3073, 10),
    (4097, 11), (6145, 11), (8193, 12), (12289, 12), (16385, 13), (24577, 13),
)
DISTANCE_BASES = tuple(base for base, _ in DISTANCE_TABLE)

FIXED_LIT_LENGTHS = (8,) * 144 + (9,) * 112 + (7,) * 24 + (8,) * 8
FIXED_DIST_LENGTHS = (5,) * 32

# -- RFC 1952 (gzip) --

GZIP_ID1 = 0x1F
GZIP_ID2 = 0x8B

GZIP_FTEXT = 0x01
GZIP_FHCRC = 0x02
GZIP_FEXTRA = 0x04
GZIP_FNAME = 0x08
GZIP_FCOMMENT = 0x10

GZIP_XFL_DEFAULT = 0
GZIP_XFL_MAX_COMPRESSION = 2

GZIP_OS_UNIX = 3
GZIP_OS_UNKNOWN = 255
