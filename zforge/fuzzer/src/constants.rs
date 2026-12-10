// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Format constants and RFC 1950 / 1951 / 1952 encoding tables.

pub const CM_DEFLATE: u8 = 8;
pub const CINFO_32K: u8 = 7;
pub const FLEVEL_DEFAULT: u8 = 2;
pub const ZLIB_FDICT_MASK: u8 = 0x20;
pub const ZLIB_FCHECK_MASK: u8 = 0x1F;
pub const ZLIB_FCHECK_MOD: u16 = 31;
pub const ZLIB_HEADER_LEN: usize = 2;
pub const ZLIB_DICT_ID_LEN: usize = 4;
pub const ZLIB_TRAILER_LEN: usize = 4;

pub const GZIP_ID1: u8 = 0x1F;
pub const GZIP_ID2: u8 = 0x8B;
pub const GZIP_HEADER_LEN: usize = 10;
pub const GZIP_TRAILER_LEN: usize = 8;
pub const GZIP_FLG_FHCRC: u8 = 1 << 1;
pub const GZIP_FLG_FEXTRA: u8 = 1 << 2;
pub const GZIP_FLG_FNAME: u8 = 1 << 3;
pub const GZIP_FLG_FCOMMENT: u8 = 1 << 4;

pub const BTYPE_STORED: u8 = 0b00;
pub const BTYPE_FIXED: u8 = 0b01;
pub const BTYPE_DYNAMIC: u8 = 0b10;
pub const BTYPE_RESERVED: u8 = 0b11;

pub const DEFLATE_EOB: u16 = 256;
pub const DEFLATE_FIRST_LENGTH_CODE: u16 = 257;
pub const DEFLATE_MAX_VALID_LENGTH_CODE: u16 = 285;
pub const DEFLATE_NONCANONICAL_LEN_258_CODE: u16 = 284;
pub const DEFLATE_NONCANONICAL_LEN_258_EXTRA: u16 = 31;

pub const MIN_HLIT: usize = 257;
pub const DEFLATE_NUM_LITLEN_CODES: usize = 286;
pub const MAX_PHYSICAL_HLIT: usize = 288;
pub const MIN_HDIST: usize = 1;
pub const DEFLATE_NUM_DIST_CODES: usize = 30;
pub const MAX_PHYSICAL_HDIST: usize = 32;

pub const CL_ALPHABET_SIZE: usize = 19;
pub const MIN_HCLEN: usize = 4;

pub const FIXED_DIST_BITS: u8 = 5;
pub const FIXED_DIST_MASK: u8 = 0x1F;

pub const CL_REPEAT_PREV: u8 = 16;
pub const CL_REPEAT_ZERO_SHORT: u8 = 17;
pub const CL_REPEAT_ZERO_LONG: u8 = 18;

pub const DEFLATE_MIN_LENGTH: u16 = 3;
pub const DEFLATE_MAX_LENGTH: u16 = 258;
pub(crate) const DEFLATE_LENGTH_SPAN: usize =
    (DEFLATE_MAX_LENGTH - DEFLATE_MIN_LENGTH + 1) as usize;
pub const DEFLATE_MIN_DISTANCE: u16 = 1;
pub const DEFLATE_MAX_DISTANCE: u16 = 32768;

pub const MAX_HUFFMAN_BITS: u8 = 15;
pub const MAX_CL_BITS: u8 = 7;

/// `(extra_bits, min_count, max_count)` for RFC 1951 RLE symbols `16..=18`.
#[inline]
pub(crate) const fn cl_repeat_spec(sym: u8) -> (u8, u8, u8) {
    match sym {
        CL_REPEAT_PREV => (2, 3, 6),
        CL_REPEAT_ZERO_SHORT => (3, 3, 10),
        _ => (7, 11, 138),
    }
}

/// `(base_length, extra_bits)` for length symbols `257..=285`.
pub const LENGTH_TABLE: [(u16, u8); 29] = [
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 0),
    (11, 1),
    (13, 1),
    (15, 1),
    (17, 1),
    (19, 2),
    (23, 2),
    (27, 2),
    (31, 2),
    (35, 3),
    (43, 3),
    (51, 3),
    (59, 3),
    (67, 4),
    (83, 4),
    (99, 4),
    (115, 4),
    (131, 5),
    (163, 5),
    (195, 5),
    (227, 5),
    (258, 0),
];

/// `(base_distance, extra_bits)` for distance symbols `0..=29`.
pub const DISTANCE_TABLE: [(u16, u8); 30] = [
    (1, 0),
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 1),
    (7, 1),
    (9, 2),
    (13, 2),
    (17, 3),
    (25, 3),
    (33, 4),
    (49, 4),
    (65, 5),
    (97, 5),
    (129, 6),
    (193, 6),
    (257, 7),
    (385, 7),
    (513, 8),
    (769, 8),
    (1025, 9),
    (1537, 9),
    (2049, 10),
    (3073, 10),
    (4097, 11),
    (6145, 11),
    (8193, 12),
    (12289, 12),
    (16385, 13),
    (24577, 13),
];

/// Code-length alphabet wire order (RFC 1951 section 3.2.7).
pub const CL_ORDER: [usize; CL_ALPHABET_SIZE] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Encode a match length (`3..=258`, clamped) into `(symbol, extra_bits, extra_value)`.
pub fn encode_length(length: u16) -> (u16, u8, u16) {
    let clamped = length.clamp(DEFLATE_MIN_LENGTH, DEFLATE_MAX_LENGTH);
    let idx = LENGTH_TABLE
        .partition_point(|&(base, _)| base <= clamped)
        .saturating_sub(1);
    let (base, extra) = LENGTH_TABLE[idx];
    (
        DEFLATE_FIRST_LENGTH_CODE + idx as u16,
        extra,
        clamped - base,
    )
}

/// Encode a distance (`1..=32768`, clamped) into `(dist_symbol, extra_bits, extra_value)`.
pub fn encode_distance(distance: u16) -> (u8, u8, u16) {
    let clamped = distance.clamp(DEFLATE_MIN_DISTANCE, DEFLATE_MAX_DISTANCE);
    let idx = DISTANCE_TABLE
        .partition_point(|&(base, _)| base <= clamped)
        .saturating_sub(1);
    let (base, extra) = DISTANCE_TABLE[idx];
    (idx as u8, extra, clamped - base)
}

/// Compute the RFC 1950 5-bit `FCHECK` field so `(cmf << 8 | flg) % 31 == 0`.
pub fn zlib_fcheck(cmf: u8, flg_without_fcheck: u8) -> u8 {
    let base = ((cmf as u16) << 8) | ((flg_without_fcheck & 0xE0) as u16);
    ((ZLIB_FCHECK_MOD - (base % ZLIB_FCHECK_MOD)) % ZLIB_FCHECK_MOD) as u8
}
