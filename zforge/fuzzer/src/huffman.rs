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

//! Canonical Huffman code construction and worst-case `ENOUGH` histograms (RFC 1951 section 3.2.2).

use crate::constants::{CL_ALPHABET_SIZE, CL_REPEAT_PREV, MAX_HUFFMAN_BITS};

/// Worst-case 286-symbol LENS histogram (root=9): `./enough 286 9 15` -> 852 entries.
pub const HIST_LITLEN_852: &[u16] = &[0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 229, 49, 1, 1, 2];
/// Apple `INFFAST_OPT` 286-symbol LENS histogram (root=10): `./enough 286 10 15` -> 1,332 entries.
pub const HIST_LITLEN_1332: &[u16] = &[0, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 229, 49, 1, 2];
/// Over-limit 288-symbol LENS histogram (`HLIT=31` / `PKZIP_BUG_WORKAROUND`): 854 entries.
pub const HIST_LITLEN_854: &[u16] = &[0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 231, 49, 1, 0, 3, 2];
/// Worst-case 30-symbol DISTS histogram (root=6): `./enough 30 6 15` -> 592 entries.
pub const HIST_DIST_592: &[u16] = &[0, 1, 1, 1, 1, 0, 0, 1, 9, 9, 1, 1, 1, 1, 1, 2];
/// Over-limit 32-symbol DISTS histogram (`HDIST=31` / `PKZIP_BUG_WORKAROUND`): 594 entries.
pub const HIST_DIST_594: &[u16] = &[0, 1, 1, 1, 0, 0, 0, 11, 9, 1, 1, 1, 1, 0, 3, 2];

/// Bit-reversed canonical Huffman codeword `(code, bits)`. `bits == 0` means unassigned.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HuffCode {
    pub code: u16,
    pub bits: u8,
}

/// Reverse the low `width` bits of `value`.
#[inline]
pub fn reverse_bits(value: u16, width: u8) -> u16 {
    if width == 0 {
        0
    } else {
        value.reverse_bits() >> (16 - width.min(16))
    }
}

pub(crate) fn canonical_next_codes(
    bit_lengths: &[u8],
) -> ([u32; (MAX_HUFFMAN_BITS as usize) + 1], usize) {
    let mut count = [0u32; (MAX_HUFFMAN_BITS as usize) + 1];
    let mut max_len = 0usize;
    for &raw_bl in bit_lengths {
        let bl = raw_bl.min(MAX_HUFFMAN_BITS) as usize;
        if bl > 0 {
            count[bl] += 1;
            max_len = max_len.max(bl);
        }
    }
    let mut next_code = [0u32; (MAX_HUFFMAN_BITS as usize) + 1];
    let mut code = 0u32;
    for bits in 1..=max_len {
        code = code.wrapping_add(count[bits - 1]).wrapping_shl(1);
        next_code[bits] = code;
    }
    (next_code, max_len)
}

/// Build bit-reversed canonical Huffman codes from per-symbol bit lengths.
pub fn canonical_codes(bit_lengths: &[u8]) -> Vec<HuffCode> {
    let (mut next_code, _) = canonical_next_codes(bit_lengths);
    bit_lengths
        .iter()
        .map(|&raw_bl| {
            let bl = raw_bl.min(MAX_HUFFMAN_BITS);
            if bl == 0 {
                HuffCode::default()
            } else {
                let c = next_code[bl as usize];
                next_code[bl as usize] = c.wrapping_add(1);
                HuffCode {
                    code: reverse_bits(c as u16, bl),
                    bits: bl,
                }
            }
        })
        .collect()
}

/// RFC 1951 section 3.2.6 fixed Huffman literal/length bit lengths (288 symbols).
pub fn fixed_lit_lengths() -> Vec<u8> {
    let mut bl = Vec::with_capacity(288);
    bl.extend(std::iter::repeat_n(8u8, 144));
    bl.extend(std::iter::repeat_n(9u8, 112));
    bl.extend(std::iter::repeat_n(7u8, 24));
    bl.extend(std::iter::repeat_n(8u8, 8));
    bl
}

/// Minimal complete code-length Huffman table (`0..=7` bits) for symbols marked in `present`.
pub(crate) fn default_cl_lengths_from_mask(
    present: [bool; CL_ALPHABET_SIZE],
) -> [u8; CL_ALPHABET_SIZE] {
    let mut used: Vec<usize> = present
        .iter()
        .enumerate()
        .filter_map(|(i, &p)| p.then_some(i))
        .collect();
    if used.len() == 1 {
        used.push(if used[0] == 0 {
            CL_REPEAT_PREV as usize
        } else {
            0
        });
    }
    let mut lengths = [0u8; CL_ALPHABET_SIZE];
    let code_lens = complete_lengths_for_n(used.len());
    for (sym, len) in used.into_iter().zip(code_lens) {
        lengths[sym] = len;
    }
    lengths
}

/// Deterministic Kraft-complete canonical bit lengths for `n` symbols.
pub fn complete_lengths_for_n(n: usize) -> Vec<u8> {
    if n <= 1 {
        return vec![1; n];
    }
    let max_bits = ((usize::BITS - (n - 1).leading_zeros()) as u8).min(MAX_HUFFMAN_BITS);
    let mut lengths = vec![max_bits; n];
    let short_count = (1usize << max_bits).saturating_sub(n);
    lengths[..short_count].fill(max_bits - 1);
    lengths
}

/// Expand `histogram[len] = count` (including `histogram[0]` unassigned slots) into bit lengths.
pub fn bits_from_histogram(histogram: &[u16]) -> Vec<u8> {
    let mut bits = Vec::new();
    for (bit_len, &count) in histogram.iter().enumerate() {
        let bl = bit_len.min(MAX_HUFFMAN_BITS as usize) as u8;
        bits.extend(std::iter::repeat_n(bl, count as usize));
    }
    bits
}
