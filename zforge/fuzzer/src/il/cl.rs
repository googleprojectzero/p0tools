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

//! Dynamic Huffman code-length (CL) table resolution and RLE expansion (RFC 1951 section 3.2.7).

use crate::{
    constants::{
        cl_repeat_spec, CL_ALPHABET_SIZE, CL_ORDER, CL_REPEAT_PREV, CL_REPEAT_ZERO_LONG,
        CL_REPEAT_ZERO_SHORT, MAX_CL_BITS, MAX_HUFFMAN_BITS, MAX_PHYSICAL_HDIST, MAX_PHYSICAL_HLIT,
        MIN_HCLEN, MIN_HDIST, MIN_HLIT,
    },
    huffman::default_cl_lengths_from_mask,
    il::CodeLengthOp,
};

#[inline]
pub(crate) fn cl_op_symbol(op: CodeLengthOp) -> u8 {
    match op {
        CodeLengthOp::Literal(v) => v.min(MAX_HUFFMAN_BITS),
        CodeLengthOp::RepeatPrev(_) => CL_REPEAT_PREV,
        CodeLengthOp::RepeatZeroShort(_) => CL_REPEAT_ZERO_SHORT,
        CodeLengthOp::RepeatZeroLong(_) => CL_REPEAT_ZERO_LONG,
        CodeLengthOp::Truncated { sym, .. } => match sym {
            CL_REPEAT_PREV..=CL_REPEAT_ZERO_LONG => sym,
            _ => CL_REPEAT_PREV,
        },
    }
}

/// Resolve `(cl_lens, cl_ordered, hclen)` for a dynamic block, zeroing symbols omitted past `hclen`.
pub(crate) fn resolve_cl_table(
    ops: &[CodeLengthOp],
    cl_lengths: Option<&[u8; CL_ALPHABET_SIZE]>,
    hclen_override: Option<u8>,
) -> ([u8; CL_ALPHABET_SIZE], [u8; CL_ALPHABET_SIZE], usize) {
    let mut cl_lens = cl_lengths.copied().unwrap_or_else(|| {
        let mut present = [false; CL_ALPHABET_SIZE];
        for &op in ops {
            present[cl_op_symbol(op) as usize] = true;
            if matches!(op, CodeLengthOp::Truncated { .. }) {
                break;
            }
        }
        default_cl_lengths_from_mask(present)
    });
    for len in &mut cl_lens {
        *len = (*len).min(MAX_CL_BITS);
    }

    let mut cl_ordered = [0u8; CL_ALPHABET_SIZE];
    for (i, &sym) in CL_ORDER.iter().enumerate() {
        cl_ordered[i] = cl_lens[sym];
    }
    let hclen = match hclen_override {
        Some(h) => (h as usize).clamp(MIN_HCLEN, CL_ALPHABET_SIZE),
        None => {
            let mut h = CL_ALPHABET_SIZE;
            while h > MIN_HCLEN && cl_ordered[h - 1] == 0 {
                h -= 1;
            }
            h
        }
    };
    for &sym in &CL_ORDER[hclen..CL_ALPHABET_SIZE] {
        cl_lens[sym] = 0;
    }
    (cl_lens, cl_ordered, hclen)
}

/// Build literal `CodeLengthOp` entries for clamped `(hlit, hdist)`.
pub(crate) fn default_cl_ops(lit_len_lengths: &[u8], dist_lengths: &[u8]) -> Vec<CodeLengthOp> {
    let hlit = lit_len_lengths.len().clamp(MIN_HLIT, MAX_PHYSICAL_HLIT);
    let hdist = dist_lengths.len().clamp(MIN_HDIST, MAX_PHYSICAL_HDIST);
    let mut ops = Vec::with_capacity(hlit + hdist);
    for (slice, count) in [(lit_len_lengths, hlit), (dist_lengths, hdist)] {
        for i in 0..count {
            let v = slice.get(i).copied().unwrap_or(0).min(MAX_HUFFMAN_BITS);
            ops.push(CodeLengthOp::Literal(v));
        }
    }
    ops
}

/// Expand `ops` into `(lit_len_lengths, dist_lengths)` padded to `(hlit, hdist)`,
/// skipping ops whose CL symbol has length 0.
pub(crate) fn expand_cl_ops_to(
    ops: &[CodeLengthOp],
    cl_lens: &[u8; CL_ALPHABET_SIZE],
    hlit: usize,
    hdist: usize,
) -> (Vec<u8>, Vec<u8>) {
    let total = hlit + hdist;
    let mut out = Vec::with_capacity(total);
    for &op in ops {
        if cl_lens[cl_op_symbol(op) as usize] == 0 {
            continue;
        }
        if out.len() >= total {
            break;
        }
        let rem = total - out.len();
        let (fill, count) = match op {
            CodeLengthOp::Literal(v) => {
                out.push(v.min(MAX_HUFFMAN_BITS));
                continue;
            }
            CodeLengthOp::RepeatPrev(cnt) => {
                let (_, lo, hi) = cl_repeat_spec(CL_REPEAT_PREV);
                (out.last().copied().unwrap_or(0), cnt.clamp(lo, hi) as usize)
            }
            CodeLengthOp::RepeatZeroShort(cnt) => {
                let (_, lo, hi) = cl_repeat_spec(CL_REPEAT_ZERO_SHORT);
                (0u8, cnt.clamp(lo, hi) as usize)
            }
            CodeLengthOp::RepeatZeroLong(cnt) => {
                let (_, lo, hi) = cl_repeat_spec(CL_REPEAT_ZERO_LONG);
                (0u8, cnt.clamp(lo, hi) as usize)
            }
            CodeLengthOp::Truncated { .. } => break,
        };
        out.extend(std::iter::repeat_n(fill, count.min(rem)));
    }
    out.resize(total, 0);
    let dist_lens = out.split_off(hlit);
    (out, dist_lens)
}
