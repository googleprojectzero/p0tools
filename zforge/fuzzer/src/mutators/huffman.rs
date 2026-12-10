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

//! Dynamic Huffman table, code-length (`cl_lengths`/`HCLEN`), and CL RLE mutators.

use std::borrow::Cow;

use libafl_bolts::rands::Rand;

use crate::{
    constants::{
        cl_repeat_spec, CL_ALPHABET_SIZE, CL_REPEAT_PREV, CL_REPEAT_ZERO_LONG,
        CL_REPEAT_ZERO_SHORT, MAX_CL_BITS, MAX_HUFFMAN_BITS, MAX_PHYSICAL_HDIST, MAX_PHYSICAL_HLIT,
        MIN_HCLEN, MIN_HDIST, MIN_HLIT,
    },
    generator::histogram_lengths_maybe_shuffled,
    huffman::{HIST_DIST_592, HIST_DIST_594, HIST_LITLEN_1332, HIST_LITLEN_852, HIST_LITLEN_854},
    il::{
        cl::{default_cl_ops, resolve_cl_table},
        BlockContent, CodeLengthOp, DeflateIL,
    },
    util::{rand_below, set_if_changed},
};

use super::block::pick_index;

fn pick_dynamic_block<'a, R: Rand>(
    rng: &mut R,
    il: &'a mut DeflateIL,
) -> Option<&'a mut BlockContent> {
    let idx = pick_index(rng, &il.blocks, |b| {
        matches!(b.content, BlockContent::DynamicHuffman { .. })
    })?;
    Some(&mut il.blocks[idx].content)
}

fn rand_repeat_op<R: Rand>(rng: &mut R, sym: u8) -> CodeLengthOp {
    let (_, lo, hi) = cl_repeat_spec(sym);
    let count = lo + rand_below(rng, (hi - lo) as usize + 1) as u8;
    match sym {
        CL_REPEAT_PREV => CodeLengthOp::RepeatPrev(count),
        CL_REPEAT_ZERO_SHORT => CodeLengthOp::RepeatZeroShort(count),
        _ => CodeLengthOp::RepeatZeroLong(count),
    }
}

/// Kraft-preserving swap, leaf split `(l, 0) -> (l+1, l+1)`, or leaf merge `(l, l) -> (l-1, 0)`.
fn mutate_kraft_balanced<R: Rand>(rng: &mut R, target: &mut [u8], max_bits: u8) -> bool {
    if target.len() < 2 {
        return false;
    }
    match rand_below(rng, 3) {
        0 => {
            let a = rand_below(rng, target.len());
            let val_a = target[a];
            let Some(b) = pick_index(rng, target, |&v| v != val_a) else {
                return false;
            };
            target.swap(a, b);
            true
        }
        1 => {
            let src = pick_index(rng, target, |&v| (1..max_bits).contains(&v));
            let dst = pick_index(rng, target, |&v| v == 0);
            let (Some(a), Some(b)) = (src, dst) else {
                return false;
            };
            target[a] += 1;
            target[b] = target[a];
            true
        }
        _ => {
            let Some(a) = pick_index(rng, target, |&v| (2..=max_bits).contains(&v)) else {
                return false;
            };
            let len = target[a];
            let Some(b) = rng.choose((0..target.len()).filter(|&i| i != a && target[i] == len))
            else {
                return false;
            };
            target[a] -= 1;
            target[b] = 0;
            true
        }
    }
}

pub(super) fn mutate_huffman_lengths<R: Rand>(rng: &mut R, il: &mut DeflateIL) -> bool {
    let Some(BlockContent::DynamicHuffman {
        lit_len_lengths,
        dist_lengths,
        cl_lengths,
        hclen,
        cl_ops,
        ..
    }) = pick_dynamic_block(rng, il)
    else {
        return false;
    };
    let target = if rand_below(rng, 3) == 0 {
        dist_lengths
    } else {
        lit_len_lengths
    };
    if target.is_empty() {
        return false;
    }
    let changed = if rand_below(rng, 2) == 0 {
        mutate_kraft_balanced(rng, target, MAX_HUFFMAN_BITS)
    } else {
        let mut edited = false;
        for _ in 0..=rand_below(rng, 5) {
            let sym = rand_below(rng, target.len());
            let old = target[sym];
            let new_val = match rand_below(rng, 4) {
                0 => old.saturating_add(1).min(MAX_HUFFMAN_BITS),
                1 => old.saturating_sub(1),
                2 => (rand_below(rng, MAX_HUFFMAN_BITS as usize) + 1) as u8,
                _ => 0,
            };
            edited |= set_if_changed(&mut target[sym], new_val);
        }
        edited
    };
    if changed {
        *cl_ops = None;
        *cl_lengths = None;
        *hclen = None;
    }
    changed
}

pub(super) fn mutate_code_length_rle<R: Rand>(rng: &mut R, il: &mut DeflateIL) -> bool {
    const REPEAT_SYMS: [u8; 3] = [CL_REPEAT_PREV, CL_REPEAT_ZERO_SHORT, CL_REPEAT_ZERO_LONG];
    let Some(BlockContent::DynamicHuffman {
        lit_len_lengths,
        dist_lengths,
        cl_lengths,
        hclen,
        cl_ops,
        ..
    }) = pick_dynamic_block(rng, il)
    else {
        return false;
    };
    let choice = rand_below(rng, 6);
    if choice == 5 {
        let mut table = cl_lengths.unwrap_or_else(|| {
            let ops = cl_ops.as_deref().map_or_else(
                || Cow::Owned(default_cl_ops(lit_len_lengths, dist_lengths)),
                Cow::Borrowed,
            );
            resolve_cl_table(&ops, None, *hclen).0
        });
        let mut changed = cl_lengths.is_none();
        if rand_below(rng, 2) == 0 {
            for _ in 0..=rand_below(rng, 3) {
                changed |= mutate_kraft_balanced(rng, &mut table, MAX_CL_BITS);
            }
        } else {
            for _ in 0..=rand_below(rng, 4) {
                let sym = rand_below(rng, CL_ALPHABET_SIZE);
                let val = rand_below(rng, MAX_CL_BITS as usize + 1) as u8;
                changed |= set_if_changed(&mut table[sym], val);
            }
        }
        if changed {
            *cl_lengths = Some(table);
        }
        return changed;
    }
    if choice == 4 {
        let new_h = Some((MIN_HCLEN + rand_below(rng, CL_ALPHABET_SIZE - MIN_HCLEN + 1)) as u8);
        return set_if_changed(hclen, new_h);
    }
    if choice == 3 && cl_ops.as_ref().is_some_and(Vec::is_empty) {
        return false;
    }
    let ops = cl_ops.get_or_insert_with(|| default_cl_ops(lit_len_lengths, dist_lengths));
    if let Some(pos) = ops
        .iter()
        .position(|op| matches!(op, CodeLengthOp::Truncated { .. }))
    {
        ops.truncate(pos);
    }
    match choice {
        0 => ops.insert(0, rand_repeat_op(rng, CL_REPEAT_PREV)),
        1 => {
            ops.pop();
            ops.push(rand_repeat_op(rng, CL_REPEAT_ZERO_LONG));
        }
        2 => {
            let pos = rand_below(rng, ops.len() + 1);
            let sym = REPEAT_SYMS[rand_below(rng, REPEAT_SYMS.len())];
            ops.insert(pos, rand_repeat_op(rng, sym));
        }
        _ if !ops.is_empty() => {
            let new_len = rand_below(rng, ops.len());
            ops.truncate(new_len);
        }
        _ => {}
    }
    *cl_lengths = None;
    true
}

pub(super) fn mutate_hlit_hdist<R: Rand>(rng: &mut R, il: &mut DeflateIL) -> bool {
    let Some(BlockContent::DynamicHuffman {
        lit_len_lengths,
        dist_lengths,
        cl_lengths,
        hclen,
        cl_ops,
        ..
    }) = pick_dynamic_block(rng, il)
    else {
        return false;
    };
    let (vec, min_len, max_len) = if rand_below(rng, 2) == 0 {
        (lit_len_lengths, MIN_HLIT, MAX_PHYSICAL_HLIT)
    } else {
        (dist_lengths, MIN_HDIST, MAX_PHYSICAL_HDIST)
    };
    let new_len = match rand_below(rng, 4) {
        0 => max_len - 1,
        1 => max_len,
        2 => min_len,
        _ => min_len + rand_below(rng, max_len - min_len + 1),
    };
    if new_len == vec.len() {
        return false;
    }
    vec.resize(new_len, 0);
    *cl_ops = None;
    *cl_lengths = None;
    *hclen = None;
    true
}

pub(super) fn maximize_table<R: Rand>(rng: &mut R, il: &mut DeflateIL) -> bool {
    let Some(BlockContent::DynamicHuffman {
        lit_len_lengths,
        dist_lengths,
        cl_lengths,
        hclen,
        cl_ops,
        ..
    }) = pick_dynamic_block(rng, il)
    else {
        return false;
    };
    let (new_lit, new_dist) = match rand_below(rng, 4) {
        0 => (
            histogram_lengths_maybe_shuffled(rng, HIST_LITLEN_852),
            histogram_lengths_maybe_shuffled(rng, HIST_DIST_592),
        ),
        1 => (
            histogram_lengths_maybe_shuffled(rng, HIST_LITLEN_1332),
            histogram_lengths_maybe_shuffled(rng, HIST_DIST_592),
        ),
        2 => (
            histogram_lengths_maybe_shuffled(rng, HIST_LITLEN_854),
            histogram_lengths_maybe_shuffled(rng, HIST_DIST_594),
        ),
        _ => (
            histogram_lengths_maybe_shuffled(rng, HIST_LITLEN_852),
            vec![1u8],
        ),
    };
    *lit_len_lengths = new_lit;
    *dist_lengths = new_dist;
    *cl_ops = None;
    *cl_lengths = None;
    *hclen = None;
    true
}
