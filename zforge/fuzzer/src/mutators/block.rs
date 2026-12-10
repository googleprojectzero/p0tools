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

//! Structural block, token, and back-reference mutators operating on [`DeflateIL`].

use libafl_bolts::rands::Rand;

use crate::{
    constants::{
        BTYPE_DYNAMIC, BTYPE_FIXED, BTYPE_STORED, DEFLATE_FIRST_LENGTH_CODE, DEFLATE_LENGTH_SPAN,
        DEFLATE_MAX_DISTANCE, DEFLATE_MAX_LENGTH, DEFLATE_MIN_DISTANCE, DEFLATE_MIN_LENGTH,
        DEFLATE_NONCANONICAL_LEN_258_CODE, DEFLATE_NONCANONICAL_LEN_258_EXTRA,
        DEFLATE_NUM_DIST_CODES, DEFLATE_NUM_LITLEN_CODES,
    },
    generator::{biased_size, generate_block_content, generate_tokens},
    huffman::complete_lengths_for_n,
    il::{BlockContent, BlockIL, DeflateIL, TokenIL},
    util::{rand_below, set_if_changed, toggle_opt},
};

use super::huffman::{
    maximize_table, mutate_code_length_rle, mutate_hlit_hdist, mutate_huffman_lengths,
};

const MAX_BLOCKS: usize = 16;
const MAX_TOKENS_PER_BLOCK: usize = 20_000;
pub(crate) const NUM_BLOCK_MUTATORS: usize = 12;

const INTERESTING_DISTANCES: [u16; 20] = [
    1, 2, 3, 4, 8, 15, 16, 32, 64, 255, 256, 258, 1024, 4095, 4096, 4097, 16384, 16385, 32767,
    32768,
];
const INTERESTING_LENGTHS: [u16; 10] = [3, 4, 8, 10, 15, 16, 32, 127, 255, 258];

pub(super) fn pick_index<T, R: Rand>(
    rng: &mut R,
    items: &[T],
    mut pred: impl FnMut(&T) -> bool,
) -> Option<usize> {
    rng.choose((0..items.len()).filter(|&i| pred(&items[i])))
}

fn block_tokens(content: &BlockContent) -> Option<&[TokenIL]> {
    match content {
        BlockContent::FixedHuffman { tokens, .. } | BlockContent::DynamicHuffman { tokens, .. } => {
            Some(tokens)
        }
        _ => None,
    }
}

fn block_tokens_mut(content: &mut BlockContent) -> Option<&mut Vec<TokenIL>> {
    match content {
        BlockContent::FixedHuffman { tokens, .. } | BlockContent::DynamicHuffman { tokens, .. } => {
            Some(tokens)
        }
        _ => None,
    }
}

pub(crate) fn apply_block_mutator<R: Rand>(idx: usize, rng: &mut R, il: &mut DeflateIL) -> bool {
    match idx {
        0 => mutate_huffman_lengths(rng, il),
        1 => mutate_code_length_rle(rng, il),
        2 => mutate_hlit_hdist(rng, il),
        3 => mutate_backref(rng, il),
        4 => insert_block(rng, il),
        5 => remove_block(rng, il),
        6 => change_block_type(rng, il),
        7 => insert_generated_tokens(rng, il),
        8 => duplicate_or_delete_tokens(rng, il),
        9 => maximize_table(rng, il),
        10 => split_block(rng, il),
        11 => mutate_block_framing(rng, il),
        _ => false,
    }
}

fn perturb_u16<R: Rand>(rng: &mut R, val: u16, min: u16, max: u16) -> u16 {
    let delta = (rand_below(rng, 4) + 1) as u16;
    if rand_below(rng, 2) == 0 {
        val.saturating_add(delta)
    } else {
        val.saturating_sub(delta)
    }
    .clamp(min, max)
}

fn mutate_backref<R: Rand>(rng: &mut R, il: &mut DeflateIL) -> bool {
    let (mut picked, mut seen) = (None, 0usize);
    for (bi, blk) in il.blocks.iter().enumerate() {
        let Some(tokens) = block_tokens(&blk.content) else {
            continue;
        };
        for (ti, tok) in tokens.iter().enumerate() {
            if matches!(
                tok,
                TokenIL::Reference { .. } | TokenIL::RawReference { .. }
            ) {
                seen += 1;
                if rand_below(rng, seen) == 0 {
                    picked = Some((bi, ti));
                }
            }
        }
    }
    let Some((bi, ti)) = picked else {
        return false;
    };
    let Some(tokens) = block_tokens_mut(&mut il.blocks[bi].content) else {
        return false;
    };
    let new_tok = if rand_below(rng, 7) < 4 {
        let (mut length, mut distance) = match tokens[ti] {
            TokenIL::Reference { length, distance } => (length, distance),
            _ => (DEFLATE_MIN_LENGTH, DEFLATE_MIN_DISTANCE),
        };
        match rand_below(rng, 6) {
            0 => distance = INTERESTING_DISTANCES[rand_below(rng, INTERESTING_DISTANCES.len())],
            1 => length = INTERESTING_LENGTHS[rand_below(rng, INTERESTING_LENGTHS.len())],
            2 => distance = (rand_below(rng, DEFLATE_MAX_DISTANCE as usize) + 1) as u16,
            3 => {
                length = (rand_below(rng, DEFLATE_LENGTH_SPAN) + DEFLATE_MIN_LENGTH as usize) as u16
            }
            4 => distance = perturb_u16(rng, distance, DEFLATE_MIN_DISTANCE, DEFLATE_MAX_DISTANCE),
            _ => length = perturb_u16(rng, length, DEFLATE_MIN_LENGTH, DEFLATE_MAX_LENGTH),
        }
        TokenIL::Reference { length, distance }
    } else {
        match rand_below(rng, 3) {
            0 => TokenIL::RawReference {
                len_symbol: DEFLATE_NONCANONICAL_LEN_258_CODE,
                len_extra_bits: 5,
                len_extra_val: DEFLATE_NONCANONICAL_LEN_258_EXTRA,
                dist_symbol: Some(0),
                dist_extra_bits: 0,
                dist_extra_val: 0,
            },
            1 => TokenIL::RawReference {
                len_symbol: DEFLATE_NUM_LITLEN_CODES as u16 + rand_below(rng, 2) as u16,
                len_extra_bits: 0,
                len_extra_val: 0,
                dist_symbol: None,
                dist_extra_bits: 0,
                dist_extra_val: 0,
            },
            _ => TokenIL::RawReference {
                len_symbol: DEFLATE_FIRST_LENGTH_CODE,
                len_extra_bits: 0,
                len_extra_val: 0,
                dist_symbol: Some(DEFLATE_NUM_DIST_CODES as u8 + rand_below(rng, 2) as u8),
                dist_extra_bits: 0,
                dist_extra_val: 0,
            },
        }
    };
    set_if_changed(&mut tokens[ti], new_tok)
}

fn insert_block<R: Rand>(rng: &mut R, il: &mut DeflateIL) -> bool {
    if il.blocks.len() >= MAX_BLOCKS {
        return false;
    }
    let content = generate_block_content(rng);
    for b in &mut il.blocks {
        b.bfinal = false;
    }
    let pos = rand_below(rng, il.blocks.len() + 1);
    il.blocks.insert(
        pos,
        BlockIL {
            bfinal: false,
            content,
        },
    );
    if let Some(last) = il.blocks.last_mut() {
        last.bfinal = true;
    }
    true
}

fn remove_block<R: Rand>(rng: &mut R, il: &mut DeflateIL) -> bool {
    if il.blocks.len() <= 1 {
        return false;
    }
    let idx = rand_below(rng, il.blocks.len());
    il.blocks.remove(idx);
    if let Some(last) = il.blocks.last_mut() {
        last.bfinal = true;
    }
    true
}

fn change_block_type<R: Rand>(rng: &mut R, il: &mut DeflateIL) -> bool {
    if il.blocks.is_empty() {
        return false;
    }
    let idx = rand_below(rng, il.blocks.len());
    let candidates: &[u8] = match &il.blocks[idx].content {
        BlockContent::Stored { .. } => &[BTYPE_FIXED, BTYPE_DYNAMIC],
        BlockContent::FixedHuffman { .. } => &[BTYPE_STORED, BTYPE_DYNAMIC],
        BlockContent::DynamicHuffman { .. } => &[BTYPE_STORED, BTYPE_FIXED],
        BlockContent::Reserved => &[BTYPE_STORED, BTYPE_FIXED, BTYPE_DYNAMIC],
    };
    let new_type = candidates[rand_below(rng, candidates.len())];
    let limit = if new_type == BTYPE_STORED {
        u16::MAX as usize
    } else {
        MAX_TOKENS_PER_BLOCK
    };
    let mut data = Vec::new();
    il.blocks[idx].content.decompress_into(&mut data, limit);
    il.blocks[idx].content = match new_type {
        BTYPE_STORED => BlockContent::stored(data),
        BTYPE_FIXED => BlockContent::fixed(data.into_iter().map(TokenIL::Literal).collect()),
        _ => BlockContent::dynamic(
            complete_lengths_for_n(DEFLATE_NUM_LITLEN_CODES),
            complete_lengths_for_n(DEFLATE_NUM_DIST_CODES),
            data.into_iter().map(TokenIL::Literal).collect(),
        ),
    };
    true
}

fn insert_generated_tokens<R: Rand>(rng: &mut R, il: &mut DeflateIL) -> bool {
    let Some(idx) = pick_index(rng, &il.blocks, |b| block_tokens(&b.content).is_some()) else {
        return false;
    };
    let Some(tokens) = block_tokens_mut(&mut il.blocks[idx].content) else {
        return false;
    };
    let headroom = MAX_TOKENS_PER_BLOCK.saturating_sub(tokens.len());
    if headroom == 0 {
        return false;
    }
    let new_tokens = if rand_below(rng, 8) == 0 && headroom >= 2 {
        let reps = (rand_below(rng, 16) + 1).min(headroom - 1);
        let distance = INTERESTING_DISTANCES[rand_below(rng, INTERESTING_DISTANCES.len())];
        let length = INTERESTING_LENGTHS[rand_below(rng, INTERESTING_LENGTHS.len())];
        let tail = rand_below(rng, (headroom - reps).min(64)) + 1;
        let mut burst = vec![TokenIL::Reference { length, distance }; reps];
        burst.extend((0..tail).map(|_| TokenIL::Literal(rand_below(rng, 256) as u8)));
        burst
    } else {
        let n = (biased_size(rng, headroom.min(4097)) + 1).min(headroom);
        generate_tokens(rng, n)
    };
    let pos = rand_below(rng, tokens.len() + 1);
    tokens.splice(pos..pos, new_tokens);
    true
}

fn duplicate_or_delete_tokens<R: Rand>(rng: &mut R, il: &mut DeflateIL) -> bool {
    let Some(idx) = pick_index(rng, &il.blocks, |b| {
        block_tokens(&b.content).is_some_and(|t| !t.is_empty())
    }) else {
        return false;
    };
    let Some(tokens) = block_tokens_mut(&mut il.blocks[idx].content) else {
        return false;
    };
    if rand_below(rng, 2) == 0 && tokens.len() < MAX_TOKENS_PER_BLOCK {
        let headroom = MAX_TOKENS_PER_BLOCK - tokens.len();
        let start = rand_below(rng, tokens.len());
        let slice_len = rand_below(rng, (tokens.len() - start).min(64).min(headroom)) + 1;
        let slice = tokens[start..start + slice_len].to_vec();
        let reps = rand_below(rng, (headroom / slice_len).min(16)) + 1;
        let dst = rand_below(rng, tokens.len() + 1);
        let mut insert = Vec::with_capacity(slice_len * reps);
        for _ in 0..reps {
            insert.extend_from_slice(&slice);
        }
        tokens.splice(dst..dst, insert);
    } else {
        let start = rand_below(rng, tokens.len());
        let del_len = rand_below(rng, (tokens.len() - start).min(256)) + 1;
        tokens.drain(start..start + del_len);
    }
    true
}

fn split_block<R: Rand>(rng: &mut R, il: &mut DeflateIL) -> bool {
    if il.blocks.len() >= MAX_BLOCKS {
        return false;
    }
    let Some(idx) = pick_index(rng, &il.blocks, |b| match &b.content {
        BlockContent::FixedHuffman { tokens, .. } | BlockContent::DynamicHuffman { tokens, .. } => {
            tokens.len() >= 2
        }
        BlockContent::Stored { data, .. } => data.len() >= 2,
        BlockContent::Reserved => false,
    }) else {
        return false;
    };
    let new_content = match &mut il.blocks[idx].content {
        BlockContent::FixedHuffman { tokens, has_eob } => {
            let split = rand_below(rng, tokens.len() - 1) + 1;
            let rest = tokens.split_off(split);
            BlockContent::FixedHuffman {
                tokens: rest,
                has_eob: std::mem::replace(has_eob, true),
            }
        }
        BlockContent::DynamicHuffman {
            lit_len_lengths,
            dist_lengths,
            cl_lengths,
            hclen,
            cl_ops,
            tokens,
            has_eob,
        } => {
            let split = rand_below(rng, tokens.len() - 1) + 1;
            let rest = tokens.split_off(split);
            BlockContent::DynamicHuffman {
                lit_len_lengths: lit_len_lengths.clone(),
                dist_lengths: dist_lengths.clone(),
                cl_lengths: *cl_lengths,
                hclen: *hclen,
                cl_ops: cl_ops.clone(),
                tokens: rest,
                has_eob: std::mem::replace(has_eob, true),
            }
        }
        BlockContent::Stored {
            data,
            len_override,
            nlen_override,
            ..
        } => {
            let split = rand_below(rng, data.len() - 1) + 1;
            let rest = data.split_off(split);
            *len_override = None;
            *nlen_override = None;
            BlockContent::stored(rest)
        }
        BlockContent::Reserved => return false,
    };
    let was_final = std::mem::replace(&mut il.blocks[idx].bfinal, false);
    il.blocks.insert(
        idx + 1,
        BlockIL {
            bfinal: was_final,
            content: new_content,
        },
    );
    true
}

fn mutate_block_framing<R: Rand>(rng: &mut R, il: &mut DeflateIL) -> bool {
    if il.blocks.is_empty() {
        return false;
    }
    let idx = rand_below(rng, il.blocks.len());
    let block = &mut il.blocks[idx];
    match &mut block.content {
        BlockContent::Stored {
            align_pad,
            len_override,
            nlen_override,
            data,
        } => match rand_below(rng, 5) {
            0 => {
                toggle_opt(nlen_override, || data.len().min(u16::MAX as usize) as u16);
                true
            }
            1 => {
                toggle_opt(len_override, || {
                    rand_below(rng, u16::MAX as usize + 1) as u16
                });
                true
            }
            2 => set_if_changed(align_pad, rand_below(rng, 128) as u8),
            3 => {
                if !data.is_empty() && rand_below(rng, 2) == 0 {
                    let pos = rand_below(rng, data.len());
                    set_if_changed(&mut data[pos], rand_below(rng, 256) as u8)
                } else {
                    let target = biased_size(rng, u16::MAX as usize);
                    if target == data.len() {
                        return false;
                    }
                    data.resize(target, rand_below(rng, 256) as u8);
                    true
                }
            }
            _ => {
                block.bfinal = !block.bfinal;
                true
            }
        },
        BlockContent::FixedHuffman { has_eob, .. }
        | BlockContent::DynamicHuffman { has_eob, .. } => {
            if rand_below(rng, 2) == 0 {
                *has_eob = !*has_eob;
            } else {
                block.bfinal = !block.bfinal;
            }
            true
        }
        BlockContent::Reserved => {
            block.bfinal = !block.bfinal;
            true
        }
    }
}
