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

//! Plaintext simulation for computing automatic zlib/gzip trailers.

use std::borrow::Cow;

use crate::{
    constants::{
        self, DEFLATE_EOB, DEFLATE_FIRST_LENGTH_CODE, DEFLATE_MAX_DISTANCE,
        DEFLATE_MAX_VALID_LENGTH_CODE, DISTANCE_TABLE, LENGTH_TABLE, MAX_PHYSICAL_HDIST,
        MAX_PHYSICAL_HLIT, MIN_HDIST, MIN_HLIT,
    },
    il::{
        cl::{default_cl_ops, expand_cl_ops_to, resolve_cl_table},
        BlockContent, BlockIL, DeflateIL, TokenIL,
    },
};

const MAX_SIM_BYTES: usize = 4 * 1024 * 1024;

fn push_copy(out: &mut Vec<u8>, len: usize, dist: usize, limit: usize) {
    let take = len.min(limit.saturating_sub(out.len()));
    for _ in 0..take {
        let b = if dist > 0 && dist <= out.len() && dist <= DEFLATE_MAX_DISTANCE as usize {
            out[out.len() - dist]
        } else {
            0
        };
        out.push(b);
    }
}

fn simulate_tokens(
    tokens: &[TokenIL],
    lit_lens: Option<&[u8]>,
    dist_lens: Option<&[u8]>,
    out: &mut Vec<u8>,
    limit: usize,
) {
    let has_sym =
        |tbl: Option<&[u8]>, sym: usize| tbl.is_none_or(|t| t.get(sym).copied().unwrap_or(0) > 0);
    for &tok in tokens {
        if out.len() >= limit {
            break;
        }
        match tok {
            TokenIL::Literal(b) => {
                if has_sym(lit_lens, b as usize) {
                    out.push(b);
                }
            }
            TokenIL::Reference { length, distance } => {
                let (lsym, _, _) = constants::encode_length(length);
                let (dsym, _, _) = constants::encode_distance(distance);
                if has_sym(lit_lens, lsym as usize) && has_sym(dist_lens, dsym as usize) {
                    let l = length
                        .clamp(constants::DEFLATE_MIN_LENGTH, constants::DEFLATE_MAX_LENGTH)
                        as usize;
                    let d = distance.clamp(
                        constants::DEFLATE_MIN_DISTANCE,
                        constants::DEFLATE_MAX_DISTANCE,
                    ) as usize;
                    push_copy(out, l, d, limit);
                }
            }
            TokenIL::RawReference {
                len_symbol,
                len_extra_bits,
                len_extra_val,
                dist_symbol,
                dist_extra_bits,
                dist_extra_val,
            } => {
                if !has_sym(lit_lens, len_symbol as usize) {
                    continue;
                }
                if len_symbol == DEFLATE_EOB {
                    break;
                }
                if len_symbol < DEFLATE_EOB {
                    out.push(len_symbol as u8);
                } else if len_symbol <= DEFLATE_MAX_VALID_LENGTH_CODE {
                    let Some(dsym) = dist_symbol else { break };
                    let Some(&(dbase, dbits)) = DISTANCE_TABLE.get(dsym as usize) else {
                        break;
                    };
                    if !has_sym(dist_lens, dsym as usize) {
                        continue;
                    }
                    let (lbase, lbits) =
                        LENGTH_TABLE[(len_symbol - DEFLATE_FIRST_LENGTH_CODE) as usize];
                    if len_extra_bits == lbits && dist_extra_bits == dbits {
                        let l = (lbase + (len_extra_val & ((1u16 << lbits) - 1))) as usize;
                        let d = (dbase + (dist_extra_val & ((1u16 << dbits) - 1))) as usize;
                        push_copy(out, l, d, limit);
                    }
                }
            }
        }
    }
}

impl BlockContent {
    pub(crate) fn decompress_into(&self, out: &mut Vec<u8>, limit: usize) {
        if out.len() >= limit {
            return;
        }
        match self {
            BlockContent::Stored {
                len_override, data, ..
            } => {
                let slice = match len_override {
                    Some(_) => data.as_slice(),
                    None => &data[..data.len().min(u16::MAX as usize)],
                };
                let take = slice.len().min(limit - out.len());
                out.extend_from_slice(&slice[..take]);
            }
            BlockContent::FixedHuffman { tokens, .. } => {
                simulate_tokens(tokens, None, None, out, limit);
            }
            BlockContent::DynamicHuffman {
                lit_len_lengths,
                dist_lengths,
                cl_lengths,
                hclen,
                cl_ops,
                tokens,
                ..
            } => {
                let hlit = lit_len_lengths.len().clamp(MIN_HLIT, MAX_PHYSICAL_HLIT);
                let hdist = dist_lengths.len().clamp(MIN_HDIST, MAX_PHYSICAL_HDIST);
                let ops = cl_ops.as_deref().map_or_else(
                    || Cow::Owned(default_cl_ops(lit_len_lengths, dist_lengths)),
                    Cow::Borrowed,
                );
                let (cl_lens, _, _) = resolve_cl_table(&ops, cl_lengths.as_ref(), *hclen);
                let (eff_lit, eff_dist) = expand_cl_ops_to(&ops, &cl_lens, hlit, hdist);
                simulate_tokens(tokens, Some(&eff_lit), Some(&eff_dist), out, limit);
            }
            BlockContent::Reserved => {}
        }
    }
}

pub(crate) fn simulate_blocks(blocks: &[BlockIL]) -> Vec<u8> {
    let mut out = Vec::new();
    for block in blocks {
        block.content.decompress_into(&mut out, MAX_SIM_BYTES);
        if block.bfinal || !block.content.is_terminated() {
            break;
        }
    }
    out
}

impl DeflateIL {
    /// Simulate plaintext decompression of this member (capped at 4 MiB).
    pub fn decompressed_data(&self) -> Vec<u8> {
        simulate_blocks(&self.blocks)
    }
}
