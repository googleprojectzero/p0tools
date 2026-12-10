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

//! Format-aware envelope mutators for raw, zlib (RFC 1950), and gzip (RFC 1952) framing.

use libafl_bolts::rands::Rand;

use crate::{
    constants::{
        CM_DEFLATE, GZIP_FLG_FCOMMENT, GZIP_FLG_FEXTRA, GZIP_FLG_FHCRC, GZIP_FLG_FNAME,
        GZIP_TRAILER_LEN, ZLIB_DICT_ID_LEN, ZLIB_TRAILER_LEN,
    },
    generator::{biased_size, generate_with_format},
    il::{DeflateIL, GzipExtraSubfield, OutputFormat, StreamEnvelope},
    util::{rand_below, set_if_changed, toggle_opt},
};

const MAX_GENERATED_MEMBERS: usize = 4;
const INTERESTING_FEXTRA_LENS: [u16; 10] = [0, 1, 3, 4, 4095, 4096, 4097, 0x8000, 0xFFFC, u16::MAX];

fn pick_fextra_len<R: Rand>(rng: &mut R) -> u16 {
    if rand_below(rng, 2) == 0 {
        INTERESTING_FEXTRA_LENS[rand_below(rng, INTERESTING_FEXTRA_LENS.len())]
    } else {
        rand_below(rng, u16::MAX as usize + 1) as u16
    }
}

fn mutate_gzip_cstr<R: Rand>(
    rng: &mut R,
    flg: &mut u8,
    flag_bit: u8,
    fill: u8,
    bytes: &mut Option<Vec<u8>>,
    terminated: &mut bool,
) -> bool {
    *flg |= flag_bit;
    let max_len = if rand_below(rng, 8) == 0 { 4100 } else { 128 };
    let byte = if rand_below(rng, 4) == 0 {
        (rand_below(rng, 255) + 1) as u8
    } else {
        fill
    };
    *bytes = Some(vec![byte; biased_size(rng, max_len)]);
    *terminated = rand_below(rng, 4) != 0;
    true
}

/// Format-aware envelope mutator. Switches between `Raw`, `Zlib`, and `Gzip`
/// only when `format == OutputFormat::Auto && allow_chain`.
pub(crate) fn mutate_envelope<R: Rand>(
    rng: &mut R,
    il: &mut DeflateIL,
    format: OutputFormat,
    allow_chain: bool,
) -> bool {
    let can_switch = matches!(format, OutputFormat::Auto) && allow_chain;
    match &mut il.envelope {
        StreamEnvelope::Raw => {
            if can_switch {
                match rand_below(rng, 3) {
                    0 => {
                        il.next_member = None;
                        il.envelope = StreamEnvelope::default_zlib();
                        return true;
                    }
                    1 => {
                        il.next_member = None;
                        il.envelope = StreamEnvelope::default_gzip();
                        return true;
                    }
                    _ => {}
                }
            }
            set_if_changed(&mut il.final_pad_bits, rand_below(rng, 128) as u8)
        }
        StreamEnvelope::Zlib {
            cm,
            cinfo,
            flevel,
            fdict,
            fcheck,
            dict_id,
            dict_id_len,
            adler32,
            trailer_len,
        } => match rand_below(rng, if can_switch { 8 } else { 7 }) {
            0 => set_if_changed(cinfo, rand_below(rng, 16) as u8),
            1 => set_if_changed(cm, rand_below(rng, 16) as u8),
            2 => set_if_changed(flevel, rand_below(rng, 4) as u8),
            3 => {
                *fdict = !*fdict;
                if *fdict {
                    let len = rand_below(rng, ZLIB_DICT_ID_LEN + 1) as u8;
                    *dict_id_len = len;
                    *dict_id = (len > 0).then(|| rng.next() as u32);
                } else {
                    *dict_id = None;
                    *dict_id_len = ZLIB_DICT_ID_LEN as u8;
                }
                true
            }
            4 => {
                toggle_opt(fcheck, || rand_below(rng, 32) as u8);
                true
            }
            5 => {
                if rand_below(rng, 2) == 0 {
                    toggle_opt(adler32, || rng.next() as u32);
                    if *trailer_len == 0 {
                        *trailer_len = ZLIB_TRAILER_LEN as u8;
                    }
                    true
                } else {
                    set_if_changed(trailer_len, rand_below(rng, ZLIB_TRAILER_LEN + 1) as u8)
                }
            }
            6 => set_if_changed(&mut il.final_pad_bits, rand_below(rng, 128) as u8),
            _ => {
                il.next_member = None;
                il.envelope = if !il.blocks.is_empty() && rand_below(rng, 2) == 0 {
                    StreamEnvelope::Raw
                } else {
                    StreamEnvelope::default_gzip()
                };
                true
            }
        },
        StreamEnvelope::Gzip {
            cm,
            flg,
            extra,
            extra_xlen,
            fname,
            fname_terminated,
            fcomment,
            fcomment_terminated,
            fhcrc,
            crc32,
            isize,
            trailer_len,
            ..
        } => {
            let choices = if can_switch {
                10
            } else if allow_chain {
                9
            } else {
                8
            };
            match rand_below(rng, choices) {
                0 => {
                    *flg ^= 1u8 << rand_below(rng, 8);
                    if (*flg & GZIP_FLG_FEXTRA) != 0 {
                        extra.get_or_insert_with(Vec::new);
                    } else {
                        *extra = None;
                        *extra_xlen = None;
                    }
                    if (*flg & GZIP_FLG_FNAME) != 0 {
                        fname.get_or_insert_with(Vec::new);
                    } else {
                        *fname = None;
                        *fname_terminated = true;
                    }
                    if (*flg & GZIP_FLG_FCOMMENT) != 0 {
                        fcomment.get_or_insert_with(Vec::new);
                    } else {
                        *fcomment = None;
                        *fcomment_terminated = true;
                    }
                    if (*flg & GZIP_FLG_FHCRC) == 0 {
                        *fhcrc = None;
                    }
                    true
                }
                1 => {
                    *cm = if *cm == CM_DEFLATE { 0 } else { CM_DEFLATE };
                    true
                }
                2 => {
                    *flg |= GZIP_FLG_FEXTRA;
                    let sf = GzipExtraSubfield {
                        si1: b'Z',
                        si2: b'F',
                        len_override: (rand_below(rng, 3) == 0).then(|| pick_fextra_len(rng)),
                        data: vec![0xAA; biased_size(rng, 256)],
                    };
                    let list = extra.get_or_insert_with(Vec::new);
                    if list.len() >= 16 {
                        let idx = rand_below(rng, list.len());
                        list[idx] = sf;
                    } else {
                        list.push(sf);
                    }
                    *extra_xlen = (rand_below(rng, 4) == 0).then(|| pick_fextra_len(rng));
                    true
                }
                3 => mutate_gzip_cstr(rng, flg, GZIP_FLG_FNAME, b'a', fname, fname_terminated),
                4 => mutate_gzip_cstr(
                    rng,
                    flg,
                    GZIP_FLG_FCOMMENT,
                    b'c',
                    fcomment,
                    fcomment_terminated,
                ),
                5 => {
                    *flg |= GZIP_FLG_FHCRC;
                    toggle_opt(fhcrc, || rand_below(rng, 65536) as u16);
                    true
                }
                6 => match rand_below(rng, 3) {
                    0 => {
                        toggle_opt(crc32, || rng.next() as u32);
                        if *trailer_len == 0 {
                            *trailer_len = GZIP_TRAILER_LEN as u8;
                        }
                        true
                    }
                    1 => {
                        toggle_opt(isize, || rng.next() as u32);
                        if *trailer_len <= 4 {
                            *trailer_len = GZIP_TRAILER_LEN as u8;
                        }
                        true
                    }
                    _ => set_if_changed(trailer_len, rand_below(rng, GZIP_TRAILER_LEN + 1) as u8),
                },
                7 => set_if_changed(&mut il.final_pad_bits, rand_below(rng, 128) as u8),
                8 => {
                    let depth = il.member_count();
                    if depth < MAX_GENERATED_MEMBERS
                        && (il.next_member.is_none() || rand_below(rng, 2) == 0)
                    {
                        let mut fresh = generate_with_format(rng, OutputFormat::Gzip);
                        fresh.next_member = None;
                        il.member_mut(depth - 1).next_member = Some(Box::new(fresh));
                        true
                    } else {
                        il.next_member.take().is_some()
                    }
                }
                _ => {
                    il.next_member = None;
                    il.envelope = if !il.blocks.is_empty() && rand_below(rng, 2) == 0 {
                        StreamEnvelope::Raw
                    } else {
                        StreamEnvelope::default_zlib()
                    };
                    true
                }
            }
        }
    }
}
