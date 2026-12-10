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

//! Random generator and structural seed templates for [`DeflateIL`].

use libafl_bolts::rands::Rand;

use crate::{
    constants::{
        CINFO_32K, CM_DEFLATE, DEFLATE_LENGTH_SPAN, DEFLATE_MAX_DISTANCE, DEFLATE_MAX_LENGTH,
        DEFLATE_MIN_LENGTH, DEFLATE_NUM_LITLEN_CODES, GZIP_FLG_FCOMMENT, GZIP_FLG_FEXTRA,
        GZIP_FLG_FHCRC, GZIP_FLG_FNAME, GZIP_TRAILER_LEN, MAX_PHYSICAL_HDIST, MAX_PHYSICAL_HLIT,
        MIN_HDIST, MIN_HLIT, ZLIB_DICT_ID_LEN, ZLIB_TRAILER_LEN,
    },
    huffman::{
        bits_from_histogram, complete_lengths_for_n, HIST_DIST_592, HIST_DIST_594,
        HIST_LITLEN_1332, HIST_LITLEN_852, HIST_LITLEN_854,
    },
    il::{
        BlockContent, BlockIL, DeflateIL, GzipExtraSubfield, OutputFormat, StreamEnvelope, TokenIL,
    },
    util::{rand_below, shuffle_slice},
};

/// Generate a random [`DeflateIL`] matching `fmt`.
pub fn generate_with_format<R: Rand>(rng: &mut R, fmt: OutputFormat) -> DeflateIL {
    let envelope = match fmt {
        OutputFormat::Raw => StreamEnvelope::Raw,
        OutputFormat::Zlib => generate_zlib_envelope(rng),
        OutputFormat::Gzip => generate_gzip_envelope(rng),
        OutputFormat::Auto => match rand_below(rng, 3) {
            0 => StreamEnvelope::Raw,
            1 => generate_zlib_envelope(rng),
            _ => generate_gzip_envelope(rng),
        },
    };
    let num_blocks = rand_below(rng, 4) + 1;
    let mut blocks = Vec::with_capacity(num_blocks);
    for i in 0..num_blocks {
        let content = generate_block_content(rng);
        let is_reserved = matches!(content, BlockContent::Reserved);
        blocks.push(BlockIL {
            bfinal: i == num_blocks - 1 || (is_reserved && rand_below(rng, 2) == 0),
            content,
        });
        if is_reserved {
            break;
        }
    }
    let next_member = if matches!(envelope, StreamEnvelope::Gzip { .. }) && rand_below(rng, 10) == 0
    {
        let n = biased_size(rng, 1024) + 1;
        Some(Box::new(DeflateIL::with_envelope(
            StreamEnvelope::default_gzip(),
            vec![BlockIL {
                bfinal: true,
                content: BlockContent::fixed(generate_tokens(rng, n)),
            }],
        )))
    } else {
        None
    };
    DeflateIL {
        envelope,
        blocks,
        final_pad_bits: if rand_below(rng, 16) == 0 {
            rand_below(rng, 128) as u8
        } else {
            0
        },
        next_member,
    }
}

/// Small-biased size with occasional spikes near 4/16/32 KiB buffer/window boundaries.
pub fn biased_size<R: Rand>(rng: &mut R, max: usize) -> usize {
    if max == 0 {
        return 0;
    }
    match rand_below(rng, 10) {
        0..=5 => {
            let cap = max.min(128) + 1;
            rand_below(rng, cap).min(rand_below(rng, cap))
        }
        6..=7 => {
            const INTERESTING: [usize; 10] = [0, 1, 257, 258, 512, 4095, 4096, 4097, 16384, 32768];
            INTERESTING[rand_below(rng, INTERESTING.len())].min(max)
        }
        8 => {
            let cap = max.min(8192) + 1;
            rand_below(rng, cap).min(rand_below(rng, cap))
        }
        _ => rand_below(rng, max + 1),
    }
}

fn generate_zlib_envelope<R: Rand>(rng: &mut R) -> StreamEnvelope {
    let fdict = rand_below(rng, 12) == 0;
    StreamEnvelope::Zlib {
        cm: CM_DEFLATE,
        cinfo: if rand_below(rng, 8) == 0 {
            rand_below(rng, 16) as u8
        } else {
            CINFO_32K
        },
        flevel: rand_below(rng, 4) as u8,
        fdict,
        fcheck: (rand_below(rng, 20) == 0).then(|| rand_below(rng, 32) as u8),
        dict_id: fdict.then(|| rng.next() as u32),
        dict_id_len: ZLIB_DICT_ID_LEN as u8,
        adler32: None,
        trailer_len: ZLIB_TRAILER_LEN as u8,
    }
}

fn generate_gzip_envelope<R: Rand>(rng: &mut R) -> StreamEnvelope {
    let mut flg = 0u8;
    let extra = (rand_below(rng, 4) == 0).then(|| {
        flg |= GZIP_FLG_FEXTRA;
        vec![GzipExtraSubfield {
            si1: b'Z',
            si2: b'F',
            len_override: None,
            data: vec![0x42; biased_size(rng, 64)],
        }]
    });
    let fname = (rand_below(rng, 4) == 0).then(|| {
        flg |= GZIP_FLG_FNAME;
        b"sample.bin".to_vec()
    });
    let fcomment = (rand_below(rng, 6) == 0).then(|| {
        flg |= GZIP_FLG_FCOMMENT;
        b"zforge".to_vec()
    });
    if rand_below(rng, 6) == 0 {
        flg |= GZIP_FLG_FHCRC;
    }
    StreamEnvelope::Gzip {
        cm: CM_DEFLATE,
        flg,
        mtime: 0,
        xfl: 0,
        os: 0x03,
        extra,
        extra_xlen: None,
        fname,
        fname_terminated: true,
        fcomment,
        fcomment_terminated: true,
        fhcrc: None,
        crc32: None,
        isize: None,
        trailer_len: GZIP_TRAILER_LEN as u8,
    }
}

pub(crate) fn generate_stored_bytes<R: Rand>(rng: &mut R, len: usize) -> Vec<u8> {
    let seed = rand_below(rng, 256) as u8;
    if rand_below(rng, 2) == 0 {
        vec![seed; len]
    } else {
        let step = (rand_below(rng, 255) + 1) as u8;
        (0..len)
            .map(|i| seed.wrapping_add((i as u8).wrapping_mul(step)))
            .collect()
    }
}

pub(crate) fn generate_block_content<R: Rand>(rng: &mut R) -> BlockContent {
    match rand_below(rng, 10) {
        0..=2 => {
            let n = biased_size(rng, u16::MAX as usize);
            let data = generate_stored_bytes(rng, n);
            let nlen_override =
                (rand_below(rng, 16) == 0).then_some(data.len().min(u16::MAX as usize) as u16);
            let align_pad = if rand_below(rng, 16) == 0 {
                rand_below(rng, 128) as u8
            } else {
                0
            };
            BlockContent::Stored {
                align_pad,
                len_override: None,
                nlen_override,
                data,
            }
        }
        3..=5 => {
            let n = biased_size(rng, 6000) + 1;
            BlockContent::FixedHuffman {
                tokens: generate_tokens(rng, n),
                has_eob: rand_below(rng, 25) != 0,
            }
        }
        6..=8 => {
            let (lit_len_lengths, dist_lengths) = generate_huffman_tables(rng);
            let n = biased_size(rng, 4096);
            BlockContent::DynamicHuffman {
                lit_len_lengths,
                dist_lengths,
                cl_lengths: None,
                hclen: None,
                cl_ops: None,
                tokens: generate_tokens(rng, n),
                has_eob: rand_below(rng, 25) != 0,
            }
        }
        _ => BlockContent::Reserved,
    }
}

/// Generate `count` tokens mixing literals, valid back-references, and boundary distances.
pub fn generate_tokens<R: Rand>(rng: &mut R, count: usize) -> Vec<TokenIL> {
    const BOUNDARY_DISTS: [u16; 8] = [1, 258, 4095, 4096, 4097, 16384, 32767, 32768];
    let mut tokens = Vec::with_capacity(count);
    let mut output_len = 0usize;
    for _ in 0..count {
        let roll = rand_below(rng, 32);
        let (tok, added) = if output_len >= 1 && roll < 7 {
            let distance =
                (rand_below(rng, output_len.min(DEFLATE_MAX_DISTANCE as usize)) + 1) as u16;
            let length =
                (rand_below(rng, DEFLATE_LENGTH_SPAN) + DEFLATE_MIN_LENGTH as usize) as u16;
            (TokenIL::Reference { length, distance }, length as usize)
        } else if roll == 7 {
            let distance = BOUNDARY_DISTS[rand_below(rng, BOUNDARY_DISTS.len())];
            let length = if rand_below(rng, 2) == 0 {
                DEFLATE_MAX_LENGTH
            } else {
                DEFLATE_MIN_LENGTH
            };
            (TokenIL::Reference { length, distance }, length as usize)
        } else {
            (TokenIL::Literal(rand_below(rng, 256) as u8), 1)
        };
        tokens.push(tok);
        output_len = output_len.saturating_add(added);
    }
    tokens
}

pub(crate) fn histogram_lengths_maybe_shuffled<R: Rand>(rng: &mut R, histogram: &[u16]) -> Vec<u8> {
    let mut lengths = bits_from_histogram(histogram);
    if rand_below(rng, 2) == 0 {
        shuffle_slice(rng, &mut lengths);
    }
    lengths
}

fn random_complete_lengths<R: Rand>(rng: &mut R, n: usize) -> Vec<u8> {
    let mut lengths = complete_lengths_for_n(n);
    shuffle_slice(rng, &mut lengths);
    lengths
}

pub(crate) fn generate_huffman_tables<R: Rand>(rng: &mut R) -> (Vec<u8>, Vec<u8>) {
    let lit = match rand_below(rng, 6) {
        0 => complete_lengths_for_n(MIN_HLIT),
        1 => histogram_lengths_maybe_shuffled(rng, HIST_LITLEN_852),
        2 => histogram_lengths_maybe_shuffled(rng, HIST_LITLEN_1332),
        3 => histogram_lengths_maybe_shuffled(rng, HIST_LITLEN_854),
        4 => {
            let n = MIN_HLIT + rand_below(rng, MAX_PHYSICAL_HLIT - MIN_HLIT + 1);
            random_complete_lengths(rng, n)
        }
        _ => complete_lengths_for_n(DEFLATE_NUM_LITLEN_CODES),
    };
    let dist = match rand_below(rng, 5) {
        0 => vec![1u8],
        1 => histogram_lengths_maybe_shuffled(rng, HIST_DIST_592),
        2 => histogram_lengths_maybe_shuffled(rng, HIST_DIST_594),
        _ => {
            let n = MIN_HDIST + rand_below(rng, MAX_PHYSICAL_HDIST - MIN_HDIST + 1);
            random_complete_lengths(rng, n)
        }
    };
    (lit, dist)
}

/// Deterministic high-value seed templates for initial corpus bootstrapping.
pub fn seed_templates() -> Vec<DeflateIL> {
    let huff_seed = |lit: &[u16], dist: &[u16], tokens: Vec<TokenIL>| {
        DeflateIL::raw(vec![BlockIL {
            bfinal: true,
            content: BlockContent::dynamic(
                bits_from_histogram(lit),
                bits_from_histogram(dist),
                tokens,
            ),
        }])
    };
    let mut near_win = vec![TokenIL::Literal(0x41); 4097];
    near_win.push(TokenIL::Reference {
        length: 258,
        distance: 4096,
    });
    near_win.extend(std::iter::repeat_n(TokenIL::Literal(0x42), 32));

    let mut fdict_env = StreamEnvelope::default_zlib();
    if let StreamEnvelope::Zlib { fdict, dict_id, .. } = &mut fdict_env {
        *fdict = true;
        *dict_id = Some(0x1122_3344);
    }

    let mut gz_env = StreamEnvelope::default_gzip();
    if let StreamEnvelope::Gzip {
        flg, extra, fname, ..
    } = &mut gz_env
    {
        *flg = GZIP_FLG_FEXTRA | GZIP_FLG_FNAME | GZIP_FLG_FHCRC;
        *extra = Some(vec![GzipExtraSubfield {
            si1: b'Z',
            si2: b'F',
            len_override: None,
            data: b"meta".to_vec(),
        }]);
        *fname = Some(b"seed.bin".to_vec());
    }

    vec![
        // Two-level pull-byte path (>9-bit codes)
        DeflateIL::raw(vec![BlockIL {
            bfinal: true,
            content: BlockContent::dynamic(
                bits_from_histogram(HIST_LITLEN_852),
                vec![1u8],
                vec![TokenIL::Literal(0x41); 100],
            ),
        }]),
        // Stock ENOUGH 852 + 592, PKZIP 854 + 594, and Apple root=10 1332 + 592
        huff_seed(
            HIST_LITLEN_852,
            HIST_DIST_592,
            vec![
                TokenIL::Literal(0x41),
                TokenIL::Reference {
                    length: 3,
                    distance: 1,
                },
            ],
        ),
        huff_seed(
            HIST_LITLEN_854,
            HIST_DIST_594,
            vec![
                TokenIL::Literal(0x41),
                TokenIL::Reference {
                    length: 3,
                    distance: 1,
                },
            ],
        ),
        huff_seed(
            HIST_LITLEN_1332,
            HIST_DIST_592,
            vec![
                TokenIL::Literal(0x41),
                TokenIL::Reference {
                    length: 258,
                    distance: 32768,
                },
            ],
        ),
        // Crosses the 4 KiB output buffer boundary with a sliding-window backref
        DeflateIL::raw(vec![BlockIL {
            bfinal: true,
            content: BlockContent::fixed(near_win),
        }]),
        // Multi-block stored + fixed + dynamic chain
        DeflateIL::raw(vec![
            BlockIL {
                bfinal: false,
                content: BlockContent::stored(b"AAAA".to_vec()),
            },
            BlockIL {
                bfinal: false,
                content: BlockContent::fixed(vec![
                    TokenIL::Literal(b'B'),
                    TokenIL::Literal(b'B'),
                    TokenIL::Reference {
                        length: 3,
                        distance: 1,
                    },
                ]),
            },
            BlockIL {
                bfinal: true,
                content: BlockContent::dynamic(
                    complete_lengths_for_n(MIN_HLIT),
                    vec![1u8],
                    vec![TokenIL::Literal(b'C'), TokenIL::Literal(b'C')],
                ),
            },
        ]),
        // Framed zlib, FDICT zlib, gzip with FEXTRA/FNAME/FHCRC, and minimal
        DeflateIL::with_envelope(
            StreamEnvelope::default_zlib(),
            vec![BlockIL {
                bfinal: true,
                content: BlockContent::fixed(vec![
                    TokenIL::Literal(b'Z'),
                    TokenIL::Reference {
                        length: 16,
                        distance: 1,
                    },
                ]),
            }],
        ),
        DeflateIL::with_envelope(
            fdict_env,
            vec![BlockIL {
                bfinal: true,
                content: BlockContent::fixed(vec![
                    TokenIL::Literal(b'D'),
                    TokenIL::Reference {
                        length: 4,
                        distance: 16,
                    },
                ]),
            }],
        ),
        DeflateIL::with_envelope(
            gz_env,
            vec![BlockIL {
                bfinal: true,
                content: BlockContent::stored(b"hello gzip".to_vec()),
            }],
        ),
        DeflateIL::minimal(),
    ]
}
