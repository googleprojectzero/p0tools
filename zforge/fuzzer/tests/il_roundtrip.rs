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

//! Byte-exact `lower(lift(x)) == x` round-trip tests, mutator stress, and
//! optional external scenario corpus scorer (`ZFORGE_SCENARIOS_DIR`).

use libafl::{
    mutators::Mutator,
    state::{HasRand, NopState},
};
use libafl_bolts::rands::Rand;
use zforge_fuzz::{
    constants::{GZIP_FLG_FCOMMENT, GZIP_FLG_FEXTRA, GZIP_FLG_FHCRC, GZIP_FLG_FNAME},
    generator,
    huffman::{
        bits_from_histogram, HIST_DIST_592, HIST_DIST_594, HIST_LITLEN_852, HIST_LITLEN_854,
    },
    il::{
        lift::{lift_gzip, lift_raw, lift_zlib},
        lift_auto,
        lower::lower,
        BlockContent, BlockIL, CodeLengthOp, DeflateIL, GzipExtraSubfield, OutputFormat,
        StreamEnvelope, TokenIL,
    },
    DeflateInput, DeflateMutator,
};

fn final_block(content: BlockContent) -> BlockIL {
    BlockIL {
        bfinal: true,
        content,
    }
}

fn raw_single(content: BlockContent) -> DeflateIL {
    DeflateIL::raw(vec![final_block(content)])
}

fn raw_ref(len_symbol: u16, dist_symbol: Option<u8>) -> TokenIL {
    TokenIL::RawReference {
        len_symbol,
        len_extra_bits: 0,
        len_extra_val: 0,
        dist_symbol,
        dist_extra_bits: 0,
        dist_extra_val: 0,
    }
}

#[test]
fn test_all_templates_exact_byte_roundtrip() {
    for (idx, tpl) in generator::seed_templates().into_iter().enumerate() {
        let wire = lower(&tpl);
        let lifted = lift_auto(&wire).unwrap_or_else(|| panic!("template #{idx} failed to lift"));
        assert_eq!(
            lower(&lifted),
            wire,
            "template #{idx} did not round-trip byte-for-byte"
        );
    }
}

#[test]
fn test_fixed_distance_codes_all_30_roundtrip() {
    let mut tokens = vec![TokenIL::Literal(b'A')];
    for dist in [
        1u16, 2, 3, 4, 5, 6, 7, 8, 9, 12, 13, 16, 17, 24, 25, 33, 49, 65, 97, 129, 193, 257, 385,
        513, 769, 1025, 1537, 2049, 3073, 4096, 4097, 6145, 8193, 12289, 16385, 24577, 32767,
        32768,
    ] {
        tokens.push(TokenIL::Reference {
            length: 3,
            distance: dist,
        });
    }
    let il = raw_single(BlockContent::fixed(tokens));
    let wire = lower(&il);
    let lifted = lift_raw(&wire).expect("lift fixed distances");
    assert_eq!(lifted, il);
    assert_eq!(lower(&lifted), wire);
}

#[test]
fn test_non_canonical_258_and_illegal_symbols_roundtrip() {
    let il = raw_single(BlockContent::fixed(vec![
        TokenIL::Literal(b'Z'),
        TokenIL::RawReference {
            len_symbol: 284,
            len_extra_bits: 5,
            len_extra_val: 31,
            dist_symbol: Some(1),
            dist_extra_bits: 0,
            dist_extra_val: 0,
        },
        raw_ref(286, None),
        raw_ref(287, None),
        raw_ref(257, Some(30)),
        raw_ref(257, Some(31)),
    ]));
    let wire = lower(&il);
    let lifted = lift_raw(&wire).expect("lift illegal symbols");
    assert_eq!(lifted, il);
    assert_eq!(lower(&lifted), wire);
}

#[test]
fn test_stored_corrupt_nlen_and_align_pad_roundtrip() {
    let il = raw_single(BlockContent::Stored {
        align_pad: 0b10101,
        len_override: Some(12),
        nlen_override: Some(0x1234),
        data: b"short".to_vec(),
    });
    let wire = lower(&il);
    let lifted = lift_raw(&wire).expect("lift corrupt stored");
    assert_eq!(lifted, il);
    assert_eq!(lower(&lifted), wire);
}

#[test]
fn test_reserved_block_roundtrip() {
    let wire = lower(&raw_single(BlockContent::Reserved));
    let lifted = lift_raw(&wire).expect("lift reserved");
    assert_eq!(lower(&lifted), wire);
}

#[test]
fn test_zlib_malformed_cinfo_and_bad_checksum_roundtrip() {
    let il = DeflateIL::with_envelope(
        StreamEnvelope::Zlib {
            cm: 8,
            cinfo: 15,
            flevel: 2,
            fdict: false,
            fcheck: Some(3),
            dict_id: None,
            dict_id_len: 4,
            adler32: Some(0xDEAD_BEEF),
            trailer_len: 4,
        },
        vec![final_block(BlockContent::stored(b"abc".to_vec()))],
    );
    let wire = lower(&il);
    let lifted = lift_zlib(&wire).expect("lift malformed zlib");
    assert_eq!(lower(&lifted), wire);
    assert_eq!(
        lower(&lift_auto(&wire).expect("lift_auto malformed zlib")),
        wire
    );
}

#[test]
fn test_gzip_multimember_with_subfields_roundtrip() {
    let member2 = DeflateIL::with_envelope(
        StreamEnvelope::default_gzip(),
        vec![final_block(BlockContent::fixed(vec![TokenIL::Literal(
            b'2',
        )]))],
    );
    let member1 = DeflateIL {
        envelope: StreamEnvelope::Gzip {
            cm: 8,
            flg: GZIP_FLG_FEXTRA | GZIP_FLG_FNAME | GZIP_FLG_FCOMMENT | GZIP_FLG_FHCRC | 0xE0,
            mtime: 0x1234_5678,
            xfl: 2,
            os: 19,
            extra: Some(vec![
                GzipExtraSubfield {
                    si1: b'A',
                    si2: b'B',
                    len_override: None,
                    data: b"1234".to_vec(),
                },
                GzipExtraSubfield {
                    si1: b'C',
                    si2: b'D',
                    len_override: None,
                    data: vec![],
                },
            ]),
            extra_xlen: None,
            fname: Some(b"hello.txt".to_vec()),
            fname_terminated: true,
            fcomment: Some(b"note".to_vec()),
            fcomment_terminated: true,
            fhcrc: None,
            crc32: None,
            isize: None,
            trailer_len: 8,
        },
        blocks: vec![final_block(BlockContent::dynamic(
            bits_from_histogram(HIST_LITLEN_852),
            bits_from_histogram(HIST_DIST_592),
            vec![TokenIL::Literal(b'1')],
        ))],
        final_pad_bits: 0,
        next_member: Some(Box::new(member2)),
    };
    let wire = lower(&member1);
    let lifted = lift_gzip(&wire).expect("lift multimember gzip");
    assert_eq!(lower(&lifted), wire);
    assert!(lifted.next_member.is_some());
}

#[test]
fn test_truncated_reference_extra_bits_preserve_exact_bytes() {
    let trunc_dist = raw_single(BlockContent::FixedHuffman {
        tokens: vec![TokenIL::RawReference {
            len_symbol: 257,
            len_extra_bits: 0,
            len_extra_val: 0,
            dist_symbol: Some(29),
            dist_extra_bits: 9,
            dist_extra_val: 0x1A5,
        }],
        has_eob: false,
    });
    let dist_wire = lower(&trunc_dist);
    assert_eq!(dist_wire.len(), 3);
    let lifted_dist = lift_raw(&dist_wire).expect("lift truncated dist extra bits");
    assert_eq!(lifted_dist, trunc_dist);
    assert_eq!(lower(&lifted_dist), dist_wire);

    let trunc_len = raw_single(BlockContent::FixedHuffman {
        tokens: vec![
            TokenIL::Literal(144),
            TokenIL::RawReference {
                len_symbol: 284,
                len_extra_bits: 4,
                len_extra_val: 0b1010,
                dist_symbol: None,
                dist_extra_bits: 0,
                dist_extra_val: 0,
            },
        ],
        has_eob: false,
    });
    let len_wire = lower(&trunc_len);
    assert_eq!(len_wire.len(), 3);
    let lifted_len = lift_raw(&len_wire).expect("lift truncated len extra bits");
    assert_eq!(lifted_len, trunc_len);
    assert_eq!(lower(&lifted_len), len_wire);
}

#[test]
fn test_dynamic_rle_ops_and_pkzip_hlit_hdist_roundtrip() {
    let mut ops = vec![
        CodeLengthOp::Literal(8),
        CodeLengthOp::RepeatPrev(6),
        CodeLengthOp::RepeatZeroShort(10),
        CodeLengthOp::RepeatZeroLong(138),
    ];
    let rem = (288 + 32) - (1 + 6 + 10 + 138);
    ops.extend(std::iter::repeat_n(CodeLengthOp::Literal(8), rem));

    let il = raw_single(BlockContent::DynamicHuffman {
        lit_len_lengths: bits_from_histogram(HIST_LITLEN_854),
        dist_lengths: bits_from_histogram(HIST_DIST_594),
        cl_lengths: None,
        hclen: Some(19),
        cl_ops: Some(ops),
        tokens: vec![],
        has_eob: true,
    });
    let wire = lower(&il);
    let lifted = lift_raw(&wire).expect("lift dynamic rle");
    assert_eq!(lower(&lifted), wire);
}

#[test]
fn test_hclen_truncates_cl_codes_before_canonical_assignment() {
    let mut cl_lens = [0u8; 19];
    // CL_ORDER[0..4] = [16, 17, 18, 0]; symbol 1 is omitted when hclen = 4.
    cl_lens[0] = 2;
    cl_lens[1] = 1;
    cl_lens[16] = 2;
    let il = raw_single(BlockContent::DynamicHuffman {
        lit_len_lengths: vec![],
        dist_lengths: vec![],
        cl_lengths: Some(cl_lens),
        hclen: Some(4),
        cl_ops: Some(vec![CodeLengthOp::Literal(0); 258]),
        tokens: vec![],
        has_eob: false,
    });
    let wire = lower(&il);
    let lifted = lift_raw(&wire).expect("lift truncated hclen");
    assert_eq!(lower(&lifted), wire);
}

#[test]
fn test_ron_seed_roundtrip() {
    let orig = DeflateInput::new(raw_single(BlockContent::fixed(vec![TokenIL::Literal(
        b'R',
    )])));
    let ron_text = ron::to_string(&orig).expect("serialize RON");
    let decoded = DeflateInput::from_bytes_with_format(ron_text.as_bytes(), OutputFormat::Auto)
        .expect("decode RON seed");
    assert_eq!(decoded, orig);
}

#[test]
fn test_mutators_panic_free_stress() {
    let mut state = NopState::<DeflateInput>::new();
    state.rand_mut().set_seed(0xC0FF_EE42_1337);
    for fmt in [
        OutputFormat::Raw,
        OutputFormat::Zlib,
        OutputFormat::Gzip,
        OutputFormat::Auto,
    ] {
        let mut mutator = DeflateMutator::new(fmt);
        for _ in 0..50 {
            let mut input =
                DeflateInput::new(generator::generate_with_format(state.rand_mut(), fmt));
            for _ in 0..8 {
                let _ = mutator.mutate(&mut state, &mut input).expect("mutate ok");
                let wire = input.to_bytes();
                if let Some(relifted) = lift_auto(&wire) {
                    let _ = lower(&relifted);
                }
            }
        }
    }
}

/// Optional corpus round-trip scorer; no-op unless `ZFORGE_SCENARIOS_DIR` is set.
#[test]
fn test_external_scenario_corpus_roundtrip() {
    let Ok(dir) = std::env::var("ZFORGE_SCENARIOS_DIR") else {
        return;
    };
    let mut paths: Vec<_> = std::fs::read_dir(&dir)
        .expect("read ZFORGE_SCENARIOS_DIR")
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.is_file())
        .collect();
    paths.sort();

    let (mut lifted_ok, mut exact) = (0usize, 0usize);
    let mut misses = Vec::new();
    for path in &paths {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let bytes = std::fs::read(path).expect("read scenario");
        let Some(il) = lift_auto(&bytes) else {
            misses.push(format!("{name}: lift returned None (len={})", bytes.len()));
            continue;
        };
        lifted_ok += 1;
        let back = lower(&il);
        if back == bytes {
            exact += 1;
        } else {
            misses.push(format!("{name}: len {} -> {}", bytes.len(), back.len()));
        }
    }

    let total = paths.len();
    let lifted_pct = (lifted_ok as f64) * 100.0 / (total.max(1) as f64);
    let exact_pct = (exact as f64) * 100.0 / (total.max(1) as f64);
    eprintln!(
        "ZForge scenario corpus: total={total}, lifted={lifted_ok} ({lifted_pct:.1}%), \
         exact_byte_roundtrip={exact} ({exact_pct:.1}%)"
    );
    for m in misses.iter().take(40) {
        eprintln!("  MISS: {m}");
    }
    assert!(total > 0 && lifted_ok > 0);
}
