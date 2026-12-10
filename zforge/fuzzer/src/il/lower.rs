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

//! Lowerer: converts [`DeflateIL`] into exact RFC 1951 / 1950 / 1952 wire bytes.

use std::borrow::Cow;

use crate::{
    checksum::{adler32, crc32},
    constants::{
        self, cl_repeat_spec, zlib_fcheck, BTYPE_DYNAMIC, BTYPE_FIXED, BTYPE_RESERVED,
        BTYPE_STORED, CL_ALPHABET_SIZE, DEFLATE_EOB, FIXED_DIST_BITS, FIXED_DIST_MASK,
        GZIP_FLG_FCOMMENT, GZIP_FLG_FEXTRA, GZIP_FLG_FHCRC, GZIP_FLG_FNAME, GZIP_ID1, GZIP_ID2,
        GZIP_TRAILER_LEN, MAX_PHYSICAL_HDIST, MAX_PHYSICAL_HLIT, MIN_HCLEN, MIN_HDIST, MIN_HLIT,
        ZLIB_DICT_ID_LEN, ZLIB_FCHECK_MASK, ZLIB_FDICT_MASK, ZLIB_TRAILER_LEN,
    },
    huffman::{canonical_codes, fixed_lit_lengths, reverse_bits, HuffCode},
    il::{
        bits::BitWriter,
        cl::{cl_op_symbol, default_cl_ops, expand_cl_ops_to, resolve_cl_table},
        BlockContent, CodeLengthOp, DeflateIL, GzipExtraSubfield, StreamEnvelope, TokenIL,
    },
};

#[inline]
fn write_code(bits: &mut BitWriter<'_>, table: &[HuffCode], sym: usize) {
    if let Some(&code) = table.get(sym) {
        bits.write(code.code as u32, code.bits);
    }
}

#[inline]
fn dist_code(dist_table: Option<&[HuffCode]>, dist_sym: u8) -> Option<HuffCode> {
    match dist_table {
        Some(codes) => codes.get(dist_sym as usize).copied().filter(|d| d.bits > 0),
        None => Some(HuffCode {
            code: reverse_bits((dist_sym & FIXED_DIST_MASK) as u16, FIXED_DIST_BITS),
            bits: FIXED_DIST_BITS,
        }),
    }
}

/// Lower a [`DeflateIL`] (and any chained members) to wire bytes.
pub fn lower(il: &DeflateIL) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    for member in il.members() {
        lower_member(member, &mut out);
    }
    out
}

fn lower_member(il: &DeflateIL, out: &mut Vec<u8>) {
    match &il.envelope {
        StreamEnvelope::Raw => lower_blocks(il, out),
        StreamEnvelope::Zlib {
            cm,
            cinfo,
            flevel,
            fdict,
            fcheck,
            dict_id,
            dict_id_len,
            adler32: adler_override,
            trailer_len,
        } => {
            let cmf = ((cinfo & 0x0F) << 4) | (cm & 0x0F);
            let flg_base = ((flevel & 0x03) << 6) | if *fdict { ZLIB_FDICT_MASK } else { 0 };
            let fc = fcheck
                .map(|v| v & ZLIB_FCHECK_MASK)
                .unwrap_or_else(|| zlib_fcheck(cmf, flg_base));
            out.push(cmf);
            out.push(flg_base | fc);
            if *fdict {
                if let Some(did) = dict_id {
                    let take = (*dict_id_len as usize).min(ZLIB_DICT_ID_LEN);
                    out.extend_from_slice(&did.to_be_bytes()[..take]);
                }
            }
            lower_blocks(il, out);
            let tlen = (*trailer_len as usize).min(ZLIB_TRAILER_LEN);
            if tlen > 0 {
                let checksum = adler_override.unwrap_or_else(|| adler32(&il.decompressed_data()));
                out.extend_from_slice(&checksum.to_be_bytes()[..tlen]);
            }
        }
        StreamEnvelope::Gzip {
            cm,
            flg,
            mtime,
            xfl,
            os,
            extra,
            extra_xlen,
            fname,
            fname_terminated,
            fcomment,
            fcomment_terminated,
            fhcrc,
            crc32: crc_override,
            isize: isize_override,
            trailer_len,
        } => {
            let hdr_start = out.len();
            out.extend_from_slice(&[GZIP_ID1, GZIP_ID2, *cm, *flg]);
            out.extend_from_slice(&mtime.to_le_bytes());
            out.extend_from_slice(&[*xfl, *os]);
            if (*flg & GZIP_FLG_FEXTRA) != 0 {
                if let Some(subfields) = extra {
                    write_gzip_extra(out, subfields, *extra_xlen);
                }
            }
            if (*flg & GZIP_FLG_FNAME) != 0 {
                if let Some(s) = fname {
                    out.extend_from_slice(s);
                    if *fname_terminated {
                        out.push(0);
                    }
                }
            }
            if (*flg & GZIP_FLG_FCOMMENT) != 0 {
                if let Some(s) = fcomment {
                    out.extend_from_slice(s);
                    if *fcomment_terminated {
                        out.push(0);
                    }
                }
            }
            if (*flg & GZIP_FLG_FHCRC) != 0 {
                let hcrc = fhcrc.unwrap_or_else(|| (crc32(&out[hdr_start..]) & 0xFFFF) as u16);
                out.extend_from_slice(&hcrc.to_le_bytes());
            }
            lower_blocks(il, out);
            let tlen = (*trailer_len as usize).min(GZIP_TRAILER_LEN);
            if tlen > 0 {
                let (crc_val, isize_val) = match (*crc_override, *isize_override) {
                    (Some(c), Some(sz)) => (c, sz),
                    (Some(c), None) if tlen <= 4 => (c, 0),
                    (c_ov, sz_ov) => {
                        let plain = il.decompressed_data();
                        (
                            c_ov.unwrap_or_else(|| crc32(&plain)),
                            sz_ov.unwrap_or(plain.len() as u32),
                        )
                    }
                };
                let mut trailer = [0u8; GZIP_TRAILER_LEN];
                trailer[..4].copy_from_slice(&crc_val.to_le_bytes());
                trailer[4..8].copy_from_slice(&isize_val.to_le_bytes());
                out.extend_from_slice(&trailer[..tlen]);
            }
        }
    }
}

fn write_gzip_extra(out: &mut Vec<u8>, subfields: &[GzipExtraSubfield], extra_xlen: Option<u16>) {
    let mut body = Vec::new();
    for sf in subfields {
        let slen = sf
            .len_override
            .unwrap_or_else(|| sf.data.len().min(u16::MAX as usize) as u16);
        let slen_le = slen.to_le_bytes();
        body.extend_from_slice(&[sf.si1, sf.si2, slen_le[0], slen_le[1]]);
        body.extend_from_slice(&sf.data);
    }
    let xlen = extra_xlen.unwrap_or_else(|| body.len().min(u16::MAX as usize) as u16);
    out.extend_from_slice(&xlen.to_le_bytes());
    out.extend_from_slice(&body);
}

fn lower_blocks(il: &DeflateIL, out: &mut Vec<u8>) {
    let mut bits = BitWriter::new(out);
    let mut fixed_codes: Option<Vec<HuffCode>> = None;
    for block in &il.blocks {
        match &block.content {
            BlockContent::Stored {
                align_pad,
                len_override,
                nlen_override,
                data,
            } => {
                bits.write_block_header(BTYPE_STORED, block.bfinal);
                bits.align_with_pad(*align_pad);
                let (len, payload) = match *len_override {
                    Some(l) => (l, data.as_slice()),
                    None => {
                        let cap = data.len().min(u16::MAX as usize);
                        (cap as u16, &data[..cap])
                    }
                };
                bits.write_bytes(&len.to_le_bytes());
                bits.write_bytes(&nlen_override.unwrap_or(!len).to_le_bytes());
                bits.write_bytes(payload);
            }
            BlockContent::FixedHuffman { tokens, has_eob } => {
                let codes =
                    fixed_codes.get_or_insert_with(|| canonical_codes(&fixed_lit_lengths()));
                bits.write_block_header(BTYPE_FIXED, block.bfinal);
                write_tokens(&mut bits, tokens, codes, None);
                if *has_eob {
                    write_code(&mut bits, codes, DEFLATE_EOB as usize);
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
                bits.write_block_header(BTYPE_DYNAMIC, block.bfinal);
                write_dynamic_block(
                    &mut bits,
                    lit_len_lengths,
                    dist_lengths,
                    cl_lengths.as_ref(),
                    *hclen,
                    cl_ops.as_deref(),
                    tokens,
                    *has_eob,
                );
            }
            BlockContent::Reserved => bits.write_block_header(BTYPE_RESERVED, block.bfinal),
        }
    }
    bits.align_with_pad(il.final_pad_bits);
}

#[allow(clippy::too_many_arguments)]
fn write_dynamic_block(
    bits: &mut BitWriter<'_>,
    lit_len_lengths: &[u8],
    dist_lengths: &[u8],
    cl_lengths: Option<&[u8; CL_ALPHABET_SIZE]>,
    hclen_override: Option<u8>,
    cl_ops: Option<&[CodeLengthOp]>,
    tokens: &[TokenIL],
    has_eob: bool,
) {
    let hlit = lit_len_lengths.len().clamp(MIN_HLIT, MAX_PHYSICAL_HLIT);
    let hdist = dist_lengths.len().clamp(MIN_HDIST, MAX_PHYSICAL_HDIST);
    let ops = cl_ops.map_or_else(
        || Cow::Owned(default_cl_ops(lit_len_lengths, dist_lengths)),
        Cow::Borrowed,
    );
    let (cl_lens, cl_ordered, hclen) = resolve_cl_table(&ops, cl_lengths, hclen_override);
    let cl_codes = canonical_codes(&cl_lens);

    bits.write((hlit - MIN_HLIT) as u32, 5);
    bits.write((hdist - MIN_HDIST) as u32, 5);
    bits.write((hclen - MIN_HCLEN) as u32, 4);
    for &cl in &cl_ordered[..hclen] {
        bits.write(cl as u32, 3);
    }

    for &op in ops.as_ref() {
        let sym = cl_op_symbol(op);
        let code = cl_codes[sym as usize];
        if code.bits == 0 {
            continue;
        }
        bits.write(code.code as u32, code.bits);
        match op {
            CodeLengthOp::Literal(_) => {}
            CodeLengthOp::RepeatPrev(cnt)
            | CodeLengthOp::RepeatZeroShort(cnt)
            | CodeLengthOp::RepeatZeroLong(cnt) => {
                let (eb, lo, hi) = cl_repeat_spec(sym);
                bits.write((cnt.clamp(lo, hi) - lo) as u32, eb);
            }
            CodeLengthOp::Truncated {
                extra_bits,
                extra_val,
                ..
            } => {
                let (eb, _, _) = cl_repeat_spec(sym);
                bits.write(extra_val as u32, extra_bits.min(eb - 1));
                return;
            }
        }
    }

    let (eff_lit, eff_dist) = expand_cl_ops_to(&ops, &cl_lens, hlit, hdist);
    let lit_codes = canonical_codes(&eff_lit);
    let dist_codes = canonical_codes(&eff_dist);
    write_tokens(bits, tokens, &lit_codes, Some(&dist_codes));
    if has_eob {
        write_code(bits, &lit_codes, DEFLATE_EOB as usize);
    }
}

fn write_tokens(
    bits: &mut BitWriter<'_>,
    tokens: &[TokenIL],
    lit_codes: &[HuffCode],
    dist_codes: Option<&[HuffCode]>,
) {
    for &token in tokens {
        match token {
            TokenIL::Literal(byte) => write_code(bits, lit_codes, byte as usize),
            TokenIL::Reference { length, distance } => {
                let (len_sym, len_eb, len_ev) = constants::encode_length(length);
                let Some(&len_code) = lit_codes.get(len_sym as usize).filter(|c| c.bits > 0) else {
                    continue;
                };
                let (dist_sym, dist_eb, dist_ev) = constants::encode_distance(distance);
                let Some(dcode) = dist_code(dist_codes, dist_sym) else {
                    continue;
                };
                bits.write(len_code.code as u32, len_code.bits);
                bits.write(len_ev as u32, len_eb);
                bits.write(dcode.code as u32, dcode.bits);
                bits.write(dist_ev as u32, dist_eb);
            }
            TokenIL::RawReference {
                len_symbol,
                len_extra_bits,
                len_extra_val,
                dist_symbol,
                dist_extra_bits,
                dist_extra_val,
            } => {
                let Some(&len_code) = lit_codes.get(len_symbol as usize).filter(|c| c.bits > 0)
                else {
                    continue;
                };
                bits.write(len_code.code as u32, len_code.bits);
                bits.write(len_extra_val as u32, len_extra_bits.min(16));
                if let Some(dist_sym) = dist_symbol {
                    if let Some(dcode) = dist_code(dist_codes, dist_sym) {
                        bits.write(dcode.code as u32, dcode.bits);
                        bits.write(dist_extra_val as u32, dist_extra_bits.min(16));
                    }
                }
            }
        }
    }
}
