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

//! Lifter: parses raw DEFLATE, RFC 1950 zlib, and RFC 1952 gzip byte streams
//! into [`DeflateIL`].

use crate::{
    checksum::{adler32, crc32},
    constants::{
        cl_repeat_spec, zlib_fcheck, BTYPE_DYNAMIC, BTYPE_FIXED, BTYPE_RESERVED, BTYPE_STORED,
        CL_ALPHABET_SIZE, CL_ORDER, CL_REPEAT_PREV, CL_REPEAT_ZERO_LONG, CL_REPEAT_ZERO_SHORT,
        CM_DEFLATE, DEFLATE_EOB, DEFLATE_FIRST_LENGTH_CODE, DEFLATE_MAX_VALID_LENGTH_CODE,
        DEFLATE_NONCANONICAL_LEN_258_CODE, DEFLATE_NONCANONICAL_LEN_258_EXTRA, DISTANCE_TABLE,
        FIXED_DIST_BITS, GZIP_FLG_FCOMMENT, GZIP_FLG_FEXTRA, GZIP_FLG_FHCRC, GZIP_FLG_FNAME,
        GZIP_HEADER_LEN, GZIP_ID1, GZIP_ID2, GZIP_TRAILER_LEN, LENGTH_TABLE, MAX_HUFFMAN_BITS,
        MIN_HCLEN, MIN_HDIST, MIN_HLIT, ZLIB_DICT_ID_LEN, ZLIB_FCHECK_MASK, ZLIB_FCHECK_MOD,
        ZLIB_FDICT_MASK, ZLIB_HEADER_LEN, ZLIB_TRAILER_LEN,
    },
    huffman::{canonical_next_codes, fixed_lit_lengths, reverse_bits},
    il::{
        bits::BitReader, simulate::simulate_blocks, BlockContent, BlockIL, CodeLengthOp, DeflateIL,
        GzipExtraSubfield, StreamEnvelope, TokenIL,
    },
};

struct DecodeTable {
    slots: Vec<(u16, u8)>,
    max_bits: u8,
}

impl DecodeTable {
    fn build(bit_lengths: &[u8]) -> Self {
        let (mut next_code, max_len) = canonical_next_codes(bit_lengths);
        if max_len == 0 {
            return Self {
                slots: Vec::new(),
                max_bits: 0,
            };
        }
        let table_size = 1usize << max_len;
        let mut slots = vec![(0u16, 0u8); table_size];
        for (sym, &raw_bl) in bit_lengths.iter().enumerate() {
            let bit_len = raw_bl.min(MAX_HUFFMAN_BITS);
            if bit_len == 0 {
                continue;
            }
            let code = next_code[bit_len as usize];
            next_code[bit_len as usize] = code.wrapping_add(1);
            if code >= (1u32 << bit_len) {
                continue;
            }
            let rev = reverse_bits(code as u16, bit_len);
            let step = 1usize << bit_len;
            let mut idx = (rev as usize) & (table_size - 1);
            while idx < table_size {
                slots[idx] = (sym as u16, bit_len);
                idx += step;
            }
        }
        Self {
            slots,
            max_bits: max_len as u8,
        }
    }

    #[inline]
    fn decode(&self, reader: &mut BitReader<'_>) -> Option<u16> {
        if self.max_bits == 0 {
            return None;
        }
        let (avail, val) = reader.peek_up_to(self.max_bits);
        if avail == 0 {
            return None;
        }
        let (sym, len) = self.slots[val as usize];
        if len == 0 || len > avail {
            return None;
        }
        reader.consume(len);
        Some(sym)
    }
}

/// Auto-detect gzip, zlib, or raw DEFLATE framing and lift into [`DeflateIL`].
pub fn lift_auto(data: &[u8]) -> Option<DeflateIL> {
    if data.starts_with(&[GZIP_ID1, GZIP_ID2]) {
        return lift_gzip(data);
    }
    if data.len() >= ZLIB_HEADER_LEN && (data[0] & 0x0F) == CM_DEFLATE {
        if u16::from_be_bytes([data[0], data[1]]).is_multiple_of(ZLIB_FCHECK_MOD) {
            return lift_zlib(data);
        }
        // Accept bad-FCHECK zlib when its 4-byte Adler-32 trailer matches simulation.
        if let Some(il) = lift_zlib(data) {
            if matches!(
                il.envelope,
                StreamEnvelope::Zlib {
                    adler32: None,
                    trailer_len: 4,
                    ..
                }
            ) {
                return Some(il);
            }
        }
    }
    lift_raw(data)
}

/// Lift a raw RFC 1951 DEFLATE byte stream into [`DeflateIL`].
pub fn lift_raw(data: &[u8]) -> Option<DeflateIL> {
    let (blocks, _, final_pad_bits) = lift_deflate_blocks(data)?;
    Some(DeflateIL {
        envelope: StreamEnvelope::Raw,
        blocks,
        final_pad_bits,
        next_member: None,
    })
}

/// Lift an RFC 1950 zlib stream into [`DeflateIL`].
pub fn lift_zlib(data: &[u8]) -> Option<DeflateIL> {
    if data.len() < ZLIB_HEADER_LEN {
        return None;
    }
    let (cmf, flg) = (data[0], data[1]);
    let fdict = (flg & ZLIB_FDICT_MASK) != 0;
    let raw_fcheck = flg & ZLIB_FCHECK_MASK;
    let fcheck = (raw_fcheck != zlib_fcheck(cmf, flg)).then_some(raw_fcheck);

    let mut off = ZLIB_HEADER_LEN;
    let (dict_id, dict_id_len) = if fdict {
        let avail = (data.len() - off).min(ZLIB_DICT_ID_LEN);
        if avail == 0 {
            (None, 0)
        } else {
            let mut buf = [0u8; ZLIB_DICT_ID_LEN];
            buf[..avail].copy_from_slice(&data[off..off + avail]);
            off += avail;
            (Some(u32::from_be_bytes(buf)), avail as u8)
        }
    } else {
        (None, ZLIB_DICT_ID_LEN as u8)
    };

    let (blocks, consumed, final_pad_bits) = if off < data.len() {
        lift_deflate_blocks(&data[off..])?
    } else {
        (Vec::new(), 0, 0)
    };
    off += consumed;

    let tlen = (data.len() - off).min(ZLIB_TRAILER_LEN);
    let pinned = if tlen > 0 {
        let mut tbuf = [0u8; ZLIB_TRAILER_LEN];
        tbuf[..tlen].copy_from_slice(&data[off..off + tlen]);
        let computed = adler32(&simulate_blocks(&blocks)).to_be_bytes();
        (computed[..tlen] != tbuf[..tlen]).then_some(u32::from_be_bytes(tbuf))
    } else {
        None
    };

    Some(DeflateIL {
        envelope: StreamEnvelope::Zlib {
            cm: cmf & 0x0F,
            cinfo: cmf >> 4,
            flevel: flg >> 6,
            fdict,
            fcheck,
            dict_id,
            dict_id_len,
            adler32: pinned,
            trailer_len: tlen as u8,
        },
        blocks,
        final_pad_bits,
        next_member: None,
    })
}

fn read_cstr(data: &[u8], off: &mut usize) -> (Vec<u8>, bool) {
    if let Some(rel) = data[*off..].iter().position(|&b| b == 0) {
        let bytes = data[*off..*off + rel].to_vec();
        *off += rel + 1;
        (bytes, true)
    } else {
        let bytes = data[*off..].to_vec();
        *off = data.len();
        (bytes, false)
    }
}

fn parse_gzip_fextra(
    data: &[u8],
    off: &mut usize,
) -> Option<(Vec<GzipExtraSubfield>, Option<u16>)> {
    if *off + 2 > data.len() {
        return None;
    }
    let xlen = u16::from_le_bytes([data[*off], data[*off + 1]]);
    *off += 2;
    let avail = (data.len() - *off).min(xlen as usize);
    let slice = &data[*off..*off + avail];
    let mut subfields = Vec::new();
    let mut i = 0usize;
    while i + 4 <= slice.len() {
        let (si1, si2) = (slice[i], slice[i + 1]);
        let slen = u16::from_le_bytes([slice[i + 2], slice[i + 3]]);
        i += 4;
        let take = (slice.len() - i).min(slen as usize);
        subfields.push(GzipExtraSubfield {
            si1,
            si2,
            len_override: (take != slen as usize).then_some(slen),
            data: slice[i..i + take].to_vec(),
        });
        i += take;
    }
    if i != slice.len() {
        return None;
    }
    *off += avail;
    Some((subfields, (avail != xlen as usize).then_some(xlen)))
}

fn lift_one_gzip_member(data: &[u8]) -> Option<(DeflateIL, usize)> {
    if data.len() < GZIP_HEADER_LEN || data[0] != GZIP_ID1 || data[1] != GZIP_ID2 {
        return None;
    }
    let (cm, flg, xfl, os) = (data[2], data[3], data[8], data[9]);
    let mtime = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let mut off = GZIP_HEADER_LEN;

    let (extra, extra_xlen) = if (flg & GZIP_FLG_FEXTRA) != 0 {
        let (sfs, ov) = parse_gzip_fextra(data, &mut off)?;
        (Some(sfs), ov)
    } else {
        (None, None)
    };
    let (fname, fname_terminated) = if (flg & GZIP_FLG_FNAME) != 0 {
        let (b, term) = read_cstr(data, &mut off);
        (Some(b), term)
    } else {
        (None, true)
    };
    let (fcomment, fcomment_terminated) = if (flg & GZIP_FLG_FCOMMENT) != 0 {
        let (b, term) = read_cstr(data, &mut off);
        (Some(b), term)
    } else {
        (None, true)
    };
    let fhcrc = if (flg & GZIP_FLG_FHCRC) != 0 {
        if off + 2 > data.len() {
            return None;
        }
        let expected = (crc32(&data[..off]) & 0xFFFF) as u16;
        let raw = u16::from_le_bytes([data[off], data[off + 1]]);
        off += 2;
        (raw != expected).then_some(raw)
    } else {
        None
    };

    let (blocks, consumed, final_pad_bits) = if off < data.len() {
        lift_deflate_blocks(&data[off..])?
    } else {
        (Vec::new(), 0, 0)
    };
    off += consumed;

    let tlen = (data.len() - off).min(GZIP_TRAILER_LEN);
    let (mut pin_crc, mut pin_isize) = (None, None);
    if tlen > 0 {
        let mut tbuf = [0u8; GZIP_TRAILER_LEN];
        tbuf[..tlen].copy_from_slice(&data[off..off + tlen]);
        let plain = simulate_blocks(&blocks);
        let mut expected = [0u8; GZIP_TRAILER_LEN];
        expected[..4].copy_from_slice(&crc32(&plain).to_le_bytes());
        expected[4..8].copy_from_slice(&(plain.len() as u32).to_le_bytes());
        if tbuf[..tlen.min(4)] != expected[..tlen.min(4)] {
            pin_crc = Some(u32::from_le_bytes([tbuf[0], tbuf[1], tbuf[2], tbuf[3]]));
        }
        if tlen > 4 && tbuf[4..tlen] != expected[4..tlen] {
            pin_isize = Some(u32::from_le_bytes([tbuf[4], tbuf[5], tbuf[6], tbuf[7]]));
        }
    }
    off += tlen;
    Some((
        DeflateIL {
            envelope: StreamEnvelope::Gzip {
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
                crc32: pin_crc,
                isize: pin_isize,
                trailer_len: tlen as u8,
            },
            blocks,
            final_pad_bits,
            next_member: None,
        },
        off,
    ))
}

/// Lift an RFC 1952 gzip stream (including chained multi-member streams) into [`DeflateIL`].
pub fn lift_gzip(data: &[u8]) -> Option<DeflateIL> {
    let (mut first, mut off) = lift_one_gzip_member(data)?;
    let mut tail = &mut first.next_member;
    while let Some((member, consumed)) = lift_one_gzip_member(&data[off..]) {
        off += consumed;
        tail = &mut tail.insert(Box::new(member)).next_member;
    }
    Some(first)
}

fn lift_deflate_blocks(data: &[u8]) -> Option<(Vec<BlockIL>, usize, u8)> {
    let mut reader = BitReader::new(data);
    let mut blocks = Vec::new();
    let mut fixed_table: Option<DecodeTable> = None;

    loop {
        let saved = reader;
        let (Some(bfinal_bit), Some(btype)) = (reader.read(1), reader.read(2)) else {
            reader = saved;
            break;
        };
        let bfinal = bfinal_bit != 0;
        let content = match btype as u8 {
            BTYPE_STORED => {
                let align_pad = reader.align_to_byte();
                let (Some(len), Some(nlen)) = (reader.read_u16_le(), reader.read_u16_le()) else {
                    reader = saved;
                    break;
                };
                let payload = reader.read_bytes_up_to(len as usize);
                BlockContent::Stored {
                    align_pad,
                    len_override: (payload.len() != len as usize).then_some(len),
                    nlen_override: (nlen != !len).then_some(nlen),
                    data: payload,
                }
            }
            BTYPE_FIXED => {
                let table =
                    fixed_table.get_or_insert_with(|| DecodeTable::build(&fixed_lit_lengths()));
                let (tokens, has_eob) = lift_tokens(&mut reader, table, None);
                BlockContent::FixedHuffman { tokens, has_eob }
            }
            BTYPE_DYNAMIC => {
                let Some(blk) = lift_dynamic_block(&mut reader) else {
                    reader = saved;
                    break;
                };
                blk
            }
            BTYPE_RESERVED => BlockContent::Reserved,
            _ => unreachable!(),
        };

        let terminated = content.is_terminated();
        blocks.push(BlockIL { bfinal, content });
        if bfinal || !terminated {
            break;
        }
    }

    if blocks.is_empty() {
        return None;
    }
    let pad_bits = reader.align_to_byte();
    Some((blocks, reader.byte_pos(), pad_bits))
}

#[inline]
fn raw_ref(
    len_symbol: u16,
    len_extra: (u8, u16),
    dist_symbol: Option<u8>,
    dist_extra: (u8, u16),
) -> TokenIL {
    TokenIL::RawReference {
        len_symbol,
        len_extra_bits: len_extra.0,
        len_extra_val: len_extra.1,
        dist_symbol,
        dist_extra_bits: dist_extra.0,
        dist_extra_val: dist_extra.1,
    }
}

fn lift_backref(
    len_sym: u16,
    reader: &mut BitReader<'_>,
    dist_table: Option<&DecodeTable>,
) -> (TokenIL, bool) {
    let (len_base, len_eb) = LENGTH_TABLE[(len_sym - DEFLATE_FIRST_LENGTH_CODE) as usize];
    let Some(len_ev) = reader.read(len_eb) else {
        return (
            raw_ref(len_sym, reader.read_partial(len_eb), None, (0, 0)),
            true,
        );
    };
    let len_extra = (len_eb, len_ev as u16);

    let dist_sym = match dist_table {
        Some(t) => t.decode(reader).map(|d| d as u8),
        None => reader
            .read(FIXED_DIST_BITS)
            .map(|r| reverse_bits(r as u16, FIXED_DIST_BITS) as u8),
    };
    let Some(dist_sym) = dist_sym else {
        return (raw_ref(len_sym, len_extra, None, (0, 0)), true);
    };
    let Some(&(dist_base, dist_eb)) = DISTANCE_TABLE.get(dist_sym as usize) else {
        return (raw_ref(len_sym, len_extra, Some(dist_sym), (0, 0)), false);
    };
    let Some(dist_ev) = reader.read(dist_eb) else {
        return (
            raw_ref(
                len_sym,
                len_extra,
                Some(dist_sym),
                reader.read_partial(dist_eb),
            ),
            true,
        );
    };
    let dist_extra = (dist_eb, dist_ev as u16);

    if len_sym == DEFLATE_NONCANONICAL_LEN_258_CODE
        && len_extra.1 == DEFLATE_NONCANONICAL_LEN_258_EXTRA
    {
        (
            raw_ref(len_sym, len_extra, Some(dist_sym), dist_extra),
            false,
        )
    } else {
        (
            TokenIL::Reference {
                length: len_base + len_extra.1,
                distance: dist_base + dist_extra.1,
            },
            false,
        )
    }
}

fn lift_tokens(
    reader: &mut BitReader<'_>,
    lit_table: &DecodeTable,
    dist_table: Option<&DecodeTable>,
) -> (Vec<TokenIL>, bool) {
    let mut tokens = Vec::new();
    loop {
        let Some(sym) = lit_table.decode(reader) else {
            return (tokens, false);
        };
        if sym == DEFLATE_EOB {
            return (tokens, true);
        }
        if sym < DEFLATE_EOB {
            tokens.push(TokenIL::Literal(sym as u8));
        } else if sym > DEFLATE_MAX_VALID_LENGTH_CODE {
            tokens.push(raw_ref(sym, (0, 0), None, (0, 0)));
        } else {
            let (tok, truncated) = lift_backref(sym, reader, dist_table);
            tokens.push(tok);
            if truncated {
                return (tokens, false);
            }
        }
    }
}

fn lift_dynamic_block(reader: &mut BitReader<'_>) -> Option<BlockContent> {
    let hlit = reader.read(5)? as usize + MIN_HLIT;
    let hdist = reader.read(5)? as usize + MIN_HDIST;
    let hclen = reader.read(4)? as usize + MIN_HCLEN;
    let mut cl_lengths = [0u8; CL_ALPHABET_SIZE];
    for &sym in &CL_ORDER[..hclen] {
        cl_lengths[sym] = reader.read(3)? as u8;
    }

    let cl_table = DecodeTable::build(&cl_lengths);
    let total = hlit + hdist;
    let mut code_lengths = Vec::with_capacity(total);
    let mut cl_ops = Vec::new();
    let mut header_complete = true;

    while code_lengths.len() < total {
        let Some(sym) = cl_table.decode(reader) else {
            header_complete = false;
            break;
        };
        match sym as u8 {
            len @ 0..=MAX_HUFFMAN_BITS => {
                code_lengths.push(len);
                cl_ops.push(CodeLengthOp::Literal(len));
            }
            sym_u8 @ CL_REPEAT_PREV..=CL_REPEAT_ZERO_LONG => {
                let (eb, min_count, _) = cl_repeat_spec(sym_u8);
                let Some(ev) = reader.read(eb) else {
                    let (bits, val) = reader.read_partial(eb);
                    cl_ops.push(CodeLengthOp::Truncated {
                        sym: sym_u8,
                        extra_bits: bits,
                        extra_val: val as u8,
                    });
                    header_complete = false;
                    break;
                };
                let count = (ev as u8) + min_count;
                let (fill, op) = match sym_u8 {
                    CL_REPEAT_PREV => (
                        *code_lengths.last().unwrap_or(&0),
                        CodeLengthOp::RepeatPrev(count),
                    ),
                    CL_REPEAT_ZERO_SHORT => (0u8, CodeLengthOp::RepeatZeroShort(count)),
                    _ => (0u8, CodeLengthOp::RepeatZeroLong(count)),
                };
                code_lengths.extend(std::iter::repeat_n(fill, count as usize));
                cl_ops.push(op);
            }
            _ => unreachable!(),
        }
    }

    code_lengths.resize(total, 0);
    let dist_lengths = code_lengths.split_off(hlit);
    let lit_len_lengths = code_lengths;

    let (tokens, has_eob) = if header_complete {
        let ll_table = DecodeTable::build(&lit_len_lengths);
        let dist_table = DecodeTable::build(&dist_lengths);
        lift_tokens(reader, &ll_table, Some(&dist_table))
    } else {
        (Vec::new(), false)
    };

    Some(BlockContent::DynamicHuffman {
        lit_len_lengths,
        dist_lengths,
        cl_lengths: Some(cl_lengths),
        hclen: Some(hclen as u8),
        cl_ops: Some(cl_ops),
        tokens,
        has_eob,
    })
}
