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

//! `DeflateIL` — typed intermediate language for RFC 1951 DEFLATE, RFC 1950 zlib,
//! and RFC 1952 gzip streams.

use serde::{Deserialize, Serialize};

use crate::constants::{
    CINFO_32K, CM_DEFLATE, FLEVEL_DEFAULT, GZIP_TRAILER_LEN, ZLIB_DICT_ID_LEN, ZLIB_TRAILER_LEN,
};

pub(crate) mod bits;
pub(crate) mod cl;
pub mod lift;
pub mod lower;
mod simulate;

pub use self::lift::lift_auto;

/// Output envelope mode for generation, mutation, and CLI selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum OutputFormat {
    Auto,
    Raw,
    Zlib,
    Gzip,
}

/// Top-level intermediate language node representing one framed or raw DEFLATE
/// stream, optionally followed by chained members (e.g. multi-member gzip).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeflateIL {
    pub envelope: StreamEnvelope,
    pub blocks: Vec<BlockIL>,
    /// Alignment padding bits filling the trailing partial byte (`1..=7` bits)
    /// before trailer/EOF. Ignored when already byte-aligned.
    pub final_pad_bits: u8,
    pub next_member: Option<Box<DeflateIL>>,
}

/// Outer container framing around a DEFLATE block sequence.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StreamEnvelope {
    Raw,
    Zlib {
        cm: u8,
        cinfo: u8,
        flevel: u8,
        fdict: bool,
        fcheck: Option<u8>,
        dict_id: Option<u32>,
        dict_id_len: u8,
        adler32: Option<u32>,
        trailer_len: u8,
    },
    Gzip {
        cm: u8,
        flg: u8,
        mtime: u32,
        xfl: u8,
        os: u8,
        extra: Option<Vec<GzipExtraSubfield>>,
        extra_xlen: Option<u16>,
        fname: Option<Vec<u8>>,
        fname_terminated: bool,
        fcomment: Option<Vec<u8>>,
        fcomment_terminated: bool,
        fhcrc: Option<u16>,
        crc32: Option<u32>,
        isize: Option<u32>,
        trailer_len: u8,
    },
}

/// RFC 1952 section 2.3.1.1 `FEXTRA` subfield (`SI1 || SI2 || LEN || DATA`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GzipExtraSubfield {
    pub si1: u8,
    pub si2: u8,
    pub len_override: Option<u16>,
    pub data: Vec<u8>,
}

/// A single RFC 1951 DEFLATE block.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlockIL {
    pub bfinal: bool,
    pub content: BlockContent,
}

/// Typed payload for all four 2-bit RFC 1951 `BTYPE` values.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BlockContent {
    Stored {
        align_pad: u8,
        len_override: Option<u16>,
        nlen_override: Option<u16>,
        data: Vec<u8>,
    },
    FixedHuffman {
        tokens: Vec<TokenIL>,
        has_eob: bool,
    },
    DynamicHuffman {
        lit_len_lengths: Vec<u8>,
        dist_lengths: Vec<u8>,
        cl_lengths: Option<[u8; 19]>,
        hclen: Option<u8>,
        cl_ops: Option<Vec<CodeLengthOp>>,
        tokens: Vec<TokenIL>,
        has_eob: bool,
    },
    Reserved,
}

/// Code-length alphabet operation (RFC 1951 section 3.2.7, symbols `0..=18`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CodeLengthOp {
    Literal(u8),
    RepeatPrev(u8),
    RepeatZeroShort(u8),
    RepeatZeroLong(u8),
    Truncated {
        sym: u8,
        extra_bits: u8,
        extra_val: u8,
    },
}

/// A token inside a Fixed or Dynamic Huffman DEFLATE block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TokenIL {
    Literal(u8),
    Reference {
        length: u16,
        distance: u16,
    },
    /// Explicit wire-level symbol token for non-canonical length 258, illegal
    /// symbols `286..=287` / distance codes `30..=31`, and EOF-truncated refs.
    RawReference {
        len_symbol: u16,
        len_extra_bits: u8,
        len_extra_val: u16,
        dist_symbol: Option<u8>,
        dist_extra_bits: u8,
        dist_extra_val: u16,
    },
}

impl StreamEnvelope {
    pub fn default_zlib() -> Self {
        Self::Zlib {
            cm: CM_DEFLATE,
            cinfo: CINFO_32K,
            flevel: FLEVEL_DEFAULT,
            fdict: false,
            fcheck: None,
            dict_id: None,
            dict_id_len: ZLIB_DICT_ID_LEN as u8,
            adler32: None,
            trailer_len: ZLIB_TRAILER_LEN as u8,
        }
    }

    pub fn default_gzip() -> Self {
        Self::Gzip {
            cm: CM_DEFLATE,
            flg: 0,
            mtime: 0,
            xfl: 0,
            os: 0x03,
            extra: None,
            extra_xlen: None,
            fname: None,
            fname_terminated: true,
            fcomment: None,
            fcomment_terminated: true,
            fhcrc: None,
            crc32: None,
            isize: None,
            trailer_len: GZIP_TRAILER_LEN as u8,
        }
    }
}

impl BlockContent {
    pub fn stored(data: Vec<u8>) -> Self {
        Self::Stored {
            align_pad: 0,
            len_override: None,
            nlen_override: None,
            data,
        }
    }

    pub fn fixed(tokens: Vec<TokenIL>) -> Self {
        Self::FixedHuffman {
            tokens,
            has_eob: true,
        }
    }

    pub fn dynamic(lit_len_lengths: Vec<u8>, dist_lengths: Vec<u8>, tokens: Vec<TokenIL>) -> Self {
        Self::DynamicHuffman {
            lit_len_lengths,
            dist_lengths,
            cl_lengths: None,
            hclen: None,
            cl_ops: None,
            tokens,
            has_eob: true,
        }
    }

    pub fn is_terminated(&self) -> bool {
        match self {
            Self::Stored {
                len_override, data, ..
            } => len_override.is_none_or(|l| l as usize == data.len()),
            Self::FixedHuffman { has_eob, .. } | Self::DynamicHuffman { has_eob, .. } => *has_eob,
            Self::Reserved => false,
        }
    }
}

impl DeflateIL {
    pub fn raw(blocks: Vec<BlockIL>) -> Self {
        Self::with_envelope(StreamEnvelope::Raw, blocks)
    }

    pub fn with_envelope(envelope: StreamEnvelope, blocks: Vec<BlockIL>) -> Self {
        Self {
            envelope,
            blocks,
            final_pad_bits: 0,
            next_member: None,
        }
    }

    pub fn minimal() -> Self {
        Self::raw(vec![BlockIL {
            bfinal: true,
            content: BlockContent::stored(Vec::new()),
        }])
    }

    pub(crate) fn members(&self) -> impl Iterator<Item = &Self> {
        std::iter::successors(Some(self), |m| m.next_member.as_deref())
    }

    /// Normalize the envelope (and chained members) to match `fmt`.
    pub fn enforce_format(&mut self, fmt: OutputFormat) -> bool {
        match fmt {
            OutputFormat::Auto => false,
            OutputFormat::Raw => {
                let changed =
                    !matches!(self.envelope, StreamEnvelope::Raw) || self.next_member.is_some();
                self.envelope = StreamEnvelope::Raw;
                self.next_member = None;
                changed
            }
            OutputFormat::Zlib => {
                let mut changed = false;
                if !matches!(self.envelope, StreamEnvelope::Zlib { .. }) {
                    self.envelope = StreamEnvelope::default_zlib();
                    changed = true;
                }
                changed |= self.next_member.take().is_some();
                changed
            }
            OutputFormat::Gzip => {
                let mut changed = false;
                let mut cur = self;
                loop {
                    if !matches!(cur.envelope, StreamEnvelope::Gzip { .. }) {
                        cur.envelope = StreamEnvelope::default_gzip();
                        changed = true;
                    }
                    let Some(next) = cur.next_member.as_deref_mut() else {
                        break;
                    };
                    cur = next;
                }
                changed
            }
        }
    }

    pub fn member_count(&self) -> usize {
        self.members().count()
    }

    pub fn member_mut(&mut self, index: usize) -> &mut Self {
        let mut cur = self;
        for _ in 0..index {
            if cur.next_member.is_none() {
                break;
            }
            cur = cur.next_member.as_deref_mut().expect("checked non-None");
        }
        cur
    }
}
