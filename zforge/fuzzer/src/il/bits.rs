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

//! LSB-first bit reader and writer shared by [`super::lift`] and [`super::lower`].

#[inline]
fn low_mask(n: u8) -> u64 {
    if n >= 32 {
        u32::MAX as u64
    } else {
        (1u64 << n) - 1
    }
}

pub(crate) struct BitWriter<'a> {
    buf: &'a mut Vec<u8>,
    current: u64,
    filled: u8,
}

impl<'a> BitWriter<'a> {
    pub(crate) fn new(buf: &'a mut Vec<u8>) -> Self {
        Self {
            buf,
            current: 0,
            filled: 0,
        }
    }

    #[inline]
    pub(crate) fn write(&mut self, value: u32, width: u8) {
        if width == 0 {
            return;
        }
        let w = width.min(32);
        self.current |= (value as u64 & low_mask(w)) << self.filled;
        self.filled += w;
        while self.filled >= 8 {
            self.buf.push(self.current as u8);
            self.current >>= 8;
            self.filled -= 8;
        }
    }

    #[inline]
    pub(crate) fn write_block_header(&mut self, btype: u8, bfinal: bool) {
        self.write((bfinal as u32) | (((btype & 0x03) as u32) << 1), 3);
    }

    pub(crate) fn align_with_pad(&mut self, pad: u8) {
        if self.filled > 0 {
            self.write(pad as u32, 8 - self.filled);
        }
    }

    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) {
        debug_assert_eq!(self.filled, 0);
        self.buf.extend_from_slice(bytes);
    }
}

#[derive(Clone, Copy)]
pub(crate) struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bits_avail: u8,
}

impl<'a> BitReader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bits_avail: 0,
        }
    }

    #[inline]
    pub(crate) fn byte_pos(&self) -> usize {
        self.pos
    }

    #[inline]
    fn ensure(&mut self, n: u8) {
        while self.bits_avail < n && self.pos < self.data.len() {
            self.bit_buf |= (self.data[self.pos] as u64) << self.bits_avail;
            self.pos += 1;
            self.bits_avail += 8;
        }
    }

    #[inline]
    pub(crate) fn read(&mut self, n: u8) -> Option<u32> {
        if n == 0 {
            return Some(0);
        }
        self.ensure(n);
        if self.bits_avail < n {
            return None;
        }
        let val = (self.bit_buf & low_mask(n)) as u32;
        self.consume(n);
        Some(val)
    }

    #[inline]
    pub(crate) fn peek_up_to(&mut self, max_n: u8) -> (u8, u32) {
        self.ensure(max_n);
        let avail = self.bits_avail.min(max_n);
        (avail, (self.bit_buf & low_mask(avail)) as u32)
    }

    #[inline]
    pub(crate) fn read_partial(&mut self, max_n: u8) -> (u8, u16) {
        let (bits, val) = self.peek_up_to(max_n);
        self.consume(bits);
        (bits, val as u16)
    }

    #[inline]
    pub(crate) fn consume(&mut self, n: u8) {
        self.bit_buf >>= n;
        self.bits_avail -= n;
    }

    pub(crate) fn align_to_byte(&mut self) -> u8 {
        let pad_len = self.bits_avail % 8;
        let pad_bits = if pad_len > 0 {
            let v = (self.bit_buf & low_mask(pad_len)) as u8;
            self.consume(pad_len);
            v
        } else {
            0
        };
        self.pos -= (self.bits_avail / 8) as usize;
        self.bit_buf = 0;
        self.bits_avail = 0;
        pad_bits
    }

    pub(crate) fn read_bytes_up_to(&mut self, max_n: usize) -> Vec<u8> {
        let take = self.data.len().saturating_sub(self.pos).min(max_n);
        let bytes = self.data[self.pos..self.pos + take].to_vec();
        self.pos += take;
        bytes
    }

    pub(crate) fn read_u16_le(&mut self) -> Option<u16> {
        let (&bytes, _) = self.data[self.pos..].split_first_chunk::<2>()?;
        self.pos += 2;
        Some(u16::from_le_bytes(bytes))
    }
}
