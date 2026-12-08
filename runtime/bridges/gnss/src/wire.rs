// SPDX-License-Identifier: MIT
//! Pure-Rust AIDL parcel encoder and decoder matching `onebridges::hal::aidl` wire layout plus `f64`
//! (`double`) support for `GnssLocation`, `ElapsedRealtime`, `GnssSignalType`, and `IGnssCallback`.
//! Kept free of Linux/Android FFI so GNSS parcel and privacy tests execute natively on any host.

pub const HEADER_SYST: u32 = 0x5359_5354; // 'SYST'
pub const PARCEL_LIMIT: usize = 16384;

pub const INTERFACE: u32 = 0x5f4e_5446; // '_NTF'
pub const PING: u32 = 0x5f50_4e47; // '_PNG'
pub const GET_VERSION: u32 = 0x00ff_ffff;
pub const GET_HASH: u32 = 0x00ff_fffe;

#[derive(Clone, Default)]
pub struct WireParcel {
    data: Vec<u8>,
    overflow: bool,
}

impl WireParcel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_token(descriptor: &str) -> Self {
        let mut p = Self::new();
        p.put_token(descriptor);
        p
    }

    pub fn bytes(&self) -> &[u8] {
        &self.data
    }

    pub fn is_overflow(&self) -> bool {
        self.overflow
    }

    fn room(&mut self, len: usize) -> Option<usize> {
        let padded = (len + 3) & !3;
        if self.overflow || padded > PARCEL_LIMIT.saturating_sub(self.data.len()) {
            self.overflow = true;
            return None;
        }
        let at = self.data.len();
        self.data.resize(at + padded, 0);
        Some(at)
    }

    pub fn put_i32(&mut self, value: i32) {
        if let Some(at) = self.room(4) {
            self.data[at..at + 4].copy_from_slice(&value.to_ne_bytes());
        }
    }

    pub fn put_u32(&mut self, value: u32) {
        self.put_i32(value as i32);
    }

    pub fn put_bool(&mut self, value: bool) {
        self.put_i32(i32::from(value));
    }

    pub fn put_f32(&mut self, value: f32) {
        self.put_u32(value.to_bits());
    }

    pub fn put_i64(&mut self, value: i64) {
        self.put_u32(value as u32);
        self.put_u32((value as u64 >> 32) as u32);
    }

    pub fn put_f64(&mut self, value: f64) {
        self.put_i64(value.to_bits() as i64);
    }

    pub fn put_string(&mut self, text: Option<&str>) {
        let Some(text) = text else {
            self.put_i32(-1);
            return;
        };
        let utf16: Vec<u16> = text.encode_utf16().collect();
        self.put_i32(utf16.len() as i32);
        if let Some(at) = self.room((utf16.len() + 1) * 2) {
            for (i, unit) in utf16.into_iter().enumerate() {
                self.data[at + 2 * i..at + 2 * i + 2].copy_from_slice(&unit.to_le_bytes());
            }
        }
    }

    pub fn put_str(&mut self, text: &str) {
        self.put_string(Some(text));
    }

    pub fn put_token(&mut self, descriptor: &str) {
        self.put_u32(0x8000_0000);
        self.put_i32(-1);
        self.put_u32(HEADER_SYST);
        self.put_str(descriptor);
    }

    pub fn put_ok(&mut self) {
        self.put_i32(0);
    }

    pub fn put_parcelable(&mut self, body: impl FnOnce(&mut WireParcel)) {
        self.put_i32(1);
        let at = self.data.len();
        self.put_i32(0);
        body(self);
        if !self.overflow {
            let size = (self.data.len() - at) as i32;
            self.data[at..at + 4].copy_from_slice(&size.to_ne_bytes());
        }
    }
}

pub struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
    bad: bool,
}

impl<'a> WireReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, bad: false }
    }

    pub fn is_bad(&self) -> bool {
        self.bad
    }

    pub fn mark_bad(&mut self) {
        self.bad = true;
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn set_position(&mut self, pos: usize) {
        if pos <= self.data.len() {
            self.pos = pos;
        } else {
            self.bad = true;
        }
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let padded = len.checked_add(3).map(|n| n & !3)?;
        if self.bad || padded > self.data.len().saturating_sub(self.pos) {
            self.bad = true;
            return None;
        }
        let s = &self.data[self.pos..self.pos + len];
        self.pos += padded;
        Some(s)
    }

    pub fn i32(&mut self) -> i32 {
        self.take(4).map_or(0, |b| i32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u32(&mut self) -> u32 {
        self.i32() as u32
    }

    pub fn bool(&mut self) -> bool {
        self.i32() != 0
    }

    pub fn f32(&mut self) -> f32 {
        f32::from_bits(self.u32())
    }

    pub fn i64(&mut self) -> i64 {
        let lo = self.u32() as u64;
        let hi = self.u32() as u64;
        (hi << 32 | lo) as i64
    }

    pub fn f64(&mut self) -> f64 {
        f64::from_bits(self.i64() as u64)
    }

    pub fn string(&mut self, max_chars: usize) -> Option<String> {
        let n = self.i32();
        if self.bad {
            return None;
        }
        if n == -1 {
            return Some(String::new());
        }
        if n < 0 || (n as usize) > self.data.len().saturating_sub(self.pos) / 2 {
            self.bad = true;
            return None;
        }
        let raw = self.take((n as usize + 1) * 2)?;
        let count = (n as usize).min(max_chars);
        let units: Vec<u16> = (0..count).map(|i| u16::from_le_bytes([raw[2 * i], raw[2 * i + 1]])).collect();
        Some(String::from_utf16_lossy(&units))
    }

    pub fn token(&mut self, expected: &str) -> bool {
        let _policy = self.i32();
        let _work = self.i32();
        let _header = self.u32();
        self.string(127).is_some_and(|s| s == expected)
    }

    pub fn parcelable(&mut self) -> Option<usize> {
        let marker = self.i32();
        if self.bad || marker != 1 {
            if marker != 0 {
                self.bad = true;
            }
            return None;
        }
        let start = self.pos;
        let size = self.i32();
        if self.bad || size < 4 || (size as usize) > self.data.len().saturating_sub(start) {
            self.bad = true;
            return None;
        }
        Some(start + size as usize)
    }

    pub fn status(&mut self) -> Result<(), (i32, i32)> {
        let mut ex = self.i32();
        if ex == -127 || ex == -128 {
            let start = self.pos;
            let size = self.i32();
            if self.bad || size < 4 || (size as usize) > self.data.len().saturating_sub(start) {
                self.bad = true;
                return Err((-2_147_483_647, 0));
            }
            self.pos = start + size as usize;
            ex = if ex == -128 { 0 } else { self.i32() };
        }
        if self.bad {
            return Err((-2_147_483_647, 0));
        }
        if ex == 0 {
            return Ok(());
        }
        let _msg = self.string(63);
        let start = self.pos;
        let trace = self.i32();
        if !self.bad && trace > 4 && (trace as usize) <= self.data.len().saturating_sub(start) {
            self.pos = start + trace as usize;
        }
        let code = if ex == -8 { self.i32() } else { ex };
        Err((ex, code))
    }
}
