// SPDX-License-Identifier: MIT
//! GSM 03.40 / 03.38 SMS PDU encoder, decoder, and concatenated UDH reassembler.
//!
//! Supports:
//! - `SMS-SUBMIT` encoding (`encode_submit_pdus`): international (`0x91`) / national (`0x81`) semi-octet BCD
//!   addresses, GSM 7-bit default + extension alphabet (`^{}[]~\|€`), automatic UCS-2 (`0x08`) fallback, and
//!   UDH multi-part splitting (`153` septets / `67` UTF-16 code units, `05 00 03 RR CC NN`).
//! - `SMS-DELIVER` decoding (`decode_deliver_pdu`): SMSC header stripping, `TP-FO`, `TP-OA` (BCD + 7-bit
//!   alphanumeric `0xD0`), `TP-PID`, `TP-DCS` (GSM-7, 8-bit, UCS-2), `TP-SCTS` -> UTC `timestamp_ms`, and bounded
//!   60-second concatenated UDH (`0x00` / `0x08`) reassembly.
//!
//! Privacy invariant: custom `Debug` implementations redact addresses and message bodies to byte lengths only.

use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, Instant};

/// Maximum GSM 7-bit septets in a single-part `SMS-SUBMIT` without UDH.
pub const GSM7_SINGLE_MAX_SEPTETS: usize = 160;
/// Maximum GSM 7-bit septets per part in a concatenated `SMS-SUBMIT` (with 6-byte UDH = 7 septets).
pub const GSM7_CONCAT_PART_SEPTETS: usize = 153;
/// Maximum UTF-16 code units in a single-part UCS-2 `SMS-SUBMIT` without UDH (140 bytes).
pub const UCS2_SINGLE_MAX_UNITS: usize = 70;
/// Maximum UTF-16 code units per part in a concatenated UCS-2 `SMS-SUBMIT` (134 bytes).
pub const UCS2_CONCAT_PART_UNITS: usize = 67;
/// Expiry window for incomplete concatenated SMS assemblies.
pub const CONCAT_EXPIRY: Duration = Duration::from_secs(60);
/// Maximum simultaneous incomplete concatenated SMS assemblies held in memory.
pub const CONCAT_MAX_ASSEMBLIES: usize = 64;
/// Maximum parts accepted in a concatenated SMS assembly.
pub const CONCAT_MAX_PARTS: u8 = 32;

const GSM7_ESC: u8 = 0x1B;

/// GSM 03.38 default 7-bit alphabet table (`0x00..=0x7F`; `0x1B` is ESC).
#[rustfmt::skip]
const GSM7_DEFAULT: [char; 128] = [
    '@',  '£',  '$',  '¥',  'è',  'é',  'ù',  'ì',  'ò',  'Ç',  '\n', 'Ø',  'ø',  '\r', 'Å',  'å',
    'Δ',  '_',  'Φ',  'Γ',  'Λ',  'Ω',  'Π',  'Ψ',  'Σ',  'Θ',  'Ξ',  '\x1B', 'Æ', 'æ', 'ß',  'É',
    ' ',  '!',  '"',  '#',  '¤',  '%',  '&',  '\'', '(',  ')',  '*',  '+',  ',',  '-',  '.',  '/',
    '0',  '1',  '2',  '3',  '4',  '5',  '6',  '7',  '8',  '9',  ':',  ';',  '<',  '=',  '>',  '?',
    '¡',  'A',  'B',  'C',  'D',  'E',  'F',  'G',  'H',  'I',  'J',  'K',  'L',  'M',  'N',  'O',
    'P',  'Q',  'R',  'S',  'T',  'U',  'V',  'W',  'X',  'Y',  'Z',  'Ä',  'Ö',  'Ñ',  'Ü',  '§',
    '¿',  'a',  'b',  'c',  'd',  'e',  'f',  'g',  'h',  'i',  'j',  'k',  'l',  'm',  'n',  'o',
    'p',  'q',  'r',  's',  't',  'u',  'v',  'w',  'x',  'y',  'z',  'ä',  'ö',  'ñ',  'ü',  'à',
];

fn gsm7_ext_to_char(code: u8) -> Option<char> {
    match code {
        0x0A => Some('\x0C'),
        0x14 => Some('^'),
        0x28 => Some('{'),
        0x29 => Some('}'),
        0x2F => Some('\\'),
        0x3C => Some('['),
        0x3D => Some('~'),
        0x3E => Some(']'),
        0x40 => Some('|'),
        0x65 => Some('€'),
        _ => None,
    }
}

fn char_to_gsm7_ext(ch: char) -> Option<u8> {
    match ch {
        '\x0C' => Some(0x0A),
        '^' => Some(0x14),
        '{' => Some(0x28),
        '}' => Some(0x29),
        '\\' => Some(0x2F),
        '[' => Some(0x3C),
        '~' => Some(0x3D),
        ']' => Some(0x3E),
        '|' => Some(0x40),
        '€' => Some(0x65),
        _ => None,
    }
}

fn char_to_gsm7(ch: char) -> Option<(u8, Option<u8>)> {
    if ch == '\x1B' {
        return None;
    }
    if let Some(idx) = GSM7_DEFAULT.iter().position(|&c| c == ch) {
        return Some((idx as u8, None));
    }
    char_to_gsm7_ext(ch).map(|ext| (GSM7_ESC, Some(ext)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmsPduError {
    InvalidAddress,
    TooLong,
    InvalidHex,
    Truncated,
    UnsupportedMti(u8),
    MalformedUdh,
    MalformedScts,
}

impl fmt::Display for SmsPduError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SmsPduError::InvalidAddress => f.write_str("invalid SMS address"),
            SmsPduError::TooLong => f.write_str("SMS body exceeds maximum part count"),
            SmsPduError::InvalidHex => f.write_str("invalid hex PDU"),
            SmsPduError::Truncated => f.write_str("truncated SMS PDU"),
            SmsPduError::UnsupportedMti(mti) => write!(f, "unsupported TP-MTI {mti}"),
            SmsPduError::MalformedUdh => f.write_str("malformed TP-UDH"),
            SmsPduError::MalformedScts => f.write_str("malformed TP-SCTS"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmsAlphabet {
    Gsm7,
    EightBit,
    Ucs2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConcatRef {
    pub ref_num: u16,
    pub total: u8,
    pub seq: u8,
}

#[derive(Clone, PartialEq, Eq)]
pub struct DecodedSmsPart {
    pub sender: String,
    pub body: String,
    pub timestamp_ms: u64,
    pub alphabet: SmsAlphabet,
    pub concat: Option<ConcatRef>,
    /// Preserved raw UTF-16 code units when `alphabet == SmsAlphabet::Ucs2` so split surrogate pairs reassemble cleanly.
    raw_ucs2: Option<Vec<u16>>,
}

impl fmt::Debug for DecodedSmsPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedSmsPart")
            .field("sender_len", &self.sender.len())
            .field("body_len", &self.body.len())
            .field("timestamp_ms", &self.timestamp_ms)
            .field("alphabet", &self.alphabet)
            .field("concat", &self.concat)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct DecodedSms {
    pub sender: String,
    pub body: String,
    pub timestamp_ms: u64,
    pub alphabet: SmsAlphabet,
    pub parts: u8,
}

impl fmt::Debug for DecodedSms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedSms")
            .field("sender_len", &self.sender.len())
            .field("body_len", &self.body.len())
            .field("timestamp_ms", &self.timestamp_ms)
            .field("alphabet", &self.alphabet)
            .field("parts", &self.parts)
            .finish()
    }
}

fn bcd_char_to_nibble(ch: char) -> Option<u8> {
    match ch {
        '0'..='9' => Some(ch as u8 - b'0'),
        '*' => Some(0x0A),
        '#' => Some(0x0B),
        _ => None,
    }
}

fn nibble_to_bcd_char(nib: u8) -> Option<char> {
    match nib & 0x0F {
        0..=9 => Some((b'0' + (nib & 0x0F)) as char),
        0x0A => Some('*'),
        0x0B => Some('#'),
        0x0C => Some('a'),
        0x0D => Some('b'),
        0x0E => Some('c'),
        _ => None,
    }
}

fn encode_tp_da(addr: &str) -> Result<Vec<u8>, SmsPduError> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return Err(SmsPduError::InvalidAddress);
    }
    let (ton_npi, raw_digits) = match trimmed.strip_prefix('+') {
        Some(rest) => (0x91u8, rest),
        None => (0x81u8, trimmed),
    };
    let mut nibbles = Vec::new();
    for ch in raw_digits.chars() {
        if matches!(ch, ' ' | '-' | '(' | ')') {
            continue;
        }
        nibbles.push(bcd_char_to_nibble(ch).ok_or(SmsPduError::InvalidAddress)?);
    }
    if nibbles.is_empty() || nibbles.len() > 20 {
        return Err(SmsPduError::InvalidAddress);
    }
    let mut out = Vec::with_capacity(2 + nibbles.len().div_ceil(2));
    out.push(nibbles.len() as u8);
    out.push(ton_npi);
    for pair in nibbles.chunks(2) {
        let lo = pair[0];
        let hi = pair.get(1).copied().unwrap_or(0x0F);
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Converts a `getSmscAddress` response (`"+12063130004"`, `"\"+12063130004\",145"`, or hex PDU)
/// into the uppercase hex `smsc_pdu` expected by `IRadioMessaging.sendSms`. Returns `""` if empty/invalid.
pub fn encode_smsc_pdu(smsc: &str) -> String {
    let trimmed = smsc.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Strip optional AT+CSCA `",145"` / `",129"` suffix and surrounding quotes.
    let stripped = trimmed.split(',').next().unwrap_or(trimmed).trim().trim_matches('"').trim();
    if stripped.is_empty() {
        return String::new();
    }
    // Pass through if already a valid SMSC hex PDU (`[len, toa, bcd...]`).
    if !stripped.starts_with('+')
        && stripped.len() >= 4
        && stripped.len() % 2 == 0
        && stripped.bytes().all(|b| b.is_ascii_hexdigit())
    {
        if let Ok(raw) = decode_hex(stripped) {
            if usize::from(raw[0]) + 1 == raw.len() && raw.len() >= 2 {
                return stripped.to_ascii_uppercase();
            }
        }
    }
    let (ton_npi, digits_str) = match stripped.strip_prefix('+') {
        Some(rest) => (0x91u8, rest),
        None => (0x81u8, stripped),
    };
    let mut nibbles = Vec::new();
    for ch in digits_str.chars() {
        if matches!(ch, ' ' | '-' | '(' | ')') {
            continue;
        }
        let Some(nib) = bcd_char_to_nibble(ch) else {
            return String::new();
        };
        nibbles.push(nib);
    }
    if nibbles.is_empty() || nibbles.len() > 20 {
        return String::new();
    }
    let addr_len_bytes = 1 + nibbles.len().div_ceil(2);
    let mut raw = Vec::with_capacity(1 + addr_len_bytes);
    raw.push(addr_len_bytes as u8);
    raw.push(ton_npi);
    for pair in nibbles.chunks(2) {
        let lo = pair[0];
        let hi = pair.get(1).copied().unwrap_or(0x0F);
        raw.push((hi << 4) | lo);
    }
    encode_hex(&raw)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0F)] as char);
    }
    out
}

pub fn decode_hex(hex: &str) -> Result<Vec<u8>, SmsPduError> {
    let s = hex.trim();
    if s.len() % 2 != 0 {
        return Err(SmsPduError::InvalidHex);
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16).ok_or(SmsPduError::InvalidHex)? as u8;
        let lo = (pair[1] as char).to_digit(16).ok_or(SmsPduError::InvalidHex)? as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn pack_gsm7_with_prefix(udh: &[u8], septets: &[u8]) -> (u8, Vec<u8>) {
    let udh_septets = if udh.is_empty() { 0 } else { (udh.len() * 8).div_ceil(7) };
    let total_septets = udh_septets + septets.len();
    let start_bit = udh_septets * 7;
    let total_bits = start_bit + septets.len() * 7;
    let total_bytes = total_bits.div_ceil(8).max(udh.len());
    let mut out = vec![0u8; total_bytes];
    if !udh.is_empty() {
        out[..udh.len()].copy_from_slice(udh);
    }
    for (i, &s) in septets.iter().enumerate() {
        let bit_pos = start_bit + i * 7;
        let byte_idx = bit_pos / 8;
        let bit_off = bit_pos % 8;
        let val = u16::from(s & 0x7F) << bit_off;
        out[byte_idx] |= (val & 0xFF) as u8;
        if bit_off > 1 && byte_idx + 1 < out.len() {
            out[byte_idx + 1] |= (val >> 8) as u8;
        }
    }
    (total_septets as u8, out)
}

fn unpack_gsm7(bytes: &[u8], start_septet: usize, total_septets: usize) -> Result<Vec<u8>, SmsPduError> {
    if total_septets < start_septet {
        return Err(SmsPduError::MalformedUdh);
    }
    let needed_bytes = (total_septets * 7).div_ceil(8);
    if bytes.len() < needed_bytes {
        return Err(SmsPduError::Truncated);
    }
    let mut out = Vec::with_capacity(total_septets - start_septet);
    for idx in start_septet..total_septets {
        let bit_pos = idx * 7;
        let byte_idx = bit_pos / 8;
        let bit_off = bit_pos % 8;
        let lo = u16::from(bytes[byte_idx]);
        let hi = if bit_off > 1 { u16::from(bytes[byte_idx + 1]) } else { 0 };
        let combined = lo | (hi << 8);
        out.push(((combined >> bit_off) & 0x7F) as u8);
    }
    Ok(out)
}

fn decode_gsm7_septets(septets: &[u8]) -> String {
    let mut out = String::with_capacity(septets.len());
    let mut i = 0;
    while i < septets.len() {
        let s = septets[i] & 0x7F;
        if s == GSM7_ESC {
            if let Some(&next) = septets.get(i + 1) {
                if let Some(ext_ch) = gsm7_ext_to_char(next & 0x7F) {
                    out.push(ext_ch);
                } else {
                    out.push(' ');
                }
                i += 2;
                continue;
            }
            out.push(' ');
            break;
        }
        out.push(GSM7_DEFAULT[usize::from(s)]);
        i += 1;
    }
    out
}

fn try_encode_gsm7_tokens(body: &str) -> Option<Vec<(u8, Option<u8>)>> {
    let mut tokens = Vec::with_capacity(body.len());
    for ch in body.chars() {
        tokens.push(char_to_gsm7(ch)?);
    }
    Some(tokens)
}

fn split_gsm7_tokens(tokens: &[(u8, Option<u8>)], max_septets: usize) -> Vec<Vec<u8>> {
    let mut parts = Vec::new();
    let mut cur = Vec::new();
    for &(a, b) in tokens {
        let cost = if b.is_some() { 2 } else { 1 };
        if !cur.is_empty() && cur.len() + cost > max_septets {
            parts.push(cur);
            cur = Vec::new();
        }
        cur.push(a);
        if let Some(ext) = b {
            cur.push(ext);
        }
    }
    if !cur.is_empty() || parts.is_empty() {
        parts.push(cur);
    }
    parts
}

fn split_ucs2_units(units: &[u16], max_units: usize) -> Vec<&[u16]> {
    if units.is_empty() {
        return vec![&[]];
    }
    let mut parts = Vec::new();
    let mut start = 0;
    while start < units.len() {
        let mut end = (start + max_units).min(units.len());
        if end < units.len() {
            let last = units[end - 1];
            // Never split a UTF-16 surrogate pair across SMS parts.
            if (0xD800..=0xDBFF).contains(&last) && end > start + 1 {
                end -= 1;
            }
        }
        parts.push(&units[start..end]);
        start = end;
    }
    parts
}

/// Encodes an outgoing SMS into one or more GSM 03.40 `SMS-SUBMIT` hex PDUs (without leading SMSC byte).
///
/// Automatically chooses GSM 7-bit (`TP-DCS = 0x00`) when all characters fit in GSM 03.38 default/extension tables,
/// or UCS-2 (`TP-DCS = 0x08`) otherwise. Splits multi-part messages with 8-bit concat UDH (`05 00 03 RR CC NN`).
/// Returns `(tp_mr, hex_pdu)` pairs.
pub fn encode_submit_pdus(addr: &str, body: &str, base_mr: u8) -> Result<Vec<(u8, String)>, SmsPduError> {
    let tp_da = encode_tp_da(addr)?;
    let mut out = Vec::new();

    if let Some(tokens) = try_encode_gsm7_tokens(body) {
        let total_septets: usize = tokens.iter().map(|&(_, ext)| if ext.is_some() { 2 } else { 1 }).sum();
        if total_septets <= GSM7_SINGLE_MAX_SEPTETS {
            let septets: Vec<u8> = tokens.iter().flat_map(|&(a, b)| std::iter::once(a).chain(b)).collect();
            let (udl, ud) = pack_gsm7_with_prefix(&[], &septets);
            let mut pdu = Vec::with_capacity(4 + tp_da.len() + ud.len());
            pdu.push(0x01); // TP-MTI = SMS-SUBMIT
            pdu.push(base_mr);
            pdu.extend_from_slice(&tp_da);
            pdu.push(0x00); // TP-PID
            pdu.push(0x00); // TP-DCS (GSM 7-bit)
            pdu.push(udl);
            pdu.extend_from_slice(&ud);
            out.push((base_mr, encode_hex(&pdu)));
            return Ok(out);
        }

        let chunks = split_gsm7_tokens(&tokens, GSM7_CONCAT_PART_SEPTETS);
        if chunks.len() > usize::from(CONCAT_MAX_PARTS) {
            return Err(SmsPduError::TooLong);
        }
        let total_parts = chunks.len() as u8;
        for (idx, chunk) in chunks.iter().enumerate() {
            let seq = (idx + 1) as u8;
            let mr = base_mr.wrapping_add(idx as u8);
            let udh = [0x05u8, 0x00, 0x03, base_mr, total_parts, seq];
            let (udl, ud) = pack_gsm7_with_prefix(&udh, chunk);
            let mut pdu = Vec::with_capacity(4 + tp_da.len() + ud.len());
            pdu.push(0x41); // TP-MTI = SMS-SUBMIT | TP-UDHI
            pdu.push(mr);
            pdu.extend_from_slice(&tp_da);
            pdu.push(0x00); // TP-PID
            pdu.push(0x00); // TP-DCS (GSM 7-bit)
            pdu.push(udl);
            pdu.extend_from_slice(&ud);
            out.push((mr, encode_hex(&pdu)));
        }
        return Ok(out);
    }

    let units: Vec<u16> = body.encode_utf16().collect();
    if units.len() <= UCS2_SINGLE_MAX_UNITS {
        let udl = (units.len() * 2) as u8;
        let mut pdu = Vec::with_capacity(4 + tp_da.len() + usize::from(udl));
        pdu.push(0x01); // TP-MTI = SMS-SUBMIT
        pdu.push(base_mr);
        pdu.extend_from_slice(&tp_da);
        pdu.push(0x00); // TP-PID
        pdu.push(0x08); // TP-DCS (UCS-2)
        pdu.push(udl);
        for u in units {
            pdu.extend_from_slice(&u.to_be_bytes());
        }
        out.push((base_mr, encode_hex(&pdu)));
        return Ok(out);
    }

    let chunks = split_ucs2_units(&units, UCS2_CONCAT_PART_UNITS);
    if chunks.len() > usize::from(CONCAT_MAX_PARTS) {
        return Err(SmsPduError::TooLong);
    }
    let total_parts = chunks.len() as u8;
    for (idx, chunk) in chunks.iter().enumerate() {
        let seq = (idx + 1) as u8;
        let mr = base_mr.wrapping_add(idx as u8);
        let udh = [0x05u8, 0x00, 0x03, base_mr, total_parts, seq];
        let udl = (udh.len() + chunk.len() * 2) as u8;
        let mut pdu = Vec::with_capacity(4 + tp_da.len() + usize::from(udl));
        pdu.push(0x41); // TP-MTI = SMS-SUBMIT | TP-UDHI
        pdu.push(mr);
        pdu.extend_from_slice(&tp_da);
        pdu.push(0x00); // TP-PID
        pdu.push(0x08); // TP-DCS (UCS-2)
        pdu.push(udl);
        pdu.extend_from_slice(&udh);
        for &u in *chunk {
            pdu.extend_from_slice(&u.to_be_bytes());
        }
        out.push((mr, encode_hex(&pdu)));
    }
    Ok(out)
}

fn decode_bcd_pair_byte(b: u8) -> Option<u8> {
    let lo = b & 0x0F;
    let hi = (b >> 4) & 0x0F;
    if lo > 9 || hi > 9 {
        return None;
    }
    Some(lo * 10 + hi)
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m_adj = i64::from(m) + if m > 2 { -3 } else { 9 };
    let doy = (153 * m_adj + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn decode_scts(scts: &[u8]) -> Result<u64, SmsPduError> {
    if scts.len() < 7 {
        return Err(SmsPduError::Truncated);
    }
    let yy = decode_bcd_pair_byte(scts[0]).ok_or(SmsPduError::MalformedScts)?;
    let month = decode_bcd_pair_byte(scts[1]).ok_or(SmsPduError::MalformedScts)?;
    let day = decode_bcd_pair_byte(scts[2]).ok_or(SmsPduError::MalformedScts)?;
    let hour = decode_bcd_pair_byte(scts[3]).ok_or(SmsPduError::MalformedScts)?;
    let minute = decode_bcd_pair_byte(scts[4]).ok_or(SmsPduError::MalformedScts)?;
    let second = decode_bcd_pair_byte(scts[5]).ok_or(SmsPduError::MalformedScts)?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return Err(SmsPduError::MalformedScts);
    }
    // GSM 03.40 9.2.3.11: byte 6 low nibble has bit 3 = sign (1 = negative) and bits 2..0 = tens of quarters;
    // high nibble has units of quarters.
    let tz_raw = scts[6];
    let tz_neg = (tz_raw & 0x08) != 0;
    let tz_tens = tz_raw & 0x07;
    let tz_units = (tz_raw >> 4) & 0x0F;
    if tz_units > 9 {
        return Err(SmsPduError::MalformedScts);
    }
    let quarters = i64::from(tz_tens) * 10 + i64::from(tz_units);
    let offset_secs = quarters * 15 * 60 * if tz_neg { -1 } else { 1 };

    let year = if yy >= 70 { 1900 + i64::from(yy) } else { 2000 + i64::from(yy) };
    let days = days_from_civil(year, u32::from(month), u32::from(day));
    let local_secs = days * 86400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    let utc_secs = (local_secs - offset_secs).max(0);
    Ok((utc_secs as u64) * 1000)
}

fn decode_dcs(tp_dcs: u8) -> SmsAlphabet {
    if (tp_dcs & 0xC0) == 0x00 {
        match (tp_dcs >> 2) & 0x03 {
            0 => SmsAlphabet::Gsm7,
            1 => SmsAlphabet::EightBit,
            2 => SmsAlphabet::Ucs2,
            _ => SmsAlphabet::Gsm7,
        }
    } else if (tp_dcs & 0xF0) == 0xE0 {
        SmsAlphabet::Ucs2
    } else if (tp_dcs & 0xF0) == 0xF0 && (tp_dcs & 0x04) != 0 {
        SmsAlphabet::EightBit
    } else {
        SmsAlphabet::Gsm7
    }
}

fn decode_tp_oa(semi_octets: u8, toa: u8, bytes: &[u8]) -> Result<String, SmsPduError> {
    if (toa & 0x70) == 0x50 {
        // Alphanumeric sender ID (GSM 03.40 9.1.2.5): semi_octets counts useful nibbles.
        let char_count = (usize::from(semi_octets) * 4) / 7;
        let septets = unpack_gsm7(bytes, 0, char_count)?;
        return Ok(decode_gsm7_septets(&septets));
    }
    let mut out = String::new();
    if (toa & 0x70) == 0x10 {
        out.push('+');
    }
    let mut rem = usize::from(semi_octets);
    for &b in bytes {
        if rem == 0 {
            break;
        }
        if let Some(ch) = nibble_to_bcd_char(b & 0x0F) {
            out.push(ch);
        }
        rem -= 1;
        if rem == 0 {
            break;
        }
        if (b >> 4) != 0x0F {
            if let Some(ch) = nibble_to_bcd_char(b >> 4) {
                out.push(ch);
            }
        }
        rem -= 1;
    }
    Ok(out)
}

fn parse_udh_concat(udh_ies: &[u8]) -> Result<Option<ConcatRef>, SmsPduError> {
    let mut pos = 0;
    let mut concat = None;
    while pos < udh_ies.len() {
        let iei = *udh_ies.get(pos).ok_or(SmsPduError::MalformedUdh)?;
        let iedl = usize::from(*udh_ies.get(pos + 1).ok_or(SmsPduError::MalformedUdh)?);
        let data_start = pos + 2;
        let data_end = data_start + iedl;
        if data_end > udh_ies.len() {
            return Err(SmsPduError::MalformedUdh);
        }
        let data = &udh_ies[data_start..data_end];
        match iei {
            0x00 if iedl == 3 => {
                let (ref_id, total, seq) = (data[0], data[1], data[2]);
                if total >= 1 && seq >= 1 && seq <= total {
                    concat = Some(ConcatRef { ref_num: u16::from(ref_id), total, seq });
                }
            }
            0x08 if iedl == 4 => {
                let ref_num = u16::from_be_bytes([data[0], data[1]]);
                let (total, seq) = (data[2], data[3]);
                if total >= 1 && seq >= 1 && seq <= total {
                    concat = Some(ConcatRef { ref_num, total, seq });
                }
            }
            _ => {}
        }
        pos = data_end;
    }
    Ok(concat)
}

/// Decodes an ASCII hex `SMS-DELIVER` PDU string (with leading SMSC length byte).
pub fn decode_deliver_hex(hex: &str) -> Result<DecodedSmsPart, SmsPduError> {
    let raw = decode_hex(hex)?;
    decode_deliver_bytes(&raw)
}

/// Decodes a GSM 03.40 `SMS-DELIVER` PDU from either raw binary bytes or ASCII hex bytes.
pub fn decode_deliver_pdu(hex_or_bytes: &[u8]) -> Result<DecodedSmsPart, SmsPduError> {
    // No valid SMSC length byte is >= 0x30 (48 bytes), so pure ASCII hex >= 14 chars is unambiguous.
    if hex_or_bytes.len() >= 14
        && hex_or_bytes.len() % 2 == 0
        && hex_or_bytes.iter().all(|b| b.is_ascii_hexdigit() || b.is_ascii_whitespace())
    {
        let s = std::str::from_utf8(hex_or_bytes).map_err(|_| SmsPduError::InvalidHex)?;
        return decode_deliver_hex(s);
    }
    decode_deliver_bytes(hex_or_bytes)
}

/// Decodes raw binary `SMS-DELIVER` PDU bytes (with leading SMSC length byte as delivered by `IRadioMessaging.newSms`).
pub fn decode_deliver_bytes(pdu: &[u8]) -> Result<DecodedSmsPart, SmsPduError> {
    let smsc_len = usize::from(*pdu.first().ok_or(SmsPduError::Truncated)?);
    let tpdu_off = 1 + smsc_len;
    let tpdu = pdu.get(tpdu_off..).ok_or(SmsPduError::Truncated)?;
    let tp_fo = *tpdu.first().ok_or(SmsPduError::Truncated)?;
    let mti = tp_fo & 0x03;
    if mti != 0 {
        return Err(SmsPduError::UnsupportedMti(mti));
    }
    let udhi = (tp_fo & 0x40) != 0;

    let oa_semi = *tpdu.get(1).ok_or(SmsPduError::Truncated)?;
    let toa = *tpdu.get(2).ok_or(SmsPduError::Truncated)?;
    let oa_bytes_len = usize::from(oa_semi).div_ceil(2);
    if (toa & 0x70) != 0x50 && oa_semi > 20 {
        return Err(SmsPduError::InvalidAddress);
    }
    if oa_bytes_len > 24 {
        return Err(SmsPduError::InvalidAddress);
    }
    let oa_end = 3 + oa_bytes_len;
    let oa_bytes = tpdu.get(3..oa_end).ok_or(SmsPduError::Truncated)?;
    let sender = decode_tp_oa(oa_semi, toa, oa_bytes)?;

    let _tp_pid = *tpdu.get(oa_end).ok_or(SmsPduError::Truncated)?;
    let tp_dcs = *tpdu.get(oa_end + 1).ok_or(SmsPduError::Truncated)?;
    let scts = tpdu.get(oa_end + 2..oa_end + 9).ok_or(SmsPduError::Truncated)?;
    let timestamp_ms = decode_scts(scts)?;

    let tp_udl = usize::from(*tpdu.get(oa_end + 9).ok_or(SmsPduError::Truncated)?);
    let ud = tpdu.get(oa_end + 10..).ok_or(SmsPduError::Truncated)?;
    let alphabet = decode_dcs(tp_dcs);

    let (concat, udh_total_bytes) = if udhi {
        let udhl = usize::from(*ud.first().ok_or(SmsPduError::MalformedUdh)?);
        let total = 1 + udhl;
        if ud.len() < total {
            return Err(SmsPduError::MalformedUdh);
        }
        let concat = parse_udh_concat(&ud[1..total])?;
        (concat, total)
    } else {
        (None, 0)
    };

    let mut raw_ucs2 = None;
    let body = match alphabet {
        SmsAlphabet::Gsm7 => {
            let start_septet = if udhi { (udh_total_bytes * 8).div_ceil(7) } else { 0 };
            let septets = unpack_gsm7(ud, start_septet, tp_udl)?;
            decode_gsm7_septets(&septets)
        }
        SmsAlphabet::EightBit => {
            if ud.len() < tp_udl || tp_udl < udh_total_bytes {
                return Err(SmsPduError::Truncated);
            }
            let data = &ud[udh_total_bytes..tp_udl];
            String::from_utf8_lossy(data).into_owned()
        }
        SmsAlphabet::Ucs2 => {
            if ud.len() < tp_udl || tp_udl < udh_total_bytes {
                return Err(SmsPduError::Truncated);
            }
            let data = &ud[udh_total_bytes..tp_udl];
            let units: Vec<u16> = data.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            let text = String::from_utf16_lossy(&units);
            raw_ucs2 = Some(units);
            text
        }
    };

    Ok(DecodedSmsPart { sender, body, timestamp_ms, alphabet, concat, raw_ucs2 })
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ConcatKey {
    sender: String,
    ref_num: u16,
    total: u8,
}

struct PendingAssembly {
    created_at: Instant,
    timestamp_ms: u64,
    alphabet: SmsAlphabet,
    parts: Vec<Option<DecodedSmsPart>>,
}

/// Bounded 60-second concatenated `SMS-DELIVER` reassembler.
pub struct ConcatReassembler {
    expiry: Duration,
    max_assemblies: usize,
    pending: BTreeMap<ConcatKey, PendingAssembly>,
}

impl Default for ConcatReassembler {
    fn default() -> Self {
        Self::new(CONCAT_EXPIRY, CONCAT_MAX_ASSEMBLIES)
    }
}

impl fmt::Debug for ConcatReassembler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConcatReassembler").field("pending_count", &self.pending.len()).finish()
    }
}

impl ConcatReassembler {
    pub fn new(expiry: Duration, max_assemblies: usize) -> Self {
        Self { expiry, max_assemblies: max_assemblies.max(1), pending: BTreeMap::new() }
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn prune(&mut self, now: Instant) {
        self.pending.retain(|_, v| now.saturating_duration_since(v.created_at) < self.expiry);
    }

    /// Feeds one decoded part at current wall-clock `Instant::now()`.
    pub fn push(&mut self, part: DecodedSmsPart) -> Option<DecodedSms> {
        self.push_at(part, Instant::now())
    }

    /// Feeds one decoded part at explicit timestamp `now` (deterministic for unit tests).
    pub fn push_at(&mut self, part: DecodedSmsPart, now: Instant) -> Option<DecodedSms> {
        self.prune(now);
        let Some(concat) = part.concat else {
            return Some(DecodedSms {
                sender: part.sender,
                body: part.body,
                timestamp_ms: part.timestamp_ms,
                alphabet: part.alphabet,
                parts: 1,
            });
        };
        if concat.total <= 1 || concat.total > CONCAT_MAX_PARTS || concat.seq == 0 || concat.seq > concat.total {
            return Some(DecodedSms {
                sender: part.sender,
                body: part.body,
                timestamp_ms: part.timestamp_ms,
                alphabet: part.alphabet,
                parts: 1,
            });
        }

        let key = ConcatKey { sender: part.sender.clone(), ref_num: concat.ref_num, total: concat.total };
        if !self.pending.contains_key(&key) && self.pending.len() >= self.max_assemblies {
            if let Some(oldest_key) = self.pending.iter().min_by_key(|(_, v)| v.created_at).map(|(k, _)| k.clone()) {
                self.pending.remove(&oldest_key);
            }
        }

        let entry = self.pending.entry(key.clone()).or_insert_with(|| PendingAssembly {
            created_at: now,
            timestamp_ms: part.timestamp_ms,
            alphabet: part.alphabet,
            parts: vec![None; usize::from(concat.total)],
        });
        entry.timestamp_ms = entry.timestamp_ms.max(part.timestamp_ms);
        entry.parts[usize::from(concat.seq - 1)] = Some(part);

        if entry.parts.iter().any(Option::is_none) {
            return None;
        }
        let completed = self.pending.remove(&key)?;
        let all_ucs2 = completed.parts.iter().all(|p| p.as_ref().is_some_and(|x| x.raw_ucs2.is_some()));
        let body = if all_ucs2 {
            let mut units = Vec::new();
            for p in &completed.parts {
                if let Some(u) = p.as_ref().and_then(|x| x.raw_ucs2.as_ref()) {
                    units.extend_from_slice(u);
                }
            }
            String::from_utf16_lossy(&units)
        } else {
            let mut joined = String::new();
            for part in completed.parts.iter().flatten() {
                joined.push_str(&part.body);
            }
            joined
        };
        Some(DecodedSms {
            sender: key.sender,
            body,
            timestamp_ms: completed.timestamp_ms,
            alphabet: completed.alphabet,
            parts: key.total,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn submit_hex_to_deliver_bytes(submit_hex: &str, sender: &str, scts: [u8; 7]) -> Vec<u8> {
        let sub = decode_hex(submit_hex).unwrap();
        let tp_fo = sub[0];
        let udhi = (tp_fo & 0x40) != 0;
        let da_digits = usize::from(sub[2]);
        let da_bytes = da_digits.div_ceil(2);
        let pid_off = 4 + da_bytes;
        let tp_pid = sub[pid_off];
        let tp_dcs = sub[pid_off + 1];
        let tp_udl = sub[pid_off + 2];
        let tp_ud = &sub[pid_off + 3..];

        let oa = encode_tp_da(sender).unwrap();
        let mut deliv = Vec::new();
        deliv.push(0x00); // zero SMSC header
        deliv.push(if udhi { 0x44 } else { 0x04 }); // SMS-DELIVER | optional UDHI
        deliv.extend_from_slice(&oa);
        deliv.push(tp_pid);
        deliv.push(tp_dcs);
        deliv.extend_from_slice(&scts);
        deliv.push(tp_udl);
        deliv.extend_from_slice(tp_ud);
        deliv
    }

    #[test]
    fn encode_single_gsm7_matches_standard_vector_and_international_national() {
        // Matches iradio.rs vector: +15555589670 "Hello" -> "01000B915155559876F0000005C8329BFD06"
        let parts = encode_submit_pdus("+15555589670", "Hello", 0).unwrap();
        assert_eq!(parts, vec![(0, "01000B915155559876F0000005C8329BFD06".to_owned())]);

        // National address -> TON/NPI 0x81
        let nat = encode_submit_pdus("5551234", "Hi", 7).unwrap();
        assert_eq!(nat.len(), 1);
        assert_eq!(nat[0].0, 7);
        assert!(nat[0].1.starts_with("01070781"));

        // Invalid addresses rejected cleanly
        assert_eq!(encode_submit_pdus("", "Hi", 0), Err(SmsPduError::InvalidAddress));
        assert_eq!(encode_submit_pdus("abc", "Hi", 0), Err(SmsPduError::InvalidAddress));
        assert_eq!(encode_submit_pdus("+123456789012345678901", "Hi", 0), Err(SmsPduError::InvalidAddress));
    }

    #[test]
    fn encode_decode_gsm7_extension_chars_round_trip() {
        let text = "Price: €10 [a|b] {c~d}\\^";
        let parts = encode_submit_pdus("+15551234567", text, 3).unwrap();
        assert_eq!(parts.len(), 1);
        let deliv =
            submit_hex_to_deliver_bytes(&parts[0].1, "+15557654321", [0x62, 0x21, 0x60, 0x12, 0x00, 0x00, 0x00]);
        let decoded = decode_deliver_pdu(&deliv).unwrap();
        assert_eq!(decoded.alphabet, SmsAlphabet::Gsm7);
        assert_eq!(decoded.sender, "+15557654321");
        assert_eq!(decoded.body, text);
    }

    #[test]
    fn multipart_gsm7_splits_at_153_and_reassembles_out_of_order() {
        let body: String = (0..310).map(|i| char::from(b'a' + (i % 26) as u8)).collect();
        let parts = encode_submit_pdus("+15551234567", &body, 42).unwrap();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].0, 42);
        assert_eq!(parts[1].0, 43);
        assert_eq!(parts[2].0, 44);

        let scts = [0x62, 0x21, 0x60, 0x12, 0x30, 0x00, 0x00];
        let p0 = decode_deliver_pdu(&submit_hex_to_deliver_bytes(&parts[0].1, "+15551234567", scts)).unwrap();
        let p1 = decode_deliver_pdu(&submit_hex_to_deliver_bytes(&parts[1].1, "+15551234567", scts)).unwrap();
        let p2 = decode_deliver_pdu(&submit_hex_to_deliver_bytes(&parts[2].1, "+15551234567", scts)).unwrap();
        assert_eq!(p0.concat, Some(ConcatRef { ref_num: 42, total: 3, seq: 1 }));
        assert_eq!(p1.concat, Some(ConcatRef { ref_num: 42, total: 3, seq: 2 }));
        assert_eq!(p2.concat, Some(ConcatRef { ref_num: 42, total: 3, seq: 3 }));

        let mut reasm = ConcatReassembler::default();
        let t0 = Instant::now();
        assert!(reasm.push_at(p2, t0).is_none());
        assert!(reasm.push_at(p0, t0 + Duration::from_secs(2)).is_none());
        let done = reasm.push_at(p1, t0 + Duration::from_secs(4)).unwrap();
        assert_eq!(done.parts, 3);
        assert_eq!(done.body, body);
        assert_eq!(reasm.pending_count(), 0);
    }

    #[test]
    fn ucs2_emoji_and_cjk_multipart_round_trip() {
        // 71 characters with CJK + 4-byte emoji triggers UCS-2 67-unit split without splitting surrogate pair.
        let mut body = "你好世界".repeat(16); // 64 code units
        body.push_str("🚀🎉🔥✨"); // + 8 UTF-16 code units = 72 units -> 2 parts
        let parts = encode_submit_pdus("+15559990000", &body, 10).unwrap();
        assert_eq!(parts.len(), 2);

        let scts = [0x62, 0x21, 0x60, 0x12, 0x00, 0x00, 0x00];
        let mut reasm = ConcatReassembler::default();
        // Leading 0x00 SMSC + SMS-SUBMIT (MTI=1) must be rejected as UnsupportedMti(1).
        let mut submit_with_smsc = String::from("00");
        submit_with_smsc.push_str(&parts[0].1);
        assert_eq!(decode_deliver_pdu(submit_with_smsc.as_bytes()), Err(SmsPduError::UnsupportedMti(1)));

        let p0 = decode_deliver_pdu(&submit_hex_to_deliver_bytes(&parts[0].1, "+15559990000", scts)).unwrap();
        let p1 = decode_deliver_pdu(&submit_hex_to_deliver_bytes(&parts[1].1, "+15559990000", scts)).unwrap();
        assert_eq!(p0.alphabet, SmsAlphabet::Ucs2);
        assert!(reasm.push(p0).is_none());
        let full = reasm.push(p1).unwrap();
        assert_eq!(full.body, body);
        assert_eq!(full.alphabet, SmsAlphabet::Ucs2);
    }

    #[test]
    fn alphanumeric_sender_and_scts_timezone_decoding() {
        // SMSC (7 bytes), SMS-DELIVER (0x04), TP-OA alphanumeric "Apple" (9 semi-octets, 0xD0, 5 bytes: C1 38 3C 6E 06),
        // TP-PID=00, TP-DCS=00, TP-SCTS=2026-12-06 12:34:56 -06:00 (26 21 60 21 43 65 4A), TP-UDL=2, "OK" (4F A5 / CF 25)
        let mut pdu = vec![
            0x07, 0x91, 0x51, 0x55, 0x55, 0x12, 0x34, 0xF0, // SMSC
            0x04, // SMS-DELIVER
            0x09, 0xD0, // 9 nibbles, alphanumeric
        ];
        let (_, alpha_bytes) = pack_gsm7_with_prefix(&[], b"Apple");
        pdu.extend_from_slice(&alpha_bytes);
        pdu.extend_from_slice(&[
            0x00, // TP-PID
            0x00, // TP-DCS
            0x62, 0x21, 0x60, 0x21, 0x43, 0x65,
            0x4A, // 2026-12-06 12:34:56 -06:00 (quarters = 24 -> tens=2|8=0xA, ones=4 -> 0x4A)
        ]);
        let (udl, ud) = pack_gsm7_with_prefix(&[], b"OK");
        pdu.push(udl);
        pdu.extend_from_slice(&ud);

        let hex = encode_hex(&pdu);
        let d_raw = decode_deliver_pdu(&pdu).unwrap();
        let d_hex = decode_deliver_pdu(hex.as_bytes()).unwrap();
        assert_eq!(d_raw, d_hex);
        assert_eq!(d_raw.sender, "Apple");
        assert_eq!(d_raw.body, "OK");
        // 2026-12-06 12:34:56 -06:00 == 2026-12-06 18:34:56 UTC
        let expected_ms = (days_from_civil(2026, 12, 6) * 86400 + 18 * 3600 + 34 * 60 + 56) as u64 * 1000;
        assert_eq!(d_raw.timestamp_ms, expected_ms);

        // Redacted Debug never leaks sender or body
        let dbg = format!("{d_raw:?}");
        assert!(!dbg.contains("Apple") && !dbg.contains("OK"), "{dbg}");
    }

    #[test]
    fn concat_reassembler_expires_after_60s_and_rejects_malformed_pdus() {
        let mut reasm = ConcatReassembler::default();
        let part = DecodedSmsPart {
            sender: "+15551112222".into(),
            body: "part1".into(),
            timestamp_ms: 1_700_000_000_000,
            alphabet: SmsAlphabet::Gsm7,
            concat: Some(ConcatRef { ref_num: 9, total: 2, seq: 1 }),
            raw_ucs2: None,
        };
        let t0 = Instant::now();
        assert!(reasm.push_at(part, t0).is_none());
        assert_eq!(reasm.pending_count(), 1);
        reasm.prune(t0 + Duration::from_secs(61));
        assert_eq!(reasm.pending_count(), 0);

        assert_eq!(decode_deliver_pdu(&[]), Err(SmsPduError::Truncated));
        assert_eq!(decode_deliver_hex("ZZZZ"), Err(SmsPduError::InvalidHex));
        assert_eq!(decode_deliver_hex("000"), Err(SmsPduError::InvalidHex));
        assert_eq!(decode_deliver_pdu(&[0x00, 0x04, 0x01]), Err(SmsPduError::Truncated));
        assert_eq!(encode_smsc_pdu("\"+12063130004\",145"), "07912160130300F4");
    }
}
