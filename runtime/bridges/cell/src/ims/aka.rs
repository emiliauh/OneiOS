// SPDX-License-Identifier: MIT
//! 3GPP TS 33.203 / RFC 3310 AKAv1-MD5 parser, Digest AKA solver, and RFC 3329 `Security-Client` /
//! `Security-Server` / `Security-Verify` IPsec negotiation helpers.
//!
//! Pure Rust (zero external crypto dependencies): includes RFC 1321 MD5, binary-RES Digest AKA calculation
//! (RFC 3310 Section 3.2), `AUTS` resync empty-password Digest calculation (RFC 3310 Section 3.4), and TS 33.203
//! Annex H key expansion (`IK_ESP` = `IK || 0x00000000` for `hmac-sha-1-96`).
//!
//! Privacy invariant: `RES`, `CK`, `IK`, `AUTS`, and `IMPI` usernames are redacted in `Debug` and volatile-zeroized
//! on `Drop`.

use crate::iradio::zeroize_string;
use crate::iradio_voice::{base64_decode, base64_encode, zeroize_bytes, zeroize_slice};
use std::fmt;

// ---- Pure-Rust RFC 1321 MD5 ---------------------------------------------------------------------------------------

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15,
    21,
];

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501, 0x698098d8,
    0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340,
    0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87,
    0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039,
    0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92,
    0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
    0xeb86d391,
];

/// Computes the 128-bit RFC 1321 MD5 digest over `input`.
pub fn md5(input: &[u8]) -> [u8; 16] {
    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((input.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    for block in padded.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes(block[4 * i..4 * i + 4].try_into().expect("4 bytes"));
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(MD5_S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    zeroize_bytes(&mut padded);

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

pub fn md5_hex(input: &[u8]) -> String {
    let digest = md5(input);
    let mut s = String::with_capacity(32);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Computes RFC 2104 `HMAC-MD5(key, data)`.
pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut k0 = [0u8; 64];
    if key.len() > 64 {
        let hashed = md5(key);
        k0[..16].copy_from_slice(&hashed);
    } else {
        k0[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + data.len());
    let mut outer = Vec::with_capacity(64 + 16);
    for &b in &k0 {
        inner.push(b ^ 0x36);
        outer.push(b ^ 0x5c);
    }
    inner.extend_from_slice(data);
    let mut inner_hash = md5(&inner);
    outer.extend_from_slice(&inner_hash);
    let tag = md5(&outer);

    zeroize_slice(&mut k0);
    zeroize_bytes(&mut inner);
    zeroize_slice(&mut inner_hash);
    zeroize_bytes(&mut outer);
    tag
}

// ---- Security-Client / Security-Server / Security-Verify (RFC 3329 / TS 33.203) -----------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpsecIntegrityAlg {
    HmacSha196,
    HmacSha256128,
    HmacMd596,
}

impl IpsecIntegrityAlg {
    pub fn from_sip(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "hmac-sha-1-96" | "hmac-sha1-96" => Some(Self::HmacSha196),
            "hmac-sha-256-128" | "hmac-sha256-128" => Some(Self::HmacSha256128),
            "hmac-md5-96" => Some(Self::HmacMd596),
            _ => None,
        }
    }

    pub fn sip_name(self) -> &'static str {
        match self {
            Self::HmacSha196 => "hmac-sha-1-96",
            Self::HmacSha256128 => "hmac-sha-256-128",
            Self::HmacMd596 => "hmac-md5-96",
        }
    }

    pub fn xfrm_name(self) -> &'static str {
        match self {
            Self::HmacSha196 => "hmac(sha1)",
            Self::HmacSha256128 => "hmac(sha256)",
            Self::HmacMd596 => "hmac(md5)",
        }
    }

    pub fn trunc_bits(self) -> u32 {
        match self {
            Self::HmacSha196 | Self::HmacMd596 => 96,
            Self::HmacSha256128 => 128,
        }
    }

    /// Derives `IK_ESP` from 128-bit `IK` per 3GPP TS 33.203 Annex H.2 (`hmac-sha-1-96` appends 4 zero bytes -> 160b).
    pub fn derive_esp_key(self, ik: &[u8]) -> Vec<u8> {
        match self {
            Self::HmacSha196 => {
                let mut key = Vec::with_capacity(20);
                key.extend_from_slice(&ik[..ik.len().min(20)]);
                while key.len() < 20 {
                    key.push(0);
                }
                key
            }
            Self::HmacSha256128 => {
                let mut key = Vec::with_capacity(32);
                key.extend_from_slice(&ik[..ik.len().min(32)]);
                while key.len() < 32 {
                    key.push(0);
                }
                key
            }
            Self::HmacMd596 => {
                let mut key = Vec::with_capacity(16);
                key.extend_from_slice(&ik[..ik.len().min(16)]);
                while key.len() < 16 {
                    key.push(0);
                }
                key
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpsecEncAlg {
    Null,
    AesCbc,
}

impl IpsecEncAlg {
    pub fn from_sip(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "null" => Some(Self::Null),
            "aes-cbc" => Some(Self::AesCbc),
            _ => None,
        }
    }

    pub fn sip_name(self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::AesCbc => "aes-cbc",
        }
    }

    pub fn xfrm_name(self) -> &'static str {
        match self {
            Self::Null => "ecb(cipher_null)",
            Self::AesCbc => "cbc(aes)",
        }
    }

    pub fn derive_esp_key(self, ck: &[u8]) -> Vec<u8> {
        match self {
            Self::Null => Vec::new(),
            Self::AesCbc => {
                let mut key = Vec::with_capacity(16);
                key.extend_from_slice(&ck[..ck.len().min(16)]);
                while key.len() < 16 {
                    key.push(0);
                }
                key
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityAgreement {
    pub alg: IpsecIntegrityAlg,
    pub ealg: IpsecEncAlg,
    pub spi_c: u32,
    pub spi_s: u32,
    pub port_c: u16,
    pub port_s: u16,
    pub q_milli: u32,
    pub raw_clause: String,
}

impl SecurityAgreement {
    pub fn new_client(
        alg: IpsecIntegrityAlg,
        ealg: IpsecEncAlg,
        spi_c: u32,
        spi_s: u32,
        port_c: u16,
        port_s: u16,
    ) -> Self {
        let raw_clause = format!(
            "ipsec-3gpp;alg={};ealg={};prot=esp;mod=trans;spi-c={spi_c};spi-s={spi_s};port-c={port_c};port-s={port_s}",
            alg.sip_name(),
            ealg.sip_name()
        );
        Self { alg, ealg, spi_c, spi_s, port_c, port_s, q_milli: 1000, raw_clause }
    }
}

pub fn format_security_client(offers: &[SecurityAgreement]) -> String {
    offers.iter().map(|o| o.raw_clause.as_str()).collect::<Vec<_>>().join(", ")
}

pub fn format_security_verify(server: &SecurityAgreement) -> String {
    server.raw_clause.clone()
}

/// Parses a `Security-Server` header (one or more comma-separated clauses), returning supported `ipsec-3gpp`
/// ESP transport offers sorted highest-`q` first.
pub fn parse_security_server(header: &str) -> Vec<SecurityAgreement> {
    let mut out = Vec::new();
    for raw_clause in header.split(',') {
        let clause = raw_clause.trim();
        let mut parts = clause.split(';').map(str::trim);
        let Some(mech) = parts.next() else {
            continue;
        };
        if !mech.eq_ignore_ascii_case("ipsec-3gpp") {
            continue;
        }
        let mut alg = IpsecIntegrityAlg::HmacSha196;
        let mut alg_ok = true;
        let mut ealg = IpsecEncAlg::Null;
        let mut ealg_ok = true;
        let mut prot_ok = true;
        let mut mod_ok = true;
        let mut spi_c = None;
        let mut spi_s = None;
        let mut port_c = None;
        let mut port_s = None;
        let mut q_milli = 1000u32;

        for kv in parts {
            let Some((k, v)) = kv.split_once('=') else {
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"');
            match key.as_str() {
                "alg" => match IpsecIntegrityAlg::from_sip(val) {
                    Some(a) => alg = a,
                    None => alg_ok = false,
                },
                "ealg" => match IpsecEncAlg::from_sip(val) {
                    Some(e) => ealg = e,
                    None => ealg_ok = false,
                },
                "prot" => prot_ok = val.eq_ignore_ascii_case("esp"),
                "mod" => mod_ok = val.eq_ignore_ascii_case("trans"),
                "spi-c" => spi_c = val.parse::<u32>().ok(),
                "spi-s" => spi_s = val.parse::<u32>().ok(),
                "port-c" => port_c = val.parse::<u16>().ok(),
                "port-s" => port_s = val.parse::<u16>().ok(),
                "q" => {
                    if let Ok(f) = val.parse::<f32>() {
                        q_milli = (f.clamp(0.0, 1.0) * 1000.0).round() as u32;
                    }
                }
                _ => {}
            }
        }

        if alg_ok && ealg_ok && prot_ok && mod_ok {
            if let (Some(spi_c), Some(spi_s), Some(port_c), Some(port_s)) = (spi_c, spi_s, port_c, port_s) {
                out.push(SecurityAgreement {
                    alg,
                    ealg,
                    spi_c,
                    spi_s,
                    port_c,
                    port_s,
                    q_milli,
                    raw_clause: clause.to_owned(),
                });
            }
        }
    }
    out.sort_by_key(|o| std::cmp::Reverse(o.q_milli));
    out
}

// ---- RFC 3310 / TS 33.203 AKAv1-MD5 Challenge & Authorization ----------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AkaError {
    NotDigest,
    MissingField(&'static str),
    InvalidNonce,
    UnsupportedAlgorithm(String),
}

impl fmt::Display for AkaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AkaError::NotDigest => write!(f, "WWW-Authenticate is not Digest"),
            AkaError::MissingField(k) => write!(f, "missing Digest parameter {k}"),
            AkaError::InvalidNonce => write!(f, "invalid AKAv1 Base64 nonce (< 32 bytes)"),
            AkaError::UnsupportedAlgorithm(a) => write!(f, "unsupported AKA algorithm {a}"),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AkaChallenge {
    pub realm: String,
    pub nonce_b64: String,
    pub algorithm: String,
    pub qop: Option<String>,
    pub opaque: Option<String>,
    pub rand: [u8; 16],
    pub autn: [u8; 16],
    pub server_data: Vec<u8>,
}

impl fmt::Debug for AkaChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AkaChallenge")
            .field("realm", &self.realm)
            .field("algorithm", &self.algorithm)
            .field("qop", &self.qop)
            .field("has_opaque", &self.opaque.is_some())
            .field("server_data_len", &self.server_data.len())
            .finish()
    }
}

/// Parses `key="val", key2=val2` CSV attributes from a Digest `WWW-Authenticate` header.
fn parse_digest_params(rest: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let k_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        let key = rest[k_start..i].trim().to_ascii_lowercase();
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let v_start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let s = rest[v_start..i].to_owned();
            if i < bytes.len() {
                i += 1;
            }
            s
        } else {
            let v_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            rest[v_start..i].trim().to_owned()
        };
        if !key.is_empty() {
            out.push((key, val));
        }
    }
    out
}

/// Parses a SIP `WWW-Authenticate: Digest ...` AKAv1-MD5 challenge and extracts `(RAND(16), AUTN(16))`.
pub fn parse_www_authenticate(header: &str) -> Result<AkaChallenge, AkaError> {
    let trimmed = header.trim();
    let after_prefix = trimmed
        .strip_prefix("Digest")
        .or_else(|| trimmed.strip_prefix("digest"))
        .or_else(|| trimmed.strip_prefix("DIGEST"))
        .ok_or(AkaError::NotDigest)?;
    let params = parse_digest_params(after_prefix);
    let get = |k: &str| params.iter().find(|(pk, _)| pk == k).map(|(_, v)| v.clone());

    let realm = get("realm").ok_or(AkaError::MissingField("realm"))?;
    let nonce_b64 = get("nonce").ok_or(AkaError::MissingField("nonce"))?;
    let algorithm = get("algorithm").unwrap_or_else(|| "AKAv1-MD5".to_owned());
    if !algorithm.eq_ignore_ascii_case("AKAv1-MD5")
        && !algorithm.eq_ignore_ascii_case("AKAv2-MD5")
        && !algorithm.eq_ignore_ascii_case("MD5")
    {
        return Err(AkaError::UnsupportedAlgorithm(algorithm));
    }
    let qop = get("qop").map(|q| {
        if q.split(',').any(|t| t.trim().eq_ignore_ascii_case("auth")) {
            "auth".to_owned()
        } else {
            q.split(',').next().unwrap_or("auth").trim().to_owned()
        }
    });
    let opaque = get("opaque");

    let decoded = base64_decode(&nonce_b64).map_err(|_| AkaError::InvalidNonce)?;
    if decoded.len() < 32 {
        return Err(AkaError::InvalidNonce);
    }
    let mut rand = [0u8; 16];
    let mut autn = [0u8; 16];
    rand.copy_from_slice(&decoded[0..16]);
    autn.copy_from_slice(&decoded[16..32]);
    let server_data = decoded[32..].to_vec();

    Ok(AkaChallenge { realm, nonce_b64, algorithm, qop, opaque, rand, autn, server_data })
}

/// Solves a Digest AKAv1-MD5 challenge using raw binary `RES` bytes (RFC 3310 Section 3.2).
/// Pass `res = &[]` when building an `AUTS` synchronization retry header (RFC 3310 Section 3.4).
#[allow(clippy::too_many_arguments)]
pub fn compute_aka_digest_response(
    username: &str,
    realm: &str,
    res: &[u8],
    method: &str,
    digest_uri: &str,
    nonce: &str,
    nc: &str,
    cnonce: &str,
    qop: Option<&str>,
) -> String {
    let mut a1 = Vec::with_capacity(username.len() + 1 + realm.len() + 1 + res.len());
    a1.extend_from_slice(username.as_bytes());
    a1.push(b':');
    a1.extend_from_slice(realm.as_bytes());
    a1.push(b':');
    a1.extend_from_slice(res);
    let mut ha1 = md5_hex(&a1);
    zeroize_bytes(&mut a1);

    let a2 = format!("{method}:{digest_uri}");
    let mut ha2 = md5_hex(a2.as_bytes());

    let mut msg = match qop {
        Some(q) => format!("{ha1}:{nonce}:{nc}:{cnonce}:{q}:{ha2}"),
        None => format!("{ha1}:{nonce}:{ha2}"),
    };
    let response = md5_hex(msg.as_bytes());
    zeroize_string(&mut ha1);
    zeroize_string(&mut ha2);
    zeroize_string(&mut msg);
    response
}

/// Constructed SIP `Authorization` header (redacted in `Debug` & volatile-zeroized on `Drop`).
#[derive(Clone, PartialEq, Eq)]
pub struct AkaAuthorization {
    pub value: String,
    pub is_auts_retry: bool,
}

impl fmt::Debug for AkaAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AkaAuthorization")
            .field("header_len", &self.value.len())
            .field("is_auts_retry", &self.is_auts_retry)
            .finish()
    }
}

impl Drop for AkaAuthorization {
    fn drop(&mut self) {
        zeroize_string(&mut self.value);
    }
}

/// Builds a complete RFC 3310 (`AKAv1-MD5`) / RFC 4169 (`AKAv2-MD5`) `Authorization: Digest ...` header.
///
/// When `challenge.algorithm` is `AKAv2-MD5` and `ik_ck` is supplied, computes the RFC 4169 Section 3.2 password
/// `base64(HMAC-MD5(RES || IK || CK, "http-digest-akav2-password"))`.
#[allow(clippy::too_many_arguments)]
pub fn build_authorization_header_with_keys(
    challenge: &AkaChallenge,
    username: &str,
    method: &str,
    digest_uri: &str,
    nc: &str,
    cnonce: &str,
    raw_res: Option<&[u8]>,
    ik_ck: Option<(&[u8], &[u8])>,
    auts: Option<&[u8]>,
) -> AkaAuthorization {
    let is_auts = auts.is_some();
    let mut pw_buf = if is_auts {
        Vec::new()
    } else if challenge.algorithm.eq_ignore_ascii_case("AKAv2-MD5") {
        if let (Some(res), Some((ik, ck))) = (raw_res, ik_ck) {
            let mut key = Vec::with_capacity(res.len() + ik.len() + ck.len());
            key.extend_from_slice(res);
            key.extend_from_slice(ik);
            key.extend_from_slice(ck);
            let mut mac = hmac_md5(&key, b"http-digest-akav2-password");
            zeroize_bytes(&mut key);
            let b64 = base64_encode(&mac);
            zeroize_slice(&mut mac);
            b64.into_bytes()
        } else {
            raw_res.unwrap_or(&[]).to_vec()
        }
    } else {
        raw_res.unwrap_or(&[]).to_vec()
    };
    let resp_hex = compute_aka_digest_response(
        username,
        &challenge.realm,
        &pw_buf,
        method,
        digest_uri,
        &challenge.nonce_b64,
        nc,
        cnonce,
        challenge.qop.as_deref(),
    );
    zeroize_bytes(&mut pw_buf);

    let mut hdr = format!(
        "Digest username=\"{username}\", realm=\"{}\", nonce=\"{}\", uri=\"{digest_uri}\", response=\"{resp_hex}\", algorithm={}",
        challenge.realm, challenge.nonce_b64, challenge.algorithm
    );
    if let Some(qop) = &challenge.qop {
        hdr.push_str(&format!(", qop={qop}, nc={nc}, cnonce=\"{cnonce}\""));
    }
    if let Some(opaque) = &challenge.opaque {
        hdr.push_str(&format!(", opaque=\"{opaque}\""));
    }
    if let Some(auts_bytes) = auts {
        let auts_b64 = base64_encode(auts_bytes);
        hdr.push_str(&format!(", auts=\"{auts_b64}\""));
    }
    AkaAuthorization { value: hdr, is_auts_retry: is_auts }
}

/// Builds a complete RFC 3310 `Authorization: Digest ...` header for either normal `RES` or `AUTS` resync.
#[allow(clippy::too_many_arguments)]
pub fn build_authorization_header(
    challenge: &AkaChallenge,
    username: &str,
    method: &str,
    digest_uri: &str,
    nc: &str,
    cnonce: &str,
    raw_res: Option<&[u8]>,
    auts: Option<&[u8]>,
) -> AkaAuthorization {
    build_authorization_header_with_keys(challenge, username, method, digest_uri, nc, cnonce, raw_res, None, auts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_rfc1321_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"a"), "0cc175b9c0f1b6a831c399e269772661");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(md5_hex(b"message digest"), "f96b697d7cb7938d525a2f31aaf161d0");
        assert_eq!(md5_hex(b"abcdefghijklmnopqrstuvwxyz"), "c3fcd3d76192e4007dfb496cca67e13b");
    }

    #[test]
    fn rfc3310_aka_nonce_and_binary_res_digest_vector() {
        // Construct RAND(16) || AUTN(16) || server_data(4) -> Base64 nonce
        let mut nonce_raw = [0u8; 36];
        nonce_raw[0..16].copy_from_slice(&[0x01; 16]);
        nonce_raw[16..32].copy_from_slice(&[0x02; 16]);
        nonce_raw[32..36].copy_from_slice(b"SERV");
        let nonce_b64 = base64_encode(&nonce_raw);

        let www_auth = format!(
            "Digest realm=\"ims.mnc280.mcc310.3gppnetwork.org\", nonce=\"{nonce_b64}\", algorithm=AKAv1-MD5, qop=\"auth,auth-int\", opaque=\"op123\""
        );
        let ch = parse_www_authenticate(&www_auth).unwrap();
        assert_eq!(ch.rand, [0x01; 16]);
        assert_eq!(ch.autn, [0x02; 16]);
        assert_eq!(ch.server_data, b"SERV");
        assert_eq!(ch.qop.as_deref(), Some("auth"));
        assert_eq!(ch.opaque.as_deref(), Some("op123"));

        // Non-ASCII raw RES bytes (proving raw bytes, not ASCII hex, are hashed into HA1)
        let raw_res = [0x80u8, 0xff, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab];
        let auth = build_authorization_header(
            &ch,
            "310280123456789@ims.mnc280.mcc310.3gppnetwork.org",
            "REGISTER",
            "sip:ims.mnc280.mcc310.3gppnetwork.org",
            "00000001",
            "0a4f113b",
            Some(&raw_res),
            None,
        );
        assert!(!auth.is_auts_retry);
        assert!(auth.value.contains("algorithm=AKAv1-MD5"));
        assert!(auth.value.contains("qop=auth, nc=00000001, cnonce=\"0a4f113b\""));

        // Manually verify HA1/HA2/response calculation matches RFC 3310 binary RES rule
        let mut expected_a1 = Vec::new();
        expected_a1
            .extend_from_slice(b"310280123456789@ims.mnc280.mcc310.3gppnetwork.org:ims.mnc280.mcc310.3gppnetwork.org:");
        expected_a1.extend_from_slice(&raw_res);
        let ha1 = md5_hex(&expected_a1);
        let ha2 = md5_hex(b"REGISTER:sip:ims.mnc280.mcc310.3gppnetwork.org");
        let expected_resp = md5_hex(format!("{ha1}:{nonce_b64}:00000001:0a4f113b:auth:{ha2}").as_bytes());
        assert!(auth.value.contains(&format!("response=\"{expected_resp}\"")));

        // Verify AUTS resync builds empty-password digest + auts= parameter
        let auts = [0x44u8; 14];
        let resync = build_authorization_header(
            &ch,
            "310280123456789@ims.mnc280.mcc310.3gppnetwork.org",
            "REGISTER",
            "sip:ims.mnc280.mcc310.3gppnetwork.org",
            "00000001",
            "0a4f113b",
            None,
            Some(&auts),
        );
        assert!(resync.is_auts_retry);
        assert!(resync.value.contains(&format!("auts=\"{}\"", base64_encode(&auts))));
        let dbg = format!("{resync:?}");
        assert!(!dbg.contains("310280123456789"), "{dbg}");
    }

    #[test]
    fn security_server_negotiation_and_ts33203_key_expansion() {
        let srv = "ipsec-3gpp;alg=hmac-md5-96;ealg=null;prot=esp;mod=trans;spi-c=1001;spi-s=1002;port-c=6100;port-s=6101;q=0.1, \
                   ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc;prot=esp;mod=trans;spi-c=2001;spi-s=2002;port-c=6100;port-s=6101;q=0.9";
        let offers = parse_security_server(srv);
        assert_eq!(offers.len(), 2);
        assert_eq!(offers[0].alg, IpsecIntegrityAlg::HmacSha196);
        assert_eq!(offers[0].ealg, IpsecEncAlg::AesCbc);
        assert_eq!(offers[0].spi_c, 2001);
        assert_eq!(offers[0].spi_s, 2002);
        assert_eq!(offers[0].port_c, 6100);
        assert_eq!(offers[0].port_s, 6101);
        assert_eq!(format_security_verify(&offers[0]), offers[0].raw_clause);

        // TS 33.203 Annex H.2: 128-bit IK padded with 32 zero bits for hmac-sha-1-96 (160 bits)
        let ik = [0x11u8; 16];
        let esp_ik = IpsecIntegrityAlg::HmacSha196.derive_esp_key(&ik);
        assert_eq!(esp_ik.len(), 20);
        assert_eq!(&esp_ik[..16], &ik);
        assert_eq!(&esp_ik[16..20], &[0, 0, 0, 0]);
    }

    #[test]
    fn rfc4169_akav2_md5_hmac_password_digest() {
        // RFC 2104 known test vector: HMAC-MD5("Jefe", "what do ya want for nothing?")
        assert_eq!(
            hmac_md5(b"Jefe", b"what do ya want for nothing?"),
            [0x75, 0x0c, 0x78, 0x3e, 0x6a, 0xb0, 0xb5, 0x03, 0xea, 0xa8, 0x6e, 0x31, 0x0a, 0x5d, 0xb7, 0x38]
        );

        let mut nonce_raw = [0u8; 32];
        nonce_raw[0..16].fill(0x11);
        nonce_raw[16..32].fill(0x22);
        let nonce_b64 = base64_encode(&nonce_raw);
        let www_auth = format!(
            "Digest realm=\"ims.mnc280.mcc310.3gppnetwork.org\", nonce=\"{nonce_b64}\", algorithm=AKAv2-MD5, qop=\"auth\""
        );
        let ch = parse_www_authenticate(&www_auth).unwrap();
        assert_eq!(ch.algorithm, "AKAv2-MD5");

        let res = [0x12u8; 8];
        let ik = [0x34u8; 16];
        let ck = [0x56u8; 16];
        let auth = build_authorization_header_with_keys(
            &ch,
            "310280123456789@ims.mnc280.mcc310.3gppnetwork.org",
            "REGISTER",
            "sip:ims.mnc280.mcc310.3gppnetwork.org",
            "00000001",
            "0a4f113b",
            Some(&res),
            Some((&ik, &ck)),
            None,
        );
        assert!(auth.value.contains("algorithm=AKAv2-MD5"));

        let mut key = Vec::new();
        key.extend_from_slice(&res);
        key.extend_from_slice(&ik);
        key.extend_from_slice(&ck);
        let pw_b64 = base64_encode(&hmac_md5(&key, b"http-digest-akav2-password"));
        let mut a1 = Vec::new();
        a1.extend_from_slice(b"310280123456789@ims.mnc280.mcc310.3gppnetwork.org:ims.mnc280.mcc310.3gppnetwork.org:");
        a1.extend_from_slice(pw_b64.as_bytes());
        let ha1 = md5_hex(&a1);
        let ha2 = md5_hex(b"REGISTER:sip:ims.mnc280.mcc310.3gppnetwork.org");
        let expected_resp = md5_hex(format!("{ha1}:{nonce_b64}:00000001:0a4f113b:auth:{ha2}").as_bytes());
        assert!(auth.value.contains(&format!("response=\"{expected_resp}\"")));
    }
}
