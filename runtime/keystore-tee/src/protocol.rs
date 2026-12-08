// SPDX-License-Identifier: MIT
use onebridges::proto::{
    KeystoreHeader, Wire, KEYSTORE_FAILED, KEYSTORE_INVALID, KEYSTORE_MASTER_SCOPE, KEYSTORE_MAX_BODY,
    KEYSTORE_MAX_KEY, KEYSTORE_MAX_PACKET, KEYSTORE_OK, KEYSTORE_OPEN_MASTER, KEYSTORE_READY, KEYSTORE_SEAL_MASTER,
    KEYSTORE_UNWRAP, KEYSTORE_WRAP,
};
use zeroize::Zeroizing;

pub const HEADER: usize = KeystoreHeader::SIZE;
const ENVELOPE_HEADER: usize = 8;
pub const NONCE_SIZE: usize = 12;
pub const TAG_SIZE: usize = 16;
pub const OVERHEAD: usize = ENVELOPE_HEADER + NONCE_SIZE + TAG_SIZE;
pub const MAX_KEY: usize = KEYSTORE_MAX_KEY;
pub const MAX_ENVELOPE: usize = KEYSTORE_MAX_BODY;
pub const MAX_PACKET: usize = KEYSTORE_MAX_PACKET;
pub const OP_WRAP: u16 = KEYSTORE_WRAP;
pub const OP_UNWRAP: u16 = KEYSTORE_UNWRAP;
pub const OP_SEAL_MASTER: u16 = KEYSTORE_SEAL_MASTER;
pub const OP_OPEN_MASTER: u16 = KEYSTORE_OPEN_MASTER;
pub const SCOPE_MASTER: u8 = KEYSTORE_MASTER_SCOPE;
pub const MASTER_KEY_SIZE: usize = 32;
pub const MASTER_ENVELOPE_SIZE: usize = MASTER_KEY_SIZE + OVERHEAD;
const MAGIC: &[u8; 4] = KEYSTORE_READY;

#[derive(Debug)]
pub enum Error {
    Invalid,
    Backend,
}

pub trait Backend {
    fn healthy(&self) -> bool {
        true
    }

    fn seal(&self, aad: &[u8], plain: &[u8]) -> Result<([u8; NONCE_SIZE], Vec<u8>), Error>;
    fn open(&self, aad: &[u8], nonce: &[u8; NONCE_SIZE], cipher: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error>;
}

pub fn handle<B: Backend + ?Sized>(backend: &B, packet: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let header = KeystoreHeader::parse(packet)?;
    let input = &packet[HEADER..];
    if header.id == 0 {
        return None;
    }
    let scope = header.scope;
    let length = header.length as usize;
    let result = if length != input.len() || length > MAX_ENVELOPE || header.reserved != 0 {
        Err(Error::Invalid)
    } else {
        match header.code {
            OP_WRAP if scope < 32 => seal(backend, scope, input),
            OP_UNWRAP if scope < 32 => open(backend, scope, input),
            OP_SEAL_MASTER if scope == SCOPE_MASTER => seal(backend, scope, input),
            OP_OPEN_MASTER if scope == SCOPE_MASTER => open(backend, scope, input),
            _ => Err(Error::Invalid),
        }
    };
    let (status, body) = match result {
        Ok(body) => (KEYSTORE_OK, body),
        Err(Error::Invalid) => (KEYSTORE_INVALID, Zeroizing::default()),
        Err(Error::Backend) => (KEYSTORE_FAILED, Zeroizing::default()),
    };
    let mut reply = Zeroizing::new(Vec::with_capacity(HEADER + body.len()));
    reply.resize(HEADER, 0);
    KeystoreHeader { id: header.id, code: status, scope, reserved: 0, length: body.len() as u32 }.write_to(&mut reply);
    reply.extend_from_slice(&body);
    Some(reply)
}

fn valid_length(scope: u8, length: usize) -> bool {
    if scope == SCOPE_MASTER {
        length == MASTER_KEY_SIZE
    } else {
        (1..=MAX_KEY).contains(&length)
    }
}

pub fn envelope_header(scope: u8, length: usize) -> [u8; ENVELOPE_HEADER] {
    let mut header = [0; ENVELOPE_HEADER];
    header[..4].copy_from_slice(MAGIC);
    header[4] = scope;
    header[6..8].copy_from_slice(&(length as u16).to_le_bytes());
    header
}

pub fn seal_master<B: Backend + ?Sized>(backend: &B, master: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    seal(backend, SCOPE_MASTER, master)
}

pub fn open_master<B: Backend + ?Sized>(backend: &B, envelope: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if envelope.len() != MASTER_ENVELOPE_SIZE {
        return Err(Error::Invalid);
    }
    open(backend, SCOPE_MASTER, envelope)
}

fn seal<B: Backend + ?Sized>(backend: &B, scope: u8, input: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !valid_length(scope, input.len()) {
        return Err(Error::Invalid);
    }
    let header = envelope_header(scope, input.len());
    let mut plain = Zeroizing::new(vec![0; input.len().next_multiple_of(8)]);
    plain[..input.len()].copy_from_slice(input);
    let (nonce, cipher) = backend.seal(&header, &plain)?;
    if cipher.len() != plain.len() + TAG_SIZE {
        return Err(Error::Backend);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(OVERHEAD + plain.len()));
    out.extend_from_slice(&header);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&cipher);
    Ok(out)
}

fn open<B: Backend + ?Sized>(backend: &B, scope: u8, input: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !(OVERHEAD + 8..=MAX_ENVELOPE).contains(&input.len()) {
        return Err(Error::Invalid);
    }
    let aad = &input[..ENVELOPE_HEADER];
    let length = usize::from(u16::from_le_bytes([aad[6], aad[7]]));
    if !valid_length(scope, length)
        || aad != envelope_header(scope, length)
        || input.len() != length.next_multiple_of(8) + OVERHEAD
    {
        return Err(Error::Invalid);
    }
    let (nonce, cipher) = input[ENVELOPE_HEADER..].split_at(NONCE_SIZE);
    let mut plain = backend.open(aad, nonce.try_into().map_err(|_| Error::Invalid)?, cipher)?;
    if plain.len() != length.next_multiple_of(8) || plain[length..].iter().any(|&byte| byte != 0) {
        return Err(Error::Backend);
    }
    plain.truncate(length); // the truncated bytes are all zero
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::Aes256Gcm;
    use std::cell::Cell;

    #[derive(Default)]
    struct Fake(Cell<u32>);
    impl Backend for Fake {
        fn seal(&self, aad: &[u8], plain: &[u8]) -> Result<([u8; NONCE_SIZE], Vec<u8>), Error> {
            let mut nonce = [0; NONCE_SIZE];
            let next = self.0.get();
            self.0.set(next + 1);
            nonce[..4].copy_from_slice(&next.to_le_bytes());
            let aes = Aes256Gcm::new(&[1; 32].into());
            let cipher = aes.encrypt(&nonce.into(), Payload { msg: plain, aad }).map_err(|_| Error::Backend)?;
            Ok((nonce, cipher))
        }

        fn open(&self, aad: &[u8], nonce: &[u8; NONCE_SIZE], cipher: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
            let aes = Aes256Gcm::new(&[1; 32].into());
            aes.decrypt(nonce.into(), Payload { msg: cipher, aad }).map(Zeroizing::new).map_err(|_| Error::Backend)
        }
    }

    #[test]
    fn every_guest_key_length_round_trips_and_has_a_distinct_length_from_legacy() {
        let backend = Fake::default();
        for length in 1..=MAX_KEY {
            let plain = vec![0x51; length];
            let wrapped = seal(&backend, 6, &plain).unwrap();
            assert_eq!(wrapped.len(), length.next_multiple_of(8) + OVERHEAD);
            assert_eq!(wrapped.len() % 8, 4);
            assert_eq!(*open(&backend, 6, &wrapped).unwrap(), plain);
        }
    }

    #[test]
    fn nonce_class_and_header_are_authenticated() {
        let backend = Fake::default();
        let blob = seal(&backend, 6, &[0x55; 32]).unwrap();
        assert_ne!(blob, seal(&backend, 6, &[0x55; 32]).unwrap());
        assert!(open(&backend, 7, &blob).is_err());
        for offset in [4, 6, 8, ENVELOPE_HEADER + NONCE_SIZE, blob.len() - 1] {
            let mut changed = blob.clone();
            changed[offset] ^= 1;
            assert!(open(&backend, changed[4], &changed).is_err());
        }
        assert!(open(&backend, 6, &blob[..blob.len() - 1]).is_err());
    }

    #[test]
    fn master_and_class_scopes_are_separate() {
        let backend = Fake::default();
        let blob = seal_master(&backend, &[3; 32]).unwrap();
        assert_eq!(blob.len(), MASTER_ENVELOPE_SIZE);
        assert_eq!(*open_master(&backend, &blob).unwrap(), [3; 32]);
        assert!(open(&backend, 31, &blob).is_err());
        assert!(seal(&backend, SCOPE_MASTER, &[3; 31]).is_err());
        assert!(seal_master(&backend, &[3; 33]).is_err());
    }

    pub(super) fn packet(op: u16, scope: u8, body: &[u8]) -> Vec<u8> {
        let mut request = 42u64.to_le_bytes().to_vec();
        request.extend_from_slice(&op.to_le_bytes());
        request.extend_from_slice(&[scope, 0]);
        request.extend_from_slice(&(body.len() as u32).to_le_bytes());
        request.extend_from_slice(body);
        request
    }

    #[test]
    fn validates_framing_before_calling_backend() {
        let backend = Fake::default();
        let request = packet(OP_WRAP, 6, &[7; 32]);
        assert!(handle(&backend, &request[..HEADER - 1]).is_none());
        let reply = handle(&backend, &request).unwrap();
        assert_eq!(&reply[..12], &[42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0]);
        assert_eq!(reply.len(), HEADER + 32 + OVERHEAD);
        for invalid in [
            &request[..HEADER],
            &packet(99, 6, &[7; 32]),
            &packet(OP_SEAL_MASTER, 6, &[7; 32]),
            &packet(OP_WRAP, SCOPE_MASTER, &[7; 32]),
            &packet(OP_WRAP, 32, &[7; 32]),
        ] {
            assert_eq!(&handle(&backend, invalid).unwrap()[8..10], &[1, 0]);
        }
        let mut invalid = request.clone();
        invalid[11] = 1;
        assert_eq!(&handle(&backend, &invalid).unwrap()[8..10], &[1, 0]);
        assert_eq!(backend.0.get(), 1);
        let round_trip = handle(&backend, &packet(OP_UNWRAP, 6, &reply[HEADER..])).unwrap();
        assert_eq!(&round_trip[HEADER..], &[7; 32]);
    }

    #[test]
    fn wire_master_seal_and_open_round_trip_and_reject_bad_scope_length_and_tamper() {
        let backend = Fake::default();
        let master = [0x9du8; MASTER_KEY_SIZE];
        let sealed = handle(&backend, &packet(OP_SEAL_MASTER, SCOPE_MASTER, &master)).unwrap();
        assert_eq!(KeystoreHeader::read_from(&sealed).code, KEYSTORE_OK);
        assert_eq!(sealed.len(), HEADER + MASTER_ENVELOPE_SIZE);
        assert_eq!(&sealed[HEADER..HEADER + 8], b"OKS\x01\xff\x00\x20\x00");

        let opened = handle(&backend, &packet(OP_OPEN_MASTER, SCOPE_MASTER, &sealed[HEADER..])).unwrap();
        assert_eq!(KeystoreHeader::read_from(&opened).code, KEYSTORE_OK);
        assert_eq!(&opened[HEADER..], &master);

        // Wrong op/scope/length combinations are rejected without calling backend.
        let calls_before = backend.0.get();
        for invalid in [
            packet(OP_SEAL_MASTER, 0, &master),
            packet(OP_OPEN_MASTER, 0, &sealed[HEADER..]),
            packet(OP_SEAL_MASTER, SCOPE_MASTER, &[0u8; 31]),
            packet(OP_SEAL_MASTER, SCOPE_MASTER, &[0u8; 33]),
            packet(OP_OPEN_MASTER, SCOPE_MASTER, &sealed[HEADER..sealed.len() - 1]),
            packet(OP_UNWRAP, SCOPE_MASTER, &sealed[HEADER..]),
        ] {
            let reply = handle(&backend, &invalid).unwrap();
            assert_eq!(KeystoreHeader::read_from(&reply).code, KEYSTORE_INVALID);
            assert_eq!(reply.len(), HEADER);
        }
        assert_eq!(backend.0.get(), calls_before);

        // Tampered ciphertext/tag fails authentication.
        let mut tampered = sealed[HEADER..].to_vec();
        tampered[MASTER_ENVELOPE_SIZE - 1] ^= 0x80;
        let failed = handle(&backend, &packet(OP_OPEN_MASTER, SCOPE_MASTER, &tampered)).unwrap();
        assert_eq!(KeystoreHeader::read_from(&failed).code, KEYSTORE_FAILED);
        assert_eq!(failed.len(), HEADER);
    }
}
