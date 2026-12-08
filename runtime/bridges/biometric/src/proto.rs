// SPDX-License-Identifier: MIT
//! Biometric wire protocol shared with `drivers/biometric/oneios_bio_proto.h` (`OB_CH_BIOMETRIC = 11`).
//!
//! Pure little-endian codecs with zero platform FFI dependencies so layout and privacy-redaction
//! tests execute natively on every host.

use core::fmt;

/// VirtIO bridge channel ID (`drivers/bridge/oneios_bridge_proto.h`, after `OB_CH_GNSS = 10`).
pub const OB_CH_BIOMETRIC: u16 = 11;
pub const OB_BIO_PROTO_VERSION: u8 = 1;

// Guest -> Host message types (uint8_t wire values carried in `ObHeader.kind`).
pub const OB_BIO_QUERY: u16 = 1;
pub const OB_BIO_AUTH_START: u16 = 2;
pub const OB_BIO_AUTH_CANCEL: u16 = 3;
pub const OB_BIO_ENUMERATE: u16 = 4;

// Host -> Guest message types (uint8_t wire values carried in `ObHeader.kind`).
pub const OB_BIO_STATE: u16 = 16;
pub const OB_BIO_ACQUIRED: u16 = 17;
pub const OB_BIO_MATCH_OK: u16 = 18;
pub const OB_BIO_MATCH_FAIL: u16 = 19;
pub const OB_BIO_LOCKOUT: u16 = 20;
pub const OB_BIO_ERROR: u16 = 21;

// Sensor types (`ObBioState.sensor_type`).
pub const OB_BIO_SENSOR_NONE: u8 = 0;
pub const OB_BIO_SENSOR_ULTRASONIC_FP: u8 = 1;
pub const OB_BIO_SENSOR_OPTICAL_FP: u8 = 2;
pub const OB_BIO_SENSOR_FACE: u8 = 3;

// Lockout states (`ObBioState.lockout_state`).
pub const OB_BIO_LOCKOUT_NONE: u8 = 0;
pub const OB_BIO_LOCKOUT_TIMED: u8 = 1;
pub const OB_BIO_LOCKOUT_PERMANENT: u8 = 2;

// Match purposes (`ObBioAuthStart.purpose`).
pub const OB_BIO_PURPOSE_UNLOCK: u8 = 1;
pub const OB_BIO_PURPOSE_KEYCHAIN: u8 = 2;
pub const OB_BIO_PURPOSE_APP: u8 = 3;

// Match OK flags (`ObBioMatchOk.flags`).
pub const OB_BIO_MATCH_FLAG_ACM_ARMED: u32 = 1 << 0;
pub const OB_BIO_MATCH_FLAG_HAS_HAT: u32 = 1 << 1;

fn get_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn get_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn get_i32(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Guest -> host `OB_BIO_AUTH_START` request (exact 24 bytes little-endian).
///
/// Privacy invariant: `fmt::Debug` redacts `acm_ctx_id`.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct ObBioAuthStart {
    pub op_id: u32,
    pub purpose: u8,
    pub flags: u8,
    pub pad: u16,
    pub acm_ctx_id: [u8; 16],
}

impl fmt::Debug for ObBioAuthStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObBioAuthStart")
            .field("op_id", &self.op_id)
            .field("purpose", &self.purpose)
            .field("flags", &self.flags)
            .field("acm_ctx_id", &"[REDACTED]")
            .finish()
    }
}

impl ObBioAuthStart {
    pub const SIZE: usize = 24;

    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = vec![0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.op_id.to_le_bytes());
        out[4] = self.purpose;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.pad.to_le_bytes());
        out[8..24].copy_from_slice(&self.acm_ctx_id);
        out
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        let mut acm_ctx_id = [0u8; 16];
        acm_ctx_id.copy_from_slice(&bytes[8..24]);
        Some(Self {
            op_id: get_u32(bytes, 0),
            purpose: bytes[4],
            flags: bytes[5],
            pad: get_u16(bytes, 6),
            acm_ctx_id,
        })
    }
}

/// Host -> guest `OB_BIO_STATE` snapshot (exact 20 bytes little-endian).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObBioState {
    pub version: u8,
    pub available: u8,
    pub sensor_type: u8,
    pub enrolled_count: u8,
    pub lockout_state: u8,
    pub active: u8,
    pub pad: u16,
    pub sensor_id: u32,
    pub lockout_ms: u32,
    pub seq: u32,
}

impl ObBioState {
    pub const SIZE: usize = 20;

    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = vec![0u8; Self::SIZE];
        out[0] = self.version;
        out[1] = self.available;
        out[2] = self.sensor_type;
        out[3] = self.enrolled_count;
        out[4] = self.lockout_state;
        out[5] = self.active;
        out[6..8].copy_from_slice(&self.pad.to_le_bytes());
        out[8..12].copy_from_slice(&self.sensor_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.lockout_ms.to_le_bytes());
        out[16..20].copy_from_slice(&self.seq.to_le_bytes());
        out
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            version: bytes[0],
            available: bytes[1],
            sensor_type: bytes[2],
            enrolled_count: bytes[3],
            lockout_state: bytes[4],
            active: bytes[5],
            pad: get_u16(bytes, 6),
            sensor_id: get_u32(bytes, 8),
            lockout_ms: get_u32(bytes, 12),
            seq: get_u32(bytes, 16),
        })
    }
}

/// Host -> guest `OB_BIO_ACQUIRED` acquisition feedback (exact 12 bytes little-endian).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObBioAcquired {
    pub info: i32,
    pub vendor_code: i32,
    pub op_id: u32,
}

impl ObBioAcquired {
    pub const SIZE: usize = 12;

    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = vec![0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.info.to_le_bytes());
        out[4..8].copy_from_slice(&self.vendor_code.to_le_bytes());
        out[8..12].copy_from_slice(&self.op_id.to_le_bytes());
        out
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        Some(Self { info: get_i32(bytes, 0), vendor_code: get_i32(bytes, 4), op_id: get_u32(bytes, 8) })
    }
}

/// Host -> guest `OB_BIO_MATCH_OK` event (exact 16 bytes little-endian).
///
/// Privacy invariant: `fmt::Debug` redacts `enrollment_id`.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct ObBioMatchOk {
    pub op_id: u32,
    pub enrollment_id: i32,
    pub flags: u32,
    pub seq: u32,
}

impl fmt::Debug for ObBioMatchOk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObBioMatchOk")
            .field("op_id", &self.op_id)
            .field("enrollment_id", &"[REDACTED]")
            .field("flags", &format_args!("{:#x}", self.flags))
            .field("seq", &self.seq)
            .finish()
    }
}

impl ObBioMatchOk {
    pub const SIZE: usize = 16;

    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = vec![0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.op_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.enrollment_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.seq.to_le_bytes());
        out
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            op_id: get_u32(bytes, 0),
            enrollment_id: get_i32(bytes, 4),
            flags: get_u32(bytes, 8),
            seq: get_u32(bytes, 12),
        })
    }
}

/// Host -> guest `OB_BIO_MATCH_FAIL` event (exact 16 bytes little-endian).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObBioMatchFail {
    pub op_id: u32,
    pub reason: i32,
    pub lockout_ms: u32,
    pub seq: u32,
}

impl ObBioMatchFail {
    pub const SIZE: usize = 16;

    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = vec![0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.op_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.reason.to_le_bytes());
        out[8..12].copy_from_slice(&self.lockout_ms.to_le_bytes());
        out[12..16].copy_from_slice(&self.seq.to_le_bytes());
        out
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            op_id: get_u32(bytes, 0),
            reason: get_i32(bytes, 4),
            lockout_ms: get_u32(bytes, 8),
            seq: get_u32(bytes, 12),
        })
    }
}

/// Host -> guest `OB_BIO_LOCKOUT` event (exact 12 bytes little-endian).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObBioLockout {
    pub permanent: u32,
    pub duration_ms: u32,
    pub seq: u32,
}

impl ObBioLockout {
    pub const SIZE: usize = 12;

    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = vec![0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.permanent.to_le_bytes());
        out[4..8].copy_from_slice(&self.duration_ms.to_le_bytes());
        out[8..12].copy_from_slice(&self.seq.to_le_bytes());
        out
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        Some(Self { permanent: get_u32(bytes, 0), duration_ms: get_u32(bytes, 4), seq: get_u32(bytes, 8) })
    }
}

/// Host -> guest `OB_BIO_ERROR` event (exact 12 bytes little-endian).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ObBioError {
    pub op_id: u32,
    pub error: i32,
    pub vendor_code: i32,
}

impl ObBioError {
    pub const SIZE: usize = 12;

    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = vec![0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.op_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.error.to_le_bytes());
        out[8..12].copy_from_slice(&self.vendor_code.to_le_bytes());
        out
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE {
            return None;
        }
        Some(Self { op_id: get_u32(bytes, 0), error: get_i32(bytes, 4), vendor_code: get_i32(bytes, 8) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_struct_sizes_offsets_and_roundtrips() {
        assert_eq!(OB_CH_BIOMETRIC, 11);
        assert_eq!(OB_BIO_QUERY, 1);
        assert_eq!(OB_BIO_AUTH_START, 2);
        assert_eq!(OB_BIO_AUTH_CANCEL, 3);
        assert_eq!(OB_BIO_ENUMERATE, 4);
        assert_eq!(OB_BIO_STATE, 16);
        assert_eq!(OB_BIO_ACQUIRED, 17);
        assert_eq!(OB_BIO_MATCH_OK, 18);
        assert_eq!(OB_BIO_MATCH_FAIL, 19);
        assert_eq!(OB_BIO_LOCKOUT, 20);
        assert_eq!(OB_BIO_ERROR, 21);

        assert_eq!(ObBioAuthStart::SIZE, 24);
        assert_eq!(ObBioState::SIZE, 20);
        assert_eq!(ObBioAcquired::SIZE, 12);
        assert_eq!(ObBioMatchOk::SIZE, 16);
        assert_eq!(ObBioMatchFail::SIZE, 16);
        assert_eq!(ObBioLockout::SIZE, 12);
        assert_eq!(ObBioError::SIZE, 12);

        let ctx = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01];
        let auth = ObBioAuthStart { op_id: 0x1234_5678, purpose: OB_BIO_PURPOSE_UNLOCK, flags: 0x03, pad: 0, acm_ctx_id: ctx };
        let auth_bytes = auth.to_bytes();
        assert_eq!(auth_bytes.len(), 24);
        assert_eq!(&auth_bytes[0..4], &0x1234_5678u32.to_le_bytes());
        assert_eq!(auth_bytes[4], OB_BIO_PURPOSE_UNLOCK);
        assert_eq!(auth_bytes[5], 0x03);
        assert_eq!(&auth_bytes[6..8], &[0, 0]);
        assert_eq!(&auth_bytes[8..24], &ctx);
        assert_eq!(ObBioAuthStart::parse(&auth_bytes), Some(auth));
        assert_eq!(ObBioAuthStart::parse(&auth_bytes[..23]), None);
        let auth_dbg = format!("{auth:?}");
        assert!(auth_dbg.contains("[REDACTED]"));
        assert!(!auth_dbg.contains("17") && !auth_dbg.contains("0x11"));

        let st = ObBioState {
            version: OB_BIO_PROTO_VERSION,
            available: 1,
            sensor_type: OB_BIO_SENSOR_ULTRASONIC_FP,
            enrolled_count: 3,
            lockout_state: OB_BIO_LOCKOUT_TIMED,
            active: 1,
            pad: 0,
            sensor_id: 7,
            lockout_ms: 30_000,
            seq: 9,
        };
        let st_bytes = st.to_bytes();
        assert_eq!(st_bytes.len(), 20);
        assert_eq!(st_bytes[0], 1);
        assert_eq!(st_bytes[1], 1);
        assert_eq!(st_bytes[2], 1);
        assert_eq!(st_bytes[3], 3);
        assert_eq!(st_bytes[4], 1);
        assert_eq!(st_bytes[5], 1);
        assert_eq!(&st_bytes[8..12], &7u32.to_le_bytes());
        assert_eq!(&st_bytes[12..16], &30_000u32.to_le_bytes());
        assert_eq!(&st_bytes[16..20], &9u32.to_le_bytes());
        assert_eq!(ObBioState::parse(&st_bytes), Some(st));
        assert_eq!(ObBioState::parse(&st_bytes[..19]), None);

        let acq = ObBioAcquired { info: 7, vendor_code: -12, op_id: 55 };
        let acq_bytes = acq.to_bytes();
        assert_eq!(acq_bytes.len(), 12);
        assert_eq!(&acq_bytes[0..4], &7i32.to_le_bytes());
        assert_eq!(&acq_bytes[4..8], &(-12i32).to_le_bytes());
        assert_eq!(&acq_bytes[8..12], &55u32.to_le_bytes());
        assert_eq!(ObBioAcquired::parse(&acq_bytes), Some(acq));

        let ok = ObBioMatchOk { op_id: 55, enrollment_id: 1337, flags: OB_BIO_MATCH_FLAG_HAS_HAT, seq: 11 };
        let ok_bytes = ok.to_bytes();
        assert_eq!(ok_bytes.len(), 16);
        assert_eq!(&ok_bytes[0..4], &55u32.to_le_bytes());
        assert_eq!(&ok_bytes[4..8], &1337i32.to_le_bytes());
        assert_eq!(&ok_bytes[8..12], &OB_BIO_MATCH_FLAG_HAS_HAT.to_le_bytes());
        assert_eq!(&ok_bytes[12..16], &11u32.to_le_bytes());
        assert_eq!(ObBioMatchOk::parse(&ok_bytes), Some(ok));
        let ok_dbg = format!("{ok:?}");
        assert!(ok_dbg.contains("[REDACTED]"));
        assert!(!ok_dbg.contains("1337"));

        let fail = ObBioMatchFail { op_id: 55, reason: -1, lockout_ms: 0, seq: 12 };
        assert_eq!(ObBioMatchFail::parse(&fail.to_bytes()), Some(fail));

        let lo = ObBioLockout { permanent: 1, duration_ms: 0, seq: 13 };
        assert_eq!(ObBioLockout::parse(&lo.to_bytes()), Some(lo));

        let err = ObBioError { op_id: 55, error: 5, vendor_code: 99 };
        assert_eq!(ObBioError::parse(&err.to_bytes()), Some(err));
    }
}
