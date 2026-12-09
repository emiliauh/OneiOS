// SPDX-License-Identifier: MIT
//! RFC 4867 AMR-WB & AMR-NB RTP payload packing/unpacking (octet-aligned & bandwidth-efficient)
//! converting cleanly to/from 3GPP IF1 storage frames (`[ToC | speech_bytes]`) used by `AMediaCodec`.

/// Returns the number of speech/SID bits for an AMR-WB frame type (`FT` 0..=15) per 3GPP TS 26.201.
pub const fn amr_wb_frame_bits(ft: u8) -> Option<usize> {
    match ft {
        0 => Some(132),     // 6.60 kbps
        1 => Some(177),     // 8.85 kbps
        2 => Some(253),     // 12.65 kbps
        3 => Some(285),     // 14.25 kbps
        4 => Some(317),     // 15.85 kbps
        5 => Some(365),     // 18.25 kbps
        6 => Some(397),     // 19.85 kbps
        7 => Some(461),     // 23.05 kbps
        8 => Some(477),     // 23.85 kbps
        9 => Some(40),      // SID (comfort noise)
        14 | 15 => Some(0), // SPEECH_LOST / NO_DATA
        _ => None,
    }
}

/// Returns the number of speech/SID bits for an AMR-NB frame type (`FT` 0..=15) per 3GPP TS 26.101.
pub const fn amr_nb_frame_bits(ft: u8) -> Option<usize> {
    match ft {
        0 => Some(95),  // 4.75 kbps
        1 => Some(103), // 5.15 kbps
        2 => Some(118), // 5.90 kbps
        3 => Some(134), // 6.70 kbps
        4 => Some(148), // 7.40 kbps
        5 => Some(159), // 7.95 kbps
        6 => Some(204), // 10.2 kbps
        7 => Some(244), // 12.2 kbps
        8 => Some(39),  // SID (comfort noise)
        15 => Some(0),  // NO_DATA
        _ => None,
    }
}

#[inline]
fn frame_bits(is_wb: bool, ft: u8) -> Option<usize> {
    if is_wb {
        amr_wb_frame_bits(ft)
    } else {
        amr_nb_frame_bits(ft)
    }
}

struct BitWriter {
    buf: Vec<u8>,
    bit_pos: usize,
}

impl BitWriter {
    fn with_bit_capacity(bits: usize) -> Self {
        Self { buf: vec![0u8; bits.div_ceil(8)], bit_pos: 0 }
    }

    fn push_bit(&mut self, bit: u8) {
        let byte_idx = self.bit_pos / 8;
        let bit_off = 7 - (self.bit_pos % 8);
        if byte_idx >= self.buf.len() {
            self.buf.resize(byte_idx + 1, 0);
        }
        if (bit & 1) != 0 {
            self.buf[byte_idx] |= 1 << bit_off;
        }
        self.bit_pos += 1;
    }

    fn push_bits_u8(&mut self, val: u8, count: usize) {
        for i in (0..count).rev() {
            self.push_bit((val >> i) & 1);
        }
    }

    fn push_slice_bits(&mut self, src: &[u8], nbits: usize) {
        for i in 0..nbits {
            let b = (src[i / 8] >> (7 - (i % 8))) & 1;
            self.push_bit(b);
        }
    }
}

struct BitReader<'a> {
    src: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self { src, bit_pos: 0 }
    }

    fn remaining_bits(&self) -> usize {
        (self.src.len() * 8).saturating_sub(self.bit_pos)
    }

    fn read_bit(&mut self) -> Option<u8> {
        if self.bit_pos >= self.src.len() * 8 {
            return None;
        }
        let b = (self.src[self.bit_pos / 8] >> (7 - (self.bit_pos % 8))) & 1;
        self.bit_pos += 1;
        Some(b)
    }

    fn read_bits_u8(&mut self, count: usize) -> Option<u8> {
        let mut v = 0u8;
        for _ in 0..count {
            v = (v << 1) | self.read_bit()?;
        }
        Some(v)
    }

    fn read_packed_bytes(&mut self, nbits: usize) -> Option<Vec<u8>> {
        if self.remaining_bits() < nbits {
            return None;
        }
        let mut out = vec![0u8; nbits.div_ceil(8)];
        for i in 0..nbits {
            let b = self.read_bit()?;
            if b != 0 {
                out[i / 8] |= 1 << (7 - (i % 8));
            }
        }
        Some(out)
    }
}

/// Packs a single 3GPP storage frame (`[ToC | speech_bytes]`) into an RFC 4867 RTP payload.
pub fn pack_rfc4867(is_wb: bool, octet_aligned: bool, cmr: u8, storage_frame: &[u8]) -> Option<Vec<u8>> {
    let toc = *storage_frame.first()?;
    let ft = (toc >> 3) & 0x0f;
    let q = (toc >> 2) & 0x01;
    let nbits = frame_bits(is_wb, ft)?;
    let nbytes = nbits.div_ceil(8);
    let speech = storage_frame.get(1..)?;
    if speech.len() < nbytes {
        return None;
    }

    if octet_aligned {
        let mut out = Vec::with_capacity(2 + nbytes);
        out.push((cmr & 0x0f) << 4);
        out.push((ft << 3) | (q << 2));
        out.extend_from_slice(&speech[..nbytes]);
        if nbits > 0 && nbits % 8 != 0 {
            let spare = 8 - (nbits % 8);
            let last = out.last_mut().expect("non-empty speech");
            *last &= !((1u8 << spare) - 1);
        }
        Some(out)
    } else {
        let mut bw = BitWriter::with_bit_capacity(10 + nbits);
        bw.push_bits_u8(cmr & 0x0f, 4);
        bw.push_bit(0); // F = 0 (last frame)
        bw.push_bits_u8(ft, 4);
        bw.push_bit(q);
        bw.push_slice_bits(&speech[..nbytes], nbits);
        Some(bw.buf)
    }
}

/// Builds a 3GPP storage frame (`[ToC | speech_bytes]`) when `nbits > 0`, masking spare bits.
fn build_storage_frame(ft: u8, q: u8, nbits: usize, speech: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(1 + speech.len());
    f.push((ft << 3) | (q << 2));
    f.extend_from_slice(speech);
    if nbits % 8 != 0 {
        let spare = 8 - (nbits % 8);
        if let Some(last) = f.last_mut() {
            *last &= !((1u8 << spare) - 1);
        }
    }
    f
}

/// Strictly unpacks an RFC 4867 RTP payload, returning `None` unless reserved header/padding
/// bits are zero, all frames decode completely, and no unconsumed trailing bytes remain.
pub fn unpack_rfc4867_strict(is_wb: bool, octet_aligned: bool, rtp_payload: &[u8]) -> Option<Vec<Vec<u8>>> {
    if rtp_payload.is_empty() {
        return None;
    }

    let mut frames = Vec::new();
    if octet_aligned {
        if (rtp_payload[0] & 0x0f) != 0 {
            return None;
        }
        let mut pos = 1usize;
        let mut tocs = Vec::new();
        loop {
            let &toc = rtp_payload.get(pos)?;
            if (toc & 0x03) != 0 {
                return None;
            }
            pos += 1;
            let f = (toc & 0x80) != 0;
            let ft = (toc >> 3) & 0x0f;
            let q = (toc >> 2) & 0x01;
            tocs.push((ft, q));
            if !f {
                break;
            }
        }
        for (ft, q) in tocs {
            let nbits = frame_bits(is_wb, ft)?;
            let nbytes = nbits.div_ceil(8);
            let speech = rtp_payload.get(pos..pos + nbytes)?;
            if nbits > 0 {
                frames.push(build_storage_frame(ft, q, nbits, speech));
            }
            pos += nbytes;
        }
        if pos != rtp_payload.len() {
            return None;
        }
    } else {
        let mut br = BitReader::new(rtp_payload);
        br.read_bits_u8(4)?;
        let mut tocs = Vec::new();
        loop {
            let f = br.read_bit()?;
            let ft = br.read_bits_u8(4)?;
            let q = br.read_bit()?;
            tocs.push((ft, q));
            if f == 0 {
                break;
            }
        }
        for (ft, q) in tocs {
            let nbits = frame_bits(is_wb, ft)?;
            let speech = br.read_packed_bytes(nbits)?;
            if nbits > 0 {
                let mut f = Vec::with_capacity(1 + speech.len());
                f.push((ft << 3) | (q << 2));
                f.extend_from_slice(&speech);
                frames.push(f);
            }
        }
        if br.remaining_bits() >= 8 {
            return None;
        }
    }
    Some(frames)
}

/// Unpacks an RFC 4867 RTP payload into one or more 3GPP storage frames (`[ToC | speech_bytes]`),
/// skipping `NO_DATA` / `SPEECH_LOST` frames (`ft == 14 | 15`).
pub fn unpack_rfc4867(is_wb: bool, octet_aligned: bool, rtp_payload: &[u8]) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    if rtp_payload.is_empty() {
        return frames;
    }

    if octet_aligned {
        let mut pos = 1usize; // skip CMR byte
        let mut tocs = Vec::new();
        loop {
            let Some(&toc) = rtp_payload.get(pos) else { return frames };
            pos += 1;
            let f = (toc & 0x80) != 0;
            let ft = (toc >> 3) & 0x0f;
            let q = (toc >> 2) & 0x01;
            tocs.push((ft, q));
            if !f {
                break;
            }
        }
        for (ft, q) in tocs {
            let Some(nbits) = frame_bits(is_wb, ft) else { break };
            let nbytes = nbits.div_ceil(8);
            if pos + nbytes > rtp_payload.len() {
                break;
            }
            if nbits > 0 {
                frames.push(build_storage_frame(ft, q, nbits, &rtp_payload[pos..pos + nbytes]));
            }
            pos += nbytes;
        }
    } else {
        let mut br = BitReader::new(rtp_payload);
        if br.read_bits_u8(4).is_none() {
            return frames;
        }
        let mut tocs = Vec::new();
        loop {
            let Some(f) = br.read_bit() else { return frames };
            let Some(ft) = br.read_bits_u8(4) else { return frames };
            let Some(q) = br.read_bit() else { return frames };
            tocs.push((ft, q));
            if f == 0 {
                break;
            }
        }
        for (ft, q) in tocs {
            let Some(nbits) = frame_bits(is_wb, ft) else { break };
            let Some(speech) = br.read_packed_bytes(nbits) else { break };
            if nbits > 0 {
                let mut f = Vec::with_capacity(1 + speech.len());
                f.push((ft << 3) | (q << 2));
                f.extend_from_slice(&speech);
                frames.push(f);
            }
        }
    }
    frames
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mask_spare_bits(frame: &mut [u8], nbits: usize) {
        if nbits > 0 && nbits % 8 != 0 {
            let spare = 8 - (nbits % 8);
            if let Some(last) = frame.last_mut() {
                *last &= !((1u8 << spare) - 1);
            }
        }
    }

    #[test]
    fn rfc4867_amr_wb_and_nb_roundtrip_both_modes() {
        for ft in 0..=8u8 {
            let nbits = amr_wb_frame_bits(ft).unwrap();
            let nbytes = nbits.div_ceil(8);
            let mut storage = vec![(ft << 3) | 0x04];
            for i in 0..nbytes {
                storage.push(((i * 37 + usize::from(ft) * 13) & 0xff) as u8);
            }
            mask_spare_bits(&mut storage[1..], nbits);

            for octet_aligned in [false, true] {
                let rtp = pack_rfc4867(true, octet_aligned, 15, &storage).unwrap();
                let unpacked = unpack_rfc4867(true, octet_aligned, &rtp);
                assert_eq!(unpacked, vec![storage.clone()], "wb ft={ft} octet={octet_aligned}");
            }
        }

        for ft in 0..=7u8 {
            let nbits = amr_nb_frame_bits(ft).unwrap();
            let nbytes = nbits.div_ceil(8);
            let mut storage = vec![(ft << 3) | 0x04];
            for i in 0..nbytes {
                storage.push(((i * 53 + usize::from(ft) * 7) & 0xff) as u8);
            }
            mask_spare_bits(&mut storage[1..], nbits);

            for octet_aligned in [false, true] {
                let rtp = pack_rfc4867(false, octet_aligned, 15, &storage).unwrap();
                let unpacked = unpack_rfc4867(false, octet_aligned, &rtp);
                assert_eq!(unpacked, vec![storage.clone()], "nb ft={ft} octet={octet_aligned}");
            }
        }
    }

    #[test]
    fn rfc4867_no_data_skips_frame() {
        assert!(unpack_rfc4867(true, true, &[0xF0, 0x78]).is_empty());
        assert!(unpack_rfc4867(true, false, &[0xF7, 0xC0]).is_empty());
    }

    #[test]
    fn rfc4867_strict_distinguishes_octet_aligned_vs_bandwidth_efficient() {
        for ft in 0..=8u8 {
            let nbits = amr_wb_frame_bits(ft).unwrap();
            let nbytes = nbits.div_ceil(8);
            let mut storage = vec![(ft << 3) | 0x04];
            for i in 0..nbytes {
                storage.push(((i * 37 + usize::from(ft) * 13) & 0xff) as u8);
            }
            mask_spare_bits(&mut storage[1..], nbits);

            let oa = pack_rfc4867(true, true, 15, &storage).unwrap();
            assert_eq!(unpack_rfc4867_strict(true, true, &oa), Some(vec![storage.clone()]), "wb oa ft={ft}");
            assert!(unpack_rfc4867_strict(true, false, &oa).is_none(), "wb oa must fail strict be ft={ft}");

            let be = pack_rfc4867(true, false, 15, &storage).unwrap();
            assert_eq!(unpack_rfc4867_strict(true, false, &be), Some(vec![storage.clone()]), "wb be ft={ft}");
            assert!(unpack_rfc4867_strict(true, true, &be).is_none(), "wb be must fail strict oa ft={ft}");
        }

        for ft in 1..=7u8 {
            let nbits = amr_nb_frame_bits(ft).unwrap();
            let nbytes = nbits.div_ceil(8);
            let mut storage = vec![(ft << 3) | 0x04];
            for i in 0..nbytes {
                storage.push(((i * 53 + usize::from(ft) * 7) & 0xff) as u8);
            }
            mask_spare_bits(&mut storage[1..], nbits);

            let oa = pack_rfc4867(false, true, 15, &storage).unwrap();
            assert_eq!(unpack_rfc4867_strict(false, true, &oa), Some(vec![storage.clone()]), "nb oa ft={ft}");
            assert!(unpack_rfc4867_strict(false, false, &oa).is_none(), "nb oa must fail strict be ft={ft}");

            let be = pack_rfc4867(false, false, 15, &storage).unwrap();
            assert_eq!(unpack_rfc4867_strict(false, false, &be), Some(vec![storage.clone()]), "nb be ft={ft}");
            assert!(unpack_rfc4867_strict(false, true, &be).is_none(), "nb be must fail strict oa ft={ft}");
        }

        // AMR-NB FT=0 (14 B): both strict modes have 14 B length, separated by Q=1 vs Q=0.
        let nbits = amr_nb_frame_bits(0).unwrap();
        let nbytes = nbits.div_ceil(8);
        let mut nb_ft0 = vec![0x04u8];
        for i in 0..nbytes {
            nb_ft0.push(((i * 29 + 11) & 0xff) as u8);
        }
        mask_spare_bits(&mut nb_ft0[1..], nbits);

        let oa_ft0 = pack_rfc4867(false, true, 15, &nb_ft0).unwrap();
        let oa_ok = unpack_rfc4867_strict(false, true, &oa_ft0).unwrap();
        assert_eq!(oa_ok, vec![nb_ft0.clone()]);
        assert_ne!(oa_ok[0][0] & 0x04, 0);
        if let Some(mis_be) = unpack_rfc4867_strict(false, false, &oa_ft0) {
            assert_eq!(mis_be[0][0] & 0x04, 0);
        }

        let be_ft0 = pack_rfc4867(false, false, 15, &nb_ft0).unwrap();
        let be_ok = unpack_rfc4867_strict(false, false, &be_ft0).unwrap();
        assert_eq!(be_ok, vec![nb_ft0]);
        assert_ne!(be_ok[0][0] & 0x04, 0);
        assert!(unpack_rfc4867_strict(false, true, &be_ft0).is_none());
    }
}
