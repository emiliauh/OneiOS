// SPDX-License-Identifier: MIT
//! RTP / RTCP media session for VoLTE / VoNR IMS calls.
//!
//! Safety & Silent-Test Rule:
//! When `silent_test` (`flags & 1 != 0`) is enabled, [`RtpMediaSession`] sends real RFC 3550 RTP comfort-noise /
//! `NO_DATA` frames and processes real incoming RTP + RFC 4733 DTMF packets while **never** invoking any
//! speaker output callback (`rx_suppressed_audio_packets` tracks received media frames with zero audible output).

use crate::ims::sip::ImsCodec;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;

pub const RTP_VERSION: u8 = 2;
pub const RTP_HDR_LEN: usize = 12;

pub const PT_PCMU: u8 = 0;
pub const PT_AMR: u8 = 97;
pub const PT_DTMF: u8 = 101;
pub const PT_AMR_WB: u8 = 104;

pub const RTCP_PT_SR: u8 = 200;
pub const RTCP_PT_RR: u8 = 201;
pub const RTCP_PT_BYE: u8 = 203;

/// RFC 4867 octet-aligned AMR / AMR-WB silence (`CMR=15`, `FT=15 NO_DATA`).
pub const AMR_SILENCE_NO_DATA: [u8; 2] = [0xF0, 0x78];

/// Bidirectional PCM audio callback hook (48 kHz or codec native 8/16 kHz mono i16).
pub trait RtpAudioHook: Send + Sync {
    fn on_rx_pcm(&self, pcm_mono: &[i16], sample_rate_hz: u32);
    fn read_tx_pcm(&self, out_mono: &mut [i16], sample_rate_hz: u32) -> usize;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RtpPacket {
    pub marker: bool,
    pub payload_type: u8,
    pub seq: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    pub payload: Vec<u8>,
}

impl RtpPacket {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RTP_HDR_LEN + self.payload.len());
        out.push(RTP_VERSION << 6);
        out.push(((self.marker as u8) << 7) | (self.payload_type & 0x7f));
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.ssrc.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < RTP_HDR_LEN {
            return None;
        }
        let b0 = bytes[0];
        if (b0 >> 6) != RTP_VERSION {
            return None;
        }
        let cc = usize::from(b0 & 0x0f);
        let has_ext = (b0 & 0x10) != 0;
        let has_pad = (b0 & 0x20) != 0;
        let marker = (bytes[1] & 0x80) != 0;
        let payload_type = bytes[1] & 0x7f;
        let seq = u16::from_be_bytes(bytes[2..4].try_into().expect("2 bytes"));
        let timestamp = u32::from_be_bytes(bytes[4..8].try_into().expect("4 bytes"));
        let ssrc = u32::from_be_bytes(bytes[8..12].try_into().expect("4 bytes"));

        let mut offset = RTP_HDR_LEN.checked_add(cc * 4)?;
        if has_ext {
            if offset + 4 > bytes.len() {
                return None;
            }
            let ext_words = usize::from(u16::from_be_bytes(bytes[offset + 2..offset + 4].try_into().expect("2 bytes")));
            offset = offset.checked_add(4 + ext_words * 4)?;
        }
        if offset > bytes.len() {
            return None;
        }
        let mut end = bytes.len();
        if has_pad {
            let pad_len = usize::from(*bytes.last()?);
            if pad_len == 0 || end - offset < pad_len {
                return None;
            }
            end -= pad_len;
        }
        Some(Self { marker, payload_type, seq, timestamp, ssrc, payload: bytes[offset..end].to_vec() })
    }
}

/// Maps ASCII DTMF char (`0..9`, `*`, `#`, `A..D`) to RFC 4733 event code.
pub fn char_to_dtmf_code(ch: char) -> Option<u8> {
    match ch {
        '0'..='9' => Some(ch as u8 - b'0'),
        '*' => Some(10),
        '#' => Some(11),
        'A' | 'a' => Some(12),
        'B' | 'b' => Some(13),
        'C' | 'c' => Some(14),
        'D' | 'd' => Some(15),
        _ => None,
    }
}

/// Builds a 4-byte RFC 4733 `telephone-event` RTP payload.
pub fn build_dtmf_event(event: u8, end: bool, volume: u8, duration: u16) -> [u8; 4] {
    let flags = ((end as u8) << 7) | (volume & 0x3f);
    let dur = duration.to_be_bytes();
    [event, flags, dur[0], dur[1]]
}

// ---- G.711 μ-law codec (ITU-T G.711) -----------------------------------------------------------------------------

pub fn pcmu_encode_sample(sample: i16) -> u8 {
    const BIAS: i32 = 0x84;
    const CLIP: i32 = 32635;
    let mut pcm = i32::from(sample);
    let sign = if pcm < 0 {
        pcm = pcm.saturating_neg();
        0x80
    } else {
        0
    };
    if pcm > CLIP {
        pcm = CLIP;
    }
    pcm += BIAS;
    let mut exponent = 7i32;
    let mut exp_mask = 0x4000;
    while (pcm & exp_mask) == 0 && exponent > 0 {
        exponent -= 1;
        exp_mask >>= 1;
    }
    let mantissa = (pcm >> (exponent + 3)) & 0x0f;
    !(sign | (exponent << 4) | mantissa) as u8
}

pub fn pcmu_decode_sample(ulaw: u8) -> i16 {
    let inv = !ulaw;
    let sign = inv & 0x80;
    let exponent = (inv >> 4) & 0x07;
    let mantissa = inv & 0x0f;
    let t = (((i32::from(mantissa) << 3) + 0x84) << exponent) - 0x84;
    if sign != 0 {
        -(t as i16)
    } else {
        t as i16
    }
}

pub fn codec_sample_rate(codec: ImsCodec) -> u32 {
    match codec {
        ImsCodec::AmrWb => 16000,
        ImsCodec::Amr | ImsCodec::Pcmu | ImsCodec::None => 8000,
    }
}

pub fn codec_samples_per_20ms(codec: ImsCodec) -> u32 {
    codec_sample_rate(codec) / 50
}

pub fn silence_payload_for(codec: ImsCodec) -> Vec<u8> {
    match codec {
        ImsCodec::AmrWb | ImsCodec::Amr => AMR_SILENCE_NO_DATA.to_vec(),
        ImsCodec::Pcmu | ImsCodec::None => vec![0xFFu8; 160],
    }
}

pub fn build_rtcp_rr(local_ssrc: u32, remote_ssrc: u32, packets_lost: u32, highest_seq: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = (RTP_VERSION << 6) | 1; // V=2, RC=1
    out[1] = RTCP_PT_RR;
    out[2..4].copy_from_slice(&7u16.to_be_bytes()); // length = 7 words (32 bytes - 4) / 4
    out[4..8].copy_from_slice(&local_ssrc.to_be_bytes());
    out[8..12].copy_from_slice(&remote_ssrc.to_be_bytes());
    let loss_field = packets_lost & 0x00ff_ffff;
    out[12..16].copy_from_slice(&loss_field.to_be_bytes());
    out[16..20].copy_from_slice(&highest_seq.to_be_bytes());
    out
}

pub fn build_rtcp_bye(local_ssrc: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0] = (RTP_VERSION << 6) | 1; // V=2, SC=1
    out[1] = RTCP_PT_BYE;
    out[2..4].copy_from_slice(&1u16.to_be_bytes());
    out[4..8].copy_from_slice(&local_ssrc.to_be_bytes());
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RtpRxEvent {
    AudioFrame { seq: u16, pt: u8, bytes: usize, suppressed_silent: bool },
    Dtmf { event: u8, end: bool, duration: u16 },
}

/// RTP/RTCP media session with explicit silent-test enforcement (`silent_test` suppresses all speaker output).
pub struct RtpMediaSession {
    pub codec: ImsCodec,
    pub payload_type: u8,
    pub dtmf_pt: u8,
    pub ssrc: u32,
    pub seq: u16,
    pub timestamp: u32,
    pub silent_test: bool,
    pub muted: bool,
    pub hold: bool,
    pub remote_addr: Option<SocketAddr>,
    socket: Option<UdpSocket>,
    audio_hook: Option<Arc<dyn RtpAudioHook>>,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub rx_suppressed_audio_packets: u64,
}

impl std::fmt::Debug for RtpMediaSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RtpMediaSession")
            .field("codec", &self.codec)
            .field("payload_type", &self.payload_type)
            .field("silent_test", &self.silent_test)
            .field("muted", &self.muted)
            .field("hold", &self.hold)
            .field("tx_packets", &self.tx_packets)
            .field("rx_packets", &self.rx_packets)
            .field("rx_suppressed_audio_packets", &self.rx_suppressed_audio_packets)
            .finish()
    }
}

impl RtpMediaSession {
    pub fn new(codec: ImsCodec, payload_type: u8, dtmf_pt: u8, ssrc: u32, silent_test: bool) -> Self {
        Self {
            codec,
            payload_type,
            dtmf_pt,
            ssrc,
            seq: 1,
            timestamp: 0,
            silent_test,
            muted: false,
            hold: false,
            remote_addr: None,
            socket: None,
            audio_hook: None,
            tx_packets: 0,
            rx_packets: 0,
            rx_suppressed_audio_packets: 0,
        }
    }

    pub fn set_audio_hook(&mut self, hook: Option<Arc<dyn RtpAudioHook>>) {
        self.audio_hook = hook;
    }

    /// Binds a non-blocking RTP UDP socket to `local_ip:local_port`, optionally sets `SO_BINDTODEVICE(ifname)`,
    /// and records `remote_addr`.
    pub fn bind_udp_on_ifname(
        &mut self,
        local_ip: IpAddr,
        local_port: u16,
        remote_addr: Option<SocketAddr>,
        ifname: Option<&str>,
    ) -> std::io::Result<u16> {
        let sock = UdpSocket::bind(SocketAddr::new(local_ip, local_port))?;
        sock.set_nonblocking(true)?;
        if let Some(ifn) = ifname {
            crate::ims::bind_socket_to_device(&sock, ifn);
        }
        let bound_port = sock.local_addr()?.port();
        self.socket = Some(sock);
        self.remote_addr = remote_addr;
        Ok(bound_port)
    }

    pub fn bind_udp(&mut self, local_ip: IpAddr, local_port: u16, remote_addr: SocketAddr) -> std::io::Result<u16> {
        self.bind_udp_on_ifname(local_ip, local_port, Some(remote_addr), None)
    }

    /// Generates and (if socket bound) sends one 20 ms RTP packet (silence/comfort-noise when `silent_test`, `muted`, or `hold`).
    pub fn step_tx_frame(&mut self) -> Vec<u8> {
        let samples_per_frame = codec_samples_per_20ms(self.codec) as usize;
        let payload = if self.silent_test || self.muted || self.hold {
            silence_payload_for(self.codec)
        } else if let Some(hook) = &self.audio_hook {
            if self.codec == ImsCodec::Pcmu {
                let mut pcm = vec![0i16; samples_per_frame];
                let got = hook.read_tx_pcm(&mut pcm, 8000);
                if got == 0 {
                    silence_payload_for(self.codec)
                } else {
                    pcm[..samples_per_frame].iter().map(|&s| pcmu_encode_sample(s)).collect()
                }
            } else {
                silence_payload_for(self.codec)
            }
        } else {
            silence_payload_for(self.codec)
        };

        let pkt = RtpPacket {
            marker: self.tx_packets == 0,
            payload_type: self.payload_type,
            seq: self.seq,
            timestamp: self.timestamp,
            ssrc: self.ssrc,
            payload,
        };
        self.seq = self.seq.wrapping_add(1);
        self.timestamp = self.timestamp.wrapping_add(samples_per_frame as u32);
        self.tx_packets += 1;

        let raw = pkt.encode();
        if let (Some(sock), Some(dst)) = (&self.socket, self.remote_addr) {
            let _ = sock.send_to(&raw, dst);
        }
        raw
    }

    /// Sends RFC 4733 DTMF event frames (`160` ms tone + 3 end packets) over RTP.
    pub fn send_dtmf_digit(&mut self, ch: char) -> Vec<Vec<u8>> {
        let Some(code) = char_to_dtmf_code(ch) else {
            return Vec::new();
        };
        let ts = self.timestamp;
        let mut sent = Vec::new();
        let events = [
            (false, 160u16, true),
            (false, 320u16, false),
            (true, 480u16, false),
            (true, 480u16, false),
            (true, 480u16, false),
        ];
        for (end, dur, marker) in events {
            let pkt = RtpPacket {
                marker,
                payload_type: self.dtmf_pt,
                seq: self.seq,
                timestamp: ts,
                ssrc: self.ssrc,
                payload: build_dtmf_event(code, end, 10, dur).to_vec(),
            };
            self.seq = self.seq.wrapping_add(1);
            self.tx_packets += 1;
            let raw = pkt.encode();
            if let (Some(sock), Some(dst)) = (&self.socket, self.remote_addr) {
                let _ = sock.send_to(&raw, dst);
            }
            sent.push(raw);
        }
        self.timestamp = self.timestamp.wrapping_add(480);
        sent
    }

    /// Processes an incoming RTP packet. Never invokes `audio_hook.on_rx_pcm` when `silent_test` is true.
    pub fn handle_rx_packet(&mut self, bytes: &[u8]) -> Option<RtpRxEvent> {
        let pkt = RtpPacket::decode(bytes)?;
        self.rx_packets += 1;
        if pkt.payload_type == self.dtmf_pt && pkt.payload.len() >= 4 {
            let event = pkt.payload[0];
            let end = (pkt.payload[1] & 0x80) != 0;
            let duration = u16::from_be_bytes([pkt.payload[2], pkt.payload[3]]);
            return Some(RtpRxEvent::Dtmf { event, end, duration });
        }

        if self.silent_test {
            self.rx_suppressed_audio_packets += 1;
            return Some(RtpRxEvent::AudioFrame {
                seq: pkt.seq,
                pt: pkt.payload_type,
                bytes: pkt.payload.len(),
                suppressed_silent: true,
            });
        }

        if let Some(hook) = &self.audio_hook {
            if pkt.payload_type == PT_PCMU {
                let pcm: Vec<i16> = pkt.payload.iter().copied().map(pcmu_decode_sample).collect();
                hook.on_rx_pcm(&pcm, 8000);
            }
        }
        Some(RtpRxEvent::AudioFrame {
            seq: pkt.seq,
            pt: pkt.payload_type,
            bytes: pkt.payload.len(),
            suppressed_silent: false,
        })
    }

    pub fn poll_rx(&mut self) -> Vec<RtpRxEvent> {
        let mut out = Vec::new();
        let mut buf = [0u8; 2048];
        while let Some(sock) = &self.socket {
            match sock.recv_from(&mut buf) {
                Ok((n, _)) => {
                    if let Some(ev) = self.handle_rx_packet(&buf[..n]) {
                        out.push(ev);
                    }
                }
                Err(_) => break,
            }
        }
        out
    }

    pub fn send_rtcp_bye(&self) {
        if let (Some(sock), Some(dst)) = (&self.socket, self.remote_addr) {
            let bye = build_rtcp_bye(self.ssrc);
            let mut rtcp_dst = dst;
            rtcp_dst.set_port(dst.port().saturating_add(1));
            let _ = sock.send_to(&bye, rtcp_dst);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct SpyHook {
        rx_calls: AtomicUsize,
    }

    impl RtpAudioHook for SpyHook {
        fn on_rx_pcm(&self, _pcm_mono: &[i16], _sample_rate_hz: u32) {
            self.rx_calls.fetch_add(1, Ordering::Relaxed);
        }
        fn read_tx_pcm(&self, out_mono: &mut [i16], _sample_rate_hz: u32) -> usize {
            out_mono.fill(1000);
            out_mono.len()
        }
    }

    #[test]
    fn rtp_header_dtmf_and_ulaw_roundtrip() {
        let pkt = RtpPacket {
            marker: true,
            payload_type: PT_AMR_WB,
            seq: 1234,
            timestamp: 9600,
            ssrc: 0xdead_beef,
            payload: AMR_SILENCE_NO_DATA.to_vec(),
        };
        let raw = pkt.encode();
        assert_eq!(raw.len(), 14);
        assert_eq!(RtpPacket::decode(&raw).unwrap(), pkt);

        let dtmf = build_dtmf_event(char_to_dtmf_code('#').unwrap(), true, 10, 480);
        assert_eq!(dtmf, [11, 0x80 | 10, 0x01, 0xe0]);

        let enc = pcmu_encode_sample(4096);
        let dec = pcmu_decode_sample(enc);
        assert!((dec - 4096).abs() < 256, "dec={dec}");
    }

    #[test]
    fn silent_test_never_emits_speaker_audio() {
        let hook = Arc::new(SpyHook { rx_calls: AtomicUsize::new(0) });

        // Silent test mode: sends comfort noise / NO_DATA and suppresses rx audio callback completely.
        let mut silent_sess = RtpMediaSession::new(ImsCodec::Pcmu, PT_PCMU, PT_DTMF, 0x1111, true);
        silent_sess.set_audio_hook(Some(hook.clone()));
        let tx = silent_sess.step_tx_frame();
        let tx_pkt = RtpPacket::decode(&tx).unwrap();
        assert_eq!(tx_pkt.payload, vec![0xFFu8; 160]); // silence, not SpyHook's 1000!

        let ev = silent_sess.handle_rx_packet(&tx).unwrap();
        assert!(matches!(ev, RtpRxEvent::AudioFrame { suppressed_silent: true, .. }));
        assert_eq!(hook.rx_calls.load(Ordering::Relaxed), 0);
        assert_eq!(silent_sess.rx_suppressed_audio_packets, 1);

        // Non-silent mode calls hook normally.
        let mut live_sess = RtpMediaSession::new(ImsCodec::Pcmu, PT_PCMU, PT_DTMF, 0x2222, false);
        live_sess.set_audio_hook(Some(hook.clone()));
        let _ = live_sess.handle_rx_packet(&tx).unwrap();
        assert_eq!(hook.rx_calls.load(Ordering::Relaxed), 1);
    }
}
