// SPDX-License-Identifier: MIT
//! RTP / RTCP media session for VoLTE / VoNR IMS calls.
//!
//! Safety & Silent-Test Rule:
//! When `silent_test` (`flags & 1 != 0`) is enabled, [`RtpMediaSession`] sends real RFC 3550 RTP comfort-noise /
//! `NO_DATA` frames and processes real incoming RTP + RFC 4733 DTMF packets while **never** invoking any
//! speaker output callback (`rx_suppressed_audio_packets` tracks received media frames with zero audible output).

use crate::ims::codec::{pack_rfc4867, unpack_rfc4867, unpack_rfc4867_strict};
use crate::ims::sip::ImsCodec;
use std::collections::VecDeque;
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

/// RFC 4867 bandwidth-efficient AMR / AMR-WB silence (`CMR=15`, `F=0`, `FT=15 NO_DATA`, `Q=0`).
pub const AMR_SILENCE_NO_DATA_BE: [u8; 2] = [0xF7, 0x80];

/// Bidirectional PCM or encoded-frame audio callback hook for VoLTE RTP media.
pub trait RtpAudioHook: Send + Sync {
    fn on_rx_pcm(&self, pcm_mono: &[i16], sample_rate_hz: u32);
    fn read_tx_pcm(&self, out_mono: &mut [i16], sample_rate_hz: u32) -> usize;
    fn supports_codec(&self, _codec: ImsCodec) -> bool {
        false
    }
    fn on_rx_codec_frame(&self, _codec: ImsCodec, _storage_frame: &[u8]) -> bool {
        false
    }
    fn read_tx_codec_frame(&self, _codec: ImsCodec, _out: &mut Vec<u8>) -> bool {
        false
    }
    fn start_voice(&self, _codec: ImsCodec, _route: u8) {}
    fn stop_voice(&self) {}
    fn set_route(&self, _route: u8) {}
    fn drain_tx(&self) {}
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

pub fn silence_payload_for(codec: ImsCodec, octet_aligned: bool) -> Vec<u8> {
    match codec {
        ImsCodec::AmrWb | ImsCodec::Amr => {
            if octet_aligned {
                AMR_SILENCE_NO_DATA.to_vec()
            } else {
                AMR_SILENCE_NO_DATA_BE.to_vec()
            }
        }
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
#[inline]
fn seq_before(a: u16, b: u16) -> bool {
    (a.wrapping_sub(b) as i16) < 0
}

/// 2–4 frame RTP jitter buffer ordering incoming packets by 16-bit RTP sequence number.
#[derive(Clone, Debug)]
pub struct JitterBuffer {
    target_frames: usize,
    max_frames: usize,
    queue: VecDeque<RtpPacket>,
    primed: bool,
    next_seq: Option<u16>,
}

impl Default for JitterBuffer {
    fn default() -> Self {
        Self::new(2, 4)
    }
}

impl JitterBuffer {
    pub fn new(target_frames: usize, max_frames: usize) -> Self {
        let target = target_frames.clamp(1, 4);
        let max = max_frames.max(target);
        Self {
            target_frames: target,
            max_frames: max,
            queue: VecDeque::with_capacity(max),
            primed: false,
            next_seq: None,
        }
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn clear(&mut self) {
        self.queue.clear();
        self.primed = false;
        self.next_seq = None;
    }

    pub fn push(&mut self, pkt: RtpPacket) {
        if let Some(expected) = self.next_seq {
            if self.primed && seq_before(pkt.seq, expected) {
                return;
            }
        }
        if self.queue.iter().any(|p| p.seq == pkt.seq) {
            return;
        }
        let pos = self.queue.iter().position(|p| seq_before(pkt.seq, p.seq)).unwrap_or(self.queue.len());
        self.queue.insert(pos, pkt);
        while self.queue.len() > self.max_frames {
            if let Some(dropped) = self.queue.pop_front() {
                self.next_seq = Some(dropped.seq.wrapping_add(1));
            }
        }
        if !self.primed && self.queue.len() >= self.target_frames {
            self.primed = true;
            if self.next_seq.is_none() {
                self.next_seq = self.queue.front().map(|p| p.seq);
            }
        }
    }

    pub fn pop_ready(&mut self) -> Option<RtpPacket> {
        if !self.primed {
            if self.queue.len() < self.target_frames {
                return None;
            }
            self.primed = true;
            if self.next_seq.is_none() {
                self.next_seq = self.queue.front().map(|p| p.seq);
            }
        }
        let Some(front) = self.queue.front() else {
            self.primed = false;
            return None;
        };
        if let Some(expected) = self.next_seq {
            if front.seq != expected && self.queue.len() < self.target_frames {
                self.next_seq = Some(expected.wrapping_add(1));
                return None;
            }
        }
        let pkt = self.queue.pop_front()?;
        self.next_seq = Some(pkt.seq.wrapping_add(1));
        if self.queue.is_empty() {
            self.primed = false;
        }
        Some(pkt)
    }
}

pub struct RtpMediaSession {
    pub codec: ImsCodec,
    pub payload_type: u8,
    pub dtmf_pt: u8,
    pub amr_octet_aligned: bool,
    pub ssrc: u32,
    pub seq: u16,
    pub timestamp: u32,
    pub silent_test: bool,
    pub muted: bool,
    pub hold: bool,
    pub early_media_sendonly: bool,
    pub remote_addr: Option<SocketAddr>,
    pub remote_from_sdp: bool,
    pub jitter_enabled: bool,
    jitter: JitterBuffer,
    socket: Option<UdpSocket>,
    audio_hook: Option<Arc<dyn RtpAudioHook>>,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub rx_suppressed_audio_packets: u64,
    rx_diag_logged: bool,
    last_rx_pt: Option<u8>,
}

impl std::fmt::Debug for RtpMediaSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RtpMediaSession")
            .field("codec", &self.codec)
            .field("payload_type", &self.payload_type)
            .field("remote_from_sdp", &self.remote_from_sdp)
            .field("silent_test", &self.silent_test)
            .field("muted", &self.muted)
            .field("hold", &self.hold)
            .field("early_media_sendonly", &self.early_media_sendonly)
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
            amr_octet_aligned: false,
            ssrc,
            seq: 1,
            timestamp: 0,
            silent_test,
            muted: false,
            hold: false,
            early_media_sendonly: false,
            remote_addr: None,
            remote_from_sdp: false,
            jitter_enabled: false,
            jitter: JitterBuffer::default(),
            socket: None,
            audio_hook: None,
            tx_packets: 0,
            rx_packets: 0,
            rx_suppressed_audio_packets: 0,
            rx_diag_logged: false,
            last_rx_pt: None,
        }
    }

    pub fn set_audio_hook(&mut self, hook: Option<Arc<dyn RtpAudioHook>>) {
        self.audio_hook = hook;
    }

    pub fn set_jitter_frames(&mut self, target: usize, max: usize) {
        self.jitter_enabled = target > 0;
        self.jitter = JitterBuffer::new(target.max(1), max.max(1));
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
        self.remote_from_sdp = remote_addr.is_some();
        self.jitter_enabled = true;
        Ok(bound_port)
    }

    pub fn bind_udp(&mut self, local_ip: IpAddr, local_port: u16, remote_addr: SocketAddr) -> std::io::Result<u16> {
        self.bind_udp_on_ifname(local_ip, local_port, Some(remote_addr), None)
    }

    /// Generates and (if socket bound) sends one 20 ms RTP packet (silence/comfort-noise when `silent_test`, `muted`,
    /// `hold`, or `early_media_sendonly`).
    pub fn step_tx_frame(&mut self) -> Vec<u8> {
        let samples_per_frame = codec_samples_per_20ms(self.codec) as usize;
        let payload = if self.silent_test || self.muted || self.hold || self.early_media_sendonly {
            if let Some(hook) = &self.audio_hook {
                hook.drain_tx();
            }
            silence_payload_for(self.codec, self.amr_octet_aligned)
        } else if let Some(hook) = &self.audio_hook {
            match self.codec {
                ImsCodec::AmrWb | ImsCodec::Amr if hook.supports_codec(self.codec) => {
                    let mut storage = Vec::with_capacity(64);
                    if hook.read_tx_codec_frame(self.codec, &mut storage) {
                        pack_rfc4867(self.codec == ImsCodec::AmrWb, self.amr_octet_aligned, 15, &storage)
                            .unwrap_or_else(|| silence_payload_for(self.codec, self.amr_octet_aligned))
                    } else {
                        silence_payload_for(self.codec, self.amr_octet_aligned)
                    }
                }
                ImsCodec::Pcmu => {
                    let mut pcm = vec![0i16; samples_per_frame];
                    let got = hook.read_tx_pcm(&mut pcm, 8000);
                    if got == 0 {
                        silence_payload_for(self.codec, self.amr_octet_aligned)
                    } else {
                        pcm[..samples_per_frame].iter().map(|&s| pcmu_encode_sample(s)).collect()
                    }
                }
                _ => silence_payload_for(self.codec, self.amr_octet_aligned),
            }
        } else {
            silence_payload_for(self.codec, self.amr_octet_aligned)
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

    fn deliver_rx_packet(&mut self, pkt: &RtpPacket) {
        if self.silent_test {
            return;
        }
        let src_tag = if self.remote_from_sdp { "sdp" } else { "sym" };
        let mut flipped_align = false;
        let mut unpacked_count = 0usize;
        if pkt.payload_type == PT_PCMU || self.codec == ImsCodec::Pcmu {
            unpacked_count = usize::from(!pkt.payload.is_empty());
            if let Some(hook) = &self.audio_hook {
                let pcm: Vec<i16> = pkt.payload.iter().copied().map(pcmu_decode_sample).collect();
                hook.on_rx_pcm(&pcm, 8000);
            }
        } else if matches!(self.codec, ImsCodec::AmrWb | ImsCodec::Amr) {
            let is_wb = self.codec == ImsCodec::AmrWb;
            let has_good_q = |fs: &[Vec<u8>]| !fs.is_empty() && fs.iter().any(|f| (f[0] & 0x04) != 0);
            let strict_cur = unpack_rfc4867_strict(is_wb, self.amr_octet_aligned, &pkt.payload);
            let mut frames = match &strict_cur {
                Some(f) if has_good_q(f) => f.clone(),
                _ => Vec::new(),
            };
            if frames.is_empty() && !self.remote_from_sdp && pkt.payload.len() >= 10 {
                let alt_align = !self.amr_octet_aligned;
                if let Some(alt) = unpack_rfc4867_strict(is_wb, alt_align, &pkt.payload) {
                    if has_good_q(&alt) || (strict_cur.is_none() && !alt.is_empty()) {
                        self.amr_octet_aligned = alt_align;
                        flipped_align = true;
                        frames = alt;
                    }
                }
            }
            if frames.is_empty() {
                frames = strict_cur.unwrap_or_else(|| unpack_rfc4867(is_wb, self.amr_octet_aligned, &pkt.payload));
            }
            unpacked_count = frames.len();
            if let Some(hook) = &self.audio_hook {
                if hook.supports_codec(self.codec) {
                    for frame in &frames {
                        let _ = hook.on_rx_codec_frame(self.codec, frame);
                    }
                }
            }
        }
        let pt_changed = self.last_rx_pt != Some(pkt.payload_type);
        if !self.rx_diag_logged || pt_changed || flipped_align {
            self.rx_diag_logged = true;
            self.last_rx_pt = Some(pkt.payload_type);
            onebridges::log::log(
                onebridges::log::Level::Info,
                &format!(
                    "cell: ims: rtp rx-media pt={} bytes={} codec={:?} octet_align={} unpacked={} src={}",
                    pkt.payload_type,
                    pkt.payload.len(),
                    self.codec,
                    self.amr_octet_aligned,
                    unpacked_count,
                    src_tag
                ),
            );
        }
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

        let summary = RtpRxEvent::AudioFrame {
            seq: pkt.seq,
            pt: pkt.payload_type,
            bytes: pkt.payload.len(),
            suppressed_silent: false,
        };
        if self.jitter_enabled {
            self.jitter.push(pkt);
        } else {
            self.deliver_rx_packet(&pkt);
        }
        Some(summary)
    }

    /// Pops and delivers one ordered packet from the jitter buffer (called once per 20 ms tick).
    pub fn step_rx_playout(&mut self) -> bool {
        if self.silent_test {
            self.jitter.clear();
            return false;
        }
        if !self.jitter_enabled {
            return false;
        }
        if let Some(pkt) = self.jitter.pop_ready() {
            self.deliver_rx_packet(&pkt);
            true
        } else {
            false
        }
    }

    pub fn poll_rx(&mut self) -> Vec<RtpRxEvent> {
        let mut out = Vec::new();
        let mut buf = [0u8; 2048];
        for _ in 0..64 {
            let Some(sock) = &self.socket else {
                break;
            };
            match sock.recv_from(&mut buf) {
                Ok((n, src)) => {
                    if let Some(pkt) = RtpPacket::decode(&buf[..n]) {
                        if self.remote_addr.is_none() {
                            self.remote_addr = Some(src);
                        }
                        if !self.remote_from_sdp && pkt.payload_type != self.dtmf_pt {
                            match pkt.payload_type {
                                PT_AMR_WB => {
                                    self.codec = ImsCodec::AmrWb;
                                    self.payload_type = PT_AMR_WB;
                                }
                                PT_AMR => {
                                    self.codec = ImsCodec::Amr;
                                    self.payload_type = PT_AMR;
                                }
                                PT_PCMU => {
                                    self.codec = ImsCodec::Pcmu;
                                    self.payload_type = PT_PCMU;
                                }
                                _ => {}
                            }
                        }
                    }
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
    use std::sync::Mutex;

    struct SpyHook {
        rx_calls: AtomicUsize,
        drain_calls: AtomicUsize,
        rx_codec_frames: Mutex<Vec<Vec<u8>>>,
        tx_codec_frame: Mutex<Option<Vec<u8>>>,
    }

    impl SpyHook {
        fn new() -> Self {
            Self {
                rx_calls: AtomicUsize::new(0),
                drain_calls: AtomicUsize::new(0),
                rx_codec_frames: Mutex::new(Vec::new()),
                tx_codec_frame: Mutex::new(None),
            }
        }
    }

    impl RtpAudioHook for SpyHook {
        fn on_rx_pcm(&self, _pcm_mono: &[i16], _sample_rate_hz: u32) {
            self.rx_calls.fetch_add(1, Ordering::Relaxed);
        }
        fn read_tx_pcm(&self, out_mono: &mut [i16], _sample_rate_hz: u32) -> usize {
            out_mono.fill(1000);
            out_mono.len()
        }
        fn supports_codec(&self, codec: ImsCodec) -> bool {
            matches!(codec, ImsCodec::AmrWb | ImsCodec::Amr)
        }
        fn on_rx_codec_frame(&self, _codec: ImsCodec, storage_frame: &[u8]) -> bool {
            self.rx_calls.fetch_add(1, Ordering::Relaxed);
            self.rx_codec_frames.lock().unwrap().push(storage_frame.to_vec());
            true
        }
        fn read_tx_codec_frame(&self, _codec: ImsCodec, out: &mut Vec<u8>) -> bool {
            if let Some(f) = self.tx_codec_frame.lock().unwrap().as_ref() {
                out.extend_from_slice(f);
                true
            } else {
                false
            }
        }
        fn drain_tx(&self) {
            self.drain_calls.fetch_add(1, Ordering::Relaxed);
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
        let hook = Arc::new(SpyHook::new());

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

    #[test]
    fn jitter_buffer_reorders_dedups_and_bounds_depth() {
        let mut jb = JitterBuffer::new(2, 4);
        let mk = |seq: u16| RtpPacket {
            marker: false,
            payload_type: PT_AMR_WB,
            seq,
            timestamp: u32::from(seq) * 320,
            ssrc: 1,
            payload: vec![seq as u8],
        };

        // Reorders out-of-order arrival across wraparound (65535 -> 0 -> 1).
        jb.push(mk(1));
        assert!(jb.pop_ready().is_none(), "waits until 2 frames buffered");
        jb.push(mk(65535));
        jb.push(mk(0));
        jb.push(mk(0)); // duplicate ignored
        assert_eq!(jb.len(), 3);

        assert_eq!(jb.pop_ready().unwrap().seq, 65535);
        assert_eq!(jb.pop_ready().unwrap().seq, 0);
        assert_eq!(jb.pop_ready().unwrap().seq, 1);

        // Caps at max_frames=4.
        for s in 10..17 {
            jb.push(mk(s));
        }
        assert_eq!(jb.len(), 4);
        assert_eq!(jb.pop_ready().unwrap().seq, 13);
    }

    #[test]
    fn amr_wb_tx_and_rx_jitter_hook_roundtrip() {
        let hook = Arc::new(SpyHook::new());
        let mut storage = vec![0x04u8]; // FT=0 (132 bits -> 17 bytes), Q=1
        storage.extend((0..17).map(|i| (i * 11) as u8));
        storage[17] &= 0xf0;
        *hook.tx_codec_frame.lock().unwrap() = Some(storage.clone());

        let mut sess = RtpMediaSession::new(ImsCodec::AmrWb, PT_AMR_WB, PT_DTMF, 0x3333, false);
        sess.amr_octet_aligned = false;
        sess.set_jitter_frames(2, 4);
        sess.set_audio_hook(Some(hook.clone()));

        let tx1 = sess.step_tx_frame();
        let tx2 = sess.step_tx_frame();
        sess.handle_rx_packet(&tx2).unwrap();
        assert!(!sess.step_rx_playout());
        sess.handle_rx_packet(&tx1).unwrap();
        assert!(sess.step_rx_playout());
        assert!(sess.step_rx_playout());

        let frames = hook.rx_codec_frames.lock().unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0], storage);
        assert_eq!(frames[1], storage);
    }

    #[test]
    fn symmetric_rtp_latches_remote_infers_codec_and_probes_amr_alignment() {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let peer = UdpSocket::bind(SocketAddr::new(lo, 0)).unwrap();
        let peer_addr = peer.local_addr().unwrap();

        let hook = Arc::new(SpyHook::new());
        let mut sess = RtpMediaSession::new(ImsCodec::AmrWb, PT_AMR_WB, PT_DTMF, 0x4444, false);
        sess.amr_octet_aligned = false;
        let bound_port = sess.bind_udp_on_ifname(lo, 0, None, None).unwrap();
        assert!(sess.remote_addr.is_none());
        assert!(!sess.remote_from_sdp);
        sess.set_jitter_frames(1, 4);
        sess.set_audio_hook(Some(hook.clone()));

        // DTMF packet arrives first: latches remote_addr via symmetric RTP, keeps codec AmrWb.
        let dtmf_pkt = RtpPacket {
            marker: false,
            payload_type: PT_DTMF,
            seq: 1,
            timestamp: 160,
            ssrc: 0x5555,
            payload: build_dtmf_event(1, true, 10, 160).to_vec(),
        };
        peer.send_to(&dtmf_pkt.encode(), SocketAddr::new(lo, bound_port)).unwrap();
        let evs = sess.poll_rx();
        assert_eq!(evs.len(), 1);
        assert_eq!(sess.remote_addr, Some(peer_addr));
        assert!(!sess.remote_from_sdp);
        assert_eq!(sess.codec, ImsCodec::AmrWb);

        // Next, octet-aligned AMR-NB speech (>= 10 B) arrives on PT 97 -> infers AMR and flips octet_aligned.
        let mut nb_storage = vec![0x3cu8]; // FT=7 (244 bits -> 31 bytes), Q=1
        nb_storage.extend((0..31).map(|i| (i * 7) as u8));
        nb_storage[31] &= 0xf0;
        let oa_payload = pack_rfc4867(false, true, 15, &nb_storage).unwrap();
        assert!(oa_payload.len() >= 10);
        let amr_pkt =
            RtpPacket { marker: true, payload_type: PT_AMR, seq: 2, timestamp: 320, ssrc: 0x5555, payload: oa_payload };
        peer.send_to(&amr_pkt.encode(), SocketAddr::new(lo, bound_port)).unwrap();
        let _ = sess.poll_rx();
        assert_eq!(sess.codec, ImsCodec::Amr);
        assert_eq!(sess.payload_type, PT_AMR);
        assert!(sess.step_rx_playout());
        assert!(sess.amr_octet_aligned, "should auto-flip amr_octet_aligned when !remote_from_sdp");
        assert_eq!(hook.rx_codec_frames.lock().unwrap().as_slice(), &[nb_storage]);

        // Once remote_from_sdp is true, poll_rx must not override negotiated SDP codec.
        sess.remote_from_sdp = true;
        let pcmu_pkt = RtpPacket {
            marker: false,
            payload_type: PT_PCMU,
            seq: 3,
            timestamp: 480,
            ssrc: 0x5555,
            payload: vec![0xFF; 160],
        };
        peer.send_to(&pcmu_pkt.encode(), SocketAddr::new(lo, bound_port)).unwrap();
        let _ = sess.poll_rx();
        assert_eq!(sess.codec, ImsCodec::Amr);
    }

    #[test]
    fn amr_silence_payload_respects_octet_alignment_mode() {
        assert_eq!(AMR_SILENCE_NO_DATA, [0xF0, 0x78]);
        assert_eq!(AMR_SILENCE_NO_DATA_BE, [0xF7, 0x80]);

        assert_eq!(silence_payload_for(ImsCodec::AmrWb, false), vec![0xF7, 0x80]);
        assert_eq!(silence_payload_for(ImsCodec::AmrWb, true), vec![0xF0, 0x78]);
        assert_eq!(silence_payload_for(ImsCodec::Amr, false), vec![0xF7, 0x80]);
        assert_eq!(silence_payload_for(ImsCodec::Amr, true), vec![0xF0, 0x78]);
        assert_eq!(silence_payload_for(ImsCodec::Pcmu, false), vec![0xFFu8; 160]);

        assert_eq!(unpack_rfc4867_strict(true, false, &AMR_SILENCE_NO_DATA_BE), Some(Vec::new()));
        assert_eq!(unpack_rfc4867_strict(true, true, &AMR_SILENCE_NO_DATA), Some(Vec::new()));

        let mut be_sess = RtpMediaSession::new(ImsCodec::AmrWb, PT_AMR_WB, PT_DTMF, 0x6666, true);
        be_sess.amr_octet_aligned = false;
        let be_pkt = RtpPacket::decode(&be_sess.step_tx_frame()).unwrap();
        assert_eq!(be_pkt.payload, vec![0xF7, 0x80]);

        let mut oa_sess = RtpMediaSession::new(ImsCodec::AmrWb, PT_AMR_WB, PT_DTMF, 0x7777, true);
        oa_sess.amr_octet_aligned = true;
        let oa_pkt = RtpPacket::decode(&oa_sess.step_tx_frame()).unwrap();
        assert_eq!(oa_pkt.payload, vec![0xF0, 0x78]);
    }

    #[test]
    fn early_media_sendonly_suppresses_tx_mic_until_cleared() {
        let hook = Arc::new(SpyHook::new());
        let mut storage = vec![0x04u8];
        storage.extend((0..17).map(|i| (i * 5) as u8));
        storage[17] &= 0xf0;
        *hook.tx_codec_frame.lock().unwrap() = Some(storage.clone());

        let mut sess = RtpMediaSession::new(ImsCodec::AmrWb, PT_AMR_WB, PT_DTMF, 0x8888, false);
        sess.amr_octet_aligned = false;
        sess.early_media_sendonly = true;
        sess.set_audio_hook(Some(hook.clone()));

        let suppressed = RtpPacket::decode(&sess.step_tx_frame()).unwrap();
        assert_eq!(suppressed.payload, AMR_SILENCE_NO_DATA_BE.to_vec());
        assert_eq!(hook.drain_calls.load(Ordering::Relaxed), 1);

        let suppressed2 = RtpPacket::decode(&sess.step_tx_frame()).unwrap();
        assert_eq!(suppressed2.payload, AMR_SILENCE_NO_DATA_BE.to_vec());
        assert_eq!(hook.drain_calls.load(Ordering::Relaxed), 2);

        sess.early_media_sendonly = false;
        let active = RtpPacket::decode(&sess.step_tx_frame()).unwrap();
        assert_ne!(active.payload, AMR_SILENCE_NO_DATA_BE.to_vec());
        assert_eq!(hook.drain_calls.load(Ordering::Relaxed), 2);
    }
}
