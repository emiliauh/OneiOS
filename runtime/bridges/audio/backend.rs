// SPDX-License-Identifier: MIT
//! Audio backends for the virtio-snd device (C: audio/backend.c): the AAudio helper process and a null one.
//!
//! Why a helper: AAudio is a shared library (libaaudio.so) and xnuhost is a static binary. The helper (bin/oneios-audio,
//! audio/aaudio_helper.rs) is a small dynamic executable that plays what it is sent through One UI's audioserver,
//! which keeps running in a session, and sends back what the microphone records.

use super::proto::{
    samples, AuHeader, AU_HEADER, AU_LATENCY, AU_MAX_FRAMES, AU_PCM, AU_PROBE, AU_START, AU_STATE, AU_STOP, AU_TOLD,
    AU_VOICE_ROUTE, AU_VOICE_RX_CODEC, AU_VOICE_START, AU_VOICE_STOP,
};
use crate::proto::Wire;
use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};
use xh_core::sys::{errno, strerror};

/// How long a START or STOP waits for room in a full helper socket (send_control) before it is logged as lost.
const CONTROL_WAIT_MS: u64 = 50;

fn control_name(h: &AuHeader) -> String {
    let what = match h.kind {
        AU_START => "START",
        AU_STOP => "STOP",
        AU_PROBE => "PROBE",
        AU_VOICE_START => "VOICE_START",
        AU_VOICE_STOP => "VOICE_STOP",
        AU_VOICE_ROUTE => "VOICE_ROUTE",
        _ => "control packet",
    };
    format!("{what} of the {}", if h.output != 0 { "speaker" } else { "microphone" })
}

/// PCM sink and source for the guest's virtio-snd card: 48 kHz S16LE, stereo out, mono in. Errors are positive errnos.
pub trait AudioBackend: Send + Sync {
    fn start(&self, output: bool, rate: u32, channels: u32) -> Result<(), i32>;
    fn stop(&self, output: bool) -> Result<(), i32>;
    /// Output: queues `pcm` (interleaved stereo); returns the frames taken.
    fn write(&self, pcm: &[i16]) -> usize;
    /// Input: fills `pcm` (mono) up to its length; returns the frames given, 0 none yet, or -errno (-EPIPE: the
    /// helper is gone).
    fn read(&self, pcm: &mut [i16]) -> i32;
    /// The speaker latency, measured before the guest boots (AU_PROBE: the stream is opened in silence and lingers):
    /// frames at 48 kHz from a guest period's arrival to the speaker. Err(ENOTSUP): not the helper; Err(ETIMEDOUT): no
    /// answer in `timeout_ms`. Blocks the caller up to `timeout_ms`.
    fn probe_latency(&self, _timeout_ms: u32) -> Result<u32, i32> {
        Err(libc::ENOTSUP)
    }
    /// Tells the helper the output latency the guest publishes (frames), for its end-to-end line. No-op otherwise.
    fn told(&self, _frames: u32) {}
}

// ---- null ---------------------------------------------------------------------------------------
/// A backend that drops output and gives silence (no helper, tests).
#[derive(Debug, Default)]
pub struct NullAudio;

impl AudioBackend for NullAudio {
    fn start(&self, _output: bool, _rate: u32, _channels: u32) -> Result<(), i32> {
        Ok(())
    }
    fn stop(&self, _output: bool) -> Result<(), i32> {
        Ok(())
    }
    fn write(&self, pcm: &[i16]) -> usize {
        pcm.len() / 2
    }
    fn read(&self, pcm: &mut [i16]) -> i32 {
        // silence in real time
        std::thread::sleep(Duration::from_micros(pcm.len() as u64 * 1_000_000 / 48000));
        pcm.fill(0);
        pcm.len() as i32
    }
}

// ---- the helper ---------------------------------------------------------------------------------
/// The AAudio helper process, fed over a socket pair.
#[derive(Debug)]
pub struct AudioHelper {
    fd: OwnedFd,
    pid: libc::pid_t,
}

/// Maximum packet size received from the helper (header + mono capture period).
const RECV_BUF: usize = AU_HEADER + AU_MAX_FRAMES as usize * 2;

impl AudioHelper {
    /// Starts the helper at `path` (`path 3`, its end of the pair as descriptor 3). None: the reason is logged.
    pub fn spawn(path: &str) -> Option<AudioHelper> {
        Self::spawn_with_mode(path, None, "audio")
    }

    /// Starts the helper in voice-call mode (`path --voice 3`). None: the reason is logged.
    pub fn spawn_voice(path: &str) -> Option<AudioHelper> {
        Self::spawn_with_mode(path, Some(c"--voice"), "voice-audio")
    }

    fn spawn_with_mode(path: &str, mode_arg: Option<&CStr>, tag: &str) -> Option<AudioHelper> {
        let (mine, theirs) = match xh_core::fd::socket_pair(libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC) {
            Ok(pair) => pair,
            Err(e) => {
                crate::br_error!("{tag}: off: socketpair: {}", xh_core::sys::error_text(&e));
                return None;
            }
        };
        let rc = match spawn_with_fd3_args(path, mode_arg, &theirs) {
            Ok(pid) => {
                drop(theirs);
                crate::br_info!("{tag}: on: helper {path} (pid {pid})");
                return Some(AudioHelper { fd: mine, pid });
            }
            Err(rc) => rc,
        };
        crate::br_error!("{tag}: off: {path}: {}", strerror(rc));
        None
    }

    /// A helper whose other end is `fd` (tests: a fake helper on the other end of a socket pair).
    #[cfg(test)]
    pub(crate) fn from_fd(fd: OwnedFd) -> AudioHelper {
        AudioHelper { fd, pid: 0 }
    }

    /// Creates an unbound `AudioHelper` around an existing SEQPACKET socket end (used by cross-crate unit tests).
    pub fn from_raw_fd_for_test(fd: OwnedFd) -> AudioHelper {
        AudioHelper { fd, pid: 0 }
    }

    /// The helper's process id.
    pub fn pid(&self) -> libc::pid_t {
        self.pid
    }

    fn send_bytes(&self, header: AuHeader, body: &[u8]) -> Result<(), i32> {
        let hdr = header.to_bytes();
        let iov = [std::io::IoSlice::new(&hdr), std::io::IoSlice::new(body)];
        let iov_len = if body.is_empty() { 1 } else { 2 };
        // SAFETY: `msghdr` is plain data; `iov` and its referenced buffers live across `sendmsg`.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = iov.as_ptr() as *mut libc::iovec;
        msg.msg_iovlen = iov_len as _;
        // Never block a vCPU on a helper that is behind: a full socket drops the period.
        // SAFETY: `self.fd` is an open socket and `msg` points at valid buffers.
        let n = unsafe { libc::sendmsg(self.fd.as_raw_fd(), &msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
        if n < 0 {
            Err(errno())
        } else {
            Ok(())
        }
    }

    fn send(&self, header: AuHeader, pcm: &[i16]) -> Result<(), i32> {
        let max_samples = AU_MAX_FRAMES as usize * 2;
        let samples_len = pcm.len().min(max_samples);
        let body_len = samples_len * 2;
        #[cfg(target_endian = "little")]
        {
            // SAFETY: `pcm[..samples_len]` is a live slice of little-endian `i16` samples.
            let body = unsafe { std::slice::from_raw_parts(pcm.as_ptr().cast::<u8>(), body_len) };
            self.send_bytes(header, body)
        }
        #[cfg(not(target_endian = "little"))]
        {
            let mut buf = [0u8; AU_MAX_FRAMES as usize * 4];
            for (dst, s) in buf[..body_len].chunks_exact_mut(2).zip(pcm.iter()) {
                dst.copy_from_slice(&s.to_le_bytes());
            }
            self.send_bytes(header, &buf[..body_len])
        }
    }

    /// A control packet (START, STOP, VOICE_*): never dropped silently (fix-mic-open-thread, 2026-12-06).
    fn send_control(&self, header: AuHeader) -> Result<(), i32> {
        self.send_control_bytes(header, &[])
    }

    fn send_control_bytes(&self, header: AuHeader, body: &[u8]) -> Result<(), i32> {
        let deadline = Instant::now() + Duration::from_millis(CONTROL_WAIT_MS);
        loop {
            match self.send_bytes(header, body) {
                Err(libc::EAGAIN) => {}
                Err(e) => {
                    crate::br_error!("audio: helper: {} lost: {}", control_name(&header), strerror(e));
                    return Err(e);
                }
                ok => return ok,
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                crate::br_error!(
                    "audio: helper: {} lost: its socket stayed full {CONTROL_WAIT_MS} ms (the helper is not reading)",
                    control_name(&header)
                );
                return Err(libc::EAGAIN);
            }
            let mut p = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
            // SAFETY: one valid pollfd.
            unsafe { libc::poll(&mut p, 1, left.as_micros().div_ceil(1000) as i32) };
        }
    }

    /// Starts two-way voice audio (`oneios-audio --voice`) with sample rate, codec (`AU_VOICE_CODEC_*`), and route.
    pub fn voice_start(&self, rate: u32, codec: u8, route: u32) -> Result<(), i32> {
        let hdr = AuHeader { kind: AU_VOICE_START, output: 1, channels: 1, reserved: codec, value: rate };
        self.send_control_bytes(hdr, &route.to_le_bytes())
    }

    /// Stops active two-way voice audio streams inside the voice helper.
    pub fn voice_stop(&self) -> Result<(), i32> {
        self.send_control(AuHeader { kind: AU_VOICE_STOP, output: 1, ..Default::default() })
    }

    /// Switches the voice helper output route (`AU_VOICE_ROUTE_*`).
    pub fn voice_route(&self, route: u32) -> Result<(), i32> {
        self.send_control(AuHeader { kind: AU_VOICE_ROUTE, output: 1, value: route, ..Default::default() })
    }

    /// Sends one decoded 20 ms mono PCM frame (`pcm_mono`) to the voice helper speaker.
    pub fn send_voice_pcm(&self, pcm_mono: &[i16]) -> Result<(), i32> {
        let frames = pcm_mono.len().min(AU_MAX_FRAMES as usize);
        let hdr = AuHeader { kind: AU_PCM, output: 1, channels: 1, value: frames as u32, ..Default::default() };
        self.send(hdr, &pcm_mono[..frames])
    }

    /// Sends one encoded AMR-WB / AMR-NB IF1 frame (`[ToC | speech]`) to the voice helper speaker for NDK decode.
    pub fn send_voice_codec(&self, codec: u8, frame: &[u8]) -> Result<(), i32> {
        let hdr =
            AuHeader { kind: AU_VOICE_RX_CODEC, output: 1, channels: 1, reserved: codec, value: frame.len() as u32 };
        self.send_bytes(hdr, frame)
    }

    /// Non-blocking receive of one packet from the helper (`Ok(Some((header, body_len)))`).
    pub fn recv_packet(&self, buf: &mut [u8]) -> Result<Option<(AuHeader, usize)>, i32> {
        if buf.len() < AU_HEADER {
            return Err(libc::EINVAL);
        }
        // SAFETY: `buf` is a live writable slice of `buf.len()` bytes.
        let got = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        if got == 0 {
            return Err(libc::EPIPE);
        }
        if got < AU_HEADER as isize {
            return Ok(None);
        }
        let header = AuHeader::read_from(buf);
        Ok(Some((header, got as usize - AU_HEADER)))
    }

    /// Polls `POLLIN` on the helper socket up to `timeout_ms`.
    pub fn wait_rx(&self, timeout_ms: i32) -> bool {
        self.wait(timeout_ms)
    }

    /// One packet without waiting into `buf`: `Ok(Some((header, body_len)))` (body in
    /// `buf[AU_HEADER..AU_HEADER + body_len]`), `Ok(None)` when there is none, `Err(EPIPE)` when the helper closed.
    fn recv(&self, buf: &mut [u8; RECV_BUF]) -> Result<Option<(AuHeader, usize)>, i32> {
        self.recv_packet(buf)
    }

    fn wait(&self, timeout_ms: i32) -> bool {
        let mut p = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd.
        unsafe { libc::poll(&mut p, 1, timeout_ms) > 0 }
    }

    fn state_line(h: &AuHeader) {
        crate::br_error!(
            "audio: helper: {} stream: {}",
            if h.output != 0 { "speaker" } else { "microphone" },
            strerror(h.value as i32)
        );
    }
}

/// posix_spawn of `path [mode_arg] 3` with `fd` as the child's descriptor 3 and this process's environment.
fn spawn_with_fd3_args(path: &str, mode_arg: Option<&CStr>, fd: &OwnedFd) -> Result<libc::pid_t, i32> {
    // Declared here: libc has no posix_spawn for Android (bionic has it since API 28). posix_spawn_file_actions_t is a
    // pointer in bionic and 80 bytes in glibc: 128 bytes, aligned, hold either.
    #[repr(C, align(8))]
    struct FileActions([u8; 128]);
    // posix_spawnattr_t is a pointer in bionic and 336 bytes in glibc: 384 bytes, aligned, hold either.
    #[repr(C, align(8))]
    struct SpawnAttr([u8; 384]);
    const POSIX_SPAWN_SETSIGDEF: libc::c_short = 0x04;
    const POSIX_SPAWN_SETSIGMASK: libc::c_short = 0x08;
    extern "C" {
        static environ: *const *mut libc::c_char;
        fn posix_spawn_file_actions_init(a: *mut FileActions) -> i32;
        fn posix_spawn_file_actions_adddup2(a: *mut FileActions, fd: i32, to: i32) -> i32;
        fn posix_spawn_file_actions_destroy(a: *mut FileActions) -> i32;
        fn posix_spawnattr_init(attr: *mut SpawnAttr) -> i32;
        fn posix_spawnattr_setflags(attr: *mut SpawnAttr, flags: libc::c_short) -> i32;
        fn posix_spawnattr_setsigmask(attr: *mut SpawnAttr, sigmask: *const libc::sigset_t) -> i32;
        fn posix_spawnattr_setsigdefault(attr: *mut SpawnAttr, sigdefault: *const libc::sigset_t) -> i32;
        fn posix_spawnattr_destroy(attr: *mut SpawnAttr) -> i32;
        fn posix_spawn(
            pid: *mut libc::pid_t,
            path: *const libc::c_char,
            actions: *const FileActions,
            attr: *const SpawnAttr,
            argv: *const *mut libc::c_char,
            envp: *const *mut libc::c_char,
        ) -> i32;
    }
    let cpath = CString::new(path).map_err(|_| libc::EINVAL)?;
    let three = c"3";
    let mut argv = [std::ptr::null_mut(); 4];
    argv[0] = cpath.as_ptr().cast_mut();
    if let Some(arg) = mode_arg {
        argv[1] = arg.as_ptr().cast_mut();
        argv[2] = three.as_ptr().cast_mut();
    } else {
        argv[1] = three.as_ptr().cast_mut();
    }
    let mut pid = 0;
    // Zeroed file-actions and spawn-attr objects for POSIX init routines to populate.
    let mut actions = FileActions([0; 128]);
    let mut attr = SpawnAttr([0; 384]);
    // SAFETY: `actions` and `attr` stay on the stack across init, setup, `posix_spawn`, and destroy; `argv` is
    // NULL-terminated over live CStrings; `environ` is the process environment; `empty_mask` clears inherited blocked
    // signals and `def_sigs` restores `SIG_DFL` for termination signals.
    let rc = unsafe {
        let mut empty_mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut empty_mask);
        let mut def_sigs: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut def_sigs);
        for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT] {
            libc::sigaddset(&mut def_sigs, sig);
        }
        posix_spawn_file_actions_init(&mut actions);
        posix_spawn_file_actions_adddup2(&mut actions, fd.as_raw_fd(), 3); // the helper's end is its fd 3
        let mut rc = posix_spawnattr_init(&mut attr);
        if rc == 0 {
            rc = posix_spawnattr_setflags(&mut attr, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
        }
        if rc == 0 {
            rc = posix_spawnattr_setsigmask(&mut attr, &empty_mask);
        }
        if rc == 0 {
            rc = posix_spawnattr_setsigdefault(&mut attr, &def_sigs);
        }
        if rc == 0 {
            rc = posix_spawn(&mut pid, cpath.as_ptr(), &actions, &attr, argv.as_ptr(), environ);
        }
        posix_spawnattr_destroy(&mut attr);
        posix_spawn_file_actions_destroy(&mut actions);
        rc
    };
    if rc != 0 {
        Err(rc)
    } else {
        Ok(pid)
    }
}

impl AudioBackend for AudioHelper {
    fn start(&self, output: bool, rate: u32, channels: u32) -> Result<(), i32> {
        if !output {
            // What the last recording left in the socket is old: drop it (still surface any error state).
            let mut buf = [0u8; RECV_BUF];
            while let Ok(Some((hdr, _))) = self.recv(&mut buf) {
                if hdr.kind == AU_STATE && hdr.value != 0 {
                    AudioHelper::state_line(&hdr);
                }
            }
        }
        let header = AuHeader {
            kind: AU_START,
            output: output.into(),
            channels: channels as u8,
            value: rate,
            ..Default::default()
        };
        self.send_control(header)
    }

    fn stop(&self, output: bool) -> Result<(), i32> {
        self.send_control(AuHeader { kind: AU_STOP, output: output.into(), ..Default::default() })
    }

    fn write(&self, pcm: &[i16]) -> usize {
        let frames = (pcm.len() / 2).min(AU_MAX_FRAMES as usize);
        let header = AuHeader { kind: AU_PCM, output: 1, channels: 2, value: frames as u32, ..Default::default() };
        if self.send(header, &pcm[..frames * 2]).is_ok() {
            frames
        } else {
            0
        }
    }

    fn read(&self, pcm: &mut [i16]) -> i32 {
        let mut buf = [0u8; RECV_BUF];
        loop {
            if !self.wait(100) {
                return 0;
            }
            let (header, body_len) = match self.recv(&mut buf) {
                Ok(Some(p)) => p,
                Ok(None) => return 0,
                Err(e) => return -e,
            };
            if header.kind == AU_STATE {
                if header.value != 0 {
                    AudioHelper::state_line(&header);
                }
                continue;
            }
            if header.kind != AU_PCM || header.output != 0 {
                continue;
            }
            let body = &buf[AU_HEADER..AU_HEADER + body_len];
            let have = (body.len() / 2).min(header.value as usize).min(pcm.len());
            for (out, s) in pcm.iter_mut().zip(samples(body)).take(have) {
                *out = s;
            }
            return have as i32;
        }
    }

    fn probe_latency(&self, timeout_ms: u32) -> Result<u32, i32> {
        self.send_control(AuHeader { kind: AU_PROBE, output: 1, ..Default::default() })?;
        let t0 = Instant::now();
        let mut buf = [0u8; RECV_BUF];
        loop {
            let spent = t0.elapsed().as_millis() as u64;
            if spent >= u64::from(timeout_ms) {
                return Err(libc::ETIMEDOUT);
            }
            if !self.wait((u64::from(timeout_ms) - spent) as i32) {
                continue;
            }
            let Some((header, _)) = self.recv(&mut buf)? else { continue };
            if header.kind == AU_STATE && header.value != 0 {
                AudioHelper::state_line(&header);
            }
            if header.kind == AU_LATENCY {
                return if header.value != 0 { Ok(header.value) } else { Err(libc::EIO) };
            }
        }
    }

    fn told(&self, frames: u32) {
        let _ = self.send(AuHeader { kind: AU_TOLD, output: 1, value: frames, ..Default::default() }, &[]);
    }
}
// Dropping the helper closes its socket: the helper exits when its socket closes.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_send_and_recv_roundtrip() {
        let (a, b) = xh_core::fd::socket_pair(libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC).unwrap();
        let tx = AudioHelper { fd: a, pid: 0 };
        let rx = AudioHelper { fd: b, pid: 0 };
        let pcm: [i16; 8] = [-32768, -1, 0, 1, 256, 12345, -12345, 32767];
        let hdr = AuHeader { kind: AU_PCM, output: 0, channels: 1, value: pcm.len() as u32, ..Default::default() };
        tx.send(hdr, &pcm).unwrap();
        let mut out = [0i16; 8];
        assert_eq!(rx.read(&mut out), 8);
        assert_eq!(out, pcm);
        // Header-only control packet (empty PCM slice).
        let stop = AuHeader { kind: AU_STOP, output: 1, ..Default::default() };
        tx.send(stop, &[]).unwrap();
        let mut buf = [0u8; RECV_BUF];
        let (got, body_len) = rx.recv(&mut buf).unwrap().unwrap();
        assert_eq!((got.kind, got.output, body_len), (AU_STOP, 1, 0));
    }

    /// fix-mic-open-thread (2026-12-06): a STOP into a full socket waits for the helper to read (Boot 15b lost it to
    /// MSG_DONTWAIT, and the microphone ran on for 4500 s); with nobody reading it fails after CONTROL_WAIT_MS, logged.
    #[test]
    fn control_packets_wait_for_room_in_a_full_socket() {
        let (a, b) = xh_core::fd::socket_pair(libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC).unwrap();
        let tx = AudioHelper { fd: a, pid: 0 };
        let rx = AudioHelper { fd: b, pid: 0 };
        let pcm = [0i16; AU_MAX_FRAMES as usize * 2];
        let mut periods = 0;
        while tx.write(&pcm) != 0 {
            periods += 1;
        }
        assert!(periods > 0);
        let t0 = Instant::now();
        assert_eq!(tx.stop(false), Err(libc::EAGAIN), "nobody reads: lost after the wait, not at once");
        assert!(t0.elapsed() >= Duration::from_millis(CONTROL_WAIT_MS));
        // The helper reads again 10 ms after the STOP goes out: the STOP gets through.
        let reader = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            let mut buf = [0u8; RECV_BUF];
            let mut kinds = Vec::new();
            while rx.wait(200) {
                match rx.recv(&mut buf) {
                    Ok(Some((h, _))) => kinds.push((h.kind, h.output)),
                    _ => break,
                }
            }
            kinds
        });
        assert_eq!(tx.stop(false), Ok(()));
        drop(tx);
        let kinds = reader.join().unwrap();
        assert_eq!(kinds.last(), Some(&(AU_STOP, 0)));
    }

    #[test]
    fn voice_control_and_codec_packets_roundtrip() {
        use super::super::proto::{AU_VOICE_CODEC_AMR_WB, AU_VOICE_ROUTE_SPEAKER};
        let (a, b) = xh_core::fd::socket_pair(libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC).unwrap();
        let host = AudioHelper::from_fd(a);
        let helper = AudioHelper::from_fd(b);
        host.voice_start(16000, AU_VOICE_CODEC_AMR_WB, AU_VOICE_ROUTE_SPEAKER).unwrap();
        host.voice_route(AU_VOICE_ROUTE_SPEAKER).unwrap();
        host.send_voice_codec(AU_VOICE_CODEC_AMR_WB, &[0x44, 0x11, 0x22]).unwrap();
        host.send_voice_pcm(&[100, -100, 200]).unwrap();
        host.voice_stop().unwrap();

        let mut buf = [0u8; RECV_BUF];
        let (h0, l0) = helper.recv_packet(&mut buf).unwrap().unwrap();
        assert_eq!((h0.kind, h0.reserved, h0.value, l0), (AU_VOICE_START, AU_VOICE_CODEC_AMR_WB, 16000, 4));
        assert_eq!(u32::from_le_bytes(buf[AU_HEADER..AU_HEADER + 4].try_into().unwrap()), AU_VOICE_ROUTE_SPEAKER);

        let (h1, l1) = helper.recv_packet(&mut buf).unwrap().unwrap();
        assert_eq!((h1.kind, h1.value, l1), (AU_VOICE_ROUTE, AU_VOICE_ROUTE_SPEAKER, 0));

        let (h2, l2) = helper.recv_packet(&mut buf).unwrap().unwrap();
        assert_eq!((h2.kind, h2.reserved, h2.value, l2), (AU_VOICE_RX_CODEC, AU_VOICE_CODEC_AMR_WB, 3, 3));
        assert_eq!(&buf[AU_HEADER..AU_HEADER + 3], &[0x44, 0x11, 0x22]);

        let (h3, l3) = helper.recv_packet(&mut buf).unwrap().unwrap();
        assert_eq!((h3.kind, h3.channels, h3.value, l3), (AU_PCM, 1, 3, 6));

        let (h4, l4) = helper.recv_packet(&mut buf).unwrap().unwrap();
        assert_eq!((h4.kind, l4), (AU_VOICE_STOP, 0));
    }
}
