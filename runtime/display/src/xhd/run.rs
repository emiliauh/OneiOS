// SPDX-License-Identifier: MIT
//! The helper's run loop, portable (jni.rs gives it the layer's window; the host tests a stand-in layer): frames from
//! xnuhost's socket into the layer until the socket closes or a signal asks to stop.
//!
//! Two threads since 2026-11-24 (fix/frame-path). **The reader** (a thread of its own) takes xnuhost's messages, reads
//! each direct frame from guest RAM into the snapshot in one pass, and answers `done` at once; xnuhost then answers the
//! guest's flush, and the guest's display driver posts its next frame only after that answer
//! (DroidVMVirtioGpuDisplay.cpp, land()). **The poster** (the caller's thread, the one the Java half runs nRun on)
//! waits for a change, locks a buffer of the layer (ANativeWindow_lock: to the panel's vsync when the queue is full),
//! fills from the snapshot what that buffer lacks and posts it. Until then both were one loop: a frame that came while
//! the loop waited for a buffer or filled one was read only after the post, so the answer started late ("from 5.5 ms
//! after xnuhost sent the frame", buffer wait mean 3.6 ms; the phone's helper line of 2026-11-23 19:06), and the guest's
//! next frame waited for the panel's vsync on top of the read. Now the read starts when the frame comes, and the poster
//! posts the newest picture the snapshot holds: frames that come while it waits for a buffer are one post.
//!
//! The snapshot is under one lock: the reader holds it while it reads a frame into it, the poster while it fills a
//! buffer from it, so a post is always one whole frame as read (never half of the next). The reader waits for a fill at
//! most (about 1 ms on the phone), never for a buffer.
use super::{
    Buffers, Direct, Frame, Rect, Snapshot, ZeroCopyFrame, BUFFER_BGRA_8888, BUFFER_RGBA_FP16, BUFFER_RGBX_8888,
    DATASPACE_SCRGB, DATASPACE_SCRGB_LINEAR, DATASPACE_SRGB, DONE_FAILED, DONE_UNCHANGED, FORMAT_BGRX,
    OPTION_SERIAL_POST, OPTION_ZERO_COPY,
};
use crate::sys::{self, Errno};
use std::collections::VecDeque;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

/// Thread-safe async slot-release queue (`Send + Sync`) shared between `Present::Flights` completions and `read_loop`.
#[derive(Default)]
pub struct ReleaseQueue {
    wake_fd: Mutex<Option<RawFd>>,
    slots: Mutex<Vec<(usize, Option<OwnedFd>)>>,
}

impl ReleaseQueue {
    pub fn new(wake_fd: Option<RawFd>) -> Arc<Self> {
        Arc::new(Self { wake_fd: Mutex::new(wake_fd), slots: Mutex::new(Vec::new()) })
    }

    pub fn push(&self, slot: usize, fence: Option<OwnedFd>) {
        self.slots.lock().unwrap_or_else(|e| e.into_inner()).push((slot, fence));
        let wake = *self.wake_fd.lock().unwrap_or_else(|e| e.into_inner());
        wake_rel_pipe(wake.unwrap_or(-1));
    }

    pub fn take(&self) -> Vec<(usize, Option<OwnedFd>)> {
        std::mem::take(&mut *self.slots.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn clear_wake(&self) {
        *self.wake_fd.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// A locked buffer of the layer: `stride` pixels a row, `format` the buffer's (AHARDWAREBUFFER_FORMAT_*). `key` tells
/// the buffers apart for xhd::buffers (the window's: the address it is mapped at; the write-only ones: their slot).
pub struct Locked {
    pub width: i32,
    pub height: i32,
    pub stride: i32,
    pub format: i32,
    pub bits: *mut u8,
    pub key: usize,
}

/// What the run loop needs of the layer (jni.rs: the NDK's ANativeWindow on the layer's Surface). Only the poster's
/// thread (the caller's) uses it.
pub trait Layer {
    fn set_geometry(&self, width: u32, height: u32, format: i32);
    /// 0, or the NDK's error.
    fn set_dataspace(&self, dataspace: i32) -> i32;
    fn dataspace(&self) -> i32;
    /// Locks a buffer whole (the rectangle asked for: all of it). The error is the NDK's (negative) number.
    fn lock(&self, width: u32, height: u32) -> Result<Locked, i32>;
    /// Posts the locked buffer; `changed`: what this post changes against the last one (its damage).
    fn unlock_and_post(&self, changed: &Rect);
    /// xnuhost's options (OPTION_*), before the first lock (xhd::present chooses its path by them). The window: nothing.
    fn choose(&self, _options: u32) {}
    /// Zero-copy panel pool dma-buf fds allocated at `choose`, ready to send in `XHDB` (`display-zero-copy=1`).
    fn take_pool(&self) -> Option<super::PoolBuffers> {
        None
    }
    /// Step 3 zero-copy: post `XHDB` pool `slot` directly with optional acquire fence and damage.
    fn post_zero_copy(&self, _slot: usize, _acquire: Option<OwnedFd>, _damage: &Rect) -> Result<(), i32> {
        Err(-libc::ENOTSUP)
    }
    /// Register a `ReleaseQueue` signaled when Step 3 releases `XHDB` pool slots.
    fn set_release_queue(&self, _queue: Option<Arc<ReleaseQueue>>) {}
}

/// How the run loop ended (nRun's answer to the Java half).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Closed = 0,
    Stopped = 1,
    LockFailed = -2,
    PollFailed = -3,
}

/// printf's %#x: 0 is "0", anything else 0x and its hex digits.
pub fn alt_hex(v: u32) -> String {
    if v == 0 {
        "0".into()
    } else {
        format!("{v:#x}")
    }
}

pub fn format_name(format: i32) -> &'static str {
    match format {
        BUFFER_BGRA_8888 => "BGRA_8888",
        BUFFER_RGBX_8888 => "RGBX_8888",
        BUFFER_RGBA_FP16 => "RGBA_FP16",
        _ => "other",
    }
}

/// Tags the layer's buffers with the dataspace: what the numbers in them mean, so that surfaceflinger turns them into
/// the panel's colours (One UI's colour mode decides how; nothing of it is changed here). Logs what the layer has.
pub fn set_dataspace(layer: &dyn Layer, dataspace: i32) {
    let error = layer.set_dataspace(dataspace);
    let now = layer.dataspace();
    if error != 0 {
        eprintln!(
            "oneios-display: the dataspace {} ({}) was refused ({error}); the buffers say {} ({})",
            super::dataspace_name(dataspace),
            alt_hex(dataspace as u32),
            super::dataspace_name(now),
            alt_hex(now as u32)
        );
    } else {
        eprintln!("oneios-display: buffers tagged {} (dataspace {})", super::dataspace_name(now), alt_hex(now as u32));
    }
}

/// The 10 s statistics, both threads'.
#[derive(Default)]
struct Stats {
    posted: u64,
    direct: u64,
    unchanged: u64,
    reads: u64,
    delays: u64,
    lock_us: i64,
    copy_us: i64,
    copy_max: i64,
    rows_changed: i64,
    rows_filled: i64,
    read_us: i64,
    read_max: i64,
    reported_bytes: u64,
    scanned_bytes: u64,
    snapshot_bytes: u64,
    equal_rows: u64,
    delay_us: i64,
    delay_max: i64,
    /// from a read's answer to the post that showed it (the buffer wait, the fill), per post
    shown_us: i64,
    shown_max: i64,
    coalesced_changed: u64,
    slow_reads: u64,
    since: i64,
    cpu: i64,
}

impl Stats {
    fn new(since: i64, cpu: i64) -> Stats {
        Stats { since, cpu, ..Stats::default() }
    }

    /// Reported when a frame comes and 10 s have passed since the last report: no timer, so nothing at all when idle.
    fn report(&mut self, frame_height: u32, buffers_seen: usize, forgotten: u64) {
        let now = sys::now_us();
        if now - self.since < 10_000_000 {
            return;
        }
        let cpu = sys::cpu_us();
        let seen = self.posted + self.unchanged;
        let mean = |sum: i64, n: u64| if n > 0 { sum as f64 / 1000.0 / n as f64 } else { 0.0 };
        let delay = if self.delays > 0 {
            format!(
                "from {:.1} ms after xnuhost sent the frame (mean; max {:.1} ms)",
                self.delay_us as f64 / 1000.0 / self.delays as f64,
                self.delay_max as f64 / 1000.0
            )
        } else {
            "the send times not known (an xnuhost before 2026-11-22)".to_string()
        };
        let share =
            |rows: i64, n: u64| if n > 0 { rows as f64 * 100.0 / (n as f64 * frame_height as f64) } else { 0.0 };
        eprintln!(
            "oneios-display: {:.0} s: {seen} frames from xnuhost, {} unchanged (nothing posted), {} posted ({} from guest \
             RAM, {:.0}% of the rows changed, {:.0}% filled); guest pages read in one pass for mean {:.1} ms, max {:.1} \
             ms, {delay}; buffer wait mean {:.1} ms; copy mean {:.1} ms, max {:.1} ms; posted mean {:.1} ms, max {:.1} \
             ms after the read's answer; {} buffers seen ({} forgotten); this process {:.0}% of a core; {} changed \
             frames coalesced, {} slow reads (>8ms)",
            (now - self.since) as f64 / 1e6,
            self.unchanged,
            self.posted,
            self.direct,
            share(self.rows_changed, self.reads),
            share(self.rows_filled, self.posted),
            mean(self.read_us, self.reads),
            self.read_max as f64 / 1000.0,
            mean(self.lock_us, self.posted),
            mean(self.copy_us, self.posted),
            self.copy_max as f64 / 1000.0,
            mean(self.shown_us, self.posted),
            self.shown_max as f64 / 1000.0,
            buffers_seen,
            forgotten,
            (cpu - self.cpu) as f64 * 100.0 / (now - self.since) as f64,
            self.coalesced_changed,
            self.slow_reads
        );
        if self.reads != 0 {
            eprintln!(
                "oneios-display: direct damage: {} reads, producer {} bytes, scanned {} bytes, \
                 snapshot copied {} bytes, {} equal rows skipped hashing",
                self.reads, self.reported_bytes, self.scanned_bytes, self.snapshot_bytes, self.equal_rows
            );
        }
        *self = Stats::new(now, cpu);
    }
}

/// What the reader and the poster share, under one lock.
struct Shared {
    /// The picture of 8-bit frames (18 MB at 1440x3120, and its tiles' hashes); None: the memfd is the picture.
    snapshot: Option<Snapshot>,
    /// In the snapshot (or the memfd), not in the layer yet: the poster's work.
    changed: Rect,
    /// When the oldest change in `changed` was answered (0: none), for the stats.
    changed_at: i64,
    /// Set by either thread: the other one ends too.
    end: Option<End>,
    /// Posts made (the reader's hold looks at it: only the first post waits for `ready`).
    frames: u64,
    stats: Stats,
    buffers_seen: usize,
    forgotten: u64,
    /// The hold for session/ready ended: its seconds and the flushes that came meanwhile (the first post says them).
    held: Option<(f64, u64)>,
    /// xnuhost's options as the reader has them (the poster gives them to the layer before its first lock).
    options: u32,
    /// Reader saw `Kind::Options` so the poster can run `layer.choose` + send `XHDB` immediately even during `hold`.
    options_seen: bool,
    /// Poster has run `layer.choose` and exported `XHDB` (if zero-copy).
    chosen: bool,
    /// Poster is currently probing `layer.choose` / `take_pool` / `send_buffers` for zero-copy setup.
    zc_probing: bool,
    /// Poster exported `XHDB` successfully and zero-copy `XHDZ` presentation is active.
    zc_active: bool,
    #[cfg(test)]
    zc_flushes_ignored: u64,
    /// Queued Step 3 `XHDZ` zero-copy frames paired with accumulated damage rectangles.
    zc_queue: VecDeque<(ZeroCopyFrame, Rect)>,
    /// Receipt/failure acks `(seq, flags)` queued by `post_loop` for `read_loop` to send on `display.sock`.
    zc_acks: VecDeque<(u64, u32)>,
    /// Slots dropped locally (before `Flights` tracked them) needing immediate `DONE_SLOT` release.
    zc_dropped: VecDeque<usize>,
    /// Non-blocking pipe write fd waking `read_loop` when `zc_acks` / `released` events arrive.
    wake_rel_raw: RawFd,
}

struct Pipe {
    shared: Mutex<Shared>,
    /// The poster waits on it for a change or the end.
    work: Condvar,
    /// The reader waits on it for a post (display-post=serial) or the end.
    posted: Condvar,
}

impl Pipe {
    fn new(snapshot: Option<Snapshot>, wake_rel_raw: RawFd) -> Pipe {
        Pipe {
            shared: Mutex::new(Shared {
                snapshot,
                changed: Rect::EMPTY,
                changed_at: 0,
                end: None,
                frames: 0,
                stats: Stats::new(sys::now_us(), sys::cpu_us()),
                buffers_seen: 0,
                forgotten: 0,
                held: None,
                options: 0,
                options_seen: false,
                chosen: false,
                zc_probing: false,
                zc_active: false,
                #[cfg(test)]
                zc_flushes_ignored: 0,
                zc_queue: VecDeque::new(),
                zc_acks: VecDeque::new(),
                zc_dropped: VecDeque::new(),
                wake_rel_raw,
            }),
            work: Condvar::new(),
            posted: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Posts frames until the socket closes (Closed) or a signal asks to stop (Stopped). The picture the layer is to show
/// is the helper's snapshot for 8-bit frames (xhd::snapshot): a direct frame (xnuhost's "frame") is read into it in one
/// pass as soon as it comes and answered, and xnuhost's own pixels (the memfd's flushes) are put over it. Unchanged,
/// the frame is answered at once and nothing is locked or posted, so surfaceflinger has nothing to compose and the
/// panel's refresh rate can drop by itself. Changed, the poster locks the layer's buffer whole and fills what that
/// buffer lacks from the snapshot (xhd::buffers: Surface's own copy-back loses changes once the queue has three buffers
/// or more). Half-float frames have no snapshot: the memfd is the picture, and a direct frame is refused (xnuhost then
/// copies the frames itself).
///
/// Pacing: the next buffer is only handed out when surfaceflinger has taken the last one, so the lock blocks to the
/// panel's vsync, and every frame that came meanwhile is one post.
///
/// `ready`: SESSION/ready (--session), or None (--socket): the first post waits for it (xhd::hold_first). Until the
/// first post the layer has no buffer and the OneOS boot screen under it shows. `signal`: the read end of the signal
/// pipe (a byte in it: stop); `stopping`: the signal handler's flag.
#[allow(clippy::too_many_arguments)]
pub fn run(
    fd: BorrowedFd<'_>,
    f: &Frame,
    direct: &mut Direct,
    layer: &dyn Layer,
    format: i32,
    dataspace: i32,
    ready: Option<PathBuf>,
    signal: Option<BorrowedFd<'_>>,
    stopping: &(dyn Fn() -> bool + Sync),
) -> End {
    let snapshot = if f.format == FORMAT_BGRX { Snapshot::new(f.width, f.height).ok() } else { None };
    if f.format == FORMAT_BGRX && snapshot.is_none() {
        eprintln!(
            "oneios-display: no memory for the snapshot: direct frames are refused (xnuhost copies them), the memfd is \
             posted"
        );
    }
    let (rel_read, rel_write) = match sys::pipe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("oneios-display: no release pipe for the reader ({e})");
            return End::PollFailed;
        }
    };
    let pipe = Pipe::new(snapshot, rel_write.as_raw_fd());
    run_with_pipe(fd, f, direct, layer, format, dataspace, ready, signal, stopping, &pipe, rel_read, rel_write)
}

#[allow(clippy::too_many_arguments)]
fn run_with_pipe(
    fd: BorrowedFd<'_>,
    f: &Frame,
    direct: &mut Direct,
    layer: &dyn Layer,
    format: i32,
    dataspace: i32,
    ready: Option<PathBuf>,
    signal: Option<BorrowedFd<'_>>,
    stopping: &(dyn Fn() -> bool + Sync),
    pipe: &Pipe,
    rel_read: OwnedFd,
    rel_write: OwnedFd,
) -> End {
    layer.set_geometry(f.width, f.height, format);
    set_dataspace(layer, dataspace);
    // The poster's way to wake the reader when it ends (the reader may sleep in poll for good).
    let (wake_read, wake_write) = match sys::pipe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("oneios-display: no pipe for the reader ({e})");
            return End::PollFailed;
        }
    };
    let rel_queue = ReleaseQueue::new(Some(rel_write.as_raw_fd()));
    layer.set_release_queue(Some(Arc::clone(&rel_queue)));
    let end = std::thread::scope(|scope| {
        let reader = std::thread::Builder::new().name("oneios-display-read".into()).spawn_scoped(scope, || {
            read_loop(
                fd,
                f,
                direct,
                &rel_queue,
                pipe,
                ready.as_ref(),
                signal,
                wake_read.as_fd(),
                rel_read.as_fd(),
                stopping,
            )
        });
        let Ok(reader) = reader else {
            eprintln!("oneios-display: the reader thread could not start");
            return End::PollFailed;
        };
        let end = post_loop(fd, f, layer, format, dataspace, pipe);
        if end == End::LockFailed {
            let mut s = pipe.lock();
            if s.end.is_none() {
                s.end = Some(end);
            }
            pipe.posted.notify_all();
            drop(s);
            let byte = 1u8;
            // SAFETY: one byte from a live buffer into the pipe's write end, which this scope owns.
            let _ = unsafe { libc::write(wake_write.as_raw_fd(), &byte as *const u8 as *const libc::c_void, 1) };
        }
        let read_end = reader.join().unwrap_or(End::PollFailed);
        if end == End::LockFailed {
            end
        } else {
            read_end
        }
    });
    rel_queue.clear_wake();
    layer.set_release_queue(None);
    drop((wake_read, wake_write, rel_read, rel_write));
    let frames = pipe.lock().frames;
    let what = match end {
        End::Closed => "the socket closed",
        End::Stopped => "asked to stop",
        _ => "error",
    };
    eprintln!("oneios-display: {what} after {frames} frames");
    end
}

fn drain_pipe(fd: BorrowedFd<'_>) {
    let mut buf = [0u8; 64];
    loop {
        // SAFETY: `fd` is a valid non-blocking pipe read end and `buf` is stack-allocated.
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
    }
}

fn wake_rel_pipe(raw: RawFd) {
    if raw >= 0 {
        let byte = 1u8;
        // SAFETY: single byte written to a live non-blocking pipe write end.
        let _ = unsafe { libc::write(raw, (&byte as *const u8).cast(), 1) };
    }
}

fn flush_zero_copy_done(fd: BorrowedFd<'_>, rel_queue: &ReleaseQueue, pipe: &Pipe) {
    let (acks, dropped) = {
        let mut s = pipe.lock();
        (std::mem::take(&mut s.zc_acks), std::mem::take(&mut s.zc_dropped))
    };
    for (seq, flags) in acks {
        let _ = super::send_done(fd, seq, flags);
    }
    for slot in dropped {
        let _ = super::send_done_slot(fd, 0, 0, slot as u32, None);
    }
    for (slot, fence) in rel_queue.take() {
        let _ = super::send_done_slot(fd, 0, 0, slot as u32, fence.as_ref().map(AsFd::as_fd));
    }
}

/// The direct frame is answered: done (flags), and no longer pending.
fn answer(fd: BorrowedFd<'_>, direct: &mut Direct, flags: u32) {
    if let Some(p) = direct.pending.take() {
        let _ = super::send_done(fd, p.seq, flags);
    }
}

/// The reader: xnuhost's messages, the snapshot, the answers. Its end is the run's unless the poster failed.
#[allow(clippy::too_many_arguments)]
fn read_loop(
    fd: BorrowedFd<'_>,
    f: &Frame,
    direct: &mut Direct,
    rel_queue: &ReleaseQueue,
    pipe: &Pipe,
    ready: Option<&PathBuf>,
    signal: Option<BorrowedFd<'_>>,
    wake: BorrowedFd<'_>,
    rel_read: BorrowedFd<'_>,
    stopping: &(dyn Fn() -> bool + Sync),
) -> End {
    let ready_name = ready.map_or(String::new(), |p| p.display().to_string());
    let whole = Rect::whole(f.width, f.height);
    let mut pending = whole; // xnuhost's own damage (the memfd's flushes), not in the snapshot yet
    let mut initial_pending = true;
    let mut unposted = Rect::EMPTY; // read by a refused direct frame: goes with the next post
    let (mut refused, mut held_flushes, mut direct_frames) = (0u64, 0u64, 0u64);
    let (mut held, mut announced) = (false, false);
    let mut hold_start = 0i64;
    let end = loop {
        // Held: the guest's frame is not shown yet, the damage adds up, and `ready` is looked for at every flush and
        // every HOLD_POLL_MS between them (a guest that drew its frame with content and then nothing more).
        let first = pipe.lock().frames == 0;
        let hold = first && super::hold_first(ready.map(|p| p.as_path()));
        if hold && !held {
            held = true;
            hold_start = sys::now_us();
            eprintln!(
                "oneios-display: the first frame waits for {ready_name} (xnuhost's first frame of the guest's own with \
                 content); the boot screen stays"
            );
        }
        if !hold && held && first {
            // For the poster's "first frame posted" line, as before the split.
            let mut s = pipe.lock();
            if s.held.is_none() {
                s.held = Some(((sys::now_us() - hold_start) as f64 / 1e6, held_flushes));
            }
        }
        let has_zc_work = !hold && !direct.zero_copy_queue.is_empty();
        let timeout = if hold {
            super::HOLD_POLL_MS
        } else if pending.w != 0 || direct.pending.is_some() || has_zc_work {
            0
        } else {
            -1
        };
        let mut watched = [
            libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: wake.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: rel_read.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: signal.map_or(-1, |s| s.as_raw_fd()), events: libc::POLLIN, revents: 0 },
        ];
        let n_watched = if signal.is_some() { 4 } else { 3 };
        let ready_count = match sys::poll_slice(&mut watched[..n_watched], timeout, false) {
            Ok(n) => n as i32,
            Err(Errno(libc::EINTR)) => -1,
            Err(_) => break End::PollFailed,
        };
        if ready_count > 0 && watched[2].revents != 0 {
            drain_pipe(rel_read);
        }
        flush_zero_copy_done(fd, rel_queue, pipe);
        if stopping() || (ready_count > 0 && signal.is_some() && watched[3].revents != 0) {
            break End::Stopped;
        }
        if let Some(e) = pipe.lock().end {
            break e; // the poster ended
        }
        if !super::drain_direct(fd, f.width, f.height, &mut pending, Some(direct)) {
            break End::Closed;
        }
        if direct.options_seen {
            direct.options_seen = false;
            if initial_pending && direct.options & OPTION_ZERO_COPY != 0 {
                pending = Rect::EMPTY;
                initial_pending = false;
            }
            let mut s = pipe.lock();
            s.options = direct.options;
            s.options_seen = true;
            if !s.chosen {
                pipe.work.notify_one();
            }
        }
        if !direct.zero_copy_queue.is_empty() || direct.pending.is_some() {
            initial_pending = false;
        }
        if hold {
            if ready_count > 0 {
                held_flushes += 1;
            }
            continue;
        }
        if !direct.zero_copy_queue.is_empty() && direct.pending.is_none() {
            let mut s = pipe.lock();
            let dmg = if pending.w == 0 || s.zc_active {
                if pending.w != 0 {
                    #[cfg(test)]
                    {
                        s.zc_flushes_ignored += 1;
                        pipe.posted.notify_all();
                    }
                    pending = Rect::EMPTY;
                }
                whole
            } else {
                std::mem::take(&mut pending)
            };
            let mut first = true;
            while let Some(zc) = direct.zero_copy_queue.pop_front() {
                if s.changed_at == 0 {
                    s.changed_at = sys::now_us();
                }
                let rect = if first {
                    first = false;
                    dmg
                } else {
                    whole
                };
                s.zc_queue.push_back((zc, rect));
            }
            pipe.work.notify_one();
            let (seen, forg) = (s.buffers_seen, s.forgotten);
            s.stats.report(f.height, seen, forg);
            continue;
        }
        if pending.w == 0 && direct.pending.is_none() {
            continue;
        }
        let mut s = pipe.lock();
        if direct.options & OPTION_ZERO_COPY != 0 && direct.pending.is_none() {
            while (!s.chosen || s.zc_probing) && s.end.is_none() {
                s = pipe.posted.wait(s).unwrap_or_else(|e| e.into_inner());
            }
            if let Some(e) = s.end {
                break e;
            }
        }
        if s.zc_active {
            if pending.w != 0 {
                #[cfg(test)]
                {
                    s.zc_flushes_ignored += 1;
                    pipe.posted.notify_all();
                }
                pending = Rect::EMPTY;
            }
            if direct.pending.is_none() {
                continue;
            }
        }
        let sh = &mut *s;
        sh.options = direct.options;
        // What this round changes against the snapshot: xnuhost's own damage, the direct frame's changed tiles, and
        // what an earlier refused read put into the snapshot.
        let mut changed = std::mem::take(&mut unposted);
        if pending.w != 0 {
            match sh.snapshot.as_mut() {
                Some(snap) => {
                    // Until the snapshot is whole the memfd is the whole picture. Put first: a direct frame of the same
                    // round is the guest's scanout, newer than xnuhost's copy, and the put tiles have no hash, so the
                    // read below takes them.
                    let put = if snap.full { pending } else { whole };
                    let _ = snap.put(&f.view(), put);
                    changed.union(&put);
                }
                None => changed.union(&pending),
            }
            pending = Rect::EMPTY;
        }
        let mut flags = None;
        if let Some(p) = direct.pending {
            // The guest's pages, read once and at once (the time since xnuhost sent the frame is logged: a late start
            // is as bad as a long read).
            let t0 = sys::now_us();
            if p.sent_us != 0 {
                let delay = (t0 as u32).wrapping_sub(p.sent_us);
                if delay < 10_000_000 {
                    sh.stats.delays += 1;
                    sh.stats.delay_us += delay as i64;
                    sh.stats.delay_max = sh.stats.delay_max.max(delay as i64);
                }
            }
            let (got, error, scan) = match sh.snapshot.as_mut() {
                Some(snap) => snap.scan(direct),
                None => (Rect::EMPTY, Err(Errno(libc::ENOMEM)), Default::default()),
            };
            sh.stats.reported_bytes += scan.reported_bytes;
            sh.stats.scanned_bytes += scan.scanned_bytes;
            sh.stats.snapshot_bytes += scan.snapshot_bytes;
            sh.stats.equal_rows += scan.equal_rows;
            let read = sys::now_us() - t0;
            sh.stats.reads += 1;
            sh.stats.read_us += read;
            sh.stats.read_max = sh.stats.read_max.max(read);
            if read > 8_000 {
                sh.stats.slow_reads += 1;
            }
            match error {
                Err(e) => {
                    // Refused: xnuhost copies the frames itself from now on (they come as flushes of the memfd). What
                    // was read is in the snapshot and goes to the layer with the next post.
                    refused += 1;
                    if refused == 1 {
                        eprintln!("oneios-display: a direct frame could not be read from guest RAM ({e})");
                    }
                    flags = Some(DONE_FAILED);
                    unposted.union(&got);
                }
                Ok(()) => {
                    changed.union(&got);
                    sh.stats.rows_changed += got.h as i64;
                    // Changed (the guest's tiles or xnuhost's own pixels): posted next, answered now. Unchanged: the
                    // layer shows it already.
                    flags = Some(if changed.w != 0 { 0 } else { DONE_UNCHANGED });
                    if changed.w != 0 {
                        direct_frames += 1;
                        sh.stats.direct += 1;
                    } else {
                        sh.stats.unchanged += 1;
                    }
                }
            }
        }
        let posts_before = sh.frames;
        let notified = changed.w != 0;
        if notified {
            if sh.changed.w == 0 {
                sh.changed_at = sys::now_us();
            } else {
                sh.stats.coalesced_changed += 1;
            }
            sh.changed.union(&changed);
            pipe.work.notify_one();
        }
        sh.stats.report(f.height, sh.buffers_seen, sh.forgotten);
        drop(s);
        // Answered once the frame is in the snapshot, the helper's own copy, which the poster fills from: the guest
        // draws its next frame while this one waits for a buffer and is posted.
        if let Some(flags) = flags {
            answer(fd, direct, flags);
        }
        // display-post=serial (xnuhost's options): nothing more is read until this change is posted, the timing of the
        // one loop before 2026-11-24 (a frame that comes meanwhile waits for the buffer and the fill).
        if notified && direct.options & OPTION_SERIAL_POST != 0 {
            let mut s = pipe.lock();
            while s.frames == posts_before && s.end.is_none() {
                s = pipe.posted.wait(s).unwrap_or_else(|e| e.into_inner());
            }
        }
        if direct_frames > 0 && !announced {
            announced = true;
            eprintln!(
                "oneios-display: frames come straight from guest RAM now, read once into the snapshot; each buffer gets \
                 what it lacks"
            );
        }
    };
    let mut s = pipe.lock();
    if s.end.is_none() {
        s.end = Some(end);
    }
    let leftover_zc = std::mem::take(&mut s.zc_queue);
    pipe.work.notify_one();
    drop(s);
    flush_zero_copy_done(fd, rel_queue, pipe);
    for (zc, _) in leftover_zc {
        let _ = super::send_done(fd, zc.seq, DONE_FAILED);
        let _ = super::send_done_slot(fd, 0, DONE_FAILED, zc.slot, None);
    }
    while let Some(zc) = direct.zero_copy_queue.pop_front() {
        let _ = super::send_done(fd, zc.seq, DONE_FAILED);
        let _ = super::send_done_slot(fd, 0, DONE_FAILED, zc.slot, None);
    }
    // A frame still pending (the poster failed, or a stop): answered, so xnuhost does not wait for it.
    answer(fd, direct, DONE_FAILED);
    end
}

/// The poster: a buffer of the layer for each change, filled from the snapshot (or the memfd), posted.
fn post_loop(
    fd: BorrowedFd<'_>,
    f: &Frame,
    layer: &dyn Layer,
    mut format: i32,
    mut dataspace: i32,
    pipe: &Pipe,
) -> End {
    let whole = Rect::whole(f.width, f.height);
    let mut buffers = Buffers::new(f.width, f.height);
    let mut frames = 0u64;
    loop {
        {
            let mut s = pipe.lock();
            while s.changed.w == 0 && s.zc_queue.is_empty() && !(s.options_seen && !s.chosen) && s.end.is_none() {
                s = pipe.work.wait(s).unwrap_or_else(|e| e.into_inner());
            }
            if let Some(e) = s.end {
                return e;
            }
            if !s.chosen && (s.options_seen || s.changed.w != 0 || !s.zc_queue.is_empty()) {
                s.chosen = true;
                let options = s.options;
                s.zc_probing = options & OPTION_ZERO_COPY != 0;
                drop(s);
                layer.choose(options);
                let zc_ok = if let Some(pool) = layer.take_pool() {
                    let borrowed: Vec<BorrowedFd<'_>> = pool.fds.iter().map(std::os::fd::AsFd::as_fd).collect();
                    match super::send_buffers(fd, pool.width, pool.height, pool.stride, pool.format, &borrowed) {
                        Ok(()) => true,
                        Err(e) => {
                            eprintln!("oneios-display: sending XHDB dma-buf pool failed ({e})");
                            false
                        }
                    }
                } else {
                    false
                };
                let mut s = pipe.lock();
                s.zc_probing = false;
                if zc_ok {
                    s.zc_active = true;
                    s.changed = Rect::EMPTY;
                    s.changed_at = 0;
                }
                pipe.posted.notify_all();
                continue;
            }
            if let Some((zc, zc_damage)) = s.zc_queue.pop_front() {
                let changed_at =
                    if s.zc_queue.is_empty() && s.changed.w == 0 { std::mem::take(&mut s.changed_at) } else { 0 };
                let wake_fd = s.wake_rel_raw;
                drop(s);
                let t0 = sys::now_us();
                let res = layer.post_zero_copy(zc.slot as usize, zc.acquire_fence, &zc_damage);
                let t1 = sys::now_us();
                match res {
                    Ok(()) => {
                        if frames == 0 {
                            eprintln!(
                                "oneios-display: first frame posted (zero-copy slot {}, {}x{}, format {} {}; \
                                 the guest's frame: {})",
                                zc.slot,
                                f.width,
                                f.height,
                                format,
                                format_name(format),
                                crate::pixels::name(f.format)
                            );
                        }
                        frames += 1;
                        let mut s = pipe.lock();
                        s.frames = frames;
                        pipe.posted.notify_all();
                        s.zc_acks.push_back((zc.seq, 0));
                        s.stats.posted += 1;
                        s.stats.lock_us += t1 - t0;
                        if changed_at != 0 {
                            s.stats.shown_us += t1 - changed_at;
                            s.stats.shown_max = s.stats.shown_max.max(t1 - changed_at);
                        }
                    }
                    Err(e) => {
                        let mut s = pipe.lock();
                        if (zc.slot as usize) < super::present::SLOTS {
                            s.zc_active = false;
                        }
                        s.zc_acks.push_back((zc.seq, DONE_FAILED));
                        if e == -libc::EINVAL {
                            s.zc_dropped.push_back(zc.slot as usize);
                        }
                    }
                }
                wake_rel_pipe(wake_fd);
                continue;
            }
            if s.zc_active {
                s.changed = Rect::EMPTY;
                s.changed_at = 0;
                continue;
            }
        }
        // Locked whole: Surface then copies nothing back from the last buffer (xhd::buffers), and the poster fills
        // what this buffer lacks itself. No lock of ours is held while the layer hands out a buffer.
        let t0 = sys::now_us();
        let locked = layer.lock(f.width, f.height);
        let t1 = sys::now_us();
        let buffer = match locked {
            Ok(b) => b,
            Err(error) if frames == 0 && format != BUFFER_RGBX_8888 => {
                // No B,G,R,A buffers here: R,G,B,X and a swap. No RGBA_FP16 ones: B,G,R,A, the half floats encoded to
                // sRGB and clamped (what is outside sRGB is lost), tagged sRGB.
                let next = if format == BUFFER_RGBA_FP16 { BUFFER_BGRA_8888 } else { BUFFER_RGBX_8888 };
                eprintln!(
                    "oneios-display: no buffer in format {format} {} ({error}), using {}",
                    format_name(format),
                    format_name(next)
                );
                format = next;
                layer.set_geometry(f.width, f.height, format);
                if dataspace == DATASPACE_SCRGB_LINEAR || dataspace == DATASPACE_SCRGB {
                    dataspace = DATASPACE_SRGB;
                    set_dataspace(layer, dataspace);
                }
                buffers.reset(f.width, f.height); // new buffers
                continue; // the change stays for the next round
            }
            Err(error) => {
                eprintln!("oneios-display: the layer's buffer could not be locked ({error})");
                return End::LockFailed;
            }
        };
        let width = (buffer.width as u32).min(f.width);
        let height = (buffer.height as u32).min(f.height);
        let usable = buffer.width > 0 && buffer.height > 0 && buffer.stride >= buffer.width && !buffer.bits.is_null();
        // Only a buffer of the frame's own size is filled to the last pixel and so known afterwards.
        let exact = usable && buffer.width as u32 == f.width && buffer.height as u32 == f.height;
        let key = buffer.key;
        // The buffer's own format decides the copy (RGBA_8888 and RGBX_8888 are both R,G,B bytes).
        let layout = if buffer.format == BUFFER_BGRA_8888 || buffer.format == BUFFER_RGBA_FP16 {
            buffer.format
        } else {
            BUFFER_RGBX_8888
        };
        let bytes = if layout == BUFFER_RGBA_FP16 { 8 } else { 4 };
        let mut s = pipe.lock();
        // The newest picture: every change since the last post, the ones that came while the buffer was awaited too.
        let changed = std::mem::take(&mut s.changed);
        let changed_at = std::mem::take(&mut s.changed_at);
        // What this buffer lacks and what this post changes (the first four buffers: whole, as a buffer not seen yet
        // is).
        let mut fill = if frames < 4 { whole } else { buffers.fill(key, &changed) };
        let mut filled = 0;
        if usable && fill.clip(width, height) {
            let dst_stride = buffer.stride as usize * bytes;
            // SAFETY: the locked buffer is stride x height pixels of `bytes` each, ours until unlock_and_post.
            let dst = unsafe { std::slice::from_raw_parts_mut(buffer.bits, dst_stride * buffer.height as usize) };
            let _ = match s.snapshot.as_ref() {
                Some(snap) => super::copy(dst, dst_stride, layout, snap.pixels(), snap.stride, FORMAT_BGRX, fill),
                None => super::copy(dst, dst_stride, layout, f.pixels(), f.stride as usize, f.format, fill),
            };
            filled = fill.h as i64;
        }
        drop(s);
        let t2 = sys::now_us();
        layer.unlock_and_post(&changed);
        if exact {
            buffers.posted(key, &changed);
        } else {
            buffers.reset(f.width, f.height); // none of them is known then
        }
        let t3 = sys::now_us();
        if frames == 0 {
            let now = layer.dataspace();
            let waited = match pipe.lock().held {
                Some((seconds, flushes)) => {
                    format!("; held {seconds:.1} s for session/ready, {flushes} wakes for flushes not shown")
                }
                None => String::new(),
            };
            eprintln!(
                "oneios-display: first frame posted ({}x{} buffer, stride {}, format {} {}, dataspace {} {}; the guest's \
                 frame: {}{waited})",
                buffer.width,
                buffer.height,
                buffer.stride,
                buffer.format,
                format_name(buffer.format),
                alt_hex(now as u32),
                super::dataspace_name(now),
                crate::pixels::name(f.format)
            );
        }
        frames += 1;
        let mut s = pipe.lock();
        s.frames = frames;
        pipe.posted.notify_all();
        s.buffers_seen = buffers.len();
        s.forgotten = buffers.forgotten;
        let st = &mut s.stats;
        st.posted += 1;
        st.rows_filled += filled;
        st.lock_us += t1 - t0;
        st.copy_us += t2 - t1;
        st.copy_max = st.copy_max.max(t2 - t1);
        if changed_at != 0 {
            st.shown_us += t3 - changed_at;
            st.shown_max = st.shown_max.max(t3 - changed_at);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        memfd, recv_hello, send_flush, send_hello, Kind, Message, PoolBuffers, OPTION_PRESENT_AHB, ZERO_COPY_SYNCED,
    };
    use super::*;
    use crate::sys::Map;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type ChooseGate = Arc<(Mutex<(bool, bool)>, Condvar)>;

    struct TestZcLayer {
        w: u32,
        h: u32,
        locks: AtomicUsize,
        window_posts: AtomicUsize,
        pool: Mutex<Option<PoolBuffers>>,
        zc_posts: Mutex<Vec<(usize, bool, Rect)>>,
        rel_queue: Mutex<Option<Arc<ReleaseQueue>>>,
        choose_gate: Option<ChooseGate>,
    }

    impl TestZcLayer {
        fn new(w: u32, h: u32, choose_gate: Option<ChooseGate>) -> Self {
            Self {
                w,
                h,
                locks: AtomicUsize::new(0),
                window_posts: AtomicUsize::new(0),
                pool: Mutex::new(None),
                zc_posts: Mutex::new(Vec::new()),
                rel_queue: Mutex::new(None),
                choose_gate,
            }
        }
    }

    impl Layer for TestZcLayer {
        fn set_geometry(&self, _width: u32, _height: u32, _format: i32) {}
        fn set_dataspace(&self, _dataspace: i32) -> i32 {
            0
        }
        fn dataspace(&self) -> i32 {
            DATASPACE_SRGB
        }
        fn lock(&self, _width: u32, _height: u32) -> Result<Locked, i32> {
            self.locks.fetch_add(1, Ordering::SeqCst);
            Err(-libc::EBUSY)
        }
        fn unlock_and_post(&self, _changed: &Rect) {
            self.window_posts.fetch_add(1, Ordering::SeqCst);
        }
        fn choose(&self, options: u32) {
            if let Some(gate) = &self.choose_gate {
                let (lock, cv) = &**gate;
                let mut g = lock.lock().unwrap();
                g.0 = true;
                cv.notify_all();
                while !g.1 {
                    g = cv.wait(g).unwrap();
                }
            }
            if options & OPTION_ZERO_COPY != 0 {
                let bytes = (self.w * 4 * self.h) as usize;
                let fds =
                    (0..super::super::present::SLOTS).map(|i| memfd(&format!("test-zc-{i}"), bytes).unwrap()).collect();
                *self.pool.lock().unwrap() = Some(PoolBuffers {
                    width: self.w,
                    height: self.h,
                    stride: self.w,
                    format: BUFFER_BGRA_8888 as u32,
                    fds,
                });
            }
        }
        fn take_pool(&self) -> Option<PoolBuffers> {
            self.pool.lock().unwrap().take()
        }
        fn post_zero_copy(&self, slot: usize, acquire: Option<OwnedFd>, damage: &Rect) -> Result<(), i32> {
            self.zc_posts.lock().unwrap().push((slot, acquire.is_some(), *damage));
            if let Some(q) = self.rel_queue.lock().unwrap().as_ref() {
                q.push(slot, None);
            }
            Ok(())
        }
        fn set_release_queue(&self, queue: Option<Arc<ReleaseQueue>>) {
            *self.rel_queue.lock().unwrap() = queue;
        }
    }

    fn setup_run_frame(w: u32, h: u32) -> (OwnedFd, OwnedFd, Frame) {
        let bytes = (w * 4 * h) as usize;
        let shm = memfd("run-zc-shm", bytes).unwrap();
        let mut map = Map::new(shm.as_fd(), bytes, true).unwrap();
        map.bytes_mut().fill(0xab);
        let (x, helper) = sys::seqpacket_pair().unwrap();
        send_hello(x.as_fd(), w, h, w * 4, FORMAT_BGRX, shm.as_fd()).unwrap();
        let frame = recv_hello(helper.as_fd(), 1000).unwrap();
        (x, helper, frame)
    }

    #[test]
    fn test_zero_copy_ignores_stray_xhdf_before_xhdz() {
        const W: u32 = 8;
        const H: u32 = 4;
        let (x, helper, frame) = setup_run_frame(W, H);
        Message::new(Kind::Options, OPTION_PRESENT_AHB | OPTION_ZERO_COPY, 0, 0, 0).send(x.as_fd(), &[], 0).unwrap();

        let (rel_read, rel_write) = sys::pipe().unwrap();
        let pipe = Pipe::new(Snapshot::new(W, H).ok(), rel_write.as_raw_fd());
        let layer = TestZcLayer::new(W, H, None);

        let end = std::thread::scope(|scope| {
            let runner = scope.spawn(|| {
                let mut d = Direct::new();
                run_with_pipe(
                    helper.as_fd(),
                    &frame,
                    &mut d,
                    &layer,
                    BUFFER_BGRA_8888,
                    DATASPACE_SRGB,
                    None,
                    None,
                    &|| false,
                    &pipe,
                    rel_read,
                    rel_write,
                )
            });

            // Wait for `XHDB` export and `s.zc_active == true`.
            let mut pkt = [0u8; Message::BYTES];
            assert_ne!(sys::poll_one(x.as_fd(), libc::POLLIN, 2000, true).unwrap(), 0);
            let r = sys::recv_packet(x.as_fd(), &mut pkt, 0).unwrap();
            assert!(Message::parse(&pkt[..r.length]).unwrap().is(Kind::Buffers));
            {
                let mut s = pipe.lock();
                while !s.zc_active && s.end.is_none() {
                    s = pipe.posted.wait(s).unwrap_or_else(|e| e.into_inner());
                }
                assert!(s.zc_active);
            }

            // Send a stray `XHDF` (`Kind::Flush`) with no `XHDZ` and wait for `read_loop` to drain & ignore it.
            send_flush(x.as_fd(), 0, 0, W, H).unwrap();
            {
                let mut s = pipe.lock();
                while s.zc_flushes_ignored == 0 && s.end.is_none() {
                    s = pipe.posted.wait(s).unwrap_or_else(|e| e.into_inner());
                }
                assert_eq!(s.zc_flushes_ignored, 1);
                assert_eq!(s.changed, Rect::EMPTY);
                assert_eq!(s.stats.rows_filled, 0);
                assert_eq!(s.stats.posted, 0);
            }
            assert_eq!(layer.locks.load(Ordering::SeqCst), 0);
            assert_eq!(layer.window_posts.load(Ordering::SeqCst), 0);

            // Now send `XHDZ` -> posted via `post_zero_copy` and acked via `Kind::Done`.
            Message::new(Kind::ZeroCopyFrame, 0, 1, 0, ZERO_COPY_SYNCED).send(x.as_fd(), &[], 0).unwrap();
            let mut acked = false;
            for _ in 0..4 {
                assert_ne!(sys::poll_one(x.as_fd(), libc::POLLIN, 2000, true).unwrap(), 0);
                let got = sys::recv_packet(x.as_fd(), &mut pkt, 0).unwrap();
                let m = Message::parse(&pkt[..got.length]).unwrap();
                if m.is(Kind::Done) && m.c & super::super::DONE_SLOT == 0 {
                    assert_eq!((Message::wide(m.a, m.b), m.c), (1, 0));
                    acked = true;
                    break;
                }
            }
            assert!(acked);

            drop(x);
            runner.join().unwrap()
        });

        assert_eq!(end, End::Closed);
        assert_eq!(layer.locks.load(Ordering::SeqCst), 0);
        assert_eq!(layer.window_posts.load(Ordering::SeqCst), 0);
        assert_eq!(*layer.zc_posts.lock().unwrap(), vec![(0, false, Rect::whole(W, H))]);
        assert_eq!(pipe.lock().stats.rows_filled, 0);
        assert_eq!(pipe.lock().zc_flushes_ignored, 1);
    }

    #[test]
    fn test_zero_copy_startup_xhdf_during_choose_never_locks() {
        const W: u32 = 8;
        const H: u32 = 4;
        let (x, helper, frame) = setup_run_frame(W, H);
        Message::new(Kind::Options, OPTION_PRESENT_AHB | OPTION_ZERO_COPY, 0, 0, 0).send(x.as_fd(), &[], 0).unwrap();

        let (rel_read, rel_write) = sys::pipe().unwrap();
        let pipe = Pipe::new(Snapshot::new(W, H).ok(), rel_write.as_raw_fd());
        let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
        let layer = TestZcLayer::new(W, H, Some(Arc::clone(&gate)));

        let end = std::thread::scope(|scope| {
            let runner = scope.spawn(|| {
                let mut d = Direct::new();
                run_with_pipe(
                    helper.as_fd(),
                    &frame,
                    &mut d,
                    &layer,
                    BUFFER_BGRA_8888,
                    DATASPACE_SRGB,
                    None,
                    None,
                    &|| false,
                    &pipe,
                    rel_read,
                    rel_write,
                )
            });

            // Wait until `post_loop` is inside `layer.choose()` (`zc_probing == true`), then send `XHDF`.
            {
                let (lock, cv) = &*gate;
                let mut g = lock.lock().unwrap();
                while !g.0 {
                    g = cv.wait(g).unwrap();
                }
                send_flush(x.as_fd(), 0, 0, W, H).unwrap();
                g.1 = true;
                cv.notify_all();
            }

            let mut pkt = [0u8; Message::BYTES];
            assert_ne!(sys::poll_one(x.as_fd(), libc::POLLIN, 2000, true).unwrap(), 0);
            let r = sys::recv_packet(x.as_fd(), &mut pkt, 0).unwrap();
            assert!(Message::parse(&pkt[..r.length]).unwrap().is(Kind::Buffers));

            Message::new(Kind::ZeroCopyFrame, 1, 1, 0, ZERO_COPY_SYNCED).send(x.as_fd(), &[], 0).unwrap();
            let mut acked = false;
            for _ in 0..4 {
                assert_ne!(sys::poll_one(x.as_fd(), libc::POLLIN, 2000, true).unwrap(), 0);
                let got = sys::recv_packet(x.as_fd(), &mut pkt, 0).unwrap();
                let m = Message::parse(&pkt[..got.length]).unwrap();
                if m.is(Kind::Done) && m.c & super::super::DONE_SLOT == 0 {
                    assert_eq!((Message::wide(m.a, m.b), m.c), (1, 0));
                    acked = true;
                    break;
                }
            }
            assert!(acked);

            drop(x);
            runner.join().unwrap()
        });

        assert_eq!(end, End::Closed);
        assert_eq!(layer.locks.load(Ordering::SeqCst), 0);
        assert_eq!(layer.window_posts.load(Ordering::SeqCst), 0);
        assert_eq!(*layer.zc_posts.lock().unwrap(), vec![(1, false, Rect::whole(W, H))]);
        assert_eq!(pipe.lock().stats.rows_filled, 0);
    }
}
