// SPDX-License-Identifier: MIT
//! The virtio-gpu device (VirtIO 1.2, 5.7).
//!
//! 2D: the scanout the guest's display driver presents frames on (UniXNU-droidvm's DroidVMVirtioGpuDisplay.cpp under
//! IOMobileFramebufferLegacy); the first frame says the guest is up.
//!
//! 3D ([`create_3d`]): crosvm's DRM native context as UniXNU-droidvm's DroidVMVirtioGpu3D.cpp drives it -- capset 6,
//! CTX_CREATE, RESOURCE_CREATE_BLOB (HOST3D for a context's shmem, HOST3D_GUEST over guest pages), MAP_BLOB answered
//! with MAP_INFO_POOL and the offset in /arm-io/virtio-gpu drm-host-pool, SUBMIT_3D with per-ring fences (a fenced
//! command is returned when its fence retires). The renderer is behind gpu3d.rs's [`Gpu3d`] (drm2kgsl on KGSL). Its
//! control queue is served by a thread of its own: a 3D command never runs in a vCPU's trap handler, and a command
//! fenced on a context's ring is returned to the guest only when its fence retires (what crosvm does, and what
//! UniXNU-droidvm's DroidVMVirtioGpu3D.cpp waits for). Guest blobs can be the scanout (SET_SCANOUT_BLOB); the 2D
//! commands stay.
use std::collections::{HashMap, HashSet, VecDeque};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use xh_core::thread::lock;

use xh_core::bytes::le;
use xh_core::pixels::{self, BGRX8, LIT_LEVEL, LIT_STEP, RGBA16F, VIRTIO_GPU_FORMAT_RGBA16F};
use xh_core::virtio::{self, Viov, Virtio};
use xh_core::{logi, time};

use crate::display::Frame;
use crate::gpu3d::{self, Entry, Gpu3d};

const CMD_GET_DISPLAY_INFO: u32 = 0x100;
const CMD_RESOURCE_CREATE_2D: u32 = 0x101;
const CMD_RESOURCE_UNREF: u32 = 0x102;
const CMD_SET_SCANOUT: u32 = 0x103;
const CMD_RESOURCE_FLUSH: u32 = 0x104;
const CMD_TRANSFER_TO_HOST_2D: u32 = 0x105;
const CMD_RESOURCE_ATTACH_BACKING: u32 = 0x106;
const CMD_RESOURCE_DETACH_BACKING: u32 = 0x107;
const CMD_GET_CAPSET_INFO: u32 = 0x108;
const CMD_GET_CAPSET: u32 = 0x109;
const CMD_RESOURCE_CREATE_BLOB: u32 = 0x10c;
const CMD_SET_SCANOUT_BLOB: u32 = 0x10d;
const CMD_CTX_CREATE: u32 = 0x200;
const CMD_CTX_DESTROY: u32 = 0x201;
const CMD_CTX_ATTACH_RESOURCE: u32 = 0x202;
const CMD_CTX_DETACH_RESOURCE: u32 = 0x203;
const CMD_SUBMIT_3D: u32 = 0x207;
const CMD_RESOURCE_MAP_BLOB: u32 = 0x208;
const CMD_RESOURCE_UNMAP_BLOB: u32 = 0x209;
const RESP_OK_NODATA: u32 = 0x1100;
const RESP_OK_DISPLAY_INFO: u32 = 0x1101;
const RESP_OK_CAPSET_INFO: u32 = 0x1102;
const RESP_OK_CAPSET: u32 = 0x1103;
const RESP_OK_MAP_INFO: u32 = 0x1106;
const RESP_ERR_UNSPEC: u32 = 0x1200;
const RESP_ERR_OUT_OF_MEMORY: u32 = 0x1201;
const RESP_ERR_INVALID_SCANOUT_ID: u32 = 0x1202;
const RESP_ERR_INVALID_RESOURCE_ID: u32 = 0x1203;
const RESP_ERR_INVALID_CONTEXT_ID: u32 = 0x1204;
const RESP_ERR_INVALID_PARAMETER: u32 = 0x1205;

const FMT_BGRA: u32 = 1;
const FMT_BGRX: u32 = 2;
const FMT_ARGB: u32 = 3;
const FMT_XRGB: u32 = 4;
const FMT_RGBA: u32 = 67;
const FMT_XBGR: u32 = 68;
const FMT_ABGR: u32 = 121;
const FMT_RGBX: u32 = 134;
/// Half floats (R,G,B,A, linear extended sRGB): xnuhost's own code, include/xnuhost/pixels.h.
const FMT_RGBA16F: u32 = VIRTIO_GPU_FORMAT_RGBA16F;

const FLAG_FENCE: u32 = 1;
const FLAG_RING_IDX: u32 = 2;
const MAP_INFO_POOL: u32 = 1 << 31;
const F_VIRGL: u64 = 1 << 0;
const F_RESOURCE_BLOB: u64 = 1 << 3;
const F_CONTEXT_INIT: u64 = 1 << 4;
const F_CREATE_GUEST_HANDLE: u64 = 1 << 6;

const MAX_RES: usize = 64;
/// The guest display's MaxEntries (DroidVMVirtioGpu.h: 64 MiB in 4 KiB pages): a 2D surface of scattered 4 KiB pages
/// (1440x3120 has 4388)
const MAX_BACKING: u32 = 16384;
const MAX_CTX: usize = 128;
/// The guest's 3D blobs: DroidVMVirtioGpu3D.cpp MaxBlobEntries, (HugeRequest - sizeof(CreateBlob)) / sizeof(Entry) =
/// (1 MiB - 56) / 16, one entry a page of up to 256 MiB of scattered pages; the request is the 1 MiB `command` takes.
/// It was 16384 (the display's MaxEntries), and an 80 MiB blob of single pages (20480 entries: Unity2025Poster,
/// 2026-11-23 18:24) was refused. udmabufs() splits a blob into pieces of at most 1024 runs and 64 MiB.
const MAX_BLOB_ENTRIES: u32 = ((1 << 20) - 56) / 16;
/// gpu-blob-entries= (docs/switches.md): the most the device takes, MAX_BLOB_ENTRIES unless the config asks fewer (16384:
/// the size before 78c4b86).
static BLOB_ENTRIES: AtomicU32 = AtomicU32::new(MAX_BLOB_ENTRIES);

/// session.rs, once before the device starts.
pub fn set_blob_entries(n: u32) {
    BLOB_ENTRIES.store(n.min(MAX_BLOB_ENTRIES), Ordering::Relaxed);
}

/// Opt-in BGRX scanout alpha fill (`0xff`), off by default so S24 Ultra is unchanged.
static OPAQUE_BGRX: AtomicBool = AtomicBool::new(false);
static OPAQUE_BGRX_INIT: std::sync::Once = std::sync::Once::new();

/// Sets whether `FMT_BGRX` scanout copies force alpha byte 3 to `0xff`.
pub fn set_opaque_bgrx(on: bool) {
    OPAQUE_BGRX_INIT.call_once(|| {});
    OPAQUE_BGRX.store(on, Ordering::Release);
}

/// Returns whether `FMT_BGRX` scanout copies force alpha byte 3 to `0xff`.
pub fn opaque_bgrx() -> bool {
    OPAQUE_BGRX_INIT.call_once(|| {
        if std::env::var_os("ONEIOS_BGRX_OPAQUE").is_some_and(|v| v == "1") {
            OPAQUE_BGRX.store(true, Ordering::Release);
        }
    });
    OPAQUE_BGRX.load(Ordering::Acquire)
}

/// Opt-in identical no-GPU flush skip (`ONEIOS_SKIP_SAME_NO_GPU_FLUSH=1`), off by default so S24 Ultra is unchanged.
static SKIP_SAME_NO_GPU_FLUSH: OnceLock<bool> = OnceLock::new();

fn skip_same_no_gpu_flush() -> bool {
    *SKIP_SAME_NO_GPU_FLUSH.get_or_init(|| std::env::var_os("ONEIOS_SKIP_SAME_NO_GPU_FLUSH").is_some_and(|v| v == "1"))
}

const VERIFIED_FLUSH_SLOTS: usize = 4;
const NO_GPU_SKIP_WINDOW_NS: u64 = 1_000_000_000;
const MAX_PENDING_DIRECT_FLUSHES: usize = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct VerifiedFlush {
    id: u32,
    scan: Scan,
    last_ns: u64,
}

/// Small ring of `(id, scan)` entries verified by `display` for the current `(gpu_submit_gen, transfer_2d_gen)` so
/// multi-buffer swapchains (`A -> B -> A -> B`) skip redundant no-GPU scans without serving stale unseen surfaces.
#[derive(Clone, Copy, Debug, Default)]
struct VerifiedFlushRing {
    gpu_gen: u64,
    xfer_gen: u64,
    len: usize,
    next: usize,
    slots: [VerifiedFlush; VERIFIED_FLUSH_SLOTS],
}

impl VerifiedFlushRing {
    fn invalidate(&mut self) {
        self.len = 0;
        self.next = 0;
    }

    fn evict_id(&mut self, id: u32) {
        let mut kept = 0usize;
        for i in 0..self.len {
            if self.slots[i].id != id {
                self.slots[kept] = self.slots[i];
                kept += 1;
            }
        }
        self.len = kept;
        self.next = if kept < VERIFIED_FLUSH_SLOTS { kept } else { 0 };
    }

    fn record(&mut self, id: u32, scan: Scan, gpu_gen: u64, xfer_gen: u64, now_ns: u64) {
        if gpu_gen == 0 || id == 0 {
            return;
        }
        if self.gpu_gen != gpu_gen || self.xfer_gen != xfer_gen {
            self.invalidate();
            self.gpu_gen = gpu_gen;
            self.xfer_gen = xfer_gen;
        }
        if let Some(slot) = self.slots[..self.len].iter_mut().find(|s| s.id == id && s.scan == scan) {
            slot.last_ns = now_ns;
            return;
        }
        if self.len < VERIFIED_FLUSH_SLOTS {
            self.slots[self.len] = VerifiedFlush { id, scan, last_ns: now_ns };
            self.len += 1;
            self.next = if self.len < VERIFIED_FLUSH_SLOTS { self.len } else { 0 };
        } else {
            self.slots[self.next] = VerifiedFlush { id, scan, last_ns: now_ns };
            self.next = (self.next + 1) % VERIFIED_FLUSH_SLOTS;
        }
    }

    /// Returns `true` only when `enabled`, `first_frame`, `gpu_gen > 0`, `(id, scan)` is already in the verified ring
    /// for the exact current `(gpu_gen, xfer_gen)`, and it was verified within 1000 ms.
    #[allow(clippy::too_many_arguments)]
    fn can_skip(
        &self,
        enabled: bool,
        first_frame: bool,
        id: u32,
        scan: Scan,
        gpu_gen: u64,
        xfer_gen: u64,
        now_ns: u64,
    ) -> bool {
        enabled
            && first_frame
            && gpu_gen > 0
            && self.gpu_gen == gpu_gen
            && self.xfer_gen == xfer_gen
            && self.slots[..self.len]
                .iter()
                .any(|s| s.id == id && s.scan == scan && now_ns.saturating_sub(s.last_ns) < NO_GPU_SKIP_WINDOW_NS)
    }
}

#[derive(Clone, Copy, Debug)]
struct PendingDirectFlush {
    seq: u64,
    id: u32,
    scan: Scan,
    gpu_gen: u64,
    xfer_gen: u64,
}
/// The live blobs at most (C: an open-addressed table of 1 << 15 slots, three quarters full at most).
const MAX_BLOBS: usize = (1 << 15) / 4 * 3;
const WORKER_IOV: usize = 256;
const HDR: usize = 24;

fn format_known(f: u32) -> bool {
    matches!(f, FMT_BGRA | FMT_BGRX | FMT_ARGB | FMT_XRGB | FMT_RGBA | FMT_XBGR | FMT_ABGR | FMT_RGBX | FMT_RGBA16F)
}

/// Bytes a pixel of a scanout format takes in guest memory.
fn format_bpp(f: u32) -> u32 {
    if f == FMT_RGBA16F {
        8
    } else {
        4
    }
}

/// The command header (struct virtio_gpu_ctrl_hdr, 24 bytes).
#[derive(Clone, Copy, Debug, Default)]
struct Hdr {
    kind: u32,
    flags: u32,
    fence: u64,
    ctx: u32,
    ring: u8,
    pad: [u8; 3],
}

impl Hdr {
    fn decode(b: &[u8]) -> Hdr {
        Hdr {
            kind: le::u32(b, 0),
            flags: le::u32(b, 4),
            fence: le::u64(b, 8),
            ctx: le::u32(b, 16),
            ring: b[20],
            pad: [b[21], b[22], b[23]],
        }
    }

    fn encode(&self, out: &mut [u8]) {
        out[0..4].copy_from_slice(&self.kind.to_le_bytes());
        out[4..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.fence.to_le_bytes());
        out[16..20].copy_from_slice(&self.ctx.to_le_bytes());
        out[20] = self.ring;
        out[21..24].copy_from_slice(&self.pad);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Rect {
    x: u32,
    y: u32,
    w: u32,
    h: u32,
}

impl Rect {
    fn decode(b: &[u8]) -> Rect {
        Rect { x: le::u32(b, 0), y: le::u32(b, 4), w: le::u32(b, 8), h: le::u32(b, 12) }
    }

    fn ok(&self, w: u32, h: u32) -> bool {
        self.w != 0 && self.h != 0 && self.x <= w && self.y <= h && self.w <= w - self.x && self.h <= h - self.y
    }

    /// Clipped to a display of `w` x `h`.
    fn clip(&self, w: u32, h: u32) -> (u32, u32) {
        let cw = if self.x < w { self.w.min(w - self.x) } else { 0 };
        let ch = if self.y < h { self.h.min(h - self.y) } else { 0 };
        (cw, ch)
    }
}

/// Guest memory `[pa, pa + len)` as bytes, when it is all RAM.
///
/// The guest does not change a buffer it gave the device until the device answers (virtio's contract); a guest that
/// does anyway only gets wrong pixels: no Rust invariant hangs on a byte's value.
fn guest<'a>(pa: u64, len: u64) -> Option<&'a [u8]> {
    let p = xh_core::hooks::ram(pa, len)?;
    // SAFETY: the hook says the whole range is mapped guest RAM, mapped for the process's life (see above).
    Some(unsafe { std::slice::from_raw_parts(p.as_ptr(), len as usize) })
}

/// Copies `out.len()` bytes at linear `offset` of guest segments into `out`.
fn segments_read(entries: &[Entry], mut offset: u64, out: &mut [u8]) -> bool {
    let mut at = 0;
    for e in entries {
        if at == out.len() {
            break;
        }
        let size = e.length as u64;
        if offset >= size {
            offset -= size;
            continue;
        }
        let n = (size - offset).min((out.len() - at) as u64);
        let Some(p) = guest(e.addr + offset, n) else { return false };
        out[at..at + n as usize].copy_from_slice(p);
        at += n as usize;
        offset = 0;
    }
    at == out.len()
}

/// Byte order of a format's pixel in guest memory -> B,G,R,X.
fn convert(to: &mut [u8], from: &[u8], format: u32, pixels: usize) {
    convert_with_opaque(to, from, format, pixels, opaque_bgrx());
}

fn convert_with_opaque(to: &mut [u8], from: &[u8], format: u32, pixels: usize, opaque: bool) {
    let (to, from) = (&mut to[..pixels * 4], &from[..pixels * 4]);
    match format {
        FMT_BGRA => to.copy_from_slice(from),
        FMT_BGRX => {
            if opaque {
                for (t, f) in to.chunks_exact_mut(4).zip(from.chunks_exact(4)) {
                    t.copy_from_slice(&[f[0], f[1], f[2], 0xff]);
                }
            } else {
                to.copy_from_slice(from);
            }
        }
        FMT_RGBA | FMT_RGBX => {
            for (t, f) in to.chunks_exact_mut(4).zip(from.chunks_exact(4)) {
                t.copy_from_slice(&[f[2], f[1], f[0], f[3]]);
            }
        }
        FMT_ARGB | FMT_XRGB => {
            for (t, f) in to.chunks_exact_mut(4).zip(from.chunks_exact(4)) {
                t.copy_from_slice(&[f[3], f[2], f[1], f[0]]);
            }
        }
        _ => {
            // ABGR, XBGR
            for (t, f) in to.chunks_exact_mut(4).zip(from.chunks_exact(4)) {
                t.copy_from_slice(&[f[1], f[2], f[3], f[0]]);
            }
        }
    }
}

/// A row of a scanout format's pixels into the display's (`dformat`). Half floats into half floats are copied; into
/// 8 bits they are encoded to sRGB and clamped (what is outside sRGB and above white is lost, as in the guest's own CPU
/// conversion); 8-bit pixels into half floats are decoded to linear light.
fn convert_to(to: &mut [u8], dformat: u32, from: &[u8], format: u32, n: usize) {
    if format == FMT_RGBA16F {
        if dformat == RGBA16F {
            to[..n * 8].copy_from_slice(&from[..n * 8]);
        } else {
            pixels::rgba16f_to_8(&mut to[..n * 4], &from[..n * 8], false);
        }
        return;
    }
    if dformat != RGBA16F {
        convert(to, from, format, n);
        return;
    }
    if format == FMT_BGRA || format == FMT_BGRX {
        pixels::bgrx8_to_rgba16f(&mut to[..n * 8], &from[..n * 4]);
        return;
    }
    let mut row = [0u8; 4 * 256]; // another byte order: through B,G,R,X, 256 pixels at a time
    let mut done = 0;
    while done < n {
        let k = (n - done).min(256);
        convert(&mut row, &from[done * 4..], format, k);
        pixels::bgrx8_to_rgba16f(&mut to[done * 8..(done + k) * 8], &row[..k * 4]);
        done += k;
    }
}

// ---- what the device needs of the rest of xnuhost ---------------------------------------------------------------------
/// The display helper's answer to a posted frame: every frame up to this seq is in its layer (or was given up on).
pub type Done = Arc<dyn Fn(u64) + Send + Sync>;

/// What the device needs of the machine: the display's frame and helper (display.rs), the session's ready rule and
/// where the boot framebuffer is. The unit tests put a fake one here.
pub trait Board: Send + Sync {
    /// xnuhost's shadow of the visible frame (None: none yet).
    fn frame(&self) -> Option<Frame>;
    /// The rectangle changed (already copied into the frame).
    fn flush(&self, x: u32, y: u32, w: u32, h: u32);
    /// The DRM back end: `write(view, rect)` copies the frame's rectangle straight into the panel's next buffer (`view`:
    /// B,G,R,X 8-bit, the frame's size), which is then put on the panel (display.rs scanout_write). Some(whether the
    /// copy went); None: no such buffer, the caller copies into the frame and calls flush.
    fn scanout_write(&self, _damage: [u32; 4], _write: &mut dyn FnMut(&Frame, [u32; 4]) -> bool) -> Option<bool> {
        None
    }
    /// Whether a helper that copies frames from guest RAM itself is connected and has the RAM.
    fn direct(&self) -> bool;
    /// Hands the helper a frame (display.rs post); false: not posted, the caller copies it.
    #[allow(clippy::too_many_arguments)]
    fn post(
        &self,
        entries: &BlobEntries,
        offset: u64,
        stride: u32,
        width: u32,
        height: u32,
        rect: [u32; 4],
        seq: u64,
        done: &Done,
    ) -> bool;
    /// A frame of the guest's own was shown (the session's ready rule; `lit`: it has content). True once the guest is
    /// ready, after which it need not be called again.
    fn guest_frame(&self, lit: bool) -> bool;
    /// The guest's boot framebuffer (boot_args video), 0 when it has none.
    fn boot_framebuffer(&self) -> u64;
    /// Highest `seq` cleanly confirmed presented by `display`, if tracked by the board (`None` in mock boards).
    fn confirmed_seq(&self) -> Option<u64> {
        None
    }
}

/// xnuhost's own: display.rs, the session, the host-call vector's boot arguments.
struct Machine;

impl Board for Machine {
    fn frame(&self) -> Option<Frame> {
        crate::display::get()
    }
    fn flush(&self, x: u32, y: u32, w: u32, h: u32) {
        crate::display::flush(x, y, w, h)
    }
    fn direct(&self) -> bool {
        crate::display::direct()
    }
    fn scanout_write(&self, damage: [u32; 4], write: &mut dyn FnMut(&Frame, [u32; 4]) -> bool) -> Option<bool> {
        let [x, y, w, h] = damage;
        crate::display::scanout_write((x, y, w, h), &mut |view, (x, y, w, h)| write(view, [x, y, w, h]))
    }
    fn post(
        &self,
        e: &BlobEntries,
        offset: u64,
        stride: u32,
        width: u32,
        height: u32,
        r: [u32; 4],
        seq: u64,
        done: &Done,
    ) -> bool {
        crate::display::post(e, offset, stride, width, height, r, seq, done)
    }
    fn guest_frame(&self, lit: bool) -> bool {
        crate::session::guest_frame(lit)
    }
    fn boot_framebuffer(&self) -> u64 {
        crate::hostcalls::info().video[0]
    }
    fn confirmed_seq(&self) -> Option<u64> {
        Some(crate::display::confirmed_seq())
    }
}

// ---- the device's state -----------------------------------------------------------------------------------------------
struct Resource {
    id: u32,
    format: u32,
    width: u32,
    height: u32,
    /// host copy, in the display's pixels (dformat: B,G,R,X 8-bit or R,G,B,A half floats)
    pixels: Vec<u8>,
    dformat: u32,
    dbpp: u32,
    backing: Vec<Entry>,
}

/// An immutable guest segment table shared by the blob and queued display frames.
pub(crate) type BlobEntries = Arc<Vec<Entry>>;

/// A blob resource. Guest blobs (GUEST: the display's surfaces; HOST3D_GUEST: a context's BOs) keep the guest's
/// segments, so a blob can be a scanout; HOST3D blobs (a context's shmem) are the renderer's alone.
struct Blob {
    mem: u32,
    size: u64,
    entries: BlobEntries,
    /// True when created by or attached to a non-fast (slow-lane) context, so RESOURCE_UNREF (ctx=0) must wait behind
    /// pending slow-lane commands instead of unbinding/freeing the BO out from under a queued SUBMIT_3D.
    slow_used: bool,
}

#[derive(Clone, Copy)]
struct Ctx {
    id: u32,
    /// that context's commands are the fast lane's (the render server's: "xnu:backboardd")
    fast: bool,
}

/// The scanout when it is a blob.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Scan {
    width: u32,
    height: u32,
    format: u32,
    stride: u32,
    offset: u32,
}

/// The copy of each scanout flush, one log line per 10 s while frames come: `display: 10 s: flushes N, copy mean X us
/// max Y us (Z MiB)` (also display.rs's DRM copy thread's, the same line), plus `display-damage:` for guest blob
/// flushes recorded via [`Self::note_damage`].
#[derive(Default)]
pub(crate) struct FlushNote {
    since: u64,
    n: u64,
    sum: u64,
    max: u64,
    total: u64,
    full: u64,
    partial: u64,
    invalid: u64,
}

impl FlushNote {
    /// One copy of `bytes` that took `took` us.
    pub(crate) fn note(&mut self, took: u64, bytes: u64) {
        let now = time::monotonic_ns() / 1000;
        self.record(now, now, took, bytes, None);
    }

    /// One guest-blob scanout copy over `[start_ns, end_ns]` (CLOCK_MONOTONIC ns), reusing those timestamps instead of
    /// reading the clock again and recording full/partial/invalid guest damage rectangles.
    pub(crate) fn note_damage(&mut self, start_ns: u64, end_ns: u64, bytes: u64, valid: bool, full: bool) {
        if start_ns == 0 || end_ns < start_ns {
            return;
        }
        let start_us = start_ns / 1000;
        let now = end_ns / 1000;
        let took = (end_ns - start_ns) / 1000;
        self.record(start_us, now, took, bytes, Some((valid, full)));
    }

    fn record(&mut self, start_us: u64, now: u64, took: u64, bytes: u64, damage: Option<(bool, bool)>) {
        if self.since == 0 {
            self.since = start_us;
        }
        self.n += 1;
        self.sum += took;
        self.total += bytes;
        self.max = self.max.max(took);
        if let Some((valid, full)) = damage {
            if !valid {
                self.invalid += 1;
            } else if full {
                self.full += 1;
            } else {
                self.partial += 1;
            }
        }
        if now >= self.since && now - self.since >= 10_000_000 {
            logi!(
                "display: {} s: flushes {}, copy mean {} us max {} us ({} MiB)",
                (now - self.since) / 1_000_000,
                self.n,
                self.sum / self.n,
                self.max,
                self.total >> 20
            );
            if damage.is_some() || self.full != 0 || self.partial != 0 || self.invalid != 0 {
                logi!(
                    "display-damage: mono_ms={} window_ms={} blob_full={} blob_partial={} blob_invalid_or_empty={}",
                    now / 1000,
                    (now - self.since) / 1000,
                    self.full,
                    self.partial,
                    self.invalid
                );
            }
            *self = FlushNote { since: now, ..FlushNote::default() };
        }
    }
}

/// Non-realtime UI utilisation clamp (`uclamp.min = 384`, matching Samsung One UI Hyper `UCLAMP_MIN_BOOST` 350-400 so
/// copy threads land on fast mid/big cores without pinning them to 3.4 GHz / 95 C; keeping `SCHED_OTHER` and existing
/// nice/cgroup/namespace). Best-effort: silently ignored on hosts without uclamp (`ENOSYS`/`EINVAL`/`EPERM`).
fn apply_ui_uclamp() {
    // SCHED_FLAG_KEEP_POLICY (0x08) | SCHED_FLAG_KEEP_PARAMS (0x10) | SCHED_FLAG_UTIL_CLAMP_MIN (0x20)
    const FLAGS: u64 = 0x08 | 0x10 | 0x20;
    const UI_UCLAMP_MIN: u32 = 384;
    while crate::task::sched_setattr_uclamp(0, FLAGS, UI_UCLAMP_MIN, 0) != 0 && xh_core::sys::errno() == libc::EINTR {}
}

/// Number of horizontal strips for large DRM scanout copies (`xh-drm-copy` + 3 persistent workers `xh-drm-cp1..3`).
const COPY_STRIPS: usize = 4;
const COPY_WORKERS: usize = COPY_STRIPS - 1;
/// Minimum rectangle dimensions to fan out across the 4-strip worker pool; smaller dirty rects stay single-threaded.
const PARALLEL_MIN_HEIGHT: u32 = 256;
const PARALLEL_MIN_PIXELS: u64 = 262_144;

/// Copies a horizontal strip `[y0..y1)` (relative to `rect.y`) of a raw-layout scanout (`FMT_BGRX`/`FMT_BGRA` ->
/// `BGRX8`, or `FMT_RGBA16F` -> `RGBA16F`) from `entries` into `strip_dst` with zero heap allocations.
///
/// `strip_dst` starts at destination row `rect.y + y0` (byte offset `(rect.y + y0) * d_stride`) and must cover at
/// least `(y1 - y0 - 1) * d_stride + (rect.x + rect.w) * bpp` bytes.
#[allow(clippy::too_many_arguments)]
fn copy_raw_strip(
    scan: &Scan,
    entries: &[Entry],
    rect: &Rect,
    y0: u32,
    y1: u32,
    d_width: u32,
    d_stride: u32,
    bpp: usize,
    strip_dst: &mut [u8],
) -> bool {
    if y0 >= y1 || rect.w == 0 {
        return true;
    }
    let strip_h = y1 - y0;
    let bpp_u64 = bpp as u64;
    let Some(row_bytes) = (rect.w as usize).checked_mul(bpp) else {
        return false;
    };
    let row_bytes_u64 = row_bytes as u64;

    // Full-width strip with matching layout and stride: copy all rows in one contiguous pass per guest segment,
    // including intermediate row padding and omitting the final row's trailing stride padding when `y1 == rect.h`
    // (which the guest blob may omit; Clysmic590/OneIOS-s25plus e5b1ccdc).
    if rect.x == 0 && rect.w == d_width && scan.stride == d_stride && (d_stride as u64) >= row_bytes_u64 {
        let Some(start) = ((rect.y as u64) + (y0 as u64))
            .checked_mul(scan.stride as u64)
            .and_then(|v| v.checked_add(scan.offset as u64))
        else {
            return false;
        };
        let bytes_opt = if y1 < rect.h {
            (strip_h as u64).checked_mul(scan.stride as u64)
        } else {
            (strip_h as u64 - 1).checked_mul(scan.stride as u64).and_then(|v| v.checked_add(row_bytes_u64))
        };
        let Some(bytes_u64) = bytes_opt else {
            return false;
        };
        let Ok(bytes) = usize::try_from(bytes_u64) else {
            return false;
        };
        let Some(dst) = strip_dst.get_mut(..bytes) else {
            return false;
        };
        return segments_read(entries, start, dst);
    }

    // General row-by-row raw path (e.g. scan.stride 5888 != d_stride 5760, or partial rect): seek `entries` once to
    // the starting segment of row `rect.y + y0`, then walk forward monotonically across rows `y0..y1`.
    let Some(first_at) = ((rect.y as u64) + (y0 as u64))
        .checked_mul(scan.stride as u64)
        .and_then(|v| v.checked_add(scan.offset as u64))
        .and_then(|v| v.checked_add(rect.x as u64 * bpp_u64))
    else {
        return false;
    };
    let mut seg = 0usize;
    let mut seg_start = 0u64;
    while seg < entries.len() {
        let Some(seg_end) = seg_start.checked_add(entries[seg].length as u64) else {
            return false;
        };
        if first_at < seg_end {
            break;
        }
        seg_start = seg_end;
        seg += 1;
    }

    let d_stride_usize = d_stride as usize;
    let Some(x_off) = (rect.x as usize).checked_mul(bpp) else {
        return false;
    };
    let scan_stride_u64 = scan.stride as u64;

    for row_idx in 0..strip_h {
        let Some(mut at) = (row_idx as u64).checked_mul(scan_stride_u64).and_then(|v| first_at.checked_add(v)) else {
            return false;
        };
        let mut left = row_bytes_u64;
        let Some(mut to) = (row_idx as usize).checked_mul(d_stride_usize).and_then(|v| v.checked_add(x_off)) else {
            return false;
        };
        if to.checked_add(row_bytes).is_none_or(|end| end > strip_dst.len()) {
            return false;
        }
        if at < seg_start {
            (seg, seg_start) = (0, 0);
        }
        while left > 0 {
            while seg < entries.len() {
                let Some(seg_end) = seg_start.checked_add(entries[seg].length as u64) else {
                    return false;
                };
                if at < seg_end {
                    break;
                }
                seg_start = seg_end;
                seg += 1;
            }
            if seg >= entries.len() {
                return false;
            }
            let inside = at - seg_start;
            let n = (entries[seg].length as u64 - inside).min(left);
            let Some(from) = guest(entries[seg].addr + inside, n) else {
                return false;
            };
            strip_dst[to..to + n as usize].copy_from_slice(from);
            to += n as usize;
            at += n;
            left -= n;
        }
    }
    true
}

#[derive(Clone, Copy)]
struct StripTask {
    entries_ptr: *const Entry,
    entries_len: usize,
    scan: Scan,
    rect: Rect,
    y0: u32,
    y1: u32,
    d_width: u32,
    d_stride: u32,
    dst_ptr: *mut u8,
    dst_len: usize,
}

// SAFETY: `StripTask` is dispatched only while the caller holds `CopyPool::call_lock` and blocks on `done_cv` until
// all workers finish; `entries_ptr..entries_len` is immutably borrowed for the entire dispatch and each strip holds a
// strictly disjoint writable slice carved from the caller's `Frame` via `split_at_mut`.
unsafe impl Send for StripTask {}

struct PoolState {
    gen: u64,
    tasks: [Option<StripTask>; COPY_WORKERS],
    remaining: usize,
    ok: bool,
}

struct PoolShared {
    mu: Mutex<PoolState>,
    start_cv: Condvar,
    done_cv: Condvar,
}

struct CopyPool {
    /// Serializes pool dispatches (already serialized by `d.drm_write` in production; protects concurrent unit tests).
    call_lock: Mutex<()>,
    workers: usize,
    shared: Arc<PoolShared>,
}

static COPY_POOL: OnceLock<CopyPool> = OnceLock::new();

/// Drains this CPU core's ARM64 write-combining buffer to the outer-shareable domain so non-coherent DMA consumers
/// (Qualcomm SDE DPU scanout) see every pixel written into `pgprot_writecombine` KMS dumb buffers before
/// `DRM_IOCTL_MODE_ATOMIC` flips the framebuffer.
#[inline]
fn wc_store_barrier() {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Pure memory barrier with no stack or flag side effects.
    unsafe {
        std::arch::asm!("dsb oshst", options(nostack, preserves_flags));
    }
}

fn copy_worker_main(shared: Arc<PoolShared>, idx: usize) {
    apply_ui_uclamp();
    let mut seen_gen = 0u64;
    loop {
        let task = {
            let mut st = lock(&shared.mu);
            while st.gen == seen_gen {
                st = shared.start_cv.wait(st).unwrap_or_else(|e| e.into_inner());
            }
            seen_gen = st.gen;
            st.tasks[idx].take()
        };
        let Some(task) = task else { continue };
        struct FinishGuard<'a> {
            shared: &'a PoolShared,
            ok: bool,
        }
        impl Drop for FinishGuard<'_> {
            fn drop(&mut self) {
                let mut st = lock(&self.shared.mu);
                if !self.ok {
                    st.ok = false;
                }
                st.remaining -= 1;
                if st.remaining == 0 {
                    self.shared.done_cv.notify_one();
                }
            }
        }
        let mut guard = FinishGuard { shared: &shared, ok: false };
        // SAFETY: caller holds `call_lock` and blocks on `done_cv` until `remaining == 0`, keeping `entries` alive
        // and immutably borrowed for the duration of `copy_raw_strip`.
        let entries = unsafe { std::slice::from_raw_parts(task.entries_ptr, task.entries_len) };
        // SAFETY: `task.dst_ptr..task.dst_len` is a strictly disjoint writable slice carved via `split_at_mut` from
        // the caller's exclusively borrowed `Frame`, alive until `remaining` reaches 0.
        let strip_dst = unsafe { std::slice::from_raw_parts_mut(task.dst_ptr, task.dst_len) };
        guard.ok = copy_raw_strip(
            &task.scan,
            entries,
            &task.rect,
            task.y0,
            task.y1,
            task.d_width,
            task.d_stride,
            4,
            strip_dst,
        );
        // Drain this worker core's write-combining buffer before FinishGuard signals completion to `xh-drm-copy`.
        wc_store_barrier();
    }
}

fn copy_pool() -> &'static CopyPool {
    COPY_POOL.get_or_init(|| {
        let shared = Arc::new(PoolShared {
            mu: Mutex::new(PoolState { gen: 0, tasks: [None; COPY_WORKERS], remaining: 0, ok: true }),
            start_cv: Condvar::new(),
            done_cv: Condvar::new(),
        });
        let mut workers = 0usize;
        for idx in 0..COPY_WORKERS {
            let name = format!("xh-drm-cp{}", idx + 1);
            let s = shared.clone();
            if std::thread::Builder::new().name(name).spawn(move || copy_worker_main(s, idx)).is_ok() {
                workers += 1;
            } else {
                break;
            }
        }
        CopyPool { call_lock: Mutex::new(()), workers, shared }
    })
}

/// Initializes the DRM copy thread's non-realtime UI `uclamp.min` hint and spawns the persistent `xh-drm-cp1..3`
/// worker pool once before the first frame arrives.
pub(crate) fn drm_copy_init() {
    apply_ui_uclamp();
    let _ = copy_pool();
}

/// Parallel 4-strip copy for a large BGRX8 blob scanout rectangle. Returns `None` when parallel fan-out is not
/// applicable (no workers spawned or malformed narrow stride), so the caller falls back to single-threaded `rows_into`.
fn blob_rows_bgrx_parallel(scan: &Scan, entries: &[Entry], rect: &Rect, dst: &Frame) -> Option<bool> {
    let pool = copy_pool();
    if pool.workers == 0 || rect.h < (pool.workers + 1) as u32 {
        return None;
    }
    let stride = dst.stride as usize;
    let row_end_off = (rect.x as usize).checked_add(rect.w as usize)?.checked_mul(4)?;
    if stride < row_end_off {
        return None;
    }
    if entries.is_empty() {
        return Some(false);
    }

    let strips = pool.workers + 1;
    // Compute strictly disjoint row ranges and byte offsets `[start..end)` for every strip before waking workers.
    let mut bounds = [(0u32, 0u32, 0usize, 0usize); COPY_STRIPS];
    let mut prev_end = 0usize;
    for (i, slot) in bounds.iter_mut().enumerate().take(strips) {
        let y0 = (rect.h as usize * i / strips) as u32;
        let y1 = (rect.h as usize * (i + 1) / strips) as u32;
        debug_assert!(y0 < y1);
        let start_byte = (rect.y as usize).checked_add(y0 as usize)?.checked_mul(stride)?;
        let end_byte = if y1 < rect.h {
            (rect.y as usize).checked_add(y1 as usize)?.checked_mul(stride)?
        } else {
            (rect.y as usize).checked_add(y1 as usize - 1)?.checked_mul(stride)?.checked_add(row_end_off)?
        };
        assert!(start_byte >= prev_end && end_byte >= start_byte, "DRM copy strips must be strictly disjoint");
        prev_end = end_byte;
        *slot = (y0, y1, start_byte, end_byte);
    }

    // SAFETY: caller owns exclusive write access to `dst` (`d.drm_write` in production, exclusive frame in tests);
    // `split_at_mut` below partitions `px` into strictly disjoint strip slices before any worker runs.
    let px = unsafe { dst.bytes_mut() };
    if prev_end > px.len() {
        return Some(false);
    }

    let _call = lock(&pool.call_lock);

    let (y0_0, y1_0, s0, e0) = bounds[0];
    let (_, after_prefix) = px.split_at_mut(s0);
    let (strip0_dst, mut rest) = after_prefix.split_at_mut(e0 - s0);
    let mut cur_off = e0;

    let mut worker_tasks = [None; COPY_WORKERS];
    for w in 0..pool.workers {
        let (y0, y1, sb, eb) = bounds[w + 1];
        let skip = sb - cur_off;
        let (_, after_skip) = rest.split_at_mut(skip);
        let (strip_slice, tail) = after_skip.split_at_mut(eb - sb);
        rest = tail;
        cur_off = eb;
        worker_tasks[w] = Some(StripTask {
            entries_ptr: entries.as_ptr(),
            entries_len: entries.len(),
            scan: *scan,
            rect: *rect,
            y0,
            y1,
            d_width: dst.width,
            d_stride: dst.stride,
            dst_ptr: strip_slice.as_mut_ptr(),
            dst_len: strip_slice.len(),
        });
    }

    {
        let mut st = lock(&pool.shared.mu);
        debug_assert_eq!(st.remaining, 0);
        st.tasks = worker_tasks;
        st.remaining = pool.workers;
        st.ok = true;
        st.gen = st.gen.wrapping_add(1);
        pool.shared.start_cv.notify_all();
    }

    // Strip 0 runs directly on `xh-drm-copy` in parallel with `xh-drm-cp1..3`.
    let my_ok = copy_raw_strip(scan, entries, rect, y0_0, y1_0, dst.width, dst.stride, 4, strip0_dst);
    // Drain strip 0's write-combining stores on this core before returning to KMS atomic commit.
    wc_store_barrier();

    let workers_ok = {
        let mut st = lock(&pool.shared.mu);
        while st.remaining > 0 {
            st = pool.shared.done_cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        st.ok
    };

    Some(my_ok && workers_ok)
}

/// A B,G,R,X/A blob scanout's rectangle `r` (x, y, w, h) from the guest's pages (`entries`; rows of `stride` bytes
/// from byte `offset`; the scanout `width` x `height`) into `dst` (B,G,R,X 8-bit) at the same coordinates, clipped to
/// both. For display.rs's DRM copy thread: fans out large rectangles across the persistent 4-strip copy pool
/// (`xh-drm-copy` + `xh-drm-cp1..3`), and stays single-threaded for small dirty rects. False: a segment is not guest
/// RAM, or the blob is shorter than the rows.
pub(crate) fn blob_rows_bgrx(
    entries: &[Entry],
    offset: u64,
    stride: u32,
    (width, height): (u32, u32),
    r: [u32; 4],
    dst: &Frame,
) -> bool {
    let Ok(offset) = u32::try_from(offset) else { return false };
    let scan = Scan { width, height, format: FMT_BGRX, stride, offset };
    let rect = Rect { x: r[0], y: r[1], w: r[2], h: r[3] };
    let (w, h) = rect.clip(width.min(dst.width), height.min(dst.height));
    if w == 0 || h == 0 {
        return true;
    }
    let clipped = Rect { x: rect.x, y: rect.y, w, h };
    if !opaque_bgrx() && h >= PARALLEL_MIN_HEIGHT && w as u64 * h as u64 >= PARALLEL_MIN_PIXELS {
        if let Some(ok) = blob_rows_bgrx_parallel(&scan, entries, &clipped, dst) {
            return ok;
        }
    }
    Gpu::rows_into(&scan, entries, &clipped, dst, BGRX8) == RESP_OK_NODATA
}

/// Reusable per-lane request, response, and row-conversion scratch buffers so fast commands avoid contention on `core`.
#[derive(Default)]
struct Scratch {
    req: Vec<u32>,
    resp: Vec<u8>,
    row: Vec<u8>,
}

/// Work prepared under `core` that executes unlocked (`prepare_blob`, `board.post`), under `frame_io` (`rows_into`,
/// `scanout_write`, `flush_copy`), or under `gpu_op` (`self.b.*`) without holding `core`.
enum OffLock {
    Done(u32),
    GetCapsetInfo {
        index: u32,
    },
    GetCapset {
        id: u32,
        version: u32,
    },
    CtxCreate {
        ctx: u32,
        capset: u32,
        name: [u8; 64],
        name_len: usize,
        hint: [u8; 3],
        fast: bool,
        reset_gen: u64,
    },
    CtxDestroy {
        ctx: u32,
    },
    Submit3d {
        ctx: u32,
        hint: [u8; 3],
        off: usize,
        len: usize,
    },
    CreateBlob {
        ctx: u32,
        res: u32,
        mem: u32,
        flags: u32,
        blob_id: u64,
        size: u64,
        guest_mem: bool,
        host: bool,
        n: u32,
        slow_used: bool,
        need_renderer: bool,
        reset_gen: u64,
        prepared: Option<Vec<gpu3d::Chunk>>,
    },
    MapBlob {
        res: u32,
    },
    Attach {
        ctx: u32,
        res: u32,
        on: bool,
        slow_ctx: bool,
    },
    Unref3d {
        res: u32,
    },
    FlushDirect {
        entries: BlobEntries,
        id: u32,
        scan: Scan,
        rect: Rect,
        full: bool,
        start_ns: u64,
        seq: u64,
        gpu_gen: u64,
        xfer_gen: u64,
        need_first_frame: bool,
    },
    FlushCopy {
        entries: BlobEntries,
        id: u32,
        scan: Scan,
        frame: Frame,
        rect: Rect,
        clipped: Rect,
        full: bool,
        start_ns: u64,
        gpu_gen: u64,
        xfer_gen: u64,
        need_first_frame: bool,
    },
}

/// What the command lanes share under `core`.
struct Core {
    res: Vec<Resource>,
    scanout_resource: u32,
    first_frame: bool,
    /// 3D: the blobs (None: the 2D device)
    blobs: Option<HashMap<u32, Blob>>,
    ctx: Vec<Ctx>,
    /// Resource ids currently mid-creation or mid-unref outside `core`, preventing duplicate resource reuse races.
    busy_blobs: HashSet<u32>,
    /// Context ids currently mid-creation outside `core`.
    creating_ctx: HashSet<u32>,
    /// Context ids currently mid-destroy outside `core`, preventing rapid ctx_id reuse races.
    destroying_ctx: HashSet<u32>,
    /// Bumped on every `teardown` so off-lock `CtxCreate`/`CreateBlob` unwinds stale renderer state instead of committing.
    reset_gen: u64,
    /// Context and blob ids drained in a non-blocking shutdown while `gpu_op` was busy, cleared by `worker`'s exit teardown.
    teardown_ctxs: Vec<u32>,
    teardown_blobs: Vec<u32>,
    // The blobs the host holds (2026-11-13): bytes of the live ones, made and unref'd since the start, and the last
    // line's figures (blob_note).
    blob_bytes: u64,
    blobs_made: u64,
    blobs_unref: u64,
    blob_note_us: u64,
    noted_made: u64,
    noted_unref: u64,
    scan: Scan,
    display_seq: u64,
    gpu_submit_gen: u64,
    transfer_2d_gen: u64,
    verified_flushes: VerifiedFlushRing,
    pending_direct: VecDeque<PendingDirectFlush>,
    no_gpu_skips: u64,
    noted_no_gpu_skips: u64,
    flush_note: FlushNote,
    /// Scratch buffers for synchronous 2D `handle()` on queue 0.
    scratch: Scratch,
}

/// A fenced command whose chain goes back to the guest when its context's ring passes the fence.
#[derive(Clone, Copy)]
struct Pending {
    head: u16,
    written: u32,
    ctx: u32,
    ring: u32,
    fence: u64,
    gen: u64,
}

/// The exact command used to prepare these owned dma-buf FDs, not a second guest-memory read.
struct PreparedBlob {
    request: Vec<u8>,
    chunks: Vec<gpu3d::Chunk>,
}

struct SlowJob {
    head: u16,
    gen: u64,
    iov: Vec<Viov>,
}

/// Pending submissions grouped by context and ring. Common fence completion visits only the signalled ring;
/// context teardown is rarer and preserves the original submission order across that context's rings.
#[derive(Default)]
struct PendingFences {
    contexts: HashMap<u32, ContextFences>,
}

#[derive(Default)]
struct ContextFences {
    next_order: u64,
    rings: HashMap<u32, Vec<(u64, Pending)>>,
}

/// One completion is common. Keep it inline; only a completion that retires several commands needs a Vec.
#[derive(Default)]
struct RetiredFences {
    first: Option<Pending>,
    rest: Vec<Pending>,
}

impl RetiredFences {
    fn push(&mut self, p: Pending) {
        if self.first.is_none() {
            self.first = Some(p);
        } else {
            self.rest.push(p);
        }
    }

    fn into_pending(self) -> impl Iterator<Item = Pending> {
        self.first.into_iter().chain(self.rest)
    }
}

impl PendingFences {
    fn push(&mut self, p: Pending) {
        let context = self.contexts.entry(p.ctx).or_default();
        context.rings.entry(p.ring).or_default().push((context.next_order, p));
        context.next_order = context.next_order.wrapping_add(1);
    }

    fn take_completed(&mut self, ctx: u32, ring: Option<u32>, fence: u64) -> RetiredFences {
        let mut done = RetiredFences::default();
        if let Some(ring_id) = ring {
            if let Some(queue) = self.contexts.get_mut(&ctx).and_then(|c| c.rings.get_mut(&ring_id)) {
                // Fence IDs need not arrive in numerical order. Retain preserves submission order and capacity
                // without rebuilding the queue; empty rings are reused until context teardown or reset.
                queue.retain(|&(_, p)| {
                    if p.fence > fence {
                        true
                    } else {
                        done.push(p);
                        false
                    }
                });
            }
        } else if let Some(context) = self.contexts.remove(&ctx) {
            let mut pending: Vec<_> = context.rings.into_values().flatten().collect();
            pending.sort_unstable_by_key(|(order, _)| *order);
            for (_, p) in pending {
                done.push(p);
            }
        }
        done
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.contexts.values().all(|c| c.rings.values().all(Vec::is_empty))
    }

    fn clear(&mut self) {
        self.contexts.clear();
    }
}

/// The pending fences and the lanes' bookkeeping (C: `pl`).
#[derive(Default)]
struct Lanes {
    fences: PendingFences,
    kicks: u64,
    served: u64,
    reset_requested: bool,
    fast_waiting: u32,
    /// Active fast-lane wait for a slow-lane resource (`fast_wait_res == 0` falls back to `fast_wait_before`).
    /// `slow_worker` hands `fast_waiting += 1` back atomically under `lanes` the moment the target resource is
    /// created (or `slow_done >= fast_wait_before`), preventing `slow_worker` from popping the next unrelated slow
    /// `create_blob` and grabbing `core` ahead of `worker()`.
    fast_wait_active: bool,
    fast_wait_res: u32,
    fast_wait_before: u64,
    slow: VecDeque<SlowJob>,
    slow_queued: u64,
    slow_done: u64,
}

/// The virtio-gpu device.
pub struct Gpu {
    width: u32,
    height: u32,
    b: Option<Box<dyn Gpu3d>>,
    board: Arc<dyn Board>,
    prepare_blobs: bool,
    offload_frames: bool,
    /// Serializes direct frame buffer / scanout writes outside `core` (acquired before `core` in offload mode).
    frame_io: Mutex<()>,
    core: Mutex<Core>,
    /// Serializes calls into `self.b` (drm2kgsl's unsynchronized tables) without holding `core` or covering `prepare_blob`.
    gpu_op: Mutex<()>,
    /// Serializes slow renderer blob imports (`create_blob_prepared`) without holding `gpu_op`, so KGSL
    /// `MAP_USER_MEM` / IOMMU bind ioctls do not stall fast-lane `CMD_SUBMIT_3D` and `submit_fence`.
    blob_import: Mutex<()>,
    lanes: Mutex<Lanes>,
    idle: Condvar,
    slow_cv: Condvar,
    /// bumped at every device reset, under the device's lock
    gen: AtomicU64,
    /// set by [`shutdown`] so fast/slow worker threads stop accepting commands, tear down contexts, and exit cleanly
    stopping: AtomicBool,
    /// eventfd: the control queue was kicked (written from the trap handler)
    wake: Option<OwnedFd>,
    dev: OnceLock<Weak<Virtio<Gpu>>>,
    done: OnceLock<Done>,
}

/// The board's virtio-gpu device.
pub type GpuDev = Arc<Virtio<Gpu>>;

static HALF_SAID: AtomicU32 = AtomicU32::new(0);
/// RESOURCE_CREATE_BLOBs refused as INVALID_PARAMETER (create_blob's line).
static BLOB_REFUSED: AtomicU32 = AtomicU32::new(0);

fn refuse_blob(res: u32, ctx: u32, mem: u32, flags: u32, size: u64, n: u32, why: std::fmt::Arguments) -> u32 {
    let k = BLOB_REFUSED.fetch_add(1, Ordering::Relaxed);
    if k < 32 || k % 1024 == 0 {
        logi!(
            "virtio-gpu: blob {} of context {} refused ({} so far): mem {} flags {:#x}, {} bytes, {} entries: {}",
            res,
            ctx,
            k + 1,
            mem,
            flags,
            size,
            n,
            why
        );
    }
    RESP_ERR_INVALID_PARAMETER
}

/// A view of `v`'s bytes.
fn words_as_bytes(v: &mut [u32]) -> &mut [u8] {
    // SAFETY: u32 and u8 have no invalid values; the byte view covers exactly the words' memory, borrowed mutably.
    unsafe { std::slice::from_raw_parts_mut(v.as_mut_ptr().cast(), v.len() * 4) }
}

impl Core {
    fn find(&self, id: u32) -> Option<usize> {
        if id == 0 {
            return None;
        }
        self.res.iter().position(|r| r.id == id)
    }

    fn blob(&self, id: u32) -> Option<&Blob> {
        self.blobs.as_ref()?.get(&id)
    }

    fn ctx_find(&self, id: u32) -> Option<usize> {
        if id == 0 {
            return None;
        }
        self.ctx.iter().position(|c| c.id == id)
    }

    fn blob_del(&mut self, id: u32) {
        if let Some(b) = self.blobs.as_mut().and_then(|t| t.remove(&id)) {
            self.blob_bytes -= b.size;
        }
        self.verified_flushes.evict_id(id);
        self.pending_direct.retain(|p| p.id != id);
    }

    fn invalidate_verified_flushes(&mut self) {
        self.verified_flushes.invalidate();
        self.pending_direct.clear();
    }

    fn promote_confirmed_direct(&mut self, confirmed_seq: u64, now_ns: u64) {
        while let Some(front) = self.pending_direct.front().copied() {
            if front.seq > confirmed_seq {
                break;
            }
            self.pending_direct.pop_front();
            if self.first_frame && front.gpu_gen == self.gpu_submit_gen && front.xfer_gen == self.transfer_2d_gen {
                self.verified_flushes.record(front.id, front.scan, front.gpu_gen, front.xfer_gen, now_ns);
            }
        }
    }

    /// The blobs the host holds, one line per 10 s while they change: `gpu: 10 s: host blobs N (M MiB), made +A unref'd
    /// +B, refused R` (R: the CREATE_BLOBs refused since the start; the first 32 each have a `virtio-gpu: blob ...
    /// refused` line naming the check). Against the guest's `oneios-gpu-memory` live count (and the sum of its own and
    /// wired MiB): the host holding more than the guest has live is blobs the guest released and the host kept; the same
    /// is the guest's own holding.
    fn blob_note(&mut self) {
        let now = time::monotonic_ns() / 1000;
        if self.blob_note_us == 0 {
            self.blob_note_us = now;
        }
        if now - self.blob_note_us < 10_000_000 {
            return;
        }
        if self.blobs_made != self.noted_made || self.blobs_unref != self.noted_unref {
            logi!(
                "gpu: {} s: host blobs {} ({} MiB), made +{} unref'd +{}, refused {}",
                (now - self.blob_note_us) / 1_000_000,
                self.blobs.as_ref().map_or(0, |t| t.len()),
                self.blob_bytes >> 20,
                self.blobs_made - self.noted_made,
                self.blobs_unref - self.noted_unref,
                BLOB_REFUSED.load(Ordering::Relaxed)
            );
        }
        if self.no_gpu_skips != self.noted_no_gpu_skips {
            logi!(
                "virtio-gpu: {} s: no_gpu_skips +{} (total {})",
                (now - self.blob_note_us) / 1_000_000,
                self.no_gpu_skips - self.noted_no_gpu_skips,
                self.no_gpu_skips
            );
            self.noted_no_gpu_skips = self.no_gpu_skips;
        }
        self.blob_note_us = now;
        self.noted_made = self.blobs_made;
        self.noted_unref = self.blobs_unref;
    }

    /// The copy of each scanout flush, one log line per 10 s while frames come: `display: 10 s: flushes N, copy mean X
    /// us max Y us (Z MiB)` and `display-damage:` (full/partial/invalid guest damage counts). Copies run outside `core`
    /// under `frame_io` so slow-lane work never stalls behind a display flush.
    fn flush_note_damage(&mut self, start_ns: u64, end_ns: u64, bytes: u64, valid: bool, full: bool) {
        self.flush_note.note_damage(start_ns, end_ns, bytes, valid, full);
    }
}

impl Gpu {
    fn dev(&self) -> Option<Arc<Virtio<Gpu>>> {
        self.dev.get()?.upgrade()
    }

    /// The display's pixels (display-format=): what a resource's host copy and a blob's flush are written in.
    fn display_format(&self) -> u32 {
        // 0: a display made before formats (B,G,R,X)
        self.board.frame().map_or(BGRX8, |d| if d.format != 0 { d.format } else { BGRX8 })
    }

    // ---- the ready rule ---------------------------------------------------------------------------------------------
    /// xh_pixels_lit of a B,G,R,X (or B,G,R,A) blob scanout read where it lies, in the guest's pages: a frame the
    /// display helper copies itself (the direct path) never reaches the display's own buffer, so that buffer cannot say
    /// whether it is lit. Before this, every session with direct frames read the stale buffer as black and
    /// session/ready waited the whole ready-content-wait (out/session-logs/2026-11-22/kbd-debug: the first frame at
    /// 4768.157 s, ready at 4888.240 s, "no frame with content in 120 s" while the helper showed iOS's frames). The same
    /// grid and level as pixels::lit.
    fn blob_lit(scan: &Scan, entries: &[Entry]) -> bool {
        let (w, h) = (scan.width, scan.height);
        let x0 = if w >= LIT_STEP { LIT_STEP / 2 } else { w / 2 };
        let y0 = if h >= LIT_STEP { LIT_STEP / 2 } else { h / 2 };
        let (mut seg, mut seg_start) = (0usize, 0u64); // the blob offset at which entries[seg] begins
        for y in (y0..h).step_by(LIT_STEP as usize) {
            for x in (x0..w).step_by(LIT_STEP as usize) {
                // rising: the segments walked once
                let at = scan.offset as u64 + y as u64 * scan.stride as u64 + x as u64 * 4;
                while seg < entries.len() && at >= seg_start + entries[seg].length as u64 {
                    seg_start += entries[seg].length as u64;
                    seg += 1;
                }
                if seg >= entries.len() {
                    return false;
                }
                if at + 4 > seg_start + entries[seg].length as u64 {
                    continue; // a pixel split between segments
                }
                if let Some(p) = guest(entries[seg].addr + (at - seg_start), 4) {
                    if p[0] > LIT_LEVEL || p[1] > LIT_LEVEL || p[2] > LIT_LEVEL {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// The guest's display driver also scans out the boot framebuffer itself (DroidVMVirtioGpuDisplay.cpp's `boot`
    /// resource: the kernel console until the compositor's first frame, and later whenever a blank or CPU-copied frame
    /// was drawn there). That picture is shown like any other, but it is the console's. A frame of a surface of the
    /// guest's own goes to the session's ready rule (ready.rs) with whether the display's frame now shows anything:
    /// backboardd's first frames are black, and the guest is ready (session/ready) at the first that is not
    /// (2026-11-15). Called before the frame is posted to the display helper, so that session/ready is there when the
    /// helper sees the frame. `first_frame` stops the calls once the rule has said yes.
    fn frame_shown_check(&self, entries: &[Entry], direct_scan: Option<&Scan>) -> bool {
        let boot = self.board.boot_framebuffer();
        if !entries.is_empty() && boot != 0 && entries[0].addr == boot {
            return false;
        }
        let lit = match direct_scan {
            Some(scan) => Gpu::blob_lit(scan, entries),
            None => self.board.frame().is_some_and(|d| d.lit()),
        };
        self.board.guest_frame(lit)
    }

    fn frame_shown(&self, c: &mut Core, entries: &[Entry], direct: bool) {
        if !c.first_frame && self.frame_shown_check(entries, direct.then_some(&c.scan)) {
            c.first_frame = true;
        }
    }

    // ---- flushes ---------------------------------------------------------------------------------------------------
    /// Copies a blob scanout rectangle from guest pages into xnuhost's frame under `frame_io` (no `core` lock held) and
    /// notifies the board.
    fn flush_copy_unlocked(&self, entries: &[Entry], scan: &Scan, rect: &Rect, row: &mut Vec<u8>) -> u32 {
        let Some(d) = self.board.frame() else { return RESP_OK_NODATA };
        let same = scan.format == FMT_BGRA || (scan.format == FMT_BGRX && !opaque_bgrx());
        // SAFETY: callers hold `frame_io` (only one flush writer at a time).
        let px = unsafe { d.bytes_mut() };
        row.resize(rect.w as usize * 4 + 4, 0);
        let mut status = RESP_OK_NODATA;
        for y in 0..rect.h {
            let to = (rect.y + y) as usize * d.stride as usize + rect.x as usize * 4;
            let n = rect.w as usize * 4;
            let at = scan.offset as u64 + (rect.y + y) as u64 * scan.stride as u64 + rect.x as u64 * 4;
            let into = if same { &mut px[to..to + n] } else { &mut row[..n] };
            if !segments_read(entries, at, into) {
                status = RESP_ERR_INVALID_PARAMETER;
                break;
            }
            if !same {
                convert(&mut px[to..to + n], row, scan.format, rect.w as usize);
            }
        }
        if status == RESP_OK_NODATA && rect.w != 0 && rect.h != 0 {
            self.board.flush(rect.x, rect.y, rect.w, rect.h);
        }
        status
    }

    /// Validates a blob flush under `core` and snapshots the `Arc<[Entry]>` + scanout parameters so all pixel copies
    /// and display posts run outside `core`.
    fn flush_blob_plan(&self, c: &mut Core, id: u32, rect: &Rect) -> OffLock {
        let Some(d) = self.board.frame() else { return OffLock::Done(RESP_OK_NODATA) };
        if id != c.scanout_resource || c.scan.width == 0 {
            return OffLock::Done(RESP_OK_NODATA);
        }
        if !rect.ok(c.scan.width, c.scan.height) {
            return OffLock::Done(RESP_ERR_INVALID_PARAMETER);
        }
        let (w, hgt) = rect.clip(d.width, d.height);
        if w == 0 || hgt == 0 {
            return OffLock::Done(RESP_OK_NODATA);
        }
        let start_ns = time::monotonic_ns();
        if !c.pending_direct.is_empty() {
            if let Some(confirmed) = self.board.confirmed_seq() {
                c.promote_confirmed_direct(confirmed, start_ns);
            }
        }
        if c.verified_flushes.can_skip(
            skip_same_no_gpu_flush(),
            c.first_frame,
            id,
            c.scan,
            c.gpu_submit_gen,
            c.transfer_2d_gen,
            start_ns,
        ) {
            c.no_gpu_skips += 1;
            return OffLock::Done(RESP_OK_NODATA);
        }
        let entries = c.blobs.as_ref().unwrap().get(&id).unwrap().entries.clone();
        crate::frame_path::flush(start_ns / 1000);
        let clipped = Rect { x: rect.x, y: rect.y, w, h: hgt };
        let full = rect.x == 0 && rect.y == 0 && w == d.width && hgt == d.height;
        if self.b.is_some() && (c.scan.format == FMT_BGRX || c.scan.format == FMT_BGRA) && self.board.direct() {
            c.display_seq += 1;
            if c.pending_direct.len() >= MAX_PENDING_DIRECT_FLUSHES {
                c.pending_direct.pop_front();
            }
            c.pending_direct.push_back(PendingDirectFlush {
                seq: c.display_seq,
                id,
                scan: c.scan,
                gpu_gen: c.gpu_submit_gen,
                xfer_gen: c.transfer_2d_gen,
            });
            return OffLock::FlushDirect {
                entries,
                id,
                scan: c.scan,
                rect: clipped,
                full,
                start_ns,
                seq: c.display_seq,
                gpu_gen: c.gpu_submit_gen,
                xfer_gen: c.transfer_2d_gen,
                need_first_frame: !c.first_frame,
            };
        }
        OffLock::FlushCopy {
            entries,
            id,
            scan: c.scan,
            frame: d,
            rect: *rect,
            clipped,
            full,
            start_ns,
            gpu_gen: c.gpu_submit_gen,
            xfer_gen: c.transfer_2d_gen,
            need_first_frame: !c.first_frame,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_flush_copy(
        &self,
        entries: &[Entry],
        id: u32,
        scan: &Scan,
        d: &Frame,
        rect: &Rect,
        clipped: &Rect,
        full: bool,
        start_ns: u64,
        gpu_gen: u64,
        xfer_gen: u64,
        need_first_frame: bool,
        gen: u64,
    ) -> u32 {
        let gbpp = format_bpp(scan.format) as u64;
        let mut copied = 0u64;
        let mut status = RESP_OK_NODATA;
        let _fio = (!self.offload_frames).then(|| lock(&self.frame_io));
        // The DRM back end: the rows go straight into the panel's next buffer (one copy a frame, not two: until
        // 2026-11-28 into xnuhost's frame, then from it into the buffer, and the flush waited for the flip before it).
        // The rectangle copied is the damage plus what that buffer missed; clipped to the scanout.
        let drm = self.board.scanout_write([rect.x, rect.y, clipped.w, clipped.h], &mut |view, [x, y, rw, rh]| {
            let r = Rect { x, y, w: rw, h: rh };
            let (rw, rh) = r.clip(scan.width.min(view.width), scan.height.min(view.height));
            if rw == 0 || rh == 0 {
                return true;
            }
            copied = rw as u64 * rh as u64 * gbpp;
            status = Gpu::rows_into(scan, entries, &Rect { x, y, w: rw, h: rh }, view, BGRX8);
            status == RESP_OK_NODATA
        });
        if drm.is_some() {
            drop(_fio);
            let shown = status == RESP_OK_NODATA && need_first_frame && self.frame_shown_check(entries, Some(scan));
            let end_ns = time::monotonic_ns();
            if self.offload_frames && (gen != self.gen.load(Ordering::Acquire) || self.stopping.load(Ordering::Acquire))
            {
                return RESP_ERR_UNSPEC;
            }
            let mut c = lock(&self.core);
            c.flush_note_damage(
                start_ns,
                end_ns,
                copied,
                status == RESP_OK_NODATA && clipped.w != 0 && clipped.h != 0,
                full,
            );
            if shown {
                c.first_frame = true;
            }
            if status == RESP_OK_NODATA && c.first_frame && c.gpu_submit_gen == gpu_gen && c.transfer_2d_gen == xfer_gen
            {
                c.verified_flushes.record(id, *scan, gpu_gen, xfer_gen, end_ns);
            }
            return status;
        }
        let status = Gpu::rows_into(scan, entries, clipped, d, self.display_format());
        drop(_fio);
        let end_ns = time::monotonic_ns();
        let live =
            !self.offload_frames || (gen == self.gen.load(Ordering::Acquire) && !self.stopping.load(Ordering::Acquire));
        if !live {
            return RESP_ERR_UNSPEC;
        }
        let shown = if status == RESP_OK_NODATA {
            // first: session/ready before the helper is told of the frame
            let s = need_first_frame && self.frame_shown_check(entries, None);
            self.board.flush(rect.x, rect.y, clipped.w, clipped.h);
            s
        } else {
            false
        };
        let mut c = lock(&self.core);
        c.flush_note_damage(
            start_ns,
            end_ns,
            clipped.w as u64 * clipped.h as u64 * gbpp,
            status == RESP_OK_NODATA && clipped.w != 0 && clipped.h != 0,
            full,
        );
        if shown {
            c.first_frame = true;
        }
        if status == RESP_OK_NODATA && c.first_frame && c.gpu_submit_gen == gpu_gen && c.transfer_2d_gen == xfer_gen {
            c.verified_flushes.record(id, *scan, gpu_gen, xfer_gen, end_ns);
        }
        status
    }

    /// The rows of a blob scanout's rectangle `rect` (inside the scanout and `d`) from the guest's pages into `d`, in
    /// `dformat`, the blob's segments walked once for the whole rectangle: rows lie at rising offsets. (Each row used to
    /// be read into a buffer of its own, the segment list searched from its start for every row: 3120 rows of a
    /// 1440x3120 frame over about 1100 segments of 16 KiB pages.) A half-float scanout is 8 bytes a pixel in the guest.
    fn rows_into(scan: &Scan, entries: &[Entry], rect: &Rect, d: &Frame, dformat: u32) -> u32 {
        let (w, hgt) = (rect.w, rect.h);
        if w == 0 || hgt == 0 {
            return RESP_OK_NODATA;
        }
        let gbpp = format_bpp(scan.format) as u64;
        let dbpp = pixels::bpp(dformat) as usize;
        // SAFETY: the device serializes frame writers with `frame_io` (acquired before `core` in offload mode, or around
        // the copy otherwise); a DRM buffer's view is written only by the writer display.rs gave it to.
        let px = unsafe { d.bytes_mut() };
        // The same layout in the guest and in `d` (half floats into half floats, B,G,R,X/A into B,G,R,X): a row is its
        // bytes, copied segment by segment, a pixel split between two segments too (no carry, no conversion call per
        // segment; YMGPwcca/OneiOS 8be9ec18). Every other pair goes through convert_to.
        let raw = (scan.format == FMT_RGBA16F && dformat == RGBA16F)
            || ((scan.format == FMT_BGRA || (scan.format == FMT_BGRX && !opaque_bgrx())) && dformat == BGRX8);
        if raw {
            let Some(start_byte) = (rect.y as usize).checked_mul(d.stride as usize) else {
                return RESP_ERR_INVALID_PARAMETER;
            };
            let Some(strip_dst) = px.get_mut(start_byte..) else {
                return RESP_ERR_INVALID_PARAMETER;
            };
            let ok = copy_raw_strip(scan, entries, rect, 0, hgt, d.width, d.stride, dbpp, strip_dst);
            wc_store_barrier();
            return if ok { RESP_OK_NODATA } else { RESP_ERR_INVALID_PARAMETER };
        }
        let (mut seg, mut seg_start) = (0usize, 0u64); // the blob offset at which entries[seg] begins
        for y in 0..hgt {
            let mut at = scan.offset as u64 + (rect.y + y) as u64 * scan.stride as u64 + rect.x as u64 * gbpp;
            let mut left = w as u64 * gbpp;
            let mut to = (rect.y + y) as usize * d.stride as usize + rect.x as usize * dbpp;
            let mut carry = [0u8; 8]; // a pixel split between two segments
            let mut have = 0usize;
            if at < seg_start {
                (seg, seg_start) = (0, 0); // not expected: rows only rise
            }
            while left > 0 {
                while seg < entries.len() && at >= seg_start + entries[seg].length as u64 {
                    seg_start += entries[seg].length as u64;
                    seg += 1;
                }
                if seg >= entries.len() {
                    return RESP_ERR_INVALID_PARAMETER;
                }
                let inside = at - seg_start;
                let n = (entries[seg].length as u64 - inside).min(left);
                let Some(from) = guest(entries[seg].addr + inside, n).filter(|_| n & 3 == 0) else {
                    return RESP_ERR_INVALID_PARAMETER;
                };
                let mut off = 0usize;
                if have != 0 {
                    off = (gbpp as usize - have).min(n as usize);
                    carry[have..have + off].copy_from_slice(&from[..off]);
                    have += off;
                    if have == gbpp as usize {
                        convert_to(&mut px[to..], dformat, &carry, scan.format, 1);
                        to += dbpp;
                        have = 0;
                    }
                }
                let whole = (n as usize - off) / gbpp as usize;
                let rest = n as usize - off - whole * gbpp as usize;
                convert_to(&mut px[to..], dformat, &from[off..], scan.format, whole);
                to += whole * dbpp;
                if rest != 0 {
                    let from_rest = off + whole * gbpp as usize;
                    carry[..rest].copy_from_slice(&from[from_rest..from_rest + rest]);
                    have = rest;
                }
                at += n;
                left -= n;
            }
        }
        wc_store_barrier();
        RESP_OK_NODATA
    }

    // ---- fences ----------------------------------------------------------------------------------------------------
    fn push_pending(&self, p: &Pending) {
        let Some(dev) = self.dev() else { return };
        let _g = dev.lock();
        if p.gen == self.gen.load(Ordering::Acquire) {
            dev.push(0, p.head, p.written); // a chain from before a reset is the old queue's
        }
    }

    /// Remove matching commands under the lanes lock, then notify the guest without it.
    /// A missing ring drains the whole context on teardown.
    fn retire(&self, ctx: u32, ring: Option<u32>, fence: u64) {
        let done = lock(&self.lanes).fences.take_completed(ctx, ring, fence);
        for p in done.into_pending() {
            self.push_pending(&p);
        }
        if ctx == 0 && ring == Some(0) && !self.stopping.load(Ordering::Acquire) {
            let confirmed = self.board.confirmed_seq().unwrap_or(fence);
            let now_ns = time::monotonic_ns();
            let mut c = lock(&self.core);
            if !c.pending_direct.is_empty() {
                c.promote_confirmed_direct(confirmed, now_ns);
            }
        }
    }

    fn hold(&self, p: Pending) {
        lock(&self.lanes).fences.push(p);
    }

    // ---- the commands ----------------------------------------------------------------------------------------------
    /// Validates and plans a 3D or blob command under `core`. Returns `None` when the command is 2D (or a 2D fallback
    /// resource in a 3D device), else `(off_lock_work, initial_resp_size)`.
    fn plan_3d(
        &self,
        c: &mut Core,
        h: &Hdr,
        body: &[u8],
        resp_max: usize,
        prepared: Option<Vec<gpu3d::Chunk>>,
    ) -> Option<(OffLock, usize)> {
        let b = self.b.as_deref();
        let left = body.len();
        let a = |i: usize| le::u32(body, i * 4);
        Some(match h.kind {
            CMD_GET_CAPSET_INFO => {
                if left < 8 || resp_max < HDR + 16 {
                    (OffLock::Done(RESP_ERR_INVALID_PARAMETER), HDR)
                } else {
                    (OffLock::GetCapsetInfo { index: a(0) }, HDR)
                }
            }
            CMD_GET_CAPSET => {
                if left < 8 {
                    (OffLock::Done(RESP_ERR_INVALID_PARAMETER), HDR)
                } else {
                    (OffLock::GetCapset { id: a(0), version: a(1) }, HDR)
                }
            }
            CMD_CTX_CREATE => {
                if left < 8 {
                    return Some((OffLock::Done(RESP_ERR_INVALID_PARAMETER), HDR));
                }
                let name_len = (left - 8).min(64).min(a(0) as usize);
                if b.is_none()
                    || h.ctx == 0
                    || c.ctx_find(h.ctx).is_some()
                    || c.creating_ctx.contains(&h.ctx)
                    || c.destroying_ctx.contains(&h.ctx)
                {
                    return Some((OffLock::Done(RESP_ERR_INVALID_CONTEXT_ID), HDR));
                }
                if c.ctx.len() + c.creating_ctx.len() >= MAX_CTX {
                    return Some((OffLock::Done(RESP_ERR_OUT_OF_MEMORY), HDR));
                }
                let mut name = [0u8; 64];
                name[..name_len].copy_from_slice(&body[8..8 + name_len]);
                let fast = name[..name_len].starts_with(b"xnu:backboardd");
                c.creating_ctx.insert(h.ctx);
                (
                    OffLock::CtxCreate {
                        ctx: h.ctx,
                        capset: a(1) & 0xff,
                        name,
                        name_len,
                        hint: [(a(1) >> 8) as u8, (a(1) >> 16) as u8, 0],
                        fast,
                        reset_gen: c.reset_gen,
                    },
                    HDR,
                )
            }
            CMD_CTX_DESTROY => {
                let Some(i) = c.ctx_find(h.ctx) else {
                    return Some((OffLock::Done(RESP_ERR_INVALID_CONTEXT_ID), HDR));
                };
                c.ctx.remove(i);
                c.destroying_ctx.insert(h.ctx);
                (OffLock::CtxDestroy { ctx: h.ctx }, HDR)
            }
            CMD_SUBMIT_3D => {
                if left < 8 {
                    return Some((OffLock::Done(RESP_ERR_INVALID_PARAMETER), HDR));
                }
                if c.ctx_find(h.ctx).is_none() {
                    return Some((OffLock::Done(RESP_ERR_INVALID_CONTEXT_ID), HDR));
                }
                let size = a(0) as usize;
                if size == 0 || size > left - 8 {
                    return Some((OffLock::Done(RESP_ERR_INVALID_PARAMETER), HDR));
                }
                b?;
                c.gpu_submit_gen = c.gpu_submit_gen.wrapping_add(1);
                c.invalidate_verified_flushes();
                (OffLock::Submit3d { ctx: h.ctx, hint: h.pad, off: HDR + 8, len: size }, HDR)
            }
            CMD_RESOURCE_CREATE_BLOB => return Some((self.plan_create_blob(c, h, body, prepared), HDR)),
            CMD_RESOURCE_MAP_BLOB => {
                if left < 16 || resp_max < HDR + 8 {
                    return Some((OffLock::Done(RESP_ERR_INVALID_PARAMETER), HDR));
                }
                let Some(bl) = c.blob(a(0)) else {
                    return Some((OffLock::Done(RESP_ERR_INVALID_RESOURCE_ID), HDR));
                };
                // Only what lies in the pool can be mapped: the guest maps pool base + offset from its own RAM.
                if bl.mem != gpu3d::BLOB_HOST3D || b.is_none() {
                    return Some((OffLock::Done(RESP_ERR_INVALID_PARAMETER), HDR));
                }
                (OffLock::MapBlob { res: a(0) }, HDR)
            }
            CMD_RESOURCE_UNMAP_BLOB => {
                if left < 4 {
                    return Some((OffLock::Done(RESP_ERR_INVALID_PARAMETER), HDR));
                }
                if c.blob(a(0)).is_some() {
                    (OffLock::Done(RESP_OK_NODATA), HDR)
                } else {
                    (OffLock::Done(RESP_ERR_INVALID_RESOURCE_ID), HDR)
                }
            }
            CMD_CTX_ATTACH_RESOURCE | CMD_CTX_DETACH_RESOURCE => {
                if left < 4 {
                    return Some((OffLock::Done(RESP_ERR_INVALID_PARAMETER), HDR));
                }
                let Some(ctx_idx) = c.ctx_find(h.ctx) else {
                    return Some((OffLock::Done(RESP_ERR_INVALID_CONTEXT_ID), HDR));
                };
                if c.blob(a(0)).is_none() {
                    return Some((OffLock::Done(RESP_ERR_INVALID_RESOURCE_ID), HDR));
                }
                let slow_ctx = !c.ctx[ctx_idx].fast;
                b?;
                (OffLock::Attach { ctx: h.ctx, res: a(0), on: h.kind == CMD_CTX_ATTACH_RESOURCE, slow_ctx }, HDR)
            }
            CMD_RESOURCE_UNREF => {
                if left < 4 {
                    return Some((OffLock::Done(RESP_ERR_INVALID_PARAMETER), HDR));
                }
                let id = a(0);
                c.blob(id)?; // a 2D resource, or nothing
                if c.scanout_resource == id {
                    c.scanout_resource = 0;
                    c.scan.width = 0;
                }
                c.blob_del(id);
                c.blobs_unref += 1;
                c.busy_blobs.insert(id);
                (OffLock::Unref3d { res: id }, HDR)
            }
            CMD_SET_SCANOUT_BLOB => {
                // scanout, resource, width, height, format, padding, strides[4], offsets[4]
                if left < 16 + 56 {
                    return Some((OffLock::Done(RESP_ERR_INVALID_PARAMETER), HDR));
                }
                let rect = Rect::decode(body);
                let v = |i: usize| le::u32(body, 16 + i * 4);
                if v(0) != 0 {
                    return Some((OffLock::Done(RESP_ERR_INVALID_SCANOUT_ID), HDR));
                }
                if v(1) == 0 {
                    c.scanout_resource = 0;
                    c.scan.width = 0;
                    return Some((OffLock::Done(RESP_OK_NODATA), HDR));
                }
                let Some(bl) = c.blob(v(1)).filter(|bl| !bl.entries.is_empty()) else {
                    return Some((OffLock::Done(RESP_ERR_INVALID_RESOURCE_ID), HDR));
                };
                let (w, hh, format, stride, offset) = (v(2), v(3), v(4), v(6), v(10));
                if !format_known(format) {
                    return Some((OffLock::Done(RESP_ERR_INVALID_PARAMETER), HDR));
                }
                let row = w as u64 * format_bpp(format) as u64;
                if w == 0
                    || hh == 0
                    || w > 16384
                    || hh > 16384
                    || (stride as u64) < row
                    || stride % format_bpp(format) != 0
                    || !rect.ok(w, hh)
                    || offset as u64 + (hh as u64 - 1) * stride as u64 + row > bl.size
                {
                    return Some((OffLock::Done(RESP_ERR_INVALID_PARAMETER), HDR));
                }
                if format == FMT_RGBA16F
                    && c.scan.format != FMT_RGBA16F
                    && HALF_SAID.fetch_add(1, Ordering::Relaxed) < 4
                {
                    logi!(
                        "display: the guest scans out half floats (R,G,B,A 16F, {}x{}, stride {}) onto a {} frame",
                        w,
                        hh,
                        stride,
                        pixels::name(self.display_format())
                    );
                }
                c.scanout_resource = v(1);
                c.scan = Scan { width: w, height: hh, format, stride, offset };
                (OffLock::Done(RESP_OK_NODATA), HDR)
            }
            CMD_RESOURCE_FLUSH => {
                if left < 20 {
                    return Some((OffLock::Done(RESP_ERR_INVALID_PARAMETER), HDR));
                }
                let rect = Rect::decode(body);
                let id = a(4);
                c.blob(id)?;
                (self.flush_blob_plan(c, id, &rect), HDR)
            }
            _ => return None,
        })
    }

    fn prepare_blob(&self, iov: &[Viov]) -> Option<PreparedBlob> {
        if !self.prepare_blobs {
            return None;
        }
        let b = self.b.as_deref()?;
        let len = virtio::readable_len(iov);
        if !(HDR + 32..=1 << 20).contains(&len) || virtio::writable_len(iov) < HDR {
            return None;
        }
        let mut header = [0; HDR];
        if virtio::read_chain(iov, 0, &mut header) != HDR || Hdr::decode(&header).kind != CMD_RESOURCE_CREATE_BLOB {
            return None;
        }
        let mut request = vec![0; len];
        if virtio::read_chain(iov, 0, &mut request) != len {
            return None;
        }
        let entries = preflight_blob_request(&request)?;
        let start = std::time::Instant::now();
        let chunks = b.prepare_guest_blob(&entries)?;
        let elapsed = start.elapsed().as_micros();
        let n = PREPARED_BLOBS.fetch_add(1, Ordering::Relaxed);
        if n == 0 || n % 1024 == 0 {
            logi!("virtio-gpu: prepared blob #{} outside the command lane ({} us)", n + 1, elapsed);
        }
        Some(PreparedBlob { request, chunks })
    }

    fn plan_create_blob(&self, c: &mut Core, h: &Hdr, body: &[u8], prepared: Option<Vec<gpu3d::Chunk>>) -> OffLock {
        let left = body.len();
        if left < 32 {
            return OffLock::Done(RESP_ERR_INVALID_PARAMETER);
        }
        let a = |i: usize| le::u32(body, i * 4);
        let (res, mem, flags, n) = (a(0), a(1), a(2), a(3)); // resource, blob_mem, blob_flags, nr_entries
        let (blob_id, size) = (le::u64(body, 16), le::u64(body, 24));
        if res == 0 || c.find(res).is_some() || c.blob(res).is_some() || c.busy_blobs.contains(&res) {
            return OffLock::Done(RESP_ERR_INVALID_RESOURCE_ID);
        }
        let guest_mem = mem == gpu3d::BLOB_GUEST || mem == gpu3d::BLOB_HOST3D_GUEST;
        let host = mem == gpu3d::BLOB_HOST3D || mem == gpu3d::BLOB_HOST3D_GUEST;
        let refuse = |why| refuse_blob(res, h.ctx, mem, flags, size, n, why);
        if !guest_mem && !host {
            return OffLock::Done(refuse(format_args!("no such blob memory")));
        }
        let max = BLOB_ENTRIES.load(Ordering::Relaxed);
        if size == 0 || n > max || (if guest_mem { n == 0 } else { n != 0 }) {
            return OffLock::Done(refuse(format_args!(
                "size or entry count (at most {max}; guest memory needs entries)"
            )));
        }
        if left - 32 < n as usize * 16 {
            return OffLock::Done(refuse(format_args!(
                "the request holds {} bytes of entries, not {}",
                left - 32,
                n as usize * 16
            )));
        }
        if host && c.ctx_find(h.ctx).is_none() {
            return OffLock::Done(RESP_ERR_INVALID_CONTEXT_ID);
        }
        if c.blobs.as_ref().is_some_and(|t| t.len() + c.busy_blobs.len() >= MAX_BLOBS) {
            return OffLock::Done(RESP_ERR_OUT_OF_MEMORY);
        }
        let slow_used = host && c.ctx_find(h.ctx).is_some_and(|i| !c.ctx[i].fast);
        let need_renderer = self.b.is_some() && (host || flags & gpu3d::BLOB_FLAG_GUEST_HANDLE != 0);
        c.busy_blobs.insert(res);
        OffLock::CreateBlob {
            ctx: h.ctx,
            res,
            mem,
            flags,
            blob_id,
            size,
            guest_mem,
            host,
            n,
            slow_used,
            need_renderer,
            reset_gen: c.reset_gen,
            prepared,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_create_blob(
        &self,
        body: &[u8],
        ctx: u32,
        res: u32,
        mem: u32,
        flags: u32,
        blob_id: u64,
        size: u64,
        guest_mem: bool,
        host: bool,
        n: u32,
        slow_used: bool,
        need_renderer: bool,
        reset_gen: u64,
        prepared: Option<Vec<gpu3d::Chunk>>,
    ) -> u32 {
        let mut entries_vec = Vec::new();
        if guest_mem {
            // The segments are guest RAM, whole host pages each (udmabuf takes nothing else), and cover the blob.
            entries_vec.reserve_exact(n as usize);
            let mut total = 0u64;
            for i in 0..n as usize {
                let e = Entry::decode(&body[32 + i * 16..]);
                if e.length == 0 || (e.addr | e.length as u64) & 0xfff != 0 {
                    lock(&self.core).busy_blobs.remove(&res);
                    return refuse_blob(
                        res,
                        ctx,
                        mem,
                        flags,
                        size,
                        n,
                        format_args!("entry {i} at {:#x}, {} bytes, is not whole 4 KiB pages", e.addr, e.length),
                    );
                }
                if xh_core::hooks::ram(e.addr, e.length as u64).is_none() {
                    lock(&self.core).busy_blobs.remove(&res);
                    return refuse_blob(
                        res,
                        ctx,
                        mem,
                        flags,
                        size,
                        n,
                        format_args!("entry {i} at {:#x}, {} bytes, is not guest RAM", e.addr, e.length),
                    );
                }
                total += e.length as u64;
                entries_vec.push(e);
            }
            if total < size {
                lock(&self.core).busy_blobs.remove(&res);
                return refuse_blob(res, ctx, mem, flags, size, n, format_args!("the entries hold {total} bytes"));
            }
        }
        let entries: BlobEntries = Arc::new(entries_vec);
        let mut made_renderer = false;
        if need_renderer {
            if self.stopping.load(Ordering::Acquire) {
                lock(&self.core).busy_blobs.remove(&res);
                return RESP_ERR_UNSPEC;
            }
            let b = self.b.as_deref().expect("a 3D device");
            let t0 = time::monotonic_ns();
            if let Some(chunks) = prepared {
                let wait0 = time::monotonic_ns();
                let _import = lock(&self.blob_import);
                let import_wait_us = time::monotonic_ns().saturating_sub(wait0) / 1000;
                let stale_pre = {
                    let c = lock(&self.core);
                    c.reset_gen != reset_gen || self.stopping.load(Ordering::Acquire)
                };
                if stale_pre {
                    lock(&self.core).busy_blobs.remove(&res);
                    return RESP_ERR_UNSPEC;
                }
                let d2k0 = time::monotonic_ns();
                let made =
                    b.commit_guest_blob(if host { ctx } else { 0 }, res, mem, flags, blob_id, size, &entries, chunks);
                let end_ns = time::monotonic_ns();
                let d2k_create_us = end_ns.saturating_sub(d2k0) / 1000;
                let total_us = end_ns.saturating_sub(t0) / 1000;
                if total_us > 100_000 {
                    logi!(
                        "gpu: slow blob res={} ctx={} size={} entries={}: total={} us \
                         (prepared outside lane; import_wait={} us d2k_create={} us)",
                        res,
                        ctx,
                        size,
                        n,
                        total_us,
                        import_wait_us,
                        d2k_create_us
                    );
                }
                match made {
                    Ok(()) => made_renderer = true,
                    Err(e) if host => {
                        lock(&self.core).busy_blobs.remove(&res);
                        return if e.0 == libc::ENOMEM { RESP_ERR_OUT_OF_MEMORY } else { RESP_ERR_UNSPEC };
                    }
                    Err(_) => {}
                }
            } else {
                // Build udmabufs unlocked so slow-lane allocations never block fast submissions, flushes, or drm2kgsl.
                let prepared = if !entries.is_empty() {
                    match b.prepare_blob(&entries) {
                        Ok(p) => Some(p),
                        Err(e) if host => {
                            lock(&self.core).busy_blobs.remove(&res);
                            return if e.0 == libc::ENOMEM { RESP_ERR_OUT_OF_MEMORY } else { RESP_ERR_UNSPEC };
                        }
                        Err(_) => None,
                    }
                } else {
                    Some(gpu3d::PreparedBlob::default())
                };
                if let Some(prep) = prepared {
                    let udmabuf_us = prep.prep_us;
                    let chunks_len = prep.chunks.len();
                    // Serialize slow blob registration on `blob_import` rather than `gpu_op` so fast-lane
                    // `CMD_SUBMIT_3D` / `submit_fence` calls never stall behind KGSL `MAP_USER_MEM` + IOMMU bind.
                    let wait0 = time::monotonic_ns();
                    let _import = lock(&self.blob_import);
                    let import_wait_us = time::monotonic_ns().saturating_sub(wait0) / 1000;
                    let stale_pre = {
                        let c = lock(&self.core);
                        c.reset_gen != reset_gen || self.stopping.load(Ordering::Acquire)
                    };
                    if stale_pre {
                        lock(&self.core).busy_blobs.remove(&res);
                        return RESP_ERR_UNSPEC;
                    }
                    let d2k0 = time::monotonic_ns();
                    let made = b.create_blob_prepared(
                        if host { ctx } else { 0 },
                        res,
                        mem,
                        flags,
                        blob_id,
                        size,
                        &entries,
                        prep,
                    );
                    let end_ns = time::monotonic_ns();
                    let d2k_create_us = end_ns.saturating_sub(d2k0) / 1000;
                    let total_us = end_ns.saturating_sub(t0) / 1000;
                    if total_us > 100_000 {
                        logi!(
                            "gpu: slow blob res={} ctx={} size={} entries={} chunks={}: total={} us \
                             (udmabuf={} us import_wait={} us d2k_create={} us)",
                            res,
                            ctx,
                            size,
                            n,
                            chunks_len,
                            total_us,
                            udmabuf_us,
                            import_wait_us,
                            d2k_create_us
                        );
                    }
                    match made {
                        Ok(()) => made_renderer = true,
                        Err(e) if host => {
                            lock(&self.core).busy_blobs.remove(&res);
                            return if e.0 == libc::ENOMEM { RESP_ERR_OUT_OF_MEMORY } else { RESP_ERR_UNSPEC };
                        }
                        Err(_) => {}
                    }
                }
            }
        }
        let stale = {
            let mut c = lock(&self.core);
            if c.reset_gen != reset_gen || self.stopping.load(Ordering::Acquire) {
                if !made_renderer {
                    c.busy_blobs.remove(&res);
                }
                true
            } else {
                c.busy_blobs.remove(&res);
                if let Some(t) = c.blobs.as_mut() {
                    t.insert(res, Blob { mem, size, entries, slow_used });
                }
                c.blob_bytes += size;
                c.blobs_made += 1;
                false
            }
        };
        if stale {
            if made_renderer {
                if let Some(b) = self.b.as_deref() {
                    let _op = lock(&self.gpu_op);
                    b.unref(res);
                }
                lock(&self.core).busy_blobs.remove(&res);
            }
            return RESP_ERR_UNSPEC;
        }
        RESP_OK_NODATA
    }

    fn command_2d(
        &self,
        c: &mut Core,
        h: &Hdr,
        body: &[u8],
        resp: &mut [u8],
        resp_size: &mut usize,
        row: &mut Vec<u8>,
    ) -> u32 {
        let left = body.len();
        let resp_max = resp.len();
        let a = |i: usize| le::u32(body, i * 4);
        match h.kind {
            CMD_GET_DISPLAY_INFO => {
                if resp_max < HDR + 16 * 24 {
                    return RESP_ERR_UNSPEC;
                }
                resp[HDR..HDR + 16 * 24].fill(0);
                for (i, v) in [0, 0, self.width, self.height, 1, 0].iter().enumerate() {
                    resp[HDR + i * 4..HDR + i * 4 + 4].copy_from_slice(&v.to_le_bytes());
                }
                *resp_size = HDR + 16 * 24;
                RESP_OK_DISPLAY_INFO
            }
            CMD_RESOURCE_CREATE_2D => {
                if left < 16 {
                    return RESP_ERR_INVALID_PARAMETER;
                }
                let (id, format, w, hh) = (a(0), a(1), a(2), a(3));
                if id == 0 || c.find(id).is_some() || c.blob(id).is_some() || c.busy_blobs.contains(&id) {
                    return RESP_ERR_INVALID_RESOURCE_ID;
                }
                if w == 0 || hh == 0 || w > 16384 || hh > 16384 || !format_known(format) {
                    return RESP_ERR_INVALID_PARAMETER;
                }
                if c.res.len() >= MAX_RES {
                    return RESP_ERR_OUT_OF_MEMORY;
                }
                let dformat = self.display_format();
                let dbpp = pixels::bpp(dformat);
                let mut pixels = Vec::new();
                if pixels.try_reserve_exact(w as usize * hh as usize * dbpp as usize).is_err() {
                    return RESP_ERR_OUT_OF_MEMORY;
                }
                pixels.resize(w as usize * hh as usize * dbpp as usize, 0);
                c.res.push(Resource { id, format, width: w, height: hh, pixels, dformat, dbpp, backing: Vec::new() });
                RESP_OK_NODATA
            }
            CMD_RESOURCE_UNREF => {
                if left < 4 {
                    return RESP_ERR_INVALID_PARAMETER;
                }
                let Some(i) = c.find(a(0)) else { return RESP_ERR_INVALID_RESOURCE_ID };
                if c.scanout_resource == a(0) {
                    c.scanout_resource = 0;
                }
                c.res.swap_remove(i);
                RESP_OK_NODATA
            }
            CMD_RESOURCE_ATTACH_BACKING => {
                if left < 8 {
                    return RESP_ERR_INVALID_PARAMETER;
                }
                let Some(i) = c.find(a(0)) else { return RESP_ERR_INVALID_RESOURCE_ID };
                let n = a(1);
                if n == 0 || n > MAX_BACKING || left - 8 < n as usize * 16 {
                    return RESP_ERR_INVALID_PARAMETER;
                }
                c.res[i].backing = (0..n as usize).map(|k| Entry::decode(&body[8 + k * 16..])).collect();
                RESP_OK_NODATA
            }
            CMD_RESOURCE_DETACH_BACKING => {
                if left < 4 {
                    return RESP_ERR_INVALID_PARAMETER;
                }
                let Some(i) = c.find(a(0)) else { return RESP_ERR_INVALID_RESOURCE_ID };
                c.res[i].backing = Vec::new();
                RESP_OK_NODATA
            }
            CMD_SET_SCANOUT => {
                if left < 24 {
                    return RESP_ERR_INVALID_PARAMETER;
                }
                let rect = Rect::decode(body);
                let (scanout, id) = (a(4), a(5));
                if scanout != 0 {
                    return RESP_ERR_INVALID_SCANOUT_ID;
                }
                if id == 0 {
                    c.scanout_resource = 0; // scanout disabled
                    return RESP_OK_NODATA;
                }
                let Some(i) = c.find(id) else { return RESP_ERR_INVALID_RESOURCE_ID };
                if !rect.ok(c.res[i].width, c.res[i].height) {
                    return RESP_ERR_INVALID_PARAMETER;
                }
                c.scanout_resource = id;
                c.scan.width = 0;
                RESP_OK_NODATA
            }
            CMD_TRANSFER_TO_HOST_2D => {
                if left < 28 {
                    return RESP_ERR_INVALID_PARAMETER;
                }
                let rect = Rect::decode(body);
                let (offset, id) = (le::u64(body, 16), a(6));
                let Some(i) = c.find(id) else { return RESP_ERR_INVALID_RESOURCE_ID };
                let r = &mut c.res[i];
                if !rect.ok(r.width, r.height) || r.backing.is_empty() {
                    return RESP_ERR_INVALID_PARAMETER;
                }
                let gbpp = format_bpp(r.format) as u64;
                row.resize(rect.w as usize * gbpp as usize, 0);
                let mut status = RESP_OK_NODATA;
                for y in 0..rect.h {
                    // `offset` is where the rectangle's first pixel is in the backing; rows follow at the resource's
                    // stride.
                    if !segments_read(&r.backing, offset + y as u64 * r.width as u64 * gbpp, row) {
                        status = RESP_ERR_INVALID_PARAMETER;
                        break;
                    }
                    let to = ((rect.y + y) as usize * r.width as usize + rect.x as usize) * r.dbpp as usize;
                    convert_to(&mut r.pixels[to..], r.dformat, row, r.format, rect.w as usize);
                }
                c.transfer_2d_gen = c.transfer_2d_gen.wrapping_add(1);
                c.invalidate_verified_flushes();
                status
            }
            CMD_RESOURCE_FLUSH => {
                if left < 20 {
                    return RESP_ERR_INVALID_PARAMETER;
                }
                let rect = Rect::decode(body);
                let id = a(4);
                let Some(i) = c.find(id) else { return RESP_ERR_INVALID_RESOURCE_ID };
                if !rect.ok(c.res[i].width, c.res[i].height) {
                    return RESP_ERR_INVALID_PARAMETER;
                }
                let d = self.board.frame();
                if let Some(d) =
                    d.filter(|_| id == c.scanout_resource && c.res[i].dbpp == pixels::bpp(self.display_format()))
                {
                    let (w, hgt) = rect.clip(d.width, d.height);
                    let r = &c.res[i];
                    let bpp = r.dbpp as usize;
                    let _fio = (!self.offload_frames).then(|| lock(&self.frame_io));
                    // SAFETY: `frame_io` (only one flush writer at a time) guards frame pixel stores.
                    let px = unsafe { d.bytes_mut() };
                    for y in 0..hgt as usize {
                        let (ry, n) = (rect.y as usize + y, w as usize * bpp);
                        let to = ry * d.stride as usize + rect.x as usize * bpp;
                        let from = (ry * r.width as usize + rect.x as usize) * bpp;
                        px[to..to + n].copy_from_slice(&r.pixels[from..from + n]);
                    }
                    wc_store_barrier();
                    drop(_fio);
                    let backing = std::mem::take(&mut c.res[i].backing);
                    self.frame_shown(c, &backing, false); // first: session/ready before the helper is told of the frame
                    c.res[i].backing = backing;
                    if w != 0 && hgt != 0 {
                        self.board.flush(rect.x, rect.y, w, hgt);
                    }
                }
                RESP_OK_NODATA
            }
            _ => RESP_ERR_UNSPEC,
        }
    }

    fn plan_command(
        &self,
        c: &mut Core,
        req: &[u8],
        resp: &mut [u8],
        resp_max: usize,
        row: &mut Vec<u8>,
        prepared: Option<Vec<gpu3d::Chunk>>,
    ) -> (OffLock, usize, bool) {
        let h = Hdr::decode(req);
        let body = &req[HDR..];
        let mut resp_size = HDR;
        if c.blobs.is_some() {
            c.blob_note();
            if let Some((op, sz)) = self.plan_3d(c, &h, body, resp_max, prepared) {
                let ctx_alive = h.ctx != 0 && h.kind != CMD_CTX_DESTROY && c.ctx_find(h.ctx).is_some();
                return (op, sz, ctx_alive);
            }
        }
        let status = self.command_2d(c, &h, body, &mut resp[..resp_max], &mut resp_size, row);
        let ctx_alive = h.ctx != 0 && h.kind != CMD_CTX_DESTROY && c.ctx_find(h.ctx).is_some();
        (OffLock::Done(status), resp_size, ctx_alive)
    }

    /// Synchronous 2D queue-0 handler (used when `self.b` is None).
    fn serve_2d(&self, iov: &[Viov]) -> u32 {
        let (req_size, resp_max) = (virtio::readable_len(iov), virtio::writable_len(iov));
        if !(HDR..=1 << 20).contains(&req_size) || resp_max < HDR {
            return 0;
        }
        let mut c = lock(&self.core);
        let mut s = std::mem::take(&mut c.scratch);
        s.req.clear();
        s.req.resize(req_size.div_ceil(4), 0);
        let req_bytes = &mut words_as_bytes(&mut s.req)[..req_size];
        virtio::read_chain(iov, 0, req_bytes);
        s.resp.clear();
        s.resp.resize(resp_max.max(4096), 0);
        let input = Hdr::decode(req_bytes);
        let mut resp_size = HDR;
        let status =
            self.command_2d(&mut c, &input, &req_bytes[HDR..], &mut s.resp[..resp_max], &mut resp_size, &mut s.row);
        self.answer(&input, status).encode(&mut s.resp);
        let resp_size = resp_size.min(resp_max);
        virtio::write_chain(iov, 0, &s.resp[..resp_size]);
        c.scratch = s;
        resp_size as u32
    }

    /// The cursor queue's chain: accepted, not drawn.
    fn serve_cursor(&self, iov: &[Viov]) -> u32 {
        let req_size = virtio::readable_len(iov);
        if !(HDR..=1 << 20).contains(&req_size) || virtio::writable_len(iov) < HDR {
            return 0;
        }
        let mut h = [0u8; HDR];
        virtio::read_chain(iov, 0, &mut h);
        let mut resp = [0u8; HDR];
        self.answer(&Hdr::decode(&h), RESP_OK_NODATA).encode(&mut resp);
        virtio::write_chain(iov, 0, &resp);
        HDR as u32
    }

    fn answer(&self, input: &Hdr, status: u32) -> Hdr {
        let mut out = Hdr { kind: status, ..Hdr::default() };
        if input.flags & FLAG_FENCE != 0 {
            out.flags = input.flags & (FLAG_FENCE | FLAG_RING_IDX);
            out.fence = input.fence;
            out.ctx = input.ctx;
            out.ring = input.ring;
        }
        out
    }

    fn teardown(&self, blocking: bool) {
        let mut c = if blocking {
            lock(&self.core)
        } else if let Ok(c) = self.core.try_lock() {
            c
        } else {
            return;
        };
        c.reset_gen = c.reset_gen.wrapping_add(1);
        c.res.clear();
        c.scanout_resource = 0;
        c.scan.width = 0;
        c.invalidate_verified_flushes();
        if c.no_gpu_skips > 0 {
            logi!("virtio-gpu: teardown: no_gpu_skips {}", c.no_gpu_skips);
            c.no_gpu_skips = 0;
            c.noted_no_gpu_skips = 0;
        }
        let Some(blobs) = c.blobs.as_mut() else {
            lock(&self.lanes).fences.clear();
            return;
        };
        let blob_ids: Vec<u32> = blobs.drain().map(|(id, _)| id).collect();
        let ctxs: Vec<u32> = c.ctx.drain(..).map(|x| x.id).collect();
        c.blob_bytes = 0;
        c.teardown_ctxs.extend(ctxs);
        c.teardown_blobs.extend(blob_ids);
        lock(&self.lanes).fences.clear(); // their chains were the old queue's
        if c.teardown_ctxs.is_empty() && c.teardown_blobs.is_empty() {
            return;
        }
        // In non-blocking `shutdown()`, only run renderer teardown here if `gpu_op` is uncontended (keeping
        // `core` and `gpu_op` deadlock-free via `try_lock`); otherwise `worker`'s stopping exit finishes `teardown(true)`.
        let _try_op;
        let (ctxs, blob_ids) = if blocking {
            (std::mem::take(&mut c.teardown_ctxs), std::mem::take(&mut c.teardown_blobs))
        } else {
            match self.gpu_op.try_lock() {
                Ok(op) => {
                    _try_op = op;
                    (std::mem::take(&mut c.teardown_ctxs), std::mem::take(&mut c.teardown_blobs))
                }
                Err(_) => return,
            }
        };
        drop(c);
        let _blocking_op = if blocking { Some(lock(&self.gpu_op)) } else { None };
        // Destroy contexts first so KGSL draw contexts detach and drain any in-flight GPU work before guest blobs are
        // unbound/freed on a device reset.
        if let Some(b) = self.b.as_deref() {
            for ctx in ctxs {
                b.ctx_destroy(ctx);
            }
            for id in blob_ids {
                b.unref(id);
            }
        }
    }

    // ---- the 3D device's control queue: its own threads --------------------------------------------------------------
    fn wake(&self, reset: bool) {
        {
            let mut l = lock(&self.lanes);
            l.kicks += 1;
            if reset {
                l.reset_requested = true;
            }
        }
        if let Some(fd) = &self.wake {
            let one = 1u64.to_ne_bytes();
            // SAFETY: writes 8 bytes of ours to our eventfd.
            let _ = xh_core::fd::retry(|| unsafe { libc::write(fd.as_raw_fd(), one.as_ptr().cast(), 8) });
        }
    }

    fn slow_pending(&self) -> bool {
        let l = lock(&self.lanes);
        l.slow_done != l.slow_queued
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_offlock(
        &self,
        op: OffLock,
        body: &[u8],
        resp: &mut [u8],
        resp_max: usize,
        resp_size: &mut usize,
        ctx_alive: &mut bool,
        gen: u64,
    ) -> u32 {
        match op {
            OffLock::Done(status) => status,
            OffLock::GetCapsetInfo { index } => {
                let mut info = [0u32; 4];
                if let Some(b) = self.b.as_deref() {
                    let _op = lock(&self.gpu_op);
                    if index < b.capset_count() {
                        if let Some((id, version, size)) = b.capset_info(index) {
                            info[..3].copy_from_slice(&[id, version, size]);
                        }
                    }
                }
                for (i, v) in info.iter().enumerate() {
                    resp[HDR + i * 4..HDR + i * 4 + 4].copy_from_slice(&v.to_le_bytes());
                }
                *resp_size = HDR + 16;
                RESP_OK_CAPSET_INFO
            }
            OffLock::GetCapset { id, version } => {
                let n = if let Some(b) = self.b.as_deref() {
                    let _op = lock(&self.gpu_op);
                    b.capset(id, version, &mut resp[HDR..resp_max])
                } else {
                    0
                };
                if n == 0 {
                    return RESP_ERR_INVALID_PARAMETER;
                }
                *resp_size = HDR + n;
                RESP_OK_CAPSET
            }
            OffLock::CtxCreate { ctx, capset, name, name_len, hint, fast, reset_gen } => {
                let b = self.b.as_deref().expect("a 3D device");
                let res = if self.stopping.load(Ordering::Acquire) {
                    Err(gpu3d::Errno(libc::ECANCELED))
                } else {
                    let _op = lock(&self.gpu_op);
                    let r = b.ctx_create(ctx, capset, &name[..name_len]);
                    if r.is_ok() {
                        b.hint(ctx, hint);
                    }
                    r
                };
                let stale = {
                    let mut c = lock(&self.core);
                    c.creating_ctx.remove(&ctx);
                    if res.is_err() {
                        false
                    } else if c.reset_gen != reset_gen || self.stopping.load(Ordering::Acquire) {
                        true
                    } else {
                        c.ctx.push(Ctx { id: ctx, fast });
                        *ctx_alive = true;
                        false
                    }
                };
                if let Err(e) = res {
                    return if e.0 == libc::ENOMEM { RESP_ERR_OUT_OF_MEMORY } else { RESP_ERR_UNSPEC };
                }
                if stale {
                    let _op = lock(&self.gpu_op);
                    b.ctx_destroy(ctx);
                    return RESP_ERR_UNSPEC;
                }
                RESP_OK_NODATA
            }
            OffLock::CtxDestroy { ctx } => {
                if let Some(b) = self.b.as_deref() {
                    b.ctx_destroy(ctx);
                }
                self.retire(ctx, None, 0); // its rings are gone: nothing would retire these
                lock(&self.core).destroying_ctx.remove(&ctx);
                RESP_OK_NODATA
            }
            OffLock::CreateBlob {
                ctx,
                res,
                mem,
                flags,
                blob_id,
                size,
                guest_mem,
                host,
                n,
                slow_used,
                need_renderer,
                reset_gen,
                prepared,
            } => self.finish_create_blob(
                body,
                ctx,
                res,
                mem,
                flags,
                blob_id,
                size,
                guest_mem,
                host,
                n,
                slow_used,
                need_renderer,
                reset_gen,
                prepared,
            ),
            OffLock::MapBlob { res } => {
                let b = self.b.as_deref().expect("a 3D device");
                let mapped = {
                    let _op = lock(&self.gpu_op);
                    b.map_blob(res).ok()
                };
                let Some((offset, info)) = mapped.filter(|&(o, _)| o <= u32::MAX as u64) else {
                    return RESP_ERR_INVALID_PARAMETER;
                };
                resp[HDR..HDR + 4].copy_from_slice(&(info | MAP_INFO_POOL).to_le_bytes());
                resp[HDR + 4..HDR + 8].copy_from_slice(&(offset as u32).to_le_bytes());
                *resp_size = HDR + 8;
                RESP_OK_MAP_INFO
            }
            OffLock::Attach { ctx, res, on, slow_ctx } => {
                let b = self.b.as_deref().expect("a 3D device");
                let wait0 = time::monotonic_ns();
                let (r, import_wait_us, attach_us) = {
                    let _import = lock(&self.blob_import);
                    let t1 = time::monotonic_ns();
                    let r = b.attach(ctx, res, on);
                    let t2 = time::monotonic_ns();
                    (r, t1.saturating_sub(wait0) / 1000, t2.saturating_sub(t1) / 1000)
                };
                let total_us = import_wait_us + attach_us;
                if total_us > 100_000 {
                    logi!(
                        "gpu: slow attach res={} ctx={} on={}: total={} us (import_wait={} us d2k_attach={} us)",
                        res,
                        ctx,
                        on,
                        total_us,
                        import_wait_us,
                        attach_us
                    );
                }
                match r {
                    Ok(()) => {
                        if slow_ctx {
                            if let Some(bl) = lock(&self.core).blobs.as_mut().and_then(|t| t.get_mut(&res)) {
                                bl.slow_used = true;
                            }
                        }
                        RESP_OK_NODATA
                    }
                    Err(_) => RESP_ERR_UNSPEC,
                }
            }
            OffLock::Unref3d { res } => {
                if let Some(b) = self.b.as_deref() {
                    b.unref(res);
                }
                lock(&self.core).busy_blobs.remove(&res);
                RESP_OK_NODATA
            }
            OffLock::FlushCopy {
                entries,
                id,
                scan,
                frame,
                rect,
                clipped,
                full,
                start_ns,
                gpu_gen,
                xfer_gen,
                need_first_frame,
            } => self.run_flush_copy(
                &entries,
                id,
                &scan,
                &frame,
                &rect,
                &clipped,
                full,
                start_ns,
                gpu_gen,
                xfer_gen,
                need_first_frame,
                gen,
            ),
            OffLock::Submit3d { .. } | OffLock::FlushDirect { .. } => unreachable!("handled in work()"),
        }
    }

    /// Serves a chain and answers it (now, or when its fence retires). With `may_wait`, a command that names a
    /// resource the slow lane may still be making is not answered: None, and the caller runs it again later.
    fn work(
        &self,
        scratch: &mut Scratch,
        head: u16,
        iov: &[Viov],
        gen: u64,
        may_wait: bool,
        prepared: Option<PreparedBlob>,
    ) -> Option<u32> {
        let mut raw = [0u8; HDR];
        let header =
            (self.offload_frames && prepared.is_none() && virtio::read_chain(iov, 0, &mut raw) == HDR).then_some(raw);
        let mut frame_io = header
            .map(|h| Hdr::decode(&h))
            .filter(|h| {
                matches!(h.kind, CMD_RESOURCE_FLUSH | CMD_SET_SCANOUT | CMD_SET_SCANOUT_BLOB | CMD_RESOURCE_UNREF)
            })
            .map(|_| lock(&self.frame_io));
        if (prepared.is_some() || self.offload_frames)
            && (gen != self.gen.load(Ordering::Acquire) || self.stopping.load(Ordering::Acquire))
        {
            return Some(RESP_ERR_UNSPEC);
        }
        let (req_size, resp_max) = (
            prepared.as_ref().map_or_else(|| virtio::readable_len(iov), |p| p.request.len()),
            virtio::writable_len(iov),
        );
        if !(HDR..=1 << 20).contains(&req_size) || resp_max < HDR {
            self.push_pending(&Pending { head, written: 0, ctx: 0, ring: 0, fence: 0, gen });
            return Some(0);
        }
        scratch.req.clear();
        scratch.req.resize(req_size.div_ceil(4), 0);
        let mut prepared_chunks = None;
        {
            let req_bytes = &mut words_as_bytes(&mut scratch.req)[..req_size];
            if let Some(PreparedBlob { request, chunks }) = prepared {
                req_bytes.copy_from_slice(&request);
                prepared_chunks = Some(chunks);
            } else {
                virtio::read_chain(iov, 0, req_bytes);
                if let Some(h) = header {
                    // Lock selection used these bytes. Never dispatch a second, different guest header.
                    req_bytes[..HDR].copy_from_slice(&h);
                }
            }
        }
        scratch.resp.clear();
        scratch.resp.resize(resp_max.max(4096), 0);
        let input = Hdr::decode(words_as_bytes(&mut scratch.req));
        let (op, mut resp_size, mut ctx_alive) = {
            let mut c = lock(&self.core);
            if prepared_chunks.is_some()
                && (gen != self.gen.load(Ordering::Acquire) || self.stopping.load(Ordering::Acquire))
            {
                return Some(RESP_ERR_UNSPEC);
            }
            let req_bytes = &words_as_bytes(&mut scratch.req)[..req_size];
            self.plan_command(&mut c, req_bytes, &mut scratch.resp, resp_max, &mut scratch.row, prepared_chunks)
        };
        // A command of the fast lane that names a resource or context the slow lane is still making or tearing down
        // waits for the slow lane's commands that came before it, and runs again.
        if may_wait
            && matches!(op, OffLock::Done(RESP_ERR_INVALID_RESOURCE_ID | RESP_ERR_INVALID_CONTEXT_ID))
            && self.slow_pending()
        {
            return None;
        }
        if !matches!(op, OffLock::FlushDirect { .. } | OffLock::FlushCopy { .. }) {
            drop(frame_io.take());
        }
        if let OffLock::FlushDirect {
            entries,
            id,
            scan,
            rect,
            full,
            start_ns,
            seq,
            gpu_gen,
            xfer_gen,
            need_first_frame,
        } = op
        {
            let live = || gen == self.gen.load(Ordering::Acquire) && !self.stopping.load(Ordering::Acquire);
            if self.offload_frames && !live() {
                return Some(RESP_ERR_UNSPEC);
            }
            // A frame for the helper: its flush is answered when the helper has it in the layer. Held before it is
            // posted (and `write_chain` + session/ready before hold/post), since the answer may come first.
            if need_first_frame && self.frame_shown_check(&entries, Some(&scan)) {
                lock(&self.core).first_frame = true;
            }
            let written = HDR.min(resp_max);
            self.answer(&input, RESP_OK_NODATA).encode(&mut scratch.resp);
            if self.offload_frames {
                let Some(dev) = self.dev() else { return Some(RESP_ERR_UNSPEC) };
                let _queue = dev.lock();
                if !live() {
                    return Some(RESP_ERR_UNSPEC);
                }
                virtio::write_chain(iov, 0, &scratch.resp[..written]);
            } else {
                virtio::write_chain(iov, 0, &scratch.resp[..written]);
            }
            let p = Pending { head, written: written as u32, ctx: 0, ring: 0, fence: seq, gen };
            self.hold(p);
            let done = self.done.get().expect("the device's done");
            let posted = (!self.offload_frames || live())
                && self.board.post(
                    &entries,
                    scan.offset as u64,
                    scan.stride,
                    scan.width,
                    scan.height,
                    [rect.x, rect.y, rect.w, rect.h],
                    seq,
                    done,
                );
            let ok = if !posted {
                let status = if !self.offload_frames || live() {
                    let _fio = (!self.offload_frames).then(|| lock(&self.frame_io));
                    self.flush_copy_unlocked(&entries, &scan, &rect, &mut scratch.row)
                } else {
                    RESP_ERR_UNSPEC
                };
                self.retire(0, Some(0), seq);
                status == RESP_OK_NODATA
            } else {
                true
            };
            let end_ns = time::monotonic_ns();
            if !self.offload_frames || live() {
                let bytes = rect.w as u64 * rect.h as u64 * format_bpp(scan.format) as u64;
                let mut c = lock(&self.core);
                c.flush_note_damage(start_ns, end_ns, bytes, ok && rect.w != 0 && rect.h != 0, full);
                if !posted {
                    c.pending_direct.retain(|p| p.seq != seq);
                    if ok && c.first_frame && c.gpu_submit_gen == gpu_gen && c.transfer_2d_gen == xfer_gen {
                        c.verified_flushes.record(id, scan, gpu_gen, xfer_gen, end_ns);
                    }
                }
            }
            return Some(RESP_OK_NODATA);
        }
        if let OffLock::Submit3d { ctx, hint, off, len } = op {
            let b = self.b.as_deref().expect("a 3D device");
            let want_hold = input.flags & FLAG_FENCE != 0 && input.flags & FLAG_RING_IDX != 0 && ctx_alive;
            let written = HDR.min(resp_max);
            let cmds = &words_as_bytes(&mut scratch.req)[off..off + len];
            let p = Pending {
                head,
                written: written as u32,
                ctx: input.ctx,
                ring: input.ring as u32,
                fence: input.fence,
                gen,
            };
            let _op = lock(&self.gpu_op);
            b.hint(ctx, hint); // the submitting task's role, QoS and frame deadline
            if b.submit(ctx, cmds).is_err() {
                drop(_op);
                self.answer(&input, RESP_ERR_UNSPEC).encode(&mut scratch.resp);
                virtio::write_chain(iov, 0, &scratch.resp[..written]);
                self.push_pending(&p);
                return Some(RESP_ERR_UNSPEC);
            }
            self.answer(&input, RESP_OK_NODATA).encode(&mut scratch.resp);
            virtio::write_chain(iov, 0, &scratch.resp[..written]);
            if !want_hold || self.stopping.load(Ordering::Acquire) {
                drop(_op);
                self.push_pending(&p);
                return Some(RESP_OK_NODATA);
            }
            // Keep submit + submit_fence under one `gpu_op` hold so slow work cannot cut between them.
            self.hold(p);
            if b.submit_fence(input.ctx, input.ring as u32, input.fence).is_err() {
                self.retire(input.ctx, Some(input.ring as u32), input.fence);
            }
            return Some(RESP_OK_NODATA);
        }
        let body = &words_as_bytes(&mut scratch.req)[HDR..req_size];
        let status = self.execute_offlock(op, body, &mut scratch.resp, resp_max, &mut resp_size, &mut ctx_alive, gen);
        drop(frame_io);
        self.answer(&input, status).encode(&mut scratch.resp);
        let written = resp_size.min(resp_max);
        if self.offload_frames {
            let Some(dev) = self.dev() else { return Some(RESP_ERR_UNSPEC) };
            let _queue = dev.lock();
            if gen != self.gen.load(Ordering::Acquire) || self.stopping.load(Ordering::Acquire) {
                return Some(RESP_ERR_UNSPEC);
            }
            virtio::write_chain(iov, 0, &scratch.resp[..written]);
        } else {
            virtio::write_chain(iov, 0, &scratch.resp[..written]);
        }
        // A command fenced on a context's ring is returned when the ring passes the fence; any other at once (a fence
        // on the device's own ring has nothing to wait for: the 2D commands are done when they return).
        let hold = written > 0
            && status < RESP_ERR_UNSPEC
            && input.flags & FLAG_FENCE != 0
            && input.flags & FLAG_RING_IDX != 0
            && ctx_alive;
        let p =
            Pending { head, written: written as u32, ctx: input.ctx, ring: input.ring as u32, fence: input.fence, gen };
        if !hold {
            self.push_pending(&p);
            return Some(status);
        }
        self.hold(p);
        if self.stopping.load(Ordering::Acquire) {
            self.retire(input.ctx, Some(input.ring as u32), input.fence);
            return Some(status);
        }
        // May retire it before it returns. A refused fence is retired here.
        let b = self.b.as_deref().expect("a 3D device");
        let _op = lock(&self.gpu_op);
        if b.submit_fence(input.ctx, input.ring as u32, input.fence).is_err() {
            self.retire(input.ctx, Some(input.ring as u32), input.fence);
        }
        Some(status)
    }

    /// The fast lane's claim on `core`: from its first command to the ring's end, dropped while it waits for the slow
    /// lane. A mutex is not fair: the slow lane's thread, unlocking and locking it again on its own CPU between an
    /// app's blobs, mostly won it back, and a frame of the render server waited for several blobs, not one. And between
    /// two commands of the fast lane's thread (the lane choice of an app's next blob, then the render server's submit)
    /// the slow lane took the next blob's turn.
    fn fast_want(&self, on: bool) {
        let mut l = lock(&self.lanes);
        if on {
            l.fast_waiting += 1;
        } else {
            l.fast_waiting -= 1;
            if l.fast_waiting == 0 {
                self.slow_cv.notify_all();
            }
        }
    }

    /// Whether a command is the slow lane's: a non-render-server context's command, or a ctx-0 `CMD_RESOURCE_UNREF`
    /// for a resource that a slow context created or attached (even if the slow lane is currently idle), or for an
    /// unknown resource while slow-lane work is pending. Routing those unrefs onto the slow lane preserves FIFO order
    /// after queued slow `SUBMIT_3D` / `DETACH` and keeps slow KGSL unbinds/frees off the fast lane, without stalling the
    /// fast lane's own blobs (`backboardd`). Context creation stays in the fast lane (it decides the lane of what
    /// follows).
    fn slow_lane(&self, h: &Hdr, chain: &[Viov]) -> bool {
        if h.kind == CMD_CTX_CREATE {
            return false;
        }
        if h.ctx == 0 {
            if h.kind != CMD_RESOURCE_UNREF {
                return false;
            }
            let Some(res_id) = peek_body_u32(chain) else { return false };
            let c = lock(&self.core);
            return match c.blob(res_id) {
                Some(bl) => bl.slow_used,
                None => self.slow_pending() && c.find(res_id).is_none(), // not a 2D resource: may be a slow CREATE_BLOB still queued
            };
        }
        let mut c = lock(&self.core);
        let slow = c.ctx.iter().find(|x| x.id == h.ctx).is_some_and(|x| !x.fast);
        if slow && (h.kind == CMD_CTX_ATTACH_RESOURCE || h.kind == CMD_CTX_DETACH_RESOURCE) {
            if let Some(res_id) = peek_body_u32(chain) {
                if let Some(bl) = c.blobs.as_mut().and_then(|t| t.get_mut(&res_id)) {
                    bl.slow_used = true;
                }
            }
        }
        slow
    }
}

/// The header of a chain, read without taking it (None: shorter than a header).
fn peek_hdr(iov: &[Viov]) -> Option<Hdr> {
    let mut h = [0u8; HDR];
    (virtio::read_chain(iov, 0, &mut h) == HDR).then(|| Hdr::decode(&h))
}

/// First 32-bit word of a command's body (resource_id for UNREF / ATTACH / DETACH), read without taking the chain.
fn peek_body_u32(iov: &[Viov]) -> Option<u32> {
    let mut buf = [0u8; HDR + 4];
    (virtio::read_chain(iov, 0, &mut buf) == HDR + 4).then(|| le::u32(&buf, HDR))
}

/// Extracts `(mem, nr_entries, size)` from a `CMD_RESOURCE_CREATE_BLOB` chain without consuming it.
fn peek_blob_meta(iov: &[Viov]) -> Option<(u32, u32, u64)> {
    let mut buf = [0u8; HDR + 32];
    if virtio::read_chain(iov, 0, &mut buf) != HDR + 32 || Hdr::decode(&buf[..HDR]).kind != CMD_RESOURCE_CREATE_BLOB {
        return None;
    }
    Some((le::u32(&buf, HDR + 4), le::u32(&buf, HDR + 12), le::u64(&buf, HDR + 24)))
}

/// Whether a fast-lane `CMD_RESOURCE_CREATE_BLOB` should release `fast_want` and pre-prepare its `udmabuf`s outside
/// `core`/`lanes` (multi-chunk or >= 4 MiB guest blobs whose ioctls can stall `slow_worker` and fast submissions).
fn fast_blob_needs_prep(mem: u32, entries: u32, size: u64) -> bool {
    mem == gpu3d::BLOB_HOST3D_GUEST && (entries > 1 || size >= 4 << 20)
}

/// Extracts the referenced resource ID from a control-queue command chain when it failed with
/// `RESP_ERR_INVALID_RESOURCE_ID`, so the fast lane can wake as soon as that specific resource is registered instead
/// of draining every unrelated slow-lane `create_blob` queued behind it. Returns `None` for create commands or
/// unrecognized/truncated chains (which fall back to the `slow_done >= before` bound).
fn missing_resource_id(iov: &[Viov]) -> Option<u32> {
    let mut buf = [0u8; HDR + 28];
    let n = virtio::read_chain(iov, 0, &mut buf);
    if n < HDR {
        return None;
    }
    let h = Hdr::decode(&buf[..HDR]);
    let body = &buf[HDR..n];
    let u32_at = |off: usize| (body.len() >= off + 4).then(|| le::u32(body, off));
    let id = match h.kind {
        CMD_CTX_ATTACH_RESOURCE
        | CMD_CTX_DETACH_RESOURCE
        | CMD_RESOURCE_MAP_BLOB
        | CMD_RESOURCE_UNMAP_BLOB
        | CMD_RESOURCE_UNREF
        | CMD_RESOURCE_ATTACH_BACKING
        | CMD_RESOURCE_DETACH_BACKING => u32_at(0)?,
        CMD_RESOURCE_FLUSH => u32_at(16)?,
        CMD_SET_SCANOUT | CMD_SET_SCANOUT_BLOB => u32_at(20)?,
        CMD_TRANSFER_TO_HOST_2D => u32_at(24)?,
        _ => return None,
    };
    (id != 0).then_some(id)
}

/// Extracts the created resource ID from `CMD_RESOURCE_CREATE_BLOB` or `CMD_RESOURCE_CREATE_2D` so `slow_worker` can
/// hand the `core` baton straight back to a waiting fast-lane command as soon as its target resource is registered.
fn created_resource_id(iov: &[Viov]) -> Option<u32> {
    let mut buf = [0u8; HDR + 4];
    if virtio::read_chain(iov, 0, &mut buf) < HDR + 4 {
        return None;
    }
    let kind = le::u32(&buf, 0);
    if kind == CMD_RESOURCE_CREATE_BLOB || kind == CMD_RESOURCE_CREATE_2D {
        let id = le::u32(&buf, HDR);
        (id != 0).then_some(id)
    } else {
        None
    }
}

static PREPARED_BLOBS: AtomicU64 = AtomicU64::new(0);

fn preflight_blob_request(request: &[u8]) -> Option<Vec<Entry>> {
    preflight_blob_request_with(request, |e| xh_core::hooks::ram(e.addr, u64::from(e.length)).is_some())
}

fn preflight_blob_request_with(request: &[u8], ram_contains: impl Fn(Entry) -> bool) -> Option<Vec<Entry>> {
    if !(HDR + 32..=1 << 20).contains(&request.len()) || Hdr::decode(request).kind != CMD_RESOURCE_CREATE_BLOB {
        return None;
    }
    let body = &request[HDR..];
    let (res, mem, n) = (le::u32(body, 0), le::u32(body, 4), le::u32(body, 12));
    let size = le::u64(body, 24);
    if res == 0 || mem != gpu3d::BLOB_HOST3D_GUEST || n == 0 || n > BLOB_ENTRIES.load(Ordering::Relaxed) || size == 0 {
        return None;
    }
    let bytes = body.get(32..32 + n as usize * 16)?;
    let mut entries = Vec::with_capacity(n as usize);
    let mut total = 0;
    for bytes in bytes.chunks_exact(16) {
        let e = Entry::decode(bytes);
        if e.length == 0 || (e.addr | u64::from(e.length)) & 0xfff != 0 || !ram_contains(e) {
            return None;
        }
        total += u64::from(e.length);
        entries.push(e);
    }
    (total >= size).then_some(entries)
}

fn slow_worker(dev: Arc<Virtio<Gpu>>) {
    let g = dev.device();
    let mut scratch = Scratch::default();
    loop {
        let job = {
            let mut l = lock(&g.lanes);
            loop {
                if g.stopping.load(Ordering::Acquire) {
                    return;
                }
                if let Some(j) = l.slow.pop_front() {
                    break j;
                }
                l = g.slow_cv.wait(l).unwrap_or_else(|e| e.into_inner());
            }
        };
        if g.stopping.load(Ordering::Acquire) {
            return;
        }
        let current = {
            let _d = dev.lock();
            job.gen == g.gen.load(Ordering::Acquire) // a chain from before a reset is the old queue's: dropped
        };
        let mut created_res = None;
        if current {
            // The ioctl allocation may block; do it before waiting for the serialized renderer/core.
            let prepared = g.prepare_blob(&job.iov);
            let prepared_res = prepared.as_ref().map(|p| le::u32(&p.request, HDR));
            {
                let mut l = lock(&g.lanes);
                while l.fast_waiting != 0 {
                    if g.stopping.load(Ordering::Acquire) {
                        return;
                    }
                    l = g.slow_cv.wait(l).unwrap_or_else(|e| e.into_inner()); // the fast lane first
                }
            }
            if g.stopping.load(Ordering::Acquire) {
                return;
            }
            let status = g.work(&mut scratch, job.head, &job.iov, job.gen, false, prepared);
            created_res = match prepared_res {
                Some(id) if status == Some(RESP_OK_NODATA) => Some(id),
                Some(_) => None,
                None => created_resource_id(&job.iov),
            };
        }
        let mut l = lock(&g.lanes);
        l.slow_done += 1;
        if l.fast_wait_active
            && ((l.fast_wait_res != 0 && created_res == Some(l.fast_wait_res)) || l.slow_done >= l.fast_wait_before)
        {
            l.fast_wait_active = false;
            l.fast_wait_res = 0;
            l.fast_waiting += 1;
        }
        g.slow_cv.notify_all();
        g.idle.notify_all();
    }
}

fn worker(dev: Arc<Virtio<Gpu>>) {
    let g = dev.device();
    let wake = g.wake.as_ref().expect("the 3D device's eventfd").as_raw_fd();
    let mut iov = vec![Viov::EMPTY; WORKER_IOV];
    let mut scratch = Scratch::default();
    loop {
        if g.stopping.load(Ordering::Acquire) {
            break;
        }
        let mut count = [0u8; 8];
        // SAFETY: reads 8 bytes into ours from our eventfd.
        let r = unsafe { libc::read(wake, count.as_mut_ptr().cast(), 8) };
        if r < 0 && xh_core::sys::errno() != libc::EINTR {
            break;
        }
        if g.stopping.load(Ordering::Acquire) {
            break;
        }
        let (upto, reset, batch_gen) = {
            // In offload mode, a reset while display I/O is blocked returns to teardown before popping new work.
            // Snapshot the reset bit and its generation together (reset() holds the device lock).
            let _d = g.offload_frames.then(|| dev.lock());
            let mut l = lock(&g.lanes);
            let reset = std::mem::take(&mut l.reset_requested);
            (l.kicks, reset, g.gen.load(Ordering::Acquire))
        };
        g.fast_want(true);
        if reset {
            let _frame_io = g.offload_frames.then(|| lock(&g.frame_io));
            g.teardown(true);
        }
        loop {
            if g.stopping.load(Ordering::Acquire) {
                break;
            }
            let (gen, popped) = {
                let _d = dev.lock();
                let gen = g.gen.load(Ordering::Acquire);
                if g.offload_frames && gen != batch_gen {
                    break;
                }
                (gen, dev.pop(0, &mut iov))
            };
            let Some((head, n)) = popped else { break };
            let chain = &iov[..n];
            let hdr = peek_hdr(chain);
            if hdr.is_some_and(|h| g.slow_lane(&h, chain)) {
                let mut l = lock(&g.lanes);
                l.slow.push_back(SlowJob { head, gen, iov: chain.to_vec() });
                l.slow_queued += 1;
                g.slow_cv.notify_all();
                continue;
            }
            let prepared = if g.prepare_blobs
                && hdr.is_some_and(|h| h.kind == CMD_RESOURCE_CREATE_BLOB)
                && peek_blob_meta(chain).is_some_and(|(mem, entries, size)| fast_blob_needs_prep(mem, entries, size))
            {
                g.fast_want(false);
                let prep = g.prepare_blob(chain);
                g.fast_want(true);
                prep
            } else {
                None
            };
            if g.work(&mut scratch, head, chain, gen, true, prepared).is_none() {
                let wanted_res = missing_resource_id(chain);
                let mut handed_back = false;
                {
                    // Strict `core -> lanes` lock order: atomically check if `wanted_res` is already registered before
                    // yielding `fast_waiting` to `slow_worker`. Read `slow_queued` here, not before every fast command
                    // (a lock and unlock of `lanes` per command saved: YMGPwcca/OneiOS 8be9ec18).
                    let c = lock(&g.core);
                    let already = wanted_res.is_some_and(|id| c.blob(id).is_some() || c.find(id).is_some());
                    let mut l = lock(&g.lanes);
                    if already || l.slow_done >= l.slow_queued {
                        handed_back = true;
                    } else {
                        l.fast_wait_active = true;
                        l.fast_wait_res = wanted_res.unwrap_or(0);
                        l.fast_wait_before = l.slow_queued;
                        l.fast_waiting -= 1;
                        if l.fast_waiting == 0 {
                            g.slow_cv.notify_all();
                        }
                        drop(c); // drop `core` before waiting on `slow_cv`
                        while l.fast_wait_active {
                            if g.stopping.load(Ordering::Acquire) {
                                break;
                            }
                            l = g.slow_cv.wait(l).unwrap_or_else(|e| e.into_inner());
                        }
                        if l.fast_wait_active {
                            l.fast_wait_active = false;
                            l.fast_wait_res = 0;
                        } else {
                            // `slow_worker` already restored `l.fast_waiting += 1` before dropping `lanes`.
                            handed_back = true;
                        }
                    }
                }
                if !handed_back {
                    g.fast_want(true);
                }
                if g.stopping.load(Ordering::Acquire) {
                    break;
                }
                g.work(&mut scratch, head, chain, gen, false, None);
            }
        }
        g.fast_want(false);
        let mut l = lock(&g.lanes);
        l.served = upto;
        g.idle.notify_all();
    }
    if g.stopping.load(Ordering::Acquire) {
        let _frame_io = g.offload_frames.then(|| lock(&g.frame_io));
        g.teardown(true);
        g.slow_cv.notify_all();
        g.idle.notify_all();
    }
}

impl virtio::Device for Gpu {
    fn handle(&self, _dev: &Virtio<Self>, queue: u32, _head: u16, iov: &[Viov]) -> Option<u32> {
        Some(if queue == 0 { self.serve_2d(iov) } else { self.serve_cursor(iov) })
    }

    fn config_read(&self, _dev: &Virtio<Self>, offset: u32, _size: u32) -> u32 {
        // events_read, events_clear, num_scanouts = 1, num_capsets
        match offset {
            8 => 1,
            12 => self.b.as_deref().map_or(0, |b| b.capset_count()),
            _ => 0,
        }
    }

    fn reset(&self, _dev: &Virtio<Self>) {
        if self.b.is_none() {
            self.teardown(true);
            return;
        }
        // With the device's lock held: the queues are already gone; the worker forgets the rest before its next
        // command.
        self.gen.fetch_add(1, Ordering::AcqRel);
        self.wake(true);
    }

    fn kick(&self, _dev: &Virtio<Self>, _queue: u32) {
        if !self.stopping.load(Ordering::Acquire) {
            self.wake(false);
        }
    }
}

/// The 2D virtio-gpu device at `base` (0: not on the MMIO bus), its display `width` x `height`.
pub fn create(base: u64, spi: u32, width: u32, height: u32) -> Option<GpuDev> {
    create_with(base, spi, width, height, None, Arc::new(Machine))
}

/// The virtio-gpu device with 3D (features VIRGL, RESOURCE_BLOB, CONTEXT_INIT, CREATE_GUEST_HANDLE; capsets from
/// `b`). With `b` None it is [`create`]'s 2D device.
pub fn create_3d(base: u64, spi: u32, width: u32, height: u32, b: Option<Box<dyn Gpu3d>>) -> Option<GpuDev> {
    create_with(base, spi, width, height, b, Arc::new(Machine))
}

/// Opt in to preparing KGSL DMA-BUF resources in the slow worker outside the serialized renderer.
pub fn create_3d_preparing_blobs(
    base: u64,
    spi: u32,
    width: u32,
    height: u32,
    b: Option<Box<dyn Gpu3d>>,
) -> Option<GpuDev> {
    create_in_mode(virtio::Registry::global(), base, spi, width, height, b, Arc::new(Machine), true)
}

/// [`create_3d`] on a given board (a test's).
pub fn create_with(
    base: u64,
    spi: u32,
    width: u32,
    height: u32,
    b: Option<Box<dyn Gpu3d>>,
    board: Arc<dyn Board>,
) -> Option<GpuDev> {
    create_in(virtio::Registry::global(), base, spi, width, height, b, board)
}

/// [`create_with`] on a registry of the test's own.
pub fn create_in(
    registry: &virtio::Registry,
    base: u64,
    spi: u32,
    width: u32,
    height: u32,
    b: Option<Box<dyn Gpu3d>>,
    board: Arc<dyn Board>,
) -> Option<GpuDev> {
    create_in_mode(registry, base, spi, width, height, b, board, false)
}

#[allow(clippy::too_many_arguments)]
fn create_in_mode(
    registry: &virtio::Registry,
    base: u64,
    spi: u32,
    width: u32,
    height: u32,
    b: Option<Box<dyn Gpu3d>>,
    board: Arc<dyn Board>,
    prepare_blobs: bool,
) -> Option<GpuDev> {
    create_in_modes(registry, base, spi, width, height, b, board, prepare_blobs, false)
}

/// Offload blob scanout I/O from core with the same guest display format and sync contract.
pub fn create_3d_offloading_frames(
    base: u64,
    spi: u32,
    width: u32,
    height: u32,
    b: Option<Box<dyn Gpu3d>>,
    prepare_blobs: bool,
) -> Option<GpuDev> {
    create_in_modes(virtio::Registry::global(), base, spi, width, height, b, Arc::new(Machine), prepare_blobs, true)
}

#[allow(clippy::too_many_arguments)]
fn create_in_modes(
    registry: &virtio::Registry,
    base: u64,
    spi: u32,
    width: u32,
    height: u32,
    b: Option<Box<dyn Gpu3d>>,
    board: Arc<dyn Board>,
    prepare_blobs: bool,
    offload_frames: bool,
) -> Option<GpuDev> {
    let three_d = b.is_some();
    let wake = if three_d {
        // SAFETY: a new eventfd of ours.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
        if fd < 0 {
            return None;
        }
        // SAFETY: as above.
        Some(unsafe { OwnedFd::from_raw_fd(fd) })
    } else {
        None
    };
    let core = Core {
        res: Vec::new(),
        scanout_resource: 0,
        first_frame: false,
        blobs: three_d.then(HashMap::new),
        ctx: Vec::new(),
        busy_blobs: HashSet::new(),
        creating_ctx: HashSet::new(),
        destroying_ctx: HashSet::new(),
        reset_gen: 0,
        teardown_ctxs: Vec::new(),
        teardown_blobs: Vec::new(),
        blob_bytes: 0,
        blobs_made: 0,
        blobs_unref: 0,
        blob_note_us: 0,
        noted_made: 0,
        noted_unref: 0,
        scan: Scan::default(),
        display_seq: 0,
        gpu_submit_gen: 0,
        transfer_2d_gen: 0,
        verified_flushes: VerifiedFlushRing::default(),
        pending_direct: VecDeque::new(),
        no_gpu_skips: 0,
        noted_no_gpu_skips: 0,
        flush_note: FlushNote::default(),
        scratch: Scratch::default(),
    };
    let gpu = Gpu {
        width,
        height,
        b,
        board,
        prepare_blobs,
        offload_frames: three_d && offload_frames,
        frame_io: Mutex::new(()),
        core: Mutex::new(core),
        gpu_op: Mutex::new(()),
        blob_import: Mutex::new(()),
        lanes: Mutex::new(Lanes::default()),
        idle: Condvar::new(),
        slow_cv: Condvar::new(),
        gen: AtomicU64::new(0),
        stopping: AtomicBool::new(false),
        wake,
        dev: OnceLock::new(),
        done: OnceLock::new(),
    };
    let info = if three_d {
        virtio::Info {
            device_id: 16,
            features: F_VIRGL | F_RESOURCE_BLOB | F_CONTEXT_INIT | F_CREATE_GUEST_HANDLE,
            nqueues: 2,
            manual: 1,
        }
    } else {
        virtio::Info { device_id: 16, features: 0, nqueues: 2, manual: 0 }
    };
    let dev = Virtio::create_in(registry, base, spi, info, gpu, "virtio-gpu").ok()?;
    let g = dev.device();
    let _ = g.dev.set(Arc::downgrade(&dev));
    let weak = Arc::downgrade(&dev);
    // The display helper has a posted frame in its layer (or it was given up on): its flush goes back to the guest.
    let _ = g.done.set(Arc::new(move |seq| {
        if let Some(d) = weak.upgrade() {
            d.device().retire(0, Some(0), seq)
        }
    }));
    if let Some(b) = g.b.as_deref() {
        let weak = Arc::downgrade(&dev);
        b.set_retire(Arc::new(move |ctx, ring, fence| {
            if let Some(d) = weak.upgrade() {
                d.device().retire(ctx, Some(ring), fence)
            }
        }));
        let (d1, d2) = (dev.clone(), dev.clone());
        std::thread::Builder::new().spawn(move || worker(d1)).ok()?;
        std::thread::Builder::new().spawn(move || slow_worker(d2)).ok()?;
    }
    Some(dev)
}

/// Stops the 3D device's fast/slow worker threads, drops renderer power holds immediately, and tears down all open
/// GPU contexts and blobs (non-blocking if a worker is currently stuck inside a host ioctl: that worker runs the
/// idempotent `teardown()` as soon as it returns).
pub fn shutdown(dev: &GpuDev) {
    let g = dev.device();
    g.stopping.store(true, Ordering::Release);
    if let Some(b) = g.b.as_deref() {
        b.shutdown();
    }
    {
        let mut l = lock(&g.lanes);
        let dropped = l.slow.len() as u64;
        l.slow.clear();
        l.slow_done = l.slow_done.saturating_add(dropped);
    }
    g.slow_cv.notify_all();
    g.idle.notify_all();
    g.wake(false);
    // Do not block shutdown on virtual display I/O. Its worker tears down after returning.
    if g.offload_frames {
        if let Ok(_frame_io) = g.frame_io.try_lock() {
            g.teardown(false);
        }
    } else {
        g.teardown(false);
    }
}

/// Test hook: waits until the 3D device's threads have nothing left to do.
pub fn idle(dev: &GpuDev) {
    let g = dev.device();
    if g.b.is_none() {
        return;
    }
    let mut l = lock(&g.lanes);
    while l.served != l.kicks || l.slow_done != l.slow_queued {
        l = g.idle.wait(l).unwrap_or_else(|e| e.into_inner());
    }
}

/// Test hook: whether the 3D device's fast lane (the render server's) has commands to serve (the slow lane waits).
pub fn fast_waiting(dev: &GpuDev) -> u32 {
    lock(&dev.device().lanes).fast_waiting
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod blob_import_tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use xh_core::mmio::MmioDevice;
    use xh_core::virtio::testing::{self, Driver, GuestRam};

    use super::*;

    struct DummyBoard;

    impl Board for DummyBoard {
        fn frame(&self) -> Option<Frame> {
            None
        }
        fn flush(&self, _x: u32, _y: u32, _w: u32, _h: u32) {}
        fn direct(&self) -> bool {
            false
        }
        fn post(
            &self,
            _entries: &BlobEntries,
            _offset: u64,
            _stride: u32,
            _width: u32,
            _height: u32,
            _rect: [u32; 4],
            _seq: u64,
            _done: &Done,
        ) -> bool {
            false
        }
        fn guest_frame(&self, _lit: bool) -> bool {
            true
        }
        fn boot_framebuffer(&self) -> u64 {
            0
        }
    }

    #[derive(Default)]
    struct BlockingBlobState {
        hold: Mutex<bool>,
        in_blob: Mutex<u32>,
        hold_unref: Mutex<bool>,
        in_unref: Mutex<u32>,
        hold_destroy: Mutex<bool>,
        in_destroy: Mutex<u32>,
        hold_attach: Mutex<bool>,
        in_attach: Mutex<u32>,
        cv: Condvar,
        retire: Mutex<Option<gpu3d::Retire>>,
        submits: AtomicU32,
        fences: AtomicU32,
        unrefs: Mutex<Vec<u32>>,
        events: Mutex<Vec<(&'static str, u32)>>,
    }

    #[derive(Clone, Default)]
    struct BlockingBlob3d(Arc<BlockingBlobState>);

    impl BlockingBlob3d {
        fn set_hold(&self, hold: bool) {
            *self.0.hold.lock().unwrap() = hold;
            if !hold {
                self.0.cv.notify_all();
            }
        }

        fn wait_in_blob(&self, target_res: u32) {
            let mut cur = self.0.in_blob.lock().unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while *cur != target_res {
                let rem = deadline.saturating_duration_since(Instant::now());
                assert!(!rem.is_zero(), "timed out waiting for create_blob_prepared(res={target_res})");
                let (next, _) = self.0.cv.wait_timeout(cur, rem).unwrap();
                cur = next;
            }
        }

        fn set_hold_unref(&self, hold: bool) {
            *self.0.hold_unref.lock().unwrap() = hold;
            if !hold {
                self.0.cv.notify_all();
            }
        }

        fn wait_in_unref(&self, target_res: u32) {
            let mut cur = self.0.in_unref.lock().unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while *cur != target_res {
                let rem = deadline.saturating_duration_since(Instant::now());
                assert!(!rem.is_zero(), "timed out waiting for unref(res={target_res})");
                let (next, _) = self.0.cv.wait_timeout(cur, rem).unwrap();
                cur = next;
            }
        }

        fn set_hold_destroy(&self, hold: bool) {
            *self.0.hold_destroy.lock().unwrap() = hold;
            if !hold {
                self.0.cv.notify_all();
            }
        }

        fn wait_in_destroy(&self, target_ctx: u32) {
            let mut cur = self.0.in_destroy.lock().unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while *cur != target_ctx {
                let rem = deadline.saturating_duration_since(Instant::now());
                assert!(!rem.is_zero(), "timed out waiting for ctx_destroy(ctx={target_ctx})");
                let (next, _) = self.0.cv.wait_timeout(cur, rem).unwrap();
                cur = next;
            }
        }

        fn set_hold_attach(&self, hold: bool) {
            *self.0.hold_attach.lock().unwrap() = hold;
            if !hold {
                self.0.cv.notify_all();
            }
        }

        fn wait_in_attach(&self, target_res: u32) {
            let mut cur = self.0.in_attach.lock().unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while *cur != target_res {
                let rem = deadline.saturating_duration_since(Instant::now());
                assert!(!rem.is_zero(), "timed out waiting for attach(res={target_res})");
                let (next, _) = self.0.cv.wait_timeout(cur, rem).unwrap();
                cur = next;
            }
        }
    }

    fn wait_fast_wait_active(dev: &GpuDev) {
        let g = dev.device();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut l = lock(&g.lanes);
        while !l.fast_wait_active {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(!rem.is_zero(), "timed out waiting for worker to block on slow lane");
            let (next, _) = g.slow_cv.wait_timeout(l, rem).unwrap();
            l = next;
        }
    }

    impl gpu3d::Gpu3d for BlockingBlob3d {
        fn capset_count(&self) -> u32 {
            1
        }
        fn capset_info(&self, index: u32) -> Option<(u32, u32, u32)> {
            (index == 0).then_some((6, 0, 64))
        }
        fn capset(&self, _id: u32, _version: u32, _out: &mut [u8]) -> usize {
            0
        }
        fn ctx_create(&self, ctx: u32, _capset: u32, _name: &[u8]) -> Result<(), gpu3d::Errno> {
            self.0.events.lock().unwrap().push(("ctx_create", ctx));
            Ok(())
        }
        fn ctx_destroy(&self, ctx: u32) {
            {
                let mut cur = self.0.in_destroy.lock().unwrap();
                *cur = ctx;
                self.0.cv.notify_all();
            }
            let mut hold = self.0.hold_destroy.lock().unwrap();
            while *hold {
                hold = self.0.cv.wait(hold).unwrap();
            }
            *self.0.in_destroy.lock().unwrap() = 0;
            self.0.events.lock().unwrap().push(("ctx_destroy", ctx));
        }
        fn submit(&self, _ctx: u32, _commands: &[u8]) -> Result<(), gpu3d::Errno> {
            self.0.submits.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        fn submit_fence(&self, ctx: u32, ring: u32, fence: u64) -> Result<(), gpu3d::Errno> {
            self.0.fences.fetch_add(1, Ordering::Relaxed);
            if let Some(cb) = self.0.retire.lock().unwrap().clone() {
                cb(ctx, ring, fence);
            }
            Ok(())
        }
        fn create_blob(
            &self,
            _ctx: u32,
            _res: u32,
            _blob_mem: u32,
            _flags: u32,
            _blob_id: u64,
            _size: u64,
            _entries: &[Entry],
        ) -> Result<(), gpu3d::Errno> {
            Ok(())
        }
        fn create_blob_prepared(
            &self,
            _ctx: u32,
            res: u32,
            _blob_mem: u32,
            _flags: u32,
            _blob_id: u64,
            _size: u64,
            _entries: &[Entry],
            _prepared: gpu3d::PreparedBlob,
        ) -> Result<(), gpu3d::Errno> {
            self.0.events.lock().unwrap().push(("create_blob", res));
            {
                let mut cur = self.0.in_blob.lock().unwrap();
                *cur = res;
                self.0.cv.notify_all();
            }
            let mut hold = self.0.hold.lock().unwrap();
            while *hold {
                hold = self.0.cv.wait(hold).unwrap();
            }
            Ok(())
        }
        fn map_blob(&self, _res: u32) -> Result<(u64, u32), gpu3d::Errno> {
            Ok((0, 0))
        }
        fn attach(&self, _ctx: u32, res: u32, _attach: bool) -> Result<(), gpu3d::Errno> {
            {
                let mut cur = self.0.in_attach.lock().unwrap();
                *cur = res;
                self.0.cv.notify_all();
            }
            let mut hold = self.0.hold_attach.lock().unwrap();
            while *hold {
                hold = self.0.cv.wait(hold).unwrap();
            }
            *self.0.in_attach.lock().unwrap() = 0;
            Ok(())
        }
        fn unref(&self, res: u32) {
            {
                let mut cur = self.0.in_unref.lock().unwrap();
                *cur = res;
                self.0.cv.notify_all();
            }
            let mut hold = self.0.hold_unref.lock().unwrap();
            while *hold {
                hold = self.0.cv.wait(hold).unwrap();
            }
            *self.0.in_unref.lock().unwrap() = 0;
            self.0.unrefs.lock().unwrap().push(res);
            self.0.events.lock().unwrap().push(("unref", res));
        }
        fn set_retire(&self, retire: gpu3d::Retire) {
            *self.0.retire.lock().unwrap() = Some(retire);
        }
    }

    fn write_ctx_create(ram: &GuestRam, req: usize, ctx: u32, name: &[u8]) {
        ram.fill(req, 0, 96);
        for (i, v) in [(0, CMD_CTX_CREATE), (4, ctx), (6, name.len() as u32), (7, 6)] {
            ram.set_u32(req + i * 4, v);
        }
        for (idx, chunk) in name.chunks(4).enumerate() {
            let mut bytes = [0u8; 4];
            bytes[..chunk.len()].copy_from_slice(chunk);
            ram.set_u32(req + (8 + idx) * 4, u32::from_le_bytes(bytes));
        }
    }

    #[test]
    fn fast_submit_and_fence_proceed_while_slow_create_blob_holds() {
        testing::install();
        let ram = GuestRam::new(1 << 20);
        let reg = virtio::Registry::new();
        let renderer = BlockingBlob3d::default();
        let dev = create_in(&reg, 0, 50, 8, 4, Some(Box::new(renderer.clone())), Arc::new(DummyBoard)).unwrap();
        let mut d = Driver::up(dev.clone() as Arc<dyn MmioDevice>, 0x59, 2, 16, ram.pa(0x10000)).unwrap();

        for (head, ctx, name) in [(0u16, 1u32, b"app".as_slice()), (2u16, 2u32, b"xnu:backboardd".as_slice())] {
            let req = 0x20000 + usize::from(head) * 0x100;
            let resp = 0x21000 + usize::from(head) * 0x20;
            ram.fill(resp, 0xee, 32);
            write_ctx_create(&ram, req, ctx, name);
            d.send_at(0, head, &[(ram.pa(req), 96, false), (ram.pa(resp), 24, true)], false);
            d.kick(0);
            idle(&dev);
            assert_eq!(ram.u32(resp), RESP_OK_NODATA);
            while d.reap(0).is_some() {}
        }

        renderer.set_hold(true);
        let slow_req = 0x30000;
        let slow_resp = 0x31000;
        ram.fill(slow_req, 0, 64);
        ram.fill(slow_resp, 0xee, 32);
        for (i, v) in
            [(0, CMD_RESOURCE_CREATE_BLOB), (4, 1), (6, 51), (7, gpu3d::BLOB_HOST3D), (8, 1), (10, 0x5205), (12, 4096)]
        {
            ram.set_u32(slow_req + i * 4, v);
        }
        d.send_at(0, 0, &[(ram.pa(slow_req), 14 * 4, false), (ram.pa(slow_resp), 24, true)], false);
        d.kick(0);
        renderer.wait_in_blob(51);

        // Send fast-lane CMD_SUBMIT_3D + fence on `xnu:backboardd` (ctx=2) while slow create_blob_prepared blocks.
        let sub_req = 0x30400;
        let sub_resp = 0x31100;
        ram.fill(sub_req, 0, 64);
        ram.fill(sub_resp, 0xee, 32);
        for (i, v) in [(0, CMD_SUBMIT_3D), (1, FLAG_FENCE | FLAG_RING_IDX), (2, 0x77), (4, 2), (6, 4), (8, 0x1234_5678)]
        {
            ram.set_u32(sub_req + i * 4, v);
        }
        d.send_at(0, 2, &[(ram.pa(sub_req), 9 * 4, false), (ram.pa(sub_resp), 24, true)], false);
        d.kick(0);

        let mut reaped = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !reaped.contains(&2) && Instant::now() < deadline {
            if let Some((h, _)) = d.reap(0) {
                reaped.push(h);
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert!(reaped.contains(&2), "fast submit/submit_fence stalled behind create_blob_prepared: {reaped:?}");
        assert!(!reaped.contains(&0));
        assert_eq!(ram.u32(sub_resp), RESP_OK_NODATA);
        assert_eq!(renderer.0.submits.load(Ordering::Relaxed), 1);
        assert_eq!(renderer.0.fences.load(Ordering::Relaxed), 1);

        renderer.set_hold(false);
        idle(&dev);
        assert_eq!(ram.u32(slow_resp), RESP_OK_NODATA);
        shutdown(&dev);
    }

    #[test]
    fn stale_create_blob_unrefs_when_reset_races_unlocked_import() {
        testing::install();
        let ram = GuestRam::new(1 << 20);
        let reg = virtio::Registry::new();
        let renderer = BlockingBlob3d::default();
        let dev = create_in(&reg, 0, 51, 8, 4, Some(Box::new(renderer.clone())), Arc::new(DummyBoard)).unwrap();
        let mut d = Driver::up(dev.clone() as Arc<dyn MmioDevice>, 0x59, 2, 16, ram.pa(0x10000)).unwrap();

        let ctx_req = 0x20000;
        let ctx_resp = 0x21000;
        ram.fill(ctx_resp, 0xee, 32);
        write_ctx_create(&ram, ctx_req, 1, b"app");
        d.send_at(0, 0, &[(ram.pa(ctx_req), 96, false), (ram.pa(ctx_resp), 24, true)], false);
        d.kick(0);
        idle(&dev);
        assert_eq!(ram.u32(ctx_resp), RESP_OK_NODATA);
        while d.reap(0).is_some() {}

        renderer.set_hold(true);
        let slow_req = 0x30000;
        let slow_resp = 0x31000;
        ram.fill(slow_req, 0, 64);
        ram.fill(slow_resp, 0xee, 32);
        for (i, v) in
            [(0, CMD_RESOURCE_CREATE_BLOB), (4, 1), (6, 61), (7, gpu3d::BLOB_HOST3D), (8, 1), (10, 0x6101), (12, 4096)]
        {
            ram.set_u32(slow_req + i * 4, v);
        }
        d.send_at(0, 0, &[(ram.pa(slow_req), 14 * 4, false), (ram.pa(slow_resp), 24, true)], false);
        d.kick(0);
        renderer.wait_in_blob(61);

        // Simulate reset teardown racing unlocked `create_blob_prepared`.
        dev.device().teardown(true);
        renderer.set_hold(false);
        idle(&dev);

        assert_eq!(ram.u32(slow_resp), RESP_ERR_UNSPEC);
        assert!(renderer.0.unrefs.lock().unwrap().contains(&61));
        let core = lock(&dev.device().core);
        assert!(core.blob(61).is_none());
        assert!(!core.busy_blobs.contains(&61));
        drop(core);
        shutdown(&dev);
    }

    #[test]
    fn fast_submit_and_fence_proceed_while_slow_unref_holds() {
        testing::install();
        let ram = GuestRam::new(1 << 20);
        let reg = virtio::Registry::new();
        let renderer = BlockingBlob3d::default();
        let dev = create_in(&reg, 0, 52, 8, 4, Some(Box::new(renderer.clone())), Arc::new(DummyBoard)).unwrap();
        let mut d = Driver::up(dev.clone() as Arc<dyn MmioDevice>, 0x59, 2, 16, ram.pa(0x10000)).unwrap();

        for (head, ctx, name) in [(0u16, 1u32, b"app".as_slice()), (2u16, 2u32, b"xnu:backboardd".as_slice())] {
            let req = 0x20000 + usize::from(head) * 0x100;
            let resp = 0x21000 + usize::from(head) * 0x20;
            ram.fill(resp, 0xee, 32);
            write_ctx_create(&ram, req, ctx, name);
            d.send_at(0, head, &[(ram.pa(req), 96, false), (ram.pa(resp), 24, true)], false);
            d.kick(0);
            idle(&dev);
            assert_eq!(ram.u32(resp), RESP_OK_NODATA);
            while d.reap(0).is_some() {}
        }

        // Create a slow_used blob (ctx=1, res=51) and let the slow lane return to idle (`slow_pending() == false`).
        let blob_req = 0x28000;
        let blob_resp = 0x29000;
        ram.fill(blob_req, 0, 64);
        ram.fill(blob_resp, 0xee, 32);
        for (i, v) in
            [(0, CMD_RESOURCE_CREATE_BLOB), (4, 1), (6, 51), (7, gpu3d::BLOB_HOST3D), (8, 1), (10, 0x5301), (12, 4096)]
        {
            ram.set_u32(blob_req + i * 4, v);
        }
        d.send_at(0, 0, &[(ram.pa(blob_req), 14 * 4, false), (ram.pa(blob_resp), 24, true)], false);
        d.kick(0);
        idle(&dev);
        assert_eq!(ram.u32(blob_resp), RESP_OK_NODATA);
        while d.reap(0).is_some() {}
        assert!(!dev.device().slow_pending());

        // UNREF of a slow_used blob must route to `slow_worker` even when `slow_pending()` was false, and holding
        // inside `b.unref(51)` must not block fast-lane `CMD_SUBMIT_3D` + `submit_fence` on `gpu_op`.
        renderer.set_hold_unref(true);
        let unref_req = 0x30000;
        let unref_resp = 0x31000;
        ram.fill(unref_req, 0, 32);
        ram.fill(unref_resp, 0xee, 32);
        ram.set_u32(unref_req, CMD_RESOURCE_UNREF);
        ram.set_u32(unref_req + 6 * 4, 51);
        d.send_at(0, 0, &[(ram.pa(unref_req), 8 * 4, false), (ram.pa(unref_resp), 24, true)], false);
        d.kick(0);
        renderer.wait_in_unref(51);

        let sub_req = 0x30400;
        let sub_resp = 0x31100;
        ram.fill(sub_req, 0, 64);
        ram.fill(sub_resp, 0xee, 32);
        for (i, v) in [(0, CMD_SUBMIT_3D), (1, FLAG_FENCE | FLAG_RING_IDX), (2, 0x78), (4, 2), (6, 4), (8, 0x1234_5678)]
        {
            ram.set_u32(sub_req + i * 4, v);
        }
        d.send_at(0, 2, &[(ram.pa(sub_req), 9 * 4, false), (ram.pa(sub_resp), 24, true)], false);
        d.kick(0);

        let mut reaped = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !reaped.contains(&2) && Instant::now() < deadline {
            if let Some((h, _)) = d.reap(0) {
                reaped.push(h);
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert!(reaped.contains(&2), "fast submit/submit_fence stalled behind slow unref: {reaped:?}");
        assert!(!reaped.contains(&0));
        assert_eq!(ram.u32(sub_resp), RESP_OK_NODATA);
        assert_eq!(renderer.0.submits.load(Ordering::Relaxed), 1);
        assert_eq!(renderer.0.fences.load(Ordering::Relaxed), 1);

        renderer.set_hold_unref(false);
        idle(&dev);
        assert_eq!(ram.u32(unref_resp), RESP_OK_NODATA);
        shutdown(&dev);
    }

    #[test]
    fn rapid_res_and_ctx_reuse_serialize_behind_slow_teardown() {
        testing::install();
        let ram = GuestRam::new(1 << 20);
        let reg = virtio::Registry::new();
        let renderer = BlockingBlob3d::default();
        let dev = create_in(&reg, 0, 53, 8, 4, Some(Box::new(renderer.clone())), Arc::new(DummyBoard)).unwrap();
        let mut d = Driver::up(dev.clone() as Arc<dyn MmioDevice>, 0x59, 2, 16, ram.pa(0x10000)).unwrap();

        for (head, ctx, name) in [(0u16, 1u32, b"app".as_slice()), (2u16, 2u32, b"xnu:backboardd".as_slice())] {
            let req = 0x20000 + usize::from(head) * 0x100;
            let resp = 0x21000 + usize::from(head) * 0x20;
            ram.fill(resp, 0xee, 32);
            write_ctx_create(&ram, req, ctx, name);
            d.send_at(0, head, &[(ram.pa(req), 96, false), (ram.pa(resp), 24, true)], false);
            d.kick(0);
            idle(&dev);
            assert_eq!(ram.u32(resp), RESP_OK_NODATA);
            while d.reap(0).is_some() {}
        }

        // Create slow_used blob 61 on ctx=1.
        let blob_req = 0x28000;
        let blob_resp = 0x29000;
        ram.fill(blob_req, 0, 64);
        ram.fill(blob_resp, 0xee, 32);
        for (i, v) in
            [(0, CMD_RESOURCE_CREATE_BLOB), (4, 1), (6, 61), (7, gpu3d::BLOB_HOST3D), (8, 1), (10, 0x6201), (12, 4096)]
        {
            ram.set_u32(blob_req + i * 4, v);
        }
        d.send_at(0, 0, &[(ram.pa(blob_req), 14 * 4, false), (ram.pa(blob_resp), 24, true)], false);
        d.kick(0);
        idle(&dev);
        assert_eq!(ram.u32(blob_resp), RESP_OK_NODATA);
        while d.reap(0).is_some() {}

        // 1. Rapid CMD_RESOURCE_UNREF(61) -> fast-lane CMD_RESOURCE_CREATE_BLOB(61) must wait until b.unref(61) finishes.
        renderer.0.events.lock().unwrap().clear();
        renderer.set_hold_unref(true);
        let unref_req = 0x30000;
        let unref_resp = 0x31000;
        ram.fill(unref_req, 0, 32);
        ram.fill(unref_resp, 0xee, 32);
        ram.set_u32(unref_req, CMD_RESOURCE_UNREF);
        ram.set_u32(unref_req + 6 * 4, 61);
        d.send_at(0, 0, &[(ram.pa(unref_req), 8 * 4, false), (ram.pa(unref_resp), 24, true)], false);
        d.kick(0);
        renderer.wait_in_unref(61);

        let reuse_req = 0x30400;
        let reuse_resp = 0x31100;
        ram.fill(reuse_req, 0, 64);
        ram.fill(reuse_resp, 0xee, 32);
        for (i, v) in
            [(0, CMD_RESOURCE_CREATE_BLOB), (4, 2), (6, 61), (7, gpu3d::BLOB_HOST3D), (8, 1), (10, 0x6202), (12, 4096)]
        {
            ram.set_u32(reuse_req + i * 4, v);
        }
        d.send_at(0, 2, &[(ram.pa(reuse_req), 14 * 4, false), (ram.pa(reuse_resp), 24, true)], false);
        d.kick(0);
        wait_fast_wait_active(&dev);
        renderer.set_hold_unref(false);
        idle(&dev);
        assert_eq!(ram.u32(unref_resp), RESP_OK_NODATA);
        assert_eq!(ram.u32(reuse_resp), RESP_OK_NODATA);
        while d.reap(0).is_some() {}
        {
            let ev = renderer.0.events.lock().unwrap();
            let u = ev.iter().position(|&e| e == ("unref", 61)).expect("unref 61");
            let c = ev.iter().position(|&e| e == ("create_blob", 61)).expect("create_blob 61");
            assert!(u < c, "res_id reuse raced ahead of slow unref: {ev:?}");
        }

        // 2. Slow CMD_CTX_DESTROY(1) -> CMD_CTX_CREATE(1) must serialize via `destroying_ctx`.
        renderer.0.events.lock().unwrap().clear();
        renderer.set_hold_destroy(true);
        let d_req = 0x30800;
        let d_resp = 0x31200;
        ram.fill(d_req, 0, 32);
        ram.fill(d_resp, 0xee, 32);
        ram.set_u32(d_req, CMD_CTX_DESTROY);
        ram.set_u32(d_req + 4 * 4, 1);
        d.send_at(0, 4, &[(ram.pa(d_req), 24, false), (ram.pa(d_resp), 24, true)], false);
        d.kick(0);
        renderer.wait_in_destroy(1);

        let c_req = 0x30c00;
        let c_resp = 0x31300;
        ram.fill(c_resp, 0xee, 32);
        write_ctx_create(&ram, c_req, 1, b"app2");
        d.send_at(0, 6, &[(ram.pa(c_req), 96, false), (ram.pa(c_resp), 24, true)], false);
        d.kick(0);
        wait_fast_wait_active(&dev);
        renderer.set_hold_destroy(false);
        idle(&dev);
        assert_eq!(ram.u32(d_resp), RESP_OK_NODATA);
        assert_eq!(ram.u32(c_resp), RESP_OK_NODATA);
        {
            let ev = renderer.0.events.lock().unwrap();
            let d_idx = ev.iter().position(|&e| e == ("ctx_destroy", 1)).expect("ctx_destroy 1");
            let c_idx = ev.iter().position(|&e| e == ("ctx_create", 1)).expect("ctx_create 1");
            assert!(d_idx < c_idx, "ctx_id reuse raced ahead of slow ctx_destroy: {ev:?}");
        }
        let core = lock(&dev.device().core);
        assert!(core.destroying_ctx.is_empty());
        assert!(core.ctx_find(1).is_some());
        drop(core);
        shutdown(&dev);
    }

    #[test]
    fn fast_submit_and_fence_proceed_while_slow_attach_holds() {
        testing::install();
        let ram = GuestRam::new(1 << 20);
        let reg = virtio::Registry::new();
        let renderer = BlockingBlob3d::default();
        let dev = create_in(&reg, 0, 54, 8, 4, Some(Box::new(renderer.clone())), Arc::new(DummyBoard)).unwrap();
        let mut d = Driver::up(dev.clone() as Arc<dyn MmioDevice>, 0x59, 2, 16, ram.pa(0x10000)).unwrap();

        for (head, ctx, name) in [(0u16, 1u32, b"app".as_slice()), (2u16, 2u32, b"xnu:backboardd".as_slice())] {
            let req = 0x20000 + usize::from(head) * 0x100;
            let resp = 0x21000 + usize::from(head) * 0x20;
            ram.fill(resp, 0xee, 32);
            write_ctx_create(&ram, req, ctx, name);
            d.send_at(0, head, &[(ram.pa(req), 96, false), (ram.pa(resp), 24, true)], false);
            d.kick(0);
            idle(&dev);
            assert_eq!(ram.u32(resp), RESP_OK_NODATA);
            while d.reap(0).is_some() {}
        }

        let blob_req = 0x28000;
        let blob_resp = 0x29000;
        ram.fill(blob_req, 0, 64);
        ram.fill(blob_resp, 0xee, 32);
        for (i, v) in
            [(0, CMD_RESOURCE_CREATE_BLOB), (4, 1), (6, 71), (7, gpu3d::BLOB_HOST3D), (8, 1), (10, 0x7101), (12, 4096)]
        {
            ram.set_u32(blob_req + i * 4, v);
        }
        d.send_at(0, 0, &[(ram.pa(blob_req), 14 * 4, false), (ram.pa(blob_resp), 24, true)], false);
        d.kick(0);
        idle(&dev);
        assert_eq!(ram.u32(blob_resp), RESP_OK_NODATA);
        while d.reap(0).is_some() {}

        renderer.set_hold_attach(true);
        let att_req = 0x30000;
        let att_resp = 0x31000;
        ram.fill(att_req, 0, 32);
        ram.fill(att_resp, 0xee, 32);
        ram.set_u32(att_req, CMD_CTX_ATTACH_RESOURCE);
        ram.set_u32(att_req + 4 * 4, 1);
        ram.set_u32(att_req + 6 * 4, 71);
        d.send_at(0, 0, &[(ram.pa(att_req), 28, false), (ram.pa(att_resp), 24, true)], false);
        d.kick(0);
        renderer.wait_in_attach(71);

        let sub_req = 0x30400;
        let sub_resp = 0x31100;
        ram.fill(sub_req, 0, 64);
        ram.fill(sub_resp, 0xee, 32);
        for (i, v) in [(0, CMD_SUBMIT_3D), (1, FLAG_FENCE | FLAG_RING_IDX), (2, 0x79), (4, 2), (6, 4), (8, 0x1234_5678)]
        {
            ram.set_u32(sub_req + i * 4, v);
        }
        d.send_at(0, 2, &[(ram.pa(sub_req), 9 * 4, false), (ram.pa(sub_resp), 24, true)], false);
        d.kick(0);

        let mut reaped = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !reaped.contains(&2) && Instant::now() < deadline {
            if let Some((h, _)) = d.reap(0) {
                reaped.push(h);
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert!(reaped.contains(&2), "fast submit/submit_fence stalled behind slow attach: {reaped:?}");
        assert!(!reaped.contains(&0));
        assert_eq!(ram.u32(sub_resp), RESP_OK_NODATA);
        assert_eq!(renderer.0.submits.load(Ordering::Relaxed), 1);
        assert_eq!(renderer.0.fences.load(Ordering::Relaxed), 1);

        renderer.set_hold_attach(false);
        idle(&dev);
        assert_eq!(ram.u32(att_resp), RESP_OK_NODATA);
        shutdown(&dev);
    }

    struct DirectDamageBoard {
        buf: Mutex<Vec<u8>>,
    }

    impl DirectDamageBoard {
        fn new(w: u32, h: u32) -> Self {
            Self { buf: Mutex::new(vec![0u8; (w * h * 4) as usize]) }
        }
    }

    impl Board for DirectDamageBoard {
        fn frame(&self) -> Option<Frame> {
            let mut b = self.buf.lock().unwrap();
            let ptr = std::ptr::NonNull::new(b.as_mut_ptr())?;
            // SAFETY: `buf` lives for the test's duration and is never reallocated after `new`.
            Some(unsafe { Frame::new(ptr, b.len(), 8, 4, 32, BGRX8) })
        }
        fn flush(&self, _x: u32, _y: u32, _w: u32, _h: u32) {}
        fn direct(&self) -> bool {
            true
        }
        fn post(
            &self,
            _entries: &BlobEntries,
            _offset: u64,
            _stride: u32,
            _width: u32,
            _height: u32,
            _rect: [u32; 4],
            seq: u64,
            done: &Done,
        ) -> bool {
            done(seq);
            true
        }
        fn guest_frame(&self, _lit: bool) -> bool {
            true
        }
        fn boot_framebuffer(&self) -> u64 {
            0
        }
    }

    #[test]
    fn flush_direct_records_damage_counts() {
        testing::install();
        let ram = GuestRam::new(1 << 20);
        let reg = virtio::Registry::new();
        let renderer = BlockingBlob3d::default();
        let board = Arc::new(DirectDamageBoard::new(8, 4));
        let dev = create_in(&reg, 0, 55, 8, 4, Some(Box::new(renderer)), board).unwrap();
        let mut d = Driver::up(dev.clone() as Arc<dyn MmioDevice>, 0x59, 2, 16, ram.pa(0x10000)).unwrap();

        let ctx_req = 0x20000;
        let ctx_resp = 0x21000;
        ram.fill(ctx_resp, 0xee, 32);
        write_ctx_create(&ram, ctx_req, 1, b"xnu:backboardd");
        d.send_at(0, 0, &[(ram.pa(ctx_req), 96, false), (ram.pa(ctx_resp), 24, true)], false);
        d.kick(0);
        idle(&dev);
        assert_eq!(ram.u32(ctx_resp), RESP_OK_NODATA);
        while d.reap(0).is_some() {}

        let blob_req = 0x28000;
        let blob_resp = 0x29000;
        ram.fill(blob_req, 0, 80);
        ram.fill(blob_resp, 0xee, 32);
        for (i, v) in [(0, CMD_RESOURCE_CREATE_BLOB), (4, 1), (6, 81), (7, gpu3d::BLOB_GUEST), (9, 1), (12, 4096)] {
            ram.set_u32(blob_req + i * 4, v);
        }
        ram.set_u64(blob_req + 14 * 4, ram.pa(0x40000));
        ram.set_u32(blob_req + 16 * 4, 4096);
        d.send_at(0, 0, &[(ram.pa(blob_req), 18 * 4, false), (ram.pa(blob_resp), 24, true)], false);
        d.kick(0);
        idle(&dev);
        assert_eq!(ram.u32(blob_resp), RESP_OK_NODATA);
        while d.reap(0).is_some() {}

        let scan_req = 0x2c000;
        let scan_resp = 0x2d000;
        ram.fill(scan_req, 0, 96);
        ram.fill(scan_resp, 0xee, 32);
        for (i, v) in [(0, CMD_SET_SCANOUT_BLOB), (8, 8), (9, 4), (11, 81), (12, 8), (13, 4), (14, FMT_BGRX), (16, 32)]
        {
            ram.set_u32(scan_req + i * 4, v);
        }
        d.send_at(0, 0, &[(ram.pa(scan_req), 24 * 4, false), (ram.pa(scan_resp), 24, true)], false);
        d.kick(0);
        idle(&dev);
        assert_eq!(ram.u32(scan_resp), RESP_OK_NODATA);
        while d.reap(0).is_some() {}

        // Full-frame FlushDirect then partial FlushDirect.
        for (head, w, h) in [(0u16, 8u32, 4u32), (2u16, 4u32, 2u32)] {
            let f_req = 0x30000 + usize::from(head) * 0x100;
            let f_resp = 0x31000 + usize::from(head) * 0x20;
            ram.fill(f_req, 0, 44);
            ram.fill(f_resp, 0xee, 32);
            for (i, v) in [(0, CMD_RESOURCE_FLUSH), (8, w), (9, h), (10, 81)] {
                ram.set_u32(f_req + i * 4, v);
            }
            d.send_at(0, head, &[(ram.pa(f_req), 44, false), (ram.pa(f_resp), 24, true)], false);
            d.kick(0);
            idle(&dev);
            assert_eq!(ram.u32(f_resp), RESP_OK_NODATA);
            while d.reap(0).is_some() {}
        }

        let core = lock(&dev.device().core);
        assert_eq!(core.flush_note.n, 2);
        assert_eq!(core.flush_note.full, 1);
        assert_eq!(core.flush_note.partial, 1);
        assert_eq!(core.flush_note.invalid, 0);
        drop(core);
        shutdown(&dev);
    }

    #[test]
    fn fast_blob_prep_gate_matches_large_or_multi_chunk_guest_blobs() {
        assert!(fast_blob_needs_prep(gpu3d::BLOB_HOST3D_GUEST, 2, 4096));
        assert!(fast_blob_needs_prep(gpu3d::BLOB_HOST3D_GUEST, 1, 4 << 20));
        assert!(!fast_blob_needs_prep(gpu3d::BLOB_HOST3D_GUEST, 1, (4 << 20) - 4096));
        assert!(!fast_blob_needs_prep(gpu3d::BLOB_HOST3D, 2, 8 << 20));
        assert!(!fast_blob_needs_prep(gpu3d::BLOB_GUEST, 2, 8 << 20));
    }
}

#[cfg(test)]
mod opaque_bgrx_tests {
    use super::*;

    #[test]
    fn convert_bgrx_respects_opaque_flag_and_leaves_bgra_unchanged() {
        if std::env::var_os("ONEIOS_BGRX_OPAQUE").as_deref() != Some(std::ffi::OsStr::new("1")) {
            assert!(!opaque_bgrx());
        }
        let src = [1u8, 2, 3, 0x00, 4, 5, 6, 0x7f];
        let mut out = [0u8; 8];

        convert_with_opaque(&mut out, &src, FMT_BGRX, 2, false);
        assert_eq!(out, src);

        convert_with_opaque(&mut out, &src, FMT_BGRX, 2, true);
        assert_eq!(out, [1, 2, 3, 0xff, 4, 5, 6, 0xff]);

        convert_with_opaque(&mut out, &src, FMT_BGRA, 2, true);
        assert_eq!(out, src);
    }

    #[test]
    fn skip_same_no_gpu_flush_conditions() {
        let scan = Scan { width: 1320, height: 2860, format: FMT_BGRX, stride: 5376, offset: 0 };
        let last_ns = 1_000_000_000u64;
        let within_ns = last_ns + 999_999_999;

        let mut ring = VerifiedFlushRing::default();
        // Unverified buffer is never skipped before display confirms it.
        assert!(!ring.can_skip(true, true, 7, scan, 42, 3, within_ns));

        ring.record(7, scan, 42, 3, last_ns);

        // Happy path: verified entry skips within 1000 ms (including idle 268.4 ms scanout heartbeats).
        assert!(ring.can_skip(true, true, 7, scan, 42, 3, within_ns));
        assert!(ring.can_skip(true, true, 7, scan, 42, 3, last_ns + 268_400_000));

        // Disabled (S24U default).
        assert!(!ring.can_skip(false, true, 7, scan, 42, 3, within_ns));
        // Before first guest frame.
        assert!(!ring.can_skip(true, false, 7, scan, 42, 3, within_ns));
        // No GPU submit yet (gpu_gen == 0).
        assert!(!ring.can_skip(true, true, 7, scan, 0, 3, within_ns));
        // Unseen resource id (never skips stale buffer before its own first flush is confirmed).
        assert!(!ring.can_skip(true, true, 8, scan, 42, 3, within_ns));
        // Changed scan geometry/format/stride/offset.
        let mut diff_scan = scan;
        diff_scan.offset = 4096;
        assert!(!ring.can_skip(true, true, 7, diff_scan, 42, 3, within_ns));
        // New GPU submit or 2D transfer.
        assert!(!ring.can_skip(true, true, 7, scan, 43, 3, within_ns));
        assert!(!ring.can_skip(true, true, 7, scan, 42, 4, within_ns));
        // 1000 ms safety refresh boundary (>= 1_000_000_000 ns).
        assert!(!ring.can_skip(true, true, 7, scan, 42, 3, last_ns + 1_000_000_000));
    }

    #[test]
    fn verified_flush_ring_handles_alternating_swapchain_and_gen_invalidation() {
        let scan = Scan { width: 1320, height: 2860, format: FMT_BGRX, stride: 5376, offset: 0 };
        let t0 = 2_000_000_000u64;
        let (buf_a, buf_b, buf_c, buf_d, buf_e) = (101u32, 102u32, 103u32, 104u32, 105u32);

        let mut c = Core {
            res: Vec::new(),
            scanout_resource: 0,
            first_frame: true,
            blobs: None,
            ctx: Vec::new(),
            busy_blobs: HashSet::new(),
            creating_ctx: HashSet::new(),
            destroying_ctx: HashSet::new(),
            reset_gen: 0,
            teardown_ctxs: Vec::new(),
            teardown_blobs: Vec::new(),
            blob_bytes: 0,
            blobs_made: 0,
            blobs_unref: 0,
            blob_note_us: 0,
            noted_made: 0,
            noted_unref: 0,
            scan,
            display_seq: 0,
            gpu_submit_gen: 10,
            transfer_2d_gen: 2,
            verified_flushes: VerifiedFlushRing::default(),
            pending_direct: VecDeque::new(),
            no_gpu_skips: 0,
            noted_no_gpu_skips: 0,
            flush_note: FlushNote::default(),
            scratch: Scratch::default(),
        };

        // 1. Flush A: queued for display, not yet confirmed -> A cannot skip yet.
        c.pending_direct.push_back(PendingDirectFlush { seq: 1, id: buf_a, scan, gpu_gen: 10, xfer_gen: 2 });
        assert!(!c.verified_flushes.can_skip(true, c.first_frame, buf_a, scan, 10, 2, t0 + 1_000_000));

        // Display confirms seq 1 (A). Now A can skip, while unseen B must still flush once!
        c.promote_confirmed_direct(1, t0 + 2_000_000);
        assert!(c.verified_flushes.can_skip(true, c.first_frame, buf_a, scan, 10, 2, t0 + 10_000_000));
        assert!(!c.verified_flushes.can_skip(true, c.first_frame, buf_b, scan, 10, 2, t0 + 10_000_000));

        // 2. First flush of B (seq 2) confirms -> alternating A -> B -> A -> B all skip cleanly.
        c.pending_direct.push_back(PendingDirectFlush { seq: 2, id: buf_b, scan, gpu_gen: 10, xfer_gen: 2 });
        c.promote_confirmed_direct(2, t0 + 12_000_000);
        for dt in [20_000_000u64, 40_000_000, 60_000_000, 80_000_000] {
            assert!(c.verified_flushes.can_skip(true, c.first_frame, buf_a, scan, 10, 2, t0 + dt));
            assert!(c.verified_flushes.can_skip(true, c.first_frame, buf_b, scan, 10, 2, t0 + dt + 4_000_000));
        }

        // 3. GPU submit advances gpu_submit_gen -> clears ring and drops any stale in-flight pending_direct.
        c.pending_direct.push_back(PendingDirectFlush { seq: 3, id: buf_c, scan, gpu_gen: 10, xfer_gen: 2 });
        c.gpu_submit_gen += 1;
        c.invalidate_verified_flushes();
        c.promote_confirmed_direct(3, t0 + 100_000_000);
        assert!(!c.verified_flushes.can_skip(true, c.first_frame, buf_a, scan, 11, 2, t0 + 105_000_000));
        assert!(!c.verified_flushes.can_skip(true, c.first_frame, buf_b, scan, 11, 2, t0 + 105_000_000));
        assert!(!c.verified_flushes.can_skip(true, c.first_frame, buf_c, scan, 11, 2, t0 + 105_000_000));

        // 4. Transfer 2D advances transfer_2d_gen -> invalidates ring.
        c.verified_flushes.record(buf_a, scan, 11, 2, t0 + 110_000_000);
        assert!(c.verified_flushes.can_skip(true, c.first_frame, buf_a, scan, 11, 2, t0 + 120_000_000));
        c.transfer_2d_gen += 1;
        c.invalidate_verified_flushes();
        assert!(!c.verified_flushes.can_skip(true, c.first_frame, buf_a, scan, 11, 3, t0 + 125_000_000));

        // 5. Ring holds 4 swapchain buffers and evicts oldest (buf_a) when a 5th (buf_e) is confirmed.
        for (i, id) in [buf_a, buf_b, buf_c, buf_d, buf_e].into_iter().enumerate() {
            c.verified_flushes.record(id, scan, 11, 3, t0 + 200_000_000 + i as u64 * 1_000_000);
        }
        assert!(!c.verified_flushes.can_skip(true, c.first_frame, buf_a, scan, 11, 3, t0 + 210_000_000));
        for id in [buf_b, buf_c, buf_d, buf_e] {
            assert!(c.verified_flushes.can_skip(true, c.first_frame, id, scan, 11, 3, t0 + 210_000_000));
        }
    }
}
