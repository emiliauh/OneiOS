// SPDX-License-Identifier: MIT
//! The helper's own copy of the guest's frame (B,G,R,X), and the hash of each tile: the picture the layer is to show,
//! which every post fills its buffer from. [`Snapshot::update`] reads each guest row once into `row`, hashes the
//! tiles from that stable copy, and copies a tile into `pixels` only when its hash differs. The hash therefore always
//! describes the bytes copied into the snapshot. Wide frames use up to 24 horizontal tiles (60 pixels at the S24
//! Ultra's 1440-pixel width); small frames keep the original four-tile layout. A tile's hash covers B,G,R, not X.
//! `full`: every pixel is the newest picture's (the first update or put of the whole frame makes it so).
use super::direct::{Direct, Walk};
use super::protocol::FrameRef;
use super::{Rect, FORMAT_BGRX};
use crate::sys::{Errno, Result};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use xh_core::bytes::le;

pub const TILES: u32 = 4;
const WIDE_TILES: u32 = 24;
const WIDE_WIDTH: u32 = 256;
const PARALLEL_MIN_SIDE: u32 = 256;
const STRIP_WORKERS: usize = 3;
/// Skip parallel `StripPool` worker wakeups when frame updates arrive at `<= 20 Hz` (`>= 50 ms` gap).
const PARALLEL_MAX_GAP_NS: u64 = 50_000_000;

#[derive(Clone, Copy)]
struct StripGeom {
    width: u32,
    stride: usize,
    tile: u32,
    tiles_x: u32,
    skip_equal: bool,
    #[cfg(target_arch = "aarch64")]
    use_aes: bool,
}

type StripBounds = (u32, u32, u32, u32);

#[derive(Clone, Copy)]
struct StripOut {
    bounds: Option<StripBounds>,
    result: Result<()>,
    stats: ScanStats,
}

impl StripOut {
    fn empty() -> Self {
        Self { bounds: None, result: Ok(()), stats: ScanStats::default() }
    }
}

struct StripTask<'a> {
    walk: Walk<'a>,
    pixels: &'a mut [u8],
    hash: &'a mut [u64],
    y_start: u32,
    y_end: u32,
    geom: StripGeom,
    out: StripOut,
}

impl StripTask<'_> {
    fn run(&mut self, scratch: &mut [u8]) {
        self.out = process_strip(&mut self.walk, scratch, self.pixels, self.hash, self.y_start, self.y_end, self.geom);
    }
}

#[derive(Clone, Copy)]
struct TaskPtr(*mut StripTask<'static>);

// SAFETY: `TaskPtr` points into `StripPool::dispatch`'s caller-borrowed `[StripTask<'a>; STRIP_WORKERS]` slice, where
// `StripTask<'a>: Send`. `CompletionGuard` guarantees all workers finish and pointers are cleared before `dispatch`
// returns, and each worker exclusively accesses its own index.
unsafe impl Send for TaskPtr {}

struct PoolState {
    gen: u64,
    shutdown: bool,
    broken: bool,
    pending: usize,
    tasks: [TaskPtr; STRIP_WORKERS],
}

struct PoolShared {
    state: Mutex<PoolState>,
    work_cv: Condvar,
    done_cv: Condvar,
}

struct CompletionGuard<'a> {
    shared: &'a PoolShared,
    active: bool,
}

impl CompletionGuard<'_> {
    fn finish(&mut self) -> bool {
        let mut st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        while st.pending > 0 {
            st = self.shared.done_cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        st.tasks = [TaskPtr(core::ptr::null_mut()); STRIP_WORKERS];
        st.broken
    }

    fn wait(mut self) -> bool {
        let broken = self.finish();
        self.active = false;
        broken
    }
}

impl Drop for CompletionGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = self.finish();
            self.active = false;
        }
    }
}

struct WorkerFinish<'a> {
    shared: &'a PoolShared,
}

impl Drop for WorkerFinish<'_> {
    fn drop(&mut self) {
        let mut st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        if thread::panicking() {
            st.broken = true;
        }
        if st.pending > 0 {
            st.pending -= 1;
            if st.pending == 0 {
                self.shared.done_cv.notify_all();
            }
        }
    }
}

struct StripPool {
    shared: Arc<PoolShared>,
    workers: Vec<JoinHandle<()>>,
}

impl StripPool {
    fn new(stride: usize) -> Option<Self> {
        let mut scratches = Vec::with_capacity(STRIP_WORKERS);
        for _ in 0..STRIP_WORKERS {
            scratches.push(zeroed(stride).ok()?);
        }
        let shared = Arc::new(PoolShared {
            state: Mutex::new(PoolState {
                gen: 0,
                shutdown: false,
                broken: false,
                pending: 0,
                tasks: [TaskPtr(core::ptr::null_mut()); STRIP_WORKERS],
            }),
            work_cv: Condvar::new(),
            done_cv: Condvar::new(),
        });
        let mut pool = Self { shared, workers: Vec::with_capacity(STRIP_WORKERS) };
        for (idx, mut scratch) in scratches.into_iter().enumerate() {
            let shared = Arc::clone(&pool.shared);
            let handle = thread::Builder::new()
                .name(format!("xhd-strip-{}", idx + 1))
                .spawn(move || {
                    let mut seen_gen = 0u64;
                    loop {
                        let task_ptr = {
                            let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                            while !st.shutdown && st.gen == seen_gen {
                                st = shared.work_cv.wait(st).unwrap_or_else(|e| e.into_inner());
                            }
                            if st.shutdown {
                                return;
                            }
                            seen_gen = st.gen;
                            st.tasks[idx].0
                        };
                        let _finish = WorkerFinish { shared: &shared };
                        if !task_ptr.is_null() {
                            // SAFETY: `task_ptr` comes from `&mut tasks[idx]` on `dispatch`'s caller stack;
                            // `CompletionGuard` blocks `dispatch` from returning until `pending == 0` (which happens
                            // after `_finish` drops), and only worker `idx` ever touches `tasks[idx]`.
                            let task = unsafe { &mut *task_ptr };
                            task.run(&mut scratch);
                        }
                    }
                })
                .ok()?;
            pool.workers.push(handle);
        }
        Some(pool)
    }

    fn dispatch<'a>(
        &self,
        tasks: &mut [StripTask<'a>; STRIP_WORKERS],
        run_strip0: impl FnOnce(),
    ) -> core::result::Result<(), ()> {
        let mut guard = CompletionGuard { shared: &self.shared, active: false };
        {
            let mut st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.broken || st.shutdown {
                return Err(());
            }
            for (i, t) in tasks.iter_mut().enumerate() {
                st.tasks[i] = TaskPtr((t as *mut StripTask<'a>).cast::<StripTask<'static>>());
            }
            st.pending = STRIP_WORKERS;
            st.gen = st.gen.wrapping_add(1);
            guard.active = true;
            self.shared.work_cv.notify_all();
        }
        run_strip0();
        if guard.wait() {
            panic!("xhd strip worker panicked");
        }
        Ok(())
    }
}

impl Drop for StripPool {
    fn drop(&mut self) {
        {
            let mut st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
            st.shutdown = true;
            self.shared.work_cv.notify_all();
        }
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

/// Per-frame byte accounting for actual direct reads, not just the rectangle a producer supplied.
#[derive(Clone, Copy, Default)]
pub(super) struct ScanStats {
    pub reported_bytes: u64,
    pub scanned_bytes: u64,
    pub snapshot_bytes: u64,
    pub equal_rows: u64,
}

pub struct Snapshot {
    pixels: Vec<u8>,
    row: Vec<u8>,
    hash: Vec<u64>,
    pool: Option<StripPool>,
    pub stride: usize,
    pub width: u32,
    pub height: u32,
    pub tile: u32,
    tiles_x: u32,
    pub full: bool,
    /// Last `Slot::seq` completed cleanly by `update`: partial row narrowing (`k.s.changed()`) is only used when
    /// `self.full` is already `true` and `k.s.seq == last_seq + 1` (no intermediate frames coalesced in
    /// `Direct::offer`).
    last_seq: Option<u64>,
    /// Tiles overwritten by `put()` whose hashes were cleared to 0; forces a full scan on the next `update()` so
    /// `put` regions outside the next frame's `changed()` are still restored from guest RAM.
    put_dirty: Rect,
    /// Monotonic timestamp (ns) of the previous `update()` call (`0` before the first frame).
    last_update_ns: u64,
}

/// A zeroed vector of n items, or ENOMEM (the snapshot is 18 MB at 1440x3120: no memory is a case the helper handles).
fn zeroed<T: Copy + Default>(n: usize) -> Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(n).map_err(|_| Errno(libc::ENOMEM))?;
    v.resize(n, T::default());
    Ok(v)
}

impl Snapshot {
    /// ENOMEM for a size of 0 or no memory.
    pub fn new(width: u32, height: u32) -> Result<Snapshot> {
        if width == 0 || height == 0 {
            return Err(Errno(libc::ENOMEM));
        }
        let stride = width as usize * 4;
        let tile = if width >= WIDE_WIDTH { width.div_ceil(WIDE_TILES) } else { width.div_ceil(TILES) };
        let tiles_x = width.div_ceil(tile);
        let pool =
            if width >= PARALLEL_MIN_SIDE && height >= PARALLEL_MIN_SIDE { StripPool::new(stride) } else { None };
        Ok(Snapshot {
            pixels: zeroed(height as usize * stride)?,
            row: zeroed(stride)?,
            hash: zeroed(height as usize * tiles_x as usize)?,
            pool,
            stride,
            width,
            height,
            tile,
            tiles_x,
            full: false,
            last_seq: None,
            put_dirty: Rect::EMPTY,
            last_update_ns: 0,
        })
    }

    pub fn pixels(&self) -> &[u8] {
        &self.pixels
    }

    /// Reads each complete row of the pending direct frame once, then hashes and copies its changed tiles from the
    /// row scratch. Returns the bounding rectangle of changed tiles (empty: the snapshot already holds the frame) and
    /// an error of Direct::copy_direct's kind. Rows completed before a fault are in the snapshot; the incomplete row
    /// is ignored.
    ///
    /// When `self.full` is already `true` and `k.s.seq` advances cleanly by 1 from the previous completed frame with
    /// no unhashed `put()` tiles pending, `k.s.changed()` (populated from `virtio_gpu::flush_blob_plan`'s clipped
    /// `CMD_RESOURCE_FLUSH` rectangle, already relied upon by DRM and zero-copy scanouts as exact guest damage) narrows
    /// the scanned row range to `dirty.y..dirty.y.saturating_add(dirty.h).min(height)` instead of scanning all rows.
    /// Full-width rows in that band are still hashed so partial-column test slots (`test_direct`) and full-row SIMD
    /// hashing remain consistent.
    pub fn update(&mut self, d: &Direct) -> (Rect, Result<()>) {
        let (r, result, _) = self.scan(d);
        (r, result)
    }

    pub(super) fn scan(&mut self, d: &Direct) -> (Rect, Result<()>, ScanStats) {
        let mut stats = ScanStats::default();
        let mut k = match d.walk() {
            Ok(k) => k,
            Err(e) => return (Rect::EMPTY, Err(e), stats),
        };
        let now_ns = crate::sys::monotonic_ns();
        let prev_ns = self.last_update_ns;
        self.last_update_ns = now_ns;
        let active_cadence = prev_ns == 0 || now_ns.saturating_sub(prev_ns) < PARALLEL_MAX_GAP_NS;
        let width = k.s.width.min(self.width);
        let height = k.s.height.min(self.height);
        let mut reported = k.s.changed();
        let has_reported = reported.clip(width, height);
        if has_reported {
            stats.reported_bytes = u64::from(reported.w) * u64::from(reported.h) * 4;
        }
        let can_narrow = self.full
            && width == self.width
            && height == self.height
            && self.put_dirty.is_empty()
            && self.last_seq.is_some_and(|prev| k.s.seq == prev.wrapping_add(1))
            && has_reported;
        let (scan_y0, scan_y1) = if can_narrow { (reported.y, reported.y + reported.h) } else { (0, height) };
        let geom = StripGeom {
            width,
            stride: self.stride,
            tile: self.tile,
            tiles_x: self.tiles_x,
            skip_equal: self.full && self.put_dirty.is_empty(),
            #[cfg(target_arch = "aarch64")]
            use_aes: std::arch::is_aarch64_feature_detected!("aes"),
        };
        let scan_rows = scan_y1.saturating_sub(scan_y0);
        let pix_start = scan_y0 as usize * self.stride;
        let pix_end = scan_y1 as usize * self.stride;
        let hash_start = scan_y0 as usize * self.tiles_x as usize;
        let hash_end = scan_y1 as usize * self.tiles_x as usize;
        let (mut x0, mut x1, mut y0, mut y1) = (u32::MAX, 0, u32::MAX, 0);
        let mut result = Ok(());

        let (pool, pixels, hash, row_scratch) = (
            self.pool.as_ref(),
            &mut self.pixels[pix_start..pix_end],
            &mut self.hash[hash_start..hash_end],
            &mut self.row,
        );
        let mut ran_parallel = false;
        if active_cadence && scan_rows >= PARALLEL_MIN_SIDE && width >= PARALLEL_MIN_SIDE {
            if let Some(pool) = pool {
                let bands = STRIP_WORKERS as u32 + 1;
                let base = scan_rows / bands;
                let rem = scan_rows % bands;
                let mut cur_y = scan_y0;
                let mut next_band = |i: u32| {
                    let y_start = cur_y;
                    let y_end = y_start + base + u32::from(i < rem);
                    cur_y = y_end;
                    (y_start, y_end)
                };
                let (y0_0, y1_0) = next_band(0);
                let (y0_1, y1_1) = next_band(1);
                let (y0_2, y1_2) = next_band(2);
                let (y0_3, y1_3) = next_band(3);

                let (pix0, pix_rest) = pixels.split_at_mut((y1_0 - y0_0) as usize * self.stride);
                let (pix1, pix_rest) = pix_rest.split_at_mut((y1_1 - y0_1) as usize * self.stride);
                let (pix2, pix3) = pix_rest.split_at_mut((y1_2 - y0_2) as usize * self.stride);

                let tx = self.tiles_x as usize;
                let (hash0, hash_rest) = hash.split_at_mut((y1_0 - y0_0) as usize * tx);
                let (hash1, hash_rest) = hash_rest.split_at_mut((y1_1 - y0_1) as usize * tx);
                let (hash2, hash3) = hash_rest.split_at_mut((y1_2 - y0_2) as usize * tx);

                let mut tasks = [
                    StripTask {
                        walk: k.clone(),
                        pixels: pix1,
                        hash: hash1,
                        y_start: y0_1,
                        y_end: y1_1,
                        geom,
                        out: StripOut::empty(),
                    },
                    StripTask {
                        walk: k.clone(),
                        pixels: pix2,
                        hash: hash2,
                        y_start: y0_2,
                        y_end: y1_2,
                        geom,
                        out: StripOut::empty(),
                    },
                    StripTask {
                        walk: k.clone(),
                        pixels: pix3,
                        hash: hash3,
                        y_start: y0_3,
                        y_end: y1_3,
                        geom,
                        out: StripOut::empty(),
                    },
                ];
                let mut out0 = StripOut::empty();
                let dispatched = {
                    let mut k0 = k.clone();
                    pool.dispatch(&mut tasks, || {
                        out0 = process_strip(&mut k0, row_scratch, pix0, hash0, y0_0, y1_0, geom);
                    })
                };
                if dispatched.is_ok() {
                    ran_parallel = true;
                    for strip in [out0, tasks[0].out, tasks[1].out, tasks[2].out] {
                        stats.scanned_bytes += strip.stats.scanned_bytes;
                        stats.snapshot_bytes += strip.stats.snapshot_bytes;
                        stats.equal_rows += strip.stats.equal_rows;
                        if let Some((bx0, bx1, by0, by1)) = strip.bounds {
                            x0 = x0.min(bx0);
                            x1 = x1.max(bx1);
                            y0 = y0.min(by0);
                            y1 = y1.max(by1);
                        }
                        if result.is_ok() {
                            if let Err(e) = strip.result {
                                result = Err(e);
                            }
                        }
                    }
                }
            }
        }
        if !ran_parallel {
            let strip = process_strip(&mut k, row_scratch, pixels, hash, scan_y0, scan_y1, geom);
            stats.scanned_bytes += strip.stats.scanned_bytes;
            stats.snapshot_bytes += strip.stats.snapshot_bytes;
            stats.equal_rows += strip.stats.equal_rows;
            if let Some((bx0, bx1, by0, by1)) = strip.bounds {
                (x0, x1, y0, y1) = (bx0, bx1, by0, by1);
            }
            result = strip.result;
        }
        let changed = if y0 != u32::MAX { Rect::new(x0, y0, x1 - x0, y1 - y0) } else { Rect::EMPTY };
        // Whole only when the guest's frame covers the snapshot: a smaller frame leaves the rest unknown.
        if result.is_ok() {
            if !self.full {
                self.full = width == self.width && height == self.height;
            }
            if width == self.width && height == self.height {
                self.last_seq = Some(k.s.seq);
                if !can_narrow {
                    self.put_dirty = Rect::EMPTY;
                }
            } else {
                self.last_seq = None;
            }
        }
        (changed, result, stats)
    }

    /// xnuhost's own pixels (the memfd, B,G,R,X) over rectangle r of the snapshot; those tiles' hashes are dropped, so
    /// the next direct frame copies them again. EINVAL for another format.
    pub fn put(&mut self, f: &FrameRef<'_>, mut r: Rect) -> Result<()> {
        if f.pixels.is_empty() || f.format != FORMAT_BGRX {
            return Err(Errno(libc::EINVAL));
        }
        if !r.clip(self.width.min(f.width), self.height.min(f.height)) {
            return Ok(());
        }
        let bytes = r.w as usize * 4;
        for row in r.y..r.y + r.h {
            let to = row as usize * self.stride + r.x as usize * 4;
            let from = row as usize * f.stride as usize + r.x as usize * 4;
            self.pixels[to..to + bytes].copy_from_slice(&f.pixels[from..from + bytes]);
            let last = ((r.x + r.w - 1) / self.tile).min(self.tiles_x - 1);
            for t in r.x / self.tile..=last {
                self.hash[row as usize * self.tiles_x as usize + t as usize] = 0;
            }
        }
        self.put_dirty.union(&r);
        if r == Rect::whole(self.width, self.height) {
            self.full = true;
        }
        Ok(())
    }
}

fn process_strip(
    k: &mut Walk<'_>,
    row_scratch: &mut [u8],
    pixels: &mut [u8],
    hash: &mut [u64],
    y_start: u32,
    y_end: u32,
    geom: StripGeom,
) -> StripOut {
    let row_bytes = geom.width as usize * 4;
    let (mut x0, mut x1, mut y0, mut y1) = (u32::MAX, 0u32, u32::MAX, 0u32);
    let mut stats = ScanStats::default();
    for row in y_start..y_end {
        // Fast path: view the row directly in guest RAM without copying 18 MiB/frame into `row_scratch`, falling back
        // to `row_into` only when a row crosses a non-contiguous segment boundary. Do not publish a partial row if a
        // segment is invalid or the pending slot was reused mid-read.
        let (read, zero_copy): (&[u8], bool) = match k.row_view(row, 0, row_bytes) {
            Ok(Some(view)) => (view, true),
            Ok(None) => {
                let scratch = &mut row_scratch[..row_bytes];
                if let Err(e) = k.row_into(row, 0, scratch) {
                    let bounds = (y0 != u32::MAX).then_some((x0, x1, y0, y1));
                    return StripOut { bounds, result: Err(e), stats };
                }
                (&*scratch, false)
            }
            Err(e) => {
                let bounds = (y0 != u32::MAX).then_some((x0, x1, y0, y1));
                return StripOut { bounds, result: Err(e), stats };
            }
        };
        stats.scanned_bytes += row_bytes as u64;
        let local_row = (row - y_start) as usize;
        let pix_base = local_row * geom.stride;
        // A producer's damage is not a reliable bound: newer direct slots can supersede unseen ones.
        // A byte-for-byte match against a complete snapshot is an exact no-op independent of the
        // reported rectangle, and avoids hashing every tile of a static row. A different X byte only
        // makes us take the original path, whose hashes deliberately ignore X.
        if geom.skip_equal && read == &pixels[pix_base..pix_base + row_bytes] {
            stats.equal_rows += 1;
            continue;
        }
        let hash_base = local_row * geom.tiles_x as usize;
        let pix_row = &mut pixels[pix_base..pix_base + row_bytes];
        let hash_row = &mut hash[hash_base..hash_base + geom.tiles_x as usize];
        #[cfg(target_arch = "aarch64")]
        let (updated, copied) = if geom.use_aes {
            // SAFETY: `read` covers `row_bytes`, `pix_row` covers `row_bytes`, `hash_row` covers `tiles_x`, and
            // `aes`/`neon` support was verified by the caller.
            unsafe { update_row_aes(read, pix_row, hash_row, geom.width, geom.tile, geom.tiles_x, zero_copy) }
        } else {
            update_row_scalar(read, pix_row, hash_row, geom.width, geom.tile, geom.tiles_x, zero_copy)
        };
        #[cfg(not(target_arch = "aarch64"))]
        let (updated, copied) =
            update_row_scalar(read, pix_row, hash_row, geom.width, geom.tile, geom.tiles_x, zero_copy);
        stats.snapshot_bytes += copied;
        if let Some((rx0, rx1)) = updated {
            x0 = x0.min(rx0);
            x1 = x1.max(rx1);
            y0 = y0.min(row);
            y1 = row + 1;
        }
    }
    let bounds = (y0 != u32::MAX).then_some((x0, x1, y0, y1));
    StripOut { bounds, result: Ok(()), stats }
}

/// Four lanes of two pixels each (one 64-bit word, the X bytes masked off), a rotate and a multiply a step: the four
/// chains run side by side, and the rotate brings every bit of a change into the low bits the next multiply spreads
/// up (a multiply alone only carries a change upwards: two pixels' high bytes could then cancel in 16 bits).
#[inline]
fn hash_step(lane: u64, w: u64) -> u64 {
    let lane = lane.wrapping_add((w & 0x00ff_ffff_00ff_ffff).wrapping_add(1));
    lane.rotate_left(23).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

/// Scalar tile hashing (masking the `X` byte) used on non-AArch64 hosts or AArch64 cores without AES instructions.
fn hash_tile_scalar(p: &[u8], pixels: u32) -> u64 {
    let (mut a, mut b, mut c, mut e) = (1u64, 2u64, 3u64, 4u64);
    let pixels = pixels as usize;
    let mut i = 0;
    while i + 8 <= pixels {
        let at = i * 4;
        a = hash_step(a, le::u64(p, at));
        b = hash_step(b, le::u64(p, at + 8));
        c = hash_step(c, le::u64(p, at + 16));
        e = hash_step(e, le::u64(p, at + 24));
        i += 8;
    }
    while i + 2 <= pixels {
        a = hash_step(a, le::u64(p, i * 4));
        i += 2;
    }
    if i < pixels {
        b = hash_step(b, le::u32(p, i * 4) as u64);
    }
    let mut h = a ^ b.wrapping_mul(3) ^ c.wrapping_mul(5) ^ e.wrapping_mul(7) ^ ((pixels as u64) << 48);
    h ^= h >> 31;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 29;
    h | 1
}

#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
struct AesKeys {
    mask: core::arch::aarch64::uint8x16_t,
    k0: core::arch::aarch64::uint8x16_t,
    k1: core::arch::aarch64::uint8x16_t,
    k2: core::arch::aarch64::uint8x16_t,
    k3: core::arch::aarch64::uint8x16_t,
    k_mix: core::arch::aarch64::uint8x16_t,
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,aes")]
#[inline]
unsafe fn aes_keys() -> AesKeys {
    use core::arch::aarch64::vld1q_u8;
    const MASK: [u8; 16] =
        [0xff, 0xff, 0xff, 0x00, 0xff, 0xff, 0xff, 0x00, 0xff, 0xff, 0xff, 0x00, 0xff, 0xff, 0xff, 0x00];
    // SAFETY: static 16-byte slices are valid for unaligned `vld1q_u8` reads; `neon` is enabled.
    unsafe {
        AesKeys {
            mask: vld1q_u8(MASK.as_ptr()),
            k0: vld1q_u8(b"OneiOS_TileHsh00".as_ptr()),
            k1: vld1q_u8(b"OneiOS_TileHsh11".as_ptr()),
            k2: vld1q_u8(b"OneiOS_TileHsh22".as_ptr()),
            k3: vld1q_u8(b"OneiOS_TileHsh33".as_ptr()),
            k_mix: vld1q_u8(b"OneiOS_FinalMix!".as_ptr()),
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,aes")]
#[inline]
unsafe fn hash_tile_aes_finalize(
    s0: core::arch::aarch64::uint8x16_t,
    s1: core::arch::aarch64::uint8x16_t,
    s2: core::arch::aarch64::uint8x16_t,
    s3: core::arch::aarch64::uint8x16_t,
    k_mix: core::arch::aarch64::uint8x16_t,
) -> u64 {
    use core::arch::aarch64::*;
    // SAFETY: `neon,aes` are enabled on this function and all arguments are register values.
    unsafe {
        // Shift lanes by distinct byte offsets before one final AES MixColumns step so equal deltas across
        // lanes never cancel while avoiding serial multi-round chains at the end of every tile.
        let s1r = vextq_u8::<3>(s1, s1);
        let s2r = vextq_u8::<5>(s2, s2);
        let s3r = vextq_u8::<7>(s3, s3);
        let left = veorq_u8(s0, s1r);
        let right = veorq_u8(veorq_u8(s2r, s3r), k_mix);
        let m = vaesmcq_u8(vaeseq_u8(left, right));
        let u = vreinterpretq_u64_u8(m);
        (vgetq_lane_u64::<0>(u) ^ vgetq_lane_u64::<1>(u)) | 1
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,aes")]
#[inline]
unsafe fn hash_tile_aes_generic(p: *const u8, pixels: u32, keys: AesKeys) -> u64 {
    use core::arch::aarch64::*;
    // SAFETY: callers guarantee `p` is valid for reading `pixels * 4` bytes and `neon,aes` are enabled.
    unsafe {
        let mask = keys.mask;
        let len_vec = vreinterpretq_u8_u32(vdupq_n_u32(pixels));
        let mut s0 = veorq_u8(keys.k0, len_vec);
        let mut s1 = keys.k1;
        let mut s2 = keys.k2;
        let mut s3 = keys.k3;

        let n = pixels as usize;
        let mut i = 0usize;
        while i + 16 <= n {
            let ptr = p.add(i * 4);
            let d0 = vandq_u8(vld1q_u8(ptr), mask);
            let d1 = vandq_u8(vld1q_u8(ptr.add(16)), mask);
            let d2 = vandq_u8(vld1q_u8(ptr.add(32)), mask);
            let d3 = vandq_u8(vld1q_u8(ptr.add(48)), mask);
            s0 = vaesmcq_u8(vaeseq_u8(s0, d0));
            s1 = vaesmcq_u8(vaeseq_u8(s1, d1));
            s2 = vaesmcq_u8(vaeseq_u8(s2, d2));
            s3 = vaesmcq_u8(vaeseq_u8(s3, d3));
            i += 16;
        }
        if i + 8 <= n {
            let ptr = p.add(i * 4);
            let d0 = vandq_u8(vld1q_u8(ptr), mask);
            let d1 = vandq_u8(vld1q_u8(ptr.add(16)), mask);
            s0 = vaesmcq_u8(vaeseq_u8(s0, d0));
            s1 = vaesmcq_u8(vaeseq_u8(s1, d1));
            i += 8;
        }
        if i + 4 <= n {
            let d2 = vandq_u8(vld1q_u8(p.add(i * 4)), mask);
            s2 = vaesmcq_u8(vaeseq_u8(s2, d2));
            i += 4;
        }
        if i < n {
            let mut tail = [0u8; 16];
            core::ptr::copy_nonoverlapping(p.add(i * 4), tail.as_mut_ptr(), (n - i) * 4);
            let d3 = vandq_u8(vld1q_u8(tail.as_ptr()), mask);
            s3 = vaesmcq_u8(vaeseq_u8(s3, d3));
        }
        hash_tile_aes_finalize(s0, s1, s2, s3, keys.k_mix)
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,aes")]
#[inline]
unsafe fn hash_tile_aes_with(p: *const u8, pixels: u32, keys: AesKeys) -> u64 {
    use core::arch::aarch64::*;
    // SAFETY: callers guarantee `p` is valid for reading `pixels * 4` bytes and `neon,aes` are enabled.
    unsafe {
        let mask = keys.mask;
        let len_vec = vreinterpretq_u8_u32(vdupq_n_u32(pixels));
        let mut s0 = veorq_u8(keys.k0, len_vec);
        let mut s1 = keys.k1;
        let mut s2 = keys.k2;
        let mut s3 = keys.k3;

        if pixels == 60 {
            // Fast path for 1440px-wide 24-tile rows (`1440 / 24 = 60` px = 240 bytes): straight-line 15x 16B loads.
            for chunk in 0..3 {
                let ptr = p.add(chunk * 64);
                let d0 = vandq_u8(vld1q_u8(ptr), mask);
                let d1 = vandq_u8(vld1q_u8(ptr.add(16)), mask);
                let d2 = vandq_u8(vld1q_u8(ptr.add(32)), mask);
                let d3 = vandq_u8(vld1q_u8(ptr.add(48)), mask);
                s0 = vaesmcq_u8(vaeseq_u8(s0, d0));
                s1 = vaesmcq_u8(vaeseq_u8(s1, d1));
                s2 = vaesmcq_u8(vaeseq_u8(s2, d2));
                s3 = vaesmcq_u8(vaeseq_u8(s3, d3));
            }
            let ptr = p.add(192);
            let d0 = vandq_u8(vld1q_u8(ptr), mask);
            let d1 = vandq_u8(vld1q_u8(ptr.add(16)), mask);
            let d2 = vandq_u8(vld1q_u8(ptr.add(32)), mask);
            s0 = vaesmcq_u8(vaeseq_u8(s0, d0));
            s1 = vaesmcq_u8(vaeseq_u8(s1, d1));
            s2 = vaesmcq_u8(vaeseq_u8(s2, d2));
            hash_tile_aes_finalize(s0, s1, s2, s3, keys.k_mix)
        } else if pixels == 55 {
            // Fast path for S25U 1320px-wide 24-tile rows (`1320 / 24 = 55` px = 220 bytes):
            // 3x 64B (192B) + 16B into s2 (bytes 192..208) + 12B zero-padded into s3 (bytes 208..220),
            // matching `hash_tile_aes_generic`'s exact lane assignments without a stack copy.
            for chunk in 0..3 {
                let ptr = p.add(chunk * 64);
                let d0 = vandq_u8(vld1q_u8(ptr), mask);
                let d1 = vandq_u8(vld1q_u8(ptr.add(16)), mask);
                let d2 = vandq_u8(vld1q_u8(ptr.add(32)), mask);
                let d3 = vandq_u8(vld1q_u8(ptr.add(48)), mask);
                s0 = vaesmcq_u8(vaeseq_u8(s0, d0));
                s1 = vaesmcq_u8(vaeseq_u8(s1, d1));
                s2 = vaesmcq_u8(vaeseq_u8(s2, d2));
                s3 = vaesmcq_u8(vaeseq_u8(s3, d3));
            }
            let d2 = vandq_u8(vld1q_u8(p.add(192)), mask);
            // Overlapping 16B load at bytes 204..220 shifted right 4B with 0s yields [p[208..220], 0, 0, 0, 0].
            let tail = vextq_u8::<4>(vld1q_u8(p.add(204)), vdupq_n_u8(0));
            let d3 = vandq_u8(tail, mask);
            s2 = vaesmcq_u8(vaeseq_u8(s2, d2));
            s3 = vaesmcq_u8(vaeseq_u8(s3, d3));
            hash_tile_aes_finalize(s0, s1, s2, s3, keys.k_mix)
        } else {
            hash_tile_aes_generic(p, pixels, keys)
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,aes")]
#[inline]
unsafe fn hash_tile_aes(p: *const u8, pixels: u32) -> u64 {
    // SAFETY: callers guarantee `p` is valid for reading `pixels * 4` bytes and `neon,aes` are enabled.
    unsafe { hash_tile_aes_with(p, pixels, aes_keys()) }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,aes")]
unsafe fn update_row_aes(
    read: &[u8],
    pixels_row: &mut [u8],
    hash_row: &mut [u64],
    width: u32,
    tile: u32,
    tiles_x: u32,
    zero_copy: bool,
) -> (Option<(u32, u32)>, u64) {
    debug_assert!(read.len() >= width as usize * 4);
    debug_assert!(pixels_row.len() >= width as usize * 4);
    debug_assert!(hash_row.len() >= tiles_x as usize);
    // SAFETY: `neon,aes` are enabled on this function.
    let keys = unsafe { aes_keys() };
    let (mut x0, mut x1) = (u32::MAX, 0u32);
    let mut copied = 0u64;
    for t in 0..tiles_x {
        let x = t * tile;
        if x >= width {
            break;
        }
        let w = (width - x).min(tile);
        if w == 0 {
            continue;
        }
        let at = x as usize * 4;
        let len = w as usize * 4;
        // SAFETY: `at + len <= width * 4 <= read.len()`, `t < tiles_x <= hash_row.len()`, and `neon,aes` are enabled.
        unsafe {
            let h = hash_tile_aes_with(read.as_ptr().add(at), w, keys);
            let slot = hash_row.get_unchecked_mut(t as usize);
            if *slot == h {
                continue;
            }
            let dst = &mut pixels_row[at..at + len];
            dst.copy_from_slice(&read[at..at + len]);
            copied += len as u64;
            *slot = if zero_copy { hash_tile_aes_with(dst.as_ptr(), w, keys) } else { h };
        }
        x0 = x0.min(x);
        x1 = x1.max(x + w);
    }
    ((x0 < x1).then_some((x0, x1)), copied)
}

fn update_row_scalar(
    read: &[u8],
    pixels_row: &mut [u8],
    hash_row: &mut [u64],
    width: u32,
    tile: u32,
    tiles_x: u32,
    zero_copy: bool,
) -> (Option<(u32, u32)>, u64) {
    let (mut x0, mut x1) = (u32::MAX, 0u32);
    let mut copied = 0u64;
    for t in 0..tiles_x {
        let x = t * tile;
        if x >= width {
            break;
        }
        let w = (width - x).min(tile);
        if w == 0 {
            continue;
        }
        let at = x as usize * 4;
        let tile_bytes = &read[at..at + w as usize * 4];
        let h = hash_tile_scalar(tile_bytes, w);
        let slot = &mut hash_row[t as usize];
        if *slot == h {
            continue;
        }
        let dst = &mut pixels_row[at..at + tile_bytes.len()];
        dst.copy_from_slice(tile_bytes);
        copied += tile_bytes.len() as u64;
        *slot = if zero_copy { hash_tile_scalar(dst, w) } else { h };
        x0 = x0.min(x);
        x1 = x1.max(x + w);
    }
    ((x0 < x1).then_some((x0, x1)), copied)
}

/// The hash of a tile of `pixels` B,G,R,X pixels at the start of p. Never 0 (0: no hash, a tile xnuhost drew or not
/// read yet).
pub fn hash_tile(p: &[u8], pixels: u32) -> u64 {
    assert!(
        pixels.checked_mul(4).is_some_and(|bytes| p.len() >= bytes as usize),
        "tile slice too small for {pixels} pixels"
    );
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("aes") {
            // SAFETY: checked above that `p.len() >= pixels * 4` and `aes`/`neon` support is detected.
            return unsafe { hash_tile_aes(p.as_ptr(), pixels) };
        }
    }
    hash_tile_scalar(p, pixels)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::{self, Map};
    use crate::xhd::direct::{Seg, Slot};
    use crate::xhd::protocol::{drain_direct, memfd, Kind, Message};
    use std::hint::black_box;
    use std::os::fd::AsFd;
    use std::time::{Duration, Instant};

    #[test]
    fn row_view_zero_copy_and_non_contiguous_fallback() {
        const W: u32 = 16;
        const H: u32 = 4;
        const STRIDE: usize = W as usize * 4; // 64 bytes/row
        const RAM: usize = 4096;
        const SLOT_BYTES: usize = 4096;

        let ram_fd = memfd("test-rv-ram", RAM).unwrap();
        let tab_fd = memfd("test-rv-tab", SLOT_BYTES).unwrap();
        let mut ram_map = Map::new(ram_fd.as_fd(), RAM, true).unwrap();
        let mut tab_map = Map::new(tab_fd.as_fd(), SLOT_BYTES, true).unwrap();

        // Populate two non-contiguous regions in RAM:
        // seg 0: [0..96) (row 0 = 0..64 fits in 1 seg; row 1 = 64..128 crosses non-contiguous seg 0 -> seg 1)
        // seg 1: [512..672) (160 bytes: second half of row 1 + row 2 + row 3)
        for i in 0..RAM {
            ram_map.bytes_mut()[i] = ((i * 7 + 3) & 0xff) as u8;
        }
        let slot = Slot {
            seq: 1,
            offset: 0,
            stride: STRIDE as u32,
            width: W,
            height: H,
            nsegs: 2,
            x: 0,
            y: 0,
            w: W,
            h: H,
            format: 1,
        };
        tab_map.bytes_mut()[..Slot::BYTES].copy_from_slice(&slot.encode());
        let segs = [Seg { offset: 0, length: 96 }, Seg { offset: 512, length: 160 }];
        for (i, seg) in segs.iter().enumerate() {
            let at = Slot::BYTES + i * Seg::BYTES;
            tab_map.bytes_mut()[at..at + Seg::BYTES].copy_from_slice(&seg.encode());
        }

        let (x, helper) = sys::seqpacket_pair().unwrap();
        Message::new(Kind::Memory, RAM as u32, 0, 1, SLOT_BYTES as u32)
            .send(x.as_fd(), &[ram_fd.as_fd(), tab_fd.as_fd()], 0)
            .unwrap();
        Message::new(Kind::Frame, 0, 1, 0, 0).send(x.as_fd(), &[], 0).unwrap();

        let mut direct = Direct::new();
        let mut damage = Rect::EMPTY;
        assert!(drain_direct(helper.as_fd(), W, H, &mut damage, Some(&mut direct)));

        let mut walk = direct.walk().unwrap();
        // Row 0 fits inside seg 0 -> Some zero-copy view.
        assert_eq!(walk.row_view(0, 0, STRIDE).unwrap().unwrap(), &ram_map.bytes()[0..64]);
        // Row 1 crosses non-contiguous seg 0 -> seg 1 -> None (fallback required).
        assert!(walk.row_view(1, 0, STRIDE).unwrap().is_none());
        // Row 2 fits inside seg 1 -> Some zero-copy view at 512 + 32..512 + 96.
        assert_eq!(walk.row_view(2, 0, STRIDE).unwrap().unwrap(), &ram_map.bytes()[544..608]);

        // Verify Snapshot::update matches Direct::copy_direct byte-for-byte.
        let mut snap = Snapshot::new(W, H).unwrap();
        let (r, res) = snap.update(&direct);
        assert!(res.is_ok() && r == Rect::whole(W, H));
        let mut expected = vec![0u8; H as usize * STRIDE];
        direct.copy_direct(&mut expected, STRIDE, W, H, false, None).unwrap();
        assert_eq!(snap.pixels(), &expected);
        // Both contiguous and non-contiguous equal rows avoid tile hashing, not source validation.
        let (r2, res2, stats) = snap.scan(&direct);
        assert!(res2.is_ok() && r2.is_empty());
        assert_eq!((stats.equal_rows, stats.scanned_bytes, stats.snapshot_bytes), (4, 256, 0));

        // A lying/stale tiny producer hint cannot hide a disjoint real mutation in the later segment.
        let tiny = Slot { w: 1, h: 1, ..slot };
        tab_map.bytes_mut()[..Slot::BYTES].copy_from_slice(&tiny.encode());
        ram_map.bytes_mut()[544 + 4 * 12] ^= 0xfe;
        let (r3, res3, stats) = snap.scan(&direct);
        assert!(res3.is_ok());
        assert_eq!(r3, Rect::new(12, 2, 4, 1));
        assert_eq!(
            (stats.equal_rows, stats.reported_bytes, stats.scanned_bytes, stats.snapshot_bytes),
            (3, 4, 256, 16)
        );
        direct.copy_direct(&mut expected, STRIDE, W, H, false, Some(Rect::whole(W, H))).unwrap();
        assert_eq!(snap.pixels(), &expected);
    }

    #[test]
    #[ignore]
    fn bench_snapshot_update_1440x3120() {
        const W: u32 = 1440;
        const H: u32 = 3120;
        const STRIDE: usize = W as usize * 4;
        const FRAME_BYTES: usize = STRIDE * H as usize;
        const RAM: usize = 18 << 20;
        const SEG_LEN: usize = 16 << 10; // realistic 16 KiB guest pages
        const NSEGS: usize = FRAME_BYTES.div_ceil(SEG_LEN);
        const SLOTS: usize = 2;
        const SLOT_BYTES: usize = 32 << 10;
        const FRAMES: usize = 30;
        const CHANGED_ROWS: usize = (H as usize) / 20; // 5% of rows (156 rows)

        const { assert!(FRAME_BYTES <= RAM) };
        const { assert!(Slot::BYTES + NSEGS * Seg::BYTES <= SLOT_BYTES) };

        let ram_fd = memfd("bench-snap-ram", RAM).unwrap();
        let tab_fd = memfd("bench-snap-tab", SLOTS * SLOT_BYTES).unwrap();
        let mut ram_map = Map::new(ram_fd.as_fd(), RAM, true).unwrap();
        let mut tab_map = Map::new(tab_fd.as_fd(), SLOTS * SLOT_BYTES, true).unwrap();

        // Populate synthetic 18 MiB BGRX frame deterministically.
        for (i, b) in ram_map.bytes_mut()[..FRAME_BYTES].iter_mut().enumerate() {
            *b = ((i as u32).wrapping_mul(2654435761) >> 24) as u8;
        }

        // Write slot 0 + 16 KiB segment table.
        let slot = Slot {
            seq: 1,
            offset: 0,
            stride: STRIDE as u32,
            width: W,
            height: H,
            nsegs: NSEGS as u32,
            x: 0,
            y: 0,
            w: W,
            h: H,
            format: 1,
        };
        tab_map.bytes_mut()[..Slot::BYTES].copy_from_slice(&slot.encode());
        for i in 0..NSEGS {
            let off = i * SEG_LEN;
            let len = SEG_LEN.min(RAM - off);
            let seg = Seg { offset: off as u64, length: len as u64 };
            let at = Slot::BYTES + i * Seg::BYTES;
            tab_map.bytes_mut()[at..at + Seg::BYTES].copy_from_slice(&seg.encode());
        }

        let (x, helper) = sys::seqpacket_pair().unwrap();
        let mem_msg = Message::new(Kind::Memory, RAM as u32, 0, SLOTS as u32, SLOT_BYTES as u32);
        let frame_msg = Message::new(Kind::Frame, 0, 1, 0, 0);
        mem_msg.send(x.as_fd(), &[ram_fd.as_fd(), tab_fd.as_fd()], 0).unwrap();
        frame_msg.send(x.as_fd(), &[], 0).unwrap();

        let mut direct = Direct::new();
        let mut damage = Rect::EMPTY;
        assert!(drain_direct(helper.as_fd(), W, H, &mut damage, Some(&mut direct)));

        let mut snap = Snapshot::new(W, H).unwrap();
        let tile_bytes = snap.tile as usize * 4;
        let tiles_x = snap.tiles_x as usize;

        // Prime 1 full frame.
        let (r0, e0) = snap.update(&direct);
        assert!(e0.is_ok() && snap.full && r0 == Rect::whole(W, H));

        let mutate_5pct = |ram: &mut [u8], step: usize| {
            for r in 0..CHANGED_ROWS {
                let row = (step * CHANGED_ROWS + r) % H as usize;
                let row_off = row * STRIDE;
                for t in 0..tiles_x {
                    // Flip a B byte in every tile of this row so the whole row is dirty.
                    ram[row_off + t * tile_bytes] ^= 0x5a;
                }
            }
        };

        // Warmup (2 frames)
        for w in 0..2 {
            mutate_5pct(ram_map.bytes_mut(), w);
            let (rect, res) = snap.update(black_box(&direct));
            assert!(res.is_ok() && !rect.is_empty());
            black_box(rect);
        }

        // Timed: 30 frames with 5% rows changed each frame.
        let mut total = Duration::ZERO;
        let mut changed_rows_sum = 0u64;
        for f in 0..FRAMES {
            mutate_5pct(ram_map.bytes_mut(), f + 2);
            let t0 = Instant::now();
            let (rect, res) = snap.update(black_box(&direct));
            total += t0.elapsed();
            assert!(res.is_ok() && !rect.is_empty());
            changed_rows_sum += u64::from(rect.h);
            black_box(rect);
        }
        black_box(changed_rows_sum);

        let ms = total.as_secs_f64() * 1e3;
        let ms_per_frame = ms / FRAMES as f64;
        let mb_s = (FRAMES * FRAME_BYTES) as f64 / total.as_secs_f64() / 1e6;
        println!(
            "BENCH bench_snapshot_update_1440x3120: {FRAMES} frames (1440x3120, 5% dirty) in {ms:.2} ms \
             ({ms_per_frame:.2} ms/frame, {mb_s:.1} MB/s)"
        );
    }

    #[test]
    fn hash_invariants_across_tile_widths() {
        for &w in &[1u32, 3, 4, 7, 15, 16, 45, 55, 60, 64, 120] {
            let mut p: Vec<u8> = (0..w as usize * 4).map(|i| (i * 11 + 5) as u8).collect();
            let h = hash_tile(&p, w);
            assert_ne!(h, 0);
            assert_eq!(hash_tile(&p, w), h);
            let hs = super::hash_tile_scalar(&p, w);
            assert_ne!(hs, 0);
            for i in (3..p.len()).step_by(4) {
                p[i] ^= 0xff;
            }
            assert_eq!(hash_tile(&p, w), h, "X byte affected width {w}");
            assert_eq!(super::hash_tile_scalar(&p, w), hs);
            let limit = w.min(60) as usize;
            for i in 0..limit {
                p[i * 4] ^= 1;
                assert_ne!(hash_tile(&p, w), h, "single bit failed width {w} px {i}");
                p[i * 4] ^= 1;
                if i + 1 < limit {
                    p[i * 4 + 2] ^= 0x80;
                    p[(i + 1) * 4 + 2] ^= 0x80;
                    assert_ne!(hash_tile(&p, w), h, "pair flip cancelled width {w} px {i}");
                    p[i * 4 + 2] ^= 0x80;
                    p[(i + 1) * 4 + 2] ^= 0x80;
                }
            }
        }
    }

    #[test]
    fn partial_dirty_rect_narrows_scan_and_recovers_safely() {
        const W: u32 = 16;
        const H: u32 = 16;
        const STRIDE: usize = W as usize * 4;
        const RAM: usize = 8192;
        const SLOT_BYTES: usize = 4096;

        let ram_fd = memfd("test-dirty-ram", RAM).unwrap();
        let tab_fd = memfd("test-dirty-tab", SLOT_BYTES).unwrap();
        let mut ram_map = Map::new(ram_fd.as_fd(), RAM, true).unwrap();
        let mut tab_map = Map::new(tab_fd.as_fd(), SLOT_BYTES, true).unwrap();

        for (i, b) in ram_map.bytes_mut()[..H as usize * STRIDE].iter_mut().enumerate() {
            *b = ((i * 13 + 7) & 0xff) as u8;
        }
        let seg = Seg { offset: 0, length: (H as usize * STRIDE) as u64 };
        tab_map.bytes_mut()[Slot::BYTES..Slot::BYTES + Seg::BYTES].copy_from_slice(&seg.encode());

        let (x, helper) = sys::seqpacket_pair().unwrap();
        Message::new(Kind::Memory, RAM as u32, 0, 1, SLOT_BYTES as u32)
            .send(x.as_fd(), &[ram_fd.as_fd(), tab_fd.as_fd()], 0)
            .unwrap();

        let mut direct = Direct::new();
        let mut damage = Rect::EMPTY;
        let send_slot = |tab: &mut Map, seq: u64, rect: Rect| {
            let slot = Slot {
                seq,
                offset: 0,
                stride: STRIDE as u32,
                width: W,
                height: H,
                nsegs: 1,
                x: rect.x,
                y: rect.y,
                w: rect.w,
                h: rect.h,
                format: 1,
            };
            tab.bytes_mut()[..Slot::BYTES].copy_from_slice(&slot.encode());
            Message::new(Kind::Frame, 0, seq as u32, (seq >> 32) as u32, 0).send(x.as_fd(), &[], 0).unwrap();
        };

        // 1. Prime full frame (seq 1).
        send_slot(&mut tab_map, 1, Rect::whole(W, H));
        assert!(drain_direct(helper.as_fd(), W, H, &mut damage, Some(&mut direct)));
        let mut snap = Snapshot::new(W, H).unwrap();
        let (r1, e1) = snap.update(&direct);
        assert!(e1.is_ok() && snap.full && r1 == Rect::whole(W, H));

        // 2. Partial dirty rect (seq 2 = 1 + 1, rows 4..7): only rows 4..7 are scanned, leaving row 10 at seq 1's bytes.
        let row10_orig = ram_map.bytes()[10 * STRIDE];
        ram_map.bytes_mut()[5 * STRIDE] ^= 0xff;
        ram_map.bytes_mut()[10 * STRIDE] ^= 0xff;
        send_slot(&mut tab_map, 2, Rect::new(0, 4, W, 3));
        assert!(drain_direct(helper.as_fd(), W, H, &mut damage, Some(&mut direct)));
        let (r2, e2) = snap.update(&direct);
        assert!(e2.is_ok() && r2 == Rect::new(0, 5, 4, 1), "got {r2:?}");
        assert_eq!(snap.pixels()[5 * STRIDE], ram_map.bytes()[5 * STRIDE]);
        assert_eq!(snap.pixels()[10 * STRIDE], row10_orig);

        // 3. Skipped/coalesced seq (seq 4 after seq 2): falls back to full scan and picks up row 10.
        send_slot(&mut tab_map, 4, Rect::new(0, 0, W, 2));
        assert!(drain_direct(helper.as_fd(), W, H, &mut damage, Some(&mut direct)));
        let (r4, e4) = snap.update(&direct);
        assert!(e4.is_ok() && r4 == Rect::new(0, 10, 4, 1), "got {r4:?}");
        assert_eq!(snap.pixels()[10 * STRIDE], ram_map.bytes()[10 * STRIDE]);

        // 4. Snapshot::put() outside the next partial dirty rect forces full rescan so put tiles are restored.
        let own_mem = vec![0x33u8; H as usize * STRIDE];
        let own = FrameRef { width: W, height: H, stride: STRIDE as u32, format: FORMAT_BGRX, pixels: &own_mem };
        snap.put(&own, Rect::new(0, 12, 4, 2)).unwrap();
        assert_eq!(snap.pixels()[12 * STRIDE], 0x33);
        ram_map.bytes_mut()[5 * STRIDE] ^= 0x55;
        send_slot(&mut tab_map, 5, Rect::new(0, 4, W, 2));
        assert!(drain_direct(helper.as_fd(), W, H, &mut damage, Some(&mut direct)));
        let (r5, e5) = snap.update(&direct);
        assert!(e5.is_ok() && r5.y == 5 && r5.y + r5.h == 14, "got {r5:?}");
        assert_eq!(snap.pixels()[12 * STRIDE], ram_map.bytes()[12 * STRIDE]);

        // 5. Empty or out-of-bounds dirty rect falls back to full scan safely.
        ram_map.bytes_mut()[STRIDE] ^= 0xff;
        send_slot(&mut tab_map, 6, Rect::EMPTY);
        assert!(drain_direct(helper.as_fd(), W, H, &mut damage, Some(&mut direct)));
        let (r6, e6) = snap.update(&direct);
        assert!(e6.is_ok() && r6 == Rect::new(0, 1, 4, 1), "got {r6:?}");

        ram_map.bytes_mut()[2 * STRIDE] ^= 0xff;
        send_slot(&mut tab_map, 7, Rect::new(0, H, W, 2));
        assert!(drain_direct(helper.as_fd(), W, H, &mut damage, Some(&mut direct)));
        let (r7, e7) = snap.update(&direct);
        assert!(e7.is_ok() && r7 == Rect::new(0, 2, 4, 1), "got {r7:?}");
    }

    #[test]
    fn parallel_strip_update_matches_copy_direct() {
        const W: u32 = 320;
        const H: u32 = 320;
        const STRIDE: usize = W as usize * 4;
        const FRAME_BYTES: usize = STRIDE * H as usize;
        const SEG_LEN: usize = 40_000;
        const SEG_GAP: usize = 65_536;
        const NSEGS: usize = FRAME_BYTES.div_ceil(SEG_LEN);
        const RAM: usize = NSEGS * SEG_GAP;
        const SLOT_BYTES: usize = 4096;

        let ram_fd = memfd("test-par-ram", RAM).unwrap();
        let tab_fd = memfd("test-par-tab", SLOT_BYTES).unwrap();
        let mut ram_map = Map::new(ram_fd.as_fd(), RAM, true).unwrap();
        let mut tab_map = Map::new(tab_fd.as_fd(), SLOT_BYTES, true).unwrap();

        let mut segs = Vec::with_capacity(NSEGS);
        let mut rem = FRAME_BYTES;
        for i in 0..NSEGS {
            let len = rem.min(SEG_LEN);
            let off = i * SEG_GAP;
            segs.push(Seg { offset: off as u64, length: len as u64 });
            let at = Slot::BYTES + i * Seg::BYTES;
            tab_map.bytes_mut()[at..at + Seg::BYTES].copy_from_slice(&segs[i].encode());
            for j in 0..len {
                let g = i * SEG_LEN + j;
                ram_map.bytes_mut()[off + j] = ((g.wrapping_mul(17) ^ (g >> 5)) & 0xff) as u8;
            }
            rem -= len;
        }

        let (x, helper) = sys::seqpacket_pair().unwrap();
        Message::new(Kind::Memory, RAM as u32, 0, 1, SLOT_BYTES as u32)
            .send(x.as_fd(), &[ram_fd.as_fd(), tab_fd.as_fd()], 0)
            .unwrap();

        let send_slot = |tab: &mut Map, seq: u64, rect: Rect| {
            let slot = Slot {
                seq,
                offset: 0,
                stride: STRIDE as u32,
                width: W,
                height: H,
                nsegs: NSEGS as u32,
                x: rect.x,
                y: rect.y,
                w: rect.w,
                h: rect.h,
                format: 1,
            };
            tab.bytes_mut()[..Slot::BYTES].copy_from_slice(&slot.encode());
            Message::new(Kind::Frame, 0, seq as u32, (seq >> 32) as u32, 0).send(x.as_fd(), &[], 0).unwrap();
        };

        let xor_pixel = |ram: &mut [u8], row: u32, col: u32, val: u8| {
            let mut left = row as usize * STRIDE + col as usize * 4;
            for seg in &segs {
                let len = seg.length as usize;
                if left < len {
                    ram[seg.offset as usize + left] ^= val;
                    break;
                }
                left -= len;
            }
        };

        let mut direct = Direct::new();
        let mut damage = Rect::EMPTY;
        let mut snap = Snapshot::new(W, H).unwrap();
        assert!(snap.pool.is_some());

        // 1. Full parallel 4-strip update across non-contiguous segments matches Direct::copy_direct byte-for-byte.
        send_slot(&mut tab_map, 1, Rect::whole(W, H));
        assert!(drain_direct(helper.as_fd(), W, H, &mut damage, Some(&mut direct)));
        let (r1, res1) = snap.update(&direct);
        assert!(res1.is_ok() && snap.full && r1 == Rect::whole(W, H), "got {r1:?}");
        let mut expected = vec![0u8; FRAME_BYTES];
        direct.copy_direct(&mut expected, STRIDE, W, H, false, None).unwrap();
        assert_eq!(snap.pixels(), &expected);

        // 2. Unchanged second pass must return an empty dirty rectangle and skip hashing equal rows.
        let (r2, res2, st2) = snap.scan(&direct);
        assert!(res2.is_ok() && r2.is_empty(), "got {r2:?}");
        assert_eq!((st2.equal_rows, st2.scanned_bytes, st2.snapshot_bytes), (u64::from(H), FRAME_BYTES as u64, 0));

        // 3. Partial dirty rect (< 256 rows -> narrowed single-thread scan) updates only the dirty band.
        xor_pixel(ram_map.bytes_mut(), 100, 40, 0x5a);
        xor_pixel(ram_map.bytes_mut(), 250, 200, 0xa5);
        let row250_orig = snap.pixels()[250 * STRIDE + 200 * 4];
        send_slot(&mut tab_map, 2, Rect::new(0, 96, W, 16));
        assert!(drain_direct(helper.as_fd(), W, H, &mut damage, Some(&mut direct)));
        let (r3, res3) = snap.update(&direct);
        assert!(res3.is_ok() && r3.y == 100 && r3.h == 1, "got {r3:?}");
        assert_eq!(snap.pixels()[250 * STRIDE + 200 * 4], row250_orig);

        // 4. Parallel 4-strip update on a >= 256-row dirty rect + coalesced full rescan picks up all strips cleanly.
        xor_pixel(ram_map.bytes_mut(), 20, 10, 0x33);
        xor_pixel(ram_map.bytes_mut(), 190, 150, 0x77);
        xor_pixel(ram_map.bytes_mut(), 290, 300, 0x99);
        send_slot(&mut tab_map, 4, Rect::new(0, 10, W, 285));
        assert!(drain_direct(helper.as_fd(), W, H, &mut damage, Some(&mut direct)));
        let (r4, res4) = snap.update(&direct);
        assert!(res4.is_ok() && r4.y == 20 && r4.y + r4.h == 291, "got {r4:?}");
        direct.copy_direct(&mut expected, STRIDE, W, H, false, Some(Rect::whole(W, H))).unwrap();
        assert_eq!(snap.pixels(), &expected);

        // 5. Unchanged pass after parallel update returns empty rect.
        let (r5, res5) = snap.update(&direct);
        assert!(res5.is_ok() && r5.is_empty(), "got {r5:?}");
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn hash_tile_aes_55_and_60_match_generic() {
        if !std::arch::is_aarch64_feature_detected!("aes") {
            return;
        }
        // SAFETY: `aes` support was verified by `is_aarch64_feature_detected!("aes")` above.
        let keys = unsafe { super::aes_keys() };
        for &w in &[55u32, 60] {
            let bytes = w as usize * 4;
            let zero = vec![0u8; bytes];
            let seq: Vec<u8> = (0..bytes).map(|i| (i.wrapping_mul(17) ^ (i >> 3)) as u8).collect();
            let mut rand_buf: Vec<u8> = (0..bytes).map(|i| ((i as u32).wrapping_mul(2654435761) >> 24) as u8).collect();
            for buf in [&zero, &seq, &rand_buf] {
                // SAFETY: `buf.len() == w * 4` and `aes`/`neon` support was verified above.
                let fast = unsafe { super::hash_tile_aes_with(buf.as_ptr(), w, keys) };
                // SAFETY: `buf.len() == w * 4` and `aes`/`neon` support was verified above.
                let generic = unsafe { super::hash_tile_aes_generic(buf.as_ptr(), w, keys) };
                assert_eq!(fast, generic, "fast path mismatch for width {w}");
            }
            for i in (3..bytes).step_by(4) {
                rand_buf[i] ^= 0xa5;
            }
            // SAFETY: `rand_buf.len() == w * 4` and `aes`/`neon` support was verified above.
            let h_x = unsafe { super::hash_tile_aes_with(rand_buf.as_ptr(), w, keys) };
            // SAFETY: `rand_buf.len() == w * 4` and `aes`/`neon` support was verified above.
            let g_x = unsafe { super::hash_tile_aes_generic(rand_buf.as_ptr(), w, keys) };
            assert_eq!(h_x, g_x, "X-byte flip mismatch for width {w}");
            for px in [52usize, 53, 54] {
                rand_buf[px * 4 + 1] ^= 0x3c;
                // SAFETY: `rand_buf.len() == w * 4` and `aes`/`neon` support was verified above.
                let h_t = unsafe { super::hash_tile_aes_with(rand_buf.as_ptr(), w, keys) };
                // SAFETY: `rand_buf.len() == w * 4` and `aes`/`neon` support was verified above.
                let g_t = unsafe { super::hash_tile_aes_generic(rand_buf.as_ptr(), w, keys) };
                assert_eq!(h_t, g_t, "tail px {px} mismatch for width {w}");
            }
        }
    }

    #[test]
    fn idle_cadence_gates_parallel_strip_pool() {
        const W: u32 = 320;
        const H: u32 = 320;
        const STRIDE: usize = W as usize * 4;
        const FRAME_BYTES: usize = STRIDE * H as usize;
        const SLOT_BYTES: usize = 4096;

        let ram_fd = memfd("test-idle-ram", FRAME_BYTES).unwrap();
        let tab_fd = memfd("test-idle-tab", SLOT_BYTES).unwrap();
        let mut ram_map = Map::new(ram_fd.as_fd(), FRAME_BYTES, true).unwrap();
        let mut tab_map = Map::new(tab_fd.as_fd(), SLOT_BYTES, true).unwrap();
        for (i, b) in ram_map.bytes_mut().iter_mut().enumerate() {
            *b = ((i.wrapping_mul(13) ^ (i >> 4)) & 0xff) as u8;
        }
        let seg = Seg { offset: 0, length: FRAME_BYTES as u64 };
        tab_map.bytes_mut()[Slot::BYTES..Slot::BYTES + Seg::BYTES].copy_from_slice(&seg.encode());

        let (x, helper) = sys::seqpacket_pair().unwrap();
        Message::new(Kind::Memory, FRAME_BYTES as u32, 0, 1, SLOT_BYTES as u32)
            .send(x.as_fd(), &[ram_fd.as_fd(), tab_fd.as_fd()], 0)
            .unwrap();

        let send_slot = |tab: &mut Map, seq: u64| {
            let slot = Slot {
                seq,
                offset: 0,
                stride: STRIDE as u32,
                width: W,
                height: H,
                nsegs: 1,
                x: 0,
                y: 0,
                w: W,
                h: H,
                format: 1,
            };
            tab.bytes_mut()[..Slot::BYTES].copy_from_slice(&slot.encode());
            Message::new(Kind::Frame, 0, seq as u32, (seq >> 32) as u32, 0).send(x.as_fd(), &[], 0).unwrap();
        };

        let mut direct = Direct::new();
        let mut damage = Rect::EMPTY;
        let mut snap = Snapshot::new(W, H).unwrap();
        let pool_gen = |s: &Snapshot| s.pool.as_ref().unwrap().shared.state.lock().unwrap().gen;
        assert_eq!(pool_gen(&snap), 0);

        // First frame (last_update_ns == 0) dispatches parallel workers.
        send_slot(&mut tab_map, 1);
        assert!(drain_direct(helper.as_fd(), W, H, &mut damage, Some(&mut direct)));
        assert!(snap.update(&direct).1.is_ok());
        assert_eq!(pool_gen(&snap), 1);

        // Immediate second frame (< 50 ms) keeps parallel workers active.
        ram_map.bytes_mut()[0] ^= 0x55;
        send_slot(&mut tab_map, 2);
        assert!(drain_direct(helper.as_fd(), W, H, &mut damage, Some(&mut direct)));
        assert!(snap.update(&direct).1.is_ok());
        assert_eq!(pool_gen(&snap), 2);

        // Gap >= 50 ms (<= 20 Hz idle redraw) skips StripPool wakeup and stays single-threaded.
        snap.last_update_ns = crate::sys::monotonic_ns().saturating_sub(PARALLEL_MAX_GAP_NS + 5_000_000);
        ram_map.bytes_mut()[100 * STRIDE + 40] ^= 0x77;
        send_slot(&mut tab_map, 3);
        assert!(drain_direct(helper.as_fd(), W, H, &mut damage, Some(&mut direct)));
        let (r_idle, res_idle) = snap.update(&direct);
        assert!(res_idle.is_ok() && !r_idle.is_empty());
        assert_eq!(pool_gen(&snap), 2, "idle >= 50 ms update must not wake StripPool workers");
        let mut expected = vec![0u8; FRAME_BYTES];
        direct.copy_direct(&mut expected, STRIDE, W, H, false, None).unwrap();
        assert_eq!(snap.pixels(), &expected);

        // Subsequent active-cadence update (< 50 ms) resumes parallel dispatch.
        ram_map.bytes_mut()[200 * STRIDE + 80] ^= 0x33;
        send_slot(&mut tab_map, 4);
        assert!(drain_direct(helper.as_fd(), W, H, &mut damage, Some(&mut direct)));
        assert!(snap.update(&direct).1.is_ok());
        assert_eq!(pool_gen(&snap), 3);
    }
}
