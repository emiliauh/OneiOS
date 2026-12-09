// SPDX-License-Identifier: MIT
//! bin/oneios-camera: the camera helper process. xnuhost is a static binary and the camera needs Android's shared
//! libraries (libcamera2ndk, libbinder_ndk, libnativewindow), so, like oneios-audio, a small dynamic executable does
//! it: it opens the camera xnuhost asks for and puts each frame, as NV12 with its time, into a memfd ring that
//! xnuhost maps.
//!
//! ```text
//!   oneios-camera FD [BACKEND]     FD: a SOCK_SEQPACKET to xnuhost (crate::msg)
//!                                  BACKEND: auto (default), ndk, hal, test; or $ONEIOS_CAMERA_BACKEND
//! ```
//!
//! It starts and ends with the session: it exits when its socket closes or on SIGTERM, and it dies with xnuhost
//! (PR_SET_PDEATHSIG). It reads no input device, asks for no realtime scheduling, touches nothing under /sys, and
//! holds the camera only between START and STOP. Between messages it sleeps in poll(2): a message, a stream that
//! ended by itself (an eventfd the back end's thread writes) or a signal wakes it (the C woke every 200 ms to look).
use crate::cam_log;
use crate::core::{Core, TorchWorker};
use crate::meta::CamInfo;
use crate::msg::{self, Kind, Msg};
use crate::pod::Pod;
use crate::proto::{OcCamera, Role, OC_FACING_BACK, OC_MAX_CAMERAS};
use crate::ring::CAM_RING_VERSION;
use crate::util::{atoi, set_verbose, strerror};
use std::collections::VecDeque;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

static QUIT: AtomicBool = AtomicBool::new(false);
static QUIT_WAKE_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_signal(_: libc::c_int) {
    QUIT.store(true, Ordering::Relaxed);
    let wake_fd = QUIT_WAKE_FD.load(Ordering::Acquire);
    if wake_fd >= 0 {
        let one = 1u64.to_ne_bytes();
        // SAFETY: async-signal-safe write(2) of 8 bytes to our nonblocking eventfd to wake poll(2).
        unsafe { libc::write(wake_fd, one.as_ptr().cast(), 8) };
    }
}

/// SIGTERM, SIGINT and SIGHUP end the loop (no SA_RESTART: poll returns EINTR) and are explicitly unblocked so
/// inherited blocked masks from `xnuhost` never prevent clean termination; SIGPIPE is ignored.
fn signals() {
    // SAFETY: an async-signal-safe handler (atomic store + eventfd write); zeroed sigaction + pthread_sigmask.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        let mut unblock: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut unblock);
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::sigaction(signal, &action, std::ptr::null_mut());
            libc::sigaddset(&mut unblock, signal);
        }
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &unblock, std::ptr::null_mut());
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

/// The stream's end, from a back end's thread to the main loop: the errno and an eventfd that wakes poll.
struct Ended {
    error: AtomicI32,
    wake: OwnedFd,
}

impl Ended {
    fn new() -> std::io::Result<Ended> {
        // SAFETY: a plain eventfd(2) call; the result is checked.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor that nothing else owns.
        Ok(Ended { error: AtomicI32::new(0), wake: unsafe { OwnedFd::from_raw_fd(fd) } })
    }

    fn set(&self, error: i32) {
        self.error.store(if error != 0 { error } else { libc::EIO }, Ordering::Release);
        let one = 1u64.to_ne_bytes();
        // SAFETY: an 8-byte write to our eventfd.
        unsafe { libc::write(self.wake.as_raw_fd(), one.as_ptr().cast(), 8) };
    }

    fn take(&self) -> i32 {
        let mut count = [0u8; 8];
        // SAFETY: an 8-byte read from our non-blocking eventfd (EAGAIN when nothing is there).
        unsafe { libc::read(self.wake.as_raw_fd(), count.as_mut_ptr().cast(), 8) };
        self.error.swap(0, Ordering::AcqRel)
    }
}

fn send_state(channel: BorrowedFd<'_>, core: &Core, status: i32) {
    let state = Msg {
        status: status as u32,
        a: u32::from(core.running()),
        b: core.width() as u32,
        c: core.height() as u32,
        d: core.fps() as u32,
        ..Msg::new(Kind::State)
    };
    let _ = msg::send(channel, &state, &[], None);
}

enum StreamCmd {
    Start { role: u32, width: i32, height: i32, fps: i32 },
    Stop,
    Error(i32),
    Torch { role: u32, level: u32 },
}

struct StreamMailbox {
    queue: VecDeque<StreamCmd>,
    quit: bool,
    alive: bool,
}

struct StreamShared {
    lock: Mutex<StreamMailbox>,
    wake: Condvar,
    done: Condvar,
}

/// Runs stream lifecycle calls (`start`/`stop`/stream-error) off the main `poll()` loop so slow or wedged
/// vendor HAL calls never block `Kind::Torch` or `SIGTERM`/socket EOF exit.
struct StreamWorker {
    shared: Arc<StreamShared>,
    handle: Option<JoinHandle<()>>,
}

impl StreamWorker {
    fn spawn(mut core: Core, channel: OwnedFd, turn_off_torch_on_exit: bool) -> StreamWorker {
        let shared = Arc::new(StreamShared {
            lock: Mutex::new(StreamMailbox { queue: VecDeque::new(), quit: false, alive: true }),
            wake: Condvar::new(),
            done: Condvar::new(),
        });
        let worker_shared = Arc::clone(&shared);
        let handle = std::thread::Builder::new()
            .name("stream-worker".into())
            .spawn(move || {
                loop {
                    let cmd = {
                        let mut s = worker_shared.lock.lock().unwrap_or_else(PoisonError::into_inner);
                        while s.queue.is_empty() && !s.quit {
                            s = worker_shared.wake.wait(s).unwrap_or_else(PoisonError::into_inner);
                        }
                        if s.quit {
                            break;
                        }
                        s.queue.pop_front()
                    };
                    let Some(cmd) = cmd else { continue };
                    match cmd {
                        StreamCmd::Start { role, width, height, fps } => {
                            let rc = match core.by_role(role) {
                                Some(i) => core.start(i, width, height, fps),
                                None => Err(libc::ENODEV),
                            };
                            send_state(channel.as_fd(), &core, rc.err().unwrap_or(0));
                        }
                        StreamCmd::Stop => {
                            core.stop();
                            send_state(channel.as_fd(), &core, 0);
                        }
                        StreamCmd::Error(error) => {
                            if error != 0 && core.running() {
                                core.stop();
                                send_state(channel.as_fd(), &core, error);
                            }
                        }
                        StreamCmd::Torch { role, level } => {
                            if let Err(e) = core.set_torch(role, level) {
                                cam_log!("torch role {} level {}: {}", role, level, strerror(e));
                            }
                        }
                    }
                }
                if turn_off_torch_on_exit {
                    let _ = core.set_torch(0, 0); // never leave the flashlight on when returning to One UI
                }
                core.stop(); // closes the camera: the HAL keeps nothing of ours
                drop(core);
                let mut s = worker_shared.lock.lock().unwrap_or_else(PoisonError::into_inner);
                s.alive = false;
                worker_shared.done.notify_all();
            })
            .ok();
        if handle.is_none() {
            let mut s = shared.lock.lock().unwrap_or_else(PoisonError::into_inner);
            s.alive = false;
        }
        StreamWorker { shared, handle }
    }

    fn is_started(&self) -> bool {
        self.handle.is_some()
    }

    fn send(&self, cmd: StreamCmd) {
        let mut s = self.shared.lock.lock().unwrap_or_else(PoisonError::into_inner);
        if s.quit {
            return;
        }
        s.queue.push_back(cmd);
        self.shared.wake.notify_one();
    }

    fn shutdown(&mut self, timeout: Duration) {
        if self.handle.is_none() {
            return;
        }
        let still_alive = {
            let mut s = self.shared.lock.lock().unwrap_or_else(PoisonError::into_inner);
            s.queue.clear();
            s.quit = true;
            self.shared.wake.notify_all();
            let (s, _) =
                self.shared.done.wait_timeout_while(s, timeout, |st| st.alive).unwrap_or_else(PoisonError::into_inner);
            s.alive
        };
        if !still_alive {
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        } else {
            cam_log!("stream: worker timed out stopping after {} ms; detaching", timeout.as_millis());
            // Detach a wedged HAL open/close thread so helper exit is never stalled until SIGKILL.
            self.handle.take();
        }
    }
}

impl Drop for StreamWorker {
    fn drop(&mut self) {
        if self.handle.is_some() {
            self.shutdown(Duration::from_millis(250));
        }
    }
}

fn default_torch_camera(cameras: &[CamInfo]) -> Option<&CamInfo> {
    cameras
        .iter()
        .find(|c| c.role == Role::Wide && c.flash_available)
        .or_else(|| cameras.iter().find(|c| c.role == Role::Wide))
        .or_else(|| cameras.iter().find(|c| c.facing == OC_FACING_BACK && c.flash_available))
        .or_else(|| cameras.iter().find(|c| c.facing == OC_FACING_BACK))
}

fn resolve_torch_camera(
    cameras: &[CamInfo],
    active: &mut Option<CamInfo>,
    role: u32,
    level_milli: u32,
) -> Option<CamInfo> {
    let level = level_milli.min(1000);
    let by_role = |r: u32| cameras.iter().find(|c| c.role as u32 == r).cloned();
    let chosen = if level == 0 {
        active
            .clone()
            .or_else(|| (role != 0).then(|| by_role(role)).flatten())
            .or_else(|| default_torch_camera(cameras).cloned())
    } else {
        (role != 0).then(|| by_role(role)).flatten().or_else(|| default_torch_camera(cameras).cloned())
    };
    if level > 0 {
        if let Some(ref cam) = chosen {
            *active = Some(cam.clone());
        }
    } else {
        *active = None;
    }
    chosen
}

/// The helper's main: its exit code.
pub fn main() -> i32 {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: oneios-camera FD [auto|ndk|hal|test]   (started by xnuhost; camctl tries it by hand)");
        return 2;
    }
    let fd = atoi(&args[1]);
    // SAFETY: the descriptor xnuhost (or camctl) gave this process as its socket; it lives as long as the process.
    let channel = unsafe { BorrowedFd::borrow_raw(fd) };
    let env_backend = std::env::var("ONEIOS_CAMERA_BACKEND").ok();
    let backend = args.get(2).cloned().or(env_backend);
    if let Ok(v) = std::env::var("ONEIOS_CAMERA_VERBOSE") {
        set_verbose(if atoi(&v) > 1 { 2 } else { 1 }); // 2: every callback and frame
    }
    // SAFETY: plain prctl(2): this process gets SIGTERM when xnuhost ends.
    unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) };
    signals();

    let ended = match Ended::new() {
        Ok(e) => Arc::new(e),
        Err(e) => {
            cam_log!("no wake descriptor: {}", xh_core::sys::error_text(&e));
            return 1;
        }
    };
    QUIT_WAKE_FD.store(ended.wake.as_raw_fd(), Ordering::Release);
    let on_frame = Box::new(move |sequence: u64| {
        // A frame is in the ring. A full socket drops the note, not the frame: the reader takes the newest.
        // SAFETY: as `channel` above.
        let channel = unsafe { BorrowedFd::borrow_raw(fd) };
        let _ = msg::send(channel, &Msg { seq: sequence, ..Msg::new(Kind::Frame) }, &[], None);
    });
    let stream_end = Arc::clone(&ended);
    let on_error = Box::new(move |error: i32| stream_end.set(error));
    let mut core = match Core::new(backend.as_deref(), Some(on_frame), Some(on_error)) {
        Ok(core) => core,
        Err(e) => {
            cam_log!("no frame ring: {}", strerror(e));
            QUIT_WAKE_FD.store(-1, Ordering::Release);
            return 1;
        }
    };
    match core.list() {
        Ok(n) => cam_log!("{}: {n} cameras", core.backend_name()),
        Err(e) => cam_log!("{}: no cameras: {}", core.backend_name(), strerror(e)),
    }
    let mut torch_worker = core.torch_control().map(TorchWorker::spawn);

    let ring = core.ring_fd();
    let hello = Msg { a: CAM_RING_VERSION, ..Msg::new(Kind::Hello) };
    let sent = match &ring {
        Ok(ring) => msg::send(channel, &hello, &[], Some(ring.as_fd())),
        Err(e) => Err(crate::core::errno_of(e)),
    };
    drop(ring);
    if let Err(e) = sent {
        cam_log!("no xnuhost on descriptor {fd}: {}", strerror(e));
        QUIT_WAKE_FD.store(-1, Ordering::Release);
        return 1;
    }
    // One camera per role goes to the guest; the cameras without a role stay the helper's.
    let cameras = core.cameras().to_vec();
    let list: Vec<OcCamera> = cameras
        .iter()
        .filter(|c| c.role != Role::Other && c.role != Role::None)
        .take(OC_MAX_CAMERAS as usize)
        .map(|c| c.to_wire())
        .collect();
    let payload: Vec<u8> = list.iter().flat_map(|c| c.as_bytes().to_vec()).collect();
    let _ = msg::send(channel, &Msg { a: list.len() as u32, ..Msg::new(Kind::Cameras) }, &payload, None);

    let worker_channel = match channel.try_clone_to_owned() {
        Ok(c) => c,
        Err(e) => {
            cam_log!("no camera socket clone: {}", xh_core::sys::error_text(&e));
            QUIT_WAKE_FD.store(-1, Ordering::Release);
            return 1;
        }
    };
    let mut stream_worker = StreamWorker::spawn(core, worker_channel, torch_worker.is_none());
    if !stream_worker.is_started() {
        cam_log!("no stream worker thread");
        QUIT_WAKE_FD.store(-1, Ordering::Release);
        return 1;
    }
    let mut active_torch_cam: Option<CamInfo> = None;

    while !QUIT.load(Ordering::Relaxed) {
        let mut wait = [
            libc::pollfd { fd, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: ended.wake.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        // SAFETY: two valid pollfd entries.
        let ready = unsafe { libc::poll(wait.as_mut_ptr(), 2, -1) };
        let poll_errno = xh_core::sys::errno();
        let error = ended.take();
        if error != 0 {
            stream_worker.send(StreamCmd::Error(error));
        }
        if QUIT.load(Ordering::Relaxed) {
            break;
        }
        if ready < 0 && poll_errno != libc::EINTR {
            break;
        }
        if ready <= 0 || wait[0].revents == 0 {
            continue;
        }
        let mut message = Msg::default();
        // SAFETY: recv(2) into a live buffer of the message's size.
        let got = unsafe {
            libc::recv(fd, message.as_bytes_mut().as_mut_ptr().cast(), std::mem::size_of::<Msg>(), libc::MSG_DONTWAIT)
        };
        let recv_errno = xh_core::sys::errno();
        if got == 0 || (got < 0 && recv_errno != libc::EAGAIN && recv_errno != libc::EINTR) {
            break; // xnuhost is gone
        }
        if got < std::mem::size_of::<Msg>() as isize {
            continue;
        }
        match Kind::from_wire(message.kind) {
            Some(Kind::Start) => stream_worker.send(StreamCmd::Start {
                role: message.a,
                width: message.b as i32,
                height: message.c as i32,
                fps: message.d as i32,
            }),
            Some(Kind::Stop) => stream_worker.send(StreamCmd::Stop),
            Some(Kind::Torch) => {
                if let Some(worker) = &torch_worker {
                    if let Some(camera) = resolve_torch_camera(&cameras, &mut active_torch_cam, message.a, message.b) {
                        worker.send(camera, message.b);
                    } else if message.b > 0 {
                        cam_log!("torch role {} level {}: no camera", message.a, message.b);
                    }
                } else {
                    stream_worker.send(StreamCmd::Torch { role: message.a, level: message.b });
                }
            }
            _ => {}
        }
    }
    QUIT_WAKE_FD.store(-1, Ordering::Release);
    stream_worker.shutdown(Duration::from_millis(250));
    if let Some(mut worker) = torch_worker.take() {
        let fallback = active_torch_cam.take().or_else(|| default_torch_camera(&cameras).cloned());
        worker.shutdown(fallback, Duration::from_millis(250));
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Backend, FrameSink};
    use crate::proto::OC_ROLE_WIDE;
    use std::sync::mpsc;

    type OpenGate = (mpsc::Sender<()>, Arc<Mutex<Option<mpsc::Receiver<()>>>>);

    struct BlockingBackend {
        gate: Option<OpenGate>,
        stopped: Arc<AtomicBool>,
    }

    impl Backend for BlockingBackend {
        fn name(&self) -> &'static str {
            "blocking-test"
        }

        fn list(&mut self, _max: usize) -> Result<Vec<CamInfo>, i32> {
            let mut cam = CamInfo::named("0", "");
            cam.facing = OC_FACING_BACK;
            cam.sizes = vec![(640, 480)];
            cam.fps = vec![(30, 30)];
            cam.finish();
            Ok(vec![cam])
        }

        fn start(
            &mut self,
            _camera: &CamInfo,
            _width: i32,
            _height: i32,
            _fps_lo: i32,
            _fps_hi: i32,
            _sink: Arc<dyn FrameSink>,
        ) -> Result<(), i32> {
            if let Some((started, release)) = self.gate.take() {
                let _ = started.send(());
                if let Some(rx) = release.lock().unwrap().take() {
                    let _ = rx.recv();
                }
            }
            Ok(())
        }

        fn stop(&mut self) {
            self.stopped.store(true, Ordering::Release);
        }
    }

    #[test]
    fn stream_worker_runs_off_loop_and_detaches_on_wedged_start() {
        // Non-blocking start/stop sends Kind::State over the socketpair cleanly.
        let (ours, theirs) = xh_core::fd::socket_pair(libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC).unwrap();
        let stopped = Arc::new(AtomicBool::new(false));
        let mut core =
            Core::with_backend(Box::new(BlockingBackend { gate: None, stopped: Arc::clone(&stopped) }), None, None)
                .unwrap();
        assert_eq!(core.list(), Ok(1));
        let mut worker = StreamWorker::spawn(core, theirs, true);
        worker.send(StreamCmd::Start { role: OC_ROLE_WIDE, width: 640, height: 480, fps: 30 });
        worker.send(StreamCmd::Stop);

        let mut buf = [0u8; std::mem::size_of::<Msg>()];
        let (len1, _) = msg::recv(ours.as_fd(), &mut buf).unwrap();
        assert_eq!(len1, buf.len());
        let st1 = Msg::read_from(&buf);
        assert_eq!(st1.kind, Kind::State as u32);
        assert_eq!(st1.status, 0);
        assert_eq!(st1.a, 1);

        let (len2, _) = msg::recv(ours.as_fd(), &mut buf).unwrap();
        assert_eq!(len2, buf.len());
        let st2 = Msg::read_from(&buf);
        assert_eq!(st2.kind, Kind::State as u32);
        assert_eq!(st2.status, 0);
        assert_eq!(st2.a, 0);
        worker.shutdown(Duration::from_secs(2));
        assert!(stopped.load(Ordering::Acquire));

        // Wedged HAL start() detaches cleanly within the bounded shutdown timeout.
        let (_ours2, theirs2) = xh_core::fd::socket_pair(libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC).unwrap();
        let (tx_start, rx_start) = mpsc::channel();
        let (tx_rel, rx_rel) = mpsc::channel();
        let mut wedged_core = Core::with_backend(
            Box::new(BlockingBackend {
                gate: Some((tx_start, Arc::new(Mutex::new(Some(rx_rel))))),
                stopped: Arc::new(AtomicBool::new(false)),
            }),
            None,
            None,
        )
        .unwrap();
        assert_eq!(wedged_core.list(), Ok(1));
        let mut wedged = StreamWorker::spawn(wedged_core, theirs2, true);
        wedged.send(StreamCmd::Start { role: OC_ROLE_WIDE, width: 640, height: 480, fps: 30 });
        rx_start.recv_timeout(Duration::from_secs(2)).unwrap();
        wedged.shutdown(Duration::from_millis(30));
        let _ = tx_rel.send(());
    }
}
