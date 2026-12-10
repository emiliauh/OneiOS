// SPDX-License-Identifier: MIT
//! main.c's host bridges (runtime/bridges): CPU placement and cpufreq, haptics, Bluetooth, brightness, the battery,
//! thermal steps, the network (the phone's Wi-Fi, a tap, the stand-in radio), sound, the camera, the video encoder.
//! Each one whose Linux side is missing says so and is left out; nothing else changes.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::{AcqRel, Acquire, Relaxed, Release};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use onebridges::audio::{AudioBackend, AudioHelper, NullAudio};
use onebridges::battery::{self, Battery};
use onebridges::brightness::{self, Bright};
use onebridges::bt::{hci, hci_hidl, hci_sim};
use onebridges::cpu::{self as bcpu, CpuPlan, Cpufreq, Topology};
use onebridges::devices::{self, bridge_dev, virtio_net, virtio_snd, BridgeConfig};
use onebridges::haptics::{self, Haptic};
use onebridges::hw::{Backend, Bridge};
use onebridges::net::{Net, NetConfig};
use onebridges::proto::{ObGnssState, OB_GNSS_PROTO_VERSION, OB_GNSS_STATE_AVAILABLE};
use onebridges::sensors::{Hub, Kind as SensorKind, LightFn, Listeners, Motion, MotionFn, PressureFn, ProximityFn};
use onebridges::thermal::{self, Thermal};
use onecamera::link::Camera;
use onecamera::proto::{OC_ROLE_FRONT, OC_ROLE_TELE5, OC_ROLE_WIDE};
use oneencoder::backend::Backend as EncoderBackend;
use oneencoder::decoder::{DecodeBackend, PoolMem, StubDecodeBackend};
use xh_core::{loge, logi};
use xnuloader::machine::{self as xm, Cluster, DeviceKind, Mac, Machine};

use super::board::{add_boot_arg, Slots};
use super::BootFailed;
use crate::config::{self as cfg, Bluetooth, CameraVm, Config, CpuPin, Encoder, Haptics, Wifi};
use crate::{cpu, task};

/// The media pool carved out of the RAM for the video encoder (0: none).
#[derive(Clone, Copy)]
pub struct MediaPool {
    pub pa: u64,
    pub bytes: u64,
}

// ---- CPU placement (the hooks cpu.rs calls: plain fns, so the plan is the process's) -----------------------------

/// The CPU plan as made: the thermal steps narrow `plan` within `base`.
struct Placement {
    plan: CpuPlan,
    base: CpuPlan,
    host: Option<Topology>,
    /// cpu-pin: a vCPU and the iOS thread it runs on one core of its mask
    pin: bool,
    /// Host CPUs in clusters with active Qualcomm `core_ctl` isolation (use cluster mask instead of single-core pin).
    core_ctl_mask: u64,
    cpufreq: Option<Arc<Cpufreq>>,
}

static PLACEMENT: OnceLock<Placement> = OnceLock::new();

/// cpu-pin (default on): vCPU `vcpu`'s one host CPU, the rank-th CPU of its plan's mask among the vCPUs of its kind (so
/// the vCPUs of a kind take different CPUs while there are enough). The iOS thread a vCPU runs goes on the same CPU:
/// the hand-off between them is then a switch on one core, not a wake-up of another (docs/booter.md 2.6a: 3 us for a
/// system call there and back against 30 us across cores). Otherwise, and whenever a thermal step leaves fewer CPUs
/// than vCPUs of the kind (pin_mask) or Qualcomm `core_ctl` isolates idle cores in that cluster, the plan's whole mask.
fn place_mask(p: &Placement, vcpu: usize) -> u64 {
    let mask = p.plan.v[vcpu].affinity(); // the thermal step may narrow it
    if !p.pin || mask == 0 || (p.core_ctl_mask & mask) != 0 {
        return mask;
    }
    p.plan.pin_mask(&p.base, vcpu)
}

fn current_place_mask(vcpu: usize) -> u64 {
    PLACEMENT.get().filter(|p| vcpu < p.plan.nvcpu()).map_or(0, |p| place_mask(p, vcpu))
}

fn place(tid: i32, vcpu: usize) {
    let Some(p) = PLACEMENT.get().filter(|p| vcpu < p.plan.nvcpu()) else { return };
    let mask = place_mask(p, vcpu);
    if let Err(e) = bcpu::set_affinity(tid, mask) {
        if tid == 0 {
            loge!("cpu: vCPU {} on host CPUs {:#x}: {}", vcpu, mask, xh_core::sys::error_text(&e));
        }
    }
    // A vCPU thread starting while a thermal-cap-uclamp-max ceiling already stands inherits the ceiling at once.
    if tid == 0 {
        let hi = cpu::THERMAL_UCLAMP_MAX.load(Acquire);
        if hi < 1024 {
            let (flags, lo, max) = vcpu_ceiling_setattr(hi, 0);
            let _ = task::sched_setattr_uclamp(0, flags, lo, max);
        }
    }
}

fn vcpu_tid(vcpu: usize) -> i32 {
    if vcpu < cpu::ncpu() {
        cpu::vcpu(vcpu).tid.load(Relaxed)
    } else {
        0
    }
}

/// `sched_setattr(2)` flags: keep policy & nice, set `uclamp.max` alone (safe when lifting to 1024).
const SCHED_FLAG_UCLAMP_MAX: u64 = 0x18 | 0x40;
/// `sched_setattr(2)` flags: keep policy & nice, set `uclamp.min` and `uclamp.max` atomically (required when lowering
/// `uclamp.max` so Linux never rejects the call with `EINVAL` when the thread's existing `uclamp.min` exceeds `hi`).
const SCHED_FLAG_UCLAMP_BOTH: u64 = 0x18 | 0x20 | 0x40;

/// Clamps a vCPU's requested `uclamp.min` so `cpu::quantize_uclamp` (which rounds non-zero values up to 64-unit
/// buckets) never exceeds the active thermal ceiling `hi`.
const fn clamp_for_own_uclamp(lo: u32, hi: u32) -> u32 {
    let hi = if hi > 1024 { 1024 } else { hi };
    if cpu::quantize_uclamp(lo) <= hi {
        lo
    } else {
        hi & !63
    }
}

/// `sched_setattr(2)` `(flags, uclamp.min, uclamp.max)` for applying thermal ceiling `hi` to a vCPU carrying `cur_lo`:
/// - Lowering (`hi < 1024`): sets both `UTIL_CLAMP_MIN` and `UTIL_CLAMP_MAX` atomically with `lo <= hi` (and
///   `quantize_uclamp(lo) <= hi`). Setting `UTIL_CLAMP_MAX` alone returns `EINVAL` whenever the vCPU's current
///   `uclamp.min > hi` (boot11 on S24 Ultra: 7 of 8 vCPU threads rejected `uclamp.max 448` at `sleeping` 50.2 C).
/// - Lifting (`hi >= 1024`): sets `UTIL_CLAMP_MAX = 1024` alone so concurrent `own_uclamp` updates are untouched.
const fn vcpu_ceiling_setattr(hi: u32, cur_lo: u32) -> (u64, u32, u32) {
    if hi < 1024 {
        (SCHED_FLAG_UCLAMP_BOTH, clamp_for_own_uclamp(cur_lo, hi), hi)
    } else {
        (SCHED_FLAG_UCLAMP_MAX, 0, 1024)
    }
}

/// The guest's request for a vCPU as a clamp (cpu.rs set_uclamp): what its CLPC stand-in asks for it (DroidVMCpufreq's
/// SET_PERF, Cpufreq::requested_util). thread_run gives the iOS thread it releases cpu::release_floor of it, which adds
/// the thread's class and the GPU path's animation clamp.
fn vcpu_uclamp(vcpu: usize) -> u32 {
    let Some(p) = PLACEMENT.get() else { return 0 };
    match p.cpufreq.as_ref().filter(|_| vcpu < p.plan.nvcpu()) {
        Some(f) => {
            let raw = f.requested_util(vcpu).min(1024);
            clamp_for_own_uclamp(raw, cpu::THERMAL_UCLAMP_MAX.load(Acquire))
        }
        None => 0,
    }
}

/// The guest changed its request for `vcpu` (DroidVMCpufreq writes its own window, on that vCPU's thread): the vCPU's
/// own clamp follows at once, for the kernel's work up to the next release (which sets the released thread's floor).
/// Before 2026-11-23 the device set the vCPU thread's clamp itself, and drm2kgsl's boost overwrote it (and back).
fn cpufreq_apply(vcpu: usize, util: u32) {
    if let Some(v) = cpu::current().filter(|v| v.index() == vcpu) {
        let clamped = clamp_for_own_uclamp(util, cpu::THERMAL_UCLAMP_MAX.load(Acquire));
        cpu::own_uclamp_active(v, clamped, cpu::counter());
    }
}

/// thermal-cap-uclamp-max (0: off, the default): the thermal step's uclamp.max ceiling in place of fewer cores
/// ([`set_thermal_ceiling`]; `cpu::THERMAL_UCLAMP_MAX` says why).
static THERMAL_CEILING: AtomicU32 = AtomicU32::new(0);

/// Sets thermal-cap-uclamp-max's ceiling (1..=1023; 0 off) before the thermal bridge opens: the config key's value, or
/// else `ONEIOS_THERMAL_CAP_UCLAMP_MAX` from xnuhost's environment.
pub fn set_thermal_ceiling(ceiling: u32) {
    THERMAL_CEILING.store(if ceiling < 1024 { ceiling } else { 0 }, Relaxed);
}

/// The thermal bridge's step (cap_for): the vCPUs and the iOS threads they run keep to fewer, slower cores while the
/// phone is hot; with thermal-cap-uclamp-max, all their cores at a uclamp.max instead. Affinities of xnuhost's own threads and its tasks' only: they end with the session, nothing outside
/// the process is written, so a SIGKILL leaves nothing to restore.
fn thermal_step(state: &thermal::State) {
    let Some(p) = PLACEMENT.get() else { return };
    let Some(host) = &p.host else { return };
    if let Some(hi) = cpu::thermal_ceiling(state.cap, THERMAL_CEILING.load(Relaxed)) {
        // thermal-cap-uclamp-max (opt-in): every vCPU keeps its cores (the plan is not narrowed, no thread is moved);
        // the step sets uclamp.max (and lowers uclamp.min <= hi atomically so Linux never rejects with EINVAL) on
        // every vCPU thread now and on each iOS thread at its next release (cpu::THERMAL_UCLAMP_MAX, task.rs
        // thread_run). Ordering: publish a lowered ceiling before clamping threads; lift threads before clearing.
        let n = p.plan.nvcpu().min(cpu::ncpu());
        let (mut set, mut active) = (0usize, 0usize);
        if hi < 1024 {
            cpu::THERMAL_UCLAMP_MAX.store(hi, Release);
            for i in 0..n {
                let v = cpu::vcpu(i);
                // Keep cpu-ui-hold-ms idle clamp within the ceiling too.
                let ui_cap = clamp_for_own_uclamp(v.ui_clamp.load(Relaxed), hi);
                v.ui_clamp.fetch_min(ui_cap, Relaxed);
                let tid = v.tid.load(Acquire);
                if tid > 0 {
                    active += 1;
                    // Never boost an idle vCPU thread when applying a thermal ceiling; store `lo` (not `fetch_min`)
                    // on success so `v.own_uclamp` always reflects the kernel's actual `uclamp.min`.
                    let cur_lo = if v.idle.load(Acquire) != 0 { 0 } else { v.own_uclamp.load(Relaxed) };
                    let (flags, lo, max) = vcpu_ceiling_setattr(hi, cur_lo);
                    if task::sched_setattr_uclamp(tid, flags, lo, max) == 0 {
                        v.own_uclamp.store(lo, Relaxed);
                        set += 1;
                    }
                }
            }
        } else {
            for i in 0..n {
                let tid = cpu::vcpu(i).tid.load(Acquire);
                if tid > 0 {
                    active += 1;
                    let (flags, lo, max) = vcpu_ceiling_setattr(1024, 0);
                    if task::sched_setattr_uclamp(tid, flags, lo, max) == 0 {
                        set += 1;
                    }
                }
            }
            cpu::THERMAL_UCLAMP_MAX.store(1024, Release);
        }
        let of_active = if set != active { format!(" (of {active})") } else { String::new() };
        logi!(
            "thermal: step {} ({}): every vCPU keeps its host CPUs; uclamp.max {} on {}{} vCPU threads and on the iOS \
             threads at their next release (thermal-cap-uclamp-max)",
            state.cap,
            thermal::level_name(state.level),
            hi,
            set,
            of_active
        );
        return;
    }
    p.plan.cap(&p.base, host, state.cap);
    task::PLACE_EPOCH.fetch_add(1, AcqRel);
    for i in 0..p.plan.nvcpu() {
        let tid = vcpu_tid(i);
        if tid > 0 {
            place(tid, i);
        }
    }
    let last = p.plan.v.last().map_or(0, |v| v.affinity());
    logi!(
        "thermal: step {} ({}): P vCPUs on host CPUs {:#x}{}",
        state.cap,
        thermal::level_name(state.level),
        last,
        if state.cap != 0 { "" } else { " (all of their kind)" }
    );
}

/// The host's cores as read at start (named files only, runtime/bridges/cpu), what each vCPU is described as to iOS,
/// and the cpuset xnuhost runs in: a cpuset of fewer CPUs (Android's background or system-background) would keep the
/// vCPUs off the X4 and the A720s whatever cpu-pin asks, so its CPUs are said here (host-overhead, 2026-11-15).
fn core_name(implementer: u32, part: u32) -> &'static str {
    match (implementer, part) {
        (0x51, 0x001 | 0x002) => "Qualcomm Oryon",
        (0x51, 0x800 | 0x802 | 0x804) => "Kryo Gold",
        (0x51, 0x801 | 0x803 | 0x805) => "Kryo Silver",
        (_, 0xd80) => "Cortex-A520",
        (_, 0xd81) => "Cortex-A720",
        (_, 0xd82) => "Cortex-X4",
        (_, 0xd46) => "Cortex-A510",
        (_, 0xd4d) => "Cortex-A715",
        (_, 0xd47) => "Cortex-A710",
        (_, 0xd4e) => "Cortex-X3",
        (_, 0) => "unknown",
        _ => "an Arm core",
    }
}

fn log_cpu_layout(host: &Topology, plan: &CpuPlan) {
    for (c, h) in host.cpu.iter().enumerate().filter(|(_, h)| h.present) {
        let capped = h.scaling_max_khz != 0 && h.scaling_max_khz < h.max_khz;
        logi!(
            "cpu: host CPU {}: {} (part {:#x}), {}, frequency domain of CPU {}, capacity {}, {}-{} kHz{}{}{}",
            c,
            core_name(h.implementer, h.part),
            h.part,
            h.kind.letter(),
            h.policy,
            h.capacity,
            h.min_khz,
            h.max_khz,
            if h.boost_khz != 0 { " (top as a boost frequency)" } else { "" },
            if capped { "; capped now: scaling_max_freq " } else { "" },
            if capped { h.scaling_max_khz.to_string() } else { String::new() }
        );
    }
    for (i, v) in plan.v.iter().enumerate() {
        logi!(
            "cpu: vCPU {} ({}) is described to iOS as host CPU {}: {}-{} kHz, {} table entries, capacity {}",
            i,
            v.kind.letter(),
            v.host_cpu,
            v.min_khz,
            v.max_khz,
            v.freq_khz.len(),
            v.capacity
        );
    }
    let boost = xh_core::fs::read_line("/sys/devices/system/cpu/cpufreq/boost").unwrap_or_default();
    let cpuset = xh_core::fs::read_line("/proc/self/cpuset").unwrap_or_default();
    let allowed = xh_core::fs::key_line("/proc/self/status", "Cpus_allowed_list:").unwrap_or_default();
    logi!(
        "cpu: xnuhost's cpuset {}, CPUs allowed {}; cpufreq boost {}",
        if cpuset.is_empty() { "(none)" } else { &cpuset },
        if allowed.is_empty() { "?" } else { &allowed },
        if boost.is_empty() { "(no switch)" } else { &boost }
    );
    log_governors(host);
}

/// Each frequency domain's governor and the tunables that set how fast it climbs and falls (2026-11-23): with One UI's
/// power HAL gone the governor alone picks the clocks, and nothing said what it runs with. Read only, named files only:
/// `policyN/scaling_governor`, then `policyN/<governor>/<name>` for the names below that exist (WALT's and schedutil's),
/// and WALT's `sched_boost`. Nothing is written.
fn log_governors(host: &Topology) {
    const TUNABLES: [&str; 10] = [
        "rate_limit_us",
        "up_rate_limit_us",
        "down_rate_limit_us",
        "hispeed_load",
        "hispeed_freq",
        "target_loads",
        "pl",
        "boost",
        "rtg_boost_freq",
        "adaptive_high_freq",
    ];
    let mut seen = 0u64;
    for h in host.cpu.iter().filter(|h| h.present) {
        let n = h.policy;
        if n >= 64 || seen >> n & 1 != 0 {
            continue;
        }
        seen |= 1 << n;
        let dir = format!("/sys/devices/system/cpu/cpufreq/policy{n}");
        let gov = xh_core::fs::read_line(format!("{dir}/scaling_governor")).unwrap_or_default();
        let mut line = format!("cpu: policy{n}: governor {}", if gov.is_empty() { "?" } else { &gov });
        let name_ok = !gov.is_empty() && gov.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        let mut first = true;
        for t in TUNABLES.iter().filter(|_| name_ok) {
            if let Some(v) = xh_core::fs::read_line(format!("{dir}/{gov}/{t}")) {
                line += &format!("{}{t} {}", if first { "; " } else { ", " }, v.trim());
                first = false;
            }
        }
        logi!("{line}");
    }
    if let Some(v) = xh_core::fs::read_line("/proc/sys/walt/sched_boost") {
        logi!("cpu: WALT sched_boost {}", v.trim());
    }
}

/// The CPU plan: E vCPUs first, then P, each placed on its kind of host core; the cpufreq device; the uclamp hook.
fn plan_cpus(config: &Config, machine: &mut Machine) -> bool {
    let n = config.ncpu as usize;
    // cpu-fast-first=1 / ONEIOS_CPU_FAST_FIRST=1 (a host row's environment, the S25 Ultra's): the P vCPUs XNU fills
    // first on the fastest cores (bridges/cpu/topology.rs CpuPlan::make_ordered).
    let fast_first =
        config.cpu_fast_first.unwrap_or_else(|| std::env::var("ONEIOS_CPU_FAST_FIRST").is_ok_and(|v| v == "1"));
    // ONEIOS_CPU_ALL_P=1 (the S25 Ultra's row): no host core lent as E (CpuPlan::make_with): every vCPU is P.
    let lend_e = !std::env::var("ONEIOS_CPU_ALL_P").is_ok_and(|v| v == "1");
    let Some((host, plan)) =
        Topology::read("/sys").and_then(|h| CpuPlan::make_with(&h, n, false, fast_first, lend_e).map(|p| (h, p)))
    else {
        logi!("cpu: no host topology under /sys: vCPUs are not placed");
        return false;
    };
    for (i, v) in plan.v.iter().enumerate().take(n) {
        machine.cpu_cluster[i] = if v.kind.letter() == 'E' { Cluster::E } else { Cluster::P };
        cpu::vcpu(i).kind.store(v.kind.letter() as u8, Relaxed);
        // E vCPUs first, then P
    }
    // uclamp-rule=all (docs/switches.md): the device sets the vCPU thread's clamp itself, as before 03d85ac
    let cpufreq = Arc::new(if cpu::UCLAMP_ALL.load(Relaxed) {
        Cpufreq::new(&plan, Some(Box::new(vcpu_tid)))
    } else {
        Cpufreq::with_apply(&plan, Box::new(cpufreq_apply))
    });
    let size = n as u64 * bcpu::CPUFREQ_WINDOW;
    let cpufreq = match xh_core::mmio::bus().add(xm::BOARD_CPUFREQ, size, "cpufreq", cpufreq.clone()) {
        Ok(()) => {
            machine.cpufreq_base = xm::BOARD_CPUFREQ;
            machine.cpufreq_size = size;
            Some(cpufreq)
        }
        Err(_) => None,
    };
    let pin = config.cpu_pin != CpuPin::Off;
    // cpu-pin-core-ctl=1 / ONEIOS_CPU_PIN_CORE_CTL=1 (a host row's environment, the S25 Ultra's): one core a vCPU even
    // where core_ctl may isolate idle cores. On the SM-S938B the pins held in every session before the cluster masks
    // (0.1.53-s25u.25/.27: `cpu2` always on host CPU 6); with the masks (0.1.54-s25u.1) the vCPUs and their iOS threads
    // ran on different cores, the host's irq time went from 12-25 % to 98 %, and backboardd's system calls took 3-8
    // times as long.
    let pin_core_ctl =
        config.cpu_pin_core_ctl.unwrap_or_else(|| std::env::var("ONEIOS_CPU_PIN_CORE_CTL").is_ok_and(|v| v == "1"));
    let host_core_ctl = host.core_ctl_mask();
    let core_ctl_mask = if pin_core_ctl { 0 } else { host_core_ctl };
    let placement = Placement { base: plan.clone(), plan, host: Some(host), pin, core_ctl_mask, cpufreq };
    let p = PLACEMENT.get_or_init(|| placement);
    cpu::set_place(Some(place));
    cpu::set_place_mask(Some(current_place_mask));
    cpu::set_uclamp(Some(vcpu_uclamp));
    let host = p.host.as_ref().expect("the host's topology");
    logi!(
        "cpu: {} E + {} P vCPUs on the host's {} E + {} P cores{}",
        p.plan.n_e,
        p.plan.n_p,
        host.n_e,
        host.n_p,
        if pin && fast_first {
            concat!(
                "; each vCPU and the iOS thread it runs on one core (cpu-pin=1), ",
                "the P vCPUs on the fastest cores first (ONEIOS_CPU_FAST_FIRST=1)"
            )
        } else if pin {
            "; each vCPU and the iOS thread it runs on one core (cpu-pin=1)"
        } else {
            " (cpu-pin=0: a vCPU on any core of its kind)"
        }
    );
    if pin && core_ctl_mask != 0 {
        logi!(
            "cpu: Qualcomm core_ctl isolation active on host CPUs {:#x}: using cluster mask instead of single-core pins there",
            core_ctl_mask
        );
    } else if pin && pin_core_ctl && host_core_ctl != 0 {
        logi!(
            "cpu: keeping 1:1 core pins despite Qualcomm core_ctl on host CPUs {:#x} (ONEIOS_CPU_PIN_CORE_CTL=1)",
            host_core_ctl
        );
    }
    if pin {
        for i in 0..n {
            logi!("cpu{}: host CPU mask {:#x}", i, place_mask(p, i));
        }
    }
    log_cpu_layout(host, &p.plan);
    true
}

/// A bench run (cpu-pin=2): vCPU i and the iOS thread it runs on host CPU i, as cpu-pin does on the phone.
fn pin_by_index(config: &Config) {
    let mut plan = CpuPlan::default();
    for i in 0..config.ncpu as usize {
        let v = bcpu::Vcpu::default();
        v.affinity.store(1 << (i % 64), Relaxed);
        plan.v.push(v);
    }
    // the masks are single CPUs already: no pinning within them
    let placement = Placement { base: plan.clone(), plan, host: None, pin: false, core_ctl_mask: 0, cpufreq: None };
    let _ = PLACEMENT.set(placement);
    cpu::set_place(Some(place));
    cpu::set_place_mask(Some(current_place_mask));
    logi!("cpu: cpu-pin=2: vCPU i and the iOS thread it runs on host CPU i");
}

// ---- the bridges --------------------------------------------------------------------------------------------------

/// What the session keeps of the bridges, to close them at the stop.
#[derive(Default)]
pub struct Bridges {
    pub audio: Option<Arc<AudioHelper>>,
    pub haptic: Option<Arc<Haptic>>,
    pub camera: Option<Arc<Camera>>,
    pub brightness: Option<Arc<Bright>>,
    pub battery: Option<Arc<Battery>>,
    pub thermal: Option<Arc<Thermal>>,
    pub(super) keystore: Option<super::keystore::Keystore>,
    /// the sensor hub's streams (closed first at the stop)
    pub sensors: Option<Arc<Hub>>,
    /// a tap and oneios-net.sh's NAT are up (undone at the stop)
    pub net_up: bool,
    /// NAT brought up dynamically by Stage 3 `en1` uplink arbitration
    net_up_dynamic: Arc<AtomicBool>,
    /// wlan0 is the guest's en0 (runtime/bridges/wifi)
    pub wifi_up: bool,
    /// opt-in AIDL IRadio* v2/v3 client when wifi=cell or Stage 3/4 runs with cell-iradio=1 (detached at stop)
    pub cell: Option<Arc<onecell::client::RadioClient>>,
    /// Stage 4 OB_CH_CELL sanitized telemetry channel (active when wifi=cell or cell-iradio=1 runs)
    pub cell_status: Option<Arc<bridge_dev::CellStatus>>,
    /// Opt-in AIDL IRadioMessaging / IMS SMS bridge (`cell-sms=1`)
    cell_sms_bridge: Option<Arc<onecell::sms_bridge::SmsBridge>>,
    /// Opt-in VoLTE/IMS + IRadioVoice call bridge (`cell-voice=1`)
    cell_voice_bridge: Option<Arc<Mutex<onecell::voice_bridge::VoiceBridge>>>,
    cell_ims_cid: Arc<Mutex<Option<i32>>>,
    cell_ims_route_cleanup: Arc<Mutex<Option<CellLinkGuard>>>,
    cell_voice_stop: Option<Arc<(Mutex<bool>, Condvar)>>,
    cell_voice_thread: Option<JoinHandle<()>>,
    cell_rtp_thread: Option<JoinHandle<()>>,
    cell_voice_audio_hook: Option<Arc<VoiceHelperAudioHook>>,
    /// Non-blocking coalescing publisher thread (`onecell-pub`) decoupling `xh-binder-loop` from `to_guest` / `probe_qrtr_rf`.
    cell_radio_pub: Option<CoalescingRadioPublisher>,
    /// Dedicated worker thread (`onecell-ipc`) decoupling guest cell IPC execution from `Virtio<BridgeDevice>::lock`.
    cell_ipc_worker: Option<CellIpcWorker>,
    /// Demand-activated GNSS / GPS bridge (`gnss=1`, session-mode=takeover only)
    gnss: Option<Arc<bridge_dev::GnssBridge>>,
    /// Opt-in biometric bridge transport + AIDL `IFingerprint` session service (`bio=1`, takeover only)
    bio_bridge: Option<Arc<bridge_dev::BioBridge>>,
    bio_service: Option<Arc<onebio::BioService>>,
    /// Dual-SIM manager, slot probe cache, property map, and IMS registration state for `OB_CELL_MANAGER_STATE` / `OB_CELL_RF_STATE`
    cell_sim_manager: Arc<onecell::sim_manager::SimManagerController>,
    cell_slot_probes: Arc<Mutex<[Option<onecell::client::RadioSlotState>; 2]>>,
    cell_props_map: Arc<Mutex<std::collections::BTreeMap<String, String>>>,
    cell_ims_reg_state: Arc<AtomicU8>,
    /// Redacted IMS `P-Associated-URI` MSISDN (in-memory only, never logged).
    cell_ims_msisdn: Arc<Mutex<Option<onecell::client::RedactedMsisdn>>>,
    /// Resolved carrier APN profile for IRadioData `setDataProfile` / `setupDataCall`
    cell_profile: Option<onecell::iradio::DataProfileInfo>,
    /// Transient `<=6`-digit SIM home numeric prefix from `getImsiForApp` / `getprop` (zero PII, never logged)
    cell_imsi_prefix: Option<String>,
    /// IPv4/IPv6 address/route/rule we configured on a `SetupDataCallResult` interface when Android netd hadn't yet
    cell_route_cleanup: Option<CellLinkGuard>,
    cell_arb_cleanup: Arc<Mutex<Option<CellLinkGuard>>>,
    cell_arbitrator_tx: Arc<Mutex<Option<Sender<CellArbMsg>>>>,
    cell_arbitrator: Option<CellUplinkArbitrator>,
    cell_data_enabled: Arc<AtomicBool>,
    runtime: String,
    /// the haptics line's counters at its last line, and when
    haptic_shown: Mutex<Option<(u64, onebridges::haptics::HapticStats)>>,
}

#[derive(Clone, Copy, Debug)]
enum CellArbMsg {
    WifiJoined(bool),
    RadioChanged,
    UserDataEnabled(bool),
    Stop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct En1Desired {
    en1_up: bool,
    setup_data: bool,
}

type CellIpcFrame = (u16, Vec<u8>);
type CellIpcSenderSlot = Arc<Mutex<Option<Sender<CellIpcFrame>>>>;
type CellIpcCallback = Arc<dyn Fn(u16, &[u8]) + Send + Sync>;

struct CellIpcWorker {
    tx: CellIpcSenderSlot,
    thread: Option<JoinHandle<()>>,
}

impl CellIpcWorker {
    fn spawn<F>(mut handler: F) -> Self
    where
        F: FnMut(u16, &[u8]) + Send + 'static,
    {
        let (tx, rx) = mpsc::channel::<CellIpcFrame>();
        let thread = std::thread::Builder::new()
            .name("onecell-ipc".into())
            .spawn(move || {
                while let Ok((msg_type, payload)) = rx.recv() {
                    handler(msg_type, &payload);
                }
            })
            .ok();
        Self { tx: Arc::new(Mutex::new(Some(tx))), thread }
    }

    fn callback(&self) -> CellIpcCallback {
        let tx_slot = Arc::clone(&self.tx);
        Arc::new(move |msg_type, payload| {
            let sender = tx_slot.lock().unwrap_or_else(PoisonError::into_inner).clone();
            if let Some(tx) = sender {
                let _ = tx.send((msg_type, payload.to_vec()));
            }
        })
    }

    fn shutdown(&mut self) {
        let _ = self.tx.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for CellIpcWorker {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct RadioPubInner {
    latest: Option<onecell::client::RadioSlotState>,
    stop: bool,
}

struct CoalescingRadioPublisher {
    state: Arc<(Mutex<RadioPubInner>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl CoalescingRadioPublisher {
    fn spawn<F>(mut handler: F) -> Self
    where
        F: FnMut(onecell::client::RadioSlotState) + Send + 'static,
    {
        let state = Arc::new((Mutex::new(RadioPubInner { latest: None, stop: false }), Condvar::new()));
        let worker_state = Arc::clone(&state);
        let thread = std::thread::Builder::new()
            .name("onecell-pub".into())
            .spawn(move || loop {
                let next = {
                    let (lock, cv) = &*worker_state;
                    let mut g = lock.lock().unwrap_or_else(PoisonError::into_inner);
                    while g.latest.is_none() && !g.stop {
                        g = cv.wait(g).unwrap_or_else(PoisonError::into_inner);
                    }
                    if g.stop && g.latest.is_none() {
                        break;
                    }
                    g.latest.take()
                };
                if let Some(radio) = next {
                    handler(radio);
                }
            })
            .ok();
        Self { state, thread }
    }

    fn callback(&self) -> onecell::client::StateChangeFn {
        let state = Arc::clone(&self.state);
        Arc::new(move |radio| {
            let (lock, cv) = &*state;
            let mut g = lock.lock().unwrap_or_else(PoisonError::into_inner);
            if !g.stop {
                g.latest = Some(radio.clone());
                cv.notify_one();
            }
        })
    }

    fn shutdown(&mut self) {
        {
            let (lock, cv) = &*self.state;
            let mut g = lock.lock().unwrap_or_else(PoisonError::into_inner);
            g.stop = true;
            g.latest = None;
            cv.notify_all();
        }
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for CoalescingRadioPublisher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn reap_child_bounded(pid: libc::pid_t, grace_ms: u64, label: &str) {
    if pid <= 0 {
        return;
    }
    let try_reap = |pid: libc::pid_t| -> Option<bool> {
        let mut status = 0;
        // SAFETY: `pid` is our spawned child process; `WNOHANG` returns immediately without blocking.
        let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if rc == pid || (rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD)) {
            Some(true)
        } else if rc == 0 || (rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)) {
            Some(false)
        } else {
            None
        }
    };

    let poll_step = Duration::from_millis(10);
    let grace_deadline = Instant::now() + Duration::from_millis(grace_ms);
    loop {
        if try_reap(pid) != Some(false) {
            return;
        }
        if Instant::now() >= grace_deadline {
            break;
        }
        std::thread::sleep(poll_step);
    }

    logi!("audio: {label} pid={pid} still alive after {grace_ms} ms; sending SIGKILL");
    // SAFETY: `pid` is our still-running child process.
    unsafe { libc::kill(pid, libc::SIGKILL) };

    let kill_deadline = Instant::now() + Duration::from_millis(500);
    loop {
        if try_reap(pid) != Some(false) {
            return;
        }
        if Instant::now() >= kill_deadline {
            logi!("audio: warning: {label} pid={pid} did not reap within 500 ms after SIGKILL");
            return;
        }
        std::thread::sleep(poll_step);
    }
}

/// Voice-call audio backend bridging `onecell::ims::rtp::RtpMediaSession` to `oneios-audio --voice`.
struct VoiceHelperAudioHook {
    helper_path: Option<String>,
    rtp_wake: Arc<(Mutex<bool>, Condvar)>,
    inner: Mutex<VoiceAudioInner>,
}

struct VoiceAudioInner {
    helper: Option<AudioHelper>,
    active: Option<(onecell::ims::sip::ImsCodec, u8)>,
    tx_codec_q: std::collections::VecDeque<Vec<u8>>,
    tx_pcm_q: std::collections::VecDeque<Vec<i16>>,
    rx_buf: Vec<u8>,
}

impl VoiceHelperAudioHook {
    fn new(helper_path: Option<String>, rtp_wake: Arc<(Mutex<bool>, Condvar)>) -> Self {
        let cap = onebridges::audio::proto::AU_HEADER + onebridges::audio::proto::AU_MAX_FRAMES as usize * 2;
        Self {
            helper_path,
            rtp_wake,
            inner: Mutex::new(VoiceAudioInner {
                helper: None,
                active: None,
                tx_codec_q: std::collections::VecDeque::with_capacity(8),
                tx_pcm_q: std::collections::VecDeque::with_capacity(8),
                rx_buf: vec![0u8; cap],
            }),
        }
    }

    fn codec_wire(codec: onecell::ims::sip::ImsCodec) -> (u32, u8) {
        use onebridges::audio::proto::{AU_VOICE_CODEC_AMR_NB, AU_VOICE_CODEC_AMR_WB, AU_VOICE_CODEC_PCM};
        match codec {
            onecell::ims::sip::ImsCodec::AmrWb => (16_000, AU_VOICE_CODEC_AMR_WB),
            onecell::ims::sip::ImsCodec::Amr => (8_000, AU_VOICE_CODEC_AMR_NB),
            onecell::ims::sip::ImsCodec::Pcmu | onecell::ims::sip::ImsCodec::None => (8_000, AU_VOICE_CODEC_PCM),
        }
    }

    fn is_helper_control_fatal(err: i32) -> bool {
        err == libc::EAGAIN || err == libc::EWOULDBLOCK || err == libc::EPIPE
    }

    fn terminate_helper(inner: &mut VoiceAudioInner, send_stop: bool) {
        inner.active = None;
        inner.tx_codec_q.clear();
        inner.tx_pcm_q.clear();
        if let Some(h) = inner.helper.take() {
            if send_stop {
                let _ = h.voice_stop();
            }
            let pid = h.pid();
            drop(h);
            if pid > 0 {
                // SAFETY: `pid` is our spawned `oneios-audio --voice` child process.
                unsafe { libc::kill(pid, libc::SIGTERM) };
                let grace_ms = if send_stop { 250 } else { 50 };
                reap_child_bounded(pid, grace_ms, "oneios-audio --voice");
            }
        }
    }

    fn drain_helper_socket(inner: &mut VoiceAudioInner, discard: bool) {
        use onebridges::audio::proto::{samples, AU_HEADER, AU_PCM, AU_VOICE_TX_CODEC};
        let VoiceAudioInner { helper, tx_codec_q, tx_pcm_q, rx_buf, .. } = inner;
        let Some(h) = helper.as_ref() else { return };
        let mut closed = false;
        let limit = if discard { 1024 } else { 64 };
        for _ in 0..limit {
            match h.recv_packet(rx_buf) {
                Ok(Some((hdr, body_len))) => {
                    if discard {
                        continue;
                    }
                    let body = &rx_buf[AU_HEADER..AU_HEADER + body_len];
                    if hdr.kind == AU_VOICE_TX_CODEC {
                        let take = body.len().min(hdr.value as usize);
                        if take > 0 {
                            while tx_codec_q.len() >= 8 {
                                tx_codec_q.pop_front();
                            }
                            tx_codec_q.push_back(body[..take].to_vec());
                        }
                    } else if hdr.kind == AU_PCM {
                        let count = (body.len() / 2).min(hdr.value as usize);
                        if count > 0 {
                            while tx_pcm_q.len() >= 8 {
                                tx_pcm_q.pop_front();
                            }
                            tx_pcm_q.push_back(samples(&body[..count * 2]).collect());
                        }
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    closed = true;
                    break;
                }
            }
        }
        if discard {
            tx_codec_q.clear();
            tx_pcm_q.clear();
        }
        if closed {
            inner.active = None;
            if let Some(old) = inner.helper.take() {
                let pid = old.pid();
                drop(old);
                if pid > 0 {
                    let mut st = 0;
                    // SAFETY: `pid` is our terminated voice helper child process.
                    unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) };
                }
            }
        }
    }

    fn drain_helper_tx(inner: &mut VoiceAudioInner) {
        Self::drain_helper_socket(inner, false);
    }

    fn discard_helper_tx(inner: &mut VoiceAudioInner) {
        Self::drain_helper_socket(inner, true);
    }

    fn shutdown(&self) {
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        Self::terminate_helper(&mut st, true);
    }
}

impl onecell::ims::rtp::RtpAudioHook for VoiceHelperAudioHook {
    fn on_rx_pcm(&self, pcm_mono: &[i16], _sample_rate_hz: u32) {
        let st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(h) = st.helper.as_ref() {
            let _ = h.send_voice_pcm(pcm_mono);
        }
    }

    fn read_tx_pcm(&self, out_mono: &mut [i16], _sample_rate_hz: u32) -> usize {
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        Self::drain_helper_tx(&mut st);
        let Some(pkt) = st.tx_pcm_q.pop_front() else {
            return 0;
        };
        let n = pkt.len().min(out_mono.len());
        out_mono[..n].copy_from_slice(&pkt[..n]);
        n
    }

    fn supports_codec(&self, codec: onecell::ims::sip::ImsCodec) -> bool {
        matches!(codec, onecell::ims::sip::ImsCodec::AmrWb | onecell::ims::sip::ImsCodec::Amr)
    }

    fn on_rx_codec_frame(&self, codec: onecell::ims::sip::ImsCodec, storage_frame: &[u8]) -> bool {
        let (_, codec_id) = Self::codec_wire(codec);
        let st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        st.helper.as_ref().is_some_and(|h| h.send_voice_codec(codec_id, storage_frame).is_ok())
    }

    fn read_tx_codec_frame(&self, _codec: onecell::ims::sip::ImsCodec, out: &mut Vec<u8>) -> bool {
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        Self::drain_helper_tx(&mut st);
        let Some(pkt) = st.tx_codec_q.pop_front() else {
            return false;
        };
        out.clear();
        out.extend_from_slice(&pkt);
        !out.is_empty()
    }

    fn drain_tx(&self) {
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        Self::drain_helper_tx(&mut st);
        st.tx_codec_q.clear();
        st.tx_pcm_q.clear();
    }

    fn start_voice(&self, codec: onecell::ims::sip::ImsCodec, route: u8) {
        let Some(path) = self.helper_path.as_deref() else { return };
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if st.active == Some((codec, route)) && st.helper.is_some() {
            return;
        }
        if st.helper.is_none() {
            st.helper = AudioHelper::spawn_voice(path);
        }
        Self::discard_helper_tx(&mut st);
        if st.helper.is_none() {
            st.helper = AudioHelper::spawn_voice(path);
        }
        let (rate, codec_id) = Self::codec_wire(codec);
        let mut retry = false;
        if let Some(h) = st.helper.as_ref() {
            match h.voice_start(rate, codec_id, u32::from(route)) {
                Ok(()) => {
                    st.active = Some((codec, route));
                    st.tx_codec_q.clear();
                    st.tx_pcm_q.clear();
                }
                Err(e) if Self::is_helper_control_fatal(e) => {
                    Self::terminate_helper(&mut st, false);
                    retry = true;
                }
                Err(_) => {}
            }
        }
        if retry {
            st.helper = AudioHelper::spawn_voice(path);
            if let Some(h) = st.helper.as_ref() {
                if h.voice_start(rate, codec_id, u32::from(route)).is_ok() {
                    st.active = Some((codec, route));
                    st.tx_codec_q.clear();
                    st.tx_pcm_q.clear();
                }
            }
        }
        drop(st);
        self.rtp_wake.1.notify_all();
    }

    fn stop_voice(&self) {
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let was_active = st.active.take().is_some();
        Self::discard_helper_tx(&mut st);
        if was_active {
            if let Some(h) = st.helper.as_ref() {
                match h.voice_stop() {
                    Ok(()) => Self::discard_helper_tx(&mut st),
                    Err(e) if Self::is_helper_control_fatal(e) => Self::terminate_helper(&mut st, false),
                    Err(_) => {}
                }
            }
        }
    }

    fn set_route(&self, route: u8) {
        let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let active_codec = st.active.map(|(c, _)| c);
        if let Some((codec, prev_route)) = st.active {
            if prev_route != route {
                st.active = Some((codec, route));
            }
        }
        let mut retry = false;
        if let Some(h) = st.helper.as_ref() {
            if let Err(e) = h.voice_route(u32::from(route)) {
                if Self::is_helper_control_fatal(e) {
                    Self::terminate_helper(&mut st, false);
                    retry = true;
                }
            }
        }
        if retry {
            if let Some(path) = self.helper_path.as_deref() {
                st.helper = AudioHelper::spawn_voice(path);
                let mut restarted = None;
                if let Some(h) = st.helper.as_ref() {
                    if let Some(codec) = active_codec {
                        let (rate, codec_id) = Self::codec_wire(codec);
                        if h.voice_start(rate, codec_id, u32::from(route)).is_ok() {
                            restarted = Some((codec, route));
                        }
                    }
                    let _ = h.voice_route(u32::from(route));
                }
                if let Some(active) = restarted {
                    st.active = Some(active);
                }
            }
        }
    }
}

/// Pure arbitration policy for Stage 3 cellular Ethernet (`en1`, `oneios,ethernet`) beside Wi-Fi (`en0`, `wlan0`).
fn arbitrate_en1(wifi_joined: bool, cell_prefer: bool, data_ready: bool, airplane: bool) -> En1Desired {
    let want_cell = cell_prefer || !wifi_joined;
    En1Desired { en1_up: want_cell && data_ready && !airplane, setup_data: want_cell && !data_ready && !airplane }
}

struct CellUplinkArbitrator {
    tx: Sender<CellArbMsg>,
    thread: Option<JoinHandle<()>>,
}

struct ArbitratorCtx {
    en1: virtio_net::NetHandle,
    runtime: String,
    cell: Option<Arc<onecell::client::RadioClient>>,
    cell_status: Arc<bridge_dev::CellStatus>,
    base_cell: onebridges::proto::ObCellState,
    data_profile: onecell::iradio::DataProfileInfo,
    #[allow(dead_code)]
    imsi_prefix: Option<String>,
    ims_cid: Arc<Mutex<Option<i32>>>,
    cell_prefer: bool,
    cell_pdp: bool,
    cell_fresh_pdu: bool,
    fresh_pdu_cycled: bool,
    pdp_seq: u32,
    user_data_enabled: bool,
    net_up: Arc<AtomicBool>,
    route_cleanup: Arc<Mutex<Option<CellLinkGuard>>>,
    wifi_joined: bool,
    last_uplink: Option<String>,
    last_v6_only_ifname: Option<String>,
    last_setup_attempt: Option<Instant>,
    last_signal_poll: Option<Instant>,
    last_skip_reason: Option<&'static str>,
    last_net_changes: u32,
    last_sim_changes: u32,
    deactivated_for_user: bool,
    sim_manager: Arc<onecell::sim_manager::SimManagerController>,
    slot_probes: Arc<Mutex<[Option<onecell::client::RadioSlotState>; 2]>>,
    props_map: Arc<Mutex<std::collections::BTreeMap<String, String>>>,
    ims_reg_state: Arc<AtomicU8>,
    ims_msisdn: Arc<Mutex<Option<onecell::client::RedactedMsisdn>>>,
}

const QRTR_RF_PROBE_INTERVAL: Duration = Duration::from_secs(15);

fn merge_cached_qrtr_rf(snap: &mut onecell::state::CellRfSnapshot) -> Option<u32> {
    static QRTR_RF_CACHE: Mutex<Option<(Instant, Option<onecell::qrtr_rf::QrtrRfTelemetry>)>> = Mutex::new(None);
    let cached = {
        let g = QRTR_RF_CACHE.lock().unwrap_or_else(PoisonError::into_inner);
        g.as_ref().and_then(|(at, telem)| (at.elapsed() < QRTR_RF_PROBE_INTERVAL).then(|| telem.clone()))
    };
    let telem = match cached {
        Some(t) => t,
        None => {
            let probed = onecell::qrtr_rf::probe_qrtr_rf(Duration::from_millis(250));
            *QRTR_RF_CACHE.lock().unwrap_or_else(PoisonError::into_inner) = Some((Instant::now(), probed.clone()));
            probed
        }
    };
    let pci = telem.as_ref().and_then(|t| t.serving_pci);
    if let Some(t) = telem {
        onecell::qrtr_rf::merge_rf_telemetry(snap, &t);
    }
    pci
}

fn build_cell_pdp_config_wire(
    seq: u32,
    link_up: bool,
    mtu: Option<u16>,
    dns: &[[u8; 4]],
) -> [u8; onebridges::proto::OB_CELL_PDP_CONFIG_SIZE] {
    use onebridges::proto::{
        ObCellPdpConfig, Wire, OB_CELL_PDP_CFG_VERSION, OB_CELL_PDP_CONFIG_SIZE, OB_CELL_PDP_FLAG_IPV4,
        OB_CELL_PDP_FLAG_LINK_UP,
    };
    let cfg = if link_up {
        let dns0 = dns.first().copied().unwrap_or([8, 8, 8, 8]);
        let dns1 = dns.get(1).copied().unwrap_or([1, 1, 1, 1]);
        ObCellPdpConfig {
            version: OB_CELL_PDP_CFG_VERSION,
            seq,
            flags: OB_CELL_PDP_FLAG_LINK_UP | OB_CELL_PDP_FLAG_IPV4,
            mtu: mtu.unwrap_or(1436).clamp(576, 1500),
            prefix_len: 24,
            ipv6_prefix_len: 0,
            ipv4_be: u32::from_le_bytes([192, 168, 77, 2]),
            gw_ipv4_be: u32::from_le_bytes([192, 168, 77, 1]),
            dns_be: [u32::from_le_bytes(dns0), u32::from_le_bytes(dns1)],
            ipv6: [0; 16],
            reserved: [0; 2],
        }
    } else {
        ObCellPdpConfig {
            version: OB_CELL_PDP_CFG_VERSION,
            seq,
            flags: 0,
            mtu: mtu.unwrap_or(1436).clamp(576, 1500),
            ..ObCellPdpConfig::default()
        }
    };
    let mut out = [0u8; OB_CELL_PDP_CONFIG_SIZE];
    cfg.write_to(&mut out);
    out
}

fn active_cell_input_from_state(st: &onebridges::proto::ObCellState) -> onecell::sim_manager::ActiveCellInput {
    let op_end = st.operator_name.iter().position(|&b| b == 0).unwrap_or(st.operator_name.len());
    let operator_name = String::from_utf8_lossy(&st.operator_name[..op_end]).trim().to_owned();
    onecell::sim_manager::ActiveCellInput {
        active_slot: st.active_slot.clamp(1, 2),
        sim_state: st.sim_state,
        rat: st.rat,
        bars: st.bars,
        roaming: (st.flags & onebridges::proto::OB_CELL_FLAG_ROAMING) != 0,
        dual_sim: (st.flags & onebridges::proto::OB_CELL_FLAG_DUAL_SIM) != 0,
        operator_name,
        seq: st.seq,
    }
}

fn build_cell_local_info_wire(
    st: &onebridges::proto::ObCellState,
    radio: Option<&onecell::client::RadioSlotState>,
    qrtr_pci: Option<u32>,
    sim_mgr: &onecell::sim_manager::SimManagerController,
    ims_msisdn: Option<&onecell::client::RedactedMsisdn>,
) -> [u8; onebridges::proto::OB_CELL_LOCAL_INFO_SIZE] {
    use onebridges::proto::{
        ObCellLocalInfo, Wire, OB_CELL_LOCAL_FLAG_CELL_ID, OB_CELL_LOCAL_FLAG_MSISDN, OB_CELL_LOCAL_FLAG_PCI,
        OB_CELL_LOCAL_FLAG_TAC, OB_CELL_LOCAL_INFO_SIZE, OB_CELL_LOCAL_INFO_VERSION, OB_CELL_LOCAL_MSISDN_MAX,
        OB_CELL_REG_NOT_REG, OB_CELL_SIM_ABSENT,
    };
    let mut info = ObCellLocalInfo {
        version: OB_CELL_LOCAL_INFO_VERSION,
        seq: st.seq,
        slot_id: st.active_slot.clamp(1, 2),
        rat_pref: sim_mgr.rat_pref(),
        nr_sa_enabled: u8::from(sim_mgr.nr_sa_enabled()),
        ..ObCellLocalInfo::default()
    };
    if st.sim_state != OB_CELL_SIM_ABSENT && st.reg_state != OB_CELL_REG_NOT_REG {
        if let Some(num) = ims_msisdn.or_else(|| radio.and_then(|r| r.sim_msisdn.as_ref())) {
            let s = num.as_str();
            let mut copy_len = s.len().min(OB_CELL_LOCAL_MSISDN_MAX - 1);
            while copy_len > 0 && !s.is_char_boundary(copy_len) {
                copy_len -= 1;
            }
            if copy_len > 0 {
                info.msisdn[..copy_len].copy_from_slice(&s.as_bytes()[..copy_len]);
                info.flags |= OB_CELL_LOCAL_FLAG_MSISDN;
            }
        }
        let loc = radio.and_then(|r| r.local_identity);
        if let Some(tac) = loc.and_then(|l| l.tac) {
            info.tac = tac;
            info.flags |= OB_CELL_LOCAL_FLAG_TAC;
        }
        if let Some(cid) = loc.and_then(|l| l.cell_id) {
            info.cell_id = cid;
            info.flags |= OB_CELL_LOCAL_FLAG_CELL_ID;
        }
        if let Some(pci) = loc.and_then(|l| l.pci).or(qrtr_pci) {
            info.pci = pci;
            info.flags |= OB_CELL_LOCAL_FLAG_PCI;
        }
    }
    let mut out = [0u8; OB_CELL_LOCAL_INFO_SIZE];
    info.write_to(&mut out);
    for b in &mut info.msisdn {
        // SAFETY: `b` points to valid stack byte of `info.msisdn`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn publish_cell_manager_and_rf(
    cell_status: &bridge_dev::CellStatus,
    st: &onebridges::proto::ObCellState,
    radio: Option<&onecell::client::RadioSlotState>,
    sim_mgr: &onecell::sim_manager::SimManagerController,
    props_map: &std::collections::BTreeMap<String, String>,
    slot_probes: &[Option<onecell::client::RadioSlotState>; 2],
    auto_profile: &onecell::iradio::DataProfileInfo,
    ims_reg_state: u8,
    ims_msisdn: Option<&onecell::client::RedactedMsisdn>,
) {
    let qrtr_pci = if let Some(r) = radio {
        let mut rf_snap = r.rf_snapshot(ims_reg_state == 1);
        let pci = merge_cached_qrtr_rf(&mut rf_snap);
        let rf_wire = rf_snap.to_wire(st.seq).to_wire_bytes();
        let _ = cell_status.update_rf_state(rf_wire);
        pci
    } else {
        None
    };
    let active = active_cell_input_from_state(st);
    let mgr_wire = sim_mgr.build_snapshot(&active, props_map, slot_probes, auto_profile, ims_reg_state).to_wire_bytes();
    let _ = cell_status.publish_manager_state(mgr_wire);
    let mut local_wire = build_cell_local_info_wire(st, radio, qrtr_pci, sim_mgr, ims_msisdn);
    let _ = cell_status.update_local_info(local_wire);
    for b in &mut local_wire {
        // SAFETY: `b` points to valid stack byte of `local_wire`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
}

impl ArbitratorCtx {
    fn note_skip(&mut self, reason: &'static str) {
        if self.last_skip_reason != Some(reason) {
            logi!("cell: en1 arbitrator skipping setupDataCall ({reason})");
            self.last_skip_reason = Some(reason);
        }
    }

    fn step(&mut self) {
        use onecell::iradio::{AccessNetwork, AppState, CardState, DataRequestReason, RadioState};

        let mut ipv4 = host_ipv4();
        let mut uplink = mobile_uplink_from_ipv4(&ipv4);
        let mut active_dns: Vec<[u8; 4]> = Vec::new();
        let mut active_mtu: Option<u16> = None;
        let mut radio_off = false;

        if let Some(client) = self.cell.as_ref().cloned() {
            let mut st = client.state();
            if st.sim_status_changes != self.last_sim_changes {
                self.last_sim_changes = st.sim_status_changes;
                let _ = client.get_icc_card_status(Duration::from_millis(800));
                st = client.state();
            }
            if st.network_state_changes != self.last_net_changes {
                self.last_net_changes = st.network_state_changes;
                let _ = client.get_data_registration_state(Duration::from_millis(800));
                let _ = client.get_operator(Duration::from_millis(800));
                let _ = client.get_signal_strength(Duration::from_millis(800));
                let cur = client.state();
                if cur.data_reg.as_ref().is_some_and(|r| r.reg_state.is_registered())
                    && cur
                        .local_identity
                        .as_ref()
                        .is_none_or(|l| l.tac.is_none() || l.cell_id.is_none() || l.pci.is_none())
                {
                    let _ = client.get_cell_info_list(Duration::from_millis(800));
                }
                self.last_signal_poll = Some(Instant::now());
                st = client.state();
            } else {
                let reg_active = st.data_reg.as_ref().is_some_and(|r| r.reg_state.is_registered());
                let sig_missing = st.signal.as_ref().and_then(|s| s.best_dbm()).is_none();
                let poll_due = st.radio_state != RadioState::Off
                    && ((sig_missing && self.last_signal_poll.is_none_or(|t| t.elapsed() >= Duration::from_secs(5)))
                        || (reg_active
                            && self.last_signal_poll.is_none_or(|t| t.elapsed() >= Duration::from_secs(30))));
                if poll_due {
                    self.last_signal_poll = Some(Instant::now());
                    let _ = client.get_signal_strength(Duration::from_millis(1200));
                    st = client.state();
                }
            }
            radio_off = st.radio_state == RadioState::Off;
            let want_cell = self.cell_pdp || self.cell_prefer || !self.wifi_joined;

            let active_ims_cid = *self.ims_cid.lock().unwrap_or_else(PoisonError::into_inner);
            if !self.user_data_enabled {
                self.note_skip("user cellular data disabled");
                if let Some(g) = self.route_cleanup.lock().unwrap_or_else(PoisonError::into_inner).take() {
                    g.teardown();
                }
                if !self.deactivated_for_user {
                    self.deactivated_for_user = true;
                    let mut dropped_any = false;
                    for dc in &st.data_calls {
                        if Some(dc.cid) == active_ims_cid {
                            continue;
                        }
                        if dc.active.is_up()
                            && valid_net_ifname(&dc.ifname)
                            && (client.owns_cid(dc.cid) || dc.pcscf.is_empty())
                        {
                            match client.deactivate_data_call(
                                dc.cid,
                                DataRequestReason::Shutdown,
                                Duration::from_millis(2000),
                            ) {
                                Ok(()) => {
                                    logi!(
                                        "cell: en1 arbitrator deactivated cid={} ({}) per user toggle",
                                        dc.cid,
                                        dc.ifname
                                    );
                                    dropped_any = true;
                                }
                                Err(e) => {
                                    logi!("cell: en1 arbitrator deactivate cid={} failed: {e}", dc.cid);
                                }
                            }
                        }
                    }
                    let _ = client.set_data_allowed(false, Duration::from_millis(800));
                    if dropped_any {
                        st = client.refresh_all(Duration::from_millis(800));
                        self.last_net_changes = st.network_state_changes;
                        self.last_sim_changes = st.sim_status_changes;
                    }
                }
                uplink = None;
            } else {
                self.deactivated_for_user = false;
                if want_cell && !self.fresh_pdu_cycled {
                    self.fresh_pdu_cycled = true;
                    if self.cell_fresh_pdu {
                        if let Some(stale) = select_internet_data_call(&client, &st.data_calls, active_ims_cid)
                            .filter(|d| !client.owns_cid(d.cid))
                        {
                            let stale_cid = stale.cid;
                            let stale_if = stale.ifname.clone();
                            logi!("cell: en1 arbitrator cycling stale internet cid={stale_cid} for fresh PDU");
                            match client.deactivate_data_call(
                                stale_cid,
                                DataRequestReason::Shutdown,
                                Duration::from_millis(2000),
                            ) {
                                Ok(()) => {
                                    st = client.refresh_all(Duration::from_millis(1000));
                                    self.last_net_changes = st.network_state_changes;
                                    self.last_sim_changes = st.sim_status_changes;
                                    ipv4 = host_ipv4();
                                    uplink = mobile_uplink_from_ipv4(&ipv4);
                                    if select_internet_data_call(&client, &st.data_calls, active_ims_cid).is_none()
                                        && uplink
                                            .as_deref()
                                            .is_some_and(|u| u == stale_if || u == format!("v4-{stale_if}"))
                                    {
                                        uplink = None;
                                    }
                                }
                                Err(e) => {
                                    logi!(
                                        "cell: en1 arbitrator deactivate stale cid={stale_cid} failed: {e}; continuing"
                                    );
                                }
                            }
                        }
                    }
                }
                if want_cell && uplink.is_none() {
                    // Recover Linux route/address if rild already holds an active/dormant internet call (IPv4 or IPv6-only),
                    // or trigger setupDataCall when SIM is ready and data registered (15 s retry cooldown, no spin).
                    let have_internet_call =
                        select_internet_data_call(&client, &st.data_calls, active_ims_cid).is_some();
                    if have_internet_call {
                        self.last_skip_reason = None;
                    } else {
                        let sim_ready = st.card.as_ref().is_some_and(|c| {
                            c.card_state == CardState::Present
                                && c.primary_app().is_some_and(|a| a.app_state == AppState::Ready)
                        });
                        let reg_rat = st.data_reg.as_ref().filter(|r| r.reg_state.is_registered()).map(|r| r.rat);
                        let is_roaming =
                            st.data_reg.as_ref().is_some_and(|r| r.reg_state == onecell::iradio::RegState::RegRoaming);
                        let cooldown_ok =
                            self.last_setup_attempt.is_none_or(|t| t.elapsed() >= Duration::from_secs(15));
                        if radio_off {
                            self.note_skip("radio off");
                        } else if !sim_ready {
                            self.note_skip("SIM not ready");
                        } else if is_roaming && !self.sim_manager.data_roaming_allowed(false) {
                            self.note_skip("data roaming disabled");
                        } else if let Some(rat) = reg_rat {
                            if cooldown_ok {
                                self.last_skip_reason = None;
                                self.last_setup_attempt = Some(Instant::now());
                                let an = AccessNetwork::from_radio_tech(rat);
                                let eff_profile = self.sim_manager.resolve_effective_profile(&self.data_profile);
                                let apn_display =
                                    if eff_profile.apn.is_empty() { "<empty>" } else { eff_profile.apn.as_str() };
                                logi!("cell: en1 arbitrator attempting setupDataCall (apn={apn_display}, an={an:?})");
                                let prep = client.prepare_data_call(&eff_profile, Duration::from_millis(1500));
                                if let Err(e) = prep.preferred_modem {
                                    logi!("cell: en1 arbitrator setPreferredDataModem returned: {e}");
                                }
                                if let Err(e) = prep.data_allowed {
                                    logi!("cell: en1 arbitrator setDataAllowed(true) returned: {e}");
                                }
                                if let Err(e) = prep.data_profile {
                                    logi!("cell: en1 arbitrator setDataProfile returned: {e}");
                                }
                                match client.setup_data_call(
                                    an,
                                    &eff_profile,
                                    true,
                                    DataRequestReason::Normal,
                                    Duration::from_millis(5000),
                                ) {
                                    Ok(dc) if dc.cause == 0 && dc.active.is_up() => {
                                        logi!(
                                            "cell: en1 arbitrator setupDataCall {} on {}",
                                            dc.active.word(),
                                            dc.ifname
                                        );
                                        st = client.refresh_all(Duration::from_millis(1000));
                                        self.last_net_changes = st.network_state_changes;
                                        self.last_sim_changes = st.sim_status_changes;
                                    }
                                    Ok(dc) => logi!(
                                        "cell: en1 arbitrator setupDataCall rejected (cause {}, apn={}, an={:?})",
                                        dc.cause,
                                        apn_display,
                                        an
                                    ),
                                    Err(e) => {
                                        logi!(
                                            "cell: en1 arbitrator setupDataCall failed (apn={apn_display}, an={an:?}): {e}"
                                        );
                                    }
                                }
                            } else {
                                self.note_skip("retry cooldown");
                            }
                        } else {
                            self.note_skip("data not registered");
                        }
                    }
                }

                if let Some(dc) = select_internet_data_call(&client, &st.data_calls, active_ims_cid) {
                    if want_cell && uplink.is_none() {
                        let ipv6 = host_ipv6();
                        let guard = ensure_data_call_link_with_v6(dc, &ipv4, &ipv6);
                        if let Some(g) = guard {
                            let mut slot = self.route_cleanup.lock().unwrap_or_else(PoisonError::into_inner);
                            if let Some(old) = slot.replace(g) {
                                if let Some(cur) = slot.as_ref() {
                                    if old.ifname != cur.ifname || old.table != cur.table {
                                        old.teardown();
                                    }
                                }
                            }
                            ipv4 = host_ipv4();
                        }
                        let clat = format!("v4-{}", dc.ifname);
                        if ipv4.iter().any(|(n, _)| n == &clat) {
                            self.last_v6_only_ifname = None;
                            uplink = Some(clat);
                        } else if ipv4.iter().any(|(n, _)| n == &dc.ifname) {
                            self.last_v6_only_ifname = None;
                            uplink = Some(dc.ifname.clone());
                        } else if dc.ipv4_addr_cidr().is_none()
                            && dc.ipv6_addr_cidr().is_some()
                            && self.last_v6_only_ifname.as_deref() != Some(dc.ifname.as_str())
                        {
                            logi!(
                                "cell: {} is IPv6-only without IPv4 or v4-{} 464XLAT (IPv4 NAT/relay waits for v4 CLAT; stopping setupDataCall retries)",
                                dc.ifname,
                                dc.ifname
                            );
                            self.last_v6_only_ifname = Some(dc.ifname.clone());
                        }
                    }
                    active_dns = dc.ipv4_dns();
                    active_mtu = dc.effective_mtu_v4().or_else(|| dc.effective_mtu_v6());
                }
            }

            let mut merged = cell_state_merge_radio(&self.base_cell, &st);
            if self.user_data_enabled {
                merged.flags |= onebridges::proto::OB_CELL_FLAG_DATA_ENABLED;
            } else {
                merged.flags &= !onebridges::proto::OB_CELL_FLAG_DATA_ENABLED;
            }
            if let Some(up) = &uplink {
                merged.flags |= onebridges::proto::OB_CELL_FLAG_DATA_CONNECTED;
                if up.starts_with("v4-") {
                    merged.flags |= onebridges::proto::OB_CELL_FLAG_XLAT464;
                }
            }
            self.cell_status.update(merged);
            let slot_idx = st.slot.map(|s| s.index() as usize).unwrap_or(0).min(1);
            let probes = {
                let mut g = self.slot_probes.lock().unwrap_or_else(PoisonError::into_inner);
                g[slot_idx] = Some(st.clone());
                g.clone()
            };
            let props = self.props_map.lock().unwrap_or_else(PoisonError::into_inner).clone();
            let state_now = self.cell_status.get().unwrap_or(merged);
            let ims_num = self.ims_msisdn.lock().unwrap_or_else(PoisonError::into_inner).clone();
            publish_cell_manager_and_rf(
                &self.cell_status,
                &state_now,
                Some(&st),
                &self.sim_manager,
                &props,
                &probes,
                &self.data_profile,
                self.ims_reg_state.load(Acquire),
                ims_num.as_ref(),
            );
        }

        let desired = arbitrate_en1(
            self.wifi_joined,
            self.cell_prefer || self.cell_pdp,
            uplink.is_some(),
            radio_off || !self.user_data_enabled,
        );
        if desired.en1_up {
            if !active_dns.is_empty() {
                onebridges::net::set_dns_servers(&active_dns);
            }
            if let Some(mtu) = active_mtu {
                onebridges::net::set_tap_mtu(mtu);
            }
            let need_script = !self.net_up.load(Acquire) || self.last_uplink.as_deref() != uplink.as_deref();
            let nat_ok = if need_script {
                if net_script_with_uplink(&self.runtime, "up", uplink.as_deref()) {
                    // Stage 3 CellUplinkArbitrator owns en1 + oneios0 directly: never spawn `net_follow`.
                    self.net_up.store(true, Release);
                    self.last_uplink = uplink.clone();
                    true
                } else {
                    false
                }
            } else {
                true
            };
            if nat_ok && self.en1.set_link_up(true) {
                logi!("cell: en1 carrier UP (uplink {})", uplink.as_deref().unwrap_or("?"));
            }
            if self.cell_pdp {
                self.pdp_seq = self.pdp_seq.wrapping_add(1);
                let _ = self.cell_status.update_pdp_config(build_cell_pdp_config_wire(
                    self.pdp_seq,
                    nat_ok,
                    active_mtu,
                    &active_dns,
                ));
            }
        } else {
            if self.en1.set_link_up(false) {
                logi!(
                    "cell: en1 carrier DOWN ({})",
                    if !self.user_data_enabled {
                        "user cellular data disabled"
                    } else if self.wifi_joined && !(self.cell_prefer || self.cell_pdp) {
                        "en0 Wi-Fi associated"
                    } else {
                        "no cellular uplink"
                    }
                );
            }
            if self.cell_pdp {
                self.pdp_seq = self.pdp_seq.wrapping_add(1);
                let _ = self.cell_status.update_pdp_config(build_cell_pdp_config_wire(
                    self.pdp_seq,
                    false,
                    active_mtu,
                    &active_dns,
                ));
            }
            if !self.user_data_enabled && self.net_up.swap(false, AcqRel) {
                net_script(&self.runtime, "down");
                self.last_uplink = None;
            }
        }
    }
}

impl CellUplinkArbitrator {
    fn start(mut ctx: ArbitratorCtx) -> Option<Self> {
        let (tx, rx) = mpsc::channel::<CellArbMsg>();
        let thread = std::thread::Builder::new()
            .name("cell-en1-arb".into())
            .spawn(move || {
                ctx.step();
                while let Ok(first) = rx.recv() {
                    let mut stop = matches!(first, CellArbMsg::Stop);
                    match first {
                        CellArbMsg::WifiJoined(up) => ctx.wifi_joined = up,
                        CellArbMsg::UserDataEnabled(en) => {
                            ctx.user_data_enabled = en;
                            if en {
                                ctx.last_setup_attempt = None;
                                ctx.last_skip_reason = None;
                            }
                        }
                        CellArbMsg::RadioChanged | CellArbMsg::Stop => {}
                    }
                    while let Ok(next) = rx.try_recv() {
                        match next {
                            CellArbMsg::WifiJoined(up) => ctx.wifi_joined = up,
                            CellArbMsg::UserDataEnabled(en) => {
                                ctx.user_data_enabled = en;
                                if en {
                                    ctx.last_setup_attempt = None;
                                    ctx.last_skip_reason = None;
                                }
                            }
                            CellArbMsg::RadioChanged => {}
                            CellArbMsg::Stop => stop = true,
                        }
                    }
                    if stop {
                        break;
                    }
                    ctx.step();
                }
            })
            .ok()?;
        Some(Self { tx, thread: Some(thread) })
    }

    fn shutdown(mut self) {
        let _ = self.tx.send(CellArbMsg::Stop);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct CellLinkGuard {
    ifname: String,
    v4_cidr: Option<String>,
    v6_cidr: Option<String>,
    v6_rule_installed: bool,
    table: u32,
    global_uplink_rule: bool,
}

impl CellLinkGuard {
    fn teardown(&self) {
        let tbl = self.table.to_string();
        if let Some(cidr) = &self.v4_cidr {
            let _ = run_ip(&rule_oif_uid0_args("-4", "del", &self.ifname, &tbl));
            if self.global_uplink_rule {
                let _ = run_ip(&rule_uid0_uplink_args("-4", "del", &tbl));
            }
            let _ = run_ip(&["-4", "route", "del", "default", "dev", &self.ifname, "table", &tbl]);
            let _ = run_ip(&["-4", "addr", "del", cidr, "dev", &self.ifname]);
        }
        if self.v6_rule_installed || self.v6_cidr.is_some() {
            let _ = run_ip(&rule_oif_uid0_args("-6", "del", &self.ifname, &tbl));
            if self.global_uplink_rule {
                let _ = run_ip(&rule_uid0_uplink_args("-6", "del", &tbl));
            }
            let _ = run_ip(&["-6", "route", "del", "default", "dev", &self.ifname, "table", &tbl]);
        }
        if let Some(cidr6) = &self.v6_cidr {
            let _ = run_ip(&["-6", "addr", "del", cidr6, "dev", &self.ifname]);
        }
    }
}

/// The brightness bridge, for the input thread's power key.
static BRIGHT: OnceLock<Arc<Bright>> = OnceLock::new();

/// A power-key press from the evdev reader: the touch IC woken (iOS turns its display on or off next).
fn power_key_pressed() {
    if let Some(b) = BRIGHT.get() {
        b.key();
    }
}

/// bluetooth=sim: the guest's /bluetooth node as with the phone's controller (H4, transport 1), with a made-up address
/// that the stand-in controller reports too.
fn bt_sim_on(m: &mut Machine) {
    m.bt_transport = 1;
    m.bt_speed = 3_000_000;
    m.bt_mac = m.mac(Mac::Bluetooth);
    hci_sim::set_address(m.bt_mac);
    logi!("bluetooth: on: a stand-in controller (bluetooth=sim), address {}; no radio, no HAL", mac_text(&m.bt_mac));
}

fn mac_text(a: &[u8; 6]) -> String {
    a.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// sh <runtime>/bin/oneios-net.sh VERB: the tap's address, forwarding and NAT (up), undone (down).
fn net_script(runtime: &str, verb: &str) -> bool {
    net_script_with_uplink(runtime, verb, None)
}

fn net_script_with_uplink(runtime: &str, verb: &str, uplink_override: Option<&str>) -> bool {
    if runtime.is_empty() {
        return false;
    }
    let script = format!("{runtime}/bin/oneios-net.sh");
    let mut cmd = std::process::Command::new("sh");
    cmd.arg(&script).arg(verb);
    if let Some(up) = uplink_override.filter(|s| !s.is_empty()) {
        if std::env::var_os("ONEIOS_NET_UPLINK").is_none() {
            cmd.env("ONEIOS_NET_UPLINK", up);
        }
    }
    let output = cmd.output();
    let code = output.as_ref().map_or(-1, |o| o.status.into_raw_status_code());
    if verb == "down" {
        onebridges::net::set_dns_gateway(None);
        onebridges::net::set_dns_uplink(None);
        onebridges::net::set_dns_servers(&[]);
        onebridges::net::set_tap_mtu(1500);
    }
    if let Ok(o) = output.as_ref() {
        // Its lines into this log as before, plus gateway/uplink/MTU state for DnsRelay and DHCP Option 26.
        for line in String::from_utf8_lossy(&o.stdout).lines().chain(String::from_utf8_lossy(&o.stderr).lines()) {
            logi!("{line}");
            apply_net_script_line(line);
        }
    }
    if code != 0 {
        loge!("network: `oneios-net.sh {}` ended with status {}: the guest has no route out", verb, code);
    }
    code == 0
}

fn apply_net_script_line(line: &str) {
    if let Some(gateway) = line.strip_prefix("oneios-net: gateway: ") {
        onebridges::net::set_dns_gateway(net_gateway(gateway));
    } else if let Some(uplink) = line.strip_prefix("oneios-net: uplink: ") {
        onebridges::net::set_dns_uplink(Some(uplink));
    } else if let Some(mtu_str) = line.strip_prefix("oneios-net: mtu: ") {
        if let Ok(mtu) = mtu_str.trim().parse::<u16>() {
            onebridges::net::set_tap_mtu(mtu);
        }
    }
}

/// The phone's interfaces with an IPv4 address, as `ip -4 -o addr show` gives them (`N: NAME    inet A/P ...`).
fn host_ipv4() -> Vec<(String, String)> {
    let Ok(out) = std::process::Command::new("ip").args(["-4", "-o", "addr", "show"]).output() else {
        return Vec::new();
    };
    parse_ipv4(&String::from_utf8_lossy(&out.stdout))
}

fn parse_ipv4(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let name = w.nth(1)?.trim_end_matches(':');
            (w.next()? == "inet").then(|| (name.to_owned(), w.next().unwrap_or("").to_owned()))
        })
        .filter(|(n, _)| n != "lo")
        .collect()
}

/// First cellular IPv4 interface (`rmnet*`/`ccmni*`, then `v4-rmnet*`/`v4-ccmni*`), even if `wlan*` is also up.
fn mobile_uplink_from_ipv4(ipv4: &[(String, String)]) -> Option<String> {
    let mobile =
        |prefixes: &[&str]| ipv4.iter().map(|(n, _)| n).find(|n| prefixes.iter().any(|p| n.starts_with(p))).cloned();
    mobile(&["rmnet", "ccmni"]).or_else(|| mobile(&["v4-rmnet", "v4-ccmni"]))
}

/// The mobile data interface to use instead of the Wi-Fi chip: None while wlan0 has an address (One UI was on Wi-Fi at
/// the switch, which iOS then joins itself). The modem's own (rmnet*, ccmni*) before 464XLAT's IPv4 side (v4-*).
fn mobile_instead_of_wifi(ipv4: &[(String, String)]) -> Option<String> {
    if ipv4.iter().any(|(n, _)| n.starts_with("wlan")) {
        return None;
    }
    mobile_uplink_from_ipv4(ipv4)
}

/// Builds the lasting `cell:` startup line for `wifi=cell` from `getprop`, `ip -4 route get 1.1.1.1`, and
/// `ip -6 route get 2606:4700:4700::1111` (all work when zygote/system_server is stopped in a session).
#[cfg(test)]
fn cell_startup_line(getprop: &str, route_v4: &str, route_v6: &str) -> String {
    onecell::Snapshot::parse_session_with_v6(getprop, route_v4, route_v6).summary()
}

/// Logs the phone's cellular / uplink summary at `wifi=cell` startup (never invokes `dumpsys`, since zygote
/// is stopped in a session) and returns the parsed snapshot plus raw `getprop` text for slot/APN resolution.
fn log_cell_startup() -> (onecell::Snapshot, String) {
    let getprop = std::process::Command::new("getprop")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let route_v4 = std::process::Command::new("ip")
        .args(["-4", "route", "get", "1.1.1.1"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let route_v6 = std::process::Command::new("ip")
        .args(["-6", "route", "get", "2606:4700:4700::1111"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let snap = onecell::Snapshot::parse_session_with_v6(&getprop, &route_v4, &route_v6);
    logi!("{}", snap.summary());
    (snap, getprop)
}

/// Maps a `gsm.network.type` string to `OB_CELL_RAT_*`.
fn cell_rat_from_prop(raw: &str) -> u8 {
    use onebridges::proto::*;
    let upper = raw.trim().to_ascii_uppercase();
    match upper.as_str() {
        "NR" | "NR_SA" | "NR_NSA" | "5G" | "5G NR" => OB_CELL_RAT_5G_NR,
        "LTE_CA" | "LTE-CA" | "LTE+" => OB_CELL_RAT_LTE_CA,
        "LTE" => OB_CELL_RAT_LTE,
        "IWLAN" => OB_CELL_RAT_IWLAN,
        "EDGE" => OB_CELL_RAT_EDGE,
        "GSM" | "GPRS" => OB_CELL_RAT_GSM,
        "UMTS" | "HSDPA" | "HSUPA" | "HSPA" | "HSPA+" | "HSPAP" | "TD-SCDMA" | "3G" => OB_CELL_RAT_3G,
        _ => OB_CELL_RAT_NONE,
    }
}

/// Maps an `IRadioNetwork` [`onecell::iradio::RadioTech`] to `OB_CELL_RAT_*`.
fn cell_rat_from_radio(tech: onecell::iradio::RadioTech) -> u8 {
    use onebridges::proto::*;
    use onecell::iradio::RadioTech;
    match tech {
        RadioTech::Gsm | RadioTech::Gprs => OB_CELL_RAT_GSM,
        RadioTech::Edge => OB_CELL_RAT_EDGE,
        RadioTech::Umts
        | RadioTech::Hsdpa
        | RadioTech::Hsupa
        | RadioTech::Hspa
        | RadioTech::Hspap
        | RadioTech::TdScdma => OB_CELL_RAT_3G,
        RadioTech::Lte => OB_CELL_RAT_LTE,
        RadioTech::LteCa => OB_CELL_RAT_LTE_CA,
        RadioTech::Nr => OB_CELL_RAT_5G_NR,
        RadioTech::Iwlan => OB_CELL_RAT_IWLAN,
        RadioTech::Unknown | RadioTech::Other(_) => OB_CELL_RAT_NONE,
    }
}

/// Builds a strictly sanitized, zero-PII 52-byte [`onebridges::proto::ObCellState`] from a `wifi=cell` startup
/// [`onecell::Snapshot`].
fn cell_state_from_snapshot(snap: &onecell::Snapshot) -> onebridges::proto::ObCellState {
    use onebridges::proto::*;
    use onecell::props::SimState;

    let slot_count = snap.slot_count().min(2) as u8;
    let slot_idx = snap.data_slot();
    let active_slot = slot_idx.map_or(0, |i| (i + 1).min(2) as u8);
    let mut flags = 0u32;
    if snap.props.multisim.as_deref().is_some_and(|m| m.eq_ignore_ascii_case("dsds") || m.eq_ignore_ascii_case("dsda"))
        || slot_count >= 2
    {
        flags |= OB_CELL_FLAG_DUAL_SIM;
    }
    let sim_state = match slot_idx.and_then(|i| snap.props.sim.get(i)) {
        Some(SimState::Ready) => {
            flags |= OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_SIM_READY;
            OB_CELL_SIM_READY
        }
        Some(SimState::Locked(reason)) => {
            flags |= OB_CELL_FLAG_SIM_PRESENT;
            if reason.contains("PUK") {
                OB_CELL_SIM_PUK_LOCKED
            } else {
                OB_CELL_SIM_PIN_LOCKED
            }
        }
        Some(SimState::NotReady) => OB_CELL_SIM_NOT_READY,
        Some(SimState::Error(_)) | Some(SimState::Other(_)) => {
            flags |= OB_CELL_FLAG_SIM_PRESENT;
            OB_CELL_SIM_ERROR
        }
        Some(SimState::Absent) | None => OB_CELL_SIM_ABSENT,
    };
    if let Some(i) = slot_idx {
        if snap.subs.active.iter().any(|a| a.slot == i as i32 && a.embedded) {
            flags |= OB_CELL_FLAG_ESIM;
        }
    }
    let data_connected = matches!(snap.cell_uplink(), onecell::CellUplink::MobileData { .. });
    if data_connected {
        flags |= OB_CELL_FLAG_DATA_CONNECTED;
    }
    if snap.uplink.as_ref().is_some_and(|u| u.xlat464) {
        flags |= OB_CELL_FLAG_XLAT464;
    }
    let radio_on = !snap.props.airplane
        && snap.registry.radio_power != Some(0)
        && (data_connected || sim_state != OB_CELL_SIM_ABSENT);
    if radio_on {
        flags |= OB_CELL_FLAG_RADIO_ON;
    }
    flags |= OB_CELL_FLAG_DATA_ENABLED;
    let rat =
        slot_idx.and_then(|i| snap.props.network_type.get(i)).map_or(OB_CELL_RAT_NONE, |raw| cell_rat_from_prop(raw));
    let reg_state = if snap.props.airplane {
        OB_CELL_REG_NOT_REG
    } else if data_connected || (sim_state == OB_CELL_SIM_READY && rat != OB_CELL_RAT_NONE) {
        OB_CELL_REG_HOME
    } else {
        OB_CELL_REG_NOT_REG
    };
    let operator_name = slot_idx
        .and_then(|i| snap.props.operator_alpha.get(i))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(bridge_dev::encode_cell_operator)
        .unwrap_or([0u8; OB_CELL_OPERATOR_MAX]);
    let baseband_version =
        snap.props.baseband.as_deref().map(bridge_dev::encode_cell_baseband).unwrap_or([0u8; OB_CELL_BASEBAND_MAX]);

    let mut st = ObCellState {
        version: OB_CELL_PROTO_VERSION,
        flags,
        active_slot,
        slot_count,
        sim_state,
        reg_state,
        rat,
        bars: 0,
        signal_dbm: OB_CELL_SIGNAL_UNKNOWN,
        seq: 0,
        operator_name,
        baseband_version,
    };
    bridge_dev::sanitize_cell_state(&mut st);
    st
}

/// Merges live, privacy-safe [`onecell::client::RadioSlotState`] telemetry onto a baseline [`ObCellState`].
/// Strictly zero PII: never includes ICCID, IMSI, EID, IMEI, phone numbers, or cell tower IDs.
fn cell_state_merge_radio(
    base: &onebridges::proto::ObCellState,
    radio: &onecell::client::RadioSlotState,
) -> onebridges::proto::ObCellState {
    use onebridges::proto::*;
    use onecell::iradio::{AppState, CardState, RadioState, RegState};

    let mut st = *base;
    if let Some(slot) = radio.slot {
        st.active_slot = slot.number();
        st.slot_count = st.slot_count.max(slot.number());
    }
    match radio.radio_state {
        RadioState::On => st.flags |= OB_CELL_FLAG_RADIO_ON,
        RadioState::Off => st.flags &= !OB_CELL_FLAG_RADIO_ON,
        RadioState::Unavailable | RadioState::Unknown(_) => {
            let has_present_sim = radio.card.as_ref().is_some_and(|c| c.card_state == CardState::Present);
            let has_reg_data = radio.data_reg.as_ref().is_some_and(|r| r.reg_state.is_registered());
            if has_present_sim || has_reg_data {
                st.flags |= OB_CELL_FLAG_RADIO_ON;
            }
        }
    }
    if let Some(card) = &radio.card {
        st.flags &= !(OB_CELL_FLAG_SIM_PRESENT | OB_CELL_FLAG_SIM_READY | OB_CELL_FLAG_ESIM);
        if card.has_eid {
            st.flags |= OB_CELL_FLAG_ESIM;
        }
        st.sim_state = match card.card_state {
            CardState::Absent => OB_CELL_SIM_ABSENT,
            CardState::Error | CardState::Restricted => {
                st.flags |= OB_CELL_FLAG_SIM_PRESENT;
                OB_CELL_SIM_ERROR
            }
            CardState::Present => {
                st.flags |= OB_CELL_FLAG_SIM_PRESENT;
                match card.primary_app().map(|a| a.app_state) {
                    Some(AppState::Ready) => {
                        st.flags |= OB_CELL_FLAG_SIM_READY;
                        OB_CELL_SIM_READY
                    }
                    Some(AppState::Pin) => OB_CELL_SIM_PIN_LOCKED,
                    Some(AppState::Puk) => OB_CELL_SIM_PUK_LOCKED,
                    Some(AppState::Detected | AppState::SubscriptionPerso | AppState::Unknown) | None => {
                        OB_CELL_SIM_NOT_READY
                    }
                }
            }
            CardState::Unknown(_) => OB_CELL_SIM_NOT_READY,
        };
    }
    if let Some(reg) = &radio.data_reg {
        st.flags &= !OB_CELL_FLAG_ROAMING;
        st.reg_state = match reg.reg_state {
            RegState::RegHome => OB_CELL_REG_HOME,
            RegState::NotRegSearching => OB_CELL_REG_SEARCHING,
            RegState::RegDenied => OB_CELL_REG_DENIED,
            RegState::RegRoaming => {
                st.flags |= OB_CELL_FLAG_ROAMING;
                OB_CELL_REG_ROAMING
            }
            RegState::EmergencyOnly => OB_CELL_REG_EMERGENCY,
            RegState::NotRegNotSearching | RegState::Unknown => OB_CELL_REG_NOT_REG,
        };
        let rat = cell_rat_from_radio(reg.rat);
        if rat != OB_CELL_RAT_NONE || !reg.reg_state.is_registered() {
            st.rat = rat;
        }
    }
    if let Some(sig) = &radio.signal {
        st.bars = sig.bars();
        st.signal_dbm = sig
            .best_dbm()
            .and_then(|v| i16::try_from(v).ok())
            .filter(|v| (-156..=-30).contains(v))
            .unwrap_or(OB_CELL_SIGNAL_UNKNOWN);
    }
    if let Some(op) = &radio.operator {
        let label = if !op.short_name.is_empty() {
            Some(op.short_name.as_str())
        } else if !op.long_name.is_empty() {
            Some(op.long_name.as_str())
        } else {
            None
        };
        if let Some(name) = label {
            st.operator_name = bridge_dev::encode_cell_operator(name);
        }
    }
    if let Some(bb) = radio.baseband_version.as_deref() {
        let encoded = bridge_dev::encode_cell_baseband(bb);
        if encoded[0] != 0 {
            st.baseband_version = encoded;
        }
    }
    if !radio.data_calls.is_empty() {
        if radio.data_calls.iter().any(|d| d.active.is_up()) {
            st.flags |= OB_CELL_FLAG_DATA_CONNECTED;
            if radio
                .data_calls
                .iter()
                .any(|d| d.active.is_up() && d.ipv4_addr_cidr().is_none() && !d.addresses.is_empty())
            {
                st.flags |= OB_CELL_FLAG_XLAT464;
            }
        } else {
            st.flags &= !OB_CELL_FLAG_DATA_CONNECTED;
        }
    }
    bridge_dev::sanitize_cell_state(&mut st);
    st
}

/// Whether this host matches Galaxy S25 Ultra (SM-S938, SM8750), leaving S24 Ultra defaults unchanged.
fn is_s25_ultra(config: &Config) -> bool {
    config.host.as_ref().is_some_and(|h| h.0.name == "galaxy-s25-ultra")
}

/// A `key=0|1` of xnuhost.conf when given, else the environment variable NAME (`1`/`0`), else `default`.
fn env_or_conf_default(conf: Option<bool>, name: &str, default: bool) -> bool {
    if let Some(v) = conf {
        return v;
    }
    match std::env::var(name).ok().as_deref() {
        Some("1") => true,
        Some("0") => false,
        _ => default,
    }
}

/// A `key=0|1` of xnuhost.conf when given, else the environment variable NAME (`1`: on), else off.
#[cfg_attr(not(test), allow(dead_code))]
fn env_or_conf(conf: Option<bool>, name: &str) -> bool {
    env_or_conf_default(conf, name, false)
}

fn valid_net_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 16
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn cell_table_number(ifname: &str) -> Option<u32> {
    let base = ifname.strip_prefix("v4-").unwrap_or(ifname);
    if !valid_net_ifname(base) {
        return None;
    }
    if let Ok(rt) = std::fs::read_to_string("/data/misc/net/rt_tables") {
        for line in rt.lines() {
            let mut w = line.split_whitespace();
            if let (Some(num), Some(name)) = (w.next(), w.next()) {
                if name == base || name == ifname {
                    if let Ok(parsed) = num.parse::<u32>() {
                        return Some(parsed);
                    }
                }
            }
        }
    }
    let idx = std::fs::read_to_string(format!("/sys/class/net/{base}/ifindex")).ok()?.trim().parse::<u32>().ok()?;
    Some(1000 + idx)
}

fn run_ip(args: &[&str]) -> bool {
    std::process::Command::new("ip").args(args).output().is_ok_and(|o| o.status.success())
}

fn host_ipv6() -> Vec<(String, String)> {
    let Ok(out) = std::process::Command::new("ip").args(["-6", "-o", "addr", "show", "scope", "global"]).output()
    else {
        return Vec::new();
    };
    out.stdout
        .split(|&b| b == b'\n')
        .filter_map(|line| {
            let text = std::str::from_utf8(line).ok()?;
            let mut w = text.split_whitespace();
            let name = w.nth(1)?.trim_end_matches(':');
            (w.next()? == "inet6").then(|| (name.to_owned(), w.next().unwrap_or("").to_owned()))
        })
        .filter(|(n, _)| n != "lo")
        .collect()
}

fn rule_oif_uid0_args<'a>(family: &'a str, verb: &'a str, ifname: &'a str, tbl: &'a str) -> [&'a str; 15] {
    [
        family, "rule", verb, "from", "all", "iif", "lo", "oif", ifname, "uidrange", "0-0", "lookup", tbl, "priority",
        "11000",
    ]
}

fn rule_uid0_uplink_args<'a>(family: &'a str, verb: &'a str, tbl: &'a str) -> [&'a str; 13] {
    [family, "rule", verb, "from", "all", "iif", "lo", "uidrange", "0-0", "lookup", tbl, "priority", "11050"]
}

fn select_internet_data_call_with<'a>(
    calls: &'a [onecell::iradio::SetupDataCallResult],
    exclude_cid: Option<i32>,
    owns_cid: impl Fn(i32) -> bool,
) -> Option<&'a onecell::iradio::SetupDataCallResult> {
    calls
        .iter()
        .filter(|d| Some(d.cid) != exclude_cid)
        .filter(|d| d.active.is_up() && valid_net_ifname(&d.ifname) && d.has_any_ip())
        .filter(|d| owns_cid(d.cid) || d.pcscf.is_empty() || d.ipv4_addr_cidr().is_some())
        .max_by_key(|d| (owns_cid(d.cid), d.ipv4_addr_cidr().is_some(), d.pcscf.is_empty()))
}

fn select_internet_data_call<'a>(
    client: &onecell::client::RadioClient,
    calls: &'a [onecell::iradio::SetupDataCallResult],
    exclude_cid: Option<i32>,
) -> Option<&'a onecell::iradio::SetupDataCallResult> {
    select_internet_data_call_with(calls, exclude_cid, |cid| client.owns_cid(cid))
}

fn configure_rp_filter_zero(ifname: &str) {
    let rp_path = format!("/proc/sys/net/ipv4/conf/{ifname}/rp_filter");
    if let Err(e) = std::fs::write(&rp_path, b"0\n") {
        logi!("cell: note: failed writing 0 to {rp_path}: {e}");
    }
}

fn run_iptables(args: &[&str]) -> bool {
    std::process::Command::new("iptables").args(args).output().is_ok_and(|o| o.status.success())
}

fn disable_uplink_offloads(ifname: &str) {
    const OFFLOADS: [&str; 6] = ["gro", "rx-gro-hw", "rx-lro", "gso", "tso", "tx-udp-segmentation"];
    let ethtool = if Path::new("/system/bin/ethtool").exists() { "/system/bin/ethtool" } else { "ethtool" };
    let mut cleared: Vec<&'static str> = Vec::new();
    for &feat in &OFFLOADS {
        if std::process::Command::new(ethtool)
            .args(["-K", ifname, feat, "off"])
            .output()
            .is_ok_and(|o| o.status.success())
        {
            cleared.push(feat);
        }
    }
    if !cleared.is_empty() {
        logi!("cell: disabled offloads on {ifname}: {}", cleared.join(", "));
    }
}

fn tune_tap_and_inbound_tcpmss(up_if: &str, tap_name: &str) {
    if Path::new(&format!("/sys/class/net/{tap_name}")).exists() {
        let _ = run_ip(&["link", "set", "dev", tap_name, "txqueuelen", "1000"]);
    }
    let _ = run_iptables(&["-w", "-t", "mangle", "-N", "oneios_fwd"]);
    if !run_iptables(&["-w", "-t", "mangle", "-C", "FORWARD", "-j", "oneios_fwd"]) {
        let _ = run_iptables(&["-w", "-t", "mangle", "-I", "FORWARD", "1", "-j", "oneios_fwd"]);
    }
    let check_in = [
        "-w",
        "-t",
        "mangle",
        "-C",
        "oneios_fwd",
        "-i",
        up_if,
        "-o",
        tap_name,
        "-p",
        "tcp",
        "--tcp-flags",
        "SYN,RST",
        "SYN",
        "-j",
        "TCPMSS",
        "--clamp-mss-to-pmtu",
    ];
    if !run_iptables(&check_in) {
        let mut add_in = check_in;
        add_in[3] = "-A";
        let _ = run_iptables(&add_in);
    }
}

fn should_configure_v6_uplink(
    should_add_addr: bool,
    _install_global_uplink: bool,
    have_v6_on_host: bool,
    has_cidr6: bool,
) -> bool {
    should_add_addr || have_v6_on_host || has_cidr6
}

fn ensure_data_call_link_with_flags(
    dc: &onecell::iradio::SetupDataCallResult,
    ipv4: &[(String, String)],
    ipv6: &[(String, String)],
    install_global_uplink: bool,
) -> Option<CellLinkGuard> {
    if !dc.active.is_up() || !valid_net_ifname(&dc.ifname) {
        return None;
    }
    let table = cell_table_number(&dc.ifname)?;
    let tbl_str = table.to_string();
    let clat_name = format!("v4-{}", dc.ifname);
    if install_global_uplink {
        disable_uplink_offloads(&dc.ifname);
        tune_tap_and_inbound_tcpmss(&dc.ifname, "oneios0");
        if Path::new(&format!("/sys/class/net/{clat_name}")).exists() {
            disable_uplink_offloads(&clat_name);
            tune_tap_and_inbound_tcpmss(&clat_name, "oneios0");
        }
    }
    let mut v4_cidr: Option<String> = None;
    let mut v6_cidr: Option<String> = None;
    let mut v6_rule_installed = false;

    let mtu = dc.effective_mtu_v4().or_else(|| dc.effective_mtu_v6());
    let have_v4_on_host = ipv4.iter().any(|(n, _)| n == &dc.ifname || n == &clat_name);
    if !have_v4_on_host {
        if let Some(cidr) = dc.ipv4_addr_cidr() {
            if let Some(m) = mtu {
                let mtu_str = m.to_string();
                let _ = run_ip(&["link", "set", "dev", &dc.ifname, "mtu", &mtu_str, "up"]);
            } else {
                let _ = run_ip(&["link", "set", "dev", &dc.ifname, "up"]);
            }
            configure_rp_filter_zero(&dc.ifname);
            if run_ip(&["-4", "addr", "replace", &cidr, "dev", &dc.ifname]) {
                let route_ok = if let Some(gw) = dc.ipv4_gateway() {
                    let gw_str = gw.to_string();
                    run_ip(&[
                        "-4", "route", "replace", "default", "via", &gw_str, "dev", &dc.ifname, "onlink", "table",
                        &tbl_str,
                    ]) || run_ip(&["-4", "route", "replace", "default", "dev", &dc.ifname, "table", &tbl_str])
                } else {
                    run_ip(&["-4", "route", "replace", "default", "dev", &dc.ifname, "table", &tbl_str])
                };
                if !route_ok {
                    logi!("cell: warning: failed setting default IPv4 route on {} (table {tbl_str})", dc.ifname);
                }
                let _ = run_ip(&rule_oif_uid0_args("-4", "del", &dc.ifname, &tbl_str));
                let _ = run_ip(&rule_oif_uid0_args("-4", "add", &dc.ifname, &tbl_str));
                if install_global_uplink {
                    let _ = run_ip(&rule_uid0_uplink_args("-4", "del", &tbl_str));
                    let _ = run_ip(&rule_uid0_uplink_args("-4", "add", &tbl_str));
                }
                logi!(
                    "cell: configured {} IPv4 (table {}{}) from IRadioData",
                    dc.ifname,
                    table,
                    mtu.map_or(String::new(), |m| format!(", mtu {m}"))
                );
                v4_cidr = Some(cidr);
            }
        }
    }

    let have_v6_on_host = ipv6.iter().any(|(n, _)| n == &dc.ifname);
    let cidr6_opt = dc.ipv6_addr_cidr();
    let should_add_addr = !have_v6_on_host && cidr6_opt.is_some();
    if should_configure_v6_uplink(should_add_addr, install_global_uplink, have_v6_on_host, cidr6_opt.is_some()) {
        if v4_cidr.is_none() && should_add_addr {
            if let Some(m) = mtu {
                let mtu_str = m.to_string();
                let _ = run_ip(&["link", "set", "dev", &dc.ifname, "mtu", &mtu_str, "up"]);
            } else {
                let _ = run_ip(&["link", "set", "dev", &dc.ifname, "up"]);
            }
        }
        let addr_ok = match &cidr6_opt {
            Some(cidr6) if should_add_addr => run_ip(&["-6", "addr", "replace", cidr6, "dev", &dc.ifname]),
            _ => true,
        };
        if addr_ok {
            let route_ok = if let Some(gw6) = dc.ipv6_gateway() {
                let gw_str = gw6.to_string();
                run_ip(&[
                    "-6", "route", "replace", "default", "via", &gw_str, "dev", &dc.ifname, "onlink", "table", &tbl_str,
                ]) || run_ip(&["-6", "route", "replace", "default", "dev", &dc.ifname, "table", &tbl_str])
            } else {
                run_ip(&["-6", "route", "replace", "default", "dev", &dc.ifname, "table", &tbl_str])
            };
            if !route_ok {
                logi!("cell: warning: failed setting default IPv6 route on {} (table {tbl_str})", dc.ifname);
            }
            let _ = run_ip(&rule_oif_uid0_args("-6", "del", &dc.ifname, &tbl_str));
            let _ = run_ip(&rule_oif_uid0_args("-6", "add", &dc.ifname, &tbl_str));
            if install_global_uplink {
                let _ = run_ip(&rule_uid0_uplink_args("-6", "del", &tbl_str));
                let _ = run_ip(&rule_uid0_uplink_args("-6", "add", &tbl_str));
            }
            logi!(
                "cell: configured {} IPv6{} (table {}{}) from IRadioData{}",
                dc.ifname,
                if install_global_uplink { "" } else { " IMS" },
                table,
                mtu.map_or(String::new(), |m| format!(", mtu {m}")),
                if should_add_addr { "" } else { " (SLAAC)" }
            );
            v6_rule_installed = true;
            if should_add_addr {
                v6_cidr = cidr6_opt;
            }
        }
    }

    (v4_cidr.is_some() || v6_cidr.is_some() || v6_rule_installed).then_some(CellLinkGuard {
        ifname: dc.ifname.clone(),
        v4_cidr,
        v6_cidr,
        v6_rule_installed,
        table,
        global_uplink_rule: install_global_uplink,
    })
}

fn ensure_data_call_link_with_v6(
    dc: &onecell::iradio::SetupDataCallResult,
    ipv4: &[(String, String)],
    ipv6: &[(String, String)],
) -> Option<CellLinkGuard> {
    ensure_data_call_link_with_flags(dc, ipv4, ipv6, true)
}

fn ensure_ims_data_call_link(
    dc: &onecell::iradio::SetupDataCallResult,
    ipv4: &[(String, String)],
    ipv6: &[(String, String)],
) -> Option<CellLinkGuard> {
    ensure_data_call_link_with_flags(dc, ipv4, ipv6, false)
}

fn ims_pcscf_cache_path(image: &str, data: &str) -> PathBuf {
    if let Some(conf) = cfg::separate_config_path(image, data) {
        if let Some(dir) = Path::new(&conf).parent() {
            return dir.join("ims_pcscf.cache");
        }
    }
    PathBuf::from("/data/config/ims_pcscf.cache")
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn install_gnss_backend(bridge: &Arc<bridge_dev::GnssBridge>) {
    use onebridges::proto::{
        ObGnssFix, OB_GNSS_FIX_HAS_ALTITUDE, OB_GNSS_FIX_HAS_BEARING, OB_GNSS_FIX_HAS_BEARING_ACC,
        OB_GNSS_FIX_HAS_ELAPSED_NS, OB_GNSS_FIX_HAS_H_ACC, OB_GNSS_FIX_HAS_LAT_LON, OB_GNSS_FIX_HAS_SPEED,
        OB_GNSS_FIX_HAS_SPEED_ACC, OB_GNSS_FIX_HAS_V_ACC, OB_GNSS_STATE_HAL_DEAD, OB_GNSS_STATE_RUNNING,
    };
    use onegnss::ignss::{
        BinderGnssTransport, GnssEvent, GnssEventListener, GnssLocation, GnssSession, PositionModeOptions,
        ELAPSED_HAS_TIMESTAMP_NS, HAS_ALTITUDE, HAS_BEARING, HAS_BEARING_ACCURACY, HAS_HORIZONTAL_ACCURACY,
        HAS_LAT_LONG, HAS_SPEED, HAS_SPEED_ACCURACY, HAS_VERTICAL_ACCURACY, POS_MODE_MS_ASSISTED, POS_MODE_MS_BASED,
        POS_MODE_STANDALONE, RECURRENCE_PERIODIC,
    };

    fn map_mode(mode: u32) -> i32 {
        match mode {
            0 => POS_MODE_STANDALONE,
            2 => POS_MODE_MS_ASSISTED,
            _ => POS_MODE_MS_BASED,
        }
    }

    fn loc_to_fix(loc: GnssLocation, sv_counts: u32) -> ObGnssFix {
        let mut flags = 0u32;
        if (loc.flags & HAS_LAT_LONG) != 0 {
            flags |= OB_GNSS_FIX_HAS_LAT_LON;
        }
        if (loc.flags & HAS_ALTITUDE) != 0 {
            flags |= OB_GNSS_FIX_HAS_ALTITUDE;
        }
        if (loc.flags & HAS_SPEED) != 0 {
            flags |= OB_GNSS_FIX_HAS_SPEED;
        }
        if (loc.flags & HAS_BEARING) != 0 {
            flags |= OB_GNSS_FIX_HAS_BEARING;
        }
        if (loc.flags & HAS_HORIZONTAL_ACCURACY) != 0 {
            flags |= OB_GNSS_FIX_HAS_H_ACC;
        }
        if (loc.flags & HAS_VERTICAL_ACCURACY) != 0 {
            flags |= OB_GNSS_FIX_HAS_V_ACC;
        }
        if (loc.flags & HAS_SPEED_ACCURACY) != 0 {
            flags |= OB_GNSS_FIX_HAS_SPEED_ACC;
        }
        if (loc.flags & HAS_BEARING_ACCURACY) != 0 {
            flags |= OB_GNSS_FIX_HAS_BEARING_ACC;
        }
        if (loc.elapsed_realtime.flags & ELAPSED_HAS_TIMESTAMP_NS) != 0 {
            flags |= OB_GNSS_FIX_HAS_ELAPSED_NS;
        }
        ObGnssFix {
            version: OB_GNSS_PROTO_VERSION,
            seq: 0,
            flags,
            sv_used: (sv_counts >> 16) as u16,
            sv_total: sv_counts as u16,
            timestamp_ms: loc.timestamp_ms,
            elapsed_ns: loc.elapsed_realtime.timestamp_ns,
            lat_deg: loc.latitude_deg,
            lon_deg: loc.longitude_deg,
            alt_m: loc.altitude_m,
            speed_mps: loc.speed_mps as f32,
            bearing_deg: loc.bearing_deg as f32,
            h_acc_m: loc.h_accuracy_m as f32,
            v_acc_m: loc.v_accuracy_m as f32,
            speed_acc_mps: loc.speed_accuracy_mps as f32,
            bearing_acc_deg: loc.bearing_accuracy_deg as f32,
        }
    }

    let session_slot: Arc<Mutex<Option<GnssSession<BinderGnssTransport>>>> = Arc::new(Mutex::new(None));
    let sv_counts = Arc::new(AtomicU32::new(0));
    let state_slot = Arc::new(Mutex::new(bridge.state().unwrap_or(ObGnssState {
        version: OB_GNSS_PROTO_VERSION,
        flags: OB_GNSS_STATE_AVAILABLE,
        status: 0,
        capabilities: 0,
    })));

    let bridge_cb = Arc::clone(bridge);
    let sv_cb = Arc::clone(&sv_counts);
    let st_cb = Arc::clone(&state_slot);
    let listener: GnssEventListener = Arc::new(move |ev| match ev {
        GnssEvent::Location(loc) => {
            let fix = loc_to_fix(loc, sv_cb.load(Relaxed));
            let _ = bridge_cb.push_fix(fix);
        }
        GnssEvent::SvStatus { used, total } => {
            sv_cb.store((u32::from(used) << 16) | u32::from(total), Relaxed);
        }
        GnssEvent::Capabilities(caps) => {
            let next = {
                let mut st = st_cb.lock().unwrap_or_else(PoisonError::into_inner);
                st.capabilities = caps as u32;
                *st
            };
            let _ = bridge_cb.push_state(next);
        }
        GnssEvent::Status(status) => {
            let next = {
                let mut st = st_cb.lock().unwrap_or_else(PoisonError::into_inner);
                st.status = status;
                *st
            };
            let _ = bridge_cb.push_state(next);
        }
        GnssEvent::BinderDied(_) => {
            let next = {
                let mut st = st_cb.lock().unwrap_or_else(PoisonError::into_inner);
                st.flags = OB_GNSS_STATE_HAL_DEAD;
                *st
            };
            let _ = bridge_cb.push_state(next);
            logi!("gnss: IGnss binder service died");
        }
        GnssEvent::Nmea => {}
    });

    let sess_start = Arc::clone(&session_slot);
    let bridge_start = Arc::clone(bridge);
    let st_start = Arc::clone(&state_slot);
    let start_fn: bridge_dev::GnssStartFn = Arc::new(move |min_interval_ms, mode| {
        let interval = min_interval_ms.clamp(250, i32::MAX as u32) as i32;
        let opts = PositionModeOptions {
            mode: map_mode(mode),
            recurrence: RECURRENCE_PERIODIC,
            min_interval_ms: interval,
            preferred_accuracy_m: 10,
            preferred_time_ms: 0,
            low_power_mode: false,
        };
        let mut guard = sess_start.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = guard.as_mut() {
            if !existing.is_dead() {
                if let Err(rc) = existing.set_position_mode(&opts) {
                    logi!("gnss: set_position_mode failed ({rc})");
                }
                return;
            }
            *guard = None;
        }
        match BinderGnssTransport::open_with_listener(None, Some(Arc::clone(&listener))) {
            Ok(tp) => {
                let mut sess = GnssSession::from_transport(tp);
                let ver = sess.version();
                if let Err(rc) = sess.set_callback() {
                    logi!("gnss: IGnss::setCallback failed ({rc})");
                    return;
                }
                if let Err(rc) = sess.set_position_mode(&opts) {
                    logi!("gnss: IGnss::setPositionMode failed ({rc})");
                }
                if let Err(rc) = sess.start() {
                    logi!("gnss: IGnss::start failed ({rc})");
                    return;
                }
                let next = {
                    let mut st = st_start.lock().unwrap_or_else(PoisonError::into_inner);
                    st.flags = OB_GNSS_STATE_AVAILABLE | OB_GNSS_STATE_RUNNING;
                    *st
                };
                let _ = bridge_start.push_state(next);
                logi!("gnss: IGnss v{ver} started (min_interval_ms={interval})");
                *guard = Some(sess);
            }
            Err(e) => {
                logi!("gnss: IGnss open failed: {e}");
            }
        }
    });

    let sess_stop = Arc::clone(&session_slot);
    let bridge_stop = Arc::clone(bridge);
    let st_stop = Arc::clone(&state_slot);
    let stop_fn: bridge_dev::GnssStopFn = Arc::new(move || {
        let mut taken = sess_stop.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(ref mut sess) = taken {
            let _ = sess.stop();
            let _ = sess.close();
            logi!("gnss: IGnss stopped cleanly");
        }
        drop(taken);
        let next = {
            let mut st = st_stop.lock().unwrap_or_else(PoisonError::into_inner);
            st.flags = OB_GNSS_STATE_AVAILABLE;
            *st
        };
        let _ = bridge_stop.push_state(next);
    });

    bridge.set_handlers(Some(start_fn), Some(stop_fn));
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
fn install_gnss_backend(_bridge: &Arc<bridge_dev::GnssBridge>) {
    logi!("gnss: host binder HAL unavailable on this OS");
}

fn ensure_data_call_link(
    dc: &onecell::iradio::SetupDataCallResult,
    ipv4: &[(String, String)],
) -> Option<CellLinkGuard> {
    let ipv6 = if dc.ipv6_addr_cidr().is_some() { host_ipv6() } else { Vec::new() };
    ensure_data_call_link_with_v6(dc, ipv4, &ipv6)
}

fn build_volatile_sim_operator_numeric(current_raw: &str, slot_idx: usize, sim_prefix: &str) -> Option<String> {
    let prefix = sim_prefix.trim();
    if !(5..=6).contains(&prefix.len()) || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut parts: Vec<String> = if current_raw.trim().is_empty() {
        Vec::new()
    } else {
        current_raw.split(',').map(|s| s.trim().to_owned()).collect()
    };
    while parts.len() <= slot_idx {
        parts.push(String::new());
    }
    if !parts[slot_idx].is_empty() {
        return None; // slot already populated; never overwrite
    }
    parts[slot_idx] = prefix.to_owned();
    Some(parts.join(","))
}

fn restore_volatile_sim_operator_numeric_if_empty(getprop: &str, slot_idx: usize, sim_prefix: &str) {
    let raw = onecell::props::parse_getprop(getprop).get("gsm.sim.operator.numeric").cloned().unwrap_or_default();
    let Some(next) = build_volatile_sim_operator_numeric(&raw, slot_idx, sim_prefix) else {
        return;
    };
    match std::process::Command::new("setprop").args(["gsm.sim.operator.numeric", &next]).output() {
        Ok(o) if o.status.success() => {
            logi!("cell: restored volatile gsm.sim.operator.numeric for slot{}", slot_idx + 1);
        }
        Ok(o) => {
            logi!("cell: setprop gsm.sim.operator.numeric failed (exit {:?})", o.status.code());
        }
        Err(e) => {
            logi!("cell: setprop gsm.sim.operator.numeric failed: {e}");
        }
    }
}

fn cellular_slot(data_slot: Option<usize>) -> onecell::iradio::RadioSlot {
    match std::env::var("ONEIOS_CELL_SLOT").ok().as_deref() {
        Some("2") => onecell::iradio::RadioSlot::Slot2,
        Some("1") => onecell::iradio::RadioSlot::Slot1,
        _ if data_slot == Some(1) => onecell::iradio::RadioSlot::Slot2,
        _ => onecell::iradio::RadioSlot::Slot1,
    }
}

impl Bridges {
    fn start_cell(
        &mut self,
        cell_status: &Arc<bridge_dev::CellStatus>,
        cell_iradio: bool,
        activate_data: bool,
        cell_apn_override: Option<&str>,
    ) -> (onecell::Snapshot, Option<String>) {
        use onecell::iradio::{AccessNetwork, AppState, CardState, DataRequestReason};

        let (snap, getprop) = log_cell_startup();
        let props_map = onecell::props::parse_getprop(&getprop);
        *self.cell_props_map.lock().unwrap_or_else(PoisonError::into_inner) = props_map.clone();
        let data_slot = snap.data_slot();
        let base_cell = cell_state_from_snapshot(&snap);
        cell_status.set_data_enabled(self.cell_data_enabled.load(Acquire));
        cell_status.update(base_cell);
        {
            let auto_prof = self.cell_profile.clone().unwrap_or_else(|| onecell::iradio::DataProfileInfo::internet(""));
            let probes = self.cell_slot_probes.lock().unwrap_or_else(PoisonError::into_inner).clone();
            let state_now = cell_status.get().unwrap_or(base_cell);
            let ims_num = self.cell_ims_msisdn.lock().unwrap_or_else(PoisonError::into_inner).clone();
            publish_cell_manager_and_rf(
                cell_status,
                &state_now,
                None,
                &self.cell_sim_manager,
                &props_map,
                &probes,
                &auto_prof,
                self.cell_ims_reg_state.load(Acquire),
                ims_num.as_ref(),
            );
        }
        let mut cell_uplink: Option<String> = None;

        if cell_iradio {
            let env_apn = std::env::var("ONEIOS_CELL_APN").ok();
            let apn_ov = cell_apn_override
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| env_apn.as_deref().map(str::trim).filter(|s| !s.is_empty()));

            let slot = cellular_slot(data_slot);
            let slot_idx = slot.index() as usize;
            let other_slot = if slot == onecell::iradio::RadioSlot::Slot1 {
                onecell::iradio::RadioSlot::Slot2
            } else {
                onecell::iradio::RadioSlot::Slot1
            };
            let mut opened: Option<onecell::client::RadioClient> = None;
            let mut last_err = None;
            for attempt in 0..3 {
                match onecell::client::RadioClient::open(None, slot) {
                    Ok(c) => {
                        opened = Some(c);
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                        if attempt < 2 {
                            std::thread::sleep(Duration::from_millis(400));
                        }
                    }
                }
            }
            match opened {
                Some(client) => {
                    let mut st = client.refresh_all(Duration::from_millis(1500));
                    if let Some(bmp) = st.allowed_network_types_bitmap {
                        let init_pref = if (bmp & onecell::iradio::RAF_NR) != 0 {
                            onecell::sim_manager::OB_CELL_RAT_PREF_5G_AUTO
                        } else {
                            onecell::sim_manager::OB_CELL_RAT_PREF_LTE
                        };
                        self.cell_sim_manager
                            .set_initial_rat_pref(init_pref, st.nr_dual_connectivity_enabled.unwrap_or(true));
                    }
                    self.cell_slot_probes.lock().unwrap_or_else(PoisonError::into_inner)[slot_idx] = Some(st.clone());
                    let other_idx = other_slot.index() as usize;
                    if snap.props.sim.get(other_idx).is_some_and(|s| s.present()) {
                        if let Ok(other) = onecell::client::RadioClient::open(None, other_slot) {
                            let other_st = other.refresh_all(Duration::from_millis(600));
                            self.cell_slot_probes.lock().unwrap_or_else(PoisonError::into_inner)[other_idx] =
                                Some(other_st);
                            other.close();
                        }
                    }
                    let imsi_prefix = match client.get_imsi_prefix_for_slot(Duration::from_millis(1200)) {
                        Ok(p) => p,
                        Err(e) => {
                            logi!("cell: slot{} getImsiForApp skipped: {e}", slot.number());
                            None
                        }
                    };
                    let prop_sim_numeric = onecell::apn::sim_numeric_from_getprop(&getprop, Some(slot_idx));
                    if prop_sim_numeric.is_none() {
                        if let Some(prefix) = imsi_prefix.as_deref() {
                            restore_volatile_sim_operator_numeric_if_empty(&getprop, slot_idx, prefix);
                        }
                    }
                    let effective_sim_numeric = prop_sim_numeric.or_else(|| imsi_prefix.clone());
                    let registered_plmn =
                        st.data_reg.as_ref().map(|r| r.registered_plmn.as_str()).filter(|s| !s.is_empty());
                    let (profile, profile_src) = onecell::apn::resolve_data_profile_with_context(
                        apn_ov,
                        effective_sim_numeric.as_deref(),
                        registered_plmn,
                        Some(slot_idx),
                    );
                    let apn_display = if profile.apn.is_empty() { "<empty>" } else { profile.apn.as_str() };
                    logi!(
                        "cell: resolved data profile apn={apn_display} proto={} infra={} (source: {profile_src})",
                        profile.protocol.name(),
                        profile.infrastructure_bitmap
                    );
                    self.cell_profile = Some(profile.clone());
                    self.cell_imsi_prefix = imsi_prefix;

                    if let Some(mut old_pub) = self.cell_radio_pub.take() {
                        old_pub.shutdown();
                    }
                    let status_cb = Arc::clone(cell_status);
                    let arb_tx = Arc::clone(&self.cell_arbitrator_tx);
                    let sim_mgr_cb = Arc::clone(&self.cell_sim_manager);
                    let probes_cb = Arc::clone(&self.cell_slot_probes);
                    let props_cb = Arc::clone(&self.cell_props_map);
                    let ims_cb = Arc::clone(&self.cell_ims_reg_state);
                    let ims_m_cb = Arc::clone(&self.cell_ims_msisdn);
                    let auto_prof_cb = profile.clone();
                    let pub_worker = CoalescingRadioPublisher::spawn(move |radio| {
                        let merged = cell_state_merge_radio(&base_cell, &radio);
                        status_cb.update(merged);
                        let probes = {
                            let mut g = probes_cb.lock().unwrap_or_else(PoisonError::into_inner);
                            g[slot_idx] = Some(radio.clone());
                            g.clone()
                        };
                        let props = props_cb.lock().unwrap_or_else(PoisonError::into_inner).clone();
                        let state_now = status_cb.get().unwrap_or(merged);
                        let ims_num = ims_m_cb.lock().unwrap_or_else(PoisonError::into_inner).clone();
                        publish_cell_manager_and_rf(
                            &status_cb,
                            &state_now,
                            Some(&radio),
                            &sim_mgr_cb,
                            &props,
                            &probes,
                            &auto_prof_cb,
                            ims_cb.load(Acquire),
                            ims_num.as_ref(),
                        );
                        if let Some(tx) = arb_tx.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
                            let _ = tx.send(CellArbMsg::RadioChanged);
                        }
                    });
                    client.on_state_change(Some(pub_worker.callback()));
                    self.cell_radio_pub = Some(pub_worker);

                    let eff_profile = self.cell_sim_manager.resolve_effective_profile(&profile);
                    let is_roaming =
                        st.data_reg.as_ref().is_some_and(|r| r.reg_state == onecell::iradio::RegState::RegRoaming);
                    let ims_cid = *self.cell_ims_cid.lock().unwrap_or_else(PoisonError::into_inner);
                    if activate_data
                        && self.cell_data_enabled.load(Acquire)
                        && !snap.props.airplane
                        && (!is_roaming || self.cell_sim_manager.data_roaming_allowed(false))
                        && select_internet_data_call(&client, &st.data_calls, ims_cid).is_none()
                    {
                        let sim_ready = st.card.as_ref().is_some_and(|c| {
                            c.card_state == CardState::Present
                                && c.primary_app().is_some_and(|a| a.app_state == AppState::Ready)
                        });
                        let reg_rat = st.data_reg.as_ref().filter(|r| r.reg_state.is_registered()).map(|r| r.rat);
                        if sim_ready {
                            if let Some(rat) = reg_rat {
                                let an = AccessNetwork::from_radio_tech(rat);
                                let prep = client.prepare_data_call(&eff_profile, Duration::from_millis(1500));
                                if let Err(e) = prep.preferred_modem {
                                    logi!("cell: setPreferredDataModem returned: {e}");
                                }
                                if let Err(e) = prep.data_allowed {
                                    logi!("cell: setDataAllowed(true) returned: {e}");
                                }
                                if let Err(e) = prep.data_profile {
                                    logi!("cell: setDataProfile returned: {e}");
                                }
                                match client.setup_data_call(
                                    an,
                                    &eff_profile,
                                    true,
                                    DataRequestReason::Normal,
                                    Duration::from_millis(5000),
                                ) {
                                    Ok(dc) if dc.cause == 0 && dc.active.is_up() => {
                                        logi!(
                                            "cell: iradio setupDataCall {} on {}{}",
                                            dc.active.word(),
                                            if dc.ifname.is_empty() { "modem" } else { dc.ifname.as_str() },
                                            if dc.ipv4_addr_cidr().is_some() {
                                                ""
                                            } else {
                                                " (IPv6 only, no IPv4 address)"
                                            }
                                        );
                                        st = client.refresh_all(Duration::from_millis(1000));
                                    }
                                    Ok(dc) => logi!(
                                        "cell: iradio setupDataCall rejected (cause {}, apn={}, an={:?})",
                                        dc.cause,
                                        apn_display,
                                        an
                                    ),
                                    Err(e) => {
                                        logi!("cell: iradio setupDataCall failed (apn={apn_display}, an={an:?}): {e}");
                                    }
                                }
                            }
                        }
                    }
                    cell_status.update(cell_state_merge_radio(&base_cell, &st));
                    {
                        let probes = {
                            let mut g = self.cell_slot_probes.lock().unwrap_or_else(PoisonError::into_inner);
                            g[slot_idx] = Some(st.clone());
                            g.clone()
                        };
                        let state_now = cell_status.get().unwrap_or(base_cell);
                        let ims_num = self.cell_ims_msisdn.lock().unwrap_or_else(PoisonError::into_inner).clone();
                        publish_cell_manager_and_rf(
                            cell_status,
                            &state_now,
                            Some(&st),
                            &self.cell_sim_manager,
                            &props_map,
                            &probes,
                            &profile,
                            self.cell_ims_reg_state.load(Acquire),
                            ims_num.as_ref(),
                        );
                    }
                    logi!("{}", st.summary_line());
                    if activate_data && self.cell_data_enabled.load(Acquire) {
                        if let Some(dc) = select_internet_data_call(&client, &st.data_calls, ims_cid) {
                            let ipv4 = host_ipv4();
                            if self.cell_route_cleanup.is_none() {
                                self.cell_route_cleanup = ensure_data_call_link(dc, &ipv4);
                            }
                            let refreshed = host_ipv4();
                            let clat = format!("v4-{}", dc.ifname);
                            if refreshed.iter().any(|(n, _)| n == &clat) {
                                cell_uplink = Some(clat);
                            } else if refreshed.iter().any(|(n, _)| n == &dc.ifname) {
                                cell_uplink = Some(dc.ifname.clone());
                            } else if dc.ipv4_addr_cidr().is_none() && dc.ipv6_addr_cidr().is_some() {
                                logi!(
                                    "cell: {} is IPv6-only without IPv4 or v4-{} 464XLAT (IPv4 NAT/relay unavailable)",
                                    dc.ifname,
                                    dc.ifname
                                );
                            }
                            let dns = dc.ipv4_dns();
                            if !dns.is_empty() {
                                onebridges::net::set_dns_servers(&dns);
                            }
                            if let Some(mtu) = dc.effective_mtu_v4().or_else(|| dc.effective_mtu_v6()) {
                                onebridges::net::set_tap_mtu(mtu);
                            }
                        }
                    }
                    self.cell = Some(Arc::new(client));
                }
                None => {
                    let e = last_err.expect("3 attempts recorded an error");
                    let prop_sim_numeric = onecell::apn::sim_numeric_from_getprop(&getprop, Some(slot_idx));
                    let (profile, profile_src) = onecell::apn::resolve_data_profile_with_context(
                        apn_ov,
                        prop_sim_numeric.as_deref(),
                        None,
                        Some(slot_idx),
                    );
                    self.cell_profile = Some(profile);
                    logi!("cell: iradio slot{}: {e} (fallback APN source: {profile_src})", slot.number());
                }
            }
        }
        (snap, cell_uplink)
    }

    fn start_cell_sms_voice(
        &mut self,
        config: &Config,
        cell_status: &Arc<bridge_dev::CellStatus>,
        want_sms: bool,
        want_voice: bool,
        apn_override: Option<&str>,
    ) {
        if !want_sms && !want_voice {
            return;
        }
        if self.cell.is_none() {
            let _ = self.start_cell(cell_status, true, false, apn_override);
        }

        let slot = self
            .cell
            .as_ref()
            .map(|c| c.slot())
            .or_else(|| cell_status.get().and_then(|s| onecell::iradio::RadioSlot::from_number(s.active_slot)))
            .unwrap_or(onecell::iradio::RadioSlot::Slot1);

        let voice_stop_pair = Arc::new((Mutex::new(false), Condvar::new()));
        if want_voice {
            let mut vb = onecell::voice_bridge::VoiceBridge::new(slot);
            vb.ims.silent_test_default =
                config.boot_args.split_ascii_whitespace().any(|w| w == "oneios-cell-voice-silent=1");
            vb.ims.set_sim_aka(self.cell.clone().map(|c| c as Arc<dyn onecell::iradio_voice::SimAkaBackend>));
            if let Some(rat) = self.cell.as_ref().and_then(|c| c.state().data_reg.map(|r| r.rat)) {
                vb.ims.set_active_rat(rat);
            }
            let voice_hook = Arc::new(VoiceHelperAudioHook::new(
                runtime_path(&config.runtime, "oneios-audio"),
                Arc::clone(&voice_stop_pair),
            ));
            vb.ims.audio_hook = Some(Arc::clone(&voice_hook) as Arc<dyn onecell::ims::rtp::RtpAudioHook>);
            self.cell_voice_audio_hook = Some(voice_hook);
            let status_sink = Arc::clone(cell_status);
            vb.set_event_sink(Some(Arc::new(move |msg_type, payload| {
                let _ = status_sink.send_ipc(msg_type, &payload);
            })));
            match onecell::iradio_voice::VoiceClient::open(None, slot) {
                Ok(vc) => {
                    vb.set_voice_radio(Some(Box::new(vc)));
                    logi!("cell: voice: IRadioVoice slot{} ready", slot.number());
                }
                Err(e) => {
                    logi!("cell: voice: IRadioVoice slot{} unavailable ({e}); IMS-only if registered", slot.number());
                }
            }
            vb.emit_ims_status();
            self.cell_voice_bridge = Some(Arc::new(Mutex::new(vb)));
        }

        if want_sms {
            if let Some(client) = &self.cell {
                let ims_sender: Option<Arc<dyn onecell::sms_bridge::ImsSmsSender>> =
                    self.cell_voice_bridge.as_ref().map(|vb| {
                        Arc::new(VoiceImsSmsAdapter { voice: Arc::clone(vb), radio: Arc::clone(client) })
                            as Arc<dyn onecell::sms_bridge::ImsSmsSender>
                    });
                let status_sink = Arc::clone(cell_status);
                let sms_sink: onecell::sms_bridge::GuestSmsSink = Arc::new(move |msg_type, payload| {
                    let _ = status_sink.send_ipc(msg_type, payload);
                });
                let sms = Arc::new(onecell::sms_bridge::SmsBridge::start(
                    client,
                    Arc::clone(client) as Arc<dyn onecell::sms_bridge::SmsRadioBackend>,
                    ims_sender.clone(),
                    true,
                    Some(sms_sink),
                ));
                logi!("cell: sms: SmsBridge active on slot{} (ims_fallback={})", slot.number(), ims_sender.is_some());
                self.cell_sms_bridge = Some(sms);
            } else {
                logi!("cell: sms: skipped (IRadio slot{} unavailable)", slot.number());
            }
        }

        // Registered unconditionally below by install_cell_ipc_handler so SIM manager commands work without SMS/voice.
        let ims_status_sink = Arc::clone(cell_status);
        let ims_state_slot = Arc::clone(&self.cell_ims_reg_state);
        let ims_msisdn_slot = Arc::clone(&self.cell_ims_msisdn);
        let ims_sim_mgr = Arc::clone(&self.cell_sim_manager);
        let ims_probes = Arc::clone(&self.cell_slot_probes);
        let ims_props = Arc::clone(&self.cell_props_map);
        let ims_auto_prof = self.cell_profile.clone().unwrap_or_else(|| onecell::iradio::DataProfileInfo::internet(""));
        let ims_client = self.cell.clone();

        if let Some(voice_arc) = self.cell_voice_bridge.clone() {
            let stop_pair = Arc::clone(&voice_stop_pair);
            let stop_worker = Arc::clone(&stop_pair);
            let stop_rtp = Arc::clone(&stop_pair);
            let voice_rtp_arc = Arc::clone(&voice_arc);
            let client = self.cell.clone();
            let client_rat = self.cell.clone();
            let imsi_prefix = self.cell_imsi_prefix.clone();
            let sms_rx_fwd = self.cell_sms_bridge.clone();
            let ims_cid_slot = Arc::clone(&self.cell_ims_cid);
            let ims_route_slot = Arc::clone(&self.cell_ims_route_cleanup);
            let ims_cache_path = ims_pcscf_cache_path(&config.image, &config.data);
            let wait_for_arbitrator = self.cell_arbitrator.is_some();
            let registered_plmn =
                client.as_ref().and_then(|c| c.state().data_reg.map(|r| r.registered_plmn)).filter(|s| !s.is_empty());

            let handle = std::thread::Builder::new()
                .name("onecell-voice".into())
                .spawn(move || {
                    let is_stopped = || *stop_worker.0.lock().unwrap_or_else(PoisonError::into_inner);
                    let publish_ims_state = |reg_state: u8| {
                        ims_state_slot.store(reg_state, Release);
                        if let Some(st_now) = ims_status_sink.get() {
                            let radio_opt = ims_client.as_ref().map(|c| c.state());
                            let props = ims_props.lock().unwrap_or_else(PoisonError::into_inner).clone();
                            let probes = ims_probes.lock().unwrap_or_else(PoisonError::into_inner).clone();
                            let ims_num = ims_msisdn_slot.lock().unwrap_or_else(PoisonError::into_inner).clone();
                            publish_cell_manager_and_rf(
                                &ims_status_sink,
                                &st_now,
                                radio_opt.as_ref(),
                                &ims_sim_mgr,
                                &props,
                                &probes,
                                &ims_auto_prof,
                                reg_state,
                                ims_num.as_ref(),
                            );
                        }
                    };
                    if wait_for_arbitrator {
                        let (lock, cv) = &*stop_worker;
                        let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
                        if !*guard {
                            let _ = cv.wait_timeout(guard, Duration::from_millis(250));
                        }
                    }
                    if let Some(rc) = client.as_ref().filter(|_| !is_stopped()) {
                        const IMS_RETRY_BACKOFFS: [Duration; 4] = [
                            Duration::from_millis(500),
                            Duration::from_secs(2),
                            Duration::from_secs(5),
                            Duration::from_secs(10),
                        ];

                        publish_ims_state(2); // Registering
                        let mut settled = false;
                        for (attempt, delay) in IMS_RETRY_BACKOFFS.iter().enumerate() {
                            if is_stopped() {
                                settled = true;
                                break;
                            }
                            match onecell::ims::probe::probe_ims_pdn_with_cache(
                                rc,
                                imsi_prefix.as_deref(),
                                registered_plmn.as_deref(),
                                Some(rc.as_ref()),
                                Some(&ims_cache_path),
                                Duration::from_secs(3),
                            ) {
                                Ok(probe) => {
                                    if probe.ims_pdn_up {
                                        *ims_cid_slot.lock().unwrap_or_else(PoisonError::into_inner) = probe.cid;
                                        let calls = rc.state().data_calls;
                                        let ims_dc =
                                            probe.cid.and_then(|cid| calls.iter().find(|d| d.cid == cid)).or_else(|| {
                                                probe
                                                    .ifname
                                                    .as_deref()
                                                    .and_then(|ifn| calls.iter().find(|d| d.ifname == ifn))
                                            });
                                        if let Some(dc) = ims_dc {
                                            let ipv4 = host_ipv4();
                                            let ipv6 = host_ipv6();
                                            let mut slot =
                                                ims_route_slot.lock().unwrap_or_else(PoisonError::into_inner);
                                            if let Some(old) = slot.take() {
                                                old.teardown();
                                            }
                                            *slot = ensure_ims_data_call_link(dc, &ipv4, &ipv6);
                                        }
                                    }
                                    logi!(
                                        "cell: ims: pdn_up={} ifname={} pcscf_count={} source={} volte_capable={} (attempt {}/4)",
                                        probe.ims_pdn_up,
                                        probe.ifname.as_deref().unwrap_or("none"),
                                        probe.pcscf_addrs.len(),
                                        probe.pcscf_source.unwrap_or("none"),
                                        probe.is_volte_capable(),
                                        attempt + 1
                                    );
                                    if probe.is_volte_capable() && !is_stopped() {
                                        let reg = {
                                            let mut vb = voice_arc.lock().unwrap_or_else(PoisonError::into_inner);
                                            sync_voice_cell_identity(&mut vb, &rc.state());
                                            let res = vb.start_ims_registration(
                                                probe,
                                                rc.as_ref(),
                                                Duration::from_secs(3),
                                            );
                                            if res.as_ref().is_ok_and(|c| (200..300).contains(c)) {
                                                let pau_num = vb.associated_msisdn();
                                                if pau_num.is_some() {
                                                    *ims_msisdn_slot.lock().unwrap_or_else(PoisonError::into_inner) =
                                                        pau_num;
                                                }
                                            }
                                            res
                                        };
                                        match reg {
                                            Ok(code) => {
                                                if (200..300).contains(&code) {
                                                    publish_ims_state(1); // Registered
                                                } else {
                                                    publish_ims_state(3); // Unavailable
                                                }
                                                logi!("cell: ims: REGISTER completed with SIP {code}");
                                                settled = true;
                                                break;
                                            }
                                            Err(e) => {
                                                logi!("cell: ims: REGISTER transient error (attempt {}/4): {e}", attempt + 1);
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    logi!("cell: ims: PDN probe failed (attempt {}/4): {e}", attempt + 1);
                                }
                            }
                            if attempt + 1 >= IMS_RETRY_BACKOFFS.len() {
                                break;
                            }
                            let (lock, cv) = &*stop_worker;
                            let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
                            if *guard {
                                settled = true;
                                break;
                            }
                            let (guard, _) = cv.wait_timeout(guard, *delay).unwrap_or_else(|e| e.into_inner());
                            if *guard {
                                settled = true;
                                break;
                            }
                        }
                        if !settled && !is_stopped() {
                            publish_ims_state(3); // Unavailable after exhausting retries
                            logi!("cell: ims: VoLTE registration unavailable after retries");
                        }
                    }

                    let mut sip_buf = [0u8; 16384];
                    let mut ticks = 0u32;
                    loop {
                        let mut sms_over_ims = Vec::new();
                        let radio_now = client_rat.as_ref().map(|c| c.state());
                        let mut ims_dirty_state = None;
                        {
                            let mut vb = voice_arc.lock().unwrap_or_else(PoisonError::into_inner);
                            if let Some(ref st_r) = radio_now {
                                if let Some(reg) = &st_r.data_reg {
                                    vb.ims.set_active_rat(reg.rat);
                                }
                                sync_voice_cell_identity(&mut vb, st_r);
                            }
                            for _ in 0..16 {
                                let rx = match vb.ims.transport.as_mut() {
                                    Some(tp) => match tp.recv_from(&mut sip_buf, Duration::from_millis(0)) {
                                        Ok(Some(pkt)) => pkt,
                                        Ok(None) => break,
                                        Err(e) => {
                                            if !e.contains("WouldBlock")
                                                && !e.contains("Resource temporarily unavailable")
                                            {
                                                logi!("cell: ims: sip transport recv error: {e}");
                                            }
                                            break;
                                        }
                                    },
                                    None => break,
                                };
                                let (n, _) = rx;
                                match vb.on_sip_rx(&sip_buf[..n]) {
                                    Ok(onecell::voice_bridge::VoiceBridgeRxEffect::SmsOverIms { rp_data }) => {
                                        sms_over_ims.push(rp_data);
                                    }
                                    Ok(onecell::voice_bridge::VoiceBridgeRxEffect::None) => {}
                                    Err(e) => {
                                        logi!("cell: ims: sip rx dispatch error bytes={n}: {e}");
                                    }
                                }
                            }
                            vb.tick_timers(Instant::now());
                            if vb.ims.take_reg_status_dirty() {
                                vb.emit_ims_status();
                                let pau_num = vb.associated_msisdn();
                                if pau_num.is_some() {
                                    *ims_msisdn_slot.lock().unwrap_or_else(PoisonError::into_inner) = pau_num;
                                }
                                let st_code = match vb.ims.reg_state() {
                                    onecell::ims::sip::ImsRegState::Registered => 1,
                                    onecell::ims::sip::ImsRegState::Registering => 2,
                                    _ => 3,
                                };
                                ims_dirty_state = Some(st_code);
                            } else {
                                let pau_num = vb.associated_msisdn();
                                if pau_num.is_some() {
                                    let mut g = ims_msisdn_slot.lock().unwrap_or_else(PoisonError::into_inner);
                                    if *g != pau_num {
                                        *g = pau_num;
                                        ims_dirty_state = Some(ims_state_slot.load(Acquire));
                                    }
                                }
                            }
                            ticks = ticks.wrapping_add(1);
                            if ticks % 40 == 0 && !(vb.has_active_rtp() && !vb.has_cs_calls()) {
                                vb.sync_cs_calls(Duration::from_millis(500));
                            }
                        }
                        if let Some(st_code) = ims_dirty_state {
                            publish_ims_state(st_code);
                        }
                        if let Some(sms) = &sms_rx_fwd {
                            for rp_data in sms_over_ims {
                                if let Some((_mr, tpdu)) = onecell::ims::sip::decode_rp_data_mt(&rp_data) {
                                    let mut raw = Vec::with_capacity(1 + tpdu.len());
                                    raw.push(0);
                                    raw.extend_from_slice(&tpdu);
                                    let _ = sms.core().process_incoming_pdu(&raw);
                                }
                            }
                        }

                        let (lock, cv) = &*stop_worker;
                        let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
                        if *guard {
                            break;
                        }
                        let (guard, _) =
                            cv.wait_timeout(guard, Duration::from_millis(50)).unwrap_or_else(PoisonError::into_inner);
                        if *guard {
                            break;
                        }
                    }
                })
                .ok();

            let rtp_handle = std::thread::Builder::new()
                .name("onecell-rtp".into())
                .spawn(move || {
                    let mut stats_ticks = 0u32;
                    let mut next_tick = Instant::now();
                    loop {
                        let (active, tx_pkts, rx_pkts) = {
                            let mut vb = voice_rtp_arc.lock().unwrap_or_else(PoisonError::into_inner);
                            let act = vb.has_active_rtp();
                            if act {
                                let (tx, rx) = vb.step_rtp_20ms();
                                (true, tx, rx)
                            } else {
                                (false, 0, 0)
                            }
                        };
                        let wait_dur = if active {
                            stats_ticks = stats_ticks.wrapping_add(1);
                            if stats_ticks % 250 == 0 {
                                logi!("cell: ims: rtp stats tx={tx_pkts} rx={rx_pkts}");
                            }
                            next_tick += Duration::from_millis(20);
                            let now = Instant::now();
                            if next_tick <= now {
                                next_tick = now;
                                Duration::from_millis(1)
                            } else {
                                next_tick.saturating_duration_since(now)
                            }
                        } else {
                            stats_ticks = 0;
                            next_tick = Instant::now();
                            Duration::from_millis(200)
                        };
                        let (lock, cv) = &*stop_rtp;
                        let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
                        if *guard {
                            break;
                        }
                        let (guard, _) = cv.wait_timeout(guard, wait_dur).unwrap_or_else(|e| e.into_inner());
                        if *guard {
                            break;
                        }
                    }
                })
                .ok();
            self.cell_voice_stop = Some(stop_pair);
            self.cell_voice_thread = handle;
            self.cell_rtp_thread = rtp_handle;
        }
    }

    fn install_cell_ipc_handler(&mut self, cell_status: &Arc<bridge_dev::CellStatus>) {
        if let Some(mut old_ipc) = self.cell_ipc_worker.take() {
            old_ipc.shutdown();
        }
        let sms_cb = self.cell_sms_bridge.clone();
        let voice_cb = self.cell_voice_bridge.clone();
        let sim_mgr = Arc::clone(&self.cell_sim_manager);
        let cell_cb = self.cell.clone();
        let status_cb = Arc::clone(cell_status);
        let arb_tx = Arc::clone(&self.cell_arbitrator_tx);
        let probes_cb = Arc::clone(&self.cell_slot_probes);
        let props_cb = Arc::clone(&self.cell_props_map);
        let ims_cb = Arc::clone(&self.cell_ims_reg_state);
        let ims_m_cb = Arc::clone(&self.cell_ims_msisdn);
        let auto_prof = self.cell_profile.clone().unwrap_or_else(|| onecell::iradio::DataProfileInfo::internet(""));
        let worker = CellIpcWorker::spawn(move |msg_type, payload| {
            use onebridges::proto::{OB_CELL_SET_APN, OB_CELL_SET_DATA_SLOT, OB_CELL_SET_RAT, OB_CELL_SET_ROAMING};
            if matches!(msg_type, OB_CELL_SET_APN | OB_CELL_SET_DATA_SLOT | OB_CELL_SET_ROAMING | OB_CELL_SET_RAT) {
                if let Some(cmd) = sim_mgr.apply_guest_command(msg_type, payload) {
                    match &cmd {
                        onecell::sim_manager::SimControlCommand::SetDataSlot { slot } => {
                            if let Some(c) = &cell_cb {
                                c.set_preferred_data_modem(slot.index());
                            }
                        }
                        onecell::sim_manager::SimControlCommand::SetApn { .. } => {
                            if let Some(c) = &cell_cb {
                                let eff = sim_mgr.resolve_effective_profile(&auto_prof);
                                let _ = c.set_data_profile(std::slice::from_ref(&eff), Duration::from_millis(1200));
                            }
                            if let Some(tx) = arb_tx.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
                                let _ = tx.send(CellArbMsg::RadioChanged);
                            }
                        }
                        onecell::sim_manager::SimControlCommand::SetRoaming { .. } => {
                            if let Some(tx) = arb_tx.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
                                let _ = tx.send(CellArbMsg::RadioChanged);
                            }
                        }
                        onecell::sim_manager::SimControlCommand::SetRat { rat_pref, nr_sa_enabled, .. } => {
                            if let Some(c) = &cell_cb {
                                match c.apply_rat_preference(*rat_pref, *nr_sa_enabled, Duration::from_millis(2000)) {
                                    Ok(bmp) => logi!(
                                        "cell: applied rat_pref={} nr_sa={} bitmap=0x{:x}",
                                        rat_pref,
                                        nr_sa_enabled,
                                        bmp
                                    ),
                                    Err(e) => {
                                        logi!("cell: apply_rat_preference rat_pref={} failed: {e}", rat_pref);
                                    }
                                }
                            }
                            if let Some(tx) = arb_tx.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
                                let _ = tx.send(CellArbMsg::RadioChanged);
                            }
                        }
                    }
                    if let Some(st) = status_cb.get() {
                        let radio_opt = cell_cb.as_ref().map(|c| c.state());
                        let props = props_cb.lock().unwrap_or_else(PoisonError::into_inner).clone();
                        let probes = probes_cb.lock().unwrap_or_else(PoisonError::into_inner).clone();
                        let ims_num = ims_m_cb.lock().unwrap_or_else(PoisonError::into_inner).clone();
                        publish_cell_manager_and_rf(
                            &status_cb,
                            &st,
                            radio_opt.as_ref(),
                            &sim_mgr,
                            &props,
                            &probes,
                            &auto_prof,
                            ims_cb.load(Acquire),
                            ims_num.as_ref(),
                        );
                    }
                }
                return;
            }
            if msg_type == onebridges::proto::OB_CELL_VOICE_CMD {
                if let (Some(c), Some(v)) = (&cell_cb, &voice_cb) {
                    let st_r = c.state();
                    let mut vb = v.lock().unwrap_or_else(PoisonError::into_inner);
                    sync_voice_cell_identity(&mut vb, &st_r);
                }
            }
            dispatch_cell_ipc_frame(sms_cb.as_deref(), voice_cb.as_deref(), msg_type, payload);
        });
        cell_status.set_ipc_handler(Some(worker.callback()));
        self.cell_ipc_worker = Some(worker);
    }

    fn install_cell_qmux_handler(&self, cell_status: &Arc<bridge_dev::CellStatus>) {
        let emu = Arc::new(Mutex::new(onecell::qmi_emu::QmiEmulator::new()));
        let status_cb = Arc::clone(cell_status);
        let cell_cb = self.cell.clone();
        let props_cb = Arc::clone(&self.cell_props_map);
        let ims_cb = Arc::clone(&self.cell_ims_reg_state);
        cell_status.on_qmux_tx(Some(Arc::new(move |channel, payload| {
            if channel != onebridges::proto::OB_CELL_QMUX_CH_QMUX1 {
                return;
            }
            let ctx = build_qmi_modem_context(
                status_cb.get().as_ref(),
                status_cb.pdp_config().as_ref(),
                cell_cb.as_ref().map(|c| c.state()).as_ref(),
                &props_cb,
                ims_cb.load(Acquire),
            );
            let resp = emu.lock().unwrap_or_else(PoisonError::into_inner).handle_qmux_frame(&ctx, payload);
            if let Some(reply) = resp {
                let _ = status_cb.send_qmux(channel, &reply);
            }
        })));
        logi!("cell: baseband: QMUX/QMI emulator active on qmux1 (cell-baseband=1)");
    }
}

fn cstr_trim(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_owned()
}

fn build_qmi_modem_context(
    state: Option<&onebridges::proto::ObCellState>,
    pdp_wire: Option<&[u8; onebridges::proto::OB_CELL_PDP_CONFIG_SIZE]>,
    radio: Option<&onecell::client::RadioSlotState>,
    props_map: &Mutex<std::collections::BTreeMap<String, String>>,
    ims_reg_state: u8,
) -> onecell::qmi_emu::QmiModemContext {
    use onebridges::proto::{
        ObCellPdpConfig, Wire, OB_CELL_FLAG_DATA_CONNECTED, OB_CELL_PDP_FLAG_LINK_UP, OB_CELL_SIGNAL_UNKNOWN,
        OB_CELL_SIM_READY,
    };

    let mut ctx = onecell::qmi_emu::QmiModemContext::default();
    if let Some(st) = state {
        let op = cstr_trim(&st.operator_name);
        if !op.is_empty() {
            ctx.operator_name = op;
        }
        let bb = cstr_trim(&st.baseband_version);
        if !bb.is_empty() {
            ctx.baseband_version = bb;
        }
        ctx.rat = st.rat;
        ctx.sim_ready = st.sim_state == OB_CELL_SIM_READY;
        ctx.signal_dbm = (st.signal_dbm != OB_CELL_SIGNAL_UNKNOWN).then_some(st.signal_dbm);
        ctx.data_up = (st.flags & OB_CELL_FLAG_DATA_CONNECTED) != 0;
    }
    ctx.ims_registered = ims_reg_state == 1;
    if let Some(r) = radio {
        if let Some(rf) = &r.rf_identity {
            if !rf.mcc.is_empty() {
                ctx.mcc.clone_from(&rf.mcc);
            }
            if !rf.mnc.is_empty() {
                ctx.mnc.clone_from(&rf.mnc);
            }
            ctx.band = rf.band;
            ctx.arfcn = rf.arfcn;
            ctx.dl_bw_khz = rf.dl_bandwidth_khz;
        }
        if let Some(reg) = &r.data_reg {
            let digits: String = reg.registered_plmn.chars().filter(char::is_ascii_digit).take(6).collect();
            if digits.len() >= 5 && (ctx.mcc == "310" && ctx.mnc == "410") {
                ctx.mcc = digits[..3].to_owned();
                ctx.mnc = digits[3..].to_owned();
            }
        }
    } else if let Some(plmn) =
        props_map.lock().unwrap_or_else(PoisonError::into_inner).get("gsm.operator.numeric").cloned()
    {
        let first = plmn.split(',').next().unwrap_or("").trim();
        let digits: String = first.chars().filter(char::is_ascii_digit).take(6).collect();
        if digits.len() >= 5 {
            ctx.mcc = digits[..3].to_owned();
            ctx.mnc = digits[3..].to_owned();
        }
    }
    if let Some(wire) = pdp_wire {
        let pdp = ObCellPdpConfig::read_from(wire);
        if (pdp.flags & OB_CELL_PDP_FLAG_LINK_UP) != 0 && pdp.ipv4_be != 0 {
            ctx.data_up = true;
            ctx.mtu = pdp.mtu;
            ctx.ipv4_addr = u32::from_be_bytes(pdp.ipv4_be.to_le_bytes());
            if pdp.gw_ipv4_be != 0 {
                ctx.gateway = u32::from_be_bytes(pdp.gw_ipv4_be.to_le_bytes());
            }
            if pdp.dns_be[0] != 0 {
                ctx.dns[0] = u32::from_be_bytes(pdp.dns_be[0].to_le_bytes());
            }
            if pdp.dns_be[1] != 0 {
                ctx.dns[1] = u32::from_be_bytes(pdp.dns_be[1].to_le_bytes());
            }
        }
    }
    ctx
}

struct VoiceImsSmsAdapter {
    voice: Arc<Mutex<onecell::voice_bridge::VoiceBridge>>,
    radio: Arc<onecell::client::RadioClient>,
}

fn extract_smsc_addr(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        trimmed.split(',').next().unwrap_or("")
    }
}

impl onecell::sms_bridge::ImsSmsSender for VoiceImsSmsAdapter {
    fn send_ims_sms(&self, _slot: u8, to: &str, body: &str, mr: u8, timeout: Duration) -> Result<i32, i32> {
        let pdus = onecell::sms_pdu::encode_submit_pdus(to, body, mr).map_err(|_| -libc::EINVAL)?;
        let smsc_raw = self.radio.get_smsc_address(Duration::from_millis(1200)).unwrap_or_default();
        let smsc = extract_smsc_addr(&smsc_raw);
        let mut last_ref = i32::from(mr);
        let mut vb = self.voice.lock().unwrap_or_else(PoisonError::into_inner);
        for (part_mr, pdu_hex) in pdus {
            let tpdu = onecell::sms_pdu::decode_hex(&pdu_hex).map_err(|_| -libc::EINVAL)?;
            match vb.send_ims_sms_pdu(smsc, part_mr, to, &tpdu, timeout) {
                Ok(res) if (200..300).contains(&res.sip_code) => last_ref = i32::from(res.rp_mr),
                Ok(_) => return Err(-libc::EIO),
                Err(onecell::ims::ImsEngineError::NotRegistered | onecell::ims::ImsEngineError::NoPdnOrPcscf) => {
                    return Err(-libc::ENOTCONN);
                }
                Err(onecell::ims::ImsEngineError::Timeout) => return Err(-libc::ETIMEDOUT),
                Err(_) => return Err(-libc::EIO),
            }
        }
        Ok(last_ref)
    }
}

fn cell_ipc_opts_in_with(
    conf_val: bool,
    given_in_conf: bool,
    boot_args: &str,
    enable_arg: &str,
    disable_arg: &str,
    env_val: Option<&str>,
) -> bool {
    let has_tok = |tok| boot_args.split_ascii_whitespace().any(|w| w == tok);
    if has_tok("oneios-cell=0") || has_tok(disable_arg) {
        return false;
    }
    if conf_val || has_tok(enable_arg) {
        return true;
    }
    if given_in_conf {
        return false;
    }
    env_val.is_some_and(|v| v == "1")
}

fn cell_ipc_opts_in(
    conf_val: bool,
    given_in_conf: bool,
    boot_args: &str,
    enable_arg: &str,
    disable_arg: &str,
    env_key: &str,
) -> bool {
    let env_val = std::env::var(env_key).ok();
    cell_ipc_opts_in_with(conf_val, given_in_conf, boot_args, enable_arg, disable_arg, env_val.as_deref())
}

fn sync_voice_cell_identity(vb: &mut onecell::voice_bridge::VoiceBridge, radio: &onecell::client::RadioSlotState) {
    let plmn = radio.data_reg.as_ref().map(|r| r.registered_plmn.as_str()).filter(|s| !s.is_empty());
    let tac = radio.local_identity.and_then(|l| l.tac);
    let cell_id = radio.local_identity.and_then(|l| l.cell_id);
    vb.set_cell_identity(plmn, tac, cell_id);
}

fn dispatch_cell_ipc_frame(
    sms: Option<&onecell::sms_bridge::SmsBridge>,
    voice: Option<&Mutex<onecell::voice_bridge::VoiceBridge>>,
    msg_type: u16,
    payload: &[u8],
) {
    match msg_type {
        onebridges::proto::OB_CELL_SMS_TX | onebridges::proto::OB_CELL_SMS_RX_ACK => {
            if let Some(s) = sms {
                let _ = s.handle_guest_message(msg_type, payload);
            }
        }
        onebridges::proto::OB_CELL_VOICE_CMD => {
            if let Some(v) = voice {
                let _ = v.lock().unwrap_or_else(PoisonError::into_inner).handle_wire_command(msg_type, payload);
            }
        }
        _ => {}
    }
}

/// `oneios-net.sh`'s gateway text as an address: `A.B.C.D`, or None (`none`, anything else).
fn net_gateway(text: &str) -> Option<[u8; 4]> {
    let ip: std::net::Ipv4Addr = text.trim().parse().ok()?;
    Some(ip.octets()).filter(|o| *o != [0; 4])
}

/// The tap is the guest's: `oneios-net.sh follow` once a minute from the tap's receive thread, on a thread of its own
/// (the script takes some milliseconds), so the guest's route follows the phone's default network: Wi-Fi gone ->
/// mobile data, or back, or a first uplink when there was none at `up` (2026-11-30: `up` bound the route to the
/// network of the switch, wlan0 in every S25 Ultra session, for the whole session). True: the tap's routing is ours
/// to undo at the stop (`down` is idempotent, also after an `up` that found no uplink).
fn net_follow(runtime: &str) -> bool {
    if runtime.is_empty() {
        return false;
    }
    let runtime = runtime.to_owned();
    onebridges::net::on_minute(Box::new(move || {
        let runtime = runtime.clone();
        let _ = std::thread::Builder::new().name("net-follow".into()).spawn(move || net_script(&runtime, "follow"));
    }));
    true
}

trait RawStatus {
    fn into_raw_status_code(self) -> i32;
}
impl RawStatus for std::process::ExitStatus {
    /// system(3)'s status: the wait status as it is.
    fn into_raw_status_code(self) -> i32 {
        use std::os::unix::process::ExitStatusExt;
        self.into_raw()
    }
}

/// An executable in the runtime's bin/.
fn runtime_bin(runtime: &str, name: &str) -> Option<String> {
    if runtime.is_empty() {
        return None;
    }
    let path = format!("{runtime}/bin/{name}");
    let c = std::ffi::CString::new(path.as_str()).ok()?;
    // SAFETY: access with a NUL-terminated path.
    (unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0).then_some(path)
}

/// The speaker's output latency for the guest (DroidVMAudio.cpp as staged publishes the boot argument
/// oneios-audio-latency=FRAMES as the device's "output latency"): what the helper measures on its stream before the
/// guest boots (the guest's speaker hands each period on as it starts, so nothing is added for the guest), unless the
/// boot arguments already say it. ONEIOS_AUDIO_PROBE=0: no probe, the kernel's default.
fn audio_latency_arg(config: &mut Config, audio: &dyn AudioBackend) {
    const KEY: &str = "oneios-audio-latency=";
    if let Some(at) = config.boot_args.find(KEY) {
        let rest = &config.boot_args[at + KEY.len()..];
        let frames = xh_core::parse::leading_u64(rest, 10).map_or(0, |(v, _)| v as u32);
        audio.told(frames);
        logi!(
            "audio: output latency {} frames ({} ms): the boot arguments' oneios-audio-latency, not measured",
            frames,
            frames / 48
        );
        return;
    }
    if std::env::var("ONEIOS_AUDIO_PROBE").is_ok_and(|v| v == "0") {
        logi!("audio: ONEIOS_AUDIO_PROBE=0: the kernel's default output latency");
        return;
    }
    // 3 s: on a dead MMAP stream the helper gives up as soon as its writer has counted 600 ms of timeouts (about a
    // second), and its fallback opens a mixer track without waiting on that track (the probe's 1.5 s are only spent on
    // a stream that reads but gives no timestamp). The old 2 s left too little room for the fallback's open.
    let frames = match audio.probe_latency(3000) {
        Ok(f) if f > 0 => f,
        Ok(_) => {
            logi!(
                "audio: speaker latency not measured ({}): the kernel's default output latency",
                xh_core::sys::strerror(libc::EIO)
            );
            return;
        }
        Err(e) => {
            logi!(
                "audio: speaker latency not measured ({}): the kernel's default output latency",
                xh_core::sys::strerror(e)
            );
            return;
        }
    };
    if add_boot_arg(&mut config.boot_args, &format!("{KEY}{frames}")).is_err() {
        loge!(
            "audio: no room in the boot arguments for oneios-audio-latency={}: the kernel's default output latency",
            frames
        );
        return;
    }
    audio.told(frames);
    logi!(
        "audio: speaker latency {} frames ({} ms) measured by the helper: oneios-audio-latency={}",
        frames,
        frames / 48,
        frames
    );
}

/// The guest codec archive (kernel/patches/oneios-hosted/codec) publishes iOS's paravirtualized VideoToolbox driver
/// with this boot argument (DroidVMVTParavirt.cpp); droidvm-media (default on) brings up the transport.
fn encoder_boot_argument(config: &mut Config) {
    if !config.boot_args.contains("droidvm-vt-paravirt=") {
        let _ = add_boot_arg(&mut config.boot_args, "droidvm-vt-paravirt=1");
    }
}

/// The encoder device over a backend, in the media pool, decoding with what `decoder` makes over the pool's host
/// mapping (2026-11-24: the helper's MediaCodec in a session, the stand-in on a PC boot; none: an encoder only).
fn encoder_device(
    slots: &mut Slots,
    machine: &mut Machine,
    pool: MediaPool,
    backend: Arc<dyn EncoderBackend>,
    decoder: impl FnOnce(PoolMem) -> Option<Arc<dyn DecodeBackend>>,
) -> bool {
    let host = crate::mem::ram(pool.pa, pool.bytes).map_or(std::ptr::null_mut(), |p| p.as_ptr());
    // SAFETY: the media pool is guest RAM mapped for the process's life (mem::map), pool.bytes long at `host`.
    let decoder = unsafe { PoolMem::new(host, pool.bytes) }.and_then(decoder);
    let (base, spi) = slots.next();
    // SAFETY: as above.
    let dev = unsafe { oneencoder::media_device::create(base, spi, Some(backend), decoder, host, pool.pa, pool.bytes) };
    if dev.is_none() {
        return false;
    }
    machine.media_pool_base = pool.pa;
    machine.media_pool_size = pool.bytes;
    slots.add(DeviceKind::Media);
    true
}

/// Minimum host interval between motion frames sent to the guest, honouring `sensors-hz` (`5..=200`, default `50` ->
/// `20_000_000 ns == motion::MIN_INTERVAL_NS`). On hosts where the sensor hub ignores the requested ODR (Samsung SSC
/// streams at ~237 Hz on SM-S928B), this ensures lowering `sensors-hz` actually caps virtio-input motion wakeups.
const fn motion_interval_ns(sensors_hz: u32) -> u64 {
    let hz = if sensors_hz < 5 {
        5
    } else if sensors_hz > 200 {
        200
    } else {
        sensors_hz
    };
    1_000_000_000 / (hz as u64)
}

/// A bridge device with its config; adds its slot.
fn bridge_device(slots: &mut Slots, config: BridgeConfig) -> bool {
    let (base, spi) = slots.next();
    let ok = bridge_dev::create(base, spi, config).is_some();
    if ok {
        slots.add(DeviceKind::Bridge);
    }
    ok
}

fn resolve_oslog_path_from(
    env_val: Option<&str>,
    session_dir: &str,
    logs_dir_exists: bool,
) -> Option<std::path::PathBuf> {
    if let Some(raw) = env_val {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "0" || trimmed.eq_ignore_ascii_case("off") {
            return None;
        }
        return Some(std::path::PathBuf::from(trimmed));
    }
    if !session_dir.is_empty() {
        return Some(std::path::PathBuf::from(session_dir).join("ioslog.log"));
    }
    if logs_dir_exists {
        return Some(std::path::PathBuf::from("logs/ioslog.log"));
    }
    None
}

fn open_oslog_sink(session_dir: &str) -> Option<Arc<bridge_dev::OsLogSink>> {
    let env_val = std::env::var("ONEIOS_OSLOG_FILE").ok();
    let path = resolve_oslog_path_from(env_val.as_deref(), session_dir, std::path::Path::new("logs").is_dir())?;
    match bridge_dev::OsLogSink::open(&path, bridge_dev::OSLOG_MAX_BYTES) {
        Ok(sink) => {
            logi!("oslog: streaming live iOS os_log to {}", path.display());
            Some(Arc::new(sink))
        }
        Err(e) => {
            loge!("oslog: {}: {}: live iOS os_log stream disabled", path.display(), xh_core::sys::error_text(&e));
            None
        }
    }
}

/// The phone's Wi-Fi or a tap or the stand-in radio as the guest's en0.
fn net_device(slots: &mut Slots, net: &NetConfig, open: onebridges::net::NetOpen) -> bool {
    let (base, spi) = slots.next();
    let ok = virtio_net::create(base, spi, net, Some(open)).is_some();
    if ok {
        slots.add(DeviceKind::Net);
    }
    ok
}

/// Stage 3 plain Ethernet (`oneios,ethernet` -> `en1`) beside `en0` (`wlan0`).
fn ethernet_device(
    slots: &mut Slots,
    net: &NetConfig,
    open: onebridges::net::NetOpen,
) -> Option<virtio_net::NetHandle> {
    let (base, spi) = slots.next();
    let (_dev, handle) = virtio_net::create_with_link(base, spi, net, Some(open), false)?;
    slots.add(DeviceKind::Ethernet);
    Some(handle)
}

impl Bridges {
    /// main.c's bridge part of boot(): every bridge the config asks for, its device in the next slot.
    pub fn start(
        &mut self,
        config: &mut Config,
        machine: &mut Machine,
        slots: &mut Slots,
        pool: MediaPool,
        pen_ic: bool,
        sensors: Option<(Arc<Hub>, Option<crate::virtio_input::InputDev>)>,
    ) -> Result<(), BootFailed> {
        self.runtime.clone_from(&config.runtime);
        // haptic-min-intensity=N (0..1000, default 0): pass to the haptics bridge before opening it (both session and
        // sim paths), without overriding an explicit ONEIOS_HAPTIC_MIN_INTENSITY in the environment.
        if config.haptic_min_intensity != 0
            && std::env::var("ONEIOS_HAPTIC_MIN_INTENSITY").ok().filter(|v| !v.is_empty()).is_none()
        {
            std::env::set_var("ONEIOS_HAPTIC_MIN_INTENSITY", config.haptic_min_intensity.to_string());
        }
        let planned = config.bridges && plan_cpus(config, machine);
        if !planned && config.cpu_pin == CpuPin::Always {
            pin_by_index(config);
        }
        let encoder_sim = config.encoder == Encoder::Sim;
        if config.bridges {
            self.start_session_bridges(config, machine, slots, pool, pen_ic, encoder_sim, sensors)?;
        }
        // The video encoder with no phone: encoder=sim, or encoder=auto with the bridges off (a PC boot: no MediaCodec
        // there, and the Android helper cannot run). The stand-in encoder runs inside xnuhost behind the same device
        // and answers each frame with a real HEVC or H.264 stream that carries the frame's own pixels uncompressed
        // (I_PCM): iOS's paravirtualized encoder, CMPhoto's HEIC writer and whoever reads the file back all run as on
        // the phone. Never in a session on the phone (the bridges on) unless encoder=sim asks for it.
        if pool.bytes != 0 && (encoder_sim || !config.bridges) {
            let stub: Arc<dyn EncoderBackend> = Arc::new(oneencoder::backend_stub::StubBackend);
            let standin = |pool| Some(Arc::new(StubDecodeBackend::new(pool)) as Arc<dyn DecodeBackend>);
            if !slots.full() && encoder_device(slots, machine, pool, stub, standin) {
                encoder_boot_argument(config);
                logi!(
                    "encoder: the stand-in encoder ({}): no MediaCodec; every frame is coded as it is (I_PCM), no compression",
                    if encoder_sim { "encoder=sim" } else { "encoder=auto with the bridges off: no phone" }
                );
            } else {
                logi!("encoder: off: no device for the stand-in encoder");
            }
        }
        // wifi=sim: a made-up radio (runtime/bridges/wifi's sim) for a boot with no phone, with the bridges on or off:
        // the guest's Wi-Fi driver and wifid get two networks to scan and join; no frame goes anywhere.
        if config.wifi == Wifi::Sim && !slots.full() {
            let net = NetConfig { guest_mac: machine.mac(Mac::Wifi), ..NetConfig::default() };
            if let Some(open) = onebridges::wifi::sim::prepare(net.guest_mac) {
                net_device(slots, &net, open);
            }
        }
        // bluetooth=sim and/or haptics=sim with the bridges off (a PC boot): a bridge device that serves only the
        // stand-ins.
        let (bt_sim, haptic_sim) = (config.bluetooth == Bluetooth::Sim, config.haptics == Haptics::Sim);
        if !config.bridges && (bt_sim || haptic_sim) && !slots.full() {
            if haptic_sim {
                self.haptic = Haptic::open_sim().map(Arc::new);
            }
            let factory: Option<devices::HciFactory> =
                bt_sim.then(|| Box::new(hci_sim::open_sim) as devices::HciFactory);
            let oslog = open_oslog_sink(&config.session);
            let bridge =
                BridgeConfig { haptic: self.haptic.clone(), hci_factory: factory, oslog, ..BridgeConfig::default() };
            if bridge_device(slots, bridge) {
                if bt_sim {
                    bt_sim_on(machine);
                }
            } else {
                logi!(
                    "{}: off: no bridge device for the stand-in's messages",
                    if bt_sim { "bluetooth" } else { "haptics" }
                );
            }
        }
        Ok(())
    }

    // (one call, from start_bridges above: the parts it starts are its arguments)
    #[allow(clippy::too_many_arguments)]
    fn start_session_bridges(
        &mut self,
        config: &mut Config,
        machine: &mut Machine,
        slots: &mut Slots,
        pool: MediaPool,
        pen_ic: bool,
        encoder_sim: bool,
        sensors: Option<(Arc<Hub>, Option<crate::virtio_input::InputDev>)>,
    ) -> Result<(), BootFailed> {
        // Bluetooth: the phone's controller through its HAL (hidl), or none (virtual). auto: hidl when the HAL is
        // registered; the HAL itself is opened only when bluetoothd connects.
        let sim = config.bluetooth == Bluetooth::Sim;
        let mut hidl = config.bluetooth == Bluetooth::Hidl;
        let mut hal = 0;
        if config.bluetooth == Bluetooth::Auto {
            hal = hci_hidl::probe();
            hidl = hal > 0;
        }
        // Haptics: the phone's force-feedback device (auto), none (off), or the stand-in actuator (sim).
        // haptics-native-impacts (config.rs checked treble, no fallback, and put oneios_native_impacts=1 in the boot
        // arguments): the bridge asks the HAL for its presets and offers OB_HAPTIC_IMPACT only when TICK, CLICK and
        // HEAVY_CLICK are there.
        haptics::set_native_impacts(config.haptics_native_impacts);
        if config.haptics_native_impacts == Some(true) {
            logi!("haptics: native impacts asked for (haptics-native-impacts=1: the vibrator HAL's presets, guest oneios_native_impacts=1)");
        }
        self.haptic = match config.haptics {
            Haptics::Sim => Haptic::open_sim(),
            Haptics::Off => None,
            Haptics::Auto => Haptic::open(None),
        }
        .map(Arc::new);
        if config.haptics == Haptics::Off {
            logi!("haptics: off (haptics=off): iOS gets no actuator");
        }
        let mut bright = brightness::Options::from_env();
        if !config.touch_sleep {
            bright.no_touch_off = true; // touch-sleep=0 (ONEIOS_TSP_OFF=0)
        }
        if config.brightness_hold_off
            && std::env::var("ONEIOS_BRIGHTNESS_HOLD_OFF").ok().filter(|v| !v.is_empty()).is_none()
        {
            bright.hold_off = true; // brightness-hold-off=1 (ONEIOS_BRIGHTNESS_HOLD_OFF=1)
        }
        if pen_ic {
            bright.pen_ic = true; // the host's pen given to the guest (ONEIOS_PEN_IC=1)
        }
        // The light: the sensor hub's front sensor when it has one (sensors=auto|ssc); with sensors=ssc and none, no light
        // at all (the rear one gives 0 lux on the S24); else the rear evdev sensor as before.
        let hub_light = sensors.as_ref().is_some_and(|(h, _)| h.has(SensorKind::Light));
        if hub_light {
            let n = sensors.as_ref().map_or(0, |(h, _)| h.found().lights);
            bright.als_external =
                Some(format!("the sensor hub's ambient_light (SSC, on change; {n} light sensor(s) there)"));
        } else if config.sensors == cfg::Sensors::Ssc {
            bright.no_als = true;
            logi!("brightness: no light sensor: sensors=ssc and the sensor hub has no ambient_light (the rear sensor is not used)");
        }
        self.brightness = Bright::open(&bright).map(Arc::new);

        if let Some(br) = &self.brightness {
            let _ = BRIGHT.set(br.clone());
            crate::input::set_power_key(Some(power_key_pressed)); // the touch IC is woken at each press
        }
        self.battery = Battery::open(&battery::Options::from_env()).map(Arc::new);
        let mut topts = thermal::Options::from_env();
        if !config.thermal_cap {
            topts.cap_off = true;
        }
        if config.thermal_cap_dwell_ms != 0 {
            topts.cap_dwell_ms = config.thermal_cap_dwell_ms;
        }
        let ceiling = config.thermal_cap_uclamp_max.unwrap_or_else(|| {
            std::env::var("ONEIOS_THERMAL_CAP_UCLAMP_MAX").ok().map_or(0, |text| cpu::parse_thermal_ceiling(&text))
        });
        set_thermal_ceiling(ceiling);
        if ceiling != 0 && !topts.cap_off {
            logi!(
                "thermal: the step keeps every core and sets uclamp.max {} on the vCPUs and the iOS threads instead \
                 (thermal-cap-uclamp-max)",
                ceiling
            );
        }
        self.thermal = Thermal::open(&topts).map(Arc::new);
        if let Some(t) = &self.thermal {
            t.on_cap(Some(Arc::new(thermal_step)));
        }
        let factory: Option<devices::HciFactory> = if hidl {
            Some(Box::new(hci_hidl::open_hidl))
        } else if sim {
            Some(Box::new(hci_sim::open_sim))
        } else {
            None
        };
        let oslog = open_oslog_sink(&config.session);
        let cell_status = Arc::new(bridge_dev::CellStatus::new(None));
        let cell_data_enabled = Arc::new(AtomicBool::new(true));
        self.cell_data_enabled = Arc::clone(&cell_data_enabled);
        let toggle_arb_tx = Arc::clone(&self.cell_arbitrator_tx);
        cell_status.on_set_data(Some(Arc::new(move |enabled| {
            cell_data_enabled.store(enabled, Release);
            if let Some(tx) = toggle_arb_tx.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
                let _ = tx.send(CellArbMsg::UserDataEnabled(enabled));
            }
        })));
        self.cell_status = Some(Arc::clone(&cell_status));
        let gnss = if config.gnss {
            if config.session_mode != cfg::SessionMode::Takeover {
                logi!("gnss: skipped (gnss=1 requires session-mode=takeover so One UI keeps IGnss)");
                None
            } else {
                let g = Arc::new(bridge_dev::GnssBridge::new(Some(ObGnssState {
                    version: OB_GNSS_PROTO_VERSION,
                    flags: OB_GNSS_STATE_AVAILABLE,
                    status: 0,
                    capabilities: 0,
                })));
                install_gnss_backend(&g);
                logi!("gnss: OB_CH_GNSS demand bridge ready (idle until locationd start)");
                Some(g)
            }
        } else {
            None
        };
        self.gnss = gnss.clone();
        let (bio_bridge, bio_service) = if config.bio {
            if config.session_mode != cfg::SessionMode::Takeover {
                logi!("bio: skipped (bio=1 requires session-mode=takeover so One UI keeps IFingerprint)");
                (None, None)
            } else {
                let bridge = bridge_dev::BioBridge::new(true);
                #[cfg(any(target_os = "android", target_os = "linux"))]
                let open_res = onebio::ifingerprint::BinderFingerprintBackend::open(None);
                #[cfg(not(any(target_os = "android", target_os = "linux")))]
                let open_res: Result<(), String> = Err("BinderFingerprintBackend unavailable on host OS".to_owned());

                let svc = match open_res {
                    #[cfg(any(target_os = "android", target_os = "linux"))]
                    Ok(backend) => {
                        let svc = onebio::BioService::new(Arc::new(backend));
                        let bio_tx_bridge = Arc::clone(&bridge);
                        svc.set_tx(Some(Arc::new(move |kind, payload| {
                            let _ = bio_tx_bridge.push(kind, payload);
                        })));
                        let bio_rx_svc = Arc::clone(&svc);
                        bridge.set_handler(Some(Arc::new(move |kind, payload| {
                            bio_rx_svc.handle_guest_message(kind, payload);
                        })));
                        logi!("bio: OB_CH_BIOMETRIC ready (IFingerprint binder session on demand)");
                        Some(svc)
                    }
                    #[cfg(not(any(target_os = "android", target_os = "linux")))]
                    Ok(_) => None,
                    Err(e) => {
                        logi!("bio: IFingerprint unavailable ({e}); keeping OB_CH_BIOMETRIC channel active");
                        None
                    }
                };
                (Some(bridge), svc)
            }
        } else {
            (None, None)
        };
        self.bio_bridge = bio_bridge.clone();
        self.bio_service = bio_service;
        let bridge = BridgeConfig {
            haptic: self.haptic.clone(),
            hci_factory: factory,
            bt_address_path: None,
            brightness: self.brightness.clone(),
            battery: self.battery.clone(),
            thermal: self.thermal.clone(),
            keystore: self.keystore.as_ref().map(super::keystore::Keystore::endpoint),
            oslog,
            cell: Some(Arc::clone(&cell_status)),
            gnss,
            bio: bio_bridge,
        };
        let have_bridge = bridge_device(slots, bridge);
        // The hub's streams: motion frames to the guest's motion device (rate-limited to `sensors-hz`, default 50 Hz,
        // so a 236 Hz sensor hub does not flood the shared virtio-input IRQ/worker and lowering `sensors-hz` takes
        // effect even when the hub ignores the requested ODR), light readings to the brightness bridge.
        if let Some((hub, motion_dev)) = sensors {
            let interval_ns = motion_interval_ns(config.sensors_hz);
            let motion: Option<MotionFn> = motion_dev.map(|dev| {
                let limiter = crate::motion::RateLimiter::new(interval_ns);
                Arc::new(move |m: &Motion| limiter.send(&dev, m)) as MotionFn
            });
            let light: Option<LightFn> = self
                .brightness
                .clone()
                .filter(|_| hub_light)
                .map(|b| Arc::new(move |mlx: u32| b.als_feed(mlx)) as LightFn);
            let enabled = |flag| have_bridge && config.boot_args.split_ascii_whitespace().any(|arg| arg == flag);
            let pressure: Option<PressureFn> = if enabled("oneios-baro=1") {
                Some(Arc::new(|pa| {
                    bridge_dev::send_sensor(onebridges::proto::OB_BRIGHT_PRESSURE, pa, 0);
                }))
            } else {
                None
            };
            let proximity: Option<ProximityFn> = if enabled("oneios-prox=1") {
                Some(Arc::new(|near, raw| {
                    bridge_dev::send_sensor(onebridges::proto::OB_BRIGHT_PROXIMITY, u32::from(near), raw);
                }))
            } else {
                None
            };
            if hub.start_with(Listeners { motion, light, pressure, proximity }) {
                logi!(
                    "sensors: streaming: {} (paused while iOS's display is off)",
                    hub.found().sensors.iter().map(|(k, ..)| k.name()).collect::<Vec<_>>().join(", ")
                );
                self.sensors = Some(hub);
            }
        }
        if self.keystore.is_some() && !have_bridge {
            loge!("keystore-tee: cannot attach the opted-in bridge device");
            return Err(BootFailed);
        }
        if sim && have_bridge {
            bt_sim_on(machine);
        } else if sim {
            logi!("bluetooth: off: no bridge device for the stand-in controller's packets");
        } else if hidl && have_bridge {
            // The phone's controller, H4 over the bridge. bluetoothd's encodings (24A446, read from the binary): 1 H4,
            // 2 H4DS, 3 H4BC, 10 virtual. Plain H4 is the one UniXNU carries to this bluetoothd over the same Skywalk
            // UART pipe (drivers/bluetooth/oneios_bt_sk.c); the boot argument bt-transport-override=N tries another.
            machine.bt_transport = 1;
            machine.bt_speed = 3_000_000;
            let address = hci::bt_address("/mnt/vendor/efs/bluetooth/bt_addr");
            machine.bt_mac = address.unwrap_or_else(|| machine.mac(Mac::Bluetooth));
            logi!(
                "bluetooth: on: the phone's controller through its HAL{}, address {}{}; the HAL is opened when bluetoothd connects",
                match hal {
                    11 => " 1.1",
                    10 => " 1.0",
                    hci_hidl::PROBE_AIDL => " (AIDL)",
                    _ => "",
                },
                mac_text(&machine.bt_mac),
                if address.is_some() { "" } else { " (made up: /mnt/vendor/efs/bluetooth/bt_addr not read)" }
            );
        } else if hidl {
            logi!("bluetooth: off: no bridge device for the controller's packets");
        } else {
            logi!(
                "bluetooth: off ({}): iOS gets no controller{}",
                config.bluetooth,
                if config.bluetooth == Bluetooth::Virtual {
                    "; bluetooth=hidl in xnuhost.conf (or --bluetooth hidl) for the phone's"
                } else {
                    ""
                }
            );
        }

        // The network: the phone's Wi-Fi. wlan0 is iOS's for the session (docs/hardware.md section 3): en0 has wlan0's
        // address, frames go between them as they are, scans and joins go to the vendor's Wi-Fi stack; no NAT.
        // wifi=tap: the old route (a tap and oneios-net.sh's NAT), for a bench.
        let mut net = NetConfig { guest_mac: machine.mac(Mac::Wifi), ..NetConfig::default() }; // en0 (the tap's)

        // What the phone had at the switch (a lasting line), and with ONEIOS_WIFI_CELL_IF_NO_WIFI=1 (the S25 Ultra row)
        // wifi=auto becomes wifi=cell over mobile data when One UI had no Wi-Fi connection but mobile data had an address.
        let ipv4 = host_ipv4();
        logi!(
            "net: the phone's IPv4 interfaces at the start: {}",
            if ipv4.is_empty() {
                "none".to_owned()
            } else {
                ipv4.iter().map(|(n, a)| format!("{n} {a}")).collect::<Vec<_>>().join(", ")
            }
        );
        let s25u = is_s25_ultra(config);
        let cell_if_no_wifi = env_or_conf_default(config.wifi_cell_if_no_wifi, "ONEIOS_WIFI_CELL_IF_NO_WIFI", s25u);
        let cell_iradio = env_or_conf_default(config.cell_iradio, "ONEIOS_CELL_IRADIO", s25u);
        let apn_override = (!config.cell_apn.is_empty()).then_some(config.cell_apn.as_str());
        let mut wifi = config.wifi;
        let mut up_uplink: Option<String> = None;
        let mut cell_probed: Option<String> = None;
        // wifi-cell-if-no-wifi=1 in xnuhost.conf (`phone conf set`), else ONEIOS_WIFI_CELL_IF_NO_WIFI=1, or true by
        // default on galaxy-s25-ultra (leaving galaxy-s24-ultra's default off).
        if wifi == Wifi::Auto {
            if let Some(mobile) = mobile_instead_of_wifi(&ipv4) {
                if cell_if_no_wifi {
                    logi!(
                        "wifi: One UI had no Wi-Fi connection and mobile data on {mobile}: iOS gets the made-up network \
                         over it (wifi=cell; {}); with Wi-Fi connected before the switch, the Wi-Fi chip",
                        if config.wifi_cell_if_no_wifi.is_some() {
                            "wifi-cell-if-no-wifi=1"
                        } else if s25u {
                            "galaxy-s25-ultra default"
                        } else {
                            "ONEIOS_WIFI_CELL_IF_NO_WIFI=1"
                        }
                    );
                    up_uplink = Some(mobile); // passed only to initial `up` so `follow` tracks future switches
                    wifi = Wifi::Cell;
                } else {
                    logi!(
                        "wifi: One UI had no Wi-Fi connection but mobile data on {mobile}: iOS gets the Wi-Fi chip and no \
                         data until it joins a network; wifi-cell-if-no-wifi=1 (phone conf set) gives it the mobile data"
                    );
                }
            } else if !ipv4.iter().any(|(n, _)| n.starts_with("wlan")) && cell_if_no_wifi && cell_iradio {
                // If com.android.phone exit cleared Linux IPv4 while rild kept an active IPv4 data call, recover it.
                let (_, probed_uplink) = self.start_cell(&cell_status, true, false, apn_override);
                if let Some(client) = &self.cell {
                    let st = client.state();
                    if let Some(dc) = st
                        .data_calls
                        .iter()
                        .find(|d| d.active.is_up() && valid_net_ifname(&d.ifname) && d.ipv4_addr_cidr().is_some())
                    {
                        self.cell_route_cleanup = ensure_data_call_link(dc, &ipv4);
                        let refreshed = host_ipv4();
                        let clat = format!("v4-{}", dc.ifname);
                        up_uplink = if refreshed.iter().any(|(n, _)| n == &clat) {
                            Some(clat)
                        } else if refreshed.iter().any(|(n, _)| n == &dc.ifname) {
                            Some(dc.ifname.clone())
                        } else {
                            probed_uplink
                        };
                        let dns = dc.ipv4_dns();
                        if !dns.is_empty() {
                            onebridges::net::set_dns_servers(&dns);
                        }
                        if let Some(mtu) = dc.effective_mtu_v4() {
                            onebridges::net::set_tap_mtu(mtu);
                        }
                        logi!(
                            "wifi: recovered active IRadioData uplink {} for wifi=cell",
                            up_uplink.as_deref().unwrap_or(dc.ifname.as_str())
                        );
                        wifi = Wifi::Cell;
                    }
                }
                cell_probed = up_uplink.clone();
            }
        }
        match wifi {
            Wifi::Tap => {
                net.dns_relay = true; // the guest's DNS through xnuhost's own socket (onebridges::net DnsRelay)
                if net_device(slots, &net, Net::tap_opener()) {
                    net_script(&config.runtime, "up"); // address, forwarding and NAT; undone at stop
                    self.net_up = net_follow(&config.runtime);
                }
            }
            Wifi::Cell => {
                // The phone's uplink as a made-up, already-joined network with no 802.11 (wifi::cell): iOS's
                // configd leases an address from the bridge and its frames go to the tap and oneios-net.sh's NAT,
                // so data works over mobile data when there is no Wi-Fi (or when wifi=cell is explicit).
                let cell_iface = if self.cell.is_none() {
                    self.start_cell(&cell_status, cell_iradio, true, apn_override).1
                } else {
                    cell_probed
                };
                let initial_uplink = up_uplink.or(cell_iface).or_else(|| mobile_uplink_from_ipv4(&host_ipv4()));
                net.dns_relay = true;
                let open = onebridges::wifi::cell::prepare(net.guest_mac);
                if net_device(slots, &net, open) {
                    net_script_with_uplink(&config.runtime, "up", initial_uplink.as_deref());
                    self.net_up = net_follow(&config.runtime);
                }
            }
            Wifi::Auto => {
                let session = Some(config.session.as_str()).filter(|s| !s.is_empty());
                let wifi_iface = if onebridges::hw::select(Bridge::Wifi, Backend::Unset) == Backend::Treble {
                    let found = onebridges::hw::treble::discover_wifi_iface("").unwrap_or_else(|| "wlan0".to_owned());
                    if found != "wlan0" {
                        logi!("wifi: treble: discovered primary STA interface {found}");
                    }
                    found
                } else {
                    "wlan0".to_owned()
                };
                if let Some((open, mac)) = onebridges::wifi::wlan::prepare(&wifi_iface, session) {
                    net.guest_mac = mac; // the Wi-Fi's is wlan0's
                    if config.wifi_mac == cfg::WifiMac::Host {
                        machine.wifi_mac = Some(mac);
                    }
                    if net_device(slots, &net, open) {
                        self.wifi_up = true;
                        // iOS 27's wifip2pd rejects AirDrop/AWDL XPC clients with "virtual machine does not support
                        // Wi-Fi" when kern.hv_vmm_present is 1 (observed live on SM-S928B v0.1.47, 2026-11-28), and
                        // airplayd requires the same to bring up Bonjour/AWDL AirPlay discovery (Batch 12, 2026-12-03).
                        for (daemon, why) in [
                            ("wifip2pd", "AirDrop/AWDL XPC stays enabled"),
                            ("airplayd", "AirPlay discovery stays enabled"),
                        ] {
                            match cfg::boot_args_hide_vmm_add(&mut config.boot_args, cfg::BOOT_ARGS_SIZE, daemon) {
                                Ok(added) => logi!(
                                    "wifi: {daemon} is not told of the VM (owner-hide-vmm{}): {why}",
                                    if added { " gets it" } else { " has it" }
                                ),
                                Err(_) => loge!(
                                    "wifi: no room in the boot arguments for owner-hide-vmm={daemon}: {daemon} refuses features in a VM"
                                ),
                            }
                        }
                    } else {
                        machine.wifi_mac = None;
                        onebridges::wifi::wlan::close();
                    }
                }
                if cell_iradio && self.cell.is_none() {
                    // Populate Stage 4 OB_CH_CELL SIM/signal/operator/baseband telemetry on S25U even when Wi-Fi owns en0.
                    let _ = self.start_cell(&cell_status, true, false, apn_override);
                }
                if self.wifi_up && cell_iradio && !slots.full() && env_or_conf_default(None, "ONEIOS_CELL_EN1", true) {
                    let eth_mac = machine.mac(Mac::Ethernet);
                    let eth_net = NetConfig {
                        guest_mac: eth_mac,
                        dns_relay: true,
                        pdp_raw_ip: config.cell_pdp,
                        ..NetConfig::default()
                    };
                    if let Some(en1) = ethernet_device(slots, &eth_net, Net::tap_opener()) {
                        let base_cell = cell_status.get().unwrap_or_default();
                        let initial_radio = self.cell.as_ref().map(|c| c.state());
                        let data_profile =
                            self.cell_profile.clone().unwrap_or_else(|| onecell::iradio::DataProfileInfo::internet(""));
                        let ctx = ArbitratorCtx {
                            en1,
                            runtime: config.runtime.clone(),
                            cell: self.cell.clone(),
                            cell_status: Arc::clone(&cell_status),
                            base_cell,
                            data_profile,
                            imsi_prefix: self.cell_imsi_prefix.clone(),
                            ims_cid: Arc::clone(&self.cell_ims_cid),
                            cell_prefer: env_or_conf_default(None, "ONEIOS_CELL_PREFER", false),
                            cell_pdp: config.cell_pdp,
                            cell_fresh_pdu: config.cell_fresh_pdu,
                            fresh_pdu_cycled: false,
                            pdp_seq: 0,
                            user_data_enabled: self.cell_data_enabled.load(Acquire),
                            net_up: Arc::clone(&self.net_up_dynamic),
                            route_cleanup: Arc::clone(&self.cell_arb_cleanup),
                            wifi_joined: false,
                            last_uplink: None,
                            last_v6_only_ifname: None,
                            last_setup_attempt: None,
                            last_signal_poll: None,
                            last_skip_reason: None,
                            last_net_changes: initial_radio.as_ref().map_or(0, |s| s.network_state_changes),
                            last_sim_changes: initial_radio.as_ref().map_or(0, |s| s.sim_status_changes),
                            deactivated_for_user: false,
                            sim_manager: Arc::clone(&self.cell_sim_manager),
                            slot_probes: Arc::clone(&self.cell_slot_probes),
                            props_map: Arc::clone(&self.cell_props_map),
                            ims_reg_state: Arc::clone(&self.cell_ims_reg_state),
                            ims_msisdn: Arc::clone(&self.cell_ims_msisdn),
                        };
                        if let Some(arb) = CellUplinkArbitrator::start(ctx) {
                            let arb_tx = arb.tx.clone();
                            *self.cell_arbitrator_tx.lock().unwrap_or_else(PoisonError::into_inner) =
                                Some(arb_tx.clone());
                            onebridges::wifi::wlan::set_link_watch(Some(Arc::new(move |joined| {
                                let _ = arb_tx.send(CellArbMsg::WifiJoined(joined));
                            })));
                            self.cell_arbitrator = Some(arb);
                            logi!(
                                "cell: on: Stage 3 {} ({}, {}) beside Wi-Fi (en0); uplink arbitration active",
                                if config.cell_pdp { "pdp_ip0 raw-IP" } else { "Ethernet" },
                                if config.cell_pdp { "pdp_ip0" } else { "en1" },
                                mac_text(&eth_mac)
                            );
                        }
                    }
                }
            }
            Wifi::Off => logi!("wifi: off (wifi=off): iOS gets no network device"),
            Wifi::Sim => {}
        }

        let want_cell_sms = cell_ipc_opts_in(
            config.cell_sms,
            config.given("cell-sms"),
            &config.boot_args,
            "oneios-cell-sms=1",
            "oneios-cell-sms=0",
            "ONEIOS_CELL_SMS",
        );
        let want_cell_voice = cell_ipc_opts_in(
            config.cell_voice,
            config.given("cell-voice"),
            &config.boot_args,
            "oneios-cell-voice=1",
            "oneios-cell-voice=0",
            "ONEIOS_CELL_VOICE",
        );
        if have_bridge && (want_cell_sms || want_cell_voice) {
            self.start_cell_sms_voice(config, &cell_status, want_cell_sms, want_cell_voice, apn_override);
        }
        if have_bridge {
            self.install_cell_ipc_handler(&cell_status);
            if config.cell_baseband {
                self.install_cell_qmux_handler(&cell_status);
            }
        }

        // Sound: the helper's stream (bin/oneios-audio), else silence.
        let audio: Arc<dyn AudioBackend> =
            match runtime_path(&config.runtime, "oneios-audio").and_then(|p| AudioHelper::spawn(&p)) {
                Some(h) => {
                    let h = Arc::new(h);
                    self.audio = Some(Arc::clone(&h));
                    h
                }
                None => Arc::new(NullAudio),
            };
        let (base, spi) = slots.next();
        if virtio_snd::create(base, spi, audio.clone()).is_some() {
            slots.add(DeviceKind::Snd);
            audio_latency_arg(config, audio.as_ref());
        }

        // The camera: a helper process (Android's camera libraries are shared libraries) that opens a camera only when
        // the guest asks. ONEIOS_CAMERA=0 leaves it out; ONEIOS_CAMERA_BACKEND picks its back end (auto).
        let camera_off = std::env::var("ONEIOS_CAMERA").is_ok_and(|v| v == "0");
        if !slots.full() && !camera_off {
            if let Some(helper) = runtime_bin(&config.runtime, "oneios-camera") {
                onebridges::hw::select(Bridge::Camera, Backend::Unset);
                let backend = std::env::var("ONEIOS_CAMERA_BACKEND").ok();
                self.camera = Camera::helper(&helper, backend.as_deref()).map(Arc::new);
                if let Some(cam) = &self.camera {
                    let (base, spi) = slots.next();
                    if onecamera::virtio_camera::create(base, spi, Some(cam.clone())).is_some() {
                        slots.add(DeviceKind::Camera);
                    }
                }
            }
        }

        // The video encoder (encoder=auto): the "droidvm,virtio-media" device over Android's MediaCodec, for iOS's
        // paravirtualized VideoToolbox encoder (HEIC still images, then video). Off by default until a phone session
        // proves it; both samsung and treble use MediaCodec, so one backend serves both. Its V4L2 buffers live in the
        // media pool carved above. (encoder=sim: the stand-in, in start.)
        if pool.bytes != 0 && !encoder_sim {
            match runtime_bin(&config.runtime, "oneios-encoder").filter(|_| !slots.full()) {
                Some(helper) => {
                    onebridges::hw::select(Bridge::Encoder, Backend::Unset);
                    let helper = oneencoder::backend_helper::HelperBackend::new(&helper);
                    // the decoder's pictures go straight into the pool: the helper maps it from the RAM's memfd
                    let m = crate::mem::state();
                    if m.fd >= 0 && pool.pa >= m.fd_phys {
                        helper.set_pool(m.fd, pool.pa - m.fd_phys, pool.bytes);
                    }
                    let decoder = Some(helper.clone() as Arc<dyn DecodeBackend>);
                    let backend: Arc<dyn EncoderBackend> = helper;
                    if encoder_device(slots, machine, pool, backend, |_| decoder) {
                        encoder_boot_argument(config);
                    }
                }
                None => logi!(
                    "encoder: off: {}",
                    if slots.full() {
                        "no device slot left"
                    } else {
                        "no bin/oneios-encoder in the runtime (the MediaCodec helper)"
                    }
                ),
            }
        }
        Ok(())
    }

    /// The cameras iOS is told about (the loader's /arm-io/isp and /product/camera): the roles the helper lists.
    /// MobileGestalt answers still-camera and the facing ones once and keeps them in its cache, so they must be in the
    /// tree from the first boot: the list is waited for here, asleep (the phone, 2026-11-22: it came 170 ms after the
    /// helper's start, 115 ms after the tree had been placed), at most 3 s. No list, or no camera in it: no nodes.
    pub fn describe_cameras(&self, config: &mut Config, machine: &mut Machine) {
        let Some(camera) = &self.camera else { return };
        let list = camera.list(onecamera::proto::OC_MAX_CAMERAS as usize, Duration::from_millis(3000));
        for c in &list {
            if c.role == OC_ROLE_FRONT {
                machine.cameras |= xm::CAMERA_FRONT;
            } else if (OC_ROLE_WIDE..=OC_ROLE_TELE5).contains(&c.role) {
                machine.cameras |= xm::CAMERA_REAR;
            }
        }
        let rear = machine.cameras & xm::CAMERA_REAR != 0;
        let front = machine.cameras & xm::CAMERA_FRONT != 0;
        logi!(
            "camera: iOS is told of {}{}{} ({} cameras from the helper)",
            if rear { "a rear camera" } else { "" },
            if rear && front { " and " } else { "" },
            if front {
                "a front camera"
            } else if machine.cameras != 0 {
                ""
            } else {
                "no camera"
            },
            list.len()
        );
        if machine.cameras != 0 {
            Self::camera_identity(config, machine);
        }
    }

    /// With the cameras (main.c, 2026-11-23): 24A446's CMCapture in a VM (FigCaptureIsRunningInVirtualization:
    /// kern.hv_vmm_present) takes the "external camera replaces built-in" path: -[BWFigCaptureDevice
    /// initWithFigCaptureDevice:deviceID:] drops every Back, BackTelephoto and BackSuperWide stream, so no back source
    /// opens and the Camera app stays black (the phone, 2026-11-23: "unable to find a stream with port type PortTypeBack",
    /// err -12780). The kernel's per-process owner-hide-vmm tells only cameracaptured (every caller of the check is in
    /// it) that it is not in one; bluetoothd and the others keep the VM.
    fn camera_identity(config: &mut Config, machine: &mut Machine) {
        let hide = config.camera_vm == CameraVm::Hide;
        let added = if hide {
            cfg::boot_args_hide_vmm_add(&mut config.boot_args, cfg::BOOT_ARGS_SIZE, "cameracaptured")
        } else {
            Ok(false)
        };
        match added {
            Err(_) => loge!(
                "camera: no room in the boot arguments for owner-hide-vmm=cameracaptured: CMCapture drops the back cameras in a VM"
            ),
            Ok(added) if hide => logi!(
                "camera: cameracaptured is not told of the VM (owner-hide-vmm{}): CMCapture keeps the back cameras only outside one",
                if added { " gets it" } else { " has it" }
            ),
            Ok(_) => logi!("camera: camera-vm=show: cameracaptured sees the VM, and CMCapture drops the back cameras"),
        }
        // /product unique-model (camera-model=): MobileGestalt's HWModelDescriptionForCamera, which both CMCapture's
        // folder and AVGestalt's table go by. The default is in no AVGestalt table (VirtualAudio starts; the kernel,
        // hosted 0088, shows CMCapture.framework/<name less AP> as a link to V54); V54AP stops all audio
        // (docs/hardware.md 7).
        machine.unique_model = Some(config.camera_model.clone());
        let v54 = config.camera_model == "V54AP";
        logi!(
            "camera: unique-model {} (camera-model=): CMCapture's tables {}, AVGestalt {}",
            config.camera_model,
            if v54 { "in V54" } else { "through the kernel's link to V54" },
            if v54 {
                "answers V54's (its webcam subport stops VirtualAudio)"
            } else {
                "has no entry (VirtualAudio builds no webcam subport)"
            }
        );
    }

    /// Every 60 s: the haptics' counters when they moved (docs/booter.md "Health lines"). Before, they were one line at
    /// the stop only, so a session that ended by a kill or a panic said nothing of what iOS asked of the motor.
    pub fn haptic_tick(&self) {
        let Some(h) = &self.haptic else { return };
        let now = super::mono_s();
        let mut shown = self.haptic_shown.lock().unwrap_or_else(|e| e.into_inner());
        let Some((last, was)) = shown.as_ref() else {
            *shown = Some((now, haptics::HapticStats::default()));
            return;
        };
        if now - last < 60 {
            return;
        }
        let s = h.stats();
        if s != *was {
            logi!(
                "haptics: {} s: +{} requests (+{} vibrate, +{} stop, +{} impacts), +{} played, +{} failed",
                now - last,
                (s.vib + s.stop + s.impacts).wrapping_sub(was.vib + was.stop + was.impacts),
                s.vib.wrapping_sub(was.vib),
                s.stop.wrapping_sub(was.stop),
                s.impacts.wrapping_sub(was.impacts),
                s.played.wrapping_sub(was.played),
                s.failed.wrapping_sub(was.failed)
            );
        }
        *shown = Some((now, s));
    }

    /// The stop: each bridge closed, the phone's state as it was.
    pub fn close(&mut self) {
        if let Some(bio) = self.bio_bridge.take() {
            bio.set_handler(None);
            bio.set_sender(None);
        }
        if let Some(svc) = self.bio_service.take() {
            svc.shutdown();
        }
        self.keystore.take();
        // The bridge device holds Arcs of the bridges for the process's life and the exit runs no destructor: what
        // main.c's br_*_close did is done here, explicitly.
        if let Some(s) = self.sensors.take() {
            s.close(); // every stream stopped on the hub, its sockets closed
        }
        if let Some(h) = self.haptic.take() {
            h.shutdown(); // the counters' line, then the motor stopped
        }
        if let Some(c) = self.camera.take() {
            c.close(); // the helper closes the camera and exits
        }
        if let Some(a) = self.audio.take() {
            let _ = a.stop(true);
            let _ = a.stop(false);
            let pid = a.pid();
            drop(a);
            if pid > 0 {
                // SAFETY: our audio helper child process (spawned by AudioHelper::spawn).
                unsafe { libc::kill(pid, libc::SIGTERM) };
                reap_child_bounded(pid, 250, "oneios-audio");
            }
        }
        if let Some(b) = self.brightness.take() {
            b.shutdown(); // One UI's backlight level again, the touch and pen ICs awake, the light sensor as it was
        }
        self.battery = None; // read only: the worker stops
        self.thermal = None; // read only; the step was affinities/clamps of our own threads
        cpu::THERMAL_UCLAMP_MAX.store(1024, Release);
        onebridges::wifi::wlan::set_link_watch(None);
        *self.cell_arbitrator_tx.lock().unwrap_or_else(PoisonError::into_inner) = None;
        if let Some(arb) = self.cell_arbitrator.take() {
            arb.shutdown();
        }
        if self.wifi_up {
            onebridges::wifi::wlan::close(); // the network left, the supplicant and wlan0 as One UI left them
        }
        if self.net_up || self.net_up_dynamic.load(Acquire) {
            net_script(&self.runtime, "down");
        }
        if let Some(status) = &self.cell_status {
            status.on_qmux_tx(None);
            status.set_ipc_handler(None);
            status.on_set_data(None);
            status.listen(None);
        }
        if let Some(cell) = &self.cell {
            cell.on_state_change(None);
        }
        if let Some((lock, cv)) = self.cell_voice_stop.take().as_deref() {
            *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
            cv.notify_all();
        }
        if let Some(mut ipc_worker) = self.cell_ipc_worker.take() {
            ipc_worker.shutdown();
        }
        if let Some(h) = self.cell_voice_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.cell_rtp_thread.take() {
            let _ = h.join();
        }
        if let Some(hook) = self.cell_voice_audio_hook.take() {
            hook.shutdown();
        }
        if let Some(mut pub_worker) = self.cell_radio_pub.take() {
            pub_worker.shutdown();
        }
        if let Some(sms) = &self.cell_sms_bridge {
            sms.core().nack_pending_on_shutdown();
        }
        drop(self.cell_voice_bridge.take());
        if let Some(guard) = self.cell_ims_route_cleanup.lock().unwrap_or_else(PoisonError::into_inner).take() {
            guard.teardown();
        }
        if let Some(guard) = self.cell_route_cleanup.take() {
            guard.teardown();
        }
        if let Some(guard) = self.cell_arb_cleanup.lock().unwrap_or_else(PoisonError::into_inner).take() {
            guard.teardown();
        }
        if let Some(gnss) = self.gnss.take() {
            gnss.stop_if_running();
            gnss.set_backend(None);
        }
        if let Some(cell) = self.cell.take() {
            cell.on_state_change(None);
            cell.close(); // detach IRadio* callbacks cleanly before One UI's com.android.phone restarts
        }
        if let Some(sms) = self.cell_sms_bridge.take() {
            sms.close(); // joins RX/TX threads after cell.close() closes the SMS RX channel
        }
        self.cell_status.take();
    }
}

impl Drop for Bridges {
    fn drop(&mut self) {
        if let Some(bio) = self.bio_bridge.take() {
            bio.set_handler(None);
            bio.set_sender(None);
        }
        if let Some(svc) = self.bio_service.take() {
            svc.shutdown();
        }
    }
}

/// `<runtime>/bin/<name>` (existence is the helper's to say).
fn runtime_path(runtime: &str, name: &str) -> Option<String> {
    (!runtime.is_empty()).then(|| format!("{runtime}/bin/{name}"))
}

/// Whether a bridge's request for the guest to shut down could be sent (the return's graceful path).
pub fn request_shutdown() -> bool {
    devices::request_shutdown()
}

#[cfg(test)]
mod tests {
    use super::{
        clamp_for_own_uclamp, motion_interval_ns, resolve_oslog_path_from, vcpu_ceiling_setattr,
        SCHED_FLAG_UCLAMP_BOTH, SCHED_FLAG_UCLAMP_MAX,
    };
    use crate::cpu;
    use std::path::PathBuf;

    #[test]
    fn thermal_ceiling_uclamp_helpers() {
        // Uncapped (1024): requested floors pass through unchanged.
        assert_eq!(clamp_for_own_uclamp(0, 1024), 0);
        assert_eq!(clamp_for_own_uclamp(897, 1024), 897);
        assert_eq!(clamp_for_own_uclamp(1024, 1024), 1024);

        // 64-aligned ceiling (448, S24 Ultra A/B value): floors > 448 clamp to 448; <= 448 pass through.
        assert_eq!(clamp_for_own_uclamp(1024, 448), 448);
        assert_eq!(clamp_for_own_uclamp(897, 448), 448);
        assert_eq!(clamp_for_own_uclamp(448, 448), 448);
        assert_eq!(clamp_for_own_uclamp(384, 448), 384);
        assert_eq!(clamp_for_own_uclamp(0, 448), 0);

        // Non-64-aligned ceiling (500, 50): quantized result must NEVER round up past `hi`.
        for hi in [1, 50, 63, 64, 448, 450, 500, 1023, 1024] {
            for lo in [0, 1, 32, 64, 384, 448, 450, 512, 768, 897, 1024] {
                let c = clamp_for_own_uclamp(lo, hi);
                assert!(c <= hi, "clamped {c} > hi {hi} for lo {lo}");
                assert!(
                    cpu::quantize_uclamp(c) <= hi,
                    "quantize_uclamp({c}) = {} > hi {hi} for lo {lo}",
                    cpu::quantize_uclamp(c)
                );
            }
        }

        // Lowering ceiling: must pass UTIL_CLAMP_MIN | UTIL_CLAMP_MAX atomically with lo <= hi.
        assert_eq!(vcpu_ceiling_setattr(448, 1024), (SCHED_FLAG_UCLAMP_BOTH, 448, 448));
        assert_eq!(vcpu_ceiling_setattr(448, 897), (SCHED_FLAG_UCLAMP_BOTH, 448, 448));
        assert_eq!(vcpu_ceiling_setattr(448, 384), (SCHED_FLAG_UCLAMP_BOTH, 384, 448));
        assert_eq!(vcpu_ceiling_setattr(448, 0), (SCHED_FLAG_UCLAMP_BOTH, 0, 448));
        assert_eq!(vcpu_ceiling_setattr(500, 768), (SCHED_FLAG_UCLAMP_BOTH, 448, 500));

        // Lifting ceiling: UTIL_CLAMP_MAX alone (cannot EINVAL, preserves concurrent own_uclamp).
        assert_eq!(vcpu_ceiling_setattr(1024, 448), (SCHED_FLAG_UCLAMP_MAX, 0, 1024));
        assert_eq!(vcpu_ceiling_setattr(1024, 0), (SCHED_FLAG_UCLAMP_MAX, 0, 1024));
    }

    #[test]
    fn motion_rate_limiter_honors_sensors_hz() {
        assert_eq!(motion_interval_ns(50), crate::motion::MIN_INTERVAL_NS);
        assert_eq!(motion_interval_ns(25), 40_000_000);
        assert_eq!(motion_interval_ns(20), 50_000_000);
        assert_eq!(motion_interval_ns(10), 100_000_000);
        assert_eq!(motion_interval_ns(0), 200_000_000); // clamped to 5 Hz
        assert_eq!(motion_interval_ns(500), 5_000_000); // clamped to 200 Hz
    }

    #[test]
    fn oslog_path_resolution() {
        assert_eq!(
            resolve_oslog_path_from(Some("/tmp/custom.log"), "/data/local/tmp/oneios/session", true),
            Some(PathBuf::from("/tmp/custom.log"))
        );
        assert_eq!(resolve_oslog_path_from(Some(""), "/data/local/tmp/oneios/session", true), None);
        assert_eq!(resolve_oslog_path_from(Some("0"), "/data/local/tmp/oneios/session", true), None);
        assert_eq!(resolve_oslog_path_from(Some("off"), "/data/local/tmp/oneios/session", true), None);
        assert_eq!(resolve_oslog_path_from(Some("OFF"), "/data/local/tmp/oneios/session", true), None);
        assert_eq!(
            resolve_oslog_path_from(None, "/data/local/tmp/oneios/session", true),
            Some(PathBuf::from("/data/local/tmp/oneios/session/ioslog.log"))
        );
        assert_eq!(resolve_oslog_path_from(None, "", true), Some(PathBuf::from("logs/ioslog.log")));
        assert_eq!(resolve_oslog_path_from(None, "", false), None);
    }
}

#[cfg(test)]
mod uplink_tests {
    use super::{
        cell_startup_line, cell_state_from_snapshot, cell_state_merge_radio, mobile_instead_of_wifi, parse_ipv4,
    };
    use onebridges::proto::*;

    #[test]
    fn cell_startup_line_summarises_mobile_data_and_nosim() {
        let gp = "[gsm.sim.state]: [READY,ABSENT]\n[gsm.network.type]: [NR,Unknown]\n\
                  [persist.radio.multisim.config]: [dsds]\n[ril.data.intfprefix]: [rmnet_data]\n\
                  [gsm.version.baseband]: [S928BXXS6EZJ1,S928BXXS6EZJ1]\n";
        let route = "1.1.1.1 dev rmnet_data2 table rmnet_data2 src 10.120.7.33 uid 0\n";
        let route_v6 = "2606:4700:4700::1111 from :: dev rmnet_data2 table rmnet_data2 src 2607:fb90::1 uid 0\n";
        let line = cell_startup_line(gp, route, route_v6);
        assert!(line.starts_with("cell: SIM1 ready, NR; SIM2 absent (dsds);"), "{line}");
        assert!(line.contains("wifi=cell: over mobile data (rmnet_data2, SIM1 NR)"), "{line}");
        assert!(line.contains("baseband S928BXXS6EZJ1"), "{line}");
        assert!(line.contains("(dual-stack)"), "{line}");

        // IPv6-only mobile uplink (no IPv4/464XLAT): reported explicitly instead of silently saying no uplink.
        let v6_only = cell_startup_line(gp, "RTNETLINK answers: Network is unreachable\n", route_v6);
        assert!(v6_only.contains("rmnet_data2"), "{v6_only}");
        assert!(v6_only.contains("IPv6 only"), "{v6_only}");

        let nosim = "[gsm.sim.state]: [ABSENT,ABSENT]\n[persist.radio.multisim.config]: [dsds]\n";
        let none = cell_startup_line(nosim, "RTNETLINK answers: Network is unreachable\n", "");
        assert!(none.contains("wifi=cell: no uplink: no SIM"), "{none}");
    }

    #[test]
    fn cell_state_snapshot_and_radio_merge_zero_pii() {
        let gp = "[gsm.sim.state]: [ABSENT,READY]\n[gsm.network.type]: [Unknown,NR]\n\
                  [gsm.operator.alpha]: [,Carrier5G]\n[gsm.version.baseband]: [S938USQUDDZJB,S938USQUDDZJB]\n\
                  [persist.radio.multisim.config]: [dsds]\n[ril.data.intfprefix]: [rmnet_data]\n";
        let route_v4 = "1.1.1.1 dev v4-rmnet_data2 table rmnet_data2 src 192.0.0.4 mtu 1280 uid 0\n";
        let route_v6 = "2606:4700:4700::1111 from :: dev rmnet_data2 table rmnet_data2 src 2607:fb90::1 uid 0\n";
        let snap = onecell::Snapshot::parse_session_with_v6(gp, route_v4, route_v6);
        let base = cell_state_from_snapshot(&snap);
        assert_eq!(base.version, OB_CELL_PROTO_VERSION);
        assert_eq!(base.active_slot, 2);
        assert_eq!(base.slot_count, 2);
        assert_eq!(base.sim_state, OB_CELL_SIM_READY);
        assert_eq!(base.reg_state, OB_CELL_REG_HOME);
        assert_eq!(base.rat, OB_CELL_RAT_5G_NR);
        assert_eq!(base.bars, 0);
        assert_eq!(base.signal_dbm, OB_CELL_SIGNAL_UNKNOWN);
        assert_eq!(&base.operator_name[..9], b"Carrier5G");
        assert!(base.operator_name[9..].iter().all(|&b| b == 0));
        assert_eq!(&base.baseband_version[..13], b"S938USQUDDZJB");
        assert!(base.baseband_version[13..].iter().all(|&b| b == 0));
        assert_ne!(base.flags & OB_CELL_FLAG_SIM_PRESENT, 0);
        assert_ne!(base.flags & OB_CELL_FLAG_SIM_READY, 0);
        assert_ne!(base.flags & OB_CELL_FLAG_DATA_CONNECTED, 0);
        assert_ne!(base.flags & OB_CELL_FLAG_RADIO_ON, 0);
        assert_ne!(base.flags & OB_CELL_FLAG_DUAL_SIM, 0);
        assert_ne!(base.flags & OB_CELL_FLAG_XLAT464, 0);
        assert_ne!(base.flags & OB_CELL_FLAG_DATA_ENABLED, 0);

        // Live IRadio* state refines eSIM flag, roaming, signal bars/dBm, RAT, and operator name (never PLMN/PII).
        use onecell::iradio::*;
        let radio = onecell::client::RadioSlotState {
            slot: Some(RadioSlot::Slot2),
            radio_state: RadioState::On,
            baseband_version: Some("S938USQUDDZJC".into()),
            card: Some(CardStatus {
                card_state: CardState::Present,
                gsm_umts_app_index: 0,
                applications: vec![AppStatus { app_state: AppState::Ready, ..Default::default() }],
                has_iccid: true,
                has_eid: true,
                ..Default::default()
            }),
            operator: Some(OperatorInfo {
                long_name: "Test Carrier Long".into(),
                short_name: "TestCar".into(),
                plmn: "310260".into(),
            }),
            data_reg: Some(RegStateResult {
                reg_state: RegState::RegRoaming,
                rat: RadioTech::LteCa,
                reason_for_denial: 0,
                registered_plmn: "310260".into(),
            }),
            signal: Some(SignalStrength {
                nr: NrSignalStrength { ss_rsrp: 90, ..Default::default() },
                ..Default::default()
            }),
            data_calls: vec![SetupDataCallResult { active: DataCallActive::Active, ..Default::default() }],
            ..Default::default()
        };
        let merged = cell_state_merge_radio(&base, &radio);
        assert_eq!(merged.active_slot, 2);
        assert_eq!(merged.slot_count, 2);
        assert_eq!(merged.sim_state, OB_CELL_SIM_READY);
        assert_eq!(merged.reg_state, OB_CELL_REG_ROAMING);
        assert_eq!(merged.rat, OB_CELL_RAT_LTE_CA);
        assert_eq!(merged.bars, 3);
        assert_eq!(merged.signal_dbm, -90);
        assert_ne!(merged.flags & OB_CELL_FLAG_ESIM, 0);
        assert_ne!(merged.flags & OB_CELL_FLAG_ROAMING, 0);
        assert_ne!(merged.flags & OB_CELL_FLAG_XLAT464, 0);
        assert_eq!(&merged.operator_name[..7], b"TestCar");
        assert!(merged.operator_name[7..].iter().all(|&b| b == 0));
        assert_eq!(&merged.baseband_version[..13], b"S938USQUDDZJC");

        // Numeric identifier in baseband_version or empty PLMN fallback must NEVER leak PII.
        let pii_only = onecell::client::RadioSlotState {
            baseband_version: Some("351234567890123".into()),
            operator: Some(OperatorInfo { long_name: String::new(), short_name: String::new(), plmn: "310260".into() }),
            ..Default::default()
        };
        let merged_no_pii = cell_state_merge_radio(&ObCellState::default(), &pii_only);
        assert!(merged_no_pii.operator_name.iter().all(|&b| b == 0));
        assert!(merged_no_pii.baseband_version.iter().all(|&b| b == 0));
        assert_eq!(merged_no_pii.flags & OB_CELL_FLAG_RADIO_ON, 0);

        // When RadioState::Unavailable (rild never emitted radioStateChanged because radio was already on),
        // present SIM or registered data still enables OB_CELL_FLAG_RADIO_ON; RadioState::Off clears it.
        let settled_reg = onecell::client::RadioSlotState {
            radio_state: RadioState::Unavailable,
            data_reg: Some(RegStateResult { reg_state: RegState::RegHome, rat: RadioTech::Nr, ..Default::default() }),
            ..Default::default()
        };
        assert_ne!(cell_state_merge_radio(&ObCellState::default(), &settled_reg).flags & OB_CELL_FLAG_RADIO_ON, 0);

        let settled_sim = onecell::client::RadioSlotState {
            radio_state: RadioState::Unavailable,
            card: Some(CardStatus { card_state: CardState::Present, ..Default::default() }),
            ..Default::default()
        };
        assert_ne!(cell_state_merge_radio(&ObCellState::default(), &settled_sim).flags & OB_CELL_FLAG_RADIO_ON, 0);

        let radio_off = onecell::client::RadioSlotState {
            radio_state: RadioState::Off,
            card: Some(CardStatus { card_state: CardState::Present, ..Default::default() }),
            ..Default::default()
        };
        assert_eq!(cell_state_merge_radio(&merged, &radio_off).flags & OB_CELL_FLAG_RADIO_ON, 0);
    }

    #[test]
    fn cell_arbitration_matrix() {
        // Wi-Fi disconnected + cellular data ready => en1 carrier up, no setup trigger needed.
        assert_eq!(
            super::arbitrate_en1(false, false, true, false),
            super::En1Desired { en1_up: true, setup_data: false }
        );
        // Wi-Fi disconnected + no cellular data => en1 down for now, request setupDataCall.
        assert_eq!(
            super::arbitrate_en1(false, false, false, false),
            super::En1Desired { en1_up: false, setup_data: true }
        );
        // Wi-Fi associated + default preference => en1 carrier drops so en0 owns the route.
        assert_eq!(
            super::arbitrate_en1(true, false, true, false),
            super::En1Desired { en1_up: false, setup_data: false }
        );
        // Explicit cell preference keeps en1 up even when Wi-Fi is associated.
        assert_eq!(
            super::arbitrate_en1(true, true, true, false),
            super::En1Desired { en1_up: true, setup_data: false }
        );
        // Airplane mode suppresses both en1 carrier and setupDataCall.
        assert_eq!(
            super::arbitrate_en1(false, true, true, true),
            super::En1Desired { en1_up: false, setup_data: false }
        );
    }

    // The IRadio client's slot: the READY SIM's (an eSIM active in slot 2 was asked on slot 1 before).
    #[test]
    fn iradio_slot_is_the_ready_sims() {
        let slot = |gp: &str| onecell::Snapshot::parse_session(gp, "").data_slot();
        assert_eq!(slot("[gsm.sim.state]: [ABSENT,READY]\n"), Some(1));
        assert_eq!(slot("[gsm.sim.state]: [READY,READY]\n"), Some(0));
        assert_eq!(slot("[gsm.sim.state]: [PIN_REQUIRED,ABSENT]\n"), Some(0));
        assert_eq!(slot("[gsm.sim.state]: [ABSENT,ABSENT]\n"), None);
    }

    // xnuhost.conf's key wins over the host row's environment, both ways.
    #[test]
    fn conf_key_over_env() {
        let name = "ONEIOS_TEST_ENV_OR_CONF";
        std::env::set_var(name, "1");
        assert!(super::env_or_conf(None, name));
        assert!(!super::env_or_conf(Some(false), name));
        std::env::remove_var(name);
        assert!(!super::env_or_conf(None, name));
        assert!(super::env_or_conf(Some(true), name));
    }

    // `ip -4 -o addr show` as toybox prints it on the phone; Wi-Fi connected at the switch keeps the Wi-Fi chip.
    #[test]
    fn mobile_only_when_no_wifi() {
        let text = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n\
                    25: rmnet_data2    inet 10.120.7.33/30 scope global rmnet_data2\\       valid_lft forever\n\
                    44: wlan0    inet 192.168.1.216/24 brd 192.168.1.255 scope global wlan0\\       valid_lft forever\n";
        let all = parse_ipv4(text);
        assert_eq!(
            all,
            [
                ("rmnet_data2".to_owned(), "10.120.7.33/30".to_owned()),
                ("wlan0".to_owned(), "192.168.1.216/24".to_owned())
            ]
        );
        assert_eq!(mobile_instead_of_wifi(&all), None);
        let mobile = parse_ipv4(&text.lines().take(2).collect::<Vec<_>>().join("\n"));
        assert_eq!(mobile_instead_of_wifi(&mobile).as_deref(), Some("rmnet_data2"));
        // An IPv6-only carrier: 464XLAT's IPv4 side.
        let clat = parse_ipv4("30: v4-rmnet_data1    inet 192.0.0.4/32 scope global v4-rmnet_data1\n");
        assert_eq!(mobile_instead_of_wifi(&clat).as_deref(), Some("v4-rmnet_data1"));
        assert_eq!(mobile_instead_of_wifi(&[]), None);
        // Explicit wifi=cell still discovers cellular even when wlan0 is up.
        assert_eq!(super::mobile_uplink_from_ipv4(&all).as_deref(), Some("rmnet_data2"));
        assert_eq!(super::mobile_uplink_from_ipv4(&clat).as_deref(), Some("v4-rmnet_data1"));
    }

    #[test]
    fn s25_ultra_cell_defaults_leave_s24_ultra_untouched() {
        let mut s24 = crate::config::Config::default();
        s24.host = onebridges::hw::host_find("galaxy-s24-ultra").map(crate::config::Host);
        assert!(!super::is_s25_ultra(&s24));
        assert!(!super::env_or_conf_default(
            s24.wifi_cell_if_no_wifi,
            "ONEIOS_TEST_S25U_FLAG",
            super::is_s25_ultra(&s24)
        ));

        let mut s25 = crate::config::Config::default();
        s25.host = onebridges::hw::host_find("galaxy-s25-ultra").map(crate::config::Host);
        assert!(super::is_s25_ultra(&s25));
        std::env::remove_var("ONEIOS_TEST_S25U_FLAG");
        assert!(super::env_or_conf_default(
            s25.wifi_cell_if_no_wifi,
            "ONEIOS_TEST_S25U_FLAG",
            super::is_s25_ultra(&s25)
        ));
        assert!(!super::env_or_conf_default(Some(false), "ONEIOS_TEST_S25U_FLAG", super::is_s25_ultra(&s25)));
        std::env::set_var("ONEIOS_TEST_S25U_FLAG", "0");
        assert!(!super::env_or_conf_default(None, "ONEIOS_TEST_S25U_FLAG", super::is_s25_ultra(&s25)));
        std::env::remove_var("ONEIOS_TEST_S25U_FLAG");
    }

    #[test]
    fn net_script_line_updates_dns_uplink_and_mtu() {
        super::apply_net_script_line("oneios-net: gateway: none");
        super::apply_net_script_line("oneios-net: uplink: rmnet_data7");
        super::apply_net_script_line("oneios-net: mtu: 1436");
        assert_eq!(onebridges::net::relay_payload_max_for(1436), 1408);
        onebridges::net::set_dns_uplink(None);
        onebridges::net::set_tap_mtu(1500);
    }

    #[test]
    fn ip_rule_del_matches_uidrange_for_11000_and_11050() {
        let add4 = super::rule_oif_uid0_args("-4", "add", "rmnet_data0", "1037");
        let del4 = super::rule_oif_uid0_args("-4", "del", "rmnet_data0", "1037");
        assert_eq!(add4[3..], del4[3..]);
        assert!(add4.windows(2).any(|w| w == ["iif", "lo"]));
        assert!(del4.windows(2).any(|w| w == ["iif", "lo"]));
        assert!(add4.windows(2).any(|w| w == ["uidrange", "0-0"]));
        assert!(del4.windows(2).any(|w| w == ["uidrange", "0-0"]));

        let dns_add = super::rule_uid0_uplink_args("-4", "add", "1037");
        let dns_del = super::rule_uid0_uplink_args("-4", "del", "1037");
        assert_eq!(dns_add[3..], dns_del[3..]);
        assert!(dns_add.windows(2).any(|w| w == ["iif", "lo"]));
        assert!(dns_del.windows(2).any(|w| w == ["iif", "lo"]));
        assert!(dns_add.windows(2).any(|w| w == ["uidrange", "0-0"]));
        assert!(dns_del.windows(2).any(|w| w == ["uidrange", "0-0"]));
        assert_eq!(dns_del.last().copied(), Some("11050"));

        let dns6_add = super::rule_uid0_uplink_args("-6", "add", "1037");
        assert_eq!(dns6_add[0], "-6");
        assert!(dns6_add.windows(2).any(|w| w == ["iif", "lo"]));
        assert!(dns6_add.windows(2).any(|w| w == ["uidrange", "0-0"]));
    }

    #[test]
    fn dormant_data_call_and_volatile_sim_operator_numeric_handling() {
        use onecell::iradio::*;
        let dormant = onecell::client::RadioSlotState {
            data_calls: vec![SetupDataCallResult {
                active: DataCallActive::Dormant,
                addresses: vec![LinkAddress { address: "2607:fc20::1/64".into(), ..Default::default() }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let merged = cell_state_merge_radio(&ObCellState::default(), &dormant);
        assert_ne!(merged.flags & OB_CELL_FLAG_DATA_CONNECTED, 0);
        assert_ne!(merged.flags & OB_CELL_FLAG_XLAT464, 0);

        // Volatile fallback populates only empty slots and never overwrites non-empty slots.
        assert_eq!(
            super::build_volatile_sim_operator_numeric(",310260", 0, "310280").as_deref(),
            Some("310280,310260")
        );
        assert_eq!(super::build_volatile_sim_operator_numeric("310280,310260", 0, "310280"), None);
        assert_eq!(super::build_volatile_sim_operator_numeric("", 1, "310280").as_deref(), Some(",310280"));
        assert_eq!(super::build_volatile_sim_operator_numeric("", 0, "123"), None);
    }

    #[test]
    fn cell_sms_and_voice_opt_in_gating_and_ipc_routing() {
        use onebridges::devices::bridge_dev::CellStatus;
        use onebridges::proto::{Wire, OB_CELL_VOICE_CMD, OB_CELL_VOICE_IMS_STATUS};
        use onecell::iradio::RadioSlot;
        use onecell::voice_bridge::{ObCellVoiceCmd, VoiceBridge, OB_CELL_VOICE_OP_IMS_PROBE};
        use std::sync::{Arc, Mutex, PoisonError};

        // Default off: neither cell-sms nor cell-voice activates when unconfigured.
        assert!(!super::cell_ipc_opts_in_with(
            false,
            false,
            "serial=3",
            "oneios-cell-sms=1",
            "oneios-cell-sms=0",
            None
        ));
        assert!(super::cell_ipc_opts_in_with(true, true, "serial=3", "oneios-cell-sms=1", "oneios-cell-sms=0", None));
        assert!(super::cell_ipc_opts_in_with(
            false,
            false,
            "oneios-cell-voice=1",
            "oneios-cell-voice=1",
            "oneios-cell-voice=0",
            None
        ));
        assert!(super::cell_ipc_opts_in_with(false, false, "", "oneios-cell-sms=1", "oneios-cell-sms=0", Some("1")));
        assert!(!super::cell_ipc_opts_in_with(false, true, "", "oneios-cell-sms=1", "oneios-cell-sms=0", Some("1")));
        assert!(!super::cell_ipc_opts_in_with(
            true,
            true,
            "oneios-cell-voice=1 oneios-cell-voice=0",
            "oneios-cell-voice=1",
            "oneios-cell-voice=0",
            Some("1")
        ));
        assert!(!super::cell_ipc_opts_in_with(
            true,
            true,
            "oneios-cell=0 oneios-cell-sms=1",
            "oneios-cell-sms=1",
            "oneios-cell-sms=0",
            Some("1")
        ));

        assert_eq!(super::extract_smsc_addr("\"+12063130004\",145"), "+12063130004");
        assert_eq!(super::extract_smsc_addr("+12063130004,145"), "+12063130004");
        assert_eq!(super::extract_smsc_addr(""), "");

        // VoiceBridge <-> CellStatus IPC routing emits OB_CELL_VOICE_IMS_STATUS on OB_CELL_VOICE_OP_IMS_PROBE.
        type FrameLog = Arc<Mutex<Vec<(u16, Vec<u8>)>>>;
        let status = Arc::new(CellStatus::new(None));
        let emitted: FrameLog = Arc::default();
        let emitted_cb = Arc::clone(&emitted);
        status.set_ipc_sender(Some(Arc::new(move |kind, bytes| {
            emitted_cb.lock().unwrap_or_else(PoisonError::into_inner).push((kind, bytes.to_vec()));
        })));

        let mut vb = VoiceBridge::new(RadioSlot::Slot1);
        let status_sink = Arc::clone(&status);
        vb.set_event_sink(Some(Arc::new(move |kind, payload| {
            let _ = status_sink.send_ipc(kind, &payload);
        })));
        let voice_arc = Arc::new(Mutex::new(vb));
        let voice_cb = Arc::clone(&voice_arc);
        status.set_ipc_handler(Some(Arc::new(move |kind, payload| {
            super::dispatch_cell_ipc_frame(None, Some(voice_cb.as_ref()), kind, payload);
        })));

        let probe = onebridges::proto::ObCellVoiceCmd {
            seq: 1,
            call_id: 0,
            op: OB_CELL_VOICE_OP_IMS_PROBE,
            slot: 1,
            flags: 0,
            dtmf: 0,
            addr: [0u8; onebridges::proto::OB_CELL_ADDR_MAX],
        };
        let _ = ObCellVoiceCmd::SIZE;
        status.handle_guest_ipc(OB_CELL_VOICE_CMD, &probe.to_bytes());
        let seen = emitted.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, OB_CELL_VOICE_IMS_STATUS);
        assert_eq!(seen[0].1.len(), onebridges::proto::ObCellVoiceImsStatus::SIZE);
    }

    #[test]
    fn cell_pdp_config_and_qmux_emulator_wiring() {
        use onebridges::devices::bridge_dev::CellStatus;
        use onebridges::proto::{
            ObCellPdpConfig, ObCellQmuxHdr, ObCellState, Wire, OB_CELL_PDP_CFG_VERSION, OB_CELL_PDP_FLAG_IPV4,
            OB_CELL_PDP_FLAG_LINK_UP, OB_CELL_QMUX_CH_QMUX1, OB_CELL_QMUX_HDR_SIZE, OB_CELL_QMUX_RX, OB_CELL_QMUX_TX,
            OB_CELL_RAT_5G_NR, OB_CELL_SIM_READY,
        };
        use std::sync::{Arc, Mutex, PoisonError};

        // PDP keeps cellular carrier active beside Wi-Fi en0 unless airplane mode disables it.
        assert_eq!(
            super::arbitrate_en1(true, true, true, false),
            super::En1Desired { en1_up: true, setup_data: false }
        );
        assert_eq!(
            super::arbitrate_en1(true, true, false, false),
            super::En1Desired { en1_up: false, setup_data: true }
        );

        let up_wire = super::build_cell_pdp_config_wire(3, true, Some(1420), &[[9, 9, 9, 9]]);
        let up_cfg = ObCellPdpConfig::read_from(&up_wire);
        assert_eq!(up_cfg.version, OB_CELL_PDP_CFG_VERSION);
        assert_eq!(up_cfg.seq, 3);
        assert_eq!(up_cfg.flags, OB_CELL_PDP_FLAG_LINK_UP | OB_CELL_PDP_FLAG_IPV4);
        assert_eq!(up_cfg.mtu, 1420);
        assert_eq!(up_cfg.prefix_len, 24);
        assert_eq!(up_cfg.ipv4_be.to_le_bytes(), [192, 168, 77, 2]);
        assert_eq!(up_cfg.gw_ipv4_be.to_le_bytes(), [192, 168, 77, 1]);
        assert_eq!(up_cfg.dns_be[0].to_le_bytes(), [9, 9, 9, 9]);
        assert_eq!(up_cfg.dns_be[1].to_le_bytes(), [1, 1, 1, 1]);

        let down_wire = super::build_cell_pdp_config_wire(4, false, None, &[]);
        let down_cfg = ObCellPdpConfig::read_from(&down_wire);
        assert_eq!(down_cfg.flags, 0);
        assert_eq!(down_cfg.ipv4_be, 0);

        // QMUX emulator responds over OB_CELL_QMUX_RX when wired on CellStatus.
        let mut st = ObCellState {
            rat: OB_CELL_RAT_5G_NR,
            sim_state: OB_CELL_SIM_READY,
            signal_dbm: -156,
            ..ObCellState::default()
        };
        st.operator_name = onebridges::devices::bridge_dev::encode_cell_operator("T-Mobile");
        let status = Arc::new(CellStatus::new(Some(st)));
        assert!(status.update_pdp_config(up_wire));
        type SentIpc = Arc<Mutex<Vec<(u16, Vec<u8>)>>>;
        let sent: SentIpc = Arc::default();
        let sent_cb = Arc::clone(&sent);
        status.set_ipc_sender(Some(Arc::new(move |kind, bytes| {
            sent_cb.lock().unwrap_or_else(PoisonError::into_inner).push((kind, bytes.to_vec()));
        })));

        let b = super::Bridges::default();
        b.install_cell_qmux_handler(&status);

        // QMUX CTL GetVersionInfo request: [IF=1][len=0x0f][flags=0][svc=0][cid=0][txn=1][msg=0x0021][tlv_len=0]
        let mut req = ObCellQmuxHdr { channel: OB_CELL_QMUX_CH_QMUX1, reserved: [0; 3] }.to_bytes();
        req.extend_from_slice(&[0x01, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x21, 0x00, 0x00, 0x00]);
        status.handle_guest_ipc(OB_CELL_QMUX_TX, &req);

        let rx = sent.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(rx.len(), 1);
        assert_eq!(rx[0].0, OB_CELL_QMUX_RX);
        assert!(rx[0].1.len() > OB_CELL_QMUX_HDR_SIZE);
        let rx_hdr = ObCellQmuxHdr::read_from(&rx[0].1[..OB_CELL_QMUX_HDR_SIZE]);
        assert_eq!(rx_hdr.channel, OB_CELL_QMUX_CH_QMUX1);
    }

    #[test]
    fn cell_ipc_worker_enqueues_without_blocking_and_dispatches_off_caller_thread() {
        use onebridges::devices::bridge_dev::CellStatus;
        use onebridges::proto::{Wire, OB_CELL_VOICE_CMD, OB_CELL_VOICE_IMS_STATUS};
        use onecell::iradio::RadioSlot;
        use onecell::voice_bridge::{VoiceBridge, OB_CELL_VOICE_OP_IMS_PROBE};
        use std::sync::{mpsc, Arc, Mutex, PoisonError};
        use std::time::Duration;

        let status = Arc::new(CellStatus::new(None));
        let (done_tx, done_rx) = mpsc::channel::<(u16, Vec<u8>, Option<String>)>();
        status.set_ipc_sender(Some(Arc::new(move |kind, bytes| {
            let tname = std::thread::current().name().map(str::to_owned);
            let _ = done_tx.send((kind, bytes.to_vec(), tname));
        })));

        let mut vb = VoiceBridge::new(RadioSlot::Slot1);
        let status_sink = Arc::clone(&status);
        vb.set_event_sink(Some(Arc::new(move |kind, payload| {
            let _ = status_sink.send_ipc(kind, &payload);
        })));
        let voice_arc = Arc::new(Mutex::new(vb));
        let voice_cb = Arc::clone(&voice_arc);
        let mut worker = super::CellIpcWorker::spawn(move |kind, payload| {
            super::dispatch_cell_ipc_frame(None, Some(voice_cb.as_ref()), kind, payload);
        });
        status.set_ipc_handler(Some(worker.callback()));

        let probe = onebridges::proto::ObCellVoiceCmd {
            seq: 1,
            call_id: 0,
            op: OB_CELL_VOICE_OP_IMS_PROBE,
            slot: 1,
            flags: 0,
            dtmf: 0,
            addr: [0u8; onebridges::proto::OB_CELL_ADDR_MAX],
        };

        // Hold VoiceBridge mutex on the caller thread; handle_guest_ipc must return immediately without blocking.
        let guard = voice_arc.lock().unwrap_or_else(PoisonError::into_inner);
        status.handle_guest_ipc(OB_CELL_VOICE_CMD, &probe.to_bytes());
        assert!(done_rx.try_recv().is_err(), "worker must run asynchronously off the caller thread");
        drop(guard);

        let (kind, payload, tname) = done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(kind, OB_CELL_VOICE_IMS_STATUS);
        assert_eq!(payload.len(), onebridges::proto::ObCellVoiceImsStatus::SIZE);
        assert_eq!(tname.as_deref(), Some("onecell-ipc"));

        status.set_ipc_handler(None);
        worker.shutdown();
    }

    #[test]
    fn coalescing_radio_publisher_never_blocks_caller_and_coalesces_latest() {
        use std::sync::{mpsc, Arc, Condvar, Mutex, PoisonError};
        use std::time::Duration;

        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let gate_cb = Arc::clone(&gate);
        let (entered_tx, entered_rx) = mpsc::channel::<u32>();
        let (done_tx, done_rx) = mpsc::channel::<u32>();

        let mut publisher = super::CoalescingRadioPublisher::spawn(move |radio| {
            if radio.sim_status_changes == 1 {
                let _ = entered_tx.send(1);
                let (lock, cv) = &*gate_cb;
                let mut g = lock.lock().unwrap_or_else(PoisonError::into_inner);
                while !*g {
                    g = cv.wait(g).unwrap_or_else(PoisonError::into_inner);
                }
            }
            let _ = done_tx.send(radio.sim_status_changes);
        });
        let cb = publisher.callback();

        let mk = |seq: u32| onecell::client::RadioSlotState { sim_status_changes: seq, ..Default::default() };
        cb(&mk(1));
        assert_eq!(entered_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 1);

        // While worker is blocked on event 1, caller posts 2, 3, 4 without blocking and coalesces to 4.
        cb(&mk(2));
        cb(&mk(3));
        cb(&mk(4));
        {
            let (lock, cv) = &*gate;
            *lock.lock().unwrap_or_else(PoisonError::into_inner) = true;
            cv.notify_all();
        }

        assert_eq!(done_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 1);
        assert_eq!(done_rx.recv_timeout(Duration::from_secs(2)).unwrap(), 4);
        publisher.shutdown();
        assert!(done_rx.try_recv().is_err(), "intermediate updates 2 and 3 must be coalesced");
    }

    #[test]
    fn should_configure_v6_uplink_allows_slaac_global_uplink() {
        // AT&T rmnet_data0 assigns host IPv6 via SLAAC: cidr6_opt is None (should_add_addr=false),
        // have_v6_on_host=true, install_global_uplink=true. Must configure default v6 route & uid 0 rules.
        assert!(super::should_configure_v6_uplink(false, true, true, false));
        // IMS SLAAC path (install_global_uplink=false) still configures v6 route & rules.
        assert!(super::should_configure_v6_uplink(false, false, true, false));
        // Explicit IRadio IPv6 address also configures v6 route & rules.
        assert!(super::should_configure_v6_uplink(true, true, false, true));
        // No IPv6 on host and no IRadio IPv6 skips v6 setup.
        assert!(!super::should_configure_v6_uplink(false, true, false, false));
        assert!(!super::should_configure_v6_uplink(false, false, false, false));
    }

    #[test]
    fn select_internet_data_call_distinguishes_stale_internet_from_ims() {
        use onecell::iradio::{DataCallActive, LinkAddress, PdpProtocolType, SetupDataCallResult};

        let internet = SetupDataCallResult {
            cid: 1,
            active: DataCallActive::Active,
            protocol: PdpProtocolType::Ipv4v6,
            ifname: "rmnet_data0".into(),
            addresses: vec![LinkAddress { address: "10.4.141.241/32".into(), ..Default::default() }],
            ..Default::default()
        };
        let ims = SetupDataCallResult {
            cid: 2,
            active: DataCallActive::Active,
            protocol: PdpProtocolType::Ipv6,
            ifname: "rmnet_data1".into(),
            addresses: vec![LinkAddress { address: "2607:fb90::1/64".into(), ..Default::default() }],
            pcscf: vec!["2001:4888::1".into()],
            ..Default::default()
        };
        let calls = [ims.clone(), internet.clone()];

        // Excludes IMS (cid 2) and selects pre-existing internet cid 1.
        let picked = super::select_internet_data_call_with(&calls, Some(2), |_| false).unwrap();
        assert_eq!(picked.cid, 1);

        // With only IMS present (and excluded), no internet call is selected.
        assert!(super::select_internet_data_call_with(&[ims], Some(2), |_| false).is_none());
    }
}
