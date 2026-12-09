// SPDX-License-Identifier: MIT
//! oneios-audio (the bin; C: audio/aaudio_helper.c's main): the AAudio helper on the NDK's libaaudio. A dynamic
//! executable (AAudio is a shared library; xnuhost is static and starts this as `oneios-audio FD`). The helper's logic
//! is onebridges::audio::aaudio_helper; this file is only the NDK's AAudio behind its traits.
//!
//! AAudio_setMMapPolicy and AAudioStream_isMMapUsed (AAudioTesting.h, exported by libaaudio: Android 17 on the phone)
//! and libaudioclient's AudioSystem volume calls are looked up at run time: the NDK's stub libraries do not list them.

#[cfg(target_os = "android")]
mod ndk {
    use onebridges::audio::aaudio_helper::{
        AAudio, AStream, StreamRequest, VoiceCodec, VoiceCodecFactory, VolumeCalls,
    };
    use onebridges::audio::proto::{AU_VOICE_ROUTE_BLUETOOTH, AU_VOICE_ROUTE_SPEAKER};
    use std::ffi::{c_char, c_void, CStr};
    use std::sync::{Arc, OnceLock, RwLock, RwLockReadGuard};

    #[repr(C)]
    struct AAudioStreamBuilder(c_void);
    #[repr(C)]
    struct AAudioStream(c_void);

    const DIRECTION_OUTPUT: i32 = 0;
    const DIRECTION_INPUT: i32 = 1;
    const FORMAT_PCM_I16: i32 = 1;

    #[link(name = "aaudio")]
    extern "C" {
        fn AAudio_createStreamBuilder(builder: *mut *mut AAudioStreamBuilder) -> i32;
        fn AAudio_convertResultToText(result: i32) -> *const c_char;
        fn AAudioStreamBuilder_setDirection(b: *mut AAudioStreamBuilder, v: i32);
        fn AAudioStreamBuilder_setDeviceId(b: *mut AAudioStreamBuilder, v: i32);
        fn AAudioStreamBuilder_setSampleRate(b: *mut AAudioStreamBuilder, v: i32);
        fn AAudioStreamBuilder_setChannelCount(b: *mut AAudioStreamBuilder, v: i32);
        fn AAudioStreamBuilder_setFormat(b: *mut AAudioStreamBuilder, v: i32);
        fn AAudioStreamBuilder_setPerformanceMode(b: *mut AAudioStreamBuilder, v: i32);
        fn AAudioStreamBuilder_setSharingMode(b: *mut AAudioStreamBuilder, v: i32);
        fn AAudioStreamBuilder_setUsage(b: *mut AAudioStreamBuilder, v: i32);
        fn AAudioStreamBuilder_setContentType(b: *mut AAudioStreamBuilder, v: i32);
        fn AAudioStreamBuilder_setInputPreset(b: *mut AAudioStreamBuilder, v: i32);
        fn AAudioStreamBuilder_openStream(b: *mut AAudioStreamBuilder, stream: *mut *mut AAudioStream) -> i32;
        fn AAudioStreamBuilder_delete(b: *mut AAudioStreamBuilder) -> i32;
        fn AAudioStream_requestStart(s: *mut AAudioStream) -> i32;
        fn AAudioStream_requestStop(s: *mut AAudioStream) -> i32;
        fn AAudioStream_close(s: *mut AAudioStream) -> i32;
        fn AAudioStream_write(s: *mut AAudioStream, buffer: *const c_void, frames: i32, timeout_ns: i64) -> i32;
        fn AAudioStream_read(s: *mut AAudioStream, buffer: *mut c_void, frames: i32, timeout_ns: i64) -> i32;
        fn AAudioStream_setBufferSizeInFrames(s: *mut AAudioStream, frames: i32) -> i32;
        fn AAudioStream_getTimestamp(
            s: *mut AAudioStream,
            clock: libc::clockid_t,
            position: *mut i64,
            time: *mut i64,
        ) -> i32;
        fn AAudioStream_getFramesPerBurst(s: *mut AAudioStream) -> i32;
        fn AAudioStream_getBufferSizeInFrames(s: *mut AAudioStream) -> i32;
        fn AAudioStream_getBufferCapacityInFrames(s: *mut AAudioStream) -> i32;
        fn AAudioStream_getSampleRate(s: *mut AAudioStream) -> i32;
        fn AAudioStream_getChannelCount(s: *mut AAudioStream) -> i32;
        fn AAudioStream_getDeviceId(s: *mut AAudioStream) -> i32;
        fn AAudioStream_getSessionId(s: *mut AAudioStream) -> i32;
        fn AAudioStream_getXRunCount(s: *mut AAudioStream) -> i32;
        fn AAudioStream_getSharingMode(s: *mut AAudioStream) -> i32;
        fn AAudioStream_getPerformanceMode(s: *mut AAudioStream) -> i32;
        fn AAudioStream_getFramesWritten(s: *mut AAudioStream) -> i64;
        fn AAudioStream_getFramesRead(s: *mut AAudioStream) -> i64;
    }

    /// A symbol of `lib` as already loaded (RTLD_NOLOAD: a second copy of libaudioclient would open the binder driver
    /// again), else of the process.
    fn symbol(lib: &CStr, name: &CStr) -> *mut c_void {
        // SAFETY: dlopen/dlsym with NUL-terminated names; RTLD_NOLOAD loads nothing.
        unsafe {
            let handle = libc::dlopen(lib.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD);
            let f = if handle.is_null() { std::ptr::null_mut() } else { libc::dlsym(handle, name.as_ptr()) };
            if f.is_null() {
                libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr())
            } else {
                f
            }
        }
    }

    type SetPolicy = unsafe extern "C" fn(i32) -> i32;
    type MmapUsed = unsafe extern "C" fn(*mut AAudioStream) -> bool;

    fn set_policy() -> Option<SetPolicy> {
        static F: OnceLock<usize> = OnceLock::new();
        let p = *F.get_or_init(|| symbol(c"libaaudio.so", c"AAudio_setMMapPolicy") as usize);
        // SAFETY: AAudio_setMMapPolicy's signature (AAudioTesting.h).
        (p != 0).then(|| unsafe { std::mem::transmute::<usize, SetPolicy>(p) })
    }

    fn mmap_used_fn() -> Option<MmapUsed> {
        static F: OnceLock<usize> = OnceLock::new();
        let p = *F.get_or_init(|| symbol(c"libaaudio.so", c"AAudioStream_isMMapUsed") as usize);
        // SAFETY: AAudioStream_isMMapUsed's signature (AAudioTesting.h).
        (p != 0).then(|| unsafe { std::mem::transmute::<usize, MmapUsed>(p) })
    }

    // ---- libaudioclient's AudioSystem (fix-audio-volume) -------------------------------------------------------
    /// system/audio.h's audio_attributes_t.
    #[repr(C, packed)]
    struct Attributes {
        content_type: u32,
        usage: u32,
        source: u32,
        flags: u32,
        tags: [c_char; 256],
    }
    const DEVICE_OUT_SPEAKER: u32 = 0x2;
    const MEDIA: Attributes = Attributes { content_type: 2, usage: 1, source: 0, flags: 0, tags: [0; 256] };
    type GetIndex = unsafe extern "C" fn(*const Attributes, *mut i32, u32) -> i32;
    type GetMax = unsafe extern "C" fn(*const Attributes, *mut i32) -> i32;
    type SetIndex = unsafe extern "C" fn(*const Attributes, i32, u32) -> i32;
    type SetIndexMuted = unsafe extern "C" fn(*const Attributes, i32, bool, u32) -> i32;
    type SetForceUse = unsafe extern "C" fn(i32, i32) -> i32;
    type SetPhoneStateUid = unsafe extern "C" fn(i32, u32) -> i32;
    type SetPhoneState = unsafe extern "C" fn(i32) -> i32;
    type SetPhoneStateIi = unsafe extern "C" fn(i32, i32) -> i32;

    #[derive(Clone, Copy)]
    struct Volume {
        get: usize,
        max: usize,
        set: usize,
        set_muted: usize,
        set_force_use: usize,
        set_phone_state_uid: usize,
        set_phone_state: usize,
        set_phone_state_ii: usize,
        set_mode: usize,
    }

    fn volume() -> Volume {
        static V: OnceLock<Volume> = OnceLock::new();
        *V.get_or_init(|| {
            // Android 17+ moves AudioSystem volume exports from libaudioclient.so to libaudiobase.so (its DT_NEEDED).
            let f = |name: &CStr| {
                let p = symbol(c"libaudioclient.so", name) as usize;
                if p != 0 {
                    p
                } else {
                    symbol(c"libaudiobase.so", name) as usize
                }
            };
            Volume {
                get: f(
                    c"_ZN7android11AudioSystem27getVolumeIndexForAttributesERK18audio_attributes_tRi15audio_devices_t",
                ),
                max: f(c"_ZN7android11AudioSystem30getMaxVolumeIndexForAttributesERK18audio_attributes_tRi"),
                set: f(
                    c"_ZN7android11AudioSystem27setVolumeIndexForAttributesERK18audio_attributes_ti15audio_devices_t",
                ),
                set_muted: f(
                    c"_ZN7android11AudioSystem27setVolumeIndexForAttributesERK18audio_attributes_tib15audio_devices_t",
                ),
                set_force_use: f(
                    c"_ZN7android11AudioSystem11setForceUseE24audio_policy_force_use_t25audio_policy_forced_cfg_t",
                ),
                set_phone_state_uid: f(c"_ZN7android11AudioSystem13setPhoneStateE12audio_mode_tj"),
                set_phone_state: f(c"_ZN7android11AudioSystem13setPhoneStateE12audio_mode_t"),
                set_phone_state_ii: f(c"_ZN7android11AudioSystem13setPhoneStateEii"),
                set_mode: f(c"_ZN7android11AudioSystem7setModeE12audio_mode_t"),
            }
        })
    }

    pub struct Ndk;

    /// `AAUDIO_ERROR_BASE - 95` (`AAUDIO_ERROR_DISCONNECTED` is `-899`).
    const AAUDIO_ERROR_CLOSED: i32 = -895;

    struct Stream {
        s: RwLock<Option<usize>>,
    }

    impl Stream {
        fn read_guard(&self) -> RwLockReadGuard<'_, Option<usize>> {
            self.s.read().unwrap_or_else(|e| e.into_inner())
        }
    }

    impl Drop for Stream {
        fn drop(&mut self) {
            self.close();
        }
    }

    macro_rules! get {
        ($($name:ident => $f:ident -> $t:ty : $default:expr),* $(,)?) => {$(
            fn $name(&self) -> $t {
                let guard = self.read_guard();
                let Some(addr) = *guard else {
                    return $default;
                };
                // SAFETY: `addr` is an open `AAudioStream*` held under the RwLock read guard against `close()`.
                unsafe { $f(addr as *mut AAudioStream) }
            }
        )*};
    }

    impl AStream for Stream {
        get! {
            request_start => AAudioStream_requestStart -> i32 : AAUDIO_ERROR_CLOSED,
            request_stop => AAudioStream_requestStop -> i32 : 0,
            frames_per_burst => AAudioStream_getFramesPerBurst -> i32 : 0,
            buffer_size => AAudioStream_getBufferSizeInFrames -> i32 : 0,
            buffer_capacity => AAudioStream_getBufferCapacityInFrames -> i32 : 0,
            sample_rate => AAudioStream_getSampleRate -> i32 : 0,
            channel_count => AAudioStream_getChannelCount -> i32 : 0,
            device_id => AAudioStream_getDeviceId -> i32 : 0,
            session_id => AAudioStream_getSessionId -> i32 : 0,
            xrun_count => AAudioStream_getXRunCount -> i32 : 0,
            sharing_mode => AAudioStream_getSharingMode -> i32 : 0,
            performance_mode => AAudioStream_getPerformanceMode -> i32 : 0,
            frames_written => AAudioStream_getFramesWritten -> i64 : 0,
            frames_read => AAudioStream_getFramesRead -> i64 : 0,
        }
        fn close(&self) {
            let addr = {
                let mut guard = self.s.write().unwrap_or_else(|e| e.into_inner());
                guard.take()
            };
            if let Some(addr) = addr {
                // SAFETY: `addr` was removed under the exclusive write lock so no concurrent read/write/stop can access it.
                unsafe { AAudioStream_close(addr as *mut AAudioStream) };
            }
        }
        fn write(&self, pcm: &[i16], frames: i32, timeout_ns: i64) -> i32 {
            let guard = self.read_guard();
            let Some(addr) = *guard else {
                return AAUDIO_ERROR_CLOSED;
            };
            let stream = addr as *mut AAudioStream;
            // SAFETY: `stream` is open under `guard`; read its channel count without re-acquiring the lock.
            let ch = unsafe { AAudioStream_getChannelCount(stream) }.max(1) as usize;
            let frames = frames.min((pcm.len() / ch) as i32);
            // SAFETY: `stream` is open under `guard` and `pcm` holds `frames` frames of `ch` channels.
            unsafe { AAudioStream_write(stream, pcm.as_ptr().cast(), frames, timeout_ns) }
        }
        fn read(&self, pcm: &mut [i16], frames: i32, timeout_ns: i64) -> i32 {
            let guard = self.read_guard();
            let Some(addr) = *guard else {
                return AAUDIO_ERROR_CLOSED;
            };
            let stream = addr as *mut AAudioStream;
            // SAFETY: `stream` is open under `guard`; read its channel count without re-acquiring the lock.
            let ch = unsafe { AAudioStream_getChannelCount(stream) }.max(1) as usize;
            let frames = frames.min((pcm.len() / ch) as i32);
            // SAFETY: `stream` is open under `guard` and `pcm` has room for `frames` frames of `ch` channels.
            unsafe { AAudioStream_read(stream, pcm.as_mut_ptr().cast(), frames, timeout_ns) }
        }
        fn set_buffer_size(&self, frames: i32) -> i32 {
            let guard = self.read_guard();
            let Some(addr) = *guard else {
                return AAUDIO_ERROR_CLOSED;
            };
            // SAFETY: `addr` is an open `AAudioStream*` held under `guard`.
            unsafe { AAudioStream_setBufferSizeInFrames(addr as *mut AAudioStream, frames) }
        }
        fn timestamp(&self) -> Option<(i64, i64)> {
            let guard = self.read_guard();
            let addr = (*guard)?;
            let (mut position, mut time) = (0i64, 0i64);
            // SAFETY: `addr` is an open `AAudioStream*` held under `guard` and `position`/`time` are valid out pointers.
            let rc = unsafe {
                AAudioStream_getTimestamp(addr as *mut AAudioStream, libc::CLOCK_MONOTONIC, &mut position, &mut time)
            };
            (rc == 0).then_some((position, time))
        }
        fn mmap_used(&self) -> i32 {
            let guard = self.read_guard();
            let Some(addr) = *guard else {
                return -1;
            };
            // SAFETY: `AAudioStream_isMMapUsed` on an open `AAudioStream*` held under `guard`.
            mmap_used_fn().map_or(-1, |f| i32::from(unsafe { f(addr as *mut AAudioStream) }))
        }
    }

    impl AAudio for Ndk {
        fn open(&self, r: &StreamRequest) -> Result<Arc<dyn AStream>, i32> {
            let mut b = std::ptr::null_mut();
            // SAFETY: a builder made, set and deleted here; the stream pointer is ours once opened.
            unsafe {
                let rc = AAudio_createStreamBuilder(&mut b);
                if rc != 0 {
                    return Err(rc);
                }
                AAudioStreamBuilder_setDirection(b, if r.output { DIRECTION_OUTPUT } else { DIRECTION_INPUT });
                if r.device_id != 0 {
                    AAudioStreamBuilder_setDeviceId(b, r.device_id);
                }
                AAudioStreamBuilder_setSampleRate(b, r.rate as i32);
                AAudioStreamBuilder_setChannelCount(b, r.channels as i32);
                AAudioStreamBuilder_setFormat(b, FORMAT_PCM_I16);
                AAudioStreamBuilder_setPerformanceMode(b, r.perf);
                AAudioStreamBuilder_setSharingMode(b, r.sharing);
                if r.output {
                    AAudioStreamBuilder_setUsage(b, r.usage);
                    AAudioStreamBuilder_setContentType(b, r.content_type);
                } else {
                    AAudioStreamBuilder_setInputPreset(b, r.input_preset);
                }
                let mut s = std::ptr::null_mut();
                let rc = AAudioStreamBuilder_openStream(b, &mut s);
                AAudioStreamBuilder_delete(b);
                if rc != 0 {
                    return Err(rc);
                }
                Ok(Arc::new(Stream { s: RwLock::new(Some(s as usize)) }))
            }
        }
        fn result_text(&self, rc: i32) -> String {
            // SAFETY: AAudio returns a static NUL-terminated text.
            let p = unsafe { AAudio_convertResultToText(rc) };
            if p.is_null() {
                return format!("{rc}");
            }
            // SAFETY: as above.
            unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
        }
        fn set_mmap_policy(&self, policy: i32) -> Option<i32> {
            // SAFETY: AAudio_setMMapPolicy with a policy value.
            set_policy().map(|f| unsafe { f(policy) })
        }
        fn volume_calls(&self) -> VolumeCalls {
            let v = volume();
            VolumeCalls { get: v.get != 0, max: v.max != 0, set: v.set != 0, set_muted: v.set_muted != 0 }
        }
        fn volume_index(&self) -> (i32, i32) {
            let mut index = -1;
            // SAFETY: the function found under its mangled name (the signature it names), valid pointers.
            let rc =
                unsafe { std::mem::transmute::<usize, GetIndex>(volume().get)(&MEDIA, &mut index, DEVICE_OUT_SPEAKER) };
            (rc, index)
        }
        fn volume_max(&self) -> (i32, i32) {
            let mut max = -1;
            // SAFETY: as above.
            let rc = unsafe { std::mem::transmute::<usize, GetMax>(volume().max)(&MEDIA, &mut max) };
            (rc, max)
        }
        fn set_volume_index(&self, index: i32) -> i32 {
            let v = volume();
            // SAFETY: as above; the `muted` form (Android 16 and later) when there is one.
            unsafe {
                if v.set_muted != 0 {
                    std::mem::transmute::<usize, SetIndexMuted>(v.set_muted)(&MEDIA, index, false, DEVICE_OUT_SPEAKER)
                } else {
                    std::mem::transmute::<usize, SetIndex>(v.set)(&MEDIA, index, DEVICE_OUT_SPEAKER)
                }
            }
        }
        fn set_voice_route(&self, route: u32) -> bool {
            let p = volume().set_force_use;
            if p == 0 {
                return false;
            }
            const FOR_COMMUNICATION: i32 = 0;
            let cfg = match route {
                AU_VOICE_ROUTE_SPEAKER => 1,   // AUDIO_POLICY_FORCE_SPEAKER
                AU_VOICE_ROUTE_BLUETOOTH => 3, // AUDIO_POLICY_FORCE_BT_SCO
                _ => 0,                        // AUDIO_POLICY_FORCE_NONE (earpiece)
            };
            // SAFETY: resolved `AudioSystem::setForceUse` with `audio_policy_force_use_t` / `audio_policy_forced_cfg_t`.
            unsafe { std::mem::transmute::<usize, SetForceUse>(p)(FOR_COMMUNICATION, cfg) == 0 }
        }
        fn volume_index_for(&self, usage: i32, content_type: i32, device: u32) -> (i32, i32) {
            let v = volume();
            if v.get == 0 {
                return (-1, -1);
            }
            let attrs = Attributes {
                content_type: content_type as u32,
                usage: usage as u32,
                source: 0,
                flags: 0,
                tags: [0; 256],
            };
            let mut index = -1;
            // SAFETY: `v.get` resolved from `AudioSystem::getVolumeIndexForAttributes`; valid `attrs` and `index`.
            let rc = unsafe { std::mem::transmute::<usize, GetIndex>(v.get)(&attrs, &mut index, device) };
            (rc, index)
        }
        fn volume_max_for(&self, usage: i32, content_type: i32) -> (i32, i32) {
            let v = volume();
            if v.max == 0 {
                return (-1, -1);
            }
            let attrs = Attributes {
                content_type: content_type as u32,
                usage: usage as u32,
                source: 0,
                flags: 0,
                tags: [0; 256],
            };
            let mut max = -1;
            // SAFETY: `v.max` resolved from `AudioSystem::getMaxVolumeIndexForAttributes`; valid `attrs` and `max`.
            let rc = unsafe { std::mem::transmute::<usize, GetMax>(v.max)(&attrs, &mut max) };
            (rc, max)
        }
        fn set_volume_index_for(&self, usage: i32, content_type: i32, index: i32, device: u32) -> i32 {
            let v = volume();
            let attrs = Attributes {
                content_type: content_type as u32,
                usage: usage as u32,
                source: 0,
                flags: 0,
                tags: [0; 256],
            };
            // SAFETY: resolved `AudioSystem::setVolumeIndexForAttributes` (muted on Android 16+, non-muted fallback).
            unsafe {
                if v.set_muted != 0 {
                    std::mem::transmute::<usize, SetIndexMuted>(v.set_muted)(&attrs, index, false, device)
                } else if v.set != 0 {
                    std::mem::transmute::<usize, SetIndex>(v.set)(&attrs, index, device)
                } else {
                    -1
                }
            }
        }
        fn set_phone_state(&self, mode: i32) -> bool {
            let v = volume();
            // SAFETY: resolved `AudioSystem::setPhoneState` / `setMode` symbol with matching C++ ABI signature.
            unsafe {
                if v.set_phone_state_uid != 0 {
                    std::mem::transmute::<usize, SetPhoneStateUid>(v.set_phone_state_uid)(mode, libc::getuid()) == 0
                } else if v.set_phone_state != 0 {
                    std::mem::transmute::<usize, SetPhoneState>(v.set_phone_state)(mode) == 0
                } else if v.set_phone_state_ii != 0 {
                    std::mem::transmute::<usize, SetPhoneStateIi>(v.set_phone_state_ii)(mode, libc::getuid() as i32)
                        == 0
                } else if v.set_mode != 0 {
                    std::mem::transmute::<usize, SetPhoneState>(v.set_mode)(mode) == 0
                } else {
                    false
                }
            }
        }
    }

    // ---- Dynamic libmediandk.so AMR-WB / AMR-NB voice codec loader (zero static libmediandk symbols) -------
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct AMediaCodecBufferInfo {
        offset: i32,
        size: i32,
        presentation_time_us: i64,
        flags: u32,
    }

    type FmtNew = unsafe extern "C" fn() -> *mut c_void;
    type FmtDelete = unsafe extern "C" fn(*mut c_void) -> i32;
    type FmtSetString = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char);
    type FmtSetInt32 = unsafe extern "C" fn(*mut c_void, *const c_char, i32);
    type CodecByType = unsafe extern "C" fn(*const c_char) -> *mut c_void;
    type CodecConfigure = unsafe extern "C" fn(*mut c_void, *const c_void, *mut c_void, *mut c_void, u32) -> i32;
    type CodecOp = unsafe extern "C" fn(*mut c_void) -> i32;
    type CodecDeqIn = unsafe extern "C" fn(*mut c_void, i64) -> isize;
    type CodecBuf = unsafe extern "C" fn(*mut c_void, usize, *mut usize) -> *mut u8;
    type CodecQueueIn = unsafe extern "C" fn(*mut c_void, usize, isize, usize, u64, u32) -> i32;
    type CodecDeqOut = unsafe extern "C" fn(*mut c_void, *mut AMediaCodecBufferInfo, i64) -> isize;
    type CodecRelOut = unsafe extern "C" fn(*mut c_void, usize, bool) -> i32;

    #[derive(Clone, Copy)]
    struct MediaNdkApi {
        fmt_new: FmtNew,
        fmt_delete: FmtDelete,
        fmt_set_string: FmtSetString,
        fmt_set_int32: FmtSetInt32,
        enc_by_type: CodecByType,
        dec_by_type: CodecByType,
        configure: CodecConfigure,
        start: CodecOp,
        stop: CodecOp,
        delete: CodecOp,
        deq_in: CodecDeqIn,
        in_buf: CodecBuf,
        q_in: CodecQueueIn,
        deq_out: CodecDeqOut,
        out_buf: CodecBuf,
        rel_out: CodecRelOut,
    }

    fn load_mediandk() -> Option<&'static MediaNdkApi> {
        static API: OnceLock<Option<MediaNdkApi>> = OnceLock::new();
        API.get_or_init(|| {
            // SAFETY: dlopen/dlsym on system `libmediandk.so` with NUL-terminated names; keeps zero DT_NEEDED entries.
            unsafe {
                let h = libc::dlopen(c"libmediandk.so".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
                if h.is_null() {
                    return None;
                }
                let sym = |name: &CStr| -> Option<usize> {
                    let p = libc::dlsym(h, name.as_ptr()) as usize;
                    (p != 0).then_some(p)
                };
                Some(MediaNdkApi {
                    fmt_new: std::mem::transmute::<usize, FmtNew>(sym(c"AMediaFormat_new")?),
                    fmt_delete: std::mem::transmute::<usize, FmtDelete>(sym(c"AMediaFormat_delete")?),
                    fmt_set_string: std::mem::transmute::<usize, FmtSetString>(sym(c"AMediaFormat_setString")?),
                    fmt_set_int32: std::mem::transmute::<usize, FmtSetInt32>(sym(c"AMediaFormat_setInt32")?),
                    enc_by_type: std::mem::transmute::<usize, CodecByType>(sym(c"AMediaCodec_createEncoderByType")?),
                    dec_by_type: std::mem::transmute::<usize, CodecByType>(sym(c"AMediaCodec_createDecoderByType")?),
                    configure: std::mem::transmute::<usize, CodecConfigure>(sym(c"AMediaCodec_configure")?),
                    start: std::mem::transmute::<usize, CodecOp>(sym(c"AMediaCodec_start")?),
                    stop: std::mem::transmute::<usize, CodecOp>(sym(c"AMediaCodec_stop")?),
                    delete: std::mem::transmute::<usize, CodecOp>(sym(c"AMediaCodec_delete")?),
                    deq_in: std::mem::transmute::<usize, CodecDeqIn>(sym(c"AMediaCodec_dequeueInputBuffer")?),
                    in_buf: std::mem::transmute::<usize, CodecBuf>(sym(c"AMediaCodec_getInputBuffer")?),
                    q_in: std::mem::transmute::<usize, CodecQueueIn>(sym(c"AMediaCodec_queueInputBuffer")?),
                    deq_out: std::mem::transmute::<usize, CodecDeqOut>(sym(c"AMediaCodec_dequeueOutputBuffer")?),
                    out_buf: std::mem::transmute::<usize, CodecBuf>(sym(c"AMediaCodec_getOutputBuffer")?),
                    rel_out: std::mem::transmute::<usize, CodecRelOut>(sym(c"AMediaCodec_releaseOutputBuffer")?),
                })
            }
        })
        .as_ref()
    }

    struct CodecSide {
        api: &'static MediaNdkApi,
        codec: *mut c_void,
        pts_us: u64,
    }

    impl CodecSide {
        fn open(mime: &CStr, rate: i32, bitrate: Option<i32>) -> Option<Self> {
            let api = load_mediandk()?;
            let encode = bitrate.is_some();
            // SAFETY: verified function pointers loaded from `libmediandk.so`; objects released on error/Drop.
            unsafe {
                let codec = if encode { (api.enc_by_type)(mime.as_ptr()) } else { (api.dec_by_type)(mime.as_ptr()) };
                if codec.is_null() {
                    return None;
                }
                let fmt = (api.fmt_new)();
                if fmt.is_null() {
                    (api.delete)(codec);
                    return None;
                }
                (api.fmt_set_string)(fmt, c"mime".as_ptr(), mime.as_ptr());
                (api.fmt_set_int32)(fmt, c"sample-rate".as_ptr(), rate);
                (api.fmt_set_int32)(fmt, c"channel-count".as_ptr(), 1);
                if let Some(br) = bitrate {
                    (api.fmt_set_int32)(fmt, c"bitrate".as_ptr(), br);
                }
                let flags = if encode { 1 } else { 0 };
                let rc = (api.configure)(codec, fmt, std::ptr::null_mut(), std::ptr::null_mut(), flags);
                (api.fmt_delete)(fmt);
                if rc != 0 || (api.start)(codec) != 0 {
                    (api.delete)(codec);
                    return None;
                }
                Some(Self { api, codec, pts_us: 0 })
            }
        }

        fn process(&mut self, input: &[u8], out: &mut Vec<u8>) -> bool {
            out.clear();
            if input.is_empty() {
                return false;
            }
            // SAFETY: valid configured & started `AMediaCodec*` and validated buffer bounds.
            unsafe {
                let in_idx = (self.api.deq_in)(self.codec, 10_000);
                if in_idx < 0 {
                    return false;
                }
                let mut cap = 0usize;
                let ptr = (self.api.in_buf)(self.codec, in_idx as usize, &mut cap);
                if ptr.is_null() || cap < input.len() {
                    let _ = (self.api.q_in)(self.codec, in_idx as usize, 0, 0, self.pts_us, 0);
                    return false;
                }
                std::ptr::copy_nonoverlapping(input.as_ptr(), ptr, input.len());
                if (self.api.q_in)(self.codec, in_idx as usize, 0, input.len(), self.pts_us, 0) != 0 {
                    return false;
                }
                self.pts_us += 20_000;
                for _ in 0..4 {
                    let mut info = AMediaCodecBufferInfo::default();
                    let out_idx = (self.api.deq_out)(self.codec, &mut info, 10_000);
                    if out_idx >= 0 {
                        let mut out_cap = 0usize;
                        let out_ptr = (self.api.out_buf)(self.codec, out_idx as usize, &mut out_cap);
                        if !out_ptr.is_null() && info.size > 0 && info.offset >= 0 {
                            let start = info.offset as usize;
                            let end = start.saturating_add(info.size as usize);
                            if end <= out_cap {
                                out.extend_from_slice(std::slice::from_raw_parts(
                                    out_ptr.add(start),
                                    info.size as usize,
                                ));
                            }
                        }
                        let _ = (self.api.rel_out)(self.codec, out_idx as usize, false);
                        return !out.is_empty();
                    }
                    if out_idx == -1 {
                        break;
                    }
                }
                false
            }
        }
    }

    impl Drop for CodecSide {
        fn drop(&mut self) {
            // SAFETY: `self.codec` was opened via `AMediaCodec_create*ByType` and started.
            unsafe {
                let _ = (self.api.stop)(self.codec);
                let _ = (self.api.delete)(self.codec);
            }
        }
    }

    struct NdkVoiceCodec {
        enc: Option<CodecSide>,
        dec: Option<CodecSide>,
        scratch: Vec<u8>,
    }

    // SAFETY: `NdkVoiceCodec` instances are created per thread (one for mic TX, one for speaker RX) with no alias.
    unsafe impl Send for NdkVoiceCodec {}

    impl VoiceCodec for NdkVoiceCodec {
        fn encode(&mut self, pcm_mono: &[i16], out: &mut Vec<u8>) -> bool {
            let Some(enc) = self.enc.as_mut() else { return false };
            self.scratch.clear();
            self.scratch.reserve(pcm_mono.len() * 2);
            for &s in pcm_mono {
                self.scratch.extend_from_slice(&s.to_le_bytes());
            }
            enc.process(&self.scratch, out)
        }

        fn decode(&mut self, frame: &[u8], out_pcm: &mut Vec<i16>) -> bool {
            let Some(dec) = self.dec.as_mut() else { return false };
            out_pcm.clear();
            if !dec.process(frame, &mut self.scratch) {
                return false;
            }
            out_pcm.reserve(self.scratch.len() / 2);
            for chunk in self.scratch.chunks_exact(2) {
                out_pcm.push(i16::from_le_bytes([chunk[0], chunk[1]]));
            }
            !out_pcm.is_empty()
        }
    }

    /// NDK `libmediandk.so` factory for AMR-WB / AMR-NB voice call codecs.
    pub struct NdkVoiceCodecFactory;

    impl VoiceCodecFactory for NdkVoiceCodecFactory {
        fn create_amr_wb_decoder(&self) -> Option<Box<dyn VoiceCodec>> {
            let dec = CodecSide::open(c"audio/amr-wb", 16_000, None)?;
            Some(Box::new(NdkVoiceCodec { enc: None, dec: Some(dec), scratch: Vec::with_capacity(640) }))
        }

        fn create_amr_wb_encoder(&self) -> Option<Box<dyn VoiceCodec>> {
            let enc = CodecSide::open(c"audio/amr-wb", 16_000, Some(23_850))?;
            Some(Box::new(NdkVoiceCodec { enc: Some(enc), dec: None, scratch: Vec::with_capacity(640) }))
        }

        fn create_amr_nb_decoder(&self) -> Option<Box<dyn VoiceCodec>> {
            let dec = CodecSide::open(c"audio/3gpp", 8_000, None)?;
            Some(Box::new(NdkVoiceCodec { enc: None, dec: Some(dec), scratch: Vec::with_capacity(320) }))
        }

        fn create_amr_nb_encoder(&self) -> Option<Box<dyn VoiceCodec>> {
            let enc = CodecSide::open(c"audio/3gpp", 8_000, Some(12_200))?;
            Some(Box::new(NdkVoiceCodec { enc: Some(enc), dec: None, scratch: Vec::with_capacity(320) }))
        }

        fn create_amr_wb(&self) -> Option<Box<dyn VoiceCodec>> {
            let enc = CodecSide::open(c"audio/amr-wb", 16_000, Some(23_850))?;
            let dec = CodecSide::open(c"audio/amr-wb", 16_000, None)?;
            Some(Box::new(NdkVoiceCodec { enc: Some(enc), dec: Some(dec), scratch: Vec::with_capacity(640) }))
        }

        fn create_amr_nb(&self) -> Option<Box<dyn VoiceCodec>> {
            let enc = CodecSide::open(c"audio/3gpp", 8_000, Some(12_200))?;
            let dec = CodecSide::open(c"audio/3gpp", 8_000, None)?;
            Some(Box::new(NdkVoiceCodec { enc: Some(enc), dec: Some(dec), scratch: Vec::with_capacity(320) }))
        }
    }
}

#[cfg(target_os = "android")]
fn unblock_termination_signals() {
    // SAFETY: `set` is stack-allocated and populated with standard termination signals; `pthread_sigmask` unblocks them
    // so `oneios-audio` never inherits a blocked signal mask from its parent process.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT] {
            libc::sigaddset(&mut set, sig);
        }
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
    }
}

#[cfg(target_os = "android")]
fn main() {
    unblock_termination_signals();
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--voice") {
        std::process::exit(onebridges::audio::aaudio_helper::main_voice_with(
            &args,
            std::sync::Arc::new(ndk::Ndk),
            std::sync::Arc::new(ndk::NdkVoiceCodecFactory),
        ));
    }
    std::process::exit(onebridges::audio::aaudio_helper::main_with(&args, std::sync::Arc::new(ndk::Ndk)));
}

#[cfg(not(target_os = "android"))]
fn main() {
    eprintln!("oneios-audio: AAudio is Android's: this build has none (the helper's logic is tested with a fake)");
    std::process::exit(1);
}
