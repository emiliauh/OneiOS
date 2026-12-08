// SPDX-License-Identifier: MIT
//! Host biometric state machine (`BioService`) bridging `OB_CH_BIOMETRIC` messages
//! (`drivers/biometric/oneios_bio_proto.h`) to Android `IFingerprint/default` v3 (`ISession`).

use crate::ifingerprint::{FingerprintBackend, SessionCallbackEvent};
use crate::proto::{
    ObBioAcquired, ObBioAuthStart, ObBioError, ObBioLockout, ObBioMatchFail, ObBioMatchOk, ObBioState,
    OB_BIO_ACQUIRED, OB_BIO_AUTH_CANCEL, OB_BIO_AUTH_START, OB_BIO_ENUMERATE, OB_BIO_ERROR, OB_BIO_LOCKOUT,
    OB_BIO_LOCKOUT_NONE, OB_BIO_LOCKOUT_PERMANENT, OB_BIO_LOCKOUT_TIMED, OB_BIO_MATCH_FAIL,
    OB_BIO_MATCH_FLAG_HAS_HAT, OB_BIO_MATCH_OK, OB_BIO_PROTO_VERSION, OB_BIO_QUERY, OB_BIO_SENSOR_ULTRASONIC_FP,
    OB_BIO_STATE,
};
use std::sync::{Arc, Mutex, PoisonError, Weak};

/// TX callback invoked with `(msg_kind, payload_bytes)` to push events to the guest on `OB_CH_BIOMETRIC`.
pub type BioTxFn = Arc<dyn Fn(u16, &[u8]) + Send + Sync>;

struct BioInner {
    state: ObBioState,
    session_open: bool,
    active_op_id: Option<u32>,
    next_seq: u32,
    tx: Option<BioTxFn>,
}

/// Manages `IFingerprint` session lifecycle, enrollment count, single active `ICancellationSignal`,
/// and `OB_CH_BIOMETRIC` TX emission. Always closes `ISession` on [`BioService::shutdown`] and [`Drop`].
pub struct BioService {
    backend: Arc<dyn FingerprintBackend>,
    inner: Mutex<BioInner>,
}

impl BioService {
    pub fn new(backend: Arc<dyn FingerprintBackend>) -> Arc<Self> {
        let state = ObBioState {
            version: OB_BIO_PROTO_VERSION,
            available: 1,
            sensor_type: OB_BIO_SENSOR_ULTRASONIC_FP,
            enrolled_count: 0,
            lockout_state: OB_BIO_LOCKOUT_NONE,
            active: 0,
            pad: 0,
            sensor_id: 0,
            lockout_ms: 0,
            seq: 0,
        };
        Arc::new(Self {
            backend,
            inner: Mutex::new(BioInner { state, session_open: false, active_op_id: None, next_seq: 1, tx: None }),
        })
    }

    pub fn set_tx(&self, tx: Option<BioTxFn>) {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).tx = tx;
    }

    pub fn state(&self) -> ObBioState {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).state
    }

    pub fn is_session_open(&self) -> bool {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).session_open
    }

    /// Opens the `IFingerprint` session on demand (reopening if dead/closed) and queries `SensorProps`.
    pub fn ensure_session(self: &Arc<Self>) -> Result<(), i32> {
        let already_open = {
            let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            g.session_open && !self.backend.is_dead()
        };
        if already_open {
            return Ok(());
        }

        let props = self.backend.sensor_props().unwrap_or_default();
        let primary = props.first().copied().unwrap_or_default();
        let sensor_id = primary.sensor_id;
        let sensor_type = primary.sensor_type.to_wire_sensor_type();

        let weak: Weak<Self> = Arc::downgrade(self);
        let sink = Arc::new(move |ev: SessionCallbackEvent| {
            if let Some(svc) = weak.upgrade() {
                svc.on_callback(ev);
            }
        });

        self.backend.open_session(sensor_id, 0, sink)?;
        {
            let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            g.session_open = true;
            g.state.available = 1;
            g.state.sensor_type = sensor_type;
            g.state.sensor_id = sensor_id as u32;
        }
        let _ = self.backend.enumerate_enrollments();
        Ok(())
    }

    /// Handles one guest -> host message on `OB_CH_BIOMETRIC`.
    pub fn handle_guest_message(self: &Arc<Self>, kind: u16, payload: &[u8]) {
        match kind {
            OB_BIO_QUERY => {
                if self.ensure_session().is_err() {
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    g.state.available = 0;
                    g.state.active = 0;
                }
                self.emit_state();
            }
            OB_BIO_ENUMERATE => {
                if self.ensure_session().is_ok() {
                    let _ = self.backend.enumerate_enrollments();
                }
                self.emit_state();
            }
            OB_BIO_AUTH_START => {
                let Some(req) = ObBioAuthStart::parse(payload) else {
                    self.emit_error(0, -22, 0);
                    return;
                };
                if let Err(rc) = self.ensure_session() {
                    self.emit_error(req.op_id, rc, 0);
                    self.emit_state();
                    return;
                }
                let had_active = {
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    let prev = g.state.active != 0;
                    g.active_op_id = Some(req.op_id);
                    g.state.active = 1;
                    prev
                };
                if had_active {
                    let _ = self.backend.cancel_auth();
                }
                if let Err(rc) = self.backend.authenticate(i64::from(req.op_id)) {
                    {
                        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                        g.active_op_id = None;
                        g.state.active = 0;
                    }
                    self.emit_error(req.op_id, rc, 0);
                }
                self.emit_state();
            }
            OB_BIO_AUTH_CANCEL => {
                let _ = self.backend.cancel_auth();
                {
                    let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                    g.active_op_id = None;
                    g.state.active = 0;
                }
                self.emit_state();
            }
            _ => {}
        }
    }

    fn on_callback(&self, ev: SessionCallbackEvent) {
        let mut emit_state = false;
        let mut extra: Option<(u16, Vec<u8>)> = None;

        {
            let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let op_id = g.active_op_id.unwrap_or(0);
            match ev {
                SessionCallbackEvent::ChallengeGenerated | SessionCallbackEvent::InteractionDetected => {}
                SessionCallbackEvent::Acquired { info, vendor_code } => {
                    let msg = ObBioAcquired { info, vendor_code, op_id };
                    extra = Some((OB_BIO_ACQUIRED, msg.to_bytes()));
                }
                SessionCallbackEvent::Error { error, vendor_code } => {
                    g.active_op_id = None;
                    g.state.active = 0;
                    let msg = ObBioError { op_id, error, vendor_code };
                    extra = Some((OB_BIO_ERROR, msg.to_bytes()));
                    emit_state = true;
                }
                SessionCallbackEvent::AuthenticationSucceeded { enrollment_id, has_hat } => {
                    g.active_op_id = None;
                    g.state.active = 0;
                    let seq = Self::next_seq_locked(&mut g);
                    let flags = if has_hat { OB_BIO_MATCH_FLAG_HAS_HAT } else { 0 };
                    let msg = ObBioMatchOk { op_id, enrollment_id, flags, seq };
                    extra = Some((OB_BIO_MATCH_OK, msg.to_bytes()));
                    emit_state = true;
                }
                SessionCallbackEvent::AuthenticationFailed => {
                    let seq = Self::next_seq_locked(&mut g);
                    let msg = ObBioMatchFail { op_id, reason: 0, lockout_ms: g.state.lockout_ms, seq };
                    extra = Some((OB_BIO_MATCH_FAIL, msg.to_bytes()));
                }
                SessionCallbackEvent::LockoutTimed { duration_ms } => {
                    g.active_op_id = None;
                    g.state.active = 0;
                    g.state.lockout_state = OB_BIO_LOCKOUT_TIMED;
                    let ms = duration_ms.clamp(0, i64::from(u32::MAX)) as u32;
                    g.state.lockout_ms = ms;
                    let seq = Self::next_seq_locked(&mut g);
                    let msg = ObBioLockout { permanent: 0, duration_ms: ms, seq };
                    extra = Some((OB_BIO_LOCKOUT, msg.to_bytes()));
                    emit_state = true;
                }
                SessionCallbackEvent::LockoutPermanent => {
                    g.active_op_id = None;
                    g.state.active = 0;
                    g.state.lockout_state = OB_BIO_LOCKOUT_PERMANENT;
                    g.state.lockout_ms = 0;
                    let seq = Self::next_seq_locked(&mut g);
                    let msg = ObBioLockout { permanent: 1, duration_ms: 0, seq };
                    extra = Some((OB_BIO_LOCKOUT, msg.to_bytes()));
                    emit_state = true;
                }
                SessionCallbackEvent::LockoutCleared => {
                    g.state.lockout_state = OB_BIO_LOCKOUT_NONE;
                    g.state.lockout_ms = 0;
                    emit_state = true;
                }
                SessionCallbackEvent::EnrollmentsEnumerated { count } => {
                    g.state.enrolled_count = count.min(usize::from(u8::MAX)) as u8;
                    emit_state = true;
                }
                SessionCallbackEvent::SessionClosed => {
                    g.session_open = false;
                    g.active_op_id = None;
                    g.state.active = 0;
                    emit_state = true;
                }
                SessionCallbackEvent::BinderDied(_) => {
                    g.session_open = false;
                    g.active_op_id = None;
                    g.state.active = 0;
                    g.state.available = 0;
                    emit_state = true;
                }
            }
        }

        if let Some((kind, bytes)) = extra {
            self.send_raw(kind, &bytes);
        }
        if emit_state {
            self.emit_state();
        }
    }

    fn next_seq_locked(g: &mut BioInner) -> u32 {
        let seq = g.next_seq;
        g.next_seq = g.next_seq.wrapping_add(1).max(1);
        seq
    }

    fn emit_error(&self, op_id: u32, error: i32, vendor_code: i32) {
        let msg = ObBioError { op_id, error, vendor_code };
        self.send_raw(OB_BIO_ERROR, &msg.to_bytes());
    }

    fn emit_state(&self) {
        let (tx, bytes) = {
            let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let seq = Self::next_seq_locked(&mut g);
            g.state.seq = seq;
            (g.tx.clone(), g.state.to_bytes())
        };
        if let Some(tx) = tx {
            tx(OB_BIO_STATE, &bytes);
        }
    }

    fn send_raw(&self, kind: u16, payload: &[u8]) {
        let tx = self.inner.lock().unwrap_or_else(PoisonError::into_inner).tx.clone();
        if let Some(tx) = tx {
            tx(kind, payload);
        }
    }

    /// Cancels any active authentication and closes `ISession` (`ISession::close()` ordinal 11)
    /// so Android `system_server` cleanly re-acquires the sensor on return to One UI.
    pub fn shutdown(&self) {
        let (was_active, was_open) = {
            let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let was_active = g.state.active != 0;
            let was_open = g.session_open;
            g.active_op_id = None;
            g.state.active = 0;
            g.session_open = false;
            g.tx = None;
            (was_active, was_open)
        };
        if was_active {
            let _ = self.backend.cancel_auth();
        }
        if was_open {
            let _ = self.backend.close_session();
        }
    }
}

impl Drop for BioService {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ifingerprint::{MockCall, MockFingerprintBackend, ERR_CANCELED};
    use crate::proto::{OB_BIO_PURPOSE_UNLOCK, OB_BIO_SENSOR_ULTRASONIC_FP};

    type TxLog = Arc<Mutex<Vec<(u16, Vec<u8>)>>>;

    fn tx_collector() -> (BioTxFn, TxLog) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let log_cb = Arc::clone(&log);
        let tx: BioTxFn = Arc::new(move |kind, payload| {
            log_cb.lock().unwrap().push((kind, payload.to_vec()));
        });
        (tx, log)
    }

    #[test]
    fn query_enumerate_auth_match_and_drop_closes_session() {
        let backend = Arc::new(MockFingerprintBackend::default());
        backend.queue_event(SessionCallbackEvent::EnrollmentsEnumerated { count: 2 });

        let svc = BioService::new(Arc::clone(&backend) as Arc<dyn FingerprintBackend>);
        let (tx, log) = tx_collector();
        svc.set_tx(Some(tx));

        // OB_BIO_QUERY opens session, enumerates enrollments, and emits OB_BIO_STATE.
        svc.handle_guest_message(OB_BIO_QUERY, &[]);
        assert!(svc.is_session_open());
        let st = svc.state();
        assert_eq!(st.version, OB_BIO_PROTO_VERSION);
        assert_eq!(st.available, 1);
        assert_eq!(st.sensor_type, OB_BIO_SENSOR_ULTRASONIC_FP);
        assert_eq!(st.enrolled_count, 2);

        // Start auth op 10; deliver Acquired + AuthenticationSucceeded.
        let req1 = ObBioAuthStart {
            op_id: 10,
            purpose: OB_BIO_PURPOSE_UNLOCK,
            flags: 0,
            pad: 0,
            acm_ctx_id: [0xaa; 16],
        };
        svc.handle_guest_message(OB_BIO_AUTH_START, &req1.to_bytes());
        assert_eq!(svc.state().active, 1);
        assert_eq!(backend.active_cancel_id(), Some(1));

        backend.emit(SessionCallbackEvent::Acquired { info: 1, vendor_code: 0 });
        backend.emit(SessionCallbackEvent::AuthenticationSucceeded { enrollment_id: 5, has_hat: true });
        assert_eq!(svc.state().active, 0);

        // Starting op 11 while op 11 is active and then starting op 12 cancels previous ICancellationSignal!
        let req2 = ObBioAuthStart { op_id: 11, ..req1 };
        let req3 = ObBioAuthStart { op_id: 12, ..req1 };
        svc.handle_guest_message(OB_BIO_AUTH_START, &req2.to_bytes());
        svc.handle_guest_message(OB_BIO_AUTH_START, &req3.to_bytes());
        assert_eq!(svc.state().active, 1);

        // Explicit cancel clears active state.
        svc.handle_guest_message(OB_BIO_AUTH_CANCEL, &[]);
        assert_eq!(svc.state().active, 0);
        assert_eq!(backend.active_cancel_id(), None);

        // Dropping BioService MUST call ISession::close().
        drop(svc);
        assert!(!backend.session_open());

        let calls = backend.calls();
        assert!(calls.contains(&MockCall::OpenSession { sensor_id: 0, user_id: 0 }));
        assert!(calls.contains(&MockCall::EnumerateEnrollments));
        assert!(calls.contains(&MockCall::Authenticate { operation_id: 10 }));
        assert!(calls.contains(&MockCall::CancelAuth { cancel_id: 2 }));
        assert!(calls.contains(&MockCall::CloseSession));

        let msgs = log.lock().unwrap();
        assert!(msgs.iter().any(|(k, b)| {
            *k == OB_BIO_ACQUIRED && ObBioAcquired::parse(b).is_some_and(|a| a.op_id == 10 && a.info == 1)
        }));
        assert!(msgs.iter().any(|(k, b)| {
            *k == OB_BIO_MATCH_OK
                && ObBioMatchOk::parse(b)
                    .is_some_and(|m| m.op_id == 10 && (m.flags & OB_BIO_MATCH_FLAG_HAS_HAT) != 0)
        }));
    }

    #[test]
    fn auth_fail_lockout_and_error_transitions() {
        let backend = Arc::new(MockFingerprintBackend::default());
        let svc = BioService::new(Arc::clone(&backend) as Arc<dyn FingerprintBackend>);
        let (tx, log) = tx_collector();
        svc.set_tx(Some(tx));

        let req = ObBioAuthStart { op_id: 21, purpose: OB_BIO_PURPOSE_UNLOCK, ..Default::default() };
        svc.handle_guest_message(OB_BIO_AUTH_START, &req.to_bytes());
        assert_eq!(svc.state().active, 1);

        // Match fail leaves auth active for retry.
        backend.emit(SessionCallbackEvent::AuthenticationFailed);
        assert_eq!(svc.state().active, 1);

        // Timed lockout ends auth and updates state.
        backend.emit(SessionCallbackEvent::LockoutTimed { duration_ms: 30_000 });
        assert_eq!(svc.state().active, 0);
        assert_eq!(svc.state().lockout_state, OB_BIO_LOCKOUT_TIMED);
        assert_eq!(svc.state().lockout_ms, 30_000);

        // Lockout cleared restores none.
        backend.emit(SessionCallbackEvent::LockoutCleared);
        assert_eq!(svc.state().lockout_state, OB_BIO_LOCKOUT_NONE);
        assert_eq!(svc.state().lockout_ms, 0);

        // Error ends auth.
        svc.handle_guest_message(OB_BIO_AUTH_START, &ObBioAuthStart { op_id: 22, ..req }.to_bytes());
        backend.emit(SessionCallbackEvent::Error { error: ERR_CANCELED, vendor_code: 0 });
        assert_eq!(svc.state().active, 0);

        // Permanent lockout.
        backend.emit(SessionCallbackEvent::LockoutPermanent);
        assert_eq!(svc.state().lockout_state, OB_BIO_LOCKOUT_PERMANENT);

        let msgs = log.lock().unwrap();
        assert!(msgs.iter().any(|(k, b)| *k == OB_BIO_MATCH_FAIL && ObBioMatchFail::parse(b).is_some()));
        assert!(msgs.iter().any(|(k, b)| {
            *k == OB_BIO_LOCKOUT
                && ObBioLockout::parse(b).is_some_and(|l| l.permanent == 0 && l.duration_ms == 30_000)
        }));
        assert!(msgs.iter().any(|(k, b)| {
            *k == OB_BIO_LOCKOUT && ObBioLockout::parse(b).is_some_and(|l| l.permanent == 1)
        }));
        assert!(msgs.iter().any(|(k, b)| {
            *k == OB_BIO_ERROR && ObBioError::parse(b).is_some_and(|e| e.op_id == 22 && e.error == ERR_CANCELED)
        }));
    }

    #[test]
    fn drop_while_active_cancels_and_closes_session() {
        let backend = Arc::new(MockFingerprintBackend::default());
        let svc = BioService::new(Arc::clone(&backend) as Arc<dyn FingerprintBackend>);
        svc.handle_guest_message(OB_BIO_AUTH_START, &ObBioAuthStart { op_id: 5, ..Default::default() }.to_bytes());
        assert!(svc.is_session_open());
        assert_eq!(svc.state().active, 1);

        drop(svc);
        assert!(!backend.session_open());
        assert_eq!(backend.active_cancel_id(), None);
        let calls = backend.calls();
        assert!(calls.contains(&MockCall::CancelAuth { cancel_id: 1 }));
        assert!(calls.contains(&MockCall::CloseSession));
    }
}
