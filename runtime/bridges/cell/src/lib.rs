// SPDX-License-Identifier: MIT
//! onecell: cellular state parsing, `wifi=cell` uplink verdict, and direct Android Stable AIDL `IRadio*` v2/v3
//! host client for Samsung `rild` (`docs/cellular.md`).
//!
//! - [`props`], [`registry`], [`isub`], [`uplink`], [`Snapshot`], [`CellUplink`]: re-exported from the
//!   zero-dependency `onecell-parse` crate (shared with `oneios-tool phone sim`).
//! - [`iradio`]: frozen AOSP v2 (S24 Ultra) & v3 (S25 Ultra) AIDL descriptors, verified hashes, transaction
//!   codes, and privacy-safe parcel codecs for `IRadio{Modem,Sim,Network,Data,Messaging,Config}` (including
//!   `getImsiForApp` prefix extraction with immediate volatile zeroization and redacted `AppStatus.aid`).
//! - [`apn`]: carrier-agnostic APN & IMS discovery from `/data/user_de/...`, `/data_mirror/...`, and
//!   `ril.attach.apn{slot}`, matched by SIM home numeric (`imsi_prefix.starts_with(rec_numeric)`).
//! - [`client`]: read-only HAL discovery (`probe_slot`, `probe_config`) and active session binder client
//!   (`RadioClient`) with callback dispatcher, `*_ACK_EXP` wakelock acks, and clean shutdown restore.
//! - [`sms_pdu`] & [`sms_bridge`]: GSM 03.38/03.40 SMS PDU codecs and `IRadioMessaging`/IMS SMS TX/RX bridge.
//! - [`iradio_voice`], [`ims`], & [`voice_bridge`]: `IRadioVoice` + `ISim`/`USim` AKA auth, SIP/IPsec XFRM/RTP
//!   VoLTE IMS engine, and `OB_CELL_VOICE_*` CallKit bridge.

pub use onecell_parse::{isub, props, registry, uplink, CellUplink, Snapshot};

pub mod apn;
pub mod client;
pub mod ims;
pub mod iradio;
pub mod iradio_voice;
pub mod qmi_emu;
pub mod qrtr_rf;
pub mod sim_manager;
pub mod sms_bridge;
pub mod sms_pdu;
pub mod state;
pub mod voice_bridge;
