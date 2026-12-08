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

pub use onecell_parse::{isub, props, registry, uplink, CellUplink, Snapshot};

pub mod apn;
pub mod client;
pub mod iradio;
