// SPDX-License-Identifier: MIT
//! Host GNSS / GPS bridge for OneiOS (`android.hardware.gnss.IGnss/default`, v1..v4).

pub mod ignss;
pub mod wire;

pub use ignss::{
    CallbackState, EventListenerSlot, GnssEvent, GnssEventListener, GnssLocation, GnssSession, PositionModeOptions,
};

#[cfg(test)]
mod tests;
