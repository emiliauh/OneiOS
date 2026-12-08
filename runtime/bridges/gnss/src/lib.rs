// SPDX-License-Identifier: MIT
//! Host GNSS / GPS bridge for OneiOS (`android.hardware.gnss.IGnss/default`, v1..v4).

pub mod ignss;
pub mod wire;

#[cfg(test)]
mod tests;
