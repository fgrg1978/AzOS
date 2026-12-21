// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel and ring-3 share the buzzer PWM channel. Only one may write. A standby host, or a timed step of a sound already playing, must not cut in on the holder.
//! The lock covers the check and the write. The kernel host writes the channel directly and does not take this gate.

use azos_sync::SpinLock;

pub use azos_buzzer::BUZZER_PWM_CHANNEL as CHANNEL;

static RING3_HOLDS_CHANNEL: SpinLock<bool> = SpinLock::new(false);

/// Give the channel to the ring-3 host (`true`) or take it back (`false`). Returns only after any ring-3 write already in progress has finished.
pub fn set_ring3_holds_channel(on: bool) {
    *RING3_HOLDS_CHANNEL.lock() = on;
}

/// Run `write` if the ring-3 host holds the channel. `None` means it does not, and nothing was written.
pub fn ring3_channel_write<R>(write: impl FnOnce() -> R) -> Option<R> {
    let held = RING3_HOLDS_CHANNEL.lock();
    if *held { Some(write()) } else { None }
}
