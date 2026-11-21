// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which host may write the buzzer's PWM channel.
//!
//! The kernel host and the ring-3 host both drive that one channel. The
//! ring-3 host stays up, idle, while the driver sits in the kernel, so only
//! one of them may write. The gate is [`ring3_channel_write`], where the
//! ring-3 host's `Pwm` calls land. A standby host coming up, or a timed step
//! of a sound it was already playing, must not cut in on the holder.
//!
//! The lock covers the check and the write, so [`set_ring3_holds_channel`]
//! waits out a write already in progress. Once it returns, nothing from the
//! previous holder is still being stored. The kernel host writes the channel
//! directly and does not take this gate.

use azos_sync::SpinLock;

/// The PWM channel the buzzer is wired to.
pub use azos_buzzer::BUZZER_PWM_CHANNEL as CHANNEL;

static RING3_HOLDS_CHANNEL: SpinLock<bool> = SpinLock::new(false);

/// Give the channel to the ring-3 host (`true`) or take it back (`false`).
/// Returns only after any ring-3 write already in progress has finished.
pub fn set_ring3_holds_channel(on: bool) {
    *RING3_HOLDS_CHANNEL.lock() = on;
}

/// Run `write` if the ring-3 host holds the channel. `None` means it does
/// not, and nothing was written.
pub fn ring3_channel_write<R>(write: impl FnOnce() -> R) -> Option<R> {
    let held = RING3_HOLDS_CHANNEL.lock();
    if *held { Some(write()) } else { None }
}
