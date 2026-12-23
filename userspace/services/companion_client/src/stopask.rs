// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The stop a ring-3 program asks for. The ordinary zero first; a zero the kernel did not carry out is asked once more, then the kernel's e-stop latch is asked for.
//! The latch is `Motor::estop`: on the ground it stops and latches, and a drone in the air lands instead of cutting its motors. A machine with no such wheel has nothing to stop, so its answer never asks for the latch.

use crate::outcome;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop<T> {
    /// The zero was carried out, or there is no wheel to stop.
    Zeroed,
    /// The zero was not; the kernel took the e-stop, and this is what it did.
    Latched(T),
    /// Neither: nothing confirms that the wheels stopped.
    Unconfirmed,
}

impl<T> Stop<T> {
    pub fn taken(&self) -> bool {
        !matches!(self, Stop::Unconfirmed)
    }
}

/// Whether a zero left nothing turning: the kernel carried it out, or answered that the wheel is not there.
pub fn at_rest(zero: Result<(), u32>) -> bool {
    matches!(zero, Ok(()) | Err(outcome::UNSUPPORTED))
}

/// `zero` asks for the zero and answers whether nothing is left turning ([`at_rest`]). `latch` asks for the e-stop and answers what the kernel did, `None` when it took none.
pub fn stop_or_latch<T>(mut zero: impl FnMut() -> bool, latch: impl FnOnce() -> Option<T>) -> Stop<T> {
    #[cfg(not(feature = "stop-unconfirmed-canary"))]
    {
        if zero() || zero() {
            return Stop::Zeroed;
        }
        latch().map_or(Stop::Unconfirmed, Stop::Latched)
    }
    #[cfg(feature = "stop-unconfirmed-canary")]
    {
        let _ = (zero(), latch);
        Stop::Zeroed
    }
}
