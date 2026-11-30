// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Distributed-clock arithmetic (ETG.1000.4 §9.1). Times are nanoseconds; 32-bit port times wrap every 4.29 s, so every subtraction wraps.

use crate::Error;

pub fn system_time_offset(target: u64, local_rx: u64, delay: u32) -> u64 {
    target.wrapping_sub(local_rx).wrapping_add(u64::from(delay))
}

/// `p0` is [`crate::reg::RX_TIME_P0`] (from the master); `p1` is [`crate::reg::RX_TIME_P1`] (the return), ignored for the last slave, which loops the frame itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortTimes {
    pub p0: u32,
    pub p1: u32,
}

/// Hop delay is half the drop in the round-trip gap (`p1 - p0`); the ESC's forwarding time is inside every gap and cancels.
pub fn line_delays(times: &[PortTimes], out: &mut [u32]) -> Result<(), Error> {
    if out.len() != times.len() {
        return Err(Error::BufferTooSmall);
    }
    let n = times.len();
    let gap = |i: usize| if i + 1 < n { times[i].p1.wrapping_sub(times[i].p0) } else { 0 };
    let mut delay = 0u32;
    for (i, slot) in out.iter_mut().enumerate() {
        if i > 0 {
            let diff = gap(i - 1).wrapping_sub(gap(i));
            if diff >= 1 << 31 {
                return Err(Error::BadTimestamps);
            }
            delay = delay.checked_add(diff / 2).ok_or(Error::BadTimestamps)?;
        }
        *slot = delay;
    }
    Ok(())
}
