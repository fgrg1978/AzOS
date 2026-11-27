// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! U-mode cannot `wfi` (a hart with S-mode traps it), so idle spins. The timer tick still preempts it.

pub extern "C" fn main(_region: usize, _info: usize) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
