// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! On 32-bit Pis booted by VideoCore there is no PSCI reset or power-off, so use the PM watchdog and RSTS boot partition.
//! Every write needs the password in bits 31:24. The 20-bit watchdog counts down at 65 536 Hz.

use azos_drvkit::Mmio;

pub const RSTC: usize = 0x1c;
/// VideoCore firmware reads the boot-partition field in RSTS after reset.
pub const RSTS: usize = 0x20;
/// Watchdog counter (20 bits, 65 536 ticks per second).
pub const WDOG: usize = 0x24;
pub const MIN_WINDOW: u64 = WDOG as u64 + 4;

/// Every write must carry the password in bits 31:24 or hardware ignores it.
pub const PASSWORD: u32 = 0x5a00_0000;
/// Low 20 bits of WDOG hold the countdown.
pub const WDOG_TIME_MASK: u32 = 0x000f_ffff;
/// WRCFG is bits 5:4 of RSTC. This mask clears that field.
pub const RSTC_WRCFG_CLR: u32 = 0xffff_ffcf;
/// WRCFG value that triggers a full SoC reset when WDOG expires.
pub const RSTC_WRCFG_FULL_RESET: u32 = 0x0000_0020;
/// Stop the watchdog with WRCFG and the reset control cleared.
pub const RSTC_RESET: u32 = 0x0000_0102;
/// `RSTS` with the partition bits (0, 2, 4, 6, 8, 10) cleared.
pub const RSTS_PARTITION_CLR: u32 = 0xffff_faaa;
/// The partition the firmware halts on: the Pi's power-off.
pub const PARTITION_HALT: u8 = 63;
/// WDOG counts at 65 536 ticks per second.
pub const TICKS_PER_S: u32 = 1 << 16;
/// The countdown of a reset asked for now: 10 ticks, about 150 us.
pub const RESET_TICKS: u32 = 10;

/// Boot partition `p` (0..=63), spread over even bit positions 0..=10 of `RSTS`.
pub const fn partition_bits(p: u8) -> u32 {
    let p = p as u32 & 0x3f;
    let mut out = 0;
    let mut i = 0;
    while i < 6 {
        out |= (p >> i & 1) << (2 * i);
        i += 1;
    }
    out
}

/// Clamp the timeout to the counter’s range and program at least one tick because zero causes immediate reset.
pub const fn ticks_for_ms(ms: u32) -> u32 {
    let t = (ms as u64 * TICKS_PER_S as u64) / 1000;
    if t > WDOG_TIME_MASK as u64 {
        WDOG_TIME_MASK
    } else if t == 0 {
        1
    } else {
        t as u32
    }
}

/// Largest millisecond timeout representable by the watchdog counter.
pub const MAX_TIMEOUT_MS: u32 = (WDOG_TIME_MASK as u64 * 1000 / TICKS_PER_S as u64) as u32;

/// Load and arm the watchdog; writing `WDOG` also restarts the countdown.
pub fn arm<R: Mmio>(r: &R, ticks: u32) {
    r.write32(WDOG, PASSWORD | (ticks & WDOG_TIME_MASK));
    let cur = r.read32(RSTC);
    r.write32(RSTC, PASSWORD | (cur & RSTC_WRCFG_CLR) | RSTC_WRCFG_FULL_RESET);
}

pub fn disarm<R: Mmio>(r: &R) {
    r.write32(RSTC, PASSWORD | RSTC_RESET);
}

/// Arm a watchdog reset and wait for it to fire after [`RESET_TICKS`].
/// Firmware reads partition 0 as reboot and [`PARTITION_HALT`] as halt, with board power still on.
pub fn restart<R: Mmio>(r: &R, partition: u8) {
    #[cfg(not(feature = "pm-partition-canary"))]
    let bits = partition_bits(partition);
    // Canary: write the partition without spreading its bits. Firmware reads 63 back as 21 and boots instead of halting.
    #[cfg(feature = "pm-partition-canary")]
    let bits = partition as u32;
    let rsts = r.read32(RSTS);
    r.write32(RSTS, PASSWORD | (rsts & RSTS_PARTITION_CLR) | bits);
    arm(r, RESET_TICKS);
}

pub fn armed<R: Mmio>(r: &R) -> bool {
    r.read32(RSTC) & !RSTC_WRCFG_CLR == RSTC_WRCFG_FULL_RESET
}
