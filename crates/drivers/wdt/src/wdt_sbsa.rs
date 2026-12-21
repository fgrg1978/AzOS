// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Arm SBSA Generic Watchdog (`WDT_SBSA`). The caller maps both frames.
//! The parent module holds the windows and installs this as the system
//! watchdog.
//!
//! Device tree node `arm,sbsa-gwdt`: `reg` is the control frame, then the
//! refresh frame (Linux `sbsa_gwdt.c`, resources 0 and 1). ACPI GTDT
//! watchdog entries need an aarch64 table walk this kernel does not do yet.
//!
//! Two stages, one reset. The counter is compared with `WCV`. The first
//! expiry raises WS0 and adds `WOR` ticks to `WCV`. A second expiry with no
//! refresh raises WS1, which the platform wires to reset. WS0 is left
//! alone, so reset comes two `WOR` periods after the last refresh. `WOR`
//! is half the requested timeout (Linux single-stage mode, `action=0`,
//! the default).
//!
//! The counter runs at the system counter rate, `CNTFRQ_EL0`. The caller
//! reads it (`timebase::freq`) and passes it in. Kconfig `TIMER_FREQ` is
//! the wrong clock.
//!
//! Control frame:
//!
//! ```text
//! 0x000  WCS     bit 0 EN, bit 1 WS0, bit 2 WS1 (status)
//! 0x008  WOR     32 bits on architecture version 0; 48 bits across
//!                0x008 and 0x00C on version 1, low word first. A write
//!                refreshes the watchdog.
//! 0xFCC  W_IIDR  bits 19:16 are the architecture version
//! ```
//!
//! Refresh frame: any write to `0x000 WRR` refreshes.

use azos_drvkit::Mmio;

/// Control frame and refresh frame of one watchdog.
pub struct Frames<C, R> {
    pub ctrl: C,
    pub refresh: R,
}

pub const WCS: usize = 0x000;
pub const WOR: usize = 0x008;
pub const W_IIDR: usize = 0xFCC;
pub const WRR: usize = 0x000;

pub const WCS_EN: u32 = 1 << 0;

/// Both frames are at least this long. `W_IIDR` sits at 0xFCC.
pub const SBSA_FRAME_MIN_BYTES: u64 = 0x1000;

/// Version 0 has a 32-bit `WOR`. Later versions have 48 bits.
pub fn version(f: &Frames<impl Mmio, impl Mmio>) -> u32 {
    (f.ctrl.read32(W_IIDR) >> 16) & 0xF
}

/// Largest `WOR` this architecture version can hold.
pub const fn wor_max(version: u32) -> u64 {
    if version == 0 { u32::MAX as u64 } else { (1 << 48) - 1 }
}

/// `WOR` for a reset `timeout_ms` after the last refresh, at `cntfrq` Hz.
/// Half the timeout: WS1 is the second stage. Clamped to what this version's
/// `WOR` can hold, and at least one tick. Also returns that timeout in ms.
pub fn wor_for_ms(timeout_ms: u32, cntfrq: u64, version: u32) -> (u64, u32) {
    let max = wor_max(version);
    let wor = (cntfrq.saturating_mul(timeout_ms as u64) / 2000).clamp(1, max);
    let armed = (wor.saturating_mul(2000) / cntfrq.max(1)).min(u32::MAX as u64) as u32;
    (wor, armed)
}

/// Program `WOR` while stopped. That write refreshes; then `WRR`, then enable.
pub fn arm(f: &Frames<impl Mmio, impl Mmio>, wor: u64, version: u32) {
    f.ctrl.write32(WCS, 0);
    f.ctrl.write32(WOR, wor as u32);
    if version != 0 {
        f.ctrl.write32(WOR + 4, (wor >> 32) as u32);
    }
    f.refresh.write32(WRR, 0);
    f.ctrl.write32(WCS, WCS_EN);
}

/// Starts a new first stage.
pub fn kick(f: &Frames<impl Mmio, impl Mmio>) {
    f.refresh.write32(WRR, 0);
}

/// Clearing `WCS` stops the counter.
pub fn disarm(f: &Frames<impl Mmio, impl Mmio>) {
    f.ctrl.write32(WCS, 0);
}
