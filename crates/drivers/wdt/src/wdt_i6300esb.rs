// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Intel 6300ESB watchdog (`WDT_I6300ESB`), the PCI function QEMU models as
//! `-device i6300esb` (`8086:25ab`). It sits behind PCIe on the x86_64 q35,
//! the arm virt and the riscv virt machines, so one driver gives the same
//! real reset on the three ISAs.
//!
//! Two windows: the function's configuration space (the caller maps its
//! ECAM page) and BAR 0 (16 bytes of memory). The parent module owns both
//! and the handoff to the system watchdog.
//!
//! Configuration space, accessed at the width shown (the device ignores
//! any other):
//!
//! ```text
//! 0x60  CONFIG  16 bit: bit 5 clear = a stage-2 expiry drives the reset output,
//!               bit 2 = decrement clock (0: about 1 kHz), bits 1:0 = what a
//!               stage-1 expiry does (3: nothing)
//! 0x68  LOCK     8 bit: bit 0 lock until reset, bit 1 enable, bit 2 free-run
//! ```
//!
//! BAR 0, 32-bit timers and a 16-bit reload register:
//!
//! ```text
//! 0x00  TIMER1  stage-1 preload, 20 bits
//! 0x04  TIMER2  stage-2 preload, 20 bits
//! 0x0c  RELOAD  bit 8 restarts stage 1, bit 9 reads as "the last reset was
//!               this watchdog's" and clears when written 1
//! ```
//!
//! Every write to TIMER1, TIMER2 or RELOAD needs `0x80` then `0x86` written
//! to RELOAD just before it; the device forgets the unlock after one write.
//! A count is about 1 ms. A timeout is both stages, so the stage preload is
//! half of it.

use azos_drvkit::Mmio;

pub const VENDOR_INTEL: u16 = 0x8086;
pub const DEVICE_6300ESB: u16 = 0x25ab;
/// Bytes of BAR 0 the registers use.
pub const BAR0_BYTES: u64 = 0x10;

pub const CFG_CONFIG: usize = 0x60;
pub const CFG_LOCK: usize = 0x68;

/// Reset on the second expiry, the 1 kHz clock, no stage-1 action.
pub const CONFIG_RESET_ON_EXPIRY: u16 = 0x0003;
pub const CONFIG_OUTPUT_OFF: u16 = 1 << 5;

pub const LOCK_LOCKED: u8 = 1 << 0;
pub const LOCK_ENABLE: u8 = 1 << 1;

pub const TIMER1: usize = 0x00;
pub const TIMER2: usize = 0x04;
pub const RELOAD: usize = 0x0c;
pub const RELOAD_RESTART: u16 = 1 << 8;
pub const RELOAD_FIRED: u16 = 1 << 9;
pub const UNLOCK1: u16 = 0x80;
pub const UNLOCK2: u16 = 0x86;

/// Largest stage preload.
pub const MAX_PRELOAD: u32 = 0xF_FFFF;
/// Counts per second of one stage: Linux's `time << 9` for a second of both.
const COUNTS_PER_S_PER_STAGE: u64 = 512;

/// Why this watchdog was left unused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// `LOCK.lock` is set: only a reset releases it, so it cannot be driven.
    Locked,
    /// No window, or another hardware watchdog is already installed.
    Busy,
}

/// Stage preload for a whole timeout of `timeout_ms`, and the timeout it gives
/// in ms. At least one count, at most [`MAX_PRELOAD`].
pub const fn preload_for_ms(timeout_ms: u32) -> (u32, u32) {
    let p = (timeout_ms as u64 * COUNTS_PER_S_PER_STAGE + 999) / 1000;
    let p = if p == 0 { 1 } else if p > MAX_PRELOAD as u64 { MAX_PRELOAD as u64 } else { p };
    (p as u32, (p * 1000 / COUNTS_PER_S_PER_STAGE) as u32)
}

fn unlock(w: &impl Mmio) {
    w.write16(RELOAD, UNLOCK1);
    w.write16(RELOAD, UNLOCK2);
}

/// Take the function over: reset action, no interrupt, stopped.
/// `Ok(fired)` means this watchdog caused the last reset; the flag is cleared.
pub fn setup(cfg: &impl Mmio, w: &impl Mmio) -> Result<bool, Refused> {
    if cfg.read8(CFG_LOCK) & LOCK_LOCKED != 0 {
        return Err(Refused::Locked);
    }
    cfg.write16(CFG_CONFIG, CONFIG_RESET_ON_EXPIRY);
    cfg.write8(CFG_LOCK, 0);
    let fired = w.read16(RELOAD) & RELOAD_FIRED != 0;
    if fired {
        unlock(w);
        w.write16(RELOAD, RELOAD_FIRED);
    }
    Ok(fired)
}

/// Both stage preloads to `preload`, a restart, then the enable.
pub fn arm(cfg: &impl Mmio, w: &impl Mmio, preload: u32) {
    unlock(w);
    w.write32(TIMER1, preload);
    unlock(w);
    w.write32(TIMER2, preload);
    unlock(w);
    w.write16(RELOAD, RELOAD_RESTART);
    cfg.write8(CFG_LOCK, LOCK_ENABLE);
}

/// Restart stage 1.
pub fn kick(w: &impl Mmio) {
    unlock(w);
    w.write16(RELOAD, RELOAD_RESTART);
}

/// A restart, then the enable bit cleared (the order the datasheet gives).
pub fn disarm(cfg: &impl Mmio, w: &impl Mmio) {
    kick(w);
    cfg.write8(CFG_LOCK, 0);
}
