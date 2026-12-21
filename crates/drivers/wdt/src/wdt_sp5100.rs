// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! AMD FCH watchdog ("SP5100 TCO", `WDT_SP5100_TCO`) on the Zen chipsets.
//! The caller maps two windows (`azos_drvkit::Mmio`): the PM bytes and the
//! watchdog registers. The parent module owns those windows and the handoff
//! to the system watchdog.
//!
//! Match the PCI id before using these addresses. The FCH is the chipset
//! behind SMBus `1022:790b` (AMD "KERNCZ"; Hygon `1d94:790b` is the same
//! part). The layout is Linux `sp5100_tco.c`'s `efch_mmio` at revision
//! [`ZEN_SMBUS_REV`] or later. The legacy index/data ports (0xCD6/0xCD7)
//! are gone, and the PM registers live in the FCH ACPI MMIO block. Those
//! addresses are fixed by the chip for that PCI id (the same constants as
//! Linux `sp5100_tco.h`; ACPI and PCI do not publish them) and are used
//! only after the id matches. [`is_efch_mmio`] rejects the older SB800/SP5100
//! layouts.
//!
//! Bring-up is [`enable_decode`], then [`setup`]. PM `DECODEEN` bit 7
//! (`WDT_TMREN`) enables the watchdog window at [`WDT_PHYS`]. PM
//! `DECODEEN3` clears the two disable bits and selects a 1 s count.
//!
//! Watchdog window, two 32-bit registers:
//!
//! ```text
//! 0x00  CONTROL  bit 0 run, bit 1 fired (the last reset was the watchdog's),
//!                bit 2 action (0 reset, 1 power-off), bit 3 disabled,
//!                bit 7 trigger (reload the count)
//! 0x04  COUNT    timeout in seconds, at the 1 s resolution
//! ```

use azos_drvkit::Mmio;

/// PCI ids for the FCH SMBus function, and the first `efch_mmio` revision.
pub const VENDOR_AMD: u16 = 0x1022;
pub const VENDOR_HYGON: u16 = 0x1d94;
pub const DEVICE_KERNCZ_SMBUS: u16 = 0x790b;
pub const ZEN_SMBUS_REV: u8 = 0x51;

/// Where the FCH PM registers sit in the ACPI MMIO block, and how many bytes.
pub const PM_PHYS: u64 = 0xFED8_0300;
pub const PM_BYTES: u64 = 8;
/// Watchdog window. Valid once `DECODEEN.WDT_TMREN` stays set.
pub const WDT_PHYS: u64 = 0xFEB0_0000;
pub const WDT_BYTES: u64 = 8;

pub const PM_DECODEEN: usize = 0x00;
pub const PM_DECODEEN_WDT_TMREN: u8 = 1 << 7;
pub const PM_DECODEEN3: usize = 0x03;
pub const PM_DECODEEN3_SECOND_RES: u8 = 0b11;
pub const PM_DECODEEN3_WDT_DISABLE: u8 = 0b1100;

pub const CONTROL: usize = 0x00;
pub const COUNT: usize = 0x04;
pub const CTL_RUN: u32 = 1 << 0;
pub const CTL_FIRED: u32 = 1 << 1;
pub const CTL_ACTION_POWEROFF: u32 = 1 << 2;
pub const CTL_DISABLED: u32 = 1 << 3;
pub const CTL_TRIGGER: u32 = 1 << 7;

/// Most seconds `COUNT` can hold.
pub const MAX_SECONDS: u32 = 0xFFFF;

/// Zen `efch_mmio` layout: KERNCZ SMBus at [`ZEN_SMBUS_REV`] or later.
pub const fn is_efch_mmio(vendor: u16, device: u16, revision: u8) -> bool {
    (vendor == VENDOR_AMD || vendor == VENDOR_HYGON)
        && device == DEVICE_KERNCZ_SMBUS
        && revision >= ZEN_SMBUS_REV
}

/// Why this watchdog was left unused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// `DECODEEN.WDT_TMREN` did not stick. The window is not decoded.
    NoDecode,
    /// `CONTROL.disabled` is set. Firmware turned the watchdog off for good.
    Disabled,
    /// Another hardware watchdog is already installed (`wdt::found`).
    Busy,
}

/// Decode the watchdog window (Linux `sp5100_tco_setupdevice_mmio`).
/// `WDT_TMREN` is read back; `Ok` means [`WDT_PHYS`] may be mapped.
pub fn enable_decode(pm: &impl Mmio) -> Result<(), Refused> {
    let v = pm.read8(PM_DECODEEN);
    if v & PM_DECODEEN_WDT_TMREN == 0 {
        pm.write8(PM_DECODEEN, v | PM_DECODEEN_WDT_TMREN);
    }
    if pm.read8(PM_DECODEEN) & PM_DECODEEN_WDT_TMREN == 0 {
        return Err(Refused::NoDecode);
    }
    Ok(())
}

/// 1 s count, reset action, watchdog left stopped
/// (Linux `tco_timer_enable_mmio`, then `sp5100_tco_timer_init`).
/// `Ok(fired)` means this watchdog caused the last reset.
pub fn setup(pm: &impl Mmio, w: &impl Mmio) -> Result<bool, Refused> {
    let v = pm.read8(PM_DECODEEN3);
    pm.write8(PM_DECODEEN3, (v & !PM_DECODEEN3_WDT_DISABLE) | PM_DECODEEN3_SECOND_RES);
    let c = w.read32(CONTROL);
    if c & CTL_DISABLED != 0 {
        return Err(Refused::Disabled);
    }
    w.write32(CONTROL, c & !(CTL_ACTION_POWEROFF | CTL_RUN));
    Ok(c & CTL_FIRED != 0)
}

/// Whole seconds for `timeout_ms`: at least 1, at most [`MAX_SECONDS`].
/// Also returns that timeout in ms.
pub const fn seconds_for_ms(timeout_ms: u32) -> (u32, u32) {
    let s = timeout_ms / 1000;
    let s = if s == 0 { 1 } else if s > MAX_SECONDS { MAX_SECONDS } else { s };
    (s, s * 1000)
}

/// Linux `tco_timer_start`: the trigger bit needs its own write.
pub fn arm(w: &impl Mmio, seconds: u32) {
    w.write32(COUNT, seconds);
    let c = w.read32(CONTROL) | CTL_RUN;
    w.write32(CONTROL, c);
    w.write32(CONTROL, c | CTL_TRIGGER);
}

/// `CONTROL.trigger` reloads the count.
pub fn kick(w: &impl Mmio) {
    w.write32(CONTROL, w.read32(CONTROL) | CTL_TRIGGER);
}

/// Clearing the run bit stops the count.
pub fn disarm(w: &impl Mmio) {
    w.write32(CONTROL, w.read32(CONTROL) & !CTL_RUN);
}
