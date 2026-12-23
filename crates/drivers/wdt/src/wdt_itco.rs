// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Intel ICH9 iTCO watchdog (`WDT_ITCO`), the TCO block of the LPC bridge QEMU's
//! q35 always models (`8086:2918`). The caller passes two register windows
//! (`azos_drvkit::Mmio`): the TCO I/O ports and the root-complex GCS dword. The
//! parent module owns both and the handoff to the system watchdog.
//!
//! Nothing here is a fixed address. The TCO ports sit [`TCO_OFFSET`] above the
//! ACPI base the LPC function holds at [`CFG_PMBASE`], and GCS sits
//! [`GCS_OFFSET`] above the root-complex base at [`CFG_RCBA`]: the firmware
//! programmed both, and [`pm_base`] and [`gcs_phys`] refuse an unprogrammed one.
//!
//! TCO registers, 16 bit, offsets from the TCO base:
//!
//! ```text
//! 0x00  RLD       a write reloads the count
//! 0x04  TCO1_STS  bit 3 TIMEOUT (first expiry)
//! 0x06  TCO2_STS  bit 1 SECOND_TO (second expiry: the reset), bit 2 BOOT_STS
//! 0x08  TCO1_CNT  bit 11 TMR_HLT (1: stopped), bit 8 NMI_NOW (never written 1)
//! 0x12  TMR       bits 9:0 the count, 4 or more (0.6 s a tick)
//! ```
//!
//! GCS bit 5 (`NO_REBOOT`) turns the reset into a status bit only, so it is
//! cleared and read back at attach. The count restarts at every expiry; the
//! reset comes at an expiry (QEMU: the second). The driver arms for the first,
//! so a part that resets earlier is never kicked late.

use azos_drvkit::Mmio;

pub const VENDOR_INTEL: u16 = 0x8086;
pub const DEVICE_ICH9_LPC: u16 = 0x2918;

pub const CFG_PMBASE: u16 = 0x40;
pub const CFG_RCBA: u16 = 0xf0;
const PMBASE_IO: u32 = 1 << 0;
const PMBASE_MASK: u32 = 0xff80;
const RCBA_ENABLE: u32 = 1 << 0;
const RCBA_MASK: u32 = 0xffff_c000;

pub const TCO_OFFSET: u16 = 0x60;
pub const GCS_OFFSET: u64 = 0x3410;
pub const GCS_NO_REBOOT: u32 = 1 << 5;

pub const RLD: usize = 0x00;
pub const TCO1_STS: usize = 0x04;
pub const TCO2_STS: usize = 0x06;
pub const TCO1_CNT: usize = 0x08;
pub const TMR: usize = 0x12;
pub const STS1_TIMEOUT: u16 = 1 << 3;
pub const STS2_SECOND_TO: u16 = 1 << 1;
pub const STS2_BOOT: u16 = 1 << 2;
pub const CNT_NMI_NOW: u16 = 1 << 8;
pub const CNT_TMR_HLT: u16 = 1 << 11;
pub const TMR_MASK: u16 = 0x3ff;
pub const RLD_RELOAD: u16 = 1;

pub const MIN_TICKS: u16 = 4;
pub const TICK_MS: u32 = 600;

/// Why this watchdog was left unused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// The ACPI or root-complex base is not programmed: no TCO window, no GCS.
    NoBase,
    /// The TCO window reads as an absent bus (all ones).
    Absent,
    /// `TMR_HLT` would not set: the block is locked.
    Locked,
    /// `NO_REBOOT` would not clear: an expiry would never reset the machine.
    NoReboot,
    /// Another hardware watchdog is already installed.
    Busy,
}

/// The ACPI base the LPC function holds at [`CFG_PMBASE`]: an I/O base, set.
pub const fn pm_base(reg: u32) -> Option<u16> {
    let base = (reg & PMBASE_MASK) as u16;
    if reg & PMBASE_IO == 0 || base == 0 { None } else { Some(base) }
}

/// First TCO port for an ACPI base.
pub const fn tco_port(pm: u16) -> Option<u16> {
    pm.checked_add(TCO_OFFSET)
}

/// Physical address of the GCS dword for the root-complex base at [`CFG_RCBA`]: enabled and set.
pub const fn gcs_phys(reg: u32) -> Option<u64> {
    let base = reg & RCBA_MASK;
    if reg & RCBA_ENABLE == 0 || base == 0 { None } else { Some(base as u64 + GCS_OFFSET) }
}

/// Count and the timeout it gives, ms, for a wanted `timeout_ms`: at least [`MIN_TICKS`], at most [`TMR_MASK`].
pub const fn ticks_for_ms(timeout_ms: u32) -> (u16, u32) {
    let t = (timeout_ms as u64).div_ceil(TICK_MS as u64);
    let t = if t < MIN_TICKS as u64 { MIN_TICKS as u64 } else if t > TMR_MASK as u64 { TMR_MASK as u64 } else { t };
    (t as u16, t as u32 * TICK_MS)
}

/// The control word with `NMI_NOW` clear: writing it back as read would raise an NMI.
fn control(tco: &impl Mmio) -> u16 {
    tco.read16(TCO1_CNT) & !CNT_NMI_NOW
}

/// Clear status bits that are write-one-to-clear on the part and plain stores on QEMU's model.
fn clear_status(tco: &impl Mmio, off: usize, bits: u16) {
    tco.write16(off, bits);
    if tco.read16(off) & bits != 0 {
        tco.write16(off, 0);
    }
}

/// Stop the count, allow the reset, clear the status. `Ok(fired)` means the last reset was this watchdog's.
pub fn setup(tco: &impl Mmio, gcs: &impl Mmio) -> Result<bool, Refused> {
    if tco.read16(TCO1_CNT) == 0xffff {
        return Err(Refused::Absent);
    }
    let g = gcs.read32(0);
    if g & GCS_NO_REBOOT != 0 {
        gcs.write32(0, g & !GCS_NO_REBOOT);
        if gcs.read32(0) & GCS_NO_REBOOT != 0 {
            return Err(Refused::NoReboot);
        }
    }
    tco.write16(TCO1_CNT, control(tco) | CNT_TMR_HLT);
    if tco.read16(TCO1_CNT) & CNT_TMR_HLT == 0 {
        return Err(Refused::Locked);
    }
    let fired = tco.read16(TCO2_STS) & STS2_SECOND_TO != 0;
    clear_status(tco, TCO1_STS, STS1_TIMEOUT);
    clear_status(tco, TCO2_STS, STS2_SECOND_TO | STS2_BOOT);
    Ok(fired)
}

/// Load `ticks`, reload, start. `false` if the count or the start did not take.
pub fn arm(tco: &impl Mmio, ticks: u16) -> bool {
    let t = tco.read16(TMR);
    tco.write16(TMR, (t & !TMR_MASK) | (ticks & TMR_MASK));
    if tco.read16(TMR) & TMR_MASK != ticks & TMR_MASK {
        return false;
    }
    tco.write16(RLD, RLD_RELOAD);
    tco.write16(TCO1_CNT, control(tco) & !CNT_TMR_HLT);
    tco.read16(TCO1_CNT) & CNT_TMR_HLT == 0
}

/// Reload the count.
pub fn kick(tco: &impl Mmio) {
    tco.write16(RLD, RLD_RELOAD);
}

/// Stop the count.
pub fn disarm(tco: &impl Mmio) {
    tco.write16(TCO1_CNT, control(tco) | CNT_TMR_HLT);
}
