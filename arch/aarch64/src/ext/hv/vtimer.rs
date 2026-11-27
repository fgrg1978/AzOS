// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `CNTVOFF_EL2` is one value per VM, so every vCPU reads one clock.

pub const VTIMER_PPI: u32 = 27;

const CTL_ENABLE: u64 = 1 << 0;
const CTL_IMASK: u64 = 1 << 1;
const CTL_ISTATUS: u64 = 1 << 2;

/// `CNTHCTL_EL2` with E2H = 0.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Cnthctl(u64);

impl Cnthctl {
    /// `EL1PCTEN`: EL1 and EL0 may read the physical count (`CNTPCT_EL0`).
    pub const EL1PCTEN: u64 = 1 << 0;
    /// `EL1PCEN`: EL1 and EL0 may use the physical timer (`CNTP_*`).
    pub const EL1PCEN: u64 = 1 << 1;

    pub const HOST: Cnthctl = Cnthctl(Self::EL1PCTEN | Self::EL1PCEN);
    /// Both trap to EL2.
    pub const GUEST: Cnthctl = Cnthctl(0);

    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Other bits of `base` stay.
    pub const fn apply(self, base: u64) -> u64 {
        (base & !(Self::EL1PCTEN | Self::EL1PCEN)) | self.0
    }

    pub const fn guest_has_physical_timer(self) -> bool {
        self.0 & Self::EL1PCEN != 0
    }
}

/// The virtual count a guest reads: `CNTPCT - CNTVOFF` (wrapping, as the hardware).
pub const fn virtual_count(physical: u64, cntvoff: u64) -> u64 {
    physical.wrapping_sub(cntvoff)
}

/// `CNTVOFF_EL2` so the guest resumes at `guest_vcnt` (0 for a new VM).
pub const fn cntvoff_on_resume(physical_now: u64, guest_vcnt: u64) -> u64 {
    physical_now.wrapping_sub(guest_vcnt)
}

/// The guest's `CNTV_CTL_EL0` / `CNTV_CVAL_EL0` pair, saved while it is off the CPU.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Vtimer {
    pub ctl: u64,
    pub cval: u64,
}

impl Vtimer {
    /// `ISTATUS` is read-only, so it is dropped.
    pub const fn from_hw(ctl: u64, cval: u64) -> Vtimer {
        Vtimer { ctl: ctl & !CTL_ISTATUS, cval }
    }

    pub const fn condition_met(self, vcnt: u64) -> bool {
        self.ctl & CTL_ENABLE != 0 && vcnt >= self.cval
    }

    pub const fn asserted(self, vcnt: u64) -> bool {
        self.condition_met(vcnt) && self.ctl & CTL_IMASK == 0
    }

    /// `CNTV_CTL_EL0` as the guest reads it back: `ISTATUS` follows the condition.
    pub const fn ctl_as_read(self, vcnt: u64) -> u64 {
        let base = self.ctl & !CTL_ISTATUS;
        if self.condition_met(vcnt) { base | CTL_ISTATUS } else { base }
    }

    /// Physical count for the host wake, or `None` if disabled or masked.
    pub const fn expiry_physical_count(self, cntvoff: u64) -> Option<u64> {
        if self.ctl & CTL_ENABLE != 0 && self.ctl & CTL_IMASK == 0 {
            Some(self.cval.wrapping_add(cntvoff))
        } else {
            None
        }
    }
}
