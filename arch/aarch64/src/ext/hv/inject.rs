// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The timer PPI is listed in software (`HW = 0`), so the host keeps the physical line.

use super::vgic::{VgicCpu, VgicError};
use super::vtimer::{virtual_count, Vtimer, VTIMER_PPI};

/// Device line 0. Architectural base of the SPI range.
pub const SPI_BASE: u32 = 32;
/// One bit per device line.
pub const LINES: u32 = 64;
const _: () = assert!(LINES == u64::BITS);
pub const GUEST_PRIO: u8 = 0xA0;

pub const fn line_intid(line: u32) -> u32 {
    SPI_BASE + line
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TimerRegs {
    pub ctl: u64,
    pub cval: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EntryPlan {
    /// Guest `CNTV_*`, which the entry does not rewrite.
    pub timer: TimerRegs,
    /// Mask the host's own tick line for the run. An asserted virtual timer would otherwise fire at the host.
    pub silence_ppi: bool,
}

pub struct GuestIrq {
    vgic: VgicCpu,
    timer: Vtimer,
    cntvoff: u64,
    pause_fraction: u32,
    backlog: u64,
}

impl GuestIrq {
    /// `cntvoff` is the VM's one `CNTVOFF_EL2`, shared by every vCPU.
    pub const fn new(nr_lr: usize, cntvoff: u64) -> GuestIrq {
        GuestIrq { vgic: VgicCpu::new(nr_lr), timer: Vtimer { ctl: 0, cval: 0 }, cntvoff, pause_fraction: 0, backlog: 0 }
    }

    pub fn pre_entry(&mut self, lines: u64, physical_count: u64) -> EntryPlan {
        let asserted = self.timer.asserted(virtual_count(physical_count, self.cntvoff));
        if asserted {
            // Recomputed at the next entry, so a full queue drops nothing permanent.
            if cfg!(feature = "canary-ppi-listed-twice") {
                // Canary: a level re-pended over an interrupt the guest is handling.
                let _ = self.vgic.inject(VTIMER_PPI, GUEST_PRIO, true, None);
            } else {
                let _ = self.vgic.raise_level(VTIMER_PPI, GUEST_PRIO, true);
            }
        } else {
            self.vgic.retract_pending(VTIMER_PPI);
        }
        let old = core::mem::take(&mut self.backlog);
        self.list_lines(old);
        self.list_lines(lines & !old);
        EntryPlan {
            timer: TimerRegs { ctl: self.timer.ctl, cval: self.timer.cval },
            // Canary: the physical PPI is left enabled, so the host takes the guest's timer interrupt on every entry.
            silence_ppi: asserted && !cfg!(feature = "canary-ppi-not-silenced"),
        }
    }

    /// Ascending INTID, so equal priorities dequeue FIFO. A full queue stays in the backlog.
    fn list_lines(&mut self, mut todo: u64) {
        while todo != 0 {
            let n = todo.trailing_zeros();
            todo &= todo - 1;
            if self.vgic.inject(line_intid(n), GUEST_PRIO, true, None) == Err(VgicError::QueueFull) {
                self.backlog |= 1 << n;
            }
        }
    }

    pub fn after_exit(&mut self, hw_lrs: &[u64], ctl: u64, cval: u64) {
        self.vgic.absorb(hw_lrs);
        self.timer = Vtimer::from_hw(ctl, cval);
    }

    /// Host physical count at which a parked vCPU's timer can fire.
    pub fn wake_at(&self) -> Option<u64> {
        self.timer.expiry_physical_count(self.cntvoff)
    }

    /// Words for `ICH_LR<n>_EL2`.
    pub fn lrs(&self) -> &[u64] {
        self.vgic.lrs()
    }

    /// `ICH_HCR_EL2`.
    pub fn hcr(&self) -> u64 {
        self.vgic.hcr()
    }

    /// `CNTVOFF_EL2`.
    pub fn cntvoff(&self) -> u64 {
        if cfg!(feature = "canary-cntvoff-per-vcpu") {
            // Canary: an offset of this vCPU's own (its address) instead of the VM's one.
            return self.cntvoff.wrapping_add(self as *const Self as usize as u64);
        }
        self.cntvoff
    }

    /// Add the held time onto the offset, so guest time resumes where it stopped.
    pub fn skip_time(&mut self, ticks: u64, to_counter: azos_arch_api::clock_scale::Scale) {
        // Carry the leftover fraction across pauses. After the same time held, a late vCPU and a running one agree.
        let cycles = (ticks as u128) * (to_counter.mult as u128) + self.pause_fraction as u128;
        self.cntvoff = self.cntvoff.wrapping_add((cycles >> 32) as u64);
        self.pause_fraction = cycles as u32;
    }

    pub fn timer(&self) -> Vtimer {
        self.timer
    }

    pub fn backlog(&self) -> u64 {
        self.backlog
    }
}
