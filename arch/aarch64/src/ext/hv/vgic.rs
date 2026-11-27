// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Virtual GICv3 list registers. Edge re-raise while Active becomes Pending+Active.
//! A level line is the caller's: [`VgicCpu::raise_level`] skips one already listed, [`VgicCpu::retract_pending`] drops one not yet taken.

pub const MAX_LRS: usize = 16;
pub const QUEUE_CAP: usize = 32;
/// Highest physical INTID an LR links here: SPIs and PPIs, so 10 of `pINTID`'s bits `[44:32]`.
pub const MAX_HW_PINTID: u16 = 1023;

const LR_VINTID_MASK: u64 = 0xFFFF_FFFF;
const LR_PINTID_SHIFT: u32 = 32;
const LR_PINTID_MASK: u64 = 0x3FF;
/// Bit 41: maintenance on guest EOI. Only with `HW = 0`.
const LR_EOI: u64 = 1 << 41;
const LR_PRIO_SHIFT: u32 = 48;
const LR_GROUP1: u64 = 1 << 60;
const LR_HW: u64 = 1 << 61;
const LR_STATE_SHIFT: u32 = 62;

/// `ICH_HCR_EL2.En`.
pub const ICH_HCR_EN: u64 = 1 << 0;
/// `ICH_HCR_EL2.UIE`: refill the queue when at most one LR is still in use.
pub const ICH_HCR_UIE: u64 = 1 << 1;

/// `ICH_VTR_EL2.ListRegs + 1`.
pub const fn nr_lrs_from_vtr(vtr: u64) -> usize {
    ((vtr & 0x1F) + 1) as usize
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LrState {
    Invalid = 0,
    Pending = 1,
    Active = 2,
    PendingActive = 3,
}

/// `hw` links a physical INTID (guest EOI deactivates it). `eoi_maint` only applies without `hw`.
pub const fn lr_value(
    state: LrState,
    vintid: u32,
    prio: u8,
    group1: bool,
    hw: Option<u16>,
    eoi_maint: bool,
) -> u64 {
    let mut v = (vintid as u64) | ((prio as u64) << LR_PRIO_SHIFT) | ((state as u64) << LR_STATE_SHIFT);
    if group1 {
        v |= LR_GROUP1;
    }
    match hw {
        Some(p) => v |= LR_HW | (((p as u64) & LR_PINTID_MASK) << LR_PINTID_SHIFT),
        None => {
            if eoi_maint {
                v |= LR_EOI;
            }
        }
    }
    v
}

pub const fn lr_state(lr: u64) -> LrState {
    match (lr >> LR_STATE_SHIFT) & 0b11 {
        0 => LrState::Invalid,
        1 => LrState::Pending,
        2 => LrState::Active,
        _ => LrState::PendingActive,
    }
}

pub const fn lr_vintid(lr: u64) -> u32 {
    (lr & LR_VINTID_MASK) as u32
}

pub const fn lr_priority(lr: u64) -> u8 {
    (lr >> LR_PRIO_SHIFT) as u8
}

pub const fn lr_group1(lr: u64) -> bool {
    lr & LR_GROUP1 != 0
}

pub const fn lr_hw(lr: u64) -> Option<u16> {
    if lr & LR_HW != 0 { Some(((lr >> LR_PINTID_SHIFT) & LR_PINTID_MASK) as u16) } else { None }
}

pub const fn lr_eoi_maint(lr: u64) -> bool {
    lr & LR_HW == 0 && lr & LR_EOI != 0
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VgicError {
    QueueFull,
    BadPhysicalIntid,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Injected {
    Listed(usize),
    Queued,
    /// Already pending, or re-pended while active.
    Merged,
}

#[derive(Copy, Clone)]
struct Waiting {
    vintid: u32,
    prio: u8,
    group1: bool,
    hw: Option<u16>,
}

const NOBODY: Waiting = Waiting { vintid: 0, prio: 0, group1: false, hw: None };

pub struct VgicCpu {
    nr_lr: usize,
    lr: [u64; MAX_LRS],
    queue: [Waiting; QUEUE_CAP],
    queued: usize,
}

impl VgicCpu {
    /// Clamped to 1..=[`MAX_LRS`].
    pub const fn new(nr_lr: usize) -> VgicCpu {
        let n = if nr_lr < 1 { 1 } else if nr_lr > MAX_LRS { MAX_LRS } else { nr_lr };
        VgicCpu { nr_lr: n, lr: [0; MAX_LRS], queue: [NOBODY; QUEUE_CAP], queued: 0 }
    }

    pub fn lrs(&self) -> &[u64] {
        &self.lr[..self.nr_lr]
    }

    pub fn queued(&self) -> usize {
        self.queued
    }

    /// Bit `i` set: LR `i` is free (`ICH_ELRSR_EL2`).
    pub fn elrsr(&self) -> u32 {
        let mut m = 0;
        let mut i = 0;
        while i < self.nr_lr {
            if lr_state(self.lr[i]) == LrState::Invalid {
                m |= 1 << i;
            }
            i += 1;
        }
        m
    }

    pub fn hcr(&self) -> u64 {
        if self.queued > 0 { ICH_HCR_EN | ICH_HCR_UIE } else { ICH_HCR_EN }
    }

    fn find(&self, vintid: u32) -> Option<usize> {
        (0..self.nr_lr).find(|&i| lr_state(self.lr[i]) != LrState::Invalid && lr_vintid(self.lr[i]) == vintid)
    }

    /// Lower `prio` is more urgent.
    pub fn inject(&mut self, vintid: u32, prio: u8, group1: bool, hw: Option<u16>) -> Result<Injected, VgicError> {
        if matches!(hw, Some(p) if p > MAX_HW_PINTID) {
            return Err(VgicError::BadPhysicalIntid);
        }
        if let Some(i) = self.find(vintid) {
            if lr_state(self.lr[i]) == LrState::Active {
                self.lr[i] |= (LrState::PendingActive as u64) << LR_STATE_SHIFT;
            }
            return Ok(Injected::Merged);
        }
        if self.queue[..self.queued].iter().any(|w| w.vintid == vintid) {
            return Ok(Injected::Merged);
        }
        let w = Waiting { vintid, prio, group1, hw };
        if let Some(i) = (0..self.nr_lr).find(|&i| lr_state(self.lr[i]) == LrState::Invalid) {
            self.lr[i] = Self::pending_lr(&w);
            return Ok(Injected::Listed(i));
        }
        if self.queued == QUEUE_CAP {
            return Err(VgicError::QueueFull);
        }
        // Lower number is more urgent; equal priority stays FIFO.
        let at = self.queue[..self.queued].iter().position(|q| q.prio > prio).unwrap_or(self.queued);
        let mut j = self.queued;
        while j > at {
            self.queue[j] = self.queue[j - 1];
            j -= 1;
        }
        self.queue[at] = w;
        self.queued += 1;
        Ok(Injected::Queued)
    }

    pub fn holds(&self, vintid: u32) -> bool {
        self.find(vintid).is_some() || self.queue[..self.queued].iter().any(|w| w.vintid == vintid)
    }

    /// A level still high after EOI is raised again by the next call.
    pub fn raise_level(&mut self, vintid: u32, prio: u8, group1: bool) -> Result<Injected, VgicError> {
        if self.holds(vintid) {
            return Ok(Injected::Merged);
        }
        self.inject(vintid, prio, group1, None)
    }

    /// Pending is dropped. Pending+Active returns to Active. Active is the guest's to finish.
    pub fn retract_pending(&mut self, vintid: u32) -> bool {
        if let Some(at) = self.queue[..self.queued].iter().position(|w| w.vintid == vintid) {
            self.queue.copy_within(at + 1..self.queued, at);
            self.queued -= 1;
            return true;
        }
        let Some(i) = self.find(vintid) else { return false };
        let to = match lr_state(self.lr[i]) {
            LrState::Pending => LrState::Invalid,
            LrState::PendingActive => LrState::Active,
            _ => return false,
        };
        self.lr[i] = (self.lr[i] & !(0b11 << LR_STATE_SHIFT)) | ((to as u64) << LR_STATE_SHIFT);
        self.refill();
        true
    }

    fn pending_lr(w: &Waiting) -> u64 {
        lr_value(LrState::Pending, w.vintid, w.prio, w.group1, w.hw, false)
    }

    pub fn absorb(&mut self, hw_lrs: &[u64]) {
        let n = hw_lrs.len().min(self.nr_lr);
        self.lr[..n].copy_from_slice(&hw_lrs[..n]);
        self.refill();
    }

    fn refill(&mut self) {
        let mut i = 0;
        while i < self.nr_lr && self.queued > 0 {
            if lr_state(self.lr[i]) == LrState::Invalid {
                self.lr[i] = Self::pending_lr(&self.queue[0]);
                self.queue.copy_within(1..self.queued, 0);
                self.queued -= 1;
            }
            i += 1;
        }
    }
}
