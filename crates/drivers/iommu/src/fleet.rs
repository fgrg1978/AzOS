// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Every unit the kernel drives. A function belongs to the one the firmware puts it behind: its table, its flushes and its
//! interrupt entries are that unit's.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::idmap::{DeviceIds, Route, PAST};
use crate::pgtable::PtFormat;
use crate::{ApicIds, DmaFault, DomainMode, Flavour, IntrMsi, IommuError, UnitHandle};

/// One unit, ready, with the page-table format its domains must build.
pub struct Driven<I> {
    unit: &'static dyn UnitHandle,
    pub flavour: Flavour,
    pub fmt: PtFormat,
    pub coherent: bool,
    /// The unit's own requester id, when it is a PCI function.
    own: Option<u32>,
    ids: I,
    /// It remaps interrupts, and once sealed refuses any other.
    remaps: AtomicBool,
}

impl<I: DeviceIds> Driven<I> {
    pub const fn new(unit: &'static dyn UnitHandle, flavour: Flavour, fmt: PtFormat, coherent: bool, own: Option<u32>, ids: I) -> Self {
        Driven { unit, flavour, fmt, coherent, own, ids, remaps: AtomicBool::new(false) }
    }

    pub fn unit(&self) -> &'static dyn UnitHandle {
        self.unit
    }

    pub fn remaps(&self) -> bool {
        self.remaps.load(Ordering::Acquire)
    }
}

/// Why a unit the firmware lists is not driven: the `why` word of its record (`Rule::DmaGate`, gate 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Down {
    /// Its registers could not be mapped.
    Registers = 1,
    /// It refused to start, or lacks what the kernel needs.
    Start = 2,
}

pub struct Fleet<I: 'static> {
    units: &'static [Driven<I>],
    /// Units the firmware lists that did not start.
    down: usize,
}

impl<I: 'static> Clone for Fleet<I> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<I: 'static> Copy for Fleet<I> {}

impl<I: DeviceIds + 'static> Fleet<I> {
    pub const fn new(units: &'static [Driven<I>], down: usize) -> Self {
        Fleet { units, down }
    }

    /// The machine has a unit, driven or not. What is behind one that did not start is behind none, so nothing confines it: that
    /// is no reason to treat the machine as one without an IOMMU.
    pub fn present(&self) -> bool {
        !self.units.is_empty() || self.down != 0
    }

    pub fn units(&self) -> &'static [Driven<I>] {
        self.units
    }

    /// The unit `rid` is behind.
    pub fn of(&self, rid: u32) -> Option<&'static Driven<I>> {
        self.units.iter().find(|u| u.ids.route(rid) != Route::Direct)
    }

    /// `rid` is behind a unit, with a device id of its own there.
    pub fn covers(&self, rid: u32) -> bool {
        self.of(rid).is_some_and(|u| matches!(u.ids.route(rid), Route::Unit(_)))
    }

    /// `rid` is a unit itself.
    pub fn is_own(&self, rid: u32) -> bool {
        self.units.iter().any(|u| u.own == Some(rid))
    }

    /// One domain can serve them all: its table is of one unit's format, and only that unit reads it.
    pub fn share_a_unit(&self, rids: &[u32]) -> bool {
        let mut units = rids.iter().map(|&r| self.of(r));
        let Some(Some(first)) = units.next() else { return false };
        units.all(|u| u.is_some_and(|u| core::ptr::eq(u, first)))
    }

    /// The interrupts `rid` sends go through its unit's table.
    pub fn remaps(&self, rid: u32) -> bool {
        self.of(rid).is_some_and(|u| u.remaps())
    }

    /// `f` on each unit that remaps, or on all to begin with. One that refuses stops remapping: its functions send as before and
    /// are not confined. `Err` when none is left.
    fn each_remapping(&self, all: bool, f: impl Fn(&dyn UnitHandle) -> Result<(), IommuError>) -> Result<(), IommuError> {
        let mut last = Err(IommuError::Unsupported("no unit remaps interrupts"));
        let mut any = false;
        for u in self.units.iter().filter(|u| all || u.remaps()) {
            let r = f(u.unit);
            u.remaps.store(r.is_ok(), Ordering::Release);
            any |= r.is_ok();
            last = r;
        }
        if any { Ok(()) } else { last }
    }
}

impl<I: DeviceIds + Sync + 'static> UnitHandle for Fleet<I> {
    /// Pass-through is what a function past every unit has already.
    fn attach(&self, rid: u32, mode: DomainMode) -> Result<(), IommuError> {
        match (self.of(rid), mode) {
            (Some(u), _) => u.unit.attach(rid, mode),
            (None, DomainMode::Bypass) => Ok(()),
            (None, _) => Err(PAST),
        }
    }

    fn flush(&self, rid: u32) -> Result<(), IommuError> {
        self.of(rid).map_or(Ok(()), |u| u.unit.flush(rid))
    }

    fn poll_faults(&self, sink: &mut dyn FnMut(DmaFault)) -> usize {
        self.units.iter().map(|u| u.unit.poll_faults(sink)).sum()
    }

    fn holds_mappings(&self) -> bool {
        self.units.iter().any(|u| u.unit.holds_mappings())
    }

    fn page(&self, rid: u32, iova: u64, was: bool, to: Option<(u64, crate::pgtable::Perm)>) -> Result<(), IommuError> {
        self.of(rid).map_or(Ok(()), |u| u.unit.page(rid, iova, was, to))
    }

    fn intr_remap_enable(&self, ids: ApicIds) -> Result<(), IommuError> {
        self.each_remapping(true, |u| u.intr_remap_enable(ids))
    }

    fn intr_remap_seal(&self) -> Result<(), IommuError> {
        self.each_remapping(false, |u| u.intr_remap_seal())
    }

    fn intr_route(&self, rid: u32, vector: u8, dest: u32) -> Result<IntrMsi, IommuError> {
        self.of(rid).ok_or(PAST)?.unit.intr_route(rid, vector, dest)
    }

    fn intr_unroute(&self, rid: u32, msi: IntrMsi) -> Result<(), IommuError> {
        self.of(rid).ok_or(PAST)?.unit.intr_unroute(rid, msi)
    }

    fn msi_window(&self, rid: u32, at: u64) -> Result<Option<u64>, IommuError> {
        self.of(rid).ok_or(PAST)?.unit.msi_window(rid, at)
    }

    fn msi_route(&self, rid: u32, id: u32, file: u64) -> Result<IntrMsi, IommuError> {
        self.of(rid).ok_or(PAST)?.unit.msi_route(rid, id, file)
    }

    /// In every unit: an identity does not say whose it was.
    fn msi_unroute(&self, id: u32) -> Result<(), IommuError> {
        self.units.iter().try_for_each(|u| u.unit.msi_unroute(id))
    }
}
