// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A physically contiguous object bound to one device and that device's
//! domain, which is all a ring-3 driver's device may reach.
//!
//! [`map`] puts the object's run in the domain and returns the bus address
//! the driver programs. An IOMMU domain then reaches those pages only. A
//! software-checked one checks them against RAM. Memory that was never bound
//! does not enter a domain on this path. The kernel holds a reference for the
//! life of the binding, so the frames cannot return to the allocator while
//! the device can still use them.
//!
//! [`release`] is the only way a binding ends, whether the driver unmapped,
//! the thread exited, or the device unbound. Unmap runs first. On an IOMMU
//! domain it flushes cached translations. The kernel reference drops
//! only after that, and only then may the frames be freed. A failed unmap may
//! have left a translation the device can still use, so the reference stays
//! and the bytes are counted ([`crate::leaked_bytes`]), same as
//! [`crate::unmap_and_free`] for the kernel's own buffers.
//!
//! [`Table`] is the bookkeeping, with no lock of its own, so a host test can
//! drive it. One binding per object, stored with the thread that made it and
//! the domain it was mapped through. The end unmaps that domain, not one
//! looked up again. Each process may hold a share of the table.
//!
//! A binding whose device could not be shown stopped is parked. It keeps its
//! pages and its record, nobody ends it, and that device gets no new binding.
//! A driver that crashes and restarts therefore holds at most one object
//! out of the allocator. A binding already being ended keeps its record until
//! it is freed or parked, so the park itself cannot fail for lack of a slot.

use crate::{Direction, DmaAddr, DmaDomain, DmaError};

/// One live binding. Thread `owner` of process `group` mapped object `obj` for device `dev` through `domain`.
#[derive(Clone, Copy)]
pub struct Binding {
    /// Thread that made the binding. Its exit ends it.
    pub owner: u32,
    /// Process of `owner`. The table's share is counted per process, not per thread.
    pub group: u32,
    /// Device, in the hardware bus's own numbering.
    pub dev: u32,
    /// Packed reference of the memory object.
    pub obj: u32,
    /// Physical base of the object's contiguous run.
    pub pa: u64,
    pub len: usize,
    /// Bus address that was programmed into the device.
    pub bus: DmaAddr,
    /// Domain the object was mapped through. Release unmaps this one, not a domain looked up later.
    pub domain: &'static dyn DmaDomain,
}

impl PartialEq for Binding {
    fn eq(&self, o: &Self) -> bool {
        (self.owner, self.group, self.dev, self.obj, self.pa, self.len, self.bus)
            == (o.owner, o.group, o.dev, o.obj, o.pa, o.len, o.bus)
            && core::ptr::addr_eq(self.domain as *const dyn DmaDomain, o.domain as *const dyn DmaDomain)
    }
}

impl core::fmt::Debug for Binding {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Binding")
            .field("owner", &self.owner)
            .field("group", &self.group)
            .field("dev", &self.dev)
            .field("obj", &self.obj)
            .field("pa", &self.pa)
            .field("len", &self.len)
            .field("bus", &self.bus)
            .field("domain", &self.domain.kind())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindError {
    /// `obj` is already bound, to this device or another, or some binding of
    /// the device is in the middle of ending.
    Busy,
    /// No free slot. The table does not grow.
    Full,
    /// This process already holds its share of the table.
    Quota,
    /// A binding of the device is parked, so its pages stay reserved.
    Parked,
    /// [`DmaDomain::map`] refused. The inner error says why.
    Domain(DmaError),
}

/// Whether an existing IOMMU domain may be handed to ring 3.
///
/// Yes when it already translates for ring 3 and still has live bindings
/// (`ring3_live`). Also yes when it translates and maps nothing. That is a
/// kernel driver's domain after unbind, with nothing left behind, or ring 3's
/// own domain once its bindings have ended.
pub const fn reuse_for_ring3(enabled: bool, empty: bool, ring3_live: bool) -> bool {
    if cfg!(feature = "ring3-reuse-canary") {
        return enabled && empty;
    }
    (enabled && ring3_live) || (enabled && empty)
}

/// Runtime canary: [`map`] records the binding and skips the domain, so behind an IOMMU the device's first access faults.
#[cfg(feature = "dma-bind-skip-map-canary")]
const SKIP_MAP: bool = true;
#[cfg(not(feature = "dma-bind-skip-map-canary"))]
const SKIP_MAP: bool = false;

/// Install `[pa, pa + len)` in `domain` for `dir`. Returns the bus address to program.
pub fn map(domain: &dyn DmaDomain, pa: u64, len: usize, dir: Direction) -> Result<DmaAddr, DmaError> {
    if SKIP_MAP {
        return Ok(DmaAddr(pa));
    }
    domain.map(pa, len, dir)
}

/// End binding `b`.
///
/// Unmap uses the domain stored on `b`. Then `drop_ref` drops the kernel's
/// reference and the frames may be freed. If unmap fails, `drop_ref` is not
/// called and the bytes are counted as leaked. The translation may still be live.
pub fn release(b: &Binding, drop_ref: impl FnOnce(u32)) -> Result<(), DmaError> {
    let r = if SKIP_MAP { Ok(()) } else { b.domain.unmap(b.bus, b.len) };
    if r.is_err() && !crate::alloc::free_anyway() {
        crate::note_leak(b.len);
        return r;
    }
    drop_ref(b.obj);
    r
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum State {
    Free = 0,
    Live,
    /// An end has the slot and has not yet freed or parked it.
    Ending,
    Parked,
}

/// A binding pulled out for its end. [`Table::finish`] frees the record or parks it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Taken {
    slot: usize,
    pub binding: Binding,
}

/// Fixed table of bindings. No lock inside. The kernel locks around it, tests mutate it directly.
pub struct Table<const N: usize> {
    slots: [Option<Binding>; N],
    state: [State; N],
}

impl<const N: usize> Default for Table<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Table<N> {
    pub const fn new() -> Self {
        Table { slots: [None; N], state: [State::Free; N] }
    }

    /// Live bindings one process may hold. A quarter of the table, so one
    /// driver, however many threads it has, cannot take every slot.
    pub const PER_PROCESS: usize = if N >= 4 { N / 4 } else { 1 };

    fn with(&self, st: State) -> impl Iterator<Item = &Binding> + '_ {
        (0..N).filter(move |&i| self.state[i] == st).filter_map(move |i| self.slots[i].as_ref())
    }

    /// Preflight for [`Self::insert`], before the caller has a bus address.
    /// Does not reserve a slot.
    pub fn can_insert(&self, group: u32, dev: u32, obj: u32) -> Result<(), BindError> {
        if self.slots.iter().flatten().any(|s| s.obj == obj) || self.with(State::Ending).any(|s| s.dev == dev) {
            return Err(BindError::Busy);
        }
        if self.with(State::Parked).any(|s| s.dev == dev) {
            return Err(BindError::Parked);
        }
        if self.with(State::Live).filter(|s| s.group == group).count() >= Self::PER_PROCESS {
            return Err(BindError::Quota);
        }
        if self.state.iter().all(|s| *s != State::Free) {
            return Err(BindError::Full);
        }
        Ok(())
    }

    /// Record `b` as live. Same refusals as [`Self::can_insert`].
    pub fn insert(&mut self, b: Binding) -> Result<(), BindError> {
        self.can_insert(b.group, b.dev, b.obj)?;
        let i = self.state.iter().position(|s| *s == State::Free).ok_or(BindError::Full)?;
        self.slots[i] = Some(b);
        self.state[i] = State::Live;
        Ok(())
    }

    /// Park `b` immediately.
    ///
    /// For a map that was written and whose undo the unit did not confirm.
    /// The object may still sit in the domain, so the pages stay and the
    /// device gets no further binding, same as an end that could not show the
    /// device stopped. `b.bus` is the address that would have been programmed.
    /// Nothing unmaps it later.
    pub fn insert_parked(&mut self, b: Binding) -> Result<(), BindError> {
        self.can_insert(b.group, b.dev, b.obj)?;
        let i = self.state.iter().position(|s| *s == State::Free).ok_or(BindError::Full)?;
        self.slots[i] = Some(b);
        self.state[i] = State::Parked;
        Ok(())
    }

    fn take_where(&mut self, f: impl Fn(&Binding) -> bool) -> Option<Taken> {
        let slot = (0..N).find(|&i| self.state[i] == State::Live && self.slots[i].as_ref().is_some_and(&f))?;
        self.state[slot] = State::Ending;
        Some(Taken { slot, binding: self.slots[slot]? })
    }

    /// Pull the binding `owner` made of `obj` for `dev`, so it can be ended.
    /// The record stays until [`Self::finish`], so the slot cannot be reused mid-end.
    pub fn take(&mut self, owner: u32, dev: u32, obj: u32) -> Option<Taken> {
        self.take_where(|b| b.owner == owner && b.dev == dev && b.obj == obj)
    }

    /// Pull one live binding `owner` made. The exit path does this one at a
    /// time and ends each binding outside the table lock.
    pub fn take_owned(&mut self, owner: u32) -> Option<Taken> {
        self.take_where(|b| b.owner == owner)
    }

    /// The end of `t` is done. The record goes. With `park`, it stays, the
    /// pages stay with it, and the device is given nothing new.
    pub fn finish(&mut self, t: Taken, park: bool) {
        if park && !cfg!(feature = "park-drop-canary") {
            self.state[t.slot] = State::Parked;
        } else {
            self.slots[t.slot] = None;
            self.state[t.slot] = State::Free;
        }
    }

    /// Whether `dev` has a live binding. Parked records, and ones being ended, do not count.
    pub fn has_live(&self, dev: u32) -> bool {
        self.with(State::Live).any(|b| b.dev == dev)
    }

    /// Live bindings. Parked slots, and ones being ended, stay occupied and are not counted.
    pub fn len(&self) -> usize {
        self.with(State::Live).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
