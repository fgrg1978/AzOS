// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each binding maps one physically contiguous object into one device's domain. Hold the frames through unmap and translation flush.
//! If unmap fails, park the binding and retain the frames. The reserved slot lets parking succeed even when the table is full.

use crate::{Direction, DmaAddr, DmaDomain, DmaError};

/// One live mapping of object `obj` through device `dev`'s stored domain, owned by thread `owner` in process `group`.
#[derive(Clone, Copy)]
pub struct Binding {
    /// Thread that made the binding. Its exit ends it.
    pub owner: u32,
    /// Process of `owner`. The table's share is counted per process, not per thread.
    pub group: u32,
    /// Device number in the hardware bus namespace.
    pub dev: u32,
    pub obj: u32,
    pub pa: u64,
    pub len: usize,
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
    /// `obj` is already bound or a binding for the device is ending.
    Busy,
    /// All fixed binding slots are occupied, including ending or parked slots.
    Full,
    /// This process already holds its share of the table.
    Quota,
    /// A binding of the device is parked, so its pages stay reserved.
    Parked,
    Domain(DmaError),
}

/// A translating domain can be reused for ring 3 if it is empty or already has live ring 3 bindings.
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

pub fn map(domain: &dyn DmaDomain, pa: u64, len: usize, dir: Direction) -> Result<DmaAddr, DmaError> {
    if SKIP_MAP {
        return Ok(DmaAddr(pa));
    }
    domain.map(pa, len, dir)
}

/// Unmap using the stored domain before dropping the reference; retain it and count leaked bytes if unmap fails.
pub fn release(b: &Binding, drop_ref: impl FnOnce(u32)) -> Result<(), DmaError> {
    let r = if SKIP_MAP { Ok(()) } else { b.domain.unmap(b.bus, b.len).and_then(|()| b.domain.settle()) };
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
    /// Cleanup owns the slot until teardown frees or parks it.
    Ending,
    /// As `Ending`, with the device's other bindings of one owner: one stop of the device ends them all.
    Exiting,
    Parked,
}

/// A binding is reserved for teardown. [`Table::finish`] must release or park its slot.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Taken {
    slot: usize,
    pub binding: Binding,
}

/// Fixed binding table; callers provide locking.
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

    /// One process may hold at most a quarter of the table across all its threads.
    pub const PER_PROCESS: usize = if N >= 4 { N / 4 } else { 1 };

    fn with(&self, st: State) -> impl Iterator<Item = &Binding> + '_ {
        (0..N).filter(move |&i| self.state[i] == st).filter_map(move |i| self.slots[i].as_ref())
    }

    /// Preflight before mapping for a bus address. This check does not reserve a slot.
    pub fn can_insert(&self, group: u32, dev: u32, obj: u32) -> Result<(), BindError> {
        if self.slots.iter().flatten().any(|s| s.obj == obj) || self.with(State::Ending).chain(self.with(State::Exiting)).any(|s| s.dev == dev) {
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

    pub fn insert(&mut self, b: Binding) -> Result<(), BindError> {
        self.can_insert(b.group, b.dev, b.obj)?;
        let i = self.state.iter().position(|s| *s == State::Free).ok_or(BindError::Full)?;
        self.slots[i] = Some(b);
        self.state[i] = State::Live;
        Ok(())
    }

    /// Park an unconfirmed map undo: retain its pages, block further bindings, and never unmap it later.
    /// `b.bus` is the address that would have been programmed.
    pub fn insert_parked(&mut self, b: Binding) -> Result<(), BindError> {
        self.can_insert(b.group, b.dev, b.obj)?;
        let i = self.state.iter().position(|s| *s == State::Free).ok_or(BindError::Full)?;
        self.slots[i] = Some(b);
        self.state[i] = State::Parked;
        Ok(())
    }

    fn take_in(&mut self, from: State, f: impl Fn(&Binding) -> bool) -> Option<Taken> {
        let slot = (0..N).find(|&i| self.state[i] == from && self.slots[i].as_ref().is_some_and(&f))?;
        self.state[slot] = State::Ending;
        Some(Taken { slot, binding: self.slots[slot]? })
    }

    /// Take a binding of process `group` for ending; its slot remains reserved until [`Self::finish`].
    pub fn take(&mut self, group: u32, dev: u32, obj: u32) -> Option<Taken> {
        self.take_in(State::Live, |b| b.group == group && b.dev == dev && b.obj == obj)
    }

    /// The exit of thread `owner` ends its bindings a device at a time: the next device it has any of, which gets no new binding
    /// until the last of them is finished. Each is then taken with [`Self::take_exiting`].
    pub fn begin_exit(&mut self, owner: u32) -> Option<u32> {
        let dev = self.with(State::Live).find(|b| b.owner == owner)?.dev;
        for i in 0..N {
            if self.state[i] == State::Live && self.slots[i].as_ref().is_some_and(|b| b.owner == owner && b.dev == dev) {
                self.state[i] = State::Exiting;
            }
        }
        Some(dev)
    }

    pub fn take_exiting(&mut self, owner: u32, dev: u32) -> Option<Taken> {
        self.take_in(State::Exiting, |b| b.owner == owner && b.dev == dev)
    }

    /// Finish an end; parking retains the record and pages and blocks new bindings for the device.
    pub fn finish(&mut self, t: Taken, park: bool) {
        if park && !cfg!(feature = "park-drop-canary") {
            self.state[t.slot] = State::Parked;
        } else {
            self.slots[t.slot] = None;
            self.state[t.slot] = State::Free;
        }
    }

    pub fn has_live(&self, dev: u32) -> bool {
        self.with(State::Live).any(|b| b.dev == dev)
    }

    pub fn len(&self) -> usize {
        self.with(State::Live).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
