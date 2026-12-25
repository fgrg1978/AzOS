// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Controllers of one class, looked up by the capability badge.
//! Instance 0 is the board's. It is present from the start and is never given back.
//! Any other number belongs, for the whole boot, to the device that first took it: bus handle and slot generation ([`DeviceId`]).
//! The same device gets the number back. A later device in the same slot does not, so the number names only that device, present or gone.
//! The class keeps its Kconfig limit, `N`.
//! [`Instances::get`] returns a [`Lease`], and the op runs with no lock held.
//! [`Instances::unregister`] stops new leases and waits until the ones out drop, so unbind can then power the controller down.
//! A driver of several devices keeps the state of each in an [`Arena`] of its own, not in one static a class.

use azos_sync::SpinLock;
use core::sync::atomic::{AtomicU32, Ordering};

/// A bound device, as the bus names it for the boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceId {
    pub handle: u32,
    /// Occupancy of that handle's slot.
    pub generation: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Owner {
    Nobody,
    Board,
    Device(DeviceId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegisterError {
    /// Every instance number the class keeps belongs to another device.
    Full,
    /// The device's controller is registered already.
    Registered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnregisterError {
    NotRegistered,
    /// Ops were still inside controller `instance` when patience ran out. It stays registered.
    InFlight { instance: u32 },
}

/// The state a driver keeps for one device, in a place of an [`Arena`].
pub trait DeviceState: Sync + 'static {
    /// Forget the last device: what a place holds when the arena is made.
    fn reset(&self);
}

/// Where one driver keeps the state of up to `N` devices, one place each.
pub struct Arena<T, const N: usize> {
    owners: SpinLock<[Option<DeviceId>; N]>,
    places: [T; N],
}

impl<T: DeviceState, const N: usize> Arena<T, N> {
    pub const fn new(places: [T; N]) -> Self {
        Arena { owners: SpinLock::new([None; N]), places }
    }

    /// A reset place for `dev`. `Registered` if it has one, `Full` if none is free.
    fn claim(&'static self, dev: DeviceId) -> Result<&'static T, RegisterError> {
        let mut owners = self.owners.lock();
        if owners.contains(&Some(dev)) {
            return Err(RegisterError::Registered);
        }
        let i = owners.iter().position(Option::is_none).ok_or(RegisterError::Full)?;
        owners[i] = Some(dev);
        self.places[i].reset();
        Ok(&self.places[i])
    }

    fn place(&'static self, dev: DeviceId) -> Option<&'static T> {
        let i = self.owners.lock().iter().position(|o| *o == Some(dev))?;
        self.places.get(i)
    }

    fn release(&self, dev: DeviceId) {
        for owner in self.owners.lock().iter_mut().filter(|o| **o == Some(dev)) {
            *owner = None;
        }
    }
}

struct Slot<C: ?Sized + 'static> {
    owner: Owner,
    ctrl: Option<&'static C>,
    /// No new lease: an unregistration is waiting for the ones out.
    closing: bool,
}

impl<C: ?Sized + 'static> Clone for Slot<C> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<C: ?Sized + 'static> Copy for Slot<C> {}

/// A controller in use: the slot's in-flight count holds while it lives.
pub struct Lease<'a, C: ?Sized + 'static> {
    ctrl: &'static C,
    inflight: &'a AtomicU32,
}

impl<C: ?Sized + 'static> core::ops::Deref for Lease<'_, C> {
    type Target = C;
    fn deref(&self) -> &C {
        self.ctrl
    }
}

impl<C: ?Sized + 'static> Drop for Lease<'_, C> {
    fn drop(&mut self) {
        self.inflight.fetch_sub(1, Ordering::Release);
    }
}

/// The controllers of one class: at most `N`, instance 0 the board's.
pub struct Instances<C: ?Sized + 'static, const N: usize> {
    slots: SpinLock<[Slot<C>; N]>,
    /// Leases out, by instance; taken under the lock, given back without it.
    inflight: [AtomicU32; N],
}

impl<C: ?Sized + Sync + 'static, const N: usize> Instances<C, N> {
    /// Nothing registered. Board instances are added with [`register_boards`](Self::register_boards), or reserved then attached by number.
    pub const fn empty() -> Self {
        let slots = [Slot { owner: Owner::Nobody, ctrl: None, closing: false }; N];
        Instances { slots: SpinLock::new(slots), inflight: [const { AtomicU32::new(0) }; N] }
    }

    pub const fn with_board(board: &'static C) -> Self {
        assert!(N >= 1, "a class keeps at least the board's controller");
        let mut slots = [Slot { owner: Owner::Nobody, ctrl: None, closing: false }; N];
        slots[0] = Slot { owner: Owner::Board, ctrl: Some(board), closing: false };
        Instances { slots: SpinLock::new(slots), inflight: [const { AtomicU32::new(0) }; N] }
    }

    /// Register `ctrls` on consecutive free numbers, or register none.
    /// `Full` if they do not all fit, and nothing is taken. Never given back.
    pub fn register_boards(&self, ctrls: &[&'static C]) -> Result<u32, RegisterError> {
        let mut slots = self.slots.lock();
        let free = slots.iter().filter(|s| s.owner == Owner::Nobody).count();
        if free < ctrls.len() || ctrls.is_empty() {
            return Err(RegisterError::Full);
        }
        let mut first = None;
        for c in ctrls {
            let i = fresh(&slots[..]).ok_or(RegisterError::Full)?;
            slots[i] = Slot { owner: Owner::Board, ctrl: Some(*c), closing: false };
            first.get_or_insert(i as u32);
        }
        first.ok_or(RegisterError::Full)
    }

    /// Reserve the first `n` numbers for the board. [`attach_board`](Self::attach_board) fills them as producers are built.
    /// Until then they read as not registered. Refused if any is taken.
    pub fn reserve_boards(&self, n: usize) -> Result<(), RegisterError> {
        let mut slots = self.slots.lock();
        if n > slots.len() || slots[..n].iter().any(|s| s.owner != Owner::Nobody) {
            return Err(RegisterError::Full);
        }
        for s in &mut slots[..n] {
            if !cfg!(feature = "sensor-reserve-canary") {
                s.owner = Owner::Board;
            }
        }
        Ok(())
    }

    /// Give reserved instance `i` its controller. Never given back.
    pub fn attach_board(&self, i: u32, ctrl: &'static C) -> Result<(), RegisterError> {
        let mut slots = self.slots.lock();
        match slots.get_mut(i as usize) {
            Some(s) if s.owner == Owner::Board && s.ctrl.is_none() => {
                s.ctrl = Some(ctrl);
                Ok(())
            }
            Some(s) if s.owner == Owner::Board => Err(RegisterError::Registered),
            _ => Err(RegisterError::Full),
        }
    }

    /// Register `dev`'s controller at the number it had, or else the lowest no device has had.
    pub fn register(&self, dev: DeviceId, ctrl: &'static C) -> Result<u32, RegisterError> {
        let mut slots = self.slots.lock();
        let (i, _) = keep(&mut *slots, dev)?;
        slots[i].ctrl = Some(ctrl);
        Ok(i as u32)
    }

    /// [`register`](Self::register) with the controller's state in `arena`. `init` brings the device up in its place, with its
    /// number kept and before an op can reach it. If it fails, the number and the place are as they were.
    pub fn register_in<T: DeviceState, E: From<RegisterError>, const M: usize>(
        &self,
        dev: DeviceId,
        arena: &'static Arena<T, M>,
        class: fn(&'static T) -> &'static C,
        init: impl FnOnce(&'static T) -> Result<(), E>,
    ) -> Result<u32, E> {
        let state = arena.claim(dev)?;
        let up = self.publish(dev, class(state), || init(state));
        if up.is_err() {
            arena.release(dev);
        }
        up
    }

    fn publish<E: From<RegisterError>>(
        &self,
        dev: DeviceId,
        ctrl: &'static C,
        init: impl FnOnce() -> Result<(), E>,
    ) -> Result<u32, E> {
        let (i, new) = keep(&mut *self.slots.lock(), dev)?;
        let up = init();
        let mut slots = self.slots.lock();
        match up {
            Ok(()) => slots[i].ctrl = Some(ctrl),
            Err(e) => {
                if new {
                    slots[i].owner = Owner::Nobody;
                }
                return Err(e);
            }
        }
        Ok(i as u32)
    }

    /// [`unregister`](Self::unregister), then `down` on the state no op reaches any more, then its place is free.
    pub fn unregister_in<T: DeviceState, const M: usize>(
        &self,
        dev: DeviceId,
        arena: &'static Arena<T, M>,
        patience: &mut dyn FnMut() -> bool,
        down: impl FnOnce(&'static T),
    ) -> Result<u32, UnregisterError> {
        let state = arena.place(dev).ok_or(UnregisterError::NotRegistered)?;
        if cfg!(feature = "arena-free-before-drain-canary") {
            arena.release(dev);
        }
        let i = self.unregister(dev, patience)?;
        down(state);
        arena.release(dev);
        Ok(i)
    }

    /// Withdraw `dev`'s controller once no op is inside it, and return that instance.
    /// `patience` returning `false` gives up and leaves it registered. The number stays the device's either way.
    pub fn unregister(&self, dev: DeviceId, patience: &mut dyn FnMut() -> bool) -> Result<u32, UnregisterError> {
        let i = {
            let mut slots = self.slots.lock();
            let i = slots
                .iter()
                .position(|s| s.owner == Owner::Device(dev) && s.ctrl.is_some() && !s.closing)
                .ok_or(UnregisterError::NotRegistered)?;
            slots[i].closing = true;
            i
        };
        while !cfg!(feature = "instances-no-drain-canary") && self.inflight[i].load(Ordering::Acquire) != 0 {
            if !patience() {
                self.slots.lock()[i].closing = false;
                return Err(UnregisterError::InFlight { instance: i as u32 });
            }
            core::hint::spin_loop();
        }
        let mut slots = self.slots.lock();
        slots[i].ctrl = None;
        slots[i].closing = false;
        Ok(i as u32)
    }

    /// Controller of instance `n`, if one is registered and not being withdrawn.
    pub fn get(&self, n: u32) -> Option<Lease<'_, C>> {
        let slots = self.slots.lock();
        let s = slots.get(n as usize)?;
        let ctrl = s.ctrl.filter(|_| !s.closing)?;
        self.inflight[n as usize].fetch_add(1, Ordering::Acquire);
        Some(Lease { ctrl, inflight: &self.inflight[n as usize] })
    }

    pub fn count(&self) -> usize {
        self.slots.lock().iter().filter(|s| s.ctrl.is_some()).count()
    }
}

/// Keep the number `dev` had, or else the lowest no device has had, with no controller on it yet. `true`: it is new to `dev`.
fn keep<C: ?Sized + 'static>(slots: &mut [Slot<C>], dev: DeviceId) -> Result<(usize, bool), RegisterError> {
    match slots.iter().position(|s| s.owner == Owner::Device(dev)) {
        Some(i) if slots[i].ctrl.is_some() => Err(RegisterError::Registered),
        Some(i) => Ok((i, false)),
        None => {
            let i = fresh(slots).ok_or(RegisterError::Full)?;
            slots[i] = Slot { owner: Owner::Device(dev), ctrl: None, closing: false };
            Ok((i, true))
        }
    }
}

/// The lowest instance number no device has had.
#[cfg(not(feature = "instances-reuse-canary"))]
fn fresh<C: ?Sized + 'static>(slots: &[Slot<C>]) -> Option<usize> {
    slots.iter().position(|s| s.owner == Owner::Nobody)
}

/// Canary: any number without a controller is free, so a device bound later takes a number an unbound device's capabilities still name.
#[cfg(feature = "instances-reuse-canary")]
fn fresh<C: ?Sized + 'static>(slots: &[Slot<C>]) -> Option<usize> {
    slots.iter().position(|s| s.ctrl.is_none())
}
