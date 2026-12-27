// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a test device keeps, in the shapes a `Sync` device may hold (`SwapDev: Sync`): a value with the calls of
//! `Cell` and `RefCell`, and a hook a row sets for the device's next call.

use std::cell::RefCell;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

/// `get`/`set` as a `Cell`, `borrow`/`borrow_mut` as a `RefCell`. A write under a read of the same value on one
/// thread blocks where a `RefCell` would panic.
pub struct Shared<T>(RwLock<T>);

impl<T> Shared<T> {
    pub const fn new(v: T) -> Self {
        Shared(RwLock::new(v))
    }
    pub fn borrow(&self) -> RwLockReadGuard<'_, T> {
        self.0.read().unwrap_or_else(|e| e.into_inner())
    }
    pub fn borrow_mut(&self) -> RwLockWriteGuard<'_, T> {
        self.0.write().unwrap_or_else(|e| e.into_inner())
    }
}

impl<T: Copy> Shared<T> {
    pub fn get(&self) -> T {
        *self.borrow()
    }
    pub fn set(&self, v: T) {
        *self.borrow_mut() = v;
    }
}

type Closure = Box<dyn FnOnce()>;

thread_local! {
    /// A row's closures hold its `Rc`s, so they stay on the row's thread, under the address of the hook they belong to.
    static HOOKS: RefCell<Vec<(usize, Closure)>> = const { RefCell::new(Vec::new()) };
}

/// Run once inside the device's next call of one kind. Not zero-sized, so two hooks of a device never share an address.
pub struct Hook {
    _pad: u8,
}

impl Hook {
    pub const fn new() -> Self {
        Hook { _pad: 0 }
    }
    fn key(&self) -> usize {
        self as *const Hook as usize
    }
    /// Replaces a hook set before and not run.
    pub fn set(&self, f: Closure) {
        let old = self.take();
        HOOKS.with(|h| h.borrow_mut().push((self.key(), f)));
        drop(old);
    }
    fn take(&self) -> Option<Closure> {
        HOOKS
            .try_with(|h| {
                let mut h = h.borrow_mut();
                let at = h.iter().position(|(k, _)| *k == self.key())?;
                Some(h.swap_remove(at).1)
            })
            .ok()
            .flatten()
    }
    /// The closure runs with no borrow held: it may call the device again.
    pub fn run(&self) {
        if let Some(f) = self.take() {
            f();
        }
    }
}

impl Drop for Hook {
    /// A device dropped with its hook unrun leaves nothing a later device at the same address would run.
    fn drop(&mut self) {
        drop(self.take());
    }
}

#[test]
fn a_hook_runs_once_and_only_for_its_own_device() {
    let ran = std::rc::Rc::new(std::cell::Cell::new(0));
    let (a, b) = (Hook::new(), Hook::new());
    let r = ran.clone();
    a.set(Box::new(move || r.set(r.get() + 1)));
    b.run();
    assert_eq!(ran.get(), 0, "another hook's call ran it");
    a.run();
    a.run();
    assert_eq!(ran.get(), 1, "run once");
}

#[test]
fn a_dropped_hook_leaves_nothing_behind() {
    let ran = std::rc::Rc::new(std::cell::Cell::new(false));
    {
        let a = Hook::new();
        let r = ran.clone();
        a.set(Box::new(move || r.set(true)));
    }
    HOOKS.with(|h| assert!(h.borrow().is_empty(), "the hook outlived its device"));
    assert!(!ran.get());
}
