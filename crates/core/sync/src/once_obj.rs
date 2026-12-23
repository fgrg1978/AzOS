// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Made on first use, outside every lock. A concurrent first caller waits with no lock held. For tables too large to zero under a spinlock's hold bound.

use core::ptr::{null_mut, write_bytes};
use core::sync::atomic::{AtomicPtr, AtomicU8, Ordering};

const EMPTY: u8 = 0;
const MAKING: u8 = 1;
const READY: u8 = 2;

pub struct OnceObj<T> {
    state: AtomicU8,
    p: AtomicPtr<T>,
}

impl<T> OnceObj<T> {
    pub const fn new() -> Self {
        Self { state: AtomicU8::new(EMPTY), p: AtomicPtr::new(null_mut()) }
    }

    /// Null if `alloc` refused. The next call tries again. Never with a spinlock held or from an IRQ: a concurrent first use waits.
    pub fn get(&self, alloc: impl FnOnce() -> *mut T) -> *mut T {
        self.get_with(alloc, |_| {})
    }

    /// [`get`](Self::get), then `init` on the zeroed object before publish. In place: a whole-table value would sit on the stack.
    pub fn get_with(&self, alloc: impl FnOnce() -> *mut T, init: impl FnOnce(*mut T)) -> *mut T {
        loop {
            match self.state.load(Ordering::Acquire) {
                READY => return self.p.load(Ordering::Relaxed),
                MAKING => core::hint::spin_loop(),
                _ => {
                    if self.state.compare_exchange(EMPTY, MAKING, Ordering::Acquire, Ordering::Relaxed).is_err() {
                        continue;
                    }
                    let p = alloc();
                    if p.is_null() {
                        self.state.store(EMPTY, Ordering::Release);
                        return p;
                    }
                    // SAFETY: `alloc` handed over a whole, unused `T`.
                    unsafe { write_bytes(p, 0, 1) };
                    init(p);
                    self.p.store(p, Ordering::Relaxed);
                    self.state.store(READY, Ordering::Release);
                    return p;
                }
            }
        }
    }

    pub fn peek(&self) -> *mut T {
        if self.state.load(Ordering::Acquire) == READY { self.p.load(Ordering::Relaxed) } else { null_mut() }
    }
}

// SAFETY: the pointer is published once with Release and read with Acquire; what it points to is guarded by its user's own lock.
unsafe impl<T> Sync for OnceObj<T> {}

/// Pointer to a large array a lock guard derefs. Set before the first deref.
pub struct ArrPtr<A>(*mut A);

impl<A> ArrPtr<A> {
    pub const fn null() -> Self { Self(null_mut()) }
    pub fn is_null(&self) -> bool { self.0.is_null() }
    pub fn set(&mut self, p: *mut A) { self.0 = p; }
}

impl<A> core::ops::Deref for ArrPtr<A> {
    type Target = A;
    #[inline(always)]
    fn deref(&self) -> &A {
        // SAFETY: set from a live `OnceObj` object before the lock is handed out; never freed.
        unsafe { &*self.0 }
    }
}

impl<A> core::ops::DerefMut for ArrPtr<A> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut A {
        // SAFETY: as `deref`; the lock that guards `self` is held.
        unsafe { &mut *self.0 }
    }
}

// SAFETY: the array is reached only under the lock that holds this pointer.
unsafe impl<A> Send for ArrPtr<A> {}

/// A `&'static` object written once at boot, read lock-free after.
pub struct SetOnce<T: ?Sized + 'static> {
    set: core::sync::atomic::AtomicBool,
    v: core::cell::UnsafeCell<Option<&'static T>>,
}

// SAFETY: written once before `set` is published (Release), read after it is observed (Acquire); a second write panics.
unsafe impl<T: ?Sized + Sync> Sync for SetOnce<T> {}

impl<T: ?Sized + Sync> SetOnce<T> {
    pub const fn new() -> Self {
        SetOnce { set: core::sync::atomic::AtomicBool::new(false), v: core::cell::UnsafeCell::new(None) }
    }

    pub fn put(&self, v: &'static T) {
        assert!(!self.set.load(Ordering::Acquire), "hook registered twice");
        // SAFETY: single boot-time writer, no reader before `set`.
        unsafe { *self.v.get() = Some(v) };
        self.set.store(true, Ordering::Release);
    }

    pub fn get(&self) -> Option<&'static T> {
        if self.set.load(Ordering::Acquire) {
            // SAFETY: published above, never written again.
            unsafe { *self.v.get() }
        } else {
            None
        }
    }
}
