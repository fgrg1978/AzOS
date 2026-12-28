// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Tables the boot path builds and assembly or the MMU find by symbol. Rust writes one only while it holds the
//! single [`BootToken`]; the raw address is for assembly, the MMU and the raw table builders, whose own contracts
//! cover the dereference.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

static HELD: AtomicBool = AtomicBool::new(false);

/// At most one is alive. A forgotten token keeps every table closed.
pub struct BootToken(());

impl BootToken {
    /// `None` while another token is alive.
    pub fn take() -> Option<BootToken> {
        (!HELD.swap(true, Ordering::Acquire)).then_some(BootToken(()))
    }

    /// Two tables at once; `None` when both name the same table.
    pub fn pair<'a, A, B>(&'a mut self, a: &'a BootTable<A>, b: &'a BootTable<B>) -> Option<(&'a mut A, &'a mut B)> {
        if a.as_ptr() as usize == b.as_ptr() as usize {
            return None;
        }
        // SAFETY: distinct tables, and the one token is borrowed for `'a`, so no other `&mut` into either exists.
        Some(unsafe { (&mut *a.0.get(), &mut *b.0.get()) })
    }
}

impl Drop for BootToken {
    fn drop(&mut self) {
        HELD.store(false, Ordering::Release);
    }
}

/// Same layout as `T`, so a symbol that assembly or a linker script names keeps its size and alignment.
#[repr(transparent)]
pub struct BootTable<T>(UnsafeCell<T>);

// SAFETY: safe code reaches the contents only through the one `BootToken`; the raw address carries its user's contract.
unsafe impl<T: Send> Sync for BootTable<T> {}

impl<T> BootTable<T> {
    pub const fn new(v: T) -> Self {
        Self(UnsafeCell::new(v))
    }

    /// The address for assembly, the MMU and the raw builders. Dereferencing it is the caller's contract.
    pub const fn as_ptr(&self) -> *mut T {
        self.0.get()
    }

    pub fn get_mut<'a>(&'a self, _held: &'a mut BootToken) -> &'a mut T {
        // SAFETY: the one token is borrowed for `'a`, so no other `&mut` from safe code exists.
        unsafe { &mut *self.0.get() }
    }
}
