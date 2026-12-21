// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`ro_hook!`] places the static in `.data.ro_after_init`. [`seal`] remaps it read-only, and a later [`Hook::set`] panics with the hook's name.
//! A pointer installed after boot is not a [`Hook`]: a test canary belongs in an [`AtomicFn`], which stays writable.
//! Hosted builds have no section to protect, so [`Hook::set`] replaces the value there. [`Hook::try_set`] stays strict on every target.

mod ensure;

use core::marker::PhantomData;
use core::mem::{size_of, transmute_copy};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetError {
    AlreadySet,
    Sealed,
}

/// Lives in the section it guards, so the remap also stops a later clear.
#[cfg_attr(target_os = "none", link_section = ".data.ro_after_init")]
static SEALED: AtomicBool = AtomicBool::new(false);

/// Boot stores the flag while `.data.ro_after_init` is still writable, then remaps the section.
pub fn seal() {
    SEALED.store(true, Ordering::Release);
}

#[inline]
pub fn is_sealed() -> bool {
    SEALED.load(Ordering::Acquire)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Install {
    Stored,
    Same,
    Taken,
}

/// Null means empty. A function address is never null.
#[repr(transparent)]
pub struct AtomicFn<F: Copy> {
    raw: AtomicPtr<()>,
    _f: PhantomData<F>,
}

impl<F: Copy> AtomicFn<F> {
    pub const fn new() -> Self {
        Self { raw: AtomicPtr::new(null_mut()), _f: PhantomData }
    }

    #[inline(always)]
    fn word(f: F) -> *mut () {
        const { assert!(size_of::<F>() == size_of::<*mut ()>(), "an AtomicFn holds a fn pointer") };
        // SAFETY: `F` is pointer-sized (asserted above) and `Copy`; reading its bytes as a pointer keeps the function's provenance.
        unsafe { transmute_copy::<F, *mut ()>(&f) }
    }

    #[inline(always)]
    fn func(raw: *mut ()) -> Option<F> {
        const { assert!(size_of::<F>() == size_of::<*mut ()>(), "an AtomicFn holds a fn pointer") };
        if raw.is_null() {
            None
        } else {
            // SAFETY: `raw` was read from `self.raw`, which holds 0 or a word made by `word` from a valid `F`.
            Some(unsafe { transmute_copy::<*mut (), F>(&raw) })
        }
    }

    pub fn install(&self, f: F) -> Install {
        let w = Self::word(f);
        match self.raw.compare_exchange(null_mut(), w, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => Install::Stored,
            Err(cur) if cur == w => Install::Same,
            Err(_) => Install::Taken,
        }
    }

    #[inline]
    pub fn set(&self, f: Option<F>) {
        self.raw.store(f.map_or(null_mut(), Self::word), Ordering::Release);
    }

    #[inline]
    pub fn take(&self) -> Option<F> {
        Self::func(self.raw.swap(null_mut(), Ordering::AcqRel))
    }

    #[inline]
    pub fn get(&self) -> Option<F> {
        Self::func(self.raw.load(Ordering::Acquire))
    }

    /// The pointee is code, so it needs no publication. Use [`AtomicFn::get`] when the function reads state written beside the pointer.
    #[inline]
    pub fn get_relaxed(&self) -> Option<F> {
        Self::func(self.raw.load(Ordering::Relaxed))
    }

    #[inline]
    pub fn is_set(&self) -> bool {
        !self.raw.load(Ordering::Acquire).is_null()
    }
}

impl<F: Copy> Default for AtomicFn<F> {
    fn default() -> Self {
        Self::new()
    }
}

#[repr(C)]
pub struct Hook<F: Copy> {
    slot: AtomicFn<F>,
    name: &'static str,
}

impl<F: Copy> Hook<F> {
    /// `name` is what the panic record says. Use [`ro_hook!`].
    pub const fn new(name: &'static str) -> Self {
        Self { slot: AtomicFn::new(), name }
    }

    /// The same `f` again succeeds. A different `f` is [`SetError::AlreadySet`]. After [`seal`], [`SetError::Sealed`].
    pub fn try_set(&self, f: F) -> Result<(), SetError> {
        if is_sealed() {
            return Err(SetError::Sealed);
        }
        match self.slot.install(f) {
            Install::Stored | Install::Same => Ok(()),
            Install::Taken => Err(SetError::AlreadySet),
        }
    }

    pub fn set(&self, f: F) {
        #[cfg(not(any(target_os = "none", target_os = "azos")))]
        if !is_sealed() {
            self.slot.set(Some(f));
            return;
        }
        match self.try_set(f) {
            Ok(()) => {}
            Err(SetError::AlreadySet) => {
                panic!("ro_after_init hook `{}` installed twice with different functions", self.name)
            }
            Err(SetError::Sealed) => {
                panic!("ro_after_init hook `{}` set after the boot seal", self.name)
            }
        }
    }

    #[inline]
    pub fn get(&self) -> Option<F> {
        self.slot.get()
    }

    #[inline]
    pub fn get_relaxed(&self) -> Option<F> {
        self.slot.get_relaxed()
    }

    /// Host tests reinstall process-wide hooks. Bare metal sets a hook once.
    #[cfg(not(any(target_os = "none", target_os = "azos")))]
    pub fn clear_for_tests(&self) {
        self.slot.set(None);
    }

    #[inline]
    pub fn is_set(&self) -> bool {
        self.slot.is_set()
    }

    pub fn name(&self) -> &'static str {
        self.name
    }
}

/// A [`Hook`] static in `.data.ro_after_init`.
///
/// ```ignore
/// azos_common::ro_hook! {
///     static EXIT_HOOK: fn(u32);
/// }
/// ```
#[macro_export]
macro_rules! ro_hook {
    ($(#[$m:meta])* $vis:vis static $name:ident: $ty:ty;) => {
        $(#[$m])*
        #[cfg_attr(target_os = "none", link_section = ".data.ro_after_init")]
        $vis static $name: $crate::hook::Hook<$ty> = $crate::hook::Hook::new(stringify!($name));
    };
}
