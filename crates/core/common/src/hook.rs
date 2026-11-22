// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Function-pointer hooks in `.data.ro_after_init`, installed once at boot.
//!
//! The scheduler installs `fn` pointers that `ipc`, `mm`, `sync`, and the
//! drivers call back through, because those crates cannot depend on each
//! other. A hook left writable for the life of the kernel is a call gadget
//! for any store, with no information leak required.
//!
//! [`Hook::try_set`] is a compare-exchange from null. The first installer
//! wins, storing the same function again changes nothing, and a different
//! function is refused. Callers do not transmute. [`Hook::get`] is where a
//! word becomes a function again.
//! [`ro_hook!`] places the static in the linker section `.data.ro_after_init`
//! (page-aligned at both ends in every kernel linker script). After the boot
//! installers have run, [`seal`] remaps that section read-only
//! (`azos_mm::vmm::seal_ro_after_init`). A later store faults, and
//! [`Hook::set`] panics with the hook's name before the store.
//!
//! A pointer installed after boot is not a [`Hook`]. A driver probed at run
//! time, a test canary, or a job handed to a worker belongs in an
//! [`AtomicFn`], which stays writable. `Hook` is that slot plus the set-once
//! rule and the section. The only function-to-word conversion is
//! [`AtomicFn`]'s.
//!
//! Hosted builds (any `target_os` other than `none` and `azos`) have no
//! section to protect, and the host suites reinstall hooks per test, so
//! [`Hook::set`] replaces the value there. [`Hook::try_set`] stays strict
//! on every target.

use core::marker::PhantomData;
use core::mem::{size_of, transmute_copy};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

/// Why [`Hook::try_set`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetError {
    /// A different function is already installed.
    AlreadySet,
    /// [`seal`] has run: the section is (or is about to be) read-only.
    Sealed,
}

/// Set by [`seal`] once every boot hook is installed. It lives in the section
/// it guards, so the remap also stops a later clear.
#[cfg_attr(target_os = "none", link_section = ".data.ro_after_init")]
static SEALED: AtomicBool = AtomicBool::new(false);

/// Refuse every later [`Hook::set`]. Boot stores the flag while
/// `.data.ro_after_init` is still writable, then remaps the section.
pub fn seal() {
    SEALED.store(true, Ordering::Release);
}

/// Whether boot has called [`seal`].
#[inline]
pub fn is_sealed() -> bool {
    SEALED.load(Ordering::Acquire)
}

/// What [`AtomicFn::install`] found in the slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Install {
    /// The slot was empty. It holds the function now.
    Stored,
    /// The slot already held this same function.
    Same,
    /// The slot holds a different function, and still does.
    Taken,
}

/// Atomic slot for one `fn` pointer, or empty.
///
/// `F` has to be pointer-sized. A function address is never null, so null
/// means empty. The word holds null or bits written by the methods below,
/// which is what makes reading them back as `F` sound.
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
        // SAFETY: `F` is pointer-sized (asserted above) and `Copy`; reading its
        // bytes as a pointer keeps the function's provenance.
        unsafe { transmute_copy::<F, *mut ()>(&f) }
    }

    #[inline(always)]
    fn func(raw: *mut ()) -> Option<F> {
        const { assert!(size_of::<F>() == size_of::<*mut ()>(), "an AtomicFn holds a fn pointer") };
        if raw.is_null() {
            None
        } else {
            // SAFETY: `raw` was read from `self.raw`, which holds 0 or a word
            // made by `word` from a valid `F` (the type's invariant).
            Some(unsafe { transmute_copy::<*mut (), F>(&raw) })
        }
    }

    /// Store `f` when the slot is empty. A compare-exchange from null.
    pub fn install(&self, f: F) -> Install {
        let w = Self::word(f);
        match self.raw.compare_exchange(null_mut(), w, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => Install::Stored,
            Err(cur) if cur == w => Install::Same,
            Err(_) => Install::Taken,
        }
    }

    /// Overwrite the slot. `None` clears it.
    #[inline]
    pub fn set(&self, f: Option<F>) {
        self.raw.store(f.map_or(null_mut(), Self::word), Ordering::Release);
    }

    /// Clear the slot and hand back what it held.
    #[inline]
    pub fn take(&self) -> Option<F> {
        Self::func(self.raw.swap(null_mut(), Ordering::AcqRel))
    }

    #[inline]
    pub fn get(&self) -> Option<F> {
        Self::func(self.raw.load(Ordering::Acquire))
    }

    /// [`AtomicFn::get`] with a relaxed load. The pointee is code, so it needs
    /// no publication. Use [`AtomicFn::get`] when the function reads state the
    /// installer wrote beside the pointer.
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

/// A `fn` pointer installed once at boot, then read-only.
///
/// `F` is a plain function pointer. See [`AtomicFn`].
#[repr(C)]
pub struct Hook<F: Copy> {
    slot: AtomicFn<F>,
    name: &'static str,
}

impl<F: Copy> Hook<F> {
    /// An empty hook. `name` is what the panic record says. Use [`ro_hook!`],
    /// which also puts the static in the right section.
    pub const fn new(name: &'static str) -> Self {
        Self { slot: AtomicFn::new(), name }
    }

    /// Install `f` once. The first installer, and a repeat of the same `f`,
    /// succeed. A different `f` is [`SetError::AlreadySet`]. After [`seal`],
    /// [`SetError::Sealed`].
    pub fn try_set(&self, f: F) -> Result<(), SetError> {
        if is_sealed() {
            return Err(SetError::Sealed);
        }
        match self.slot.install(f) {
            Install::Stored | Install::Same => Ok(()),
            Install::Taken => Err(SetError::AlreadySet),
        }
    }

    /// Install `f`. Boot calls this. A second, different installer, or any
    /// call after the seal, panics, and the panic record names the hook.
    /// That is a boot-order bug. Continuing would leave the kernel half wired.
    ///
    /// On a hosted build this replaces the value. See the module docs.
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

    /// [`Hook::get`] with a relaxed load, for a hot reader such as a per-CPU
    /// id lookup. See [`AtomicFn::get_relaxed`].
    #[inline]
    pub fn get_relaxed(&self) -> Option<F> {
        self.slot.get_relaxed()
    }

    /// Drop the installed function. Host tests need this because hooks are
    /// process-wide there. Bare metal sets a hook once, so this build does
    /// not have it.
    #[cfg(not(any(target_os = "none", target_os = "azos")))]
    pub fn clear_for_tests(&self) {
        self.slot.set(None);
    }

    #[inline]
    pub fn is_set(&self) -> bool {
        self.slot.is_set()
    }

    /// Name passed to [`Hook::new`], the one the panic record prints.
    pub fn name(&self) -> &'static str {
        self.name
    }
}

/// A [`Hook`] static in `.data.ro_after_init`.
///
/// ```ignore
/// azos_common::ro_hook! {
///     /// Called when a task exits.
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
