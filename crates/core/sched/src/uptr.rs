// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pointers into the current task's memory. Only a [`Pod`] value crosses: every bit pattern valid, no padding, so a read cannot build an invalid value and a write cannot leak kernel-stack padding.

use core::marker::PhantomData;
use core::mem::{size_of, MaybeUninit};

/// Not mapped, not user memory, not writable, or the range wraps. A handler answers `Fault`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Efault;

/// # Safety
/// Every bit pattern of `size_of::<Self>()` bytes is a valid `Self`, and `Self` has no padding byte.
pub unsafe trait Pod: Copy + 'static {}

macro_rules! pod {
    ($($t:ty),* $(,)?) => { $(
        // SAFETY: a primitive integer: every pattern a value, no padding.
        unsafe impl Pod for $t {}
    )* };
}
pod!(u8, u16, u32, u64, usize, i8, i16, i32, i64, isize);

// SAFETY: an array of a `Pod` type has no padding between its elements.
unsafe impl<T: Pod, const N: usize> Pod for [T; N] {}

// `repr(C)`, integers only. A field added without its size fails the build here.
const _: () = assert!(size_of::<azos_abi::ipc_msg::CapDesc>() == 4 + 1 + 1 + 2 + 8);
// SAFETY: see above.
unsafe impl Pod for azos_abi::ipc_msg::CapDesc {}
const _: () = assert!(
    size_of::<azos_abi::ipc_msg::MsgDesc>()
        == 8 + 1 + 1 + 2 + 4 + 8 + 8 * azos_abi::ipc_msg::MSG_WORDS_MAX
            + size_of::<azos_abi::ipc_msg::CapDesc>() * azos_abi::ipc_msg::MSG_CAPS_MAX + 8 + 4 + 4 + 8 + 8
);
// SAFETY: see above.
unsafe impl Pod for azos_abi::ipc_msg::MsgDesc {}
const _: () = assert!(size_of::<azos_abi::version::Header>() == 2 + 2 + 4);
// SAFETY: see above.
unsafe impl Pod for azos_abi::version::Header {}
const _: () = assert!(size_of::<azos_abi::foreign::ForeignFrame>() == 34 * 8);
// SAFETY: see above.
unsafe impl Pod for azos_abi::foreign::ForeignFrame {}
const _: () = assert!(size_of::<azos_abi::ushell::Move>() == 4 * 4);
// SAFETY: see above.
unsafe impl Pod for azos_abi::ushell::Move {}
const _: () = assert!(
    size_of::<azos_abi::ushell::SpawnReq>()
        == 8 + 4 + 4 + 8 + 4 + 4 + 8 + 4 + 4 + 8 + 4 + 4 + size_of::<azos_abi::ushell::Move>() * azos_abi::ushell::SPAWN_MAX_MOVES
);
// SAFETY: see above.
unsafe impl Pod for azos_abi::ushell::SpawnReq {}

#[derive(Clone, Copy, Debug)]
pub struct UserPtr<T> {
    addr: usize,
    _t: PhantomData<*const T>,
}

impl<T: Pod> UserPtr<T> {
    /// `addr` is a register value from ring 3.
    #[inline(always)]
    pub const fn new(addr: u64) -> Self {
        UserPtr { addr: addr as usize, _t: PhantomData }
    }

    #[inline(always)]
    pub const fn is_null(self) -> bool {
        self.addr == 0
    }

    #[inline]
    pub fn read(self) -> Result<T, Efault> {
        self.read_by(crate::copy_from_user)
    }

    /// Never faults a page in. A caller under a spinlock or with interrupts off retries with [`read`](Self::read) once it holds no lock.
    #[inline]
    pub fn read_resident(self) -> Result<T, Efault> {
        self.read_by(crate::copy_from_user_resident)
    }

    #[inline(always)]
    fn read_by(self, copy: fn(*mut u8, usize, usize) -> bool) -> Result<T, Efault> {
        let mut v = MaybeUninit::<T>::uninit();
        if copy(v.as_mut_ptr() as *mut u8, self.addr, size_of::<T>()) {
            // SAFETY: every byte was written, and any bit pattern is a `T`.
            Ok(unsafe { v.assume_init() })
        } else {
            Err(Efault)
        }
    }

    #[inline]
    pub fn write(self, v: &T) -> Result<(), Efault> {
        crate::copy_to_user(self.addr, v as *const T as *const u8, size_of::<T>()).then_some(()).ok_or(Efault)
    }

    /// The first `len` bytes, or all of `v` when `len` is larger.
    #[inline]
    pub fn write_prefix(self, v: &T, len: usize) -> Result<(), Efault> {
        crate::copy_to_user(self.addr, v as *const T as *const u8, len.min(size_of::<T>())).then_some(()).ok_or(Efault)
    }
}

impl UserPtr<u32> {
    /// 4-aligned futex word, atomic against every thread of the process. `Err(Some(v))` the word held `v`. `Err(None)` not writable. A copy-on-write page is made writable first, so no lock may be held.
    pub fn cas(self, old: u32, new: u32) -> Result<(), Option<u32>> {
        crate::process::user_cas_u32(self.addr, old, new)
    }

    /// Never faults a page in. A page not already writable answers `Err(None)`. For a caller under a spinlock.
    pub fn cas_resident(self, old: u32, new: u32) -> Result<(), Option<u32>> {
        crate::process::user_cas_u32_nofault(self.addr, old, new)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct UserSlice<T> {
    addr: usize,
    len: usize,
    _t: PhantomData<*const T>,
}

impl<T: Pod> UserSlice<T> {
    /// Register values from ring 3.
    #[inline(always)]
    pub const fn new(addr: u64, len: usize) -> Self {
        UserSlice { addr: addr as usize, len, _t: PhantomData }
    }

    /// `None` when the byte count overflows.
    #[inline(always)]
    fn bytes(n: usize) -> Option<usize> {
        n.checked_mul(size_of::<T>())
    }

    /// A `dst` longer than the slice is a fault, not a read past it.
    pub fn read_into(self, dst: &mut [T]) -> Result<(), Efault> {
        if dst.len() > self.len {
            return Err(Efault);
        }
        let n = Self::bytes(dst.len()).ok_or(Efault)?;
        crate::copy_from_user(dst.as_mut_ptr() as *mut u8, self.addr, n).then_some(()).ok_or(Efault)
    }

    /// For an uninitialised buffer. The elements read come back initialised.
    pub fn read_uninit(self, dst: &mut [MaybeUninit<T>]) -> Result<&mut [T], Efault> {
        if dst.len() > self.len {
            return Err(Efault);
        }
        let n = Self::bytes(dst.len()).ok_or(Efault)?;
        if !crate::copy_from_user(dst.as_mut_ptr() as *mut u8, self.addr, n) {
            return Err(Efault);
        }
        // SAFETY: every byte of `dst` was written, and any bit pattern is a `T`.
        Ok(unsafe { core::slice::from_raw_parts_mut(dst.as_mut_ptr() as *mut T, dst.len()) })
    }

    /// A `src` longer than the slice is a fault.
    pub fn write_from(self, src: &[T]) -> Result<(), Efault> {
        if src.len() > self.len {
            return Err(Efault);
        }
        let n = Self::bytes(src.len()).ok_or(Efault)?;
        crate::copy_to_user(self.addr, src.as_ptr() as *const u8, n).then_some(()).ok_or(Efault)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct UserCStr {
    addr: usize,
}

impl UserCStr {
    #[inline(always)]
    pub const fn new(addr: u64) -> Self {
        UserCStr { addr: addr as usize }
    }

    /// Length without the NUL. [`Efault`] on a fault or no NUL within `dst.len()` bytes.
    pub fn read_into(self, dst: &mut [u8]) -> Result<usize, Efault> {
        crate::copy_cstr_from_user(dst, self.addr).ok_or(Efault)
    }
}
