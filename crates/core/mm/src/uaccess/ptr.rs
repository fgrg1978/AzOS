// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pointers into the running task's memory. Only a [`Pod`] value crosses: every bit pattern valid, no padding, so a read cannot build an invalid value and a write cannot leak kernel-stack padding.

use core::marker::PhantomData;
use core::mem::{size_of, size_of_val, MaybeUninit};

use azos_abi::{foreign::ForeignFrame, ipc_msg::{CapDesc, MsgDesc, MSG_CAPS_MAX, MSG_WORDS_MAX}, version::Header};

use super::{
    cas_u32, cas_u32_resident, copy_in_resident, copy_out_resident, copy_resident, copy_user, cstr_in,
    ends::{End, Room, Source},
    prepare_write, UserError,
};

/// Whose memory a user address names: the scheduler answers, so this crate need not know tasks.
pub trait RunningSpace: Copy + 'static {
    /// The page table of the running task, 0 for a kernel task.
    fn root() -> usize;
    /// May a kernel task use the `len` bytes at `addr` as its own kernel memory? `op` names the use in the log.
    fn kernel_may_use(addr: usize, len: usize, op: &'static str) -> bool;
}

/// # Safety
/// Every bit pattern of `size_of::<Self>()` bytes is a valid `Self`, and `Self` has no padding byte.
pub unsafe trait Pod: Copy + 'static {}

macro_rules! pod {
    ($($t:ty),* $(,)?) => { $(
        // SAFETY: a primitive integer, or a `repr(C)` struct of integers whose size, asserted below, is the sum of its fields.
        unsafe impl Pod for $t {}
    )* };
}
pod!(u8, u16, u32, u64, usize, i8, i16, i32, i64, isize, CapDesc, MsgDesc, Header, ForeignFrame);

// SAFETY: an array of a `Pod` type has no padding between its elements.
unsafe impl<T: Pod, const N: usize> Pod for [T; N] {}

// A field added without its size fails the build here.
const _: () = {
    assert!(size_of::<CapDesc>() == 8 + 1 + 1 + 2 + 4 + 8);
    assert!(size_of::<MsgDesc>()
        == 8 + 1 + 1 + 2 + 4 + 8 + 8 + 4 + 4 + 8 + 8 + 8 + 8 * MSG_WORDS_MAX + size_of::<CapDesc>() * MSG_CAPS_MAX + 8);
    assert!(size_of::<Header>() == 2 + 2 + 4);
    assert!(size_of::<ForeignFrame>() == 34 * 8);
};

/// The page table to go through, `None` for a kernel task on its own memory. A range that wraps is a fault for both.
#[inline(always)]
fn table_for<S: RunningSpace>(addr: usize, len: usize, op: &'static str) -> Result<Option<usize>, UserError> {
    addr.checked_add(len).ok_or(UserError::Fault)?;
    match S::root() {
        0 if S::kernel_may_use(addr, len, op) => Ok(None),
        0 => Err(UserError::Fault),
        pt => Ok(Some(pt)),
    }
}

/// All of `k` to or from the running task's memory at `addr`. A failed copy leaves the pages before the one that failed.
fn copy<S: RunningSpace, E: End>(addr: usize, k: E) -> Result<(), UserError> {
    if k.len() == 0 {
        return Ok(());
    }
    if let Some(pt) = table_for::<S>(addr, k.len(), if E::TO_USER { "write" } else { "read" })? {
        return copy_user(pt, addr, k);
    }
    let own = addr as *mut u8;
    let (dst, src) = if E::TO_USER { (own, k.at()) } else { (k.at(), own) };
    // SAFETY: `k.len()` bytes of a live borrow ([`End`]), and as many of a kernel task's own memory, no user address (`table_for`), which it vouches for and keeps apart from them.
    unsafe { core::ptr::copy_nonoverlapping(src, dst, k.len()) };
    Ok(())
}

/// `dst` as values, once `fill(room)` has filled all of `room`.
#[inline(always)]
fn filled<T: Pod>(
    dst: &mut [MaybeUninit<T>], fill: impl FnOnce(Room<'_>) -> Result<(), UserError>,
) -> Result<&mut [T], UserError> {
    filled_prefix(dst, usize::MAX, fill)
}

/// [`filled`] where the room is the first `len` bytes, at most all, and only the bytes past them are zeroed.
#[inline(always)]
fn filled_prefix<T: Pod>(
    dst: &mut [MaybeUninit<T>], len: usize, fill: impl FnOnce(Room<'_>) -> Result<(), UserError>,
) -> Result<&mut [T], UserError> {
    let n = size_of_val(dst);
    let m = len.min(n);
    fill(Room::uninit(dst).part(0, m))?;
    let to = dst.as_mut_ptr() as *mut u8;
    // SAFETY: `to` is valid for `n` bytes, `fill` wrote the first `m` and the rest are zeroed here; any bit pattern is a `T`.
    Ok(unsafe {
        to.add(m).write_bytes(0, n - m);
        core::slice::from_raw_parts_mut(dst.as_mut_ptr() as *mut T, dst.len())
    })
}

#[derive(Clone, Copy, Debug)]
pub struct UserPtr<T, S> {
    addr: usize,
    _t: PhantomData<*const (T, S)>,
}

impl<T: Pod, S: RunningSpace> UserPtr<T, S> {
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
    pub fn read(self) -> Result<T, UserError> {
        let mut v = [MaybeUninit::uninit()];
        filled(&mut v, |to| copy::<S, _>(self.addr, to)).map(|v| v[0])
    }

    /// The first `len` bytes of the value (at most all of it) and zero for the rest, so a reader never touches memory its writer did not declare.
    #[inline]
    pub fn read_prefix(self, len: usize) -> Result<T, UserError> {
        let mut v = [MaybeUninit::uninit()];
        filled_prefix(&mut v, len, |to| copy::<S, _>(self.addr, to)).map(|v| v[0])
    }

    /// `None`: not readable without faulting, which is no fault yet. A caller under a spinlock or with interrupts off asks again with [`read`](Self::read) once it holds no lock.
    #[inline]
    pub fn read_resident(self) -> Option<T> {
        let mut v = [MaybeUninit::uninit()];
        filled(&mut v, |to| match table_for::<S>(self.addr, to.len(), "read")? {
            Some(pt) if copy_resident(pt, self.addr, to) != to.len() => Err(UserError::Fault),
            Some(_) => Ok(()),
            None => copy::<S, _>(self.addr, to),
        })
        .ok()
        .map(|v| v[0])
    }

    #[inline]
    pub fn write(self, v: &T) -> Result<(), UserError> {
        self.write_prefix(v, size_of::<T>())
    }

    /// The first `len` bytes, or all of `v` when `len` is larger.
    #[inline]
    pub fn write_prefix(self, v: &T, len: usize) -> Result<(), UserError> {
        copy::<S, _>(self.addr, Source::of(core::slice::from_ref(v)).part(0, len))
    }
}

impl<S: RunningSpace> UserPtr<u32, S> {
    /// A kernel task has no futex word.
    #[inline(always)]
    fn table(self) -> Result<usize, UserError> {
        match S::root() {
            0 => Err(UserError::Fault),
            pt => Ok(pt),
        }
    }

    /// A futex word's exchange, atomic against every thread of the process. The inner `Err(v)`: the word held `v`. A copy-on-write page is made writable first, so no lock may be held.
    pub fn cas(self, old: u32, new: u32) -> Result<Result<(), u32>, UserError> {
        cas_u32(self.table()?, self.addr, old, new)
    }

    /// `None`: the page is not writable now, which is no fault yet. For a caller under a spinlock.
    pub fn cas_resident(self, old: u32, new: u32) -> Option<Result<(), u32>> {
        cas_u32_resident(self.table().ok()?, self.addr, old, new)
    }

    /// What a [`cas_resident`](Self::cas_resident) that answered `None` needs, with no lock held.
    pub fn fault_in(self) -> Result<(), UserError> {
        prepare_write(self.table()?, self.addr, size_of::<u32>())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct UserSlice<T, S> {
    addr: usize,
    len: usize,
    _t: PhantomData<*const (T, S)>,
}

impl<T: Pod, S: RunningSpace> UserSlice<T, S> {
    /// Register values from ring 3.
    #[inline(always)]
    pub const fn new(addr: u64, len: usize) -> Self {
        UserSlice { addr: addr as usize, len, _t: PhantomData }
    }

    /// A `dst` longer than the slice is a fault, not a read past it.
    pub fn read_into(self, dst: &mut [T]) -> Result<(), UserError> {
        self.holds(dst.len())?;
        copy::<S, _>(self.addr, Room::of(dst))
    }

    /// For an uninitialised buffer. The elements read come back initialised.
    pub fn read_uninit(self, dst: &mut [MaybeUninit<T>]) -> Result<&mut [T], UserError> {
        self.holds(dst.len())?;
        filled(dst, |to| copy::<S, _>(self.addr, to))
    }

    /// A `src` longer than the slice is a fault.
    pub fn write_from(self, src: &[T]) -> Result<(), UserError> {
        self.holds(src.len())?;
        copy::<S, _>(self.addr, Source::of(src))
    }

    #[inline(always)]
    fn holds(self, n: usize) -> Result<(), UserError> {
        if n <= self.len { Ok(()) } else { Err(UserError::Fault) }
    }
}

impl<S: RunningSpace> UserSlice<u8, S> {
    /// Make every page of the slice writable, before the caller consumes what it could not put back. It may allocate and
    /// shoot translations down, so no lock may be held. A later write can still fail: another thread may unmap a page.
    pub fn prepare_write(self) -> Result<(), UserError> {
        if self.len == 0 {
            return Ok(());
        }
        match table_for::<S>(self.addr, self.len, "prepare a write")? {
            Some(pt) => prepare_write(pt, self.addr, self.len),
            None => Ok(()),
        }
    }

    /// Copies into `dst` what is there now, at most the slice: the bytes read before the first page that is not. Never faults
    /// one in, so the caller may hold a lock. A kernel task has no user pages.
    pub fn read_resident(self, dst: &mut [u8]) -> usize {
        match S::root() {
            0 => 0,
            pt => {
                let n = dst.len().min(self.len);
                copy_in_resident(pt, &mut dst[..n], self.addr)
            }
        }
    }

    /// [`read_resident`](Self::read_resident) the other way, over pages that are writable now.
    pub fn write_resident(self, src: &[u8]) -> usize {
        match S::root() {
            0 => 0,
            pt => copy_out_resident(pt, self.addr, &src[..src.len().min(self.len)]),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct UserCStr<S> {
    addr: usize,
    _s: PhantomData<*const S>,
}

impl<S: RunningSpace> UserCStr<S> {
    #[inline(always)]
    pub const fn new(addr: u64) -> Self {
        UserCStr { addr: addr as usize, _s: PhantomData }
    }

    /// Length without the NUL. `None`: every byte that fits `dst` was read and none is a NUL.
    pub fn read_into(self, dst: &mut [u8]) -> Result<Option<usize>, UserError> {
        if let Some(pt) = table_for::<S>(self.addr, 0, "read a string")? {
            return cstr_in(pt, dst, self.addr);
        }
        for (i, to) in dst.iter_mut().enumerate() {
            copy::<S, _>(self.addr.wrapping_add(i), Room::of(core::slice::from_mut(to)))?;
            if *to == 0 {
                return Ok(Some(i));
            }
        }
        Ok(None)
    }
}
