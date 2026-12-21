// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! ChaCha20 fast-key-erasure generator: the one randomness engine behind every random draw.
//!
//! A draw runs one ChaCha20 block on a [`Slot`]'s key: the first 32 bytes replace the key, the next 32 are
//! the [`Subkey`] that expands into the caller's bytes outside the slot's busy flag.

#![no_std]

pub mod atomic64;
pub mod chacha;
pub mod slot;
pub mod user;

pub use slot::{Slot, Subkey};

pub const KEY_BYTES: usize = 32;

/// A barrier that may read through `p`, so stores to it before are kept (Linux `barrier_data`).
#[inline(always)]
fn keep(p: *const u8) {
    #[cfg(not(miri))]
    // SAFETY: the template is a comment: it touches nothing, it only has to be assumed to read memory.
    unsafe {
        core::arch::asm!("/* {} */", in(reg) p, options(nostack, preserves_flags))
    };
    #[cfg(miri)]
    core::hint::black_box(p);
}

mod sealed {
    pub trait Sealed {}
}

/// A type valid as all-zero bytes: what [`wipe`] may overwrite. Sealed: only the types below implement it.
///
/// # Safety
/// Every byte zero must be a valid value of the type.
pub unsafe trait Zeroable: Copy + sealed::Sealed {}

macro_rules! zeroable {
    ($($t:ty),*) => { $(impl sealed::Sealed for $t {} unsafe impl Zeroable for $t {})* };
}
zeroable!(u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize);
impl<T: Zeroable, const N: usize> sealed::Sealed for [T; N] {}
unsafe impl<T: Zeroable, const N: usize> Zeroable for [T; N] {}

/// Zeroes `buf`, kept by the optimiser: a memset, then [`keep`].
#[inline]
pub fn wipe<T: Zeroable>(buf: &mut [T]) {
    // SAFETY: `buf` is live, and zero bytes are a valid `T`.
    unsafe { core::ptr::write_bytes(buf.as_mut_ptr(), 0, buf.len()) };
    keep(buf.as_ptr().cast());
}

/// Bytes [`scrub_stack`] zeroes below its caller's frame: more than a block's frame, spills included.
pub const STACK_SCRUB_BYTES: usize = 512;

/// Zeroes `N` words of the stack below its frame, where a returned call left its locals (inlined).
#[inline(always)]
pub fn scrub_area<const N: usize>() {
    if cfg!(feature = "canary-no-stack-scrub") {
        return;
    }
    let mut area = core::mem::MaybeUninit::<[u64; N]>::uninit();
    // SAFETY: `area` is a live local of N words; zero bytes are valid u64s.
    unsafe { area.as_mut_ptr().write_bytes(0, 1) };
    keep(area.as_ptr().cast());
}

/// [`scrub_area`] over [`STACK_SCRUB_BYTES`], out of line so its frame sits where a callee's was.
#[inline(never)]
pub fn scrub_stack() {
    scrub_area::<{ STACK_SCRUB_BYTES / 8 }>();
}

