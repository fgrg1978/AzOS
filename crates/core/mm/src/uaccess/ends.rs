// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's end of a user copy. Only a borrow makes one and only a shorter piece comes out of one, so a copy never
//! gets a length that is not the buffer's.

use core::cell::Cell;
use core::marker::PhantomData;
use core::mem::{size_of_val, MaybeUninit};

use super::{Pod, Read, Right, Write};

/// `at()` is valid for `len()` bytes for as long as the value lives: for reads when `TO_USER`, else for writes.
pub(super) trait End: Copy {
    /// What the user's end of the copy is asked for.
    type Right: Right;
    const RIGHT: Self::Right;
    /// The bytes go to the user.
    const TO_USER: bool = <Self::Right as Right>::WRITE;
    fn at(self) -> *mut u8;
    fn len(self) -> usize;
    /// `n` bytes from byte `from` on, fewer when it ends before.
    fn part(self, from: usize, n: usize) -> Self;
}

/// Bytes a copy out reads. Never written, though `at` is a `*mut`.
#[derive(Clone, Copy)]
pub(super) struct Source<'a> {
    at: *mut u8,
    len: usize,
    _of: PhantomData<&'a [u8]>,
}

impl<'a> Source<'a> {
    #[inline(always)]
    pub(super) fn of<T: Pod>(v: &'a [T]) -> Self {
        Source { at: v.as_ptr().cast::<u8>().cast_mut(), len: size_of_val(v), _of: PhantomData }
    }
}

/// Room a copy in fills, initialised before or not. Never read, and only bytes with a value are stored, so what was initialised stays so.
#[derive(Clone, Copy)]
pub(super) struct Room<'a> {
    at: *mut u8,
    len: usize,
    _of: PhantomData<&'a Cell<MaybeUninit<u8>>>,
}

impl<'a> Room<'a> {
    #[inline(always)]
    pub(super) fn of<T: Pod>(v: &'a mut [T]) -> Self {
        Room { at: v.as_mut_ptr().cast(), len: size_of_val(v), _of: PhantomData }
    }

    #[inline(always)]
    pub(super) fn uninit<T: Pod>(v: &'a mut [MaybeUninit<T>]) -> Self {
        Room { at: v.as_mut_ptr().cast(), len: size_of_val(v), _of: PhantomData }
    }
}

macro_rules! end {
    ($t:ident, $right:ident) => {
        impl End for $t<'_> {
            type Right = $right;
            const RIGHT: $right = $right;
            #[inline(always)]
            fn at(self) -> *mut u8 {
                self.at
            }
            #[inline(always)]
            fn len(self) -> usize {
                self.len
            }
            #[inline(always)]
            fn part(self, from: usize, n: usize) -> Self {
                let from = from.min(self.len);
                $t { at: self.at.wrapping_add(from), len: n.min(self.len - from), ..self }
            }
        }
    };
}
end!(Source, Write);
end!(Room, Read);
