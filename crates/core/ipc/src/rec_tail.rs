// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The two small fields of a call record, 16 bits each: with them a record that holds a whole handle word stays 64 B.

use core::sync::atomic::{AtomicI16, AtomicU16, Ordering::Relaxed};

use super::{NIL, RECS};

pub(super) struct Tail {
    status: AtomicI16,
    next: AtomicU16,
}

const NEXT_NIL: u16 = u16::MAX;
const _: () = assert!(RECS < NEXT_NIL as usize, "a record names another in 16 bits");

impl Tail {
    pub(super) const fn new() -> Self {
        Tail { status: AtomicI16::new(0), next: AtomicU16::new(NEXT_NIL) }
    }

    #[inline(always)]
    pub(super) fn status(&self) -> i32 {
        self.status.load(Relaxed).into()
    }

    #[inline(always)]
    pub(super) fn set_status(&self, code: i32) {
        self.status.store(i16::try_from(code).expect("a completion code is a status"), Relaxed);
    }

    /// A record, or [`NIL`].
    #[inline(always)]
    pub(super) fn next(&self) -> u32 {
        match self.next.load(Relaxed) {
            NEXT_NIL => NIL,
            i => i.into(),
        }
    }

    /// `i`: a record, or [`NIL`], whose low half is [`NEXT_NIL`].
    #[inline(always)]
    pub(super) fn set_next(&self, i: u32) {
        self.next.store(i as u16, Relaxed);
    }
}
