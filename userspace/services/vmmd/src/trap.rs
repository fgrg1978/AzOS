// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_rings::region::{SharedMap, SharedWords};
use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

pub use crate::wire::{
    cpl, Completion, Trap, CPL_AT, CPL_BYTES, CPL_HEAD, CPL_TAIL, PAGE_BYTES, TRAPS, TRAP_AT, TRAP_BYTES, TRAP_HEAD,
    TRAP_TAIL,
};

pub struct Rings {
    page: SharedWords<'static, PAGE_BYTES>,
    traps: &'static [AtomicU8],
    cpls: &'static [AtomicU8],
}

impl Rings {
    /// The rings in a writable `page`. `None` when it is shorter than [`PAGE_BYTES`].
    pub fn new(page: SharedMap<'static>) -> Option<Rings> {
        Some(Rings {
            page: page.words()?,
            traps: page.cells(TRAP_AT, TRAPS as usize * TRAP_BYTES)?,
            cpls: page.cells(CPL_AT, TRAPS as usize * CPL_BYTES)?,
        })
    }

    fn word<const OFF: usize>(&self) -> &AtomicU32 {
        self.page.word::<AtomicU32, OFF>()
    }

    pub fn pop_trap(&mut self) -> Option<Trap> {
        let head = self.word::<TRAP_HEAD>().load(Ordering::Relaxed);
        let tail = self.word::<TRAP_TAIL>().load(Ordering::Acquire);
        // A producer that claims more than the ring holds is wrong. Read nothing from it.
        if tail == head || tail.wrapping_sub(head) > TRAPS {
            return None;
        }
        let mut b = [0u8; TRAP_BYTES];
        let at = (head % TRAPS) as usize * TRAP_BYTES;
        for (x, c) in b.iter_mut().zip(&self.traps[at..at + TRAP_BYTES]) {
            *x = c.load(Ordering::Relaxed);
        }
        self.word::<TRAP_HEAD>().store(head.wrapping_add(1), Ordering::Release);
        Some(Trap::decode(&b))
    }

    pub fn push_completion(&mut self, c: &Completion) -> bool {
        let tail = self.word::<CPL_TAIL>().load(Ordering::Relaxed);
        let head = self.word::<CPL_HEAD>().load(Ordering::Acquire);
        if tail.wrapping_sub(head) >= TRAPS {
            return false;
        }
        let at = (tail % TRAPS) as usize * CPL_BYTES;
        for (x, c) in c.encode().iter().zip(&self.cpls[at..at + CPL_BYTES]) {
            c.store(*x, Ordering::Relaxed);
        }
        self.word::<CPL_TAIL>().store(tail.wrapping_add(1), Ordering::Release);
        true
    }
}
