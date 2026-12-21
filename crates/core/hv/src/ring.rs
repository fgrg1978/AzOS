// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Indexes and records are untrusted. One ring serves every vCPU of a VM.
//! A completion is taken only when the producer's index is within [`crate::trapwire::TRAPS`] of the consumer's.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::trapwire::{
    Completion, Trap, CPL_AT, CPL_BYTES, CPL_HEAD, CPL_TAIL, PAGE_BYTES, TRAPS, TRAP_AT, TRAP_BYTES, TRAP_HEAD,
    TRAP_TAIL,
};

pub const fn seq_of(counter: u32, vcpu: u8) -> u32 {
    counter << 8 | vcpu as u32
}

pub const fn seq_vcpu(seq: u32) -> u8 {
    seq as u8
}

/// The trap ring is full: the other side has not taken what was posted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

pub struct RawPage {
    page: *mut u8,
}

impl RawPage {
    /// # Safety
    /// `page` is [`PAGE_BYTES`] bytes, 4-aligned, valid to read and write for
    /// the life of this `RawPage`, laid out as [`crate::trapwire`].
    pub unsafe fn new(page: *mut u8) -> RawPage {
        RawPage { page }
    }

    fn word(&self, off: usize) -> &AtomicU32 {
        // SAFETY: a 4-aligned `u32` of the page (`new`'s contract).
        unsafe { &*(self.page.add(off) as *const AtomicU32) }
    }

    /// [`Full`] while [`TRAPS`] are still waiting.
    pub fn post_trap(&mut self, t: &Trap) -> Result<(), Full> {
        let tail = self.word(TRAP_TAIL).load(Ordering::Relaxed);
        let head = self.word(TRAP_HEAD).load(Ordering::Acquire);
        // A consumer index ahead of the producer is corrupt. Treat the ring as full instead of overwriting a slot.
        if tail.wrapping_sub(head) >= TRAPS {
            return Err(Full);
        }
        let at = TRAP_AT + (tail % TRAPS) as usize * TRAP_BYTES;
        for (i, x) in t.encode().iter().enumerate() {
            // SAFETY: inside the trap area of the page.
            unsafe { core::ptr::write_volatile(self.page.add(at + i), *x) };
        }
        self.word(TRAP_TAIL).store(tail.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    pub fn take_completion(&mut self) -> Option<Completion> {
        let head = self.word(CPL_HEAD).load(Ordering::Relaxed);
        let tail = self.word(CPL_TAIL).load(Ordering::Acquire);
        if tail == head || tail.wrapping_sub(head) > TRAPS {
            return None;
        }
        let mut b = [0u8; CPL_BYTES];
        let at = CPL_AT + (head % TRAPS) as usize * CPL_BYTES;
        for (i, x) in b.iter_mut().enumerate() {
            // SAFETY: inside the completion area of the page.
            *x = unsafe { core::ptr::read_volatile(self.page.add(at + i)) };
        }
        self.word(CPL_HEAD).store(head.wrapping_add(1), Ordering::Release);
        Some(Completion::decode(&b))
    }

    pub const BYTES: usize = PAGE_BYTES;
}

/// One slot per pool vCPU, and at most one trap in flight. vCPU `k` of a VM is slot `first_vcpu + k`.
#[derive(Clone, Copy, Debug)]
pub struct Mailbox {
    slots: [Option<Completion>; crate::vm::MAX_VCPUS],
    counters: [u32; crate::vm::MAX_VCPUS],
    waiting: [Option<u32>; crate::vm::MAX_VCPUS],
}

impl Mailbox {
    pub const fn new() -> Mailbox {
        Mailbox { slots: [None; crate::vm::MAX_VCPUS], counters: [0; crate::vm::MAX_VCPUS], waiting: [None; crate::vm::MAX_VCPUS] }
    }

    /// Survives stop and start. Only [`Mailbox::reset`] restarts it, so a late answer from an older run matches no wait here.
    pub fn next_seq(&mut self, base: usize, vcpu: u8) -> u32 {
        match self.counters.get_mut(base + vcpu as usize) {
            Some(c) => {
                *c = c.wrapping_add(1);
                seq_of(*c, vcpu)
            }
            None => 0,
        }
    }

    pub fn expect(&mut self, k: usize, seq: u32) {
        if let Some(w) = self.waiting.get_mut(k) {
            *w = Some(seq);
        }
        if let Some(s) = self.slots.get_mut(k) {
            *s = None;
        }
    }

    /// Drop a completion for some other sequence. A vCPU byte past this VM would index the next VM's slot, so drop that too.
    pub fn fill(&mut self, page: &mut RawPage, base: usize, vcpus: usize) {
        while let Some(c) = page.take_completion() {
            let v = seq_vcpu(c.seq) as usize;
            if v >= vcpus {
                continue;
            }
            let k = base + v;
            if self.waiting.get(k).copied().flatten() == Some(c.seq) {
                self.slots[k] = Some(c);
            }
        }
    }

    pub fn take(&mut self, k: usize) -> Option<Completion> {
        let c = self.slots.get_mut(k)?.take()?;
        self.waiting[k] = None;
        Some(c)
    }

    /// Drop the wait and the sequence numbering for slot `k`.
    pub fn reset(&mut self, k: usize) {
        self.forget(k);
        if let Some(c) = self.counters.get_mut(k) {
            *c = 0;
        }
    }

    /// It stopped mid-wait. Leave the sequence counter alone.
    pub fn forget(&mut self, k: usize) {
        if let Some(w) = self.waiting.get_mut(k) {
            *w = None;
        }
        if let Some(s) = self.slots.get_mut(k) {
            *s = None;
        }
    }
}

impl Default for Mailbox {
    fn default() -> Self {
        Mailbox::new()
    }
}
