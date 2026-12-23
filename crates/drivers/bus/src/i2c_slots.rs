// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Completion slots of an I2C bus queue. A ticket owns one from submit until its result is claimed or the
//! ticket is released, so a result nobody has collected is never overwritten.

use super::Completion;

pub(super) struct Slots<const D: usize> {
    owner: [u32; D],
    done: [Completion; D],
    next_ticket: u32,
}

impl<const D: usize> Slots<D> {
    pub(super) const fn new() -> Self {
        Slots { owner: [0; D], done: [Completion::NONE; D], next_ticket: 1 }
    }

    /// A fresh ticket that owns a free slot. `None` while every slot is owned.
    pub(super) fn alloc(&mut self) -> Option<u32> {
        let i = self.owner.iter().position(|&t| t == 0)?;
        let mut ticket = self.next_ticket;
        while ticket == 0 || self.slot_of(ticket).is_some() {
            ticket = ticket.wrapping_add(1);
        }
        self.next_ticket = ticket.wrapping_add(1).max(1);
        self.owner[i] = ticket;
        self.done[i] = Completion::NONE;
        Some(ticket)
    }

    fn slot_of(&self, ticket: u32) -> Option<usize> {
        if ticket == 0 {
            return None;
        }
        self.owner.iter().position(|&t| t == ticket)
    }

    pub(super) fn owns(&self, ticket: u32) -> bool {
        self.slot_of(ticket).is_some()
    }

    pub(super) fn take(&self, ticket: u32) -> Option<Completion> {
        let c = &self.done[self.slot_of(ticket)?];
        if c.ticket == ticket { Some(*c) } else { None }
    }

    /// The result, freeing the slot. `None` (slot kept) while unfinished.
    pub(super) fn claim(&mut self, ticket: u32) -> Option<Completion> {
        let c = self.take(ticket)?;
        self.release(ticket);
        Some(c)
    }

    pub(super) fn release(&mut self, ticket: u32) {
        if let Some(i) = self.slot_of(ticket) {
            self.owner[i] = 0;
            self.done[i] = Completion::NONE;
        }
    }

    /// Into the ticket's own slot only. False for a ticket that owns none (released, claimed, stray).
    pub(super) fn store(&mut self, c: Completion) -> bool {
        let Some(i) = self.slot_of(c.ticket) else { return false };
        self.done[i] = c;
        true
    }
}
