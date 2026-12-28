// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The end of a table: its slots go, and what was derived from them stays under who had lent to this Domain, or goes with them.

use super::*;
use crate::cap_store::below::unhanded;

impl CapTable {
    /// Wipe every slot, generations included (a table handed to a new
    /// owner, `cap_store`'s claim and exit reset). The warrant cells are left
    /// as they were: nothing reads the warrant of a free slot, and every
    /// writer of a hot word (`grant_warranted`, `install_at`) stores the
    /// slot's warrant first. The caveat pool is wiped: a block is free iff its
    /// owner is 0.
    pub fn clear_all(&self) {
        self.wipe(false);
    }

    /// Where the link `link` of this table hangs past it. One that is gone answers itself.
    pub(crate) fn past_table(&self, mut link: u64) -> u64 {
        let key = self.owner.load(core::sync::atomic::Ordering::Relaxed);
        while link != 0 && (link >> 32) as u32 == key {
            match self.parent_of((link >> 16) as u16, link as u16) {
                Some(up) => link = up,
                None => break,
            }
        }
        link
    }

    /// The slots and anchors here that a file, a socket or a call may hang below, and where each hangs past this table.
    pub(crate) fn with_something_below(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        let slots = self.live().filter_map(|(i, cell)| {
            let w = cell.word();
            let kind = CapSlotCell::decode(w).ty;
            // What hangs below a file in this table goes with it.
            let asked = if made::is_file(w) { META_KIDS } else { META_KIDS | META_LOCAL };
            let kids = self.warrant(i).meta.load(core::sync::atomic::Ordering::Relaxed) & asked != 0;
            (CapSlotCell::w_occupied(w) && kids && made::lists(kind)).then(|| self.slot_ref(i, w)).flatten()
        });
        slots.map(|link| (link, self.past_table(link))).chain(self.lent_anchors())
    }

    /// [`clear_all`](Self::clear_all); `withdraw`: what was derived from a slot here, or hangs under an anchor, is revoked with it, not
    /// handed on. `true` when something was handed on past this table before, and so is not.
    pub(crate) fn wipe(&self, withdraw: bool) -> bool {
        // The send capabilities go too ([`senders`]): counted out before the
        // wipe, which keeps nothing to count from. Canary
        // `ipc-no-senders-wipe`: skipped.
        if self.senders.load(core::sync::atomic::Ordering::Relaxed) != 0 && !senders::canary_armed() {
            for (_, cell) in self.live() {
                self.note_sender(cell.word(), -1);
            }
        }
        self.senders.store(0, core::sync::atomic::Ordering::Relaxed);
        if message_refs::installed() {
            for (_, cell) in self.live() {
                message_refs::slot(cell.word(), -1);
            }
        }
        // So do the handles to minted trees, each its tree's reference.
        // Canary `minted-exit-kept-canary`: they are not counted out.
        if crate::file_cap::MINT_SLOTS != 0 && !cfg!(feature = "minted-exit-kept-canary") {
            for (_, cell) in self.live() {
                let w = cell.word();
                if CapSlotCell::w_occupied(w) {
                    Self::note_minted(w, -1);
                }
            }
        }
        // What was derived from a slot here stays (delete is not revoke): each
        // slot with children hands them on to its own parent, by a pending row
        // pushed while the slot is alive and committed once the wipe is
        // stored. `refused`: a slot that found no row to spare (or no domain):
        // its children are revoked.
        let key = self.owner.load(core::sync::atomic::Ordering::Relaxed);
        let kids = self.kids.load(core::sync::atomic::Ordering::Relaxed) != 0;
        let (mut handed, mut refused) = (false, withdraw && (kids || self.anchors_lent()));
        let (mut first_full, mut full_rows) = (None, 0u64);
        let mut note = |r: Result<(), Option<(u64, u64)>>| match r {
            Ok(()) => handed = true,
            Err(full) => {
                refused = true;
                if let Some((from, _)) = full {
                    first_full.get_or_insert(from);
                    // Canary `forward-full-per-slot-canary`: one record a slot.
                    if cfg!(feature = "forward-full-per-slot-canary") {
                        forward_full_record(key, from, 0);
                    }
                    full_rows += 1;
                }
            }
        };
        if kids && !withdraw {
            for (i, cell) in self.live() {
                let w = cell.word();
                if CapSlotCell::w_occupied(w)
                    && self.warrant(i).meta.load(core::sync::atomic::Ordering::Relaxed) & META_KIDS != 0
                {
                    note(self.try_hand_on(i, w, |parent| self.beyond(parent)));
                }
            }
        }
        if !withdraw {
            for (from, to) in self.lent_anchors() {
                let to = crate::cap_store::warrant_settle(to);
                note(if forward_push(from, to) {
                    Ok(())
                } else {
                    unhanded(from, to);
                    Err(Some((from, to)))
                });
            }
        }
        // One record for the whole wipe, not one per slot: the slot refs of
        // the first, and in the parent word how many were revoked.
        if let Some(from) = first_full {
            forward_full_record(key, from, full_rows);
        }
        self.kids.store(0, core::sync::atomic::Ordering::Relaxed);
        self.derived.store(0, core::sync::atomic::Ordering::Release);
        self.own.store(0, core::sync::atomic::Ordering::Relaxed);
        self.leased.store(0, core::sync::atomic::Ordering::Relaxed);
        self.notices.store(0, core::sync::atomic::Ordering::Relaxed);
        self.weak_tid.store(0, core::sync::atomic::Ordering::Relaxed);
        self.shadow_refused.store(0, core::sync::atomic::Ordering::Relaxed);
        self.receipt_refused.store(0, core::sync::atomic::Ordering::Relaxed);
        self.opless_refused.store(0, core::sync::atomic::Ordering::Relaxed);
        self.quota_events.store(0, core::sync::atomic::Ordering::Relaxed);
        self.owner.store(0, core::sync::atomic::Ordering::Relaxed);
        let short = self.drop_anchors();
        self.zero_slots();
        self.drop_far(key);
        self.uncache_all();
        self.used.store(0, core::sync::atomic::Ordering::Release);
        self.free_from.store(0, core::sync::atomic::Ordering::Relaxed);
        self.parked.store(0, core::sync::atomic::Ordering::Relaxed);
        self.no_slot.store(0, core::sync::atomic::Ordering::Relaxed);
        self.restarts.store(0, core::sync::atomic::Ordering::Relaxed);
        // The wipe is stored: the rows take effect, and a slot with no row
        // revokes. The sweep is owed either way.
        if handed {
            forward_commit_domain(key);
        }
        if refused {
            forward_refused();
        }
        withdraw && short
    }
}
