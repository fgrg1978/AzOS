// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What hangs under a capability its holder closes stays, and stays the holder's loan: it moves to an anchor of the table, which hangs
//! where the closed one did, so a revoke from above still reaches it and an end that takes back what the Domain lent does too. An
//! anchor is no capability: no handle names it, and it takes no slot. One serves everything that hung under the same parent.
//!
//! A table that holds [`ANCHORS`] of them for as many lenders hands the next on to its lender, as if the holder had never been in
//! between, and says at its end that not everything was taken back ([`CapTable::wipe`]).

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use super::{CapSlotCell, CapTable, Fate};
use crate::cap_store::{
    below::{hangs_under, link_goes, Went},
    ref_depth, warrant_settle, warrant_step,
};

/// Anchors of one table.
pub(crate) const ANCHORS: usize = 8;
/// The slot number the first one goes by in a reference.
const FIRST: u16 = u16::MAX - (ANCHORS as u16 - 1);
const _: () = assert!(super::MAX_CAPS_PER_TASK <= FIRST as usize);

const LIVE: u32 = 1 << 16;

struct Anchor {
    /// The generation, and [`LIVE`].
    word: AtomicU32,
    parent: AtomicU64,
    /// Something in another table hangs here.
    kids: AtomicBool,
}

impl Anchor {
    fn is_live(&self) -> bool {
        self.word.load(Ordering::Acquire) & LIVE != 0
    }

    fn parent(&self) -> u64 {
        self.parent.load(Ordering::Relaxed)
    }

    fn free(&self) {
        let gen = self.word.load(Ordering::Relaxed) as u16;
        self.word.store(gen.into(), Ordering::Release);
        self.parent.store(0, Ordering::Relaxed);
        self.kids.store(false, Ordering::Relaxed);
    }
}

/// The anchors of a table. Written under its lock.
pub(super) struct Anchors {
    at: [Anchor; ANCHORS],
    /// One was wanted and none could be had.
    short: AtomicBool,
}

impl Anchors {
    pub(super) const NONE: Self = Self {
        at: [const { Anchor { word: AtomicU32::new(0), parent: AtomicU64::new(0), kids: AtomicBool::new(false) } }; ANCHORS],
        short: AtomicBool::new(false),
    };

    fn named(&self, slot: u16) -> Option<&Anchor> {
        self.at.get(usize::from(slot.checked_sub(FIRST)?))
    }

    fn live(&self) -> impl Iterator<Item = (u16, &Anchor)> {
        (FIRST..=u16::MAX).zip(&self.at).filter(|(_, a)| a.is_live())
    }
}

impl CapTable {
    /// The parent of the anchor `slot` at `gen`, 0 for none; `None` when there is no such anchor any more. Without the lock.
    pub(super) fn anchor_parent(&self, slot: u16, gen: u16) -> Option<u64> {
        let a = self.anchors.named(slot)?;
        let word = LIVE | u32::from(gen);
        if a.word.load(Ordering::Acquire) != word {
            return None;
        }
        let parent = a.parent();
        core::sync::atomic::fence(Ordering::Acquire);
        (a.word.load(Ordering::Relaxed) == word).then_some(parent)
    }

    /// How many links are above that anchor.
    pub(super) fn anchor_depth(&self, slot: u16, gen: u16) -> Option<u8> {
        match self.anchor_parent(slot, gen)? {
            0 => Some(0),
            up => ref_depth(up).map(|d| d + 1),
        }
    }

    /// Is the reference `r` of this table an anchor's, and is it live? `None`: it names a slot. `elsewhere`: something in another table
    /// is to hang there.
    pub(super) fn anchored(&self, r: u64, elsewhere: bool) -> Option<bool> {
        let a = self.anchors.named((r >> 16) as u16)?;
        let live = a.word.load(Ordering::Relaxed) == LIVE | u32::from(r as u16);
        if live && elsewhere {
            a.kids.store(true, Ordering::Relaxed);
        }
        Some(live)
    }

    /// Where what hangs under a capability of this table goes when that is closed; `parent` is what the closed one hung under.
    /// `elsewhere`: some of it is in other tables.
    pub(super) fn heir(&self, parent: u64, elsewhere: bool) -> u64 {
        let key = self.owner.load(Ordering::Relaxed);
        if key == 0 {
            return parent;
        }
        // One that was given away or closed a moment ago is no link of this table: what it became is.
        let parent = warrant_settle(parent);
        if (parent >> 32) as u32 == key {
            if elsewhere {
                self.child_leaves(parent);
            }
            return parent;
        }
        let of = |slot: u16, a: &Anchor| azos_decision::warrant_ref(key, slot, a.word.load(Ordering::Relaxed) as u16);
        if let Some((slot, a)) = self.anchors.live().find(|(_, a)| a.parent() == parent) {
            if elsewhere {
                a.kids.store(true, Ordering::Relaxed);
            }
            return of(slot, a);
        }
        let unused = |slot: u16, a: &Anchor| {
            !a.is_live()
                || a.parent() != 0 && warrant_step(a.parent()).is_none()
                || !a.kids.load(Ordering::Relaxed) && !self.names(of(slot, a)) && !hangs_under(of(slot, a))
        };
        let Some((slot, a)) = (FIRST..=u16::MAX).zip(&self.anchors.at).find(|&(slot, a)| unused(slot, a)) else {
            self.anchors.short.store(true, Ordering::Relaxed);
            return parent;
        };
        self.count_anchor(a, -1);
        if a.is_live() {
            link_goes(of(slot, a), Went::Swept, a.parent(), true, || 0);
        }
        // What still names the one before finds another generation: its parent was revoked, or nothing does.
        let gen = match (a.word.load(Ordering::Relaxed) as u16).wrapping_add(1) {
            0 => 1,
            g => g,
        };
        a.word.store(gen.into(), Ordering::Release);
        core::sync::atomic::fence(Ordering::Release);
        a.parent.store(parent, Ordering::Relaxed);
        a.kids.store(elsewhere, Ordering::Relaxed);
        a.word.store(LIVE | u32::from(gen), Ordering::Release);
        self.count_anchor(a, 1);
        of(slot, a)
    }

    /// A live anchor with a parent counts as a slot with one: the sweep passes over the table.
    fn count_anchor(&self, a: &Anchor, d: i16) {
        if a.is_live() && a.parent() != 0 {
            let n = self.derived.load(Ordering::Relaxed);
            self.derived.store(n.wrapping_add_signed(d), Ordering::Release);
        }
    }

    fn names(&self, r: u64) -> bool {
        self.live().any(|(j, c)| CapSlotCell::w_occupied(c.word()) && self.warrant(j).parent.load(Ordering::Relaxed) == r)
    }

    /// The sweep's part for the anchors: how many of them changed.
    pub(super) fn sweep_anchors(&self, fate: &impl Fn(u64) -> Fate) -> usize {
        let mut changed = 0;
        for (slot, a) in self.anchors.live().filter(|(_, a)| a.parent() != 0) {
            let to = match fate(a.parent()) {
                Fate::Keep => continue,
                Fate::Reparent(to) => Some(to),
                Fate::Free => None,
            };
            self.count_anchor(a, -1);
            match to {
                Some(to) => a.parent.store(to, Ordering::Release),
                None => {
                    link_goes(azos_decision::warrant_ref(self.owner.load(Ordering::Relaxed), slot, a.word.load(Ordering::Relaxed) as u16), Went::Swept, a.parent(), true, || 0);
                    a.free();
                }
            }
            self.count_anchor(a, 1);
            changed += 1;
        }
        changed
    }

    /// What a slot that hangs under `parent` hangs under once this table is gone.
    pub(super) fn beyond(&self, parent: u64) -> u64 {
        // The row of one that is gone can go before the new row does, which would lead nowhere.
        let parent = warrant_settle(parent);
        if (parent >> 32) as u32 != self.owner.load(Ordering::Relaxed) {
            return parent;
        }
        self.anchor_parent((parent >> 16) as u16, parent as u16).map_or(parent, warrant_settle)
    }

    /// Does anything in another table hang under an anchor here?
    pub(super) fn anchors_lent(&self) -> bool {
        self.anchors.live().any(|(_, a)| a.kids.load(Ordering::Relaxed))
    }

    /// Every anchor something elsewhere hangs under, with its parent.
    pub(super) fn lent_anchors(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        let key = self.owner.load(Ordering::Relaxed);
        self.anchors
            .live()
            .filter(|(_, a)| a.kids.load(Ordering::Relaxed))
            .map(move |(slot, a)| (azos_decision::warrant_ref(key, slot, a.word.load(Ordering::Relaxed) as u16), a.parent()))
    }

    /// The table ends: no anchor is left. Was one missing?
    pub(super) fn drop_anchors(&self) -> bool {
        self.anchors.live().for_each(|(_, a)| a.free());
        self.anchors.short.swap(false, Ordering::Relaxed)
    }
}
