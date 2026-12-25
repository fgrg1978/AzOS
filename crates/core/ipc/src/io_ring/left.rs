// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a ring's owner had read when it published an entry that another task runs later.
//! Publishing is a store of ring 3's that the kernel does not see. So the owner, when it goes on to other work, leaves
//! here the data labels it sheds, and they hold for every entry published until a pass has run the queue empty.

use super::*;
use crate::endpoint::label;

/// The owner's task slot plus one, 0 for none.
static OWNER_SLOT: [AtomicU32; MAX_IO_RINGS] = [const { AtomicU32::new(0) }; MAX_IO_RINGS];
/// Rings of the task in each slot.
static RINGS: [AtomicU32; azos_sched::task::MAX_TASKS] = [const { AtomicU32::new(0) }; azos_sched::task::MAX_TASKS];
/// Shed since the last pass began.
static LEFT: [AtomicU32; MAX_IO_RINGS] = [const { AtomicU32::new(0) }; MAX_IO_RINGS];
/// Shed before the tail the pass read. Written by the pass that holds the ring's claim.
static TAKEN: [AtomicU32; MAX_IO_RINGS] = [const { AtomicU32::new(0) }; MAX_IO_RINGS];

/// Ring `i` is made for the task in `slot`, or ends (`None`). Under the ring table's lock.
pub(super) fn set_owner_slot(i: usize, slot: Option<usize>) {
    LEFT[i].store(0, Ordering::SeqCst);
    TAKEN[i].store(0, Ordering::SeqCst);
    let had = OWNER_SLOT[i].swap(slot.map_or(0, |s| s as u32 + 1), Ordering::SeqCst);
    if had != 0 {
        RINGS[had as usize - 1].fetch_sub(1, Ordering::SeqCst);
    }
    if let Some(s) = slot {
        RINGS[s].fetch_add(1, Ordering::SeqCst);
    }
}

/// The task in `slot` sheds `labels`. Before its scope changes. The rings are its process's, which any of its threads
/// publishes on.
#[cold]
pub(crate) fn shed(slot: usize, labels: u32) {
    let slot = match azos_sched::group::lead_of_idx(slot) {
        0 => slot,
        lead => match azos_sched::idx_for_tid(lead) {
            Some(s) => s,
            None => return,
        },
    };
    if RINGS[slot].load(Ordering::Relaxed) == 0 {
        return;
    }
    for (owner, left) in OWNER_SLOT.iter().zip(LEFT.iter()) {
        if owner.load(Ordering::SeqCst) == slot as u32 + 1 {
            left.fetch_or(labels, Ordering::SeqCst);
        }
    }
}

/// A pass begins on ring `i`. Before it reads the tail: what is shed later is about entries it may not see.
#[inline(always)]
pub(super) fn take(i: usize) {
    if LEFT[i].load(Ordering::SeqCst) != 0 {
        TAKEN[i].fetch_or(LEFT[i].swap(0, Ordering::SeqCst), Ordering::SeqCst);
    }
}

/// The pass read ring `i`'s tail. Any thread of the owner's process may have published what it saw, so what each works on
/// now holds for the entries too: one that went on to other work since has left its labels in [`shed`].
#[inline(always)]
pub(super) fn take_threads(i: usize, owner_tid: u32) {
    if label::ENABLED {
        azos_sched::group::any_member(owner_tid, |t| {
            if t != owner_tid {
                TAKEN[i].fetch_or(label::outgoing(t, 0), Ordering::SeqCst);
            }
            false
        });
        // A thread is read as gone with relaxed loads: what it left in `LEFT` before it went is to be read after them.
        core::sync::atomic::fence(Ordering::Acquire);
    }
}

/// The pass ran every entry up to the tail it read.
#[inline(always)]
pub(super) fn settle_labels(i: usize) {
    if TAKEN[i].load(Ordering::Relaxed) != 0 {
        TAKEN[i].store(0, Ordering::SeqCst);
    }
}

/// Label of the data an entry of ring `i` works on: the owner's now, and what it shed since it may have published the entry.
/// The scope is read first: one already changed has left its labels here.
pub(super) fn entry_label(i: usize, owner_tid: u32) -> u32 {
    if !label::ENABLED {
        return 0;
    }
    let now = label::outgoing(owner_tid, 0);
    now | LEFT[i].load(Ordering::SeqCst) | TAKEN[i].load(Ordering::SeqCst)
}
