// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a ring's owner had read when it published an entry that another task runs later.
//! Publishing is a store of ring 3's that the kernel does not see. So the owner, when it goes on to other work, leaves
//! here the data labels it sheds, and they hold for every entry published until a pass has run the queue empty.
//!
//! The way back, for an owner that keeps its requests apart: the labels of what the ring received stay here, and in the
//! owner's scope, until the owner has read past the last of it.

use super::*;
use crate::endpoint::label;
use azos_abi::ipc_msg::LABEL_KNOWN;

/// The owner's task slot plus one, 0 for none.
static OWNER_SLOT: [AtomicU32; MAX_IO_RINGS] = [const { AtomicU32::new(0) }; MAX_IO_RINGS];
/// Rings of the task in each slot.
static RINGS: [AtomicU32; azos_sched::task::MAX_TASKS] = [const { AtomicU32::new(0) }; azos_sched::task::MAX_TASKS];
/// Shed since the last pass began.
static LEFT: [AtomicU32; MAX_IO_RINGS] = [const { AtomicU32::new(0) }; MAX_IO_RINGS];
/// Shed before the tail the pass read. Written by the pass that holds the ring's claim.
static TAKEN: [AtomicU32; MAX_IO_RINGS] = [const { AtomicU32::new(0) }; MAX_IO_RINGS];

/// The labels ring `i` received and its owner has not read, and in the upper half the completion queue position just past
/// the last of them.
static HELD: [AtomicU64; MAX_IO_RINGS] = [const { AtomicU64::new(0) }; MAX_IO_RINGS];
/// In a `HELD` word: bytes are going into their window, and their completion has no position yet.
const COMING: u64 = 1 << 31;
/// In a `HELD` word: the owner closed the ring, or ended. What a pass still receives is not held here.
const CLOSED: u64 = 1 << 30;
const LABELS: u64 = LABEL_KNOWN as u64;
const _: () = assert!(LABELS & (COMING | CLOSED) == 0);

/// Ring `i` is made for the task in `slot`, or ends (`None`). Under the ring table's lock.
pub(super) fn set_owner_slot(i: usize, slot: Option<usize>) {
    LEFT[i].store(0, Ordering::SeqCst);
    TAKEN[i].store(0, Ordering::SeqCst);
    HELD[i].store(0, Ordering::Release);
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
                TAKEN[i].fetch_or(label::of_thread(t), Ordering::SeqCst);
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
/// The scope is read first: one already changed has left its labels here, that of an owner that ended too. So its entries never need
/// the answer for a task nobody knows, every label, which whoever reads what they send would keep. Asked once the entry's bytes are copied.
pub(super) fn entry_label(i: usize, owner_tid: u32) -> u32 {
    if !label::ENABLED {
        return 0;
    }
    // The bytes are loaded before the label is.
    core::sync::atomic::fence(Ordering::Acquire);
    let now = label::of_thread(owner_tid);
    // An owner is read as gone with relaxed loads, as in [`take_threads`].
    core::sync::atomic::fence(Ordering::Acquire);
    now | LEFT[i].load(Ordering::SeqCst) | TAKEN[i].load(Ordering::SeqCst)
}

/// Ring `i` received bytes labelled `labels`, which are not in their window yet. Here first and then in the owner's
/// scope: whichever of the owner's boundaries misses one meets the other. Any thread of the program may read the window, so all hold
/// them; reading past the completion takes them out of the owner's scope alone.
pub(super) fn arrived(i: usize, owner_tid: u32, labels: u32) {
    let labels = labels & LABEL_KNOWN;
    if labels == 0 || !label::apart(owner_tid) {
        return label::read(owner_tid, labels);
    }
    label::share(owner_tid, labels);
    let open = |w: u64| (w & CLOSED == 0).then_some(w | COMING | labels as u64);
    match HELD[i].fetch_update(Ordering::AcqRel, Ordering::Acquire, open) {
        Ok(_) => label::receive(owner_tid, labels),
        Err(_) => label::keep(owner_tid, labels),
    }
    // The marks before the bytes, which the caller stores next.
    core::sync::atomic::fence(Ordering::Release);
}

/// The receive that [`arrived`] is about to complete just before position `end` of ring `i`'s completion queue.
#[inline(always)]
pub(super) fn placed(i: usize, end: u32) {
    if HELD[i].load(Ordering::Relaxed) & COMING != 0 {
        let at = |w: u64| Some((end as u64) << 32 | (w & (CLOSED | LABELS)));
        let _ = HELD[i].fetch_update(Ordering::AcqRel, Ordering::Relaxed, at);
    }
}

/// Has the owner of ring `st` read past the last of `held`? `cq_head` is a word of ring 3's. It counts only where a
/// reader's can be: at that completion's end or past it, with no more behind it than the queue holds. Anything else reads
/// as unread. One moved early lets go of no more than reading and then keeping the bytes would, which is what
/// `requests_apart` promises the program does not do. Under the ring table's lock.
fn is_read(st: &IoRingState, held: u64) -> bool {
    let (_, unread, head) = published(st);
    let past = head.wrapping_sub((held >> 32) as u32) as i32;
    held & COMING == 0 && past >= 0 && unread <= geometry_of(st.ring_id as usize).cq_entries
}

/// The task in `slot`, which runs this, is between requests: each ring of its lets go of the labels it has read past.
#[cold]
pub(crate) fn let_go(slot: usize) {
    for (i, (owner, held)) in OWNER_SLOT.iter().zip(HELD.iter()).enumerate() {
        let w = held.load(Ordering::Acquire);
        if w & LABELS == 0 || owner.load(Ordering::SeqCst) != slot as u32 + 1 {
            continue;
        }
        let rings = IO_RINGS.lock_irqsave();
        if rings[i].active && is_read(&rings[i], w) {
            // A receive since the look keeps them.
            let _ = held.compare_exchange(w, 0, Ordering::AcqRel, Ordering::Relaxed);
        }
    }
}

/// The labels the rings of the task in `slot` hold. Takes no lock: a caller's CPU asks under the endpoint's.
#[cold]
pub(crate) fn unread(slot: usize) -> u32 {
    let mine = |(owner, _): &(&AtomicU32, &AtomicU64)| owner.load(Ordering::SeqCst) == slot as u32 + 1;
    OWNER_SLOT.iter().zip(HELD.iter()).filter(mine).fold(0, |l, (_, held)| l | (held.load(Ordering::Acquire) & LABELS) as u32)
}

/// The owner closes ring `st`: nothing will say when it is done with what it has not read, so it keeps those labels.
/// Under the ring table's lock.
pub(super) fn close(st: &IoRingState) {
    let held = HELD[st.ring_id as usize].fetch_or(CLOSED, Ordering::AcqRel);
    if held & LABELS != 0 && !is_read(st, held) {
        label::keep(st.owner_task as u32, (held & LABELS) as u32);
    }
}

/// The owner of ring `i` ended. A pass may still run on it, and the owner's slot be another task's by then.
pub(super) fn owner_ended(i: usize) {
    HELD[i].store(CLOSED, Ordering::Release);
}
