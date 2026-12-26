// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The last [`JOURNAL_ENTRIES`] durable [`ProvenanceRecord`]s, kept whole, with the timebase ticks of their stamp: TAI is added when one is read.
//! Linked only with the durable sink (`DECISION_REFUSALS_DURABLE`). The sink writes a 20-byte receipt and drops the record.
//! Lock-free, newest over oldest. A writer stores sequence 0, writes the words, and publishes the id with Release.
//! A reader takes the slot only when the sequence matches before and after the words.
//! Indexed by [`NEXT`], not by id. Durable ids are sparse and the two counters can disagree, so [`get`] and [`for_each`] do not assume id order.
use crate::{ProvenanceRecord, JOURNAL_ENTRIES, PROVENANCE_WORDS};
use crate::AtomicU64;
use core::sync::atomic::{fence, Ordering};

struct Slot {
    seq: AtomicU64,
    w:   [AtomicU64; PROVENANCE_WORDS],
}
#[allow(clippy::declare_interior_mutable_const, reason = "the constant is only an array initializer: every use makes a fresh value")]
const SLOT: Slot = Slot { seq: AtomicU64::new(0), w: [const { AtomicU64::new(0) }; PROVENANCE_WORDS] };
static JOURNAL: [Slot; JOURNAL_ENTRIES] = [SLOT; JOURNAL_ENTRIES];
static NEXT: AtomicU64 = AtomicU64::new(0);

/// `seq` is the id and is never 0. `ts` is the stamp in timebase ticks.
pub(crate) fn store(mut p: ProvenanceRecord, ts: u64) {
    p.clock_ns = ts;
    let s = &JOURNAL[(NEXT.fetch_add(1, Ordering::Relaxed) % JOURNAL_ENTRIES as u64) as usize];
    s.seq.store(0, Ordering::Relaxed);
    fence(Ordering::Release);
    for (d, v) in s.w.iter().zip(p.to_words()) {
        d.store(v, Ordering::Relaxed);
    }
    s.seq.store(p.seq, Ordering::Release);
}

fn read(s: &Slot, id: u64) -> Option<ProvenanceRecord> {
    if id == 0 || s.seq.load(Ordering::Acquire) != id {
        return None;
    }
    let mut w = [0u64; PROVENANCE_WORDS];
    for (v, d) in w.iter_mut().zip(&s.w) {
        *v = d.load(Ordering::Relaxed);
    }
    fence(Ordering::Acquire);
    if s.seq.load(Ordering::Relaxed) != id {
        return None;
    }
    let mut p = ProvenanceRecord::from_words(&w);
    p.set_clock(crate::ticks_to_tai_ns(p.clock_ns));
    Some(p)
}

pub(crate) fn get(id: u64) -> Option<ProvenanceRecord> {
    if id == 0 {
        return None;
    }
    JOURNAL.iter().find(|s| s.seq.load(Ordering::Relaxed) == id).and_then(|s| read(s, id))
}

/// Oldest place first.
pub(crate) fn for_each(mut f: impl FnMut(&ProvenanceRecord)) {
    let next = NEXT.load(Ordering::Relaxed);
    for k in next.saturating_sub(JOURNAL_ENTRIES as u64)..next {
        let s = &JOURNAL[(k % JOURNAL_ENTRIES as u64) as usize];
        if let Some(p) = read(s, s.seq.load(Ordering::Relaxed)) {
            f(&p);
        }
    }
}
