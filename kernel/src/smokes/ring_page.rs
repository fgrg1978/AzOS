// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the owner of a ring does with its page: entries go in, completions come out. `ioring_k1::own_ring` makes one.

use azos_ipc::io_ring::{CqEntry, IoRing, SqEntry, RING_CQ_SIZE, RING_DATA_BUF_SIZE, RING_SQ_SIZE};
use azos_rings::region::{SharedMap, SharedWords};
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const BYTES: usize = size_of::<IoRing>();
const SQE_WORDS: usize = size_of::<SqEntry>() / 8;
const CQE_WORDS: usize = size_of::<CqEntry>() / 8;

/// The page of a ring of the default size, seen by its only submitter.
pub struct RingPage<'m> {
    /// Every word of the page, by its offset in `IoRing`.
    pub words: SharedWords<'m, BYTES>,
    /// The data buffer: `data[n]` is at the entry's offset `8 * n`.
    pub data: &'m [AtomicU64],
    sq: &'m [AtomicU64],
    cq: &'m [AtomicU64],
}

impl<'m> RingPage<'m> {
    pub const BYTES: usize = BYTES;

    /// `None` when `map` is shorter than a ring page.
    pub fn over(map: SharedMap<'m>) -> Option<Self> {
        Some(Self {
            words: map.words()?,
            data: map.cells(offset_of!(IoRing, data_buf), RING_DATA_BUF_SIZE / 8)?,
            sq: map.cells(offset_of!(IoRing, sq_entries), RING_SQ_SIZE * SQE_WORDS)?,
            cq: map.cells(offset_of!(IoRing, cq_entries), RING_CQ_SIZE * CQE_WORDS)?,
        })
    }

    /// The caller leaves room: no more than `RING_SQ_SIZE` entries wait for a pass.
    pub fn publish(&self, e: SqEntry) {
        let tail = self.words.word::<AtomicU32, { offset_of!(IoRing, sq_tail) }>();
        let n = tail.load(Ordering::Relaxed);
        let entry: [u64; SQE_WORDS] = [
            e.opcode as u64 | (e.flags as u64) << 16 | (e.param0 as u64) << 32,
            e.param1 as u64 | (e.param2 as u64) << 32,
            e.addr as u64 | (e.reg as u64) << 16 | (e.param3 as u64) << 32,
            e.user_data,
        ];
        for (w, v) in self.sq[n as usize % RING_SQ_SIZE * SQE_WORDS..].iter().zip(entry) {
            w.store(v, Ordering::Relaxed);
        }
        tail.store(n.wrapping_add(1), Ordering::Release);
    }

    /// Completions posted since the ring was made.
    pub fn completed(&self) -> u32 {
        self.words.word::<AtomicU32, { offset_of!(IoRing, cq_tail) }>().load(Ordering::Acquire)
    }

    /// Completion `i`, counted from the first. `None` before it is posted, and once a later one took its place.
    pub fn completion(&self, i: u32) -> Option<CqEntry> {
        let back = self.completed().wrapping_sub(i);
        if !(1..=RING_CQ_SIZE as u32).contains(&back) {
            return None;
        }
        let at = i as usize % RING_CQ_SIZE * CQE_WORDS;
        let word = self.cq[at + 1].load(Ordering::Relaxed);
        Some(CqEntry { user_data: self.cq[at].load(Ordering::Relaxed), result: word as i32, flags: (word >> 32) as u32 })
    }
}
