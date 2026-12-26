// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Receipts handed to ring 3, and the records they name. A refused task gets its Domain's own number. [`own`] keeps the last [`OWNED_ROWS`] pairs.
//! A slot's stamp must read the same before and after its words, or the slot is skipped.
use crate::AtomicU64;
use core::sync::atomic::{fence, Ordering};

/// Ids the table keeps: as many as the admin view keeps durable records.
pub const OWNED_ROWS: usize = crate::VIEW_ROWS / 2;
/// Bytes of one [`Owned`] as the admin region carries it.
pub const OWNED_SIZE: usize = 24;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Owned {
    pub seq: u64,
    pub tid: u32,
    pub domain: u32,
    /// The receipt: the Domain's count, from 1.
    pub id: u64,
}

impl Owned {
    pub fn to_bytes(&self) -> [u8; OWNED_SIZE] {
        let mut b = [0u8; OWNED_SIZE];
        b[..8].copy_from_slice(&self.seq.to_le_bytes());
        b[8..12].copy_from_slice(&self.tid.to_le_bytes());
        b[12..16].copy_from_slice(&self.domain.to_le_bytes());
        b[16..].copy_from_slice(&self.id.to_le_bytes());
        b
    }

    /// `None` for fewer than [`OWNED_SIZE`] bytes or an empty entry.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let b = b.get(..OWNED_SIZE)?;
        let u64_at = |o: usize| u64::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]]);
        let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let o = Owned { seq: u64_at(0), tid: u32_at(8), domain: u32_at(12), id: u64_at(16) };
        (o.seq != 0 && o.id != 0).then_some(o)
    }
}

struct Slot {
    stamp: AtomicU64,
    seq: AtomicU64,
    who: AtomicU64,
    id: AtomicU64,
}
#[allow(clippy::declare_interior_mutable_const, reason = "the constant is only an array initializer: every use makes a fresh value")]
const SLOT: Slot = Slot { stamp: AtomicU64::new(0), seq: AtomicU64::new(0), who: AtomicU64::new(0), id: AtomicU64::new(0) };
static TABLE: [Slot; OWNED_ROWS] = [SLOT; OWNED_ROWS];
static NEXT: AtomicU64 = AtomicU64::new(0);

azos_common::ro_hook! {
    /// The slot an id was kept in (the admin region writes it).
    static OWNED_VIEW: fn(usize);
}

pub fn set_owned_sink(f: fn(usize)) {
    OWNED_VIEW.set(f);
}

pub fn own(o: Owned) {
    if o.seq == 0 || o.id == 0 {
        return;
    }
    let k = NEXT.fetch_add(1, Ordering::Relaxed);
    let at = (k % OWNED_ROWS as u64) as usize;
    let s = &TABLE[at];
    s.stamp.store(0, Ordering::Relaxed);
    fence(Ordering::Release);
    s.seq.store(o.seq, Ordering::Relaxed);
    s.who.store(u64::from(o.tid) << 32 | u64::from(o.domain), Ordering::Relaxed);
    s.id.store(o.id, Ordering::Relaxed);
    s.stamp.store(k + 1, Ordering::Release);
    if let Some(f) = OWNED_VIEW.get() {
        f(at);
    }
}

pub fn owned_at(slot: usize) -> Option<Owned> {
    let s = TABLE.get(slot)?;
    let stamp = s.stamp.load(Ordering::Acquire);
    if stamp == 0 {
        return None;
    }
    let (seq, who, id) = (s.seq.load(Ordering::Relaxed), s.who.load(Ordering::Relaxed), s.id.load(Ordering::Relaxed));
    fence(Ordering::Acquire);
    if s.stamp.load(Ordering::Relaxed) != stamp {
        return None;
    }
    Some(Owned { seq, tid: (who >> 32) as u32, domain: who as u32, id })
}

/// The record receipt `id` of task `tid` names, while kept.
pub fn resolve(tid: u32, id: u64) -> Option<u64> {
    (0..OWNED_ROWS).filter_map(owned_at).find(|o| o.tid == tid && o.id == id).map(|o| o.seq)
}

/// What a record's subject names, for the export of its Domain's records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subject {
    /// A task id: its Domain is the task's.
    Task(u32),
    /// A Domain key.
    Domain(u32),
    /// Something of no Domain (a device, a CPU, a row): never exported.
    None,
}

/// The subject of a record of rule `rule` ([`crate::RuleInfo::subject`]).
pub fn subject_of(rule: u8, subject: u32) -> Subject {
    match crate::RULES.get(rule as usize).map(|r| r.subject) {
        Some("tid" | "task") => Subject::Task(subject),
        Some("domain") if !cfg!(feature = "canary-export-any-subject") => Subject::Domain(subject),
        _ if cfg!(feature = "canary-export-any-subject") => Subject::Domain(subject),
        _ => Subject::None,
    }
}

/// The Domain a record of rule `rule` about `subject` is of, `None` for a subject of no Domain. `task_domain` answers for a task: its own
/// Domain, never that of another that has its place by then.
pub fn domain_of(rule: u8, subject: u32, task_domain: impl FnOnce(u32) -> Option<u32>) -> Option<u32> {
    match subject_of(rule, subject) {
        Subject::Task(tid) => task_domain(tid),
        Subject::Domain(key) => Some(key),
        Subject::None => None,
    }
}
