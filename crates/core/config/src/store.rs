// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The table behind `cfg_*`: two sequence-counted banks and the copies it hands out.
//!
//! A write builds the next table in the bank no reader is sent to and publishes it with one
//! store of `active`; a read takes the published bank and keeps its result only if that bank's
//! counter did not move. A writer preempted half way through therefore holds up no reader: its
//! bank is not the published one. The cells are relaxed atomics, so there is no unsafe code and
//! no data race to argue about.

use core::ops::Deref;
use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering};

use crate::{MAX_ENTRIES, MAX_KEY, MAX_VAL};

/// Tries a read gets before it reports `None`. A bank is rewritten only by the second write after
/// the one that published it, so each retry means another whole write ran during a read of a few
/// hundred bytes.
const READ_ATTEMPTS: u32 = 8;

static READ_GAVE_UP: AtomicU32 = AtomicU32::new(0);

/// Reads that found no stable bank and answered as if the key were absent. It stays 0 unless
/// writes arrive faster than reads; boot and the `config` tool may report a non-zero count.
pub fn cfg_read_gave_up_count() -> u32 {
    READ_GAVE_UP.load(Ordering::Relaxed)
}

/// A table row as read: its bytes may be torn until the read that produced it validates, so every
/// accessor clamps.
#[derive(Copy, Clone)]
pub(crate) struct Entry {
    key:     [u8; MAX_KEY],
    val:     [u8; MAX_VAL],
    key_len: u8,
    val_len: u8,
}

impl Entry {
    pub(crate) fn key(&self) -> &[u8] {
        &self.key[..(self.key_len as usize).min(MAX_KEY)]
    }

    pub(crate) fn value(&self) -> &[u8] {
        &self.val[..(self.val_len as usize).min(MAX_VAL)]
    }
}

struct Slot {
    key:     [AtomicU8; MAX_KEY],
    val:     [AtomicU8; MAX_VAL],
    key_len: AtomicU8,
    val_len: AtomicU8,
    used:    AtomicBool,
}

impl Slot {
    const fn new() -> Self {
        Slot {
            key:     [const { AtomicU8::new(0) }; MAX_KEY],
            val:     [const { AtomicU8::new(0) }; MAX_VAL],
            key_len: AtomicU8::new(0),
            val_len: AtomicU8::new(0),
            used:    AtomicBool::new(false),
        }
    }

    fn holds(&self, key: &[u8]) -> bool {
        key.len() <= MAX_KEY
            && self.used.load(Ordering::Relaxed)
            && self.key_len.load(Ordering::Relaxed) as usize == key.len()
            && key.iter().zip(&self.key).all(|(b, a)| *b == a.load(Ordering::Relaxed))
    }

    fn load(&self) -> Option<Entry> {
        if !self.used.load(Ordering::Relaxed) {
            return None;
        }
        let mut e = Entry { key: [0; MAX_KEY], val: [0; MAX_VAL], key_len: 0, val_len: 0 };
        for (d, a) in e.key.iter_mut().zip(&self.key) {
            *d = a.load(Ordering::Relaxed);
        }
        for (d, a) in e.val.iter_mut().zip(&self.val) {
            *d = a.load(Ordering::Relaxed);
        }
        e.key_len = self.key_len.load(Ordering::Relaxed);
        e.val_len = self.val_len.load(Ordering::Relaxed);
        Some(e)
    }

    fn set(&self, key: &[u8], val: &[u8]) {
        for (i, a) in self.key.iter().enumerate() {
            a.store(key.get(i).copied().unwrap_or(0), Ordering::Relaxed);
        }
        for (i, a) in self.val.iter().enumerate() {
            a.store(val.get(i).copied().unwrap_or(0), Ordering::Relaxed);
        }
        self.key_len.store(key.len() as u8, Ordering::Relaxed);
        self.val_len.store(val.len() as u8, Ordering::Relaxed);
        self.used.store(true, Ordering::Relaxed);
    }

    fn copy_from(&self, from: &Slot) {
        for (a, b) in self.key.iter().zip(&from.key) {
            a.store(b.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        for (a, b) in self.val.iter().zip(&from.val) {
            a.store(b.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        self.key_len.store(from.key_len.load(Ordering::Relaxed), Ordering::Relaxed);
        self.val_len.store(from.val_len.load(Ordering::Relaxed), Ordering::Relaxed);
        self.used.store(from.used.load(Ordering::Relaxed), Ordering::Relaxed);
    }
}

struct Bank {
    /// Odd while a write builds this bank, even otherwise; +2 per write.
    seq:   AtomicU32,
    count: AtomicUsize,
    slots: [Slot; MAX_ENTRIES],
}

impl Bank {
    const fn new() -> Self {
        Bank { seq: AtomicU32::new(0), count: AtomicUsize::new(0), slots: [const { Slot::new() }; MAX_ENTRIES] }
    }

    fn live(&self) -> usize {
        self.count.load(Ordering::Relaxed).min(MAX_ENTRIES)
    }
}

struct Store {
    /// Serialises writers only; a reader never touches it.
    writing: AtomicBool,
    /// Index into `banks` of the published table.
    active:  AtomicUsize,
    banks:   [Bank; 2],
}

static STORE: Store =
    Store { writing: AtomicBool::new(false), active: AtomicUsize::new(0), banks: [Bank::new(), Bank::new()] };

/// What a write sees: the table it is building.
pub(crate) struct Table<'a>(&'a Bank);

impl Table<'_> {
    pub(crate) fn reset(&mut self) {
        self.0.count.store(0, Ordering::Relaxed);
    }

    /// Update `key`, or add it while there is room; `false` when it cannot.
    pub(crate) fn put(&mut self, key: &[u8], val: &[u8]) -> bool {
        if key.len() > MAX_KEY || val.len() > MAX_VAL {
            return false;
        }
        let n = self.0.live();
        let i = match self.0.slots[..n].iter().position(|s| s.holds(key)) {
            Some(i) => i,
            None if n < MAX_ENTRIES => {
                self.0.count.store(n + 1, Ordering::Relaxed);
                n
            }
            None => return false,
        };
        self.0.slots[i].set(key, val);
        true
    }
}

/// Apply `f` to the next table and publish it: readers see the old table or the new, never a mix.
/// Writers wait for each other, and only for each other.
pub(crate) fn write<R>(f: impl FnOnce(&mut Table) -> R) -> R {
    while STORE.writing.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    let cur = STORE.active.load(Ordering::Relaxed);
    let (from, to) = (&STORE.banks[cur], &STORE.banks[1 - cur]);
    let s = to.seq.load(Ordering::Relaxed);
    to.seq.store(s.wrapping_add(1), Ordering::Relaxed);
    fence(Ordering::Release);
    let n = from.live();
    to.count.store(n, Ordering::Relaxed);
    for (d, o) in to.slots[..n].iter().zip(&from.slots[..n]) {
        d.copy_from(o);
    }
    let r = f(&mut Table(to));
    to.seq.store(s.wrapping_add(2), Ordering::Release);
    STORE.active.store(1 - cur, Ordering::Release);
    STORE.writing.store(false, Ordering::Release);
    r
}

/// What a read sees: the published table.
pub(crate) struct View<'a>(&'a Bank);

impl View<'_> {
    pub(crate) fn count(&self) -> usize {
        self.0.live()
    }

    pub(crate) fn entry(&self, i: usize) -> Option<Entry> {
        if i >= self.0.live() {
            return None;
        }
        self.0.slots[i].load()
    }

    pub(crate) fn find(&self, key: &[u8]) -> Option<Entry> {
        self.0.slots[..self.0.live()].iter().find(|s| s.holds(key)).and_then(Slot::load)
    }
}

/// `f` on the published table, run again if a write reused the bank meanwhile, so `f` must have no
/// effect outside its result. `None` after [`READ_ATTEMPTS`] tries, counted in
/// [`cfg_read_gave_up_count`].
pub(crate) fn read<R>(mut f: impl FnMut(&View) -> R) -> Option<R> {
    for _ in 0..READ_ATTEMPTS {
        let bank = &STORE.banks[STORE.active.load(Ordering::Acquire)];
        let s = bank.seq.load(Ordering::Acquire);
        if s & 1 == 1 {
            continue;
        }
        let r = f(&View(bank));
        fence(Ordering::Acquire);
        if bank.seq.load(Ordering::Relaxed) == s {
            return Some(r);
        }
    }
    READ_GAVE_UP.fetch_add(1, Ordering::Relaxed);
    None
}

/// A key or a value copied out of the table: a later [`cfg_set`], [`cfg_load`]
/// or [`cfg_defaults`] cannot change it.
#[derive(Copy, Clone, Debug)]
pub struct CfgBytes<const N: usize> {
    buf: [u8; N],
    len: u8,
}

impl<const N: usize> CfgBytes<N> {
    pub(crate) fn copy(s: &[u8]) -> Self {
        let n = s.len().min(N);
        let mut buf = [0u8; N];
        buf[..n].copy_from_slice(&s[..n]);
        Self { buf, len: n as u8 }
    }
}

impl<const N: usize> Deref for CfgBytes<N> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }
}

/// A key copied out of the table.
pub type CfgKey = CfgBytes<MAX_KEY>;
/// A value copied out of the table.
pub type CfgVal = CfgBytes<MAX_VAL>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_mid_write_sees_old() {
        write(|t| {
            t.reset();
            t.put(b"k", b"old");
        });
        write(|t| {
            t.put(b"k", b"half");
            let seen = read(|v| v.find(b"k").map(|e| CfgVal::copy(e.value())));
            assert_eq!(&*seen.unwrap().unwrap(), b"old");
        });
        let after = read(|v| v.find(b"k").map(|e| CfgVal::copy(e.value())));
        assert_eq!(&*after.unwrap().unwrap(), b"half");
    }
}
