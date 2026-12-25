// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A record sector kept twice. A write goes to the copy that is not current and becomes current once it reads back whole, so a power
//! cut leaves the state before it or the state after it, never neither.
//!
//! The last bytes of a copy are the pair's; the rest is its owner's (the device record, the counter floor with the accounts):
//!
//! ```text
//!  500   4   generation, u32 little-endian, from 1
//!  504   8   first 8 bytes of SHA-256(bytes 0..504)
//! ```
//!
//! The tag catches a cut or a decayed sector, not somebody who can write the medium.

use core::sync::atomic::{AtomicBool, Ordering};

use azos_crypto::ct::secure_zero;
use azos_crypto::sha256::sha256;

/// One writer at a time over the pairs it covers: a change reads the current copy and writes the other, so a second writer
/// between the two would be lost. Held across the medium's I/O, so it is no lock: a writer that finds it taken says busy or
/// sleeps and asks again.
pub struct Claim(AtomicBool);

/// The claim, given back when dropped.
pub struct Claimed<'a>(&'a Claim);

impl Claim {
    /// Nobody holds it.
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// The claim if nobody holds it.
    pub fn try_take(&self) -> Option<Claimed<'_>> {
        self.0.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).ok().map(|_| Claimed(self))
    }

    /// The claim, calling `wait` (a sleep) each time it is held.
    pub fn take(&self, mut wait: impl FnMut()) -> Claimed<'_> {
        loop {
            if let Some(c) = self.try_take() {
                return c;
            }
            wait();
        }
    }
}

impl Default for Claim {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Claimed<'_> {
    fn drop(&mut self) {
        self.0 .0.store(false, Ordering::Release);
    }
}

/// Bytes of a copy its owner may use.
pub const CONTENT: usize = 500;
const TAG_AT: usize = CONTENT + 4;
const SECTOR: usize = 512;
const _: () = assert!(crate::accounts::RECORD_END <= CONTENT);

/// What a flush came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flush {
    /// On the medium.
    Durable,
    /// Written; the device cannot confirm it.
    Unconfirmed,
    /// Not written, or not known to be.
    Failed,
}

/// The two copies on the medium, by index 0 and 1.
pub trait Medium {
    /// Read copy `copy`. False when it cannot be read.
    fn read(&self, copy: usize, out: &mut [u8; SECTOR]) -> bool;
    /// Write copy `copy`.
    fn write(&self, copy: usize, data: &[u8; SECTOR]) -> bool;
    /// Make what was written durable.
    fn flush(&self) -> Flush;
}

/// Why a pair has no current copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// No copy read whole and one could not be read.
    Unreadable,
    /// Something was written and no copy is whole.
    Damaged,
    /// Two whole copies of one generation hold different things. Neither is chosen.
    Conflict,
}

/// The newest whole copy, or zeros for a pair never written. Wiped when dropped: it may hold secrets.
pub struct Current {
    /// The sector, its last bytes the pair's own.
    pub sector: [u8; SECTOR],
    generation: u32,
    copy: Option<usize>,
    /// The other copy read too, so nothing newer can be hidden in it.
    sure: bool,
}

impl Current {
    /// Both copies were read: a write to the other copy hides nothing newer.
    pub fn sure(&self) -> bool {
        self.sure
    }
}

impl Drop for Current {
    fn drop(&mut self) {
        secure_zero(&mut self.sector);
    }
}

enum Found {
    Unread,
    Blank,
    Broken,
    Whole(u32),
}

fn tag(sector: &[u8; SECTOR]) -> [u8; 8] {
    let d = sha256(&sector[..TAG_AT]);
    [d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]
}

/// Put generation `generation` and the tag on a copy.
pub fn seal(sector: &mut [u8; SECTOR], generation: u32) {
    sector[CONTENT..TAG_AT].copy_from_slice(&generation.to_le_bytes());
    let t = tag(sector);
    sector[TAG_AT..].copy_from_slice(&t);
}

fn load(m: &impl Medium, copy: usize, out: &mut [u8; SECTOR]) -> Found {
    if !m.read(copy, out) {
        return Found::Unread;
    }
    if out.iter().all(|&b| b == 0) {
        return Found::Blank;
    }
    let generation = u32::from_le_bytes([out[CONTENT], out[CONTENT + 1], out[CONTENT + 2], out[CONTENT + 3]]);
    if generation == 0 || out[TAG_AT..] != tag(out) { Found::Broken } else { Found::Whole(generation) }
}

/// The current copy.
pub fn read(m: &impl Medium) -> Result<Current, Fault> {
    let mut cur = Current { sector: [0; SECTOR], generation: 0, copy: None, sure: true };
    let mut second = Current { sector: [0; SECTOR], generation: 0, copy: None, sure: true };
    let (a, b) = (load(m, 0, &mut cur.sector), load(m, 1, &mut second.sector));
    cur.sure = !matches!((&a, &b), (Found::Unread, _) | (_, Found::Unread));
    (cur.generation, cur.copy) = match (a, b) {
        (Found::Whole(x), Found::Whole(y)) if x == y && cur.sector != second.sector => return Err(Fault::Conflict),
        (Found::Whole(x), Found::Whole(y)) if y > x => (y, Some(1)),
        (Found::Whole(x), _) => (x, Some(0)),
        (_, Found::Whole(y)) => (y, Some(1)),
        (Found::Blank, Found::Blank) => (0, None),
        (Found::Unread, _) | (_, Found::Unread) => return Err(Fault::Unreadable),
        _ => return Err(Fault::Damaged),
    };
    if cur.copy == Some(1) {
        cur.sector.copy_from_slice(&second.sector);
    }
    Ok(cur)
}

/// Whether both copies are whole and hold the same content: nothing older is left in either.
pub fn agrees(m: &impl Medium) -> bool {
    let mut a = Current { sector: [0; SECTOR], generation: 0, copy: None, sure: true };
    let mut b = Current { sector: [0; SECTOR], generation: 0, copy: None, sure: true };
    let whole = matches!((load(m, 0, &mut a.sector), load(m, 1, &mut b.sector)), (Found::Whole(_), Found::Whole(_)));
    whole && a.sector[..CONTENT] == b.sector[..CONTENT]
}

/// Change the pair: `change` gets the current content, and the result goes to the other copy. Without a current copy, or with one that
/// could not be read (it may be the newer), nothing is written.
pub fn rewrite(m: &impl Medium, change: impl FnOnce(&mut [u8; SECTOR])) -> Flush {
    let mut cur = match read(m) {
        Ok(c) if c.sure => c,
        // **Canary** `floor-write-blind-canary`: the sector is rebuilt from zeros.
        _ if cfg!(feature = "floor-write-blind-canary") => Current { sector: [0; SECTOR], generation: 0, copy: None, sure: true },
        _ => return Flush::Failed,
    };
    let Some(generation) = cur.generation.checked_add(1) else { return Flush::Failed };
    // **Canary** `records-bank-inplace-canary`: over the current copy.
    let inplace = cfg!(feature = "records-bank-inplace-canary");
    let target = cur.copy.map_or(0, |c| if inplace { c } else { 1 - c });
    change(&mut cur.sector);
    seal(&mut cur.sector, generation);
    if !m.write(target, &cur.sector) {
        return Flush::Failed;
    }
    let flushed = m.flush();
    let mut back = Current { sector: [0; SECTOR], generation: 0, copy: None, sure: true };
    if flushed == Flush::Failed || !m.read(target, &mut back.sector) || back.sector != cur.sector {
        return Flush::Failed;
    }
    flushed
}

/// Finish a [`rewrite_both`] that was cut between its two writes: the current content over the older copy, so what the change
/// removed is in neither. Nothing is written when the copies agree or were never written.
pub fn finish(m: &impl Medium) -> Flush {
    if agrees(m) || read(m).is_ok_and(|c| c.copy.is_none()) {
        return Flush::Durable;
    }
    rewrite(m, |_| {})
}

/// [`rewrite`], and then the same content over the copy it replaced: what `change` removed is in neither.
pub fn rewrite_both(m: &impl Medium, change: impl FnOnce(&mut [u8; SECTOR])) -> Flush {
    let first = rewrite(m, change);
    // **Canary** `account-erase-one-bank-canary`: the replaced copy keeps what was removed.
    if first == Flush::Failed || cfg!(feature = "account-erase-one-bank-canary") {
        return first;
    }
    match rewrite(m, |_| {}) {
        Flush::Durable => first,
        other => other,
    }
}
