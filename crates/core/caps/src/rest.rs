// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What acts and has no entry of its own in [`super::below`]: a Domain takes a share of the entries and no more, and what is past it is
//! counted in the Domain's record here. A record says what is above any of its items: the links that are there and the names of those
//! that went. So a revoke waits for the items of a Domain that had something below that grant, and for another's only when they share
//! the common one.
//!
//! The links of a table that found no mark have a record too, with where they hung. Whoever finds one of them gone is held by it: what
//! that record says is so for its items, and nothing the holder says is so for the others that record holds. With no place to say who
//! holds it, it copies what they say.
//!
//! There is a record for every table, and a free one serves for any. When none is, each place of a table keeps one for its items and one
//! for its lost links, which no other Domain shares while that one has something in it; only a Domain whose place still holds another's
//! goes to the first, which is everybody's. One that is full goes on in another while half of them are free and its Domain has no more
//! than its share. Without one, it names a Domain as a whole ([`whole`]) instead of its links.
//!
//! A name that found no place anywhere is kept by its Domain in [`Rests::above`], and the record it left keeps the place of that Domain:
//! only the records a Domain was crowded out of answer for it.

use core::ops::Range;
use core::sync::atomic::{AtomicU32, Ordering};

use azos_sched::domain;
use azos_sched::task::MAX_TASKS;

use crate::cap::WARRANT_DEPTH_MAX;

/// The common one, those any Domain takes, then two kept for each place.
const KEPT: usize = 1 + MAX_TASKS;
const RESTS: usize = KEPT + 2 * MAX_TASKS;
const COMMON: usize = 0;
const PLACES: usize = MAX_TASKS.div_ceil(64);
/// `of` of the common one: the key of no Domain.
const EVERYBODY: u32 = u32::MAX;
/// Links above the items of a record that are there.
pub(super) const UPS: usize = 4;
/// Names of links that went.
const NAMES: usize = if WARRANT_DEPTH_MAX < 8 { 8 } else { WARRANT_DEPTH_MAX };
/// Records of lost links that hold one.
const UNDER: usize = 4;
/// The part of the room one Domain can always take, and of the entries and the records no more.
pub(super) const SHARE: usize = 8;
const _: () = assert!(RESTS < u16::MAX as usize - 2);

/// The number of record `at`, which fits: there are [`RESTS`] of them.
fn record_no(at: usize) -> u16 {
    debug_assert!(at <= RESTS);
    at as u16
}

/// Records in use. Counted before the entry an item leaves is, so whoever reads the entries first misses none.
pub(super) static RESTED: AtomicU32 = AtomicU32::new(0);
/// One past the last in use: nobody looks further, however many there are. Written under the lock.
static TOP: AtomicU32 = AtomicU32::new(0);

/// The records to look at.
pub(super) fn rests() -> Range<usize> {
    0..TOP.load(Ordering::SeqCst) as usize
}

/// All links of the Domain `link` is of. No slot has generation 0.
pub(super) const fn whole(link: u64) -> u64 {
    link & !0xffff_ffff | 0xffff_0000
}

#[derive(Clone, Copy)]
pub(super) struct Rest {
    /// The Domain whose items it counts, or whose links hung as it says; [`domain::NONE`] free.
    of: u32,
    links: bool,
    /// The places of the Domains whose names it put in [`Rests::above`].
    crowd: [u64; PLACES],
    /// It holds something nothing is known of: every revoke waits.
    adrift: bool,
    /// The next of those that belong together, in a ring: what is said in one is so for the items of each.
    pub next: u16,
    /// Items that act.
    n: u32,
    /// For links: the number of the last mark that found no place, 0 when a sweep has covered it.
    pub lost: u64,
    pub up: [u64; UPS],
    pub past: [u64; NAMES],
    /// Records of lost links whose word is so for the items of this ring, by place + 1; 0 none.
    under: [u16; UNDER],
}

impl Rest {
    const FREE: Self =
        Rest { of: domain::NONE, links: false, crowd: [0; PLACES], adrift: false, next: 0, n: 0, lost: 0, up: [0; UPS], past: [0; NAMES], under: [0; UNDER] };

    pub fn used(&self) -> bool {
        self.of != domain::NONE
    }

    /// It has an item or a lost mark.
    fn live(&self) -> bool {
        self.n != 0 || self.lost != 0
    }

    /// The table whose links these were; `None`: of any.
    pub fn table(&self) -> Option<usize> {
        (self.of != EVERYBODY).then(|| domain::index(self.of))
    }

    /// Is there a name of the Domain `key`?
    pub fn of_domain(&self, key: u32) -> bool {
        self.past.iter().any(|&p| p != 0 && (p >> 32) as u32 == key)
    }

    fn crowded(&self) -> bool {
        self.crowd != [0; PLACES]
    }

    /// Was a name of the place of `name`'s Domain crowded out of it? Of a place past the table, whether any was.
    fn crowd_has(&self, name: u64) -> bool {
        let i = place_of(name);
        if i >= MAX_TASKS {
            return self.crowded();
        }
        self.crowd[i / 64] >> (i % 64) & 1 != 0
    }

    fn crowd_add(&mut self, name: u64) {
        let i = place_of(name);
        if i >= MAX_TASKS {
            self.crowd = [u64::MAX; PLACES];
            return;
        }
        self.crowd[i / 64] |= 1 << (i % 64);
    }
}

fn place_of(name: u64) -> usize {
    domain::index((name >> 32) as u32)
}

/// A set of Domains: by the place of the table, the key of the one there. `shared`: more than one had that place.
struct Domains {
    at: [u32; MAX_TASKS],
    shared: [u64; MAX_TASKS.div_ceil(64)],
}

impl Domains {
    const NOBODY: Self = Domains { at: [domain::NONE; MAX_TASKS], shared: [0; MAX_TASKS.div_ceil(64)] };

    fn add(&mut self, name: u64) {
        let key = (name >> 32) as u32;
        let i = domain::index(key);
        match self.at.get_mut(i) {
            Some(k) if *k == domain::NONE || *k == key => *k = key,
            Some(_) => self.shared[i / 64] |= 1 << (i % 64),
            None => {}
        }
    }

    fn has(&self, name: u64) -> bool {
        let key = (name >> 32) as u32;
        let i = domain::index(key);
        self.at.get(i).is_none_or(|&k| k == key || self.shared[i / 64] >> (i % 64) & 1 != 0)
    }
}

/// The Domain with the most of `links`, the first of those, and how many it has.
pub(super) fn most(links: &[u64]) -> Option<(u64, usize)> {
    let of = |key: u64| links.iter().filter(|&&l| l != 0 && l >> 32 == key).count();
    links.iter().rev().filter(|&&l| l != 0).map(|&l| (l >> 32, of(l >> 32))).max_by_key(|m| m.1)
}

/// Records looked at once each: those seen, and those still to look at. In the lock's data, not on a stack.
struct Walk {
    seen: [u64; RESTS.div_ceil(64)],
    todo: [u16; RESTS],
    top: usize,
}

impl Walk {
    const NONE: Self = Walk { seen: [0; RESTS.div_ceil(64)], todo: [0; RESTS], top: 0 };

    fn clear(&mut self) {
        self.seen.fill(0);
        self.top = 0;
    }

    fn has(&self, i: usize) -> bool {
        self.seen[i / 64] >> (i % 64) & 1 != 0
    }

    fn push(&mut self, i: usize) {
        if !self.has(i) {
            self.seen[i / 64] |= 1 << (i % 64);
            self.todo[self.top] = record_no(i);
            self.top += 1;
        }
    }

    fn pop(&mut self) -> Option<usize> {
        self.top = self.top.checked_sub(1)?;
        Some(usize::from(self.todo[self.top]))
    }

    /// Those whose word is so for the items of `r` as its own is: the next that belongs to it, and the records that hold it.
    fn push_above(&mut self, r: &Rest) {
        self.push(usize::from(r.next));
        r.under.iter().filter(|&&u| u != 0).for_each(|&u| self.push(usize::from(u) - 1));
    }

    /// See every record whose word is so for the items of those `from` picks. `true` as soon as `stop` is so of one.
    fn reach(&mut self, at: &[Rest; RESTS], from: impl Fn(&Rest) -> bool, stop: impl Fn(&Rest) -> bool) -> bool {
        self.clear();
        rests().filter(|&i| at[i].used() && from(&at[i])).for_each(|i| self.push(i));
        while let Some(i) = self.pop() {
            if stop(&at[i]) {
                return true;
            }
            self.push_above(&at[i]);
        }
        false
    }
}

pub(super) struct Rests {
    pub at: [Rest; RESTS],
    /// The Domains of the names that found no place anywhere, until no record with one is left.
    above: Domains,
    walk: Walk,
    /// The records whose word is being copied into another; `copying`: a copy is under way.
    copy: Walk,
    copying: bool,
}

impl Rests {
    pub const NONE: Self = Rests { at: [Rest::FREE; RESTS], above: Domains::NOBODY, walk: Walk::NONE, copy: Walk::NONE, copying: false };

    /// The records that belong to `r`, itself first.
    pub fn ring(&self, r: usize) -> impl Iterator<Item = usize> + '_ {
        core::iter::successors(Some(r), move |&i| Some(usize::from(self.at[i].next)).filter(|&next| next != r))
    }

    /// From now on `a` and `b` belong together.
    fn join(&mut self, a: usize, b: usize) {
        if self.ring(a).any(|i| i == b) {
            return;
        }
        let next = self.at[a].next;
        self.at[a].next = self.at[b].next;
        self.at[b].next = next;
    }

    fn take(&mut self, of: u32, links: bool) -> Option<usize> {
        let i = 1 + self.at[1..=room()].iter().position(|r| !r.used())?;
        self.claim(i, of, links);
        Some(i)
    }

    fn claim(&mut self, i: usize, of: u32, links: bool) {
        self.at[i] = Rest { of, links, next: record_no(i), ..Rest::FREE };
        RESTED.fetch_add(1, Ordering::SeqCst);
        TOP.fetch_max(i as u32 + 1, Ordering::SeqCst);
    }

    /// The record of the items of `key`, or of its `links` that found no mark. The caller puts something in it.
    pub fn of(&mut self, key: u32, links: bool) -> usize {
        let mine = |r: &Rest| r.of == key && r.links == links && if links { r.lost != 0 } else { r.n != 0 };
        let found = self.at[rests()].iter().position(mine);
        if let Some(i) = found.or_else(|| self.take(key, links)).or_else(|| self.kept(key, links)) {
            return i;
        }
        if !self.at[COMMON].used() {
            self.claim(COMMON, EVERYBODY, true);
        }
        COMMON
    }

    /// The record the place of `key`'s table keeps for its items or its `links`, unless another Domain had that place and has it yet.
    /// One of lost links that was covered may be held still: what it says goes on for those that hold it, of the same Domain.
    fn kept(&mut self, key: u32, links: bool) -> Option<usize> {
        let place = domain::index(key);
        if place >= MAX_TASKS {
            return None;
        }
        let i = KEPT + 2 * place + usize::from(links);
        if !self.at[i].used() {
            self.claim(i, key, links);
        }
        (self.at[i].of == key).then_some(i)
    }

    /// Where the links of the table of `key` hung that found no mark.
    pub fn lost(&self, key: u32) -> Option<usize> {
        let mine = |r: &Rest| r.of == key && r.links && r.lost != 0;
        self.at[rests()].iter().position(mine).or_else(|| (self.at[COMMON].lost != 0).then_some(COMMON))
    }

    /// One more record for what `r` says, while half of them are free and its Domain has fewer than its share. Without it the caller
    /// says more than it knows, never less.
    fn extend(&mut self, r: usize) -> Option<usize> {
        let of = self.at[r].of;
        let mine = self.at[rests()].iter().filter(|o| o.of == of).count();
        let taken = self.at[1..=room()].iter().filter(|o| o.used()).count();
        if taken * 2 >= room() || mine >= (room() / SHARE).max(1) {
            return None;
        }
        let more = self.take(self.at[r].of, self.at[r].links)?;
        self.join(r, more);
        Some(more)
    }

    /// Where there is a place for one more, as `fits` says, in `r` and those that belong to it. Never in a record that does not: what it
    /// says would be so for other items.
    fn place(&mut self, r: usize, fits: impl Fn(&Rest) -> bool) -> Option<usize> {
        let free = self.ring(r).find(|&i| fits(&self.at[i]));
        match free {
            Some(i) => Some(i),
            None => self.extend(r),
        }
    }

    /// The link `up`, not 0, is above the items of `r`. `false`: there is no place for it.
    pub fn put_up(&mut self, r: usize, up: u64) -> bool {
        if self.ring(r).any(|i| self.at[i].up.contains(&up)) {
            return true;
        }
        let Some(i) = self.place(r, |r| r.up.contains(&0)) else { return false };
        if let Some(free) = self.at[i].up.iter_mut().find(|u| **u == 0) {
            *free = up;
        }
        true
    }

    /// What the record of lost links `l` says, and what the records that hold it say, is so for the items of `r` from now on. `false`:
    /// there is no place to say so, and the caller copies it ([`Self::copied`]). Never one ring: `r`'s word is not so for `l`'s others.
    #[must_use]
    pub fn hold(&mut self, r: usize, l: usize) -> bool {
        let held = record_no(l) + 1;
        if self.ring(r).any(|i| i == l || self.at[i].under.contains(&held)) {
            return true;
        }
        let Some(i) = self.place(r, |r| r.under.contains(&0)) else { return false };
        if let Some(free) = self.at[i].under.iter_mut().find(|u| **u == 0) {
            *free = held;
        }
        true
    }

    /// `l` is to be copied. `false`: into a copy that is under way, which will come to it.
    pub fn copy_from(&mut self, l: usize) -> bool {
        let first = !core::mem::replace(&mut self.copying, true);
        if first {
            self.copy.clear();
        }
        self.copy.push(l);
        first
    }

    /// `r` says what the next record to copy does, but for its links, which are the caller's to hang. `None`: all were copied.
    pub fn copied(&mut self, r: usize) -> Option<[u64; UPS]> {
        let Some(l) = self.copy.pop() else {
            self.copying = false;
            return None;
        };
        let from = self.at[l];
        self.copy.push_above(&from);
        from.past.iter().filter(|&&p| p != 0).for_each(|&p| self.pass(r, p, true));
        self.at[r].crowd.iter_mut().zip(from.crowd).for_each(|(c, f)| *c |= f);
        self.at[r].adrift |= from.adrift;
        Some(from.up)
    }

    /// What `name` names is gone, and the items of `r` were below it. Of a link that was not revoked only the Domain counts.
    pub fn pass(&mut self, r: usize, name: u64, revoked: bool) {
        let says = |p: u64| p == name || p == whole(name) || !revoked && p != 0 && p >> 32 == name >> 32;
        if self.ring(r).any(|i| self.at[i].past.iter().any(|&p| says(p)) || self.at[i].crowd_has(name) && self.above.has(name)) {
            return;
        }
        if let Some(i) = self.place(r, |r| r.past.contains(&0)) {
            if let Some(free) = self.at[i].past.iter_mut().find(|p| **p == 0) {
                *free = name;
            }
            return;
        }
        let at = &mut self.at[r];
        match most(&at.past) {
            Some((key, 2..)) => {
                at.past.iter_mut().filter(|p| **p >> 32 == key).for_each(|p| *p = 0);
                let mut free = at.past.iter_mut().filter(|p| **p == 0);
                if let Some(p) = free.next() {
                    *p = whole(key << 32);
                }
                if let Some(p) = free.next().filter(|_| name >> 32 != key) {
                    *p = name;
                }
            }
            // The first that came: what is nearer to the items goes before what is above it.
            _ => {
                at.crowd_add(at.past[0]);
                self.above.add(at.past[0]);
                at.past.rotate_left(1);
                at.past[NAMES - 1] = name;
            }
        }
    }

    /// Whoever asked by the name `old` asks by `new`.
    pub fn rename(&mut self, old: u64, new: u64) {
        self.also(old, new);
        for r in rests() {
            let at = &mut self.at[r];
            if !at.used() {
                continue;
            }
            at.past.iter_mut().filter(|p| **p == old).for_each(|p| *p = new);
            if old >> 32 != new >> 32 && at.past.contains(&whole(old)) {
                self.pass(r, new, true);
            }
        }
    }

    /// Whoever waits by the Domain of `old` waits by that of `new` too.
    pub fn also(&mut self, old: u64, new: u64) {
        if !self.above.has(old) {
            return;
        }
        self.above.add(new);
        for at in self.at[rests()].iter_mut().filter(|at| at.crowd_has(old)) {
            at.crowd_add(new);
        }
    }

    /// Nothing is known of what is above the items of `r`.
    pub fn set_adrift(&mut self, r: usize) {
        self.at[r].adrift = true;
    }

    /// One more item in `r`.
    pub fn count(&mut self, r: usize) {
        self.at[r].n += 1;
    }

    /// One item of `r` is over.
    pub fn uncount(&mut self, r: usize) {
        self.at[r].n -= 1;
        self.tidy(r);
    }

    /// `r` may be left with neither an item nor a lost mark.
    fn tidy(&mut self, r: usize) {
        if !self.ring(r).any(|i| self.at[i].live()) {
            self.sweep();
        }
    }

    /// Forget every record whose word is so for no item and no lost mark. Those that only hold each other go together.
    pub fn sweep(&mut self) {
        self.walk.reach(&self.at, Rest::live, |_| false);
        let mut crowd = false;
        for i in rests() {
            if self.at[i].used() && !self.walk.has(i) {
                crowd |= self.at[i].crowded();
                self.at[i] = Rest::FREE;
                RESTED.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let used = self.at[rests()].iter().rposition(Rest::used).map_or(0, |last| last + 1);
        TOP.store(used as u32, Ordering::SeqCst);
        if crowd && !self.at[rests()].iter().any(Rest::crowded) {
            self.above.at.fill(domain::NONE);
            self.above.shared.fill(0);
        }
    }

    /// Does an item act that is below what `name` names? Only what is said of its own ring and of the records that hold it counts.
    pub fn act(&mut self, name: u64) -> bool {
        let above = &self.above;
        let says = |r: &Rest| r.adrift || r.past.iter().any(|&p| p == name || p == whole(name)) || r.crowd_has(name) && above.has(name);
        self.walk.reach(&self.at, |r| r.n != 0, says)
    }
}

/// Records any Domain takes, the common one and those kept for each place apart.
#[cfg(target_os = "none")]
fn room() -> usize {
    MAX_TASKS
}

#[cfg(not(target_os = "none"))]
static ROOM: AtomicU32 = AtomicU32::new(MAX_TASKS as u32);

#[cfg(not(target_os = "none"))]
fn room() -> usize {
    ROOM.load(Ordering::SeqCst) as usize
}

/// Host tests: [`RESTED`].
#[cfg(not(target_os = "none"))]
pub fn __rested_for_tests() -> u32 {
    RESTED.load(Ordering::SeqCst)
}

/// Host tests: so many records and the common one, `None` for what the kernel has.
#[cfg(not(target_os = "none"))]
pub fn __set_rests_for_tests(small: Option<u32>) {
    ROOM.store(small.unwrap_or(MAX_TASKS as u32), Ordering::SeqCst);
}
