// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What still acts after its capability went, and which grants it was below: an open file or a socket until it is closed, and a call
//! that had passed its check. A revoke answers 0 for a grant only when nothing listed here was below it.
//!
//! An entry knows the nearest link above it that is still there (`up`), and the links between that one and itself that are gone
//! (`past`). When the link `up` names goes too, it passes to `past` and `up` moves on, so a revoke higher up finds what one lower down
//! left ending. A link that was revoked is named as the slot its holder got instead, by which that holder asks again.
//!
//! The sweep frees a link before what hangs below it. A link with something below leaves a mark that says where it hung, made before its
//! slot goes and kept until the sweep has confirmed that no slot names it: whoever finds a link gone finds its mark, or its row.
//!
//! There is room for a number of entries and marks, of which a Domain takes a share. What is past it is counted by Domain
//! ([`super::rest`]): a program that fills the list makes those wait that lent it what it uses, for the revoke of that. Only a Domain
//! started at the place of one whose items still end, with every record taken, shares a record with another, each ask no longer than the
//! confirm bound.

use core::sync::atomic::{fence, AtomicU32, Ordering};

use azos_sched::task::MAX_TASKS;
use azos_sync::spinlock::SpinLock;

use super::rest::{most, rests, whole, Rests, RESTED, SHARE, UPS};
use super::{at_rest, calls, ending, step_slot};
use crate::cap::{forward_lookup, CapType, WARRANT_DEPTH_MAX};

/// What acts after its capability went is one call or close a task, for the time of one step: a large machine needs no more.
const ENTRIES: usize = 64 + if MAX_TASKS < 256 { MAX_TASKS } else { 256 };
const MARKS: usize = 64;
/// Links gone above one entry: every revoked one, and one of each Domain else.
const PAST: usize = WARRANT_DEPTH_MAX;
/// Links the way up from one that is gone can have.
const STEPS: usize = 4 * (WARRANT_DEPTH_MAX + 2);

/// What acts yet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum What {
    None,
    /// An open file or a socket, by its number and generation.
    Object(CapType, u32),
    /// A place of [`super::calls`].
    Call(usize),
}

/// How a link went.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Went {
    /// Its holder closed it. What hung below hangs where it did.
    Closed,
    /// Its holder gave it away. What hung below goes with it ([`moved`]).
    Moved,
    /// Its holder revoked what was below it.
    Revoked,
    /// One above it was revoked.
    Swept,
}

#[derive(Clone, Copy)]
struct Entry {
    what: What,
    /// The Domain that had the capability.
    of: u32,
    /// 0: nothing above is left.
    up: u64,
    past: [u64; PAST],
}

impl Entry {
    const FREE: Self = Entry { what: What::None, of: 0, up: 0, past: [0; PAST] };

    /// `link` is gone, and this was below it. Of a link that was not revoked only the Domain counts. `false`: there is no room to say so.
    fn pass(&mut self, link: u64, revoked: bool) -> bool {
        if self.past.iter().any(|&p| p == link || !revoked && p != 0 && p >> 32 == link >> 32) {
            return true;
        }
        let free = self.past.iter_mut().find(|p| **p == 0);
        free.map(|p| *p = link).is_some()
    }

    fn of_domain(&self, key: u32) -> bool {
        self.past.iter().any(|&p| p != 0 && (p >> 32) as u32 == key)
    }
}

/// A freed link with something below it: what it is named as (0: what hung below lost nothing), where it hung, and the order its table ended under (0 none).
#[derive(Clone, Copy)]
struct Mark {
    link: u64,
    name: u64,
    revoked: bool,
    up: u64,
    order: u64,
    seq: u64,
}

/// The `seq` of a mark whose slot was not seen gone yet. A sweep that runs meanwhile finds what hangs below it where it was, so it does
/// not cover the mark.
const PENDING: u64 = u64::MAX;

impl Mark {
    const FREE: Self = Mark { link: 0, name: 0, revoked: false, up: 0, order: 0, seq: 0 };
}

/// Where what hung under a link that is gone hangs.
enum Gone {
    Mark(Mark),
    /// Its holder closed it or gave it away.
    To(u64),
    /// Its mark found no place: where this record says.
    Lost(usize),
    Unknown,
}

struct Below {
    entries: [Entry; ENTRIES],
    marks: [Mark; MARKS],
    rests: Rests,
    /// Marks whose slot a sweep found gone when it began.
    made: u64,
}

/// Taken under a table's lock and the Domains'. Under it: the rows of the closed slots, and [`super::ending`]'s places.
static BELOW: SpinLock<Below> = SpinLock::new(Below { entries: [Entry::FREE; ENTRIES], marks: [Mark::FREE; MARKS], rests: Rests::NONE, made: 0 });
/// Entries in use.
static LISTED: AtomicU32 = AtomicU32::new(0);
/// How often a link was gone and nothing said where it hung. No link goes without a mark, a row or a record, so it stays 0.
static UNKNOWN: AtomicU32 = AtomicU32::new(0);

/// Host tests: [`UNKNOWN`].
#[cfg(not(target_os = "none"))]
pub fn __unknown_links_for_tests() -> u32 {
    UNKNOWN.load(Ordering::SeqCst)
}

/// Entries and marks there is room for.
#[cfg(target_os = "none")]
fn room() -> (usize, usize) {
    (ENTRIES, MARKS)
}

#[cfg(not(target_os = "none"))]
static ROOM: [AtomicU32; 2] = [AtomicU32::new(ENTRIES as u32), AtomicU32::new(MARKS as u32)];

#[cfg(not(target_os = "none"))]
fn room() -> (usize, usize) {
    (ROOM[0].load(Ordering::SeqCst) as usize, ROOM[1].load(Ordering::SeqCst) as usize)
}

/// Host tests: room for so many entries and marks, `None` for what the kernel has.
#[cfg(not(target_os = "none"))]
pub fn __set_room_for_tests(small: Option<(u32, u32)>) {
    let (entries, marks) = small.unwrap_or((ENTRIES as u32, MARKS as u32));
    ROOM[0].store(entries, Ordering::SeqCst);
    ROOM[1].store(marks, Ordering::SeqCst);
}

/// The name an order goes by among links: no slot has generation 0.
pub(super) const fn order_name(key: u32) -> u64 {
    (key as u64) << 32
}

/// Is the slot `link` names there?
fn there(link: u64) -> bool {
    step_slot(link).is_some()
}

/// Does anything act or did a link go that has its place here? What is counted in one place before it leaves another is asked last.
fn nothing_acts() -> bool {
    LISTED.load(Ordering::SeqCst) == 0 && RESTED.load(Ordering::SeqCst) == 0
}

/// The record `what` is counted in.
fn rest_of(what: What) -> Option<usize> {
    match what {
        What::Call(at) => calls::rest_of(at),
        What::Object(kind, resource) => ending::rest_of(kind, resource),
        What::None => None,
    }
}

fn set_rest(what: What, r: usize) {
    match what {
        What::Call(at) => calls::set_rest(at, r),
        What::Object(kind, resource) => ending::set_rest(kind, resource, r),
        What::None => {}
    }
}

fn dom(link: u64) -> u32 {
    (link >> 32) as u32
}

impl Below {
    /// Where what hung under `link`, which is gone, hangs.
    fn went(&self, link: u64) -> Gone {
        if let Some(m) = self.marks.iter().find(|m| m.link == link) {
            Gone::Mark(*m)
        } else if let Some(to) = forward_lookup(link) {
            Gone::To(to)
        } else if let Some(r) = self.rests.lost(dom(link)) {
            Gone::Lost(r)
        } else {
            Gone::Unknown
        }
    }

    /// The items of `r` were below what `m` says.
    fn pass_mark(&mut self, r: usize, m: &Mark) {
        if m.name != 0 {
            self.rests.pass(r, m.name, m.revoked);
        }
        if m.order != 0 {
            self.rests.pass(r, m.order, true);
        }
    }

    /// The link above `link`, which is above the items of `r`.
    fn next_up(&mut self, r: usize, link: u64) -> u64 {
        if let Some(up) = step_slot(link) {
            return up;
        }
        match self.went(link) {
            Gone::Mark(m) => {
                self.pass_mark(r, &m);
                m.up
            }
            Gone::To(to) => to,
            Gone::Lost(l) => {
                self.held(r, l);
                0
            }
            Gone::Unknown => self.unknown(r),
        }
    }

    /// The items of `r` were below links of the record `l`.
    fn held(&mut self, r: usize, l: usize) {
        if self.rests.hold(r, l) || !self.rests.copy_from(l) {
            return;
        }
        while let Some(up) = self.rests.copied(r) {
            up.iter().for_each(|&up| self.hang(r, up));
        }
    }

    #[cold]
    fn unknown(&mut self, r: usize) -> u64 {
        UNKNOWN.fetch_add(1, Ordering::SeqCst);
        self.rests.set_adrift(r);
        0
    }

    /// The items of `r` are below `up`, 0 for nothing.
    fn hang(&mut self, r: usize, up: u64) {
        if up == 0 || self.rests.put_up(r, up) {
            return;
        }
        let mut all = [0; UPS + 1];
        all[..UPS].copy_from_slice(&self.rests.at[r].up);
        all[UPS] = up;
        for _ in 0..all.len() * STEPS {
            // The Domain with the most of them is named as a whole, and what is above those takes their places.
            let Some((key, _)) = most(&all) else { break };
            self.rests.pass(r, whole(key << 32), true);
            for link in all.iter_mut().filter(|l| **l != 0 && **l >> 32 == key) {
                *link = self.next_up(r, *link);
            }
            for i in 1..all.len() {
                if all[..i].contains(&all[i]) {
                    all[i] = 0;
                }
            }
            if let Some(free) = all.iter().position(|&l| l == 0) {
                all.swap(free, UPS);
                self.rests.at[r].up.copy_from_slice(&all[..UPS]);
                return;
            }
        }
        self.unknown(r);
    }

    /// The record `what`, of the Domain `of`, is counted in from now on.
    fn count(&mut self, what: What, of: u32) -> usize {
        rest_of(what).unwrap_or_else(|| {
            let r = self.rests.of(of, false);
            self.rests.count(r);
            set_rest(what, r);
            r
        })
    }

    /// The entry `i` is one no more: its record counts it.
    fn to_rest(&mut self, i: usize) -> usize {
        let e = self.entries[i];
        let r = self.count(e.what, e.of);
        e.past.iter().filter(|&&p| p != 0).for_each(|&p| self.rests.pass(r, p, true));
        self.hang(r, e.up);
        self.entries[i] = Entry::FREE;
        LISTED.fetch_sub(1, Ordering::SeqCst);
        r
    }

    /// `what`, whose entry was `i`, was below `link`, which is gone.
    fn pass(&mut self, i: usize, what: What, link: u64, revoked: bool) {
        if self.entries[i].what == what {
            if self.entries[i].pass(link, revoked) {
                return;
            }
            self.to_rest(i);
        }
        if let Some(r) = rest_of(what) {
            self.rests.pass(r, link, revoked);
        }
    }

    /// `what`, of the Domain `of`, acts yet. It is below `up`, and was below `swept`, a link that is gone.
    fn add(&mut self, what: What, of: u32, up: u64, swept: Option<u64>) {
        let (entries, _) = room();
        let mine = self.entries.iter().filter(|e| e.what != What::None && e.of == of).count();
        if rest_of(what).is_none() && mine < (entries / SHARE).max(1) {
            if let Some(free) = self.entries.iter_mut().take(entries).find(|e| e.what == What::None) {
                *free = Entry { what, of, up, ..Entry::FREE };
                free.past[0] = swept.unwrap_or(0);
                LISTED.fetch_add(1, Ordering::SeqCst);
                return;
            }
        }
        let r = self.count(what, of);
        if let Some(link) = swept {
            self.rests.pass(r, link, false);
        }
        self.hang(r, up);
    }

    /// Hang the records under links that are there.
    fn settle_rests(&mut self) {
        // What one says can go on in another that was looked at before.
        let mut again = true;
        while again {
            again = false;
            for r in rests() {
                while let Some(k) = self.rests.at[r].up.iter().position(|&up| up != 0 && !there(up)) {
                    let up = core::mem::take(&mut self.rests.at[r].up[k]);
                    let next = self.next_up(r, up);
                    self.hang(r, next);
                    again = true;
                }
            }
        }
    }

    /// Hang everything under a link that is there. Each step goes up one link of a tree, so it ends.
    fn settle(&mut self) {
        self.settle_rests();
        for i in 0..ENTRIES {
            loop {
                let Entry { what, up, .. } = self.entries[i];
                if what == What::None || up == 0 || there(up) {
                    break;
                }
                match self.went(up) {
                    Gone::Mark(m) => {
                        self.entries[i].up = m.up;
                        if m.name != 0 {
                            self.pass(i, what, m.name, m.revoked);
                        }
                        if m.order != 0 {
                            self.pass(i, what, m.order, true);
                        }
                    }
                    Gone::To(to) => self.entries[i].up = to,
                    Gone::Lost(l) => {
                        self.entries[i].up = 0;
                        let r = self.to_rest(i);
                        self.held(r, l);
                    }
                    Gone::Unknown => {
                        self.entries[i].up = 0;
                        let r = self.to_rest(i);
                        self.unknown(r);
                    }
                }
            }
        }
        self.settle_rests();
    }

    fn mark(&mut self, m: Mark) {
        let (_, marks) = room();
        let used = self.marks.iter().filter(|o| o.link != 0);
        let mine = used.clone().filter(|o| dom(o.link) == dom(m.link)).count();
        // A link without a mark is one with the Domain's others, so a Domain takes more than its share while half are free.
        if mine < (marks / SHARE).max(1) || used.count() * 2 < marks {
            if let Some(free) = self.marks.iter_mut().take(marks).find(|m| m.link == 0) {
                *free = Mark { seq: PENDING, ..m };
                return;
            }
        }
        let r = self.rests.of(dom(m.link), true);
        self.rests.at[r].lost = PENDING;
        self.rests.pass(r, m.link, false);
        self.pass_mark(r, &m);
        self.hang(r, m.up);
    }

    /// The marks up to `made` are about to go. A younger one can have hung under a link of theirs, which no slot names but it does: what
    /// it needs stays, for the next sweep.
    fn keep_named(&mut self, made: u64) {
        for i in 0..MARKS {
            loop {
                let up = self.marks[i].up;
                if self.marks[i].link == 0 || up == 0 || there(up) || self.marks.iter().any(|m| m.link == up) {
                    break;
                }
                let Some(to) = forward_lookup(up) else { break };
                self.marks[i].up = to;
            }
        }
        while let Some(i) = (0..MARKS).find(|&i| {
            let old = &self.marks[i];
            old.link != 0 && old.seq <= made && self.marks.iter().any(|m| m.link != 0 && m.seq > made && m.up == old.link)
        }) {
            self.marks[i].seq = PENDING;
        }
        for i in 0..MARKS {
            let Mark { link, up, seq, .. } = self.marks[i];
            if link == 0 || seq <= made || up == 0 || there(up) {
                continue;
            }
            if let Gone::Lost(r) = self.went(up) {
                self.rests.at[r].lost = PENDING;
            }
        }
    }

    /// Whoever asked by the name `old` asks by `new`. What hung under a link of that name did, and does not hang under the new one.
    fn rename(&mut self, old: u64, new: u64) {
        self.entries.iter_mut().flat_map(|e| &mut e.past).filter(|p| **p == old).for_each(|p| *p = new);
        self.marks.iter_mut().filter(|m| m.link != 0 && m.name == old).for_each(|m| m.name = new);
        self.rests.rename(old, new);
    }

    /// What hung under `old` hangs under `new`.
    fn rehang(&mut self, old: u64, new: u64) {
        let ups = self.entries.iter_mut().map(|e| &mut e.up).chain(self.marks.iter_mut().map(|m| &mut m.up));
        ups.chain(self.rests.at[rests()].iter_mut().flat_map(|r| &mut r.up)).filter(|up| **up == old).for_each(|up| *up = new);
    }
}

/// The link `link` is about to go as `went` says; it hangs under `up`. `kids`: something this lists may hang below it.
/// `heir` says where what hangs below a closed one goes. Under its table's lock, while the slot is still there.
pub(crate) fn link_goes(link: u64, went: Went, up: u64, kids: bool, heir: impl FnOnce() -> u64) {
    let up = match went {
        Went::Moved => return,
        Went::Closed if !hangs_under(link) => return,
        Went::Closed => heir(),
        _ if !kids && nothing_acts() => return,
        _ => up,
    };
    let mut b = BELOW.lock();
    let revoked = went == Went::Revoked;
    for i in 0..ENTRIES {
        let what = b.entries[i].what;
        if what != What::None && b.entries[i].up == link {
            b.entries[i].up = up;
            if went != Went::Closed {
                b.pass(i, what, link, revoked);
            }
        }
    }
    for r in rests() {
        while let Some(k) = b.rests.at[r].up.iter().position(|&u| u == link) {
            b.rests.at[r].up[k] = 0;
            if went != Went::Closed {
                b.rests.pass(r, link, revoked);
            }
            b.hang(r, up);
        }
    }
    if kids && went != Went::Closed {
        b.mark(Mark { link, name: link, revoked, up, order: 0, seq: 0 });
    }
}

/// Something is about to hang under `link`, which is gone. The sweep under way can have passed that place already, so what says where
/// `link` hung stays for another.
pub(super) fn still_named(link: u64) {
    let mut b = BELOW.lock();
    if let Some(m) = b.marks.iter_mut().find(|m| m.link == link) {
        m.seq = PENDING;
    } else if let Some(r) = b.rests.lost(dom(link)) {
        b.rests.at[r].lost = PENDING;
    }
}

/// The slot `link` is about to go and no row could be kept for what hangs below it, which is revoked. It hung where `up` is.
pub(crate) fn unhanded(link: u64, up: u64) {
    BELOW.lock().mark(Mark { link, name: 0, revoked: false, up, order: 0, seq: 0 });
}

/// The slot `link` was just freed as `went` says, after [`link_goes`]: list the calls that use it, and `object`, the file or socket it
/// named, which is left to be ended. Under its table's lock.
pub(crate) fn link_gone(link: u64, went: Went, up: u64, object: Option<(CapType, u32)>, heir: impl FnOnce() -> u64) {
    let used = calls::uses_of(link);
    // The calls that use one that was given away go with it ([`moved`]).
    if went == Went::Moved || !used && object.is_none() {
        return;
    }
    let up = if went == Went::Closed { heir() } else { up };
    let mut b = BELOW.lock();
    // The holder's own call through the capability it revokes is not below it.
    let swept = (went == Went::Swept).then_some(link);
    calls::each_using(link, |at| b.add(What::Call(at), dom(link), up, swept));
    if let Some((kind, resource)) = object {
        // In this order: its place says what it is counted in, and its end waits for this lock.
        ending::leave(kind, resource);
        b.add(What::Object(kind, resource), dom(link), up, swept);
    }
}

/// The slot `old` is `new` from now on: its holder revoked what was below it. Under its table's lock.
///
/// The lock is taken whatever the counts say: read without it, they can miss what another CPU lists at this moment, and the new name
/// would answer for less than it stands for. So it is in [`moved`].
pub(super) fn renamed(old: u64, new: u64) {
    BELOW.lock().rename(old, new);
}

/// The capability at `old`, just freed, is at `new` in another table, with what hangs below it and the calls that use it. Under the locks
/// of both.
pub(super) fn moved(old: u64, new: u64) {
    let mut b = BELOW.lock();
    b.rename(old, new);
    b.rehang(old, new);
    calls::each_using(old, |at| b.add(What::Call(at), dom(old), new, None));
}

/// The table of `key` ends; `withdraw`: with what was derived from it, under the order `order` says. `beyond` says where a link of the
/// table hangs past it; `slots` are those with something below, and where they hang. Under the table's lock, before the slots go.
pub(super) fn table_ends(
    key: u32, withdraw: bool, order: impl FnOnce() -> Option<u32>, beyond: impl Fn(u64) -> u64, slots: impl Iterator<Item = (u64, u64)>,
) {
    let mut b = BELOW.lock();
    // Asked under this lock: orders that become one are renamed here after ([`orders_meet`]).
    let order = if withdraw { order().map(order_name) } else { None };
    calls::each_in(key, |at, link| {
        let what = What::Call(at);
        // One whose capability went before is listed.
        if !b.entries.iter().any(|e| e.what == what) && rest_of(what).is_none() {
            b.add(what, key, beyond(link), None);
        }
        let Some(o) = order else { return };
        let at = b.entries.iter().position(|e| e.what == what);
        if let Some(i) = at {
            b.pass(i, what, o, true);
        }
        if let Some(r) = rest_of(what) {
            b.rests.pass(r, o, true);
        }
    });
    for i in 0..ENTRIES {
        let what = b.entries[i].what;
        if what == What::None {
            continue;
        }
        let up = b.entries[i].up;
        let here = dom(up) == key;
        if here {
            b.entries[i].up = beyond(up);
        }
        if let Some(o) = order.filter(|_| here || b.entries[i].of_domain(key)) {
            b.pass(i, what, o, true);
        }
    }
    for r in rests() {
        let mut here = b.rests.at[r].of_domain(key);
        for k in 0..UPS {
            let up = b.rests.at[r].up[k];
            if dom(up) == key {
                here = true;
                b.rests.at[r].up[k] = 0;
                b.hang(r, beyond(up));
            }
        }
        if let Some(o) = order.filter(|_| here) {
            b.rests.pass(r, o, true);
        }
    }
    if !withdraw {
        return;
    }
    if let Some(o) = order {
        b.rests.also(order_name(key), o);
    }
    let order = order.unwrap_or(0);
    // By its name: one that was given away since is no loan of the Domain it was a link of.
    let whose = |m: &Mark| dom(if m.name == 0 { m.link } else { m.name });
    b.marks.iter_mut().filter(|m| m.link != 0 && whose(m) == key).for_each(|m| m.order = order);
    for (link, up) in slots {
        b.mark(Mark { link, name: link, revoked: false, up, order, seq: 0 });
    }
}

/// The order `old` is the order `new` from now on.
pub(super) fn orders_meet(old: u32, new: u32) {
    let (old, new) = (order_name(old), order_name(new));
    let mut b = BELOW.lock();
    b.rename(old, new);
    b.marks.iter_mut().filter(|m| m.order == old).for_each(|m| m.order = new);
}

/// The call at the place `at` uses the capability at `link` too, and has no place of its own to say so. A link that is gone needs none:
/// the call's check comes after this.
pub(super) fn no_room(at: usize, link: u64) {
    let mut b = BELOW.lock();
    let r = b.count(What::Call(at), dom(link));
    // Counted first: either who frees the slot sees that, or this sees it gone.
    fence(Ordering::SeqCst);
    let Some(up) = step_slot(link) else { return };
    b.rests.pass(r, whole(link), true);
    b.hang(r, up);
}

/// Does something listed hang under `link`?
pub(crate) fn hangs_under(link: u64) -> bool {
    if nothing_acts() {
        return false;
    }
    let b = BELOW.lock();
    b.entries.iter().any(|e| e.what != What::None && e.up == link) || rests().any(|r| b.rests.at[r].up.contains(&link))
}

/// `what` acts no more. `rest`, asked under the lock: the record it was counted in.
pub(super) fn over(what: What, rest: impl FnOnce() -> Option<usize>) {
    let mut b = BELOW.lock();
    if let Some(r) = rest() {
        b.rests.uncount(r);
    }
    for e in b.entries.iter_mut().filter(|e| e.what == what) {
        *e = Entry::FREE;
        LISTED.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Does anything act that was below what `name` names: a link its holder revoked, as the slot it has now, or an order? 0 names nothing.
pub(super) fn acts(name: u64) -> bool {
    if name == 0 || nothing_acts() {
        return false;
    }
    let mut b = BELOW.lock();
    b.settle();
    b.entries.iter().any(|e| e.what != What::None && e.past.contains(&name)) || b.rests.act(name)
}

/// The marks whose slots are gone, by the number of the last: a sweep that starts now covers them. No lock held.
pub(super) fn marks_made() -> u64 {
    let mut b = BELOW.lock();
    let Below { marks, rests: Rests { at, .. }, made, .. } = &mut *b;
    for m in marks.iter_mut().filter(|m| m.link != 0 && m.seq == PENDING && !there(m.link)) {
        *made += 1;
        m.seq = *made;
    }
    for r in at[rests()].iter_mut().filter(|r| r.lost == PENDING) {
        // Which slots they were is not known: they are gone when nobody frees one in that table.
        if r.table().map_or_else(|| (0..MAX_TASKS).all(at_rest), at_rest) {
            *made += 1;
            r.lost = *made;
        }
    }
    *made
}

/// A sweep that began when `made` marks were made found no slot that names a freed link: every entry moves past them, and they go.
pub(super) fn retire(made: u64) {
    let mut b = BELOW.lock();
    b.settle();
    b.keep_named(made);
    b.marks.iter_mut().filter(|m| m.link != 0 && m.seq <= made).for_each(|m| *m = Mark::FREE);
    let mut went = false;
    for r in b.rests.at[rests()].iter_mut().filter(|r| r.lost != 0 && r.lost <= made) {
        r.lost = 0;
        went = true;
    }
    if went {
        b.rests.sweep();
    }
}
