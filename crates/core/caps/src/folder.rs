// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The folders tasks minted a handle on: one entry each, which stands for the folder and not for its name.
//!
//! An entry holds the path the folder has NOW. Whoever renames a directory, removes one or takes a volume out says so here, so the
//! entry goes along with a rename, and ends (`CapStale` for its handles) when the folder does: a new folder of that name does not
//! revive it. The directories of a topology row are not here: the signed file names a place, and the row holds whatever is there.
//!
//! No call sees half of a change. One that names something beneath a folder holds the folder where it is ([`Pin`]) from the moment it
//! reads the path until the file system has answered. A change ([`Moving`]) first closes its names, so no new hold is given at or
//! under them, waits for the holds there to end, and only then goes to the file system. Changes that meet wait for each other, and a
//! change waits with no hold but its own, which is above its names and in nobody's way: a caller told [`Refused::Moving`] gives up
//! its own hold, waits ([`wait`]) and starts again.
//!
//! The pool's lock is the innermost: a handle is counted in and out under its table's lock.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use azos_sync::waitqueue::WaitQueue;
use azos_sync::waitstat::Site;
use azos_sync::SpinLock;

use super::{same_fat_name, MINT_SLOTS};
use crate::cap_store::{kmem_charge, kmem_discharge, KMEM_CAP_TABLE};

/// Entries made at once. The pool grows by runs and keeps them.
const RUN: usize = 32;
const RUNS: usize = MINT_SLOTS.div_ceil(RUN);

/// Changes of names at one instant, of plain files too. One more waits. The place after them is a volume's that is taken out, so calls
/// that hang on a slow volume keep nobody from ending another.
const CHANGES: usize = 16;

/// How long a volume waits for the calls beneath its folders when the machine goes down.
const LAST_WAIT_NS: u64 = 100_000_000;

const END: u32 = u32::MAX;

/// The longest path an entry keeps. A folder moved to where its path is longer ends.
const PATH_MAX: usize = azos_common::path::MAX_PATH;

struct Folder {
    path: Vec<u8>,
    /// Handles in every table, and the mint's own until its handle is there.
    refs: u32,
    /// Calls beneath it at this instant.
    held: u32,
    /// The folder is no more.
    gone: bool,
    /// The Domain that minted it and the bytes it was charged.
    payer: u32,
    charged: u32,
    /// The next free entry.
    next: u32,
}

/// Names a change has closed: a rename's two, or the one that goes.
struct Change {
    names: [Vec<u8>; 2],
    /// Where the volume tells names apart as FAT does: the bytes of the path before that, which name its mount and are compared as
    /// they are. The length of a path where nothing folds.
    exact: usize,
}

impl Change {
    fn named(&self) -> impl Iterator<Item = &[u8]> {
        self.names.iter().map(Vec::as_slice).filter(|n| !n.is_empty())
    }

    /// Is `path` at or under one of the names?
    fn takes(&self, path: &[u8]) -> bool {
        self.takes_as(path, self.exact)
    }

    fn takes_as(&self, path: &[u8], exact: usize) -> bool {
        self.named().any(|n| below(n, path, exact).is_some())
    }

    fn meets(&self, other: &Change) -> bool {
        let exact = self.exact.min(other.exact);
        other.named().any(|n| self.takes_as(n, exact)) || self.named().any(|n| other.takes_as(n, exact))
    }
}

struct Pool {
    runs: [Vec<Folder>; RUNS],
    free: u32,
    changes: [Option<Change>; CHANGES + 1],
}

static POOL: SpinLock<Pool> = SpinLock::new(Pool::EMPTY);

/// Bumped when a hold a change waits for ends, and when a change does.
static NEWS: AtomicU32 = AtomicU32::new(0);
static LINE: WaitQueue = WaitQueue::new();

/// Where what is under `root` starts in `path`, when `path` is at or under it. Both are normal: absolute, one slash between names.
/// The names that end past `exact` are compared as FAT does.
fn below(root: &[u8], path: &[u8], exact: usize) -> Option<usize> {
    let mut at = 0;
    for name in root.split(|&b| b == b'/').filter(|n| !n.is_empty()) {
        let rest = path.get(at..)?.strip_prefix(b"/")?;
        let end = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
        at += 1 + end;
        if !(rest[..end] == *name || at > exact && same_fat_name(&rest[..end], name)) {
            return None;
        }
    }
    Some(at)
}

impl Pool {
    const EMPTY: Self = Pool { runs: [const { Vec::new() }; RUNS], free: END, changes: [const { None }; CHANGES + 1] };

    fn entry(&mut self, i: usize) -> Option<&mut Folder> {
        self.runs.get_mut(i / RUN)?.get_mut(i % RUN).filter(|f| f.refs != 0 || f.held != 0)
    }

    fn look(&self, i: usize) -> Option<&Folder> {
        self.runs.get(i / RUN)?.get(i % RUN).filter(|f| f.refs != 0 || f.held != 0)
    }

    fn live(&mut self) -> impl Iterator<Item = &mut Folder> {
        self.runs.iter_mut().flatten().filter(|f| f.refs != 0 || f.held != 0)
    }

    fn closed(&self, path: &[u8]) -> bool {
        self.changes.iter().flatten().any(|c| c.takes(path))
    }

    /// A free entry, from a new run when there is none.
    fn take(&mut self) -> Result<usize, Refused> {
        if self.free == END {
            let k = self.runs.iter().position(|r| r.is_empty()).ok_or(Refused::Full)?;
            let n = RUN.min(MINT_SLOTS - k * RUN);
            self.runs[k].try_reserve_exact(n).map_err(|_| Refused::NoMemory)?;
            let first = k * RUN;
            self.runs[k].extend((0..n).map(|j| Folder {
                path: Vec::new(),
                refs: 0,
                held: 0,
                gone: false,
                payer: 0,
                charged: 0,
                next: if j + 1 < n { (first + j + 1) as u32 } else { END },
            }));
            self.free = first as u32;
        }
        let i = self.free as usize;
        self.free = self.runs[i / RUN][i % RUN].next;
        Ok(i)
    }

    /// Free entry `i` once nothing names it and no call is beneath it.
    fn settle(&mut self, i: usize) {
        let free = self.free;
        let Some(f) = self.runs.get_mut(i / RUN).and_then(|r| r.get_mut(i % RUN)) else { return };
        if f.refs != 0 || f.held != 0 {
            return;
        }
        f.path = Vec::new();
        kmem_discharge(f.payer, KMEM_CAP_TABLE, u64::from(f.charged));
        f.next = free;
        self.free = i as u32;
    }
}

/// Why a folder or a change was not taken.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// Every entry is in use.
    Full,
    NoMemory,
    /// A change has the name. [`wait`] for it holding nothing.
    Moving(u32),
}

/// What [`pin`] found.
pub enum Found {
    Here(Pin),
    /// A change has the folder. [`wait`] for it holding nothing.
    Moving(u32),
    /// The folder is no more.
    Gone,
}

/// A call's hold on the folder it works beneath: the path stays what it is while this lives. Nothing is held for a directory of the
/// topology, which is a place.
pub struct Pin {
    pub(super) resource: u32,
    /// The entry, [`END`] for a place.
    i: u32,
    /// The mint's own reference, given up with the hold.
    minted: bool,
}

impl Pin {
    pub(super) const fn place(resource: u32) -> Self {
        Pin { resource, i: END, minted: false }
    }
}

impl Drop for Pin {
    fn drop(&mut self) {
        if self.i == END {
            return;
        }
        let i = self.i as usize;
        let heard = {
            let mut p = POOL.lock();
            let Some(f) = p.entry(i) else { return };
            f.held -= 1;
            f.refs -= u32::from(self.minted);
            let last = f.held == 0;
            p.settle(i);
            last && p.changes.iter().any(Option::is_some)
        };
        if heard {
            news();
        }
    }
}

fn news() {
    NEWS.fetch_add(1, Ordering::SeqCst);
    LINE.wake_all();
}

/// Sleep until something changed since `seen`. Task context, no lock and no [`Pin`] held.
pub fn wait(seen: u32) {
    // Past the queue's places a waiter naps and looks again: it never spins above the task it waits for.
    LINE.wait_or_nap(Site::Claim, || NEWS.load(Ordering::SeqCst) == seen);
}

fn copy_of(path: &[u8]) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    v.try_reserve_exact(path.len()).ok()?;
    v.extend_from_slice(path);
    Some(v)
}

/// An entry for the folder at `path`, a normal path, charged to Domain `payer`, and the hold it is looked at with: the caller asks
/// the file system whether a directory is there and grants the handle before it lets go. The entry's index.
/// Canary `minted-tree-never-freed-canary`: the reference of the mint is never given up.
pub(super) fn mint(path: &[u8], payer: u32) -> Result<(usize, Pin), Refused> {
    let charged = (core::mem::size_of::<Folder>() + path.len()) as u32;
    let own = copy_of(path).ok_or(Refused::NoMemory)?;
    if !kmem_charge(payer, KMEM_CAP_TABLE, u64::from(charged)) {
        return Err(Refused::NoMemory);
    }
    let made = {
        let mut p = POOL.lock();
        if p.closed(path) {
            Err(Refused::Moving(NEWS.load(Ordering::SeqCst)))
        } else {
            p.take().map(|i| {
                p.runs[i / RUN][i % RUN] = Folder { path: own, refs: 1, held: 1, gone: false, payer, charged, next: END };
                i
            })
        }
    };
    if made.is_err() {
        kmem_discharge(payer, KMEM_CAP_TABLE, u64::from(charged));
    }
    let minted = !cfg!(feature = "minted-tree-never-freed-canary");
    made.map(|i| (i, Pin { resource: super::resource_of(i), i: i as u32, minted }))
}

/// Hold entry `i`. The caller's table is locked, so the handle it read cannot be closed meanwhile.
pub(super) fn pin(i: usize) -> Found {
    let mut p = POOL.lock();
    let Some(f) = p.look(i).filter(|f| !f.gone) else { return Found::Gone };
    if p.closed(&f.path) {
        return Found::Moving(NEWS.load(Ordering::SeqCst));
    }
    let Some(f) = p.entry(i) else { return Found::Gone };
    f.held += 1;
    Found::Here(Pin { resource: super::resource_of(i), i: i as u32, minted: false })
}

/// A handle arrived (`d = 1`) or left (`d = -1`).
pub(super) fn delta(i: usize, d: i32) {
    let mut p = POOL.lock();
    if let Some(f) = p.entry(i) {
        f.refs = f.refs.saturating_add_signed(d);
        p.settle(i);
    }
}

/// `f` on the path entry `i` has now; `None` for a folder that is no more.
pub(super) fn with_path<R>(i: usize, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
    POOL.lock().look(i).filter(|e| !e.gone).map(|e| f(&e.path))
}

/// A change of directory names, closed to everybody else until this is dropped.
pub struct Moving {
    at: usize,
}

/// Close `from`, and `to` when it is not empty, for a rename or a removal the caller is about to ask of the file system, and wait for
/// the calls beneath the folders there to end. `fold`: where the mount's own path ends, on a volume that tells names apart as FAT
/// does. Both are normal paths, the caller's own hold is on a folder above them. Task context. [`Refused::Moving`]: another change has
/// one of them.
pub fn hold_names(from: &[u8], to: &[u8], fold: Option<usize>) -> Result<Moving, Refused> {
    let moving = close(from, to, fold, 0..CHANGES)?;
    moving.settle(None);
    // What the new names need is there before the file system is asked, so nothing fails after it.
    if to.is_empty() || moving.each(|f, change| change.room(f)) { Ok(moving) } else { Err(Refused::NoMemory) }
}

/// Close the names in one of the places `among`: no new hold is given at or under them.
fn close(from: &[u8], to: &[u8], fold: Option<usize>, among: core::ops::Range<usize>) -> Result<Moving, Refused> {
    let names = [copy_of(from).ok_or(Refused::NoMemory)?, copy_of(to).ok_or(Refused::NoMemory)?];
    let change = Change { names, exact: fold.unwrap_or(usize::MAX) };
    let mut p = POOL.lock();
    let seen = NEWS.load(Ordering::SeqCst);
    if p.changes.iter().flatten().any(|c| c.meets(&change)) {
        return Err(Refused::Moving(seen));
    }
    let at = among.into_iter().find(|&i| p.changes[i].is_none()).ok_or(Refused::Moving(seen))?;
    p.changes[at] = Some(change);
    Ok(Moving { at })
}

impl Change {
    /// For a rename: where the old head of `path` ends, and the new one. The first name is asked first: a rename that only changes the
    /// case has both.
    fn renamed(&self, path: &[u8]) -> Option<(usize, &[u8])> {
        let [from, to] = &self.names;
        if let Some(at) = below(from, path, self.exact) {
            return Some((at, to));
        }
        below(to, path, self.exact).map(|at| (at, from.as_slice()))
    }

    fn room(&self, f: &mut Folder) -> bool {
        self.renamed(&f.path).is_none_or(|(_, head)| f.path.try_reserve(head.len()).is_ok())
    }

    /// Give `f` its new name. One that would be longer than a path may be ends it.
    fn rename(&self, f: &mut Folder) {
        let Some((at, head)) = self.renamed(&f.path) else { return };
        let (old, rest) = (f.path.len(), f.path.len() - at);
        let new = head.len() + rest;
        if new > PATH_MAX {
            f.gone = true;
            return;
        }
        f.path.resize(old.max(new), 0);
        f.path.copy_within(at..old, head.len());
        f.path[..head.len()].copy_from_slice(head);
        f.path.truncate(new);
    }
}

impl Moving {
    /// `f` on every live entry at or under the closed names, with the change. Did each answer `true`?
    fn each(&self, mut f: impl FnMut(&mut Folder, &Change) -> bool) -> bool {
        let mut p = POOL.lock();
        let Some(change) = p.changes[self.at].take() else { return true };
        let mut all = true;
        for e in p.live().filter(|e| !e.gone && change.takes(&e.path)) {
            all &= f(e, &change);
        }
        p.changes[self.at] = Some(change);
        all
    }

    /// The news count when a call is still beneath a folder of the change; `None` when none is.
    fn busy(&self) -> Option<u32> {
        let seen = NEWS.load(Ordering::SeqCst);
        let mut held = false;
        self.each(|f, _| {
            held |= f.held != 0;
            true
        });
        held.then_some(seen)
    }

    /// The file system renamed: the folders at and under the first name go along to the second. Those of the second go to the first when
    /// it was a `swap`; else they were replaced, an empty folder by a folder, and are no more.
    /// Canary `folder-stays-at-name-canary`: they keep the name.
    pub fn renamed(self, swap: bool) {
        if cfg!(feature = "folder-stays-at-name-canary") {
            return;
        }
        self.each(|f, change| {
            if swap || below(&change.names[0], &f.path, change.exact).is_some() {
                change.rename(f);
            } else {
                f.gone = true;
            }
            true
        });
    }

    /// Wait for the calls beneath the folders of the change to end, at most until `by`.
    fn settle(&self, by: Option<u64>) {
        while let Some(seen) = self.busy() {
            if cfg!(feature = "folder-change-unwaited-canary") || by.is_some_and(|t| crate::cap::clock_ns() >= t) {
                break;
            }
            wait(seen);
        }
    }

    /// The folders at and under the names are no more.
    pub fn removed(self) {
        self.each(|f, _| {
            f.gone = true;
            true
        });
    }
}

impl Drop for Moving {
    fn drop(&mut self) {
        POOL.lock().changes[self.at] = None;
        news();
    }
}

/// The volume at `mount` was taken out: the folders on it are no more, also when it comes back. Waits for the calls beneath them, so
/// that none goes on in a folder of the same name of the volume that comes next: call it once the volume answers nobody, and before
/// another is put there. `last`: none comes, the machine goes down, and the wait is [`LAST_WAIT_NS`] at most. Task context.
pub fn volume_gone(mount: &[u8], last: bool) {
    let by = last.then(|| crate::cap::clock_ns().saturating_add(LAST_WAIT_NS));
    let late = || by.is_some_and(|t| crate::cap::clock_ns() >= t);
    loop {
        match close(mount, &[], None, 0..CHANGES + 1) {
            Ok(change) => {
                change.settle(by);
                return change.removed();
            }
            Err(Refused::Moving(seen)) if !late() => wait(seen),
            // Without room to close the name, or no more time: end them where they are.
            Err(_) => break,
        }
    }
    loop {
        let seen = NEWS.load(Ordering::SeqCst);
        let mut held = false;
        for f in POOL.lock().live().filter(|f| below(mount, &f.path, usize::MAX).is_some()) {
            f.gone = true;
            held |= f.held != 0;
        }
        if !held || late() {
            return;
        }
        wait(seen);
    }
}

/// Entries in use, and how many of them a call holds.
#[doc(hidden)]
pub fn count_for_tests() -> (usize, usize) {
    let mut p = POOL.lock();
    let (mut live, mut held) = (0, 0);
    for f in p.live() {
        live += 1;
        held += usize::from(f.held != 0);
    }
    (live, held)
}

pub(super) fn reset_for_tests() {
    *POOL.lock() = Pool::EMPTY;
}
