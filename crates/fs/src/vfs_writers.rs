// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One writer at a time per file of a device, from the size it reads to the end of its write: two that lengthen a file would link,
//! cut and cover each other's clusters, and the page of the old end belongs to whoever reads the size. A cut, an unlink and a rename
//! are writers too.
//!
//! Turns are given in the order they were asked for. A waiter sleeps with no lock held and lends its priority to the writer in turn.
//! One turn is one step of a transfer with the write-back of that file's dirty pages, which its Domain's budget bounds. Nothing in it
//! waits for the caller's memory. The claim is the outermost of the file system's: a volume's own are taken inside it. A refusal inside
//! a turn is recorded, so the flight recorder takes none.
//! RAM files take none, since they are written under the descriptor table's lock.
//!
//! Canary `append-unclaimed-canary`: nobody waits.

use azos_sync::claim::{Claim, ClaimGuard};
use azos_sync::pi_owner::{ClaimPi, ClaimWait};
use azos_sync::waitqueue::{caller_tid, WaitQueue};
use azos_sync::waitstat::Site;
use core::sync::atomic::Ordering::SeqCst;

use super::*;

/// Files written or waited for at one instant. Past this, writers wait in line for a place.
const PLACES: usize = if MAX_FILES < 16 { MAX_FILES } else { 16 };

#[derive(Clone, Copy)]
struct Place {
    fs: Option<&'static dyn FileSystem>,
    key: InodeKey,
    /// Writers here: the one in turn and those behind it. 0 is a free place.
    writers: u32,
    /// The next turn to give. Equal to the place's `serving` when it is free.
    next: u32,
}

struct Places {
    at: [Place; PLACES],
    /// The line for a place: the next number to give and the one that may go in.
    line_next: u32,
    line_first: u32,
}

impl Places {
    fn of(&self, b: &dyn FileSystem, key: &InodeKey) -> Option<usize> {
        self.at.iter().position(|p| p.writers != 0 && p.key == *key && p.fs.is_some_and(|f| same_backend(f, b)))
    }

    /// The file's place, or a free one, and the turn in it.
    fn join(&mut self, b: &'static dyn FileSystem, key: &InodeKey) -> Option<(usize, u32)> {
        let i = self.of(b, key).or_else(|| self.at.iter().position(|p| p.writers == 0))?;
        let p = &mut self.at[i];
        (p.fs, p.key) = (Some(b), *key);
        p.writers += 1;
        let turn = p.next;
        p.next = turn.wrapping_add(1);
        Some((i, turn))
    }

    fn in_line(&self) -> bool { self.line_first != self.line_next }

    fn number(&mut self) -> u32 {
        let n = self.line_next;
        self.line_next = n.wrapping_add(1);
        n
    }
}

/// The turns of one layer of one device, so a stuck one holds up nobody else's files.
pub struct Turns {
    table: SpinLock<Places>,
    /// Bumped when a place may be free, or the line moved.
    line_gen: AtomicU32,
    line: WaitQueue,
    /// The turn that writes, one per place.
    serving: [AtomicU32; PLACES],
    /// The writer in turn. A task that panics with one must not be contained ([`Turns::held_by`]).
    owner: [AtomicU32; PLACES],
    lend: [ClaimPi; PLACES],
    turn: [WaitQueue; PLACES],
    /// Who has every turn.
    all_owner: AtomicU32,
    /// Only a rename has two turns, and only one rename at a time: everybody else ends with the one they have, so its second comes.
    renames: Claim<()>,
}

impl Turns {
    pub const fn new() -> Self {
        Turns {
            table: SpinLock::new(Places {
                at: [Place { fs: None, key: ZEROED_KEY, writers: 0, next: 0 }; PLACES],
                line_next: 0,
                line_first: 0,
            }),
            line_gen: AtomicU32::new(0),
            line: WaitQueue::new(),
            serving: [const { AtomicU32::new(0) }; PLACES],
            owner: [const { AtomicU32::new(0) }; PLACES],
            lend: [const { ClaimPi::new() }; PLACES],
            turn: [const { WaitQueue::new() }; PLACES],
            all_owner: AtomicU32::new(0),
            renames: Claim::new(()),
        }
    }

    /// The turn to write `key`. Task context, no lock held.
    pub fn one(&'static self, b: &'static dyn FileSystem, key: &InodeKey) -> Turn {
        let (place, turn) = self.enter(b, key);
        let me = caller_tid();
        let mut w = ClaimWait::default();
        loop {
            let seen = self.serving[place].load(SeqCst);
            if self.lend[place].try_take(|| self.serving[place].load(SeqCst) == turn, &self.owner[place], me, &mut w) {
                return Turn { of: self, place };
            }
            self.lend[place].lend(&self.owner[place], me, &mut w);
            self.turn[place].wait_if_for(Site::Claim, || self.serving[place].load(SeqCst) == seen);
        }
    }

    /// Every turn: the writers in the table end first, and nobody else goes in until this is given up.
    pub fn all(&'static self) -> AllTurns {
        let number = self.table.lock().number();
        loop {
            let seen = self.line_gen.load(SeqCst);
            {
                let t = self.table.lock();
                if t.line_first == number && t.at.iter().all(|p| p.writers == 0) {
                    self.all_owner.store(caller_tid(), SeqCst);
                    return AllTurns(self);
                }
            }
            self.line.wait_if_for(Site::Claim, || self.line_gen.load(SeqCst) == seen);
        }
    }

    /// A place in the table. While anybody waits for one everybody does, so a file that is always written cannot keep the line waiting.
    fn enter(&self, b: &'static dyn FileSystem, key: &InodeKey) -> (usize, u32) {
        let mut number = None;
        loop {
            let seen = self.line_gen.load(SeqCst);
            {
                let mut t = self.table.lock();
                if number.unwrap_or(t.line_next) == t.line_first {
                    if let Some(at) = t.join(b, key) {
                        if number.is_some() { t.line_first = t.line_first.wrapping_add(1); }
                        let more = t.in_line();
                        drop(t);
                        if more { self.move_line(); }
                        return at;
                    }
                }
                if number.is_none() { number = Some(t.number()); }
            }
            self.line.wait_if_for(Site::Claim, || self.line_gen.load(SeqCst) == seen);
        }
    }

    fn move_line(&self) {
        self.line_gen.fetch_add(1, SeqCst);
        self.line.wake_all();
    }

    /// Files `tid` is writing now, and one more for every turn.
    pub fn held_by(&self, tid: u32) -> u32 {
        if tid == 0 { return 0; }
        self.owner.iter().filter(|o| o.load(SeqCst) == tid).count() as u32 + u32::from(self.all_owner.load(SeqCst) == tid)
    }

    /// For a caller that must not wait: nobody writes. A point in time.
    pub fn idle(&self) -> bool {
        self.table.try_lock().is_some_and(|t| !t.in_line() && t.at.iter().all(|p| p.writers == 0))
    }

    /// For a caller that must not wait: nobody writes `key`, and there is a place for it. A point in time.
    fn free_now(&self, b: &dyn FileSystem, key: &InodeKey) -> bool {
        self.table.try_lock().is_some_and(|t| {
            !t.in_line() && t.of(b, key).is_none() && t.at.iter().any(|p| p.writers == 0)
        })
    }
}

/// The turn, given up on drop.
pub struct Turn {
    of: &'static Turns,
    place: usize,
}

impl Drop for Turn {
    fn drop(&mut self) {
        let (t, i) = (self.of, self.place);
        let whole = t.lend[i].release(&t.owner[i], || { t.serving[i].fetch_add(1, SeqCst); });
        t.turn[i].wake_all();
        drop(whole);
        let waited_for = {
            let mut places = t.table.lock();
            let p = &mut places.at[i];
            p.writers -= 1;
            p.writers == 0 && places.in_line()
        };
        if waited_for { t.move_line(); }
    }
}

/// Every turn, given up on drop.
pub struct AllTurns(&'static Turns);

impl Drop for AllTurns {
    fn drop(&mut self) {
        self.0.all_owner.store(0, SeqCst);
        {
            let mut t = self.0.table.lock();
            t.line_first = t.line_first.wrapping_add(1);
        }
        self.0.move_line();
    }
}

static SHARED: Turns = Turns::new();

/// [`FileSystem::turns`] of a backend that has none of its own.
pub fn shared_turns() -> &'static Turns {
    &SHARED
}

/// A read-only backend has no writers, and an open there may wait for a server in ring 3: not with a turn that others need.
fn takes_turns(b: &dyn FileSystem) -> bool {
    b.device_backed() && !b.read_only() && !cfg!(feature = "append-unclaimed-canary")
}

/// The turn to write `key`. `None` where no turn is needed.
pub(super) fn hold(b: &'static dyn FileSystem, key: &InodeKey) -> Option<Turn> {
    takes_turns(b).then(|| b.turns().one(b, key))
}

/// [`hold`] for a name, under the key the open descriptors of its file keep. A name of nothing has no writer to wait for.
/// The name can be another file's when the turn comes: then that one's turn is taken instead.
pub(super) fn hold_name(b: &'static dyn FileSystem, key: &InodeKey) -> Option<Turn> {
    let mut file = b.handle_key(key).ok()?;
    loop {
        let turn = hold(b, &file)?;
        match b.handle_key(key) {
            Ok(now) if now != file => file = now,
            _ => return Some(turn),
        }
    }
}

/// The turn to write an open file, and its backing then. `now` reads the backing: a key read before the wait may have become another
/// file's name. `Stale` when the file is gone.
pub(super) fn hold_open(now: impl Fn() -> Option<InodeBacking>) -> Result<(InodeBacking, Option<Turn>), FsErr> {
    let mut open = now().ok_or(FsErr::Stale)?;
    loop {
        if open.key == GONE_KEY { return Err(FsErr::Stale); }
        let turn = open.fs.and_then(|b| hold(b, &open.key));
        let after = now().ok_or(FsErr::Stale)?;
        if after.key == open.key { return Ok((after, turn)); }
        open = after;
    }
}

/// What `look` finds of an open file under the name it has, in no turn: again when the name changed meanwhile.
pub(super) fn look_open<R>(
    now: impl Fn() -> Option<InodeBacking>, look: impl Fn(&InodeBacking) -> Result<R, FsErr>,
) -> Result<R, FsErr> {
    let mut open = now().ok_or(FsErr::Stale)?;
    loop {
        if open.key == GONE_KEY { return Err(FsErr::Stale); }
        let found = look(&open);
        let later = now().ok_or(FsErr::Stale)?;
        if later.key == open.key { return found; }
        open = later;
    }
}

/// The turns of a rename. The fields end in this order.
pub(super) struct Renaming {
    _all: Option<AllTurns>,
    _names: [Option<Turn>; 2],
    _one: Option<ClaimGuard<'static, ()>>,
}

/// Both names, or everything when a directory moves: the files under it change their names too.
pub(super) fn hold_rename(b: &'static dyn FileSystem, from: &InodeKey, to: &InodeKey, dir: bool) -> Renaming {
    if !takes_turns(b) { return Renaming { _all: None, _names: [None, None], _one: None }; }
    let one = Some(b.turns().renames.acquire());
    if dir { return Renaming { _all: Some(b.turns().all()), _names: [None, None], _one: one }; }
    let first = hold_name(b, from);
    let same = b.handle_key(from).ok() == b.handle_key(to).ok();
    let second = if same { None } else { hold_name(b, to) };
    Renaming { _all: None, _names: [first, second], _one: one }
}

/// Files `tid` is writing now on the devices that share their turns.
pub fn vfs_writes_held_by(tid: u32) -> u32 {
    SHARED.held_by(tid)
}

pub(super) fn free_now(b: &dyn FileSystem, key: &InodeKey) -> bool {
    b.turns().free_now(b, key)
}

#[cfg(test)]
pub fn vfs_write_turn(b: &'static dyn FileSystem, key: &InodeKey) -> Option<Turn> {
    hold(b, key)
}

/// Somebody waits in line at `b`, for a place or for every turn.
#[cfg(test)]
pub fn vfs_writers_in_line(b: &dyn FileSystem) -> bool {
    b.turns().table.lock().in_line()
}

/// Writers of `key`, the one in turn included.
#[cfg(test)]
pub fn vfs_writers_of(b: &dyn FileSystem, key: &InodeKey) -> u32 {
    let t = b.turns().table.lock();
    t.of(b, key).map_or(0, |i| t.at[i].writers)
}
