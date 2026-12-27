// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The Domains each one was started beneath, ended ones too. A child of a Domain that ended hangs under another parent, so the `parent`
//! chain does not say when all that a Domain started is over; this does. Written under [`LIFECYCLE`], and read without a lock.

use super::*;

/// How many a Domain keeps: every one a chain may have alive ([`WALK_MAX`]), and some that ended.
pub const LINE_KEPT: usize = WALK_MAX + 4;

struct Line {
    /// Oldest first, [`NONE`] for none. A key has its generation, so the next Domain of a place is not taken for the one that ended.
    above: [AtomicU32; LINE_KEPT],
    /// A bit ([`mark`]) of each that it, or one it hangs beneath, had no room for.
    lost: AtomicU64,
    /// Of the last [`TOLD`] Domains of this place, a bit of their generation for each that a line had no room for.
    dropped: AtomicU64,
    /// The generation of the last of them.
    newest: AtomicU32,
    /// Counts the Domains born beneath those of this place.
    born: AtomicU32,
    /// The generations of this place start over, and no line takes a key of it.
    leaving: AtomicBool,
}

static LINES: [Line; DOMAINS_MAX] = [const {
    Line {
        above: [const { AtomicU32::new(NONE) }; LINE_KEPT],
        lost: AtomicU64::new(0),
        dropped: AtomicU64::new(0),
        newest: AtomicU32::new(0),
        born: AtomicU32::new(0),
        leaving: AtomicBool::new(false),
    }
}; DOMAINS_MAX];
/// Counts the Domains born with a line that lost one.
static BORN_SHORT: AtomicU32 = AtomicU32::new(0);

/// How many Domains of a place are told apart in [`Line::dropped`].
const TOLD: u32 = u64::BITS;

/// The lines [`forget`] looks at in one hold of [`LIFECYCLE`].
const AT_ONCE: usize = 64;
/// How often [`beneath`] looks again because one was born meanwhile.
const LOOKS: usize = 3;

/// How far the end of a Domain and all beneath it got.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Beneath {
    /// One of them lives.
    Live,
    /// None is known to, but one lives that has more ended Domains above it than it keeps, and this may be among them.
    Untold,
    /// All ended.
    Ended,
}

fn mark(key: Key) -> u64 {
    1 << (key.wrapping_mul(0x9E37_79B9) >> 26)
}

/// The place `i` is filled, in its generation `gen`, with a child of `parent`; the one its line has no room for, or [`NONE`]. Under
/// [`LIFECYCLE`], before the child lives.
pub(super) fn start(i: usize, gen: u32, parent: Key) -> Key {
    let l = &LINES[i];
    // In this order: who finds the bit of an earlier one gone finds that it is too old to be told ([`may_be_lost`]).
    l.newest.store(gen, Ordering::Release);
    l.dropped.fetch_and(!(1 << (gen % TOLD)), Ordering::AcqRel);
    let from = if parent == NONE { None } else { LINES.get(index(parent)) };
    l.lost.store(from.map_or(0, |p| p.lost.load(Ordering::Relaxed)), Ordering::Relaxed);
    let mut n = 0;
    for k in from.iter().flat_map(|p| &p.above).map(|k| k.load(Ordering::Relaxed)) {
        if k != NONE && !LINES[index(k)].leaving.load(Ordering::Relaxed) {
            l.above[n].store(k, Ordering::Relaxed);
            n += 1;
        }
    }
    l.above[n..].iter().for_each(|k| k.store(NONE, Ordering::Relaxed));
    if from.is_none() {
        return NONE;
    }
    let gone = if n == LINE_KEPT { make_room(l) } else { NONE };
    l.above[n.min(LINE_KEPT - 1)].store(parent, Ordering::Relaxed);
    gone
}

/// The oldest that ended goes. One did: no more than [`WALK_MAX`] are alive in a chain.
fn make_room(l: &Line) -> Key {
    let out = l.above.iter().position(|k| get(k.load(Ordering::Relaxed)).is_none()).unwrap_or(0);
    let gone = l.above[out].load(Ordering::Relaxed);
    LINES[index(gone)].dropped.fetch_or(1 << (gen_of(gone) % TOLD), Ordering::Release);
    l.lost.fetch_or(mark(gone), Ordering::Relaxed);
    for n in out..LINE_KEPT - 1 {
        l.above[n].store(l.above[n + 1].load(Ordering::Relaxed), Ordering::Relaxed);
    }
    gone
}

/// The child at `i` lives; `gone` is what [`start`] said of it. In the same hold: before one it hangs beneath can end.
pub(super) fn born(i: usize, gone: Key) {
    let l = &LINES[i];
    for k in l.above.iter().map(|k| k.load(Ordering::Relaxed)).chain([gone]).filter(|&k| k != NONE) {
        LINES[index(k)].born.fetch_add(1, Ordering::Release);
    }
    if l.lost.load(Ordering::Relaxed) != 0 {
        BORN_SHORT.fetch_add(1, Ordering::Release);
    }
}

/// The generations of the place `slot`, which nobody can take now, are about to start over: its old keys leave every line, or a later
/// Domain with one would seem to have started what another did. A few lines in each hold.
pub(super) fn forget(slot: usize) {
    let l = &LINES[slot];
    let leaving = |yes: bool| {
        let _g = LIFECYCLE.lock();
        l.leaving.store(yes, Ordering::Relaxed);
    };
    leaving(true);
    for some in LINES.chunks(AT_ONCE) {
        let _g = LIFECYCLE.lock();
        for k in some.iter().flat_map(|l| &l.above) {
            let key = k.load(Ordering::Relaxed);
            if key != NONE && index(key) == slot {
                // Who finds it gone finds the handles on it gone too: the caller swept them first.
                k.store(NONE, Ordering::Release);
            }
        }
    }
    leaving(false);
}

/// Was the live Domain `key` started beneath `top`, whatever parent it hangs under now? One its line had no room for is not.
pub(super) fn started_beneath(key: Key, top: Key) -> bool {
    top != NONE && get(key).is_some() && LINES.get(index(key)).is_some_and(|l| l.above.iter().any(|k| k.load(Ordering::Acquire) == top))
}

/// May a line have had no room for `top`? Not known once [`TOLD`] more had its place.
fn may_be_lost(top: Key) -> bool {
    let l = &LINES[index(top)];
    let dropped = l.dropped.load(Ordering::Acquire);
    dropped & 1 << (gen_of(top) % TOLD) != 0 || l.newest.load(Ordering::Acquire).wrapping_sub(gen_of(top)) >= TOLD
}

/// Has `top` ended, and every Domain ever started beneath it? One whose end is told counts as ended: it starts nothing more.
///
/// Every place is looked at and no lock is held, as there may be thousands. A Domain is made by one that lives, so with none alive none
/// is made later; one born behind the look, by a parent that ended before the look came to it, is told by the counts [`born`] raises.
/// With such births again and again the answer is [`Beneath::Live`], and the caller asks later as for any other that lives.
pub fn beneath(top: Key) -> Beneath {
    beneath_at(top, |_| {})
}

/// [`beneath`], calling `at` before it looks at each place (host tests).
pub fn beneath_at(top: Key, mut at: impl FnMut(usize)) -> Beneath {
    let Some(own) = LINES.get(index(top)).filter(|_| top != NONE) else { return Beneath::Ended };
    let births = || {
        let short = if may_be_lost(top) { BORN_SHORT.load(Ordering::Acquire) } else { 0 };
        (own.born.load(Ordering::Acquire), short)
    };
    let mut before = births();
    for _ in 0..LOOKS {
        let found = look(top, &mut at);
        // The places were read before the counts are, and before the caller asks whether its handle is still there ([`forget`]).
        fence(Ordering::Acquire);
        let now = births();
        if found == Beneath::Live || now == before {
            return found;
        }
        before = now;
    }
    Beneath::Live
}

fn look(top: Key, at: &mut impl FnMut(usize)) -> Beneath {
    let mut found = Beneath::Ended;
    for (i, d) in DOMAINS.iter().enumerate() {
        at(i);
        let live = d.live.load(Ordering::Acquire) != 0;
        let key = key_of(i, d);
        if !live || code_of(d, key).is_some() {
            continue;
        }
        if key == top || LINES[i].above.iter().any(|k| k.load(Ordering::Relaxed) == top) {
            return Beneath::Live;
        }
        if LINES[i].lost.load(Ordering::Relaxed) & mark(top) != 0 && may_be_lost(top) {
            found = Beneath::Untold;
        }
    }
    found
}
