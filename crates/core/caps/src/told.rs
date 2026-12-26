// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which server of a live update a handle was told to (Kconfig `DRIVER_SWAP`).
//!
//! From the join on an old server and its successor have one table, and only the last of a Domain takes the table with it. So the old
//! one, as it exits, closes what is its own: every capability whose handle it was told and its successor does not name too. A handle
//! that no server was told, as that of a call's capability while the call waits, is nobody's and stays.
//!
//! The successor starts from the same image and row, so the handles of its seed are those of the old one. What both name by one handle,
//! from before the join ([`keep_for_successor`]) or because one found what the other was told ([`note`]), is neither's own. The next
//! live update asks again.
//!
//! Nothing here is a right: a handle is judged by its slot alone, and one word is said of one generation of it. What is said changes
//! under the lock of the table.

use core::sync::atomic::Ordering::Relaxed;

use azos_sched::group::proc_tid;

use super::{slot_word, ty, CapHandle, CapPerms, CapSlotCell, CapTable};
use crate::cap_store::{close_lease_when, close_when, named_besides, read_table, with_table};

/// In place of a TID: told to a server and to its successor.
const BOTH: u32 = u32::MAX;

impl CapTable {
    /// 0 for nobody. The generation tells what was said of the capability the slot had before.
    fn told_to(&self, h: CapHandle) -> u32 {
        let said = self.told(h.slot() as usize).map_or(0, |t| t.load(Relaxed));
        if said >> 32 == u64::from(h.generation()) { said as u32 } else { 0 }
    }

    /// The caller holds the table's lock.
    fn tell(&self, h: CapHandle, who: u32) {
        if self.peek_word(h).is_none() {
            return;
        }
        if let Some(t) = self.told(h.slot() as usize) {
            t.store(u64::from(h.generation()) << 32 | u64::from(who), Relaxed);
        }
    }

    /// The first handle from slot `from` on that was told to one `asked` takes.
    fn next_told(&self, from: usize, asked: impl Fn(u32) -> bool) -> Option<CapHandle> {
        self.live().filter(|&(i, c)| i >= from && CapSlotCell::w_occupied(c.word())).find_map(|(i, c)| {
            let h = handle_at(i, c.word())?;
            asked(self.told_to(h)).then_some(h)
        })
    }

    /// Does a capability name the endpoint `object`? One that was told to `but` alone does not count.
    fn names_endpoint(&self, object: u32, but: Option<u32>) -> bool {
        self.live().any(|(i, c)| {
            let w = c.word();
            CapSlotCell::w_ty_is(w, ty::ENDPOINT)
                && CapSlotCell::w_resource(w) == object
                && !but.is_some_and(|who| handle_at(i, w).is_some_and(|h| self.told_to(h) == who))
        })
    }
}

fn handle_at(i: usize, w: u64) -> Option<CapHandle> {
    CapHandle::pack_checked(slot_word::ty(w), u32::from(CapSlotCell::w_generation(w)), u32::try_from(i).ok()?)
}

/// The process of `tid` is told `h`, a handle of its table. `false`: the capability went before it was told, with the other server.
///
/// Mutants `swap-old-takes-back`, `swap-found-goes`.
pub fn note(tid: u32, h: CapHandle) -> bool {
    let who = proc_tid(tid);
    let said = read_table(tid, |t| t.peek_word(h).map(|_| t.told_to(h))).flatten();
    if said.is_some_and(|w| w == who || w == BOTH) {
        return true;
    }
    with_table(tid, |t| {
        let held = t.peek_word(h).is_some();
        if held {
            let said = t.told_to(h);
            t.tell(h, if said == 0 || said == who { who } else { BOTH });
        }
        held
    }) == Some(true)
}

/// What `find` finds in the table of `tid`, told to it. It looks again when an old server closed that on its exit before it was told.
///
/// Mutant `swap-found-not-sought`.
pub(crate) fn found<E>(tid: u32, find: impl Fn() -> Result<CapHandle, E>) -> Result<CapHandle, E> {
    loop {
        let h = find()?;
        if note(tid, h) {
            return Ok(h);
        }
    }
}

/// The successor `new`, still with its own table and before its first instruction, is about to join the Domain of `old`: what each names
/// by the same handle stays when `old` exits, and `old` stays with it all when the join is given up.
///
/// Mutants `swap-any-name-kept`, `swap-name-kept-for-ever`, `swap-failed-takes-seed`.
pub fn keep_for_successor(old: u32, new: u32) {
    let who = proc_tid(old);
    let mut from = 0;
    while let Some(h) = read_table(old, |t| t.next_told(from, |w| w == who || w == BOTH)).flatten() {
        from = h.slot() as usize + 1;
        let named = |tid| read_table(tid, |t| t.peek_stored(h)).flatten().map(|(kind, _, object)| (kind, object));
        let same = named(new).is_some_and(|n| named(old) == Some(n));
        let _ = with_table(old, |t| t.tell(h, if same { BOTH } else { who }));
    }
}

/// `tid` exits from a Domain that lives on: it closes what is its own. A thread that ends has nothing of its own.
///
/// An endpoint it served went on to the successor with its clients, and the capability to serve it is [`close_unreached`]'s to ask about.
/// What the successor finds first is no longer its own, so that is asked again under the lock that closes.
///
/// Mutants `swap-handles-left`, `swap-waiting-closed`, `swap-served-closed`, `swap-close-unasked`.
pub(crate) fn close_own(tid: u32) {
    if proc_tid(tid) != tid {
        return;
    }
    let mut from = 0;
    while let Some(h) = read_table(tid, |t| t.next_told(from, |w| w == tid)).flatten() {
        from = h.slot() as usize + 1;
        match read_table(tid, |t| t.peek_stored(h)).flatten() {
            Some((ty::ENDPOINT, perms, _)) if perms.contains(CapPerms::READ) => {}
            Some((ty::FILE_MAP, ..)) => close_lease_when(tid, h, |t| t.told_to(h) == tid),
            Some((kind, ..)) => {
                let _ = close_when(tid, h, kind, |t| t.told_to(h) == tid);
            }
            None => {}
        }
    }
}

/// After [`close_own`]: what is left of `tid`'s own are the capabilities to serve the endpoints that went on. One with no other capability
/// anywhere is served for nobody, once `idle` says that no call is in it: `end` ends it, and the capability is closed. The others wait for
/// the next live update, which asks again.
///
/// Mutants `swap-unreached-kept`, `swap-clients-unasked`, `swap-served-forgotten`.
pub fn close_unreached(tid: u32, idle: impl Fn(u32) -> bool, end: impl Fn(u32)) {
    if proc_tid(tid) != tid || !azos_sched::domain_shared(tid) {
        return;
    }
    let mut from = 0;
    while let Some(h) = read_table(tid, |t| t.next_told(from, |w| w == tid)).flatten() {
        from = h.slot() as usize + 1;
        let Some((ty::ENDPOINT, _, object)) = read_table(tid, |t| t.peek_stored(h)).flatten() else { continue };
        let reached = named_besides(tid, |t, own| t.names_endpoint(object, own.then_some(tid)));
        if reached || !idle(object) {
            let _ = with_table(tid, |t| t.tell(h, BOTH));
        } else if close_when(tid, h, ty::ENDPOINT, |t| t.told_to(h) == tid).is_some() {
            end(object);
        }
    }
}
