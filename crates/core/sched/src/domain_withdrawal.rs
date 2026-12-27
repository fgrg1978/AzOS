// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The order that a Domain, and those beneath it, take back what they lent when they end (`STOP_WITHDRAW`). The order is named by the
//! Domain it was given on and stays on every one it reached: on the children of one that ended, which hang elsewhere by then, and on
//! those they start later.

use super::*;

/// How far an order got.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Withdrawal {
    /// A Domain it reached lives.
    Open,
    /// All ended, and what they lent is being taken back or was.
    Ended,
    /// All ended, and one had handed something on that nothing takes back ([`left_loans`]).
    LoansLeft,
}

/// The slot `key` had, while no other Domain took it.
pub(super) fn slot(key: Key) -> Option<&'static Domain> {
    let d = DOMAINS.get(index(key))?;
    (key != NONE && d.gen.load(Ordering::Acquire) == gen_of(key)).then_some(d)
}

fn order_of(d: &Domain) -> Key {
    d.order.load(Ordering::Acquire)
}

/// Give the order on `top` and, with `subtree`, on all beneath it. One that closed its table already ended as a close. In one hold of
/// [`LIFECYCLE`], which a create takes too: a child made before is seen here, and one made after has its parent's order.
///
/// Two orders that meet become one, named by the higher: each is over when both are, and neither reaches more than it did. `meet` hears
/// the name that is no more and the one it goes by now, after no Domain has the old one.
pub fn order_withdrawal(top: Key, subtree: bool, meet: &mut dyn FnMut(Key, Key)) {
    let _g = LIFECYCLE.lock();
    let Some(first) = get(top).filter(|d| !d.closed.load(Ordering::Relaxed)) else { return };
    let order = match order_of(first) {
        NONE => top,
        above => above,
    };
    first.order.store(order, Ordering::Release);
    for (i, d) in DOMAINS.iter().enumerate() {
        if !subtree || d.live.load(Ordering::Relaxed) == 0 || d.closed.load(Ordering::Relaxed) || !within(key_of(i, d), top) {
            continue;
        }
        let old = order_of(d);
        if old != NONE && old != order {
            for x in DOMAINS.iter().filter(|x| order_of(x) == old) {
                x.order.store(order, Ordering::Release);
            }
            if slot(old).is_none_or(|d| d.loans_left.load(Ordering::Relaxed)) {
                left_loans(order);
            }
            d.order.store(order, Ordering::Release);
            meet(old, order);
        }
        d.order.store(order, Ordering::Release);
    }
}

/// Was an order given on `key`, the Domain that had the place `d`?
pub(super) fn was_ordered(key: Key, d: &Domain) -> bool {
    order_of(d) == key && key != NONE
}

/// The last member of `key` closes its table now. `true`: under an order, so what it lent goes. Every order after this comes too late.
pub fn close_out(key: Key) -> bool {
    let _g = LIFECYCLE.lock();
    let Some(d) = slot(key) else { return false };
    d.closed.store(true, Ordering::Relaxed);
    order_of(d) != NONE
}

/// Has `key` members, and its table not been closed ([`close_out`])? Who claims a table asks under that table's lock, which its last
/// member takes after closing it.
pub fn keeps_table(key: Key) -> bool {
    get(key).is_some_and(|d| !d.closed.load(Ordering::Relaxed))
}

/// The order the Domain `key` ends under. Asked without a lock.
pub fn order_on(key: Key) -> Option<Key> {
    slot(key).map(order_of).filter(|&o| o != NONE)
}

/// `key`, which closes its table, handed on what no end of it takes back. Before its last member leaves. Kept with who names its order.
pub fn left_loans(key: Key) {
    if let Some(d) = order_on(key).and_then(slot) {
        d.loans_left.store(true, Ordering::Release);
    }
}

/// How far the order given on `top` got, and the name it goes by. `None`: none was given, or another Domain has its place.
pub fn withdrawal(top: Key) -> Option<(Withdrawal, Key)> {
    let _g = LIFECYCLE.lock();
    let order = order_of(slot(top)?);
    if order == NONE {
        return None;
    }
    let how = if DOMAINS.iter().any(|d| order_of(d) == order && d.live.load(Ordering::Acquire) != 0) {
        Withdrawal::Open
    } else if slot(order).is_none_or(|d| d.loans_left.load(Ordering::Acquire)) {
        // One whose place another Domain has cannot say that none was left.
        Withdrawal::LoansLeft
    } else {
        Withdrawal::Ended
    };
    Some((how, order))
}

/// Does a stop of `top` reach the Domain `key`? With `subtree` all beneath it, those that hang elsewhere since their parent ended
/// (what their line keeps, as for a wait), and those an order on it reached, which its line may have had no room for.
pub fn stop_reaches(key: Key, top: Key, subtree: bool) -> bool {
    key == top && get(key).is_some()
        || subtree && (within(key, top) || super::line::started_beneath(key, top) || get(key).is_some_and(|d| order_of(d) == top))
}
