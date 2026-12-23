// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests of the kernel handler registry in the descriptor table.

use azos_irq::desc::{
    BindError, DescTable, Dispatch, Handler, RegisterError, Spec, UnregisterError, NEVER_DEFER, THREADABLE,
};
use std::sync::atomic::{AtomicU32, Ordering};

const N: usize = 16;
const GRACE: fn(u64) -> bool = |_| true;
const NO_GRACE: fn(u64) -> bool = |_| false;

/// A wait that gives up after a few turns.
fn short() -> impl FnMut() -> bool {
    let mut n = 0;
    move || {
        n += 1;
        n > 64
    }
}

/// Calls seen per token. Each test keeps its own tokens, so the tests may run side by side.
static RAN: [AtomicU32; 128] = [const { AtomicU32::new(0) }; 128];

fn ran(token: u32) -> u32 {
    RAN[token as usize].load(Ordering::SeqCst)
}

fn mine(token: u32) -> Option<bool> {
    RAN[token as usize].fetch_add(1, Ordering::SeqCst);
    Some(true)
}

fn not_mine(token: u32) -> Option<bool> {
    RAN[token as usize].fetch_add(1, Ordering::SeqCst);
    None
}

fn handler(token: u32, flags: u32) -> Handler {
    Handler { func: mine, token, flags }
}

fn spec() -> Spec {
    Spec { owner: 1, port: 2, epoch: 3, key: 4, cpu: 0, budgeted: false, edge: true }
}

/// A registered handler runs with its own token, and its answer comes back.
///
/// Canary `irq-desc-handler-skip-canary`: the dispatch finds the handler and does not call it, so the token is never seen.
#[test]
fn registered_handler_runs() {
    let t = DescTable::<N>::new();
    t.register(4, handler(77, 0), GRACE).expect("registered");
    assert_eq!(t.dispatch(4), Dispatch::Ran(Some(true)));
    assert_eq!(ran(77), 1);
    assert_eq!(t.delivered(4), 1);
}

/// A handler that says the line is not its own is passed on as `Ran(None)`.
#[test]
fn declined_line_is_reported() {
    let t = DescTable::<N>::new();
    t.register(2, Handler { func: not_mine, token: 99, flags: 0 }, GRACE).expect("registered");
    assert_eq!(t.dispatch(2), Dispatch::Ran(None));
    assert_eq!(ran(99), 1);
}

/// A line with nothing on it, past the table, or released again is spurious and counted.
///
/// Mutation: drop the `miss` in `run`: the count stays 0.
#[test]
fn unclaimed_line_is_spurious() {
    let t = DescTable::<N>::new();
    assert_eq!(t.dispatch(3), Dispatch::Unclaimed);
    assert_eq!(t.dispatch(N as u32 + 9), Dispatch::Unclaimed);
    t.register(3, handler(1, 0), GRACE).unwrap();
    t.unregister(3, 0, short()).unwrap();
    assert_eq!(t.dispatch(3), Dispatch::Unclaimed);
    assert_eq!(t.spurious(), 3);
}

/// A second registration is refused and the first handler stays.
///
/// Mutation: drop the `KERNEL` test in `register`: the second one overwrites and the token changes.
#[test]
fn second_register_is_busy() {
    let t = DescTable::<N>::new();
    t.register(5, handler(10, 0), GRACE).unwrap();
    assert_eq!(t.register(5, handler(11, 0), GRACE), Err(RegisterError::Busy));
    t.dispatch(5);
    assert_eq!((ran(10), ran(11)), (1, 0));
    assert_eq!(t.register(N as u32, handler(1, 0), GRACE), Err(RegisterError::Range));
}

/// A line holds a handler or a ring-3 binding, never both, and each says so to the other.
///
/// Mutation: drop the `BOUND` test in `register` or the `KERNEL` test in `bind`: the second one succeeds.
#[test]
fn line_has_one_owner() {
    let t = DescTable::<N>::new();
    t.bind(6, spec(), GRACE).unwrap();
    assert_eq!(t.register(6, handler(1, 0), GRACE), Err(RegisterError::Busy));
    assert_eq!(t.dispatch(6), Dispatch::User);
    t.register(7, handler(2, 0), GRACE).unwrap();
    assert_eq!(t.bind(7, spec(), GRACE), Err(BindError::Taken));
    assert_eq!(t.read(7), None);
}

/// `NEVER_DEFER` is the registration's own and survives it; the two flags exclude each other and undefined ones are refused.
///
/// Mutation: mark the kill switch `THREADABLE` in the registration: `handler_flags` reads 2.
#[test]
fn never_defer_is_kept() {
    let t = DescTable::<N>::new();
    t.register(8, handler(1, NEVER_DEFER), GRACE).unwrap();
    assert_eq!(t.handler_flags(8), Some(NEVER_DEFER));
    t.register(9, handler(1, THREADABLE), GRACE).unwrap();
    assert_eq!(t.handler_flags(9), Some(THREADABLE));
    assert_eq!(t.register(10, handler(1, NEVER_DEFER | THREADABLE), GRACE), Err(RegisterError::Flags));
    assert_eq!(t.register(10, handler(1, 4), GRACE), Err(RegisterError::Flags));
    assert_eq!(t.handler_flags(10), None);
}

/// A dispatch that read the handler and then lost the line to an unregister never runs it, and the unregister says a call is inside.
///
/// Canary `irq-desc-unregister-same-era-canary`: the unregister keeps the era, so the old handler still runs.
/// Mutation: drop the era comparison in `run`: the same.
#[test]
fn old_handler_never_runs() {
    let t = DescTable::<N>::new();
    t.register(11, handler(5, 0), GRACE).unwrap();
    let mut gone = None;
    let out = t.dispatch_at(11, || {
        if gone.is_none() {
            gone = Some(t.unregister(11, 0, short()));
        }
    });
    assert_eq!(gone, Some(Err(UnregisterError::Busy)), "a dispatch is inside");
    assert_eq!(out, Dispatch::Unclaimed);
    assert_eq!(ran(5), 0, "the old handler ran");
    assert!(t.quiet(11));
}

/// While a call is inside nothing new is registered, and once it is out the line is free again.
///
/// Mutation: drop the `inflight` test in `register`: the new handler is accepted over a running call.
#[test]
fn register_waits_for_calls() {
    let t = DescTable::<N>::new();
    t.register(12, handler(21, 0), GRACE).unwrap();
    let mut refused = None;
    t.dispatch_at(12, || {
        if refused.is_none() {
            let _ = t.unregister(12, 0, short());
            refused = Some(t.register(12, handler(22, 0), GRACE));
        }
    });
    assert_eq!(refused, Some(Err(RegisterError::Inside)));
    t.register(12, handler(23, 0), GRACE).expect("free once the call is out");
    t.dispatch(12);
    assert_eq!((ran(21), ran(22), ran(23)), (0, 0, 1));
}

/// Releasing a line nobody holds says so.
#[test]
fn unregister_needs_a_handler() {
    let t = DescTable::<N>::new();
    assert_eq!(t.unregister(1, 0, short()), Err(UnregisterError::Absent));
    t.bind(1, spec(), GRACE).unwrap();
    assert_eq!(t.unregister(1, 0, short()), Err(UnregisterError::Absent));
    assert!(t.read(1).is_some());
    assert_eq!(t.unregister(N as u32, 0, short()), Err(UnregisterError::Absent));
}

/// A line a handler gave back is not taken by a handler or a ring-3 owner before the grace period named at its release has ended.
///
/// Mutation: drop the `RETIRING` test in `register`: the register after the release succeeds.
#[test]
fn released_line_waits_for_grace() {
    let t = DescTable::<N>::new();
    t.register(15, handler(41, 0), GRACE).unwrap();
    t.unregister(15, 9, short()).unwrap();
    assert_eq!(t.register(15, handler(42, 0), NO_GRACE), Err(RegisterError::Retiring));
    assert_eq!(t.bind(15, spec(), NO_GRACE), Err(BindError::Retiring));
    t.register(15, handler(43, 0), |at| at == 9).expect("the grace named at the release has ended");
    t.bind(1, spec(), GRACE).unwrap();
    assert!(t.unbind(1, 1, 5));
    assert_eq!(t.register(1, handler(44, 0), NO_GRACE), Err(RegisterError::Retiring));
}

/// The wait for the calls inside holds no lock and no interrupt mask, and a ring-3 owner is refused while a call is inside.
///
/// Mutation: take the descriptor's hold around the wait in `unregister`: `locked` reads true, or the bind during the call succeeds.
#[test]
fn unregister_wait_is_unheld() {
    let t = DescTable::<N>::new();
    t.register(14, handler(45, 0), GRACE).unwrap();
    let mut held_during_wait = None;
    let mut bind_inside = None;
    t.dispatch_at(14, || {
        if held_during_wait.is_none() {
            let mut n = 0;
            let _ = t.unregister(14, 0, || {
                held_during_wait.get_or_insert(t.locked(14));
                n += 1;
                n > 4
            });
            bind_inside = Some(t.bind(14, spec(), GRACE));
        }
    });
    assert_eq!(held_during_wait, Some(false));
    assert_eq!(bind_inside, Some(Err(BindError::Inside)));
}

/// A bind the descriptor refuses leaves the binding that holds the line as it was: its owner, its era and its flags.
///
/// Mutation: write the unbind before the `inflight` test in `rebind_era`: the read after the refusal shows the line retiring.
#[test]
fn refused_rebind_keeps_the_old() {
    let t = DescTable::<N>::new();
    t.register(15, handler(34, THREADABLE), GRACE).unwrap();
    t.bind(15, spec(), GRACE).unwrap();
    let era = t.era(15);
    let mut refused = None;
    let out = t.dispatch_at(15, || {
        if refused.is_none() {
            refused = Some(t.rebind_era(15, Some(1), Spec { key: 99, ..spec() }, GRACE, u32::MAX));
        }
    });
    assert_eq!(out, Dispatch::Ran(Some(true)));
    assert_eq!(refused, Some(Err(BindError::Inside)));
    assert_eq!((t.read(15), t.era(15)), (Some(spec()), era), "the refused rebind changed the binding");
    assert!(t.rebind_era(15, Some(1), Spec { key: 99, ..spec() }, GRACE, u32::MAX).is_ok(), "and a rebind once the call is out");
}

/// An interrupt of a line no kernel handler holds counts no call inside, so it cannot make a bind of that line refuse.
///
/// Mutation: count the call in before testing for a handler in `dispatch_at`: the rebind made while the dispatch is open is `Inside`.
#[test]
fn user_line_dispatch_counts_nothing() {
    let t = DescTable::<N>::new();
    t.bind(3, spec(), GRACE).unwrap();
    let mut rebound = None;
    let out = t.dispatch_at(3, || rebound = Some(t.rebind_era(3, Some(1), Spec { key: 7, ..spec() }, GRACE, u32::MAX)));
    assert_eq!(out, Dispatch::User);
    assert!(matches!(rebound, Some(Ok(_))), "an interrupt of a ring-3 line held a bind off: {rebound:?}");
    assert!(t.quiet(3));
    assert_eq!(t.dispatch(4), Dispatch::Unclaimed);
}

/// A handler the IRQ thread may run keeps its line when the thread binds it, in either order, and is still the one dispatched.
///
/// Mutation: let `write` drop the handler's bits: the dispatch after the bind reads `User`.
#[test]
fn threaded_line_keeps_both() {
    let t = DescTable::<N>::new();
    t.register(13, handler(31, THREADABLE), GRACE).unwrap();
    t.bind(13, spec(), GRACE).expect("the thread binds beside the handler");
    assert_eq!(t.dispatch(13), Dispatch::Ran(Some(true)));
    assert_eq!(ran(31), 1);
    assert!(t.unbind(13, 1, 0));
    assert_eq!(t.dispatch(13), Dispatch::Ran(Some(true)), "the handler outlives the binding");
    t.bind(14, spec(), GRACE).unwrap();
    t.register(14, handler(32, THREADABLE), GRACE).expect("a handler beside an earlier binding");
    assert_eq!(t.register(14, handler(33, THREADABLE), GRACE), Err(RegisterError::Busy));
    assert_eq!(t.read(14), Some(spec()));
    t.unregister(14, 0, short()).unwrap();
    assert_eq!(t.read(14), Some(spec()), "the binding outlives the handler");
}

/// A refused register masks the line only when nobody holds it.
///
/// Mutation: answer true for `Busy` in `leaves_unserved`: the refused driver would mask the other driver's line.
#[test]
fn refusal_masks_only_unserved() {
    assert!(RegisterError::Range.leaves_unserved() && RegisterError::Flags.leaves_unserved());
    for e in [RegisterError::Busy, RegisterError::Retiring, RegisterError::Inside] {
        assert!(!e.leaves_unserved());
    }
    let t = DescTable::<N>::new();
    t.register(3, handler(61, 0), GRACE).unwrap();
    let e = t.register(3, handler(62, 0), GRACE).unwrap_err();
    assert!(!e.leaves_unserved());
    assert_eq!(t.dispatch(3), Dispatch::Ran(Some(true)), "the first driver is still served");
}
