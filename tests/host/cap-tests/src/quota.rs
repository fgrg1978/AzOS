// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Charged at the gate with one CAS. A stop is never refused. A refusal names the caveat in `Rule::CapQuota`.

use super::*;
use crate::cap::targets::Port;
use crate::cap::{caveat, quota, Caveat, Caveats, Stamp, QUOTA_OVERRUN, QUOTA_SPENT};
use azos_decision::{Record, Rule, Verdict};

fn cav(list: &[(u8, u64)]) -> Caveats {
    list.iter().fold(Caveats::NONE, |c, &(k, a)| c.with(Caveat::new(k, a)).expect("a known kind"))
}

fn table_with(list: &[(u8, u64)]) -> (Box<crate::cap::CapTable>, CapHandle) {
    crate::cap::set_clock(clock);
    let t = Box::new(crate::cap::CapTable::empty());
    let w = Warrant { caveats: cav(list), ..Warrant::ROOT };
    let h = t.grant_warranted(ty::PORT, CapPerms::RW_DELEGATE, 7, CapExt::NONE, w).expect("a free slot and block");
    (t, h)
}

fn use_plain(t: &crate::cap::CapTable, h: CapHandle) -> Result<u32, CapError> {
    t.get(Cap::<Port>::from_raw(h), CapPerms::READ)
}

fn records(since: u64) -> Vec<Record> {
    let mut v = Vec::new();
    azos_decision::for_each(|x| {
        if x.seq > since && x.rule == Rule::CapQuota as u8 {
            v.push(*x);
        }
    });
    v
}

fn last_seq() -> u64 {
    let mut s = 0;
    azos_decision::for_each(|x| s = s.max(x.seq));
    s
}

/// The record's first number: caveat kind, index and cause.
fn what(r: &Record) -> (u64, u64, u64) {
    (r.n[0] & 0xff, r.n[0] >> 8 & 0xff, r.n[0] >> 16 & 0xff)
}

fn ms(n: u64) -> u64 {
    n * 1_000_000
}

/// The arithmetic of the two units: a count goes down to 0 and stays; a
/// window refills to its limit when its index changes and not before, and
/// the index of a later window refills it whatever `left` said.
/// **Canary** (`quota-window-no-refill-canary`): `fresh` returns `arg`
/// unchanged and the refill assertion is red.
#[test]
fn a_window_refills_when_its_index_changes_and_a_count_never_does() {
    assert_eq!(quota::take(quota::count(1).unwrap(), 0), Some(0));
    assert_eq!(quota::take(0, 0), None);
    assert_eq!(quota::left(quota::count(5).unwrap(), 1 << 40), 5, "a count has no clock");
    let w = quota::window(3, 2); // 3 effects per 4 ms
    assert_eq!(quota::limit(w), 3);
    let mut a = w;
    for left in (0..3).rev() {
        a = quota::take(a, 1).unwrap();
        assert_eq!(quota::left(a, 1), left);
    }
    assert_eq!(quota::take(a, 3), None, "ms 3 is still the window of ms 1");
    assert_eq!(quota::left(a, 4), 3, "ms 4 starts the next window");
    let b = quota::take(a, 4).unwrap();
    assert_eq!(quota::left(b, 4), 2);
    assert_eq!(quota::left(b, 7), 2);
    assert_eq!(quota::left(b, 8), 3);
}

/// Every use that passes takes one count; the use past the quota is refused
/// `Revoked` and leaves a record naming the caveat (kind, index, cause, what
/// it had left). A quota beside another caveat is the second caveat: the
/// index says which.
/// **Canary.** Arm the silent canary (`skipping_the_record_is_caught`) or make
/// `gate` stop charging: the refusal assertion is red.
#[test]
fn a_use_takes_one_count_and_the_spent_quota_refuses_with_a_record() {
    let _g = wguard();
    let (t, h) = table_with(&[(caveat::EXPIRY, u64::MAX), (caveat::QUOTA, 2)]);
    let since = last_seq();
    assert_eq!(use_plain(&t, h), Ok(7));
    assert_eq!(use_plain(&t, h), Ok(7));
    assert!(records(since).is_empty(), "a use that passes leaves no record");
    assert_eq!(use_plain(&t, h), Err(CapError::Revoked));
    let r = records(since);
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(what(&r[0]), (caveat::QUOTA as u64, 1, QUOTA_SPENT), "the second caveat of the list");
    assert_eq!(r[0].verdict, Verdict::Refuse as u8);
    assert_eq!((r[0].n[1], r[0].n[2]), (0, 0), "nothing left, a count has no window");
}

/// A budget of effects per window, charged at the gate: the budget is the
/// window's, a refusal names the window's limit, and the next window is full.
#[test]
fn a_window_quota_counts_per_window_at_the_gate() {
    let _g = wguard();
    let (t, h) = table_with(&[(caveat::QUOTA, quota::window(2, 4))]); // 2 per 16 ms
    let since = last_seq();
    NOW.store(ms(1), Ordering::SeqCst);
    assert_eq!(use_plain(&t, h), Ok(7));
    assert_eq!(use_plain(&t, h), Ok(7));
    assert_eq!(use_plain(&t, h), Err(CapError::Spent), "the third in the window");
    let r = records(since);
    assert_eq!((r.len(), r[0].n[2]), (1, 2), "the record names the window's budget: {r:?}");
    NOW.store(ms(15), Ordering::SeqCst);
    assert_eq!(use_plain(&t, h), Err(CapError::Spent), "still the first window");
    NOW.store(ms(16), Ordering::SeqCst);
    assert_eq!(use_plain(&t, h), Ok(7), "the next window is full");
    assert_eq!(use_plain(&t, h), Ok(7));
    assert_eq!(use_plain(&t, h), Err(CapError::Spent));
}

/// A stop is never refused by a quota: a `Safe` effect takes nothing, goes
/// through a spent quota, and the overrun is recorded (verdict `Admit`); a
/// reversible effect is refused with its own record.
/// **Canary** (`quota-stop-refused-canary`): a stop is charged like any
/// effect: the stop assertion is red.
#[test]
fn a_safe_effect_is_never_refused_by_a_spent_quota() {
    let _g = wguard();
    let (t, h) = table_with(&[(caveat::QUOTA, quota::window(1, 10))]);
    let since = last_seq();
    NOW.store(ms(1), Ordering::SeqCst);
    assert_eq!(t.charge_effect(h, false), Ok(()), "the one reversible effect of the window");
    assert_eq!(t.charge_effect(h, false), Err(CapError::Spent), "a spent window");
    assert_eq!(t.charge_effect(h, true), Ok(()), "the stop goes through the spent quota");
    let r = records(since);
    assert_eq!(r.len(), 2, "{r:?}");
    assert_eq!((what(&r[0]).2, r[0].verdict), (crate::cap::QUOTA_WINDOW, Verdict::Refuse as u8));
    // The overrun is the second event: the table records at powers of two, so
    // the third is the next one written; make it the second by a fresh table.
    let (u, uh) = table_with(&[(caveat::QUOTA, quota::count(1).unwrap())]);
    let since = last_seq();
    assert_eq!(u.charge_effect(uh, false), Ok(()));
    assert_eq!(u.charge_effect(uh, true), Ok(()), "a stop through a spent count");
    let r = records(since);
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!((what(&r[0]), r[0].verdict), ((caveat::QUOTA as u64, 0, QUOTA_OVERRUN), Verdict::Admit as u8));
    // Nothing was taken by the stops: the quota is as the reversible effects left it.
    assert_eq!(u.charge_effect(uh, false), Err(CapError::Revoked));
}

/// An op declared `#[idempotent]` is not charged and not refused, and an
/// interface whose effects are charged one by one takes nothing for the call.
/// **Canary.** Let `charge_hosted` ignore `idempotent`: the first assertion is red.
#[test]
fn an_idempotent_op_is_not_charged() {
    let _g = wguard();
    let (t, h) = table_with(&[(caveat::QUOTA, quota::count(1).unwrap())]);
    for _ in 0..10 {
        assert_eq!(t.charge_hosted(h, || true, || false), Ok(()), "a query takes nothing");
    }
    assert_eq!(t.charge_hosted(h, || false, || true), Ok(()), "per-effect interface: the call is free");
    assert_eq!(t.charge_hosted(h, || false, || false), Ok(()), "the one use is still there");
    assert_eq!(t.charge_hosted(h, || false, || false), Err(CapError::Revoked));
    assert_eq!(t.charge_hosted(h, || true, || false), Ok(()), "a query is not refused by a spent quota either");
}

/// The first resolve of a call (`get_call`) neither charges nor refuses a
/// quota, and says one may be pending: whoever finds the destination charges.
#[test]
fn the_first_resolve_of_a_call_leaves_the_quota_to_the_destination() {
    let _g = wguard();
    let (t, h) = table_with(&[(caveat::QUOTA, quota::count(1).unwrap())]);
    let c = Cap::<Port>::from_raw(h);
    for _ in 0..3 {
        assert_eq!(t.get_call(c, CapPerms::READ), Ok((7, true)));
    }
    assert_eq!(t.charge_call(h), Ok(()));
    assert_eq!(t.charge_call(h), Err(CapError::Revoked));
    let (p, ph) = table_with(&[]);
    assert_eq!(p.get_call(Cap::<Port>::from_raw(ph), CapPerms::READ), Ok((7, false)), "no caveat, nothing pending");
}

/// Only a quota is owed: a deadline and the other caveats were judged by the resolve, and cost the call no lock.
#[test]
fn only_a_quota_is_owed() {
    let _g = wguard();
    let far = (caveat::EXPIRY, u64::MAX);
    let lowers = (caveat::DECLASSIFY, 1);
    for (list, owed, warrant) in [
        (&[far][..], false, false),
        (&[far, lowers], false, true),
        (&[far, (caveat::QUOTA, quota::count(1).unwrap())], true, false),
    ] {
        let (t, h) = table_with(list);
        assert_eq!(t.get_call(Cap::<Port>::from_raw(h), CapPerms::READ), Ok((7, owed)));
        assert_eq!(t.declassifies(h), Some(warrant));
        t.delete_raw(h);
        assert_eq!(t.declassifies(h), None);
    }
}

/// A capability closed while its caveats are read has none of them to show: it is gone, and not one without a warrant.
#[test]
fn caveats_of_a_closed_slot() {
    let _g = wguard();
    let (t, h) = table_with(&[(caveat::DECLASSIFY, 1)]);
    let t: &'static crate::cap::CapTable = Box::leak(t);
    crate::cap::between_loads::set_late(move || assert!(t.delete_raw(h)));
    assert_eq!(t.declassifies(h), None);
    assert!(crate::cap::between_loads::ran_late());
}

/// Concurrent users never spend more than the quota: eight threads hammer
/// one slot with a quota of 1000; exactly 1000 uses pass.
#[test]
fn concurrent_users_never_overspend() {
    let _g = wguard();
    let (t, h) = table_with(&[(caveat::QUOTA, quota::count(1000).unwrap())]);
    let ok = std::sync::atomic::AtomicU32::new(0);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                for _ in 0..500 {
                    if use_plain(&t, h).is_ok() {
                        ok.fetch_add(1, Ordering::SeqCst);
                    }
                }
            });
        }
    });
    assert_eq!(ok.load(Ordering::SeqCst), 1000);
}

/// The same, made deterministic: a second user takes the last count between
/// the first's look and its take. The take is one compare-and-swap, so the
/// first is refused.
/// **Canary** (`quota-racy-canary`): the take is a load and a store, and both pass.
#[test]
fn a_use_that_loses_the_last_count_to_another_is_refused() {
    let _g = wguard();
    let (t, h) = table_with(&[(caveat::QUOTA, quota::count(1).unwrap())]);
    let t: &'static crate::cap::CapTable = Box::leak(t);
    crate::cap::between_loads::set(move || {
        assert_eq!(t.charge_use(h), Ok(()), "the other user takes the last count");
    });
    let first = t.charge_use(h);
    assert!(crate::cap::between_loads::ran());
    assert_eq!(first, Err(CapError::Revoked), "the other user's take came first");
}

/// **Two quotas are taken all or none**: a use that loses the last count of
/// one to another user gives back what it took from the other.
///
/// **Canary.** Drop the give-back in `take_quotas`: the first quota reads 3.
#[test]
fn quotas_taken_all_or_none() {
    let _g = wguard();
    let (t, h) = table_with(&[(caveat::QUOTA, quota::count(5).unwrap()), (caveat::QUOTA, quota::count(1).unwrap())]);
    let t: &'static crate::cap::CapTable = Box::leak(t);
    crate::cap::between_loads::set(move || {
        assert_eq!(t.charge_use(h), Ok(()), "the other user takes one of each");
    });
    let first = t.charge_use(h);
    assert!(crate::cap::between_loads::ran());
    assert_eq!(first, Err(CapError::Revoked), "the second quota is spent");
    let left = t.warrant_of(h).expect("live").caveats.as_slice()[0].arg;
    assert_eq!(quota::left(left, 0), 4, "only the other user's use is gone from the first");
}

/// **A use by resource charges the capability that passed, and only it**; the
/// presence probe beside it charges nothing.
///
/// **Canary.** Let `use_kind_resource_uncontained` ask `Probe::Held`: the
/// third use reads `true`.
#[test]
fn resource_use_charges_one_cap() {
    let _g = wguard();
    crate::cap::set_clock(clock);
    let t = crate::cap::CapTable::empty();
    let w = Warrant { caveats: cav(&[(caveat::QUOTA, quota::count(1).unwrap())]), ..Warrant::ROOT };
    for _ in 0..2 {
        t.grant_warranted(ty::LAUNCH, CapPerms::EXEC, 9, CapExt::NONE, w).expect("a free slot and block");
    }
    let held = || t.holds_kind_resource_uncontained(ty::LAUNCH, 9, CapPerms::EXEC);
    let used = || t.use_kind_resource_uncontained(ty::LAUNCH, 9, CapPerms::EXEC, None);
    assert!(held() && held(), "presence takes no count");
    assert!(used(), "the first capability's use");
    assert!(used(), "the second's: the first is spent");
    assert!(!used(), "both are spent");
    assert!(!held());
}

/// **`hosted_view` holds a gated warrant to the resolve's checks at its own
/// load**, not only at the resolve before it.
///
/// **Canary.** Drop the gate from `hosted_view`: the lapsed line reads `Ok`.
#[test]
fn hosted_view_refuses_lapsed_warrant() {
    let _g = wguard();
    let (t, h) = table_with(&[(caveat::EXPIRY, 0)]);
    assert_eq!(t.hosted_view(h).map(|v| v.gated), Err(CapError::Revoked));
    let (u, uh) = table_with(&[(caveat::QUOTA, quota::count(1).unwrap())]);
    assert_eq!(u.hosted_view(uh).map(|v| v.gated), Ok(true), "a live warrant is viewed");
}

#[test]
fn hosted_possession_asks_the_gate() {
    let _g = wguard();
    crate::cap::set_clock(clock);
    let t = Box::new(crate::cap::CapTable::empty());
    let hold = |kind, list: &[(u8, u64)]| {
        t.grant_warranted(kind, CapPerms::WRITE, 9, CapExt::NONE, Warrant { caveats: cav(list), ..Warrant::ROOT }).expect("a slot")
    };
    let admits = |h, op| t.hosted_admits(h, CapPerms::WRITE, op);
    let plain = hold(ty::ENDPOINT, &[]);
    assert!(admits(plain, 3) && admits(plain, 0), "no mask: every method and no method");
    assert!(!t.hosted_admits(plain, CapPerms::RW, 3), "a right it lacks");
    let masked = hold(ty::ENDPOINT, &[(caveat::OP_MASK, 0b110)]);
    assert_eq!([1, 2, 3, 0, 64, u16::MAX].map(|op| admits(masked, op)), [true, true, false, false, false, false]);
    let lapsed = hold(ty::ENDPOINT, &[(caveat::EXPIRY, 0)]);
    assert!(!admits(lapsed, 3), "expired");
    assert!(!admits(hold(ty::PORT, &[]), 3), "not an endpoint");
    assert!(t.delete_raw(plain));
    assert!(!admits(plain, 3), "closed");
}

#[test]
fn usable_lookup_skips_expired() {
    let _g = wguard();
    let (t, lapsed) = table_with(&[(caveat::EXPIRY, 0)]);
    let find = || t.usable_where(ty::PORT, |r, _, p| r == 7 && p.contains(CapPerms::READ));
    assert_eq!(t.lookup_where(ty::PORT, |r, _, _| r == 7), Some(lapsed), "it is still in the table");
    assert_eq!(find(), None);
    let live = t.grant_warranted(ty::PORT, CapPerms::READ, 7, CapExt::NONE, Warrant::ROOT).expect("a slot");
    assert_eq!(find(), Some(live));
}

/// With the record skipped, a refusal leaves none: a test that passes with it
/// armed checks nothing.
#[test]
fn skipping_the_record_is_caught() {
    let _g = wguard();
    let (t, h) = table_with(&[(caveat::QUOTA, quota::count(1).unwrap())]);
    let since = last_seq();
    crate::cap::canary_quota_silent(true);
    assert_eq!(use_plain(&t, h), Ok(7));
    assert_eq!(use_plain(&t, h), Err(CapError::Revoked));
    crate::cap::canary_quota_silent(false);
    assert!(records(since).is_empty(), "the refusal was still refused, and said nothing");
}

/// A copy shares the quota out, it does not duplicate it: a DUP of a count
/// quota takes the source's whole count (the source is spent, the copy has
/// it), a second copy is refused, and the budget the two hold together is the
/// one the source had. A window quota is a rate and cannot be copied.
/// **Canary** (`quota-copy-no-debit-canary`): the copy gets the count and the
/// source keeps it: both spend it, the second copy is made.
#[test]
fn a_copy_takes_the_sources_quota_and_n_copies_do_not_multiply_it() {
    let _g = wguard();
    let (a, b, c) = (wtask(50), wtask(51), wtask(52));
    let w = |q| Warrant { caveats: cav(&[(caveat::QUOTA, q)]), ..Warrant::ROOT };
    let src = root_with(&a, CapPerms::RW_DELEGATE, 6, w(quota::count(3).unwrap()));
    let first = dup(&a, &b, src).expect("the first copy");
    let left = |t: &Task, h| cap_store::with_table(t.tid, |tb| tb.warrant_of(h)).flatten().unwrap().caveats.as_slice()[0].arg;
    assert_eq!(left(&b, first), 3, "the copy holds the count");
    assert_eq!(left(&a, src), 0, "the source gave it");
    assert_eq!(dup(&a, &c, src), Err(CapError::Revoked), "a second copy of a spent source");
    let mut spent = 0;
    for h in [(&a, src), (&b, first)] {
        while cap_store::get(h.0.tid, Cap::<Port>::from_raw(h.1), CapPerms::READ).is_ok() {
            spent += 1;
        }
    }
    assert_eq!(spent, 3, "the two together spend what the source had");
    // A window quota cannot be copied; a cap with no quota copies as before.
    let win = root_with(&a, CapPerms::RW_DELEGATE, 7, w(quota::window(2, 4)));
    assert_eq!(dup(&a, &c, win), Err(CapError::MissingPerms));
    let none = root_with(&a, CapPerms::RW_DELEGATE, 8, Warrant::ROOT);
    assert!(dup(&a, &c, none).is_ok() && dup(&a, &b, none).is_ok());
}

/// **An undone message gives a copy's uses back**: those the copy did not spend, once, and none that the message put on the copy itself.
///
/// **Canary (mutant `undone-copy-keeps-quota`).** The sender keeps its capability with no use left.
#[test]
fn undone_copy_returns_its_uses() {
    let _g = wguard();
    let (a, b) = (wtask(50), wtask(51));
    let left = |t: &Task, h| cap_store::with_table(t.tid, |tb| tb.warrant_of(h)).flatten().unwrap().caveats.as_slice()[0].arg;
    for (spent, narrow) in [(0, Caveats::NONE), (1, Caveats::NONE), (0, cav(&[(caveat::QUOTA, 2)]))] {
        let w = Warrant { caveats: cav(&[(caveat::QUOTA, quota::count(3).unwrap())]), ..Warrant::ROOT };
        let src = root_with(&a, CapPerms::RW_DELEGATE, 6, w);
        let xs = [cap_store::CapXfer { caveats: narrow, ..cap_store::CapXfer::new(src, true) }];
        let mut got = [azos_abi::cap::CAP_NULL; 1];
        assert_eq!(cap_store::move_caps(a.tid, b.tid, &xs, true, &mut got), Ok(1));
        assert_eq!(left(&a, src), 0);
        for _ in 0..spent {
            assert!(cap_store::get(b.tid, Cap::<Port>::from_raw(got[0]), CapPerms::READ).is_ok());
        }
        let mut back = [azos_abi::cap::CAP_NULL; 1];
        assert_eq!(cap_store::undo_move_caps(a.tid, b.tid, &xs, &got, &mut back), 0);
        assert_eq!((left(&a, src), cap_store::occupied(b.tid)), (3 - spent, 0));
        // The handle names nothing any more: nothing goes back twice.
        let _ = cap_store::undo_move_caps(a.tid, b.tid, &xs, &got, &mut back);
        assert_eq!(left(&a, src), 3 - spent);
    }
}

/// The same for the badged mint (`mint_badged_issued`): the copy takes the count.
#[test]
fn a_badged_mint_takes_the_sources_quota() {
    use crate::cap::targets::Endpoint;
    let _g = wguard();
    host_needs!(crate::cap::SLOT_EXT, "CONFIG_CAP_SLOT_EXT=y");
    let t = Box::new(crate::cap::CapTable::empty());
    let h = t
        .grant_warranted(
            ty::ENDPOINT,
            CapPerms::WRITE.union(CapPerms::DUP),
            9,
            CapExt::NONE,
            Warrant { caveats: cav(&[(caveat::QUOTA, quota::count(5).unwrap())]), ..Warrant::ROOT },
        )
        .unwrap();
    let m = t.mint_badged_issued(1, h, 7, CapPerms::WRITE, 0, &Caveats::NONE, Stamp::NONE).expect("the copy");
    let arg = |h| t.warrant_of(h).unwrap().caveats.as_slice()[0].arg;
    assert_eq!((arg(m), arg(h)), (5, 0));
    assert_eq!(t.mint_badged_issued(1, h, 8, CapPerms::WRITE, 0, &Caveats::NONE, Stamp::NONE), Err(CapError::Revoked));
    let _ = Cap::<Endpoint>::from_raw(m);
}

/// What a hosted call asks of a capability with no warrant gate is one test of
/// its slot word: the two questions `charge_hosted` carries as closures (is the
/// op idempotent, is it charged per effect) are never asked, and
/// `hosted_view` reads what `admit` needs from one slot lookup, equal to the
/// three reads it replaces.
/// **Canary** (`quota-hosted-eager-canary`): both are asked first.
#[test]
fn a_call_through_a_capability_with_no_gate_asks_nothing() {
    let _g = wguard();
    let (plain, ph) = table_with(&[]);
    assert_eq!(plain.charge_hosted(ph, || panic!("asked"), || panic!("asked")), Ok(()));
    let v = plain.hosted_view(ph).expect("live");
    assert_eq!((v.gated, v.ops, Some(v.ext)), (false, u64::MAX, plain.ext_of(ph)));
    assert_eq!(Some((v.rights, v.ext)), plain.peek_raw(ph).map(|(_, p, _)| p).zip(plain.ext_of(ph)));
    let (gated, gh) = table_with(&[(caveat::OP_MASK, 0b110), (caveat::QUOTA, quota::count(1).unwrap())]);
    let g = gated.hosted_view(gh).expect("live");
    assert_eq!((g.gated, g.ops), (true, gated.hosted_op_mask(gh)));
    assert_eq!(g.ops, 0b110);
    assert_eq!(gated.hosted_view(CapHandle::pack_checked(ty::PORT, 9, 200).expect("handle fields fit")).map(|v| v.gated), Err(CapError::Stale), "not live");
}

/// A window's index is 25 bits and wraps: past 2^25 windows the budget is still
/// the window's (two takes, the third refused), not refilled on every take; and
/// a count that needs bit 63 is refused, not turned into a window.
/// **Canary** (`quota-window-index-unmasked-canary`): the index is not cut, never
/// equals the stored one and every take refills: the third take passes.
#[test]
fn a_window_index_past_its_25_bits_still_counts_and_a_count_cannot_be_a_window() {
    let w = quota::window(2, 0); // 2 effects per millisecond
    let late = (1u64 << 25) + 7;
    let a = quota::take(w, late).unwrap();
    let a = quota::take(a, late).unwrap();
    assert_eq!(quota::take(a, late), None, "the third in the same window past the wrap");
    assert_eq!(quota::count(5), Some(5));
    assert_eq!(quota::count(1 << 63), None);
    assert_eq!(quota::count(u64::MAX), None);
}

/// A spent window answers `Spent` (the next window refills it) and
/// a record with cause 2; a spent count answers `Revoked` (`-ECAPSTALE`) with
/// cause 1; the refusal code of `khost` follows.
#[test]
fn spent_window_not_revoked() {
    let _g = wguard();
    let (t, h) = table_with(&[(caveat::QUOTA, quota::window(1, 10))]);
    let since = last_seq();
    NOW.store(ms(1), Ordering::SeqCst);
    assert_eq!(use_plain(&t, h), Ok(7));
    assert_eq!(use_plain(&t, h), Err(CapError::Spent));
    assert_eq!(t.charge_use(h), Err(CapError::Spent));
    let r = records(since);
    assert_eq!(what(&r[0]), (caveat::QUOTA as u64, 0, crate::cap::QUOTA_WINDOW), "{r:?}");
    let (c, ch) = table_with(&[(caveat::QUOTA, quota::count(1).unwrap())]);
    let since = last_seq();
    assert_eq!(use_plain(&c, ch), Ok(7));
    assert_eq!(use_plain(&c, ch), Err(CapError::Revoked));
    assert_eq!(what(&records(since)[0]).2, QUOTA_SPENT);
}

/// A fork copy, into a free slot (Linux) or at the source's handle (native), is not made of a capability that carries a quota,
/// count or window: the child does not get it, the refusal is a `cap-denial`
/// record (`Refuse`) against the child, and the parent keeps all of its count.
/// A capability with no quota is copied as before.
/// **Canary** (`quota-fork-copies-canary`): the child gets a copy, and its own
/// count, beside the parent's.
#[test]
fn a_fork_does_not_copy_a_quota() {
    let _g = wguard();
    let (parent, child) = (wtask(50), wtask(51));
    let w = |q| Warrant { caveats: cav(&[(caveat::QUOTA, q)]), ..Warrant::ROOT };
    let counted = root_with(&parent, CapPerms::RW_DELEGATE, 6, w(quota::count(5).unwrap()));
    let windowed = root_with(&parent, CapPerms::RW_DELEGATE, 7, w(quota::window(2, 4)));
    let plain = root_with(&parent, CapPerms::RW_DELEGATE, 8, Warrant::ROOT);
    let mut since = 0;
    azos_decision::for_each(|x| since = since.max(x.seq));
    assert_eq!(cap_store::grant_like(parent.tid, counted, child.tid, 6), None, "a count");
    assert_eq!(cap_store::grant_like(parent.tid, windowed, child.tid, 7), None, "a window");
    assert!(cap_store::grant_like(parent.tid, plain, child.tid, 8).is_some(), "no quota: copied");
    let same = cap_store::fork_copy(parent.tid, counted, child.tid, 6, cap_store::ForkAt::SameHandle, || {});
    assert_eq!(same, Err(CapError::MissingPerms), "at the same handle");
    assert_eq!(cap_store::occupied(child.tid), 1, "only the plain one");
    let left = cap_store::with_table(parent.tid, |t| t.warrant_of(counted)).flatten().unwrap().caveats.as_slice()[0].arg;
    assert_eq!(left, 5, "the parent still has its count");
    let mut denials = Vec::new();
    azos_decision::for_each(|x| {
        if x.seq > since && x.rule == azos_decision::Rule::CapDenial as u8 && x.subject == child.tid {
            denials.push((x.verdict, x.n[1]));
        }
    });
    assert_eq!(denials, vec![(Verdict::Refuse as u8, azos_decision::numbers::DenialWhy::QuotaCopied.code()); 3], "one record a refused copy, against the child");
}
