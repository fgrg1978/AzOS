// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// What a Domain that acts beside another's items can do to that one's revoke: nothing, whether records are free, all taken or crowded;
// and the revoke of what is still in use never answers that it ended. `made.rs` includes this file.

/// Reads of [`counted`], one millisecond each.
static READS: AtomicU32 = AtomicU32::new(0);

/// A clock that moves one millisecond at each read: what a revoke waited is read on the clock it waits on, not on the host's.
fn counted() -> u64 {
    u64::from(READS.fetch_add(1, Ordering::SeqCst)) * 1_000_000
}

/// What `f` gives, and the milliseconds it took on [`counted`].
fn spent<T>(f: impl FnOnce() -> T) -> (T, u32) {
    let at = READS.load(Ordering::SeqCst);
    let out = f();
    (out, READS.load(Ordering::SeqCst) - at)
}

/// Most one revoke takes: the confirm it owes from the last and its own, 20 ms each (`CONFIRM_WAIT_NS`), and the reads of one pass
/// past each bound and of the revoke itself.
const WAIT_MAX_MS: u32 = 64;

/// The descriptor of the stranger's file whose close does not end.
const STRANGERS: u32 = 7;

/// An item of `t` that acts with its capability gone: a call on the folder `own`, which `t` closes meanwhile, or the file `STRANGERS`
/// under it, whose close does not end, after `t` took the folder back.
fn acting(t: &Task, own: CapHandle, kind: &str) -> Option<cap_store::Call> {
    if kind == "file" {
        STUCK.store(STRANGERS, Ordering::SeqCst);
        revoke_raw(t, own);
        return None;
    }
    run(t);
    let call = cap_store::Call::begin();
    cap_store::uses(t.tid, own);
    shut(t, own);
    Some(call)
}

/// **A stranger that keeps a call or a file going never keeps another's revoke unconfirmed, and that revoke never confirms while the
/// loan is in use**: with records free and with none (X has the one there is). B has a file open under V's loan; H, which had nothing
/// of V, has a call or a file going, from before V's revoke or from after it. V's revoke waits while B's file is open, within
/// [`WAIT_MAX_MS`] on the clock and with nothing of the loan left to B; once B's file is closed it hears that all ended, while H's
/// item still acts.
///
/// **Canary (mutants `kept-record-skipped`, `kept-record-unseen`, `confirm-wait-unbounded`).** With no record free B and H are counted
/// in the common record and V's revoke waits for H; or B's record is looked at by nobody and V hears 0 with B's file open; or the
/// confirm waits ten times its bound and the first answer comes after 200 ms.
#[test]
fn stranger_in_common_waits_bounded() {
    let _g = wguard();
    let _k = Kernel::new();
    let _i = Idle;
    let _r = Room;
    for rests in [None, Some(1)] {
        for (kind, late) in [("call", false), ("file", false), ("call", true), ("file", true)] {
            let at = format!("{kind}, late {late}, records {rests:?}");
            let (v, b, h, x) = (wtask(44), wtask(45), wtask(46), wtask(47));
            crate::cap::set_clock(counted);
            cap_store::__set_room_for_tests(Some((0, 0)));
            cap_store::__set_rests_for_tests(rests);
            let of_x = folder(&x);
            let x_call = acting(&x, of_x, "call");
            let (of_v, of_b) = lent_folder(&v, &b);
            opened(&b, &under(&b, of_b), 6);
            let of_h = folder(&h);
            opened(&h, &under(&h, of_h), STRANGERS);
            let mut h_item = if late { None } else { acting(&h, of_h, kind) };
            let ((mut of_v, over), ms) = spent(|| revoked(&v, of_v));
            assert!(!over, "{at}: B's file is open");
            assert!(ms <= WAIT_MAX_MS, "{at}: the revoke took {ms} ms while B's file was open, more than {WAIT_MAX_MS}");
            assert!(!there(&b, of_b), "{at}: B keeps V's folder while the revoke is unconfirmed");
            if late {
                h_item = acting(&h, of_h, kind);
                let (now, over) = revoked(&v, of_v);
                assert!(!over, "{at}: B's file is open yet");
                of_v = now;
            }
            cap_store::end_withdrawn();
            assert_eq!(ended().len(), 1, "{at}: B's file, and only it");
            let ((of_v, over), ms) = spent(|| revoked(&v, of_v));
            assert!(over, "{at}: H's {kind} holds V's revoke, which nothing of V is below");
            assert!(ms <= WAIT_MAX_MS, "{at}: {ms} ms");
            drop(h_item);
            drop(x_call);
            STUCK.store(u32::MAX, Ordering::SeqCst);
            cap_store::end_withdrawn();
            let ((_, over), ms) = spent(|| revoked(&v, of_v));
            assert!(over && ms <= WAIT_MAX_MS, "{at}: nothing of V acts: over {over} after {ms} ms");
            no_link_unknown();
            [&v, &b, &h, &x].into_iter().for_each(|t| cap_store::reset(t.tid));
            sweep_now();
            cap_store::end_withdrawn();
            let _ = ended();
        }
    }
}

/// **A record a name was crowded out of answers for that name's Domain and for no other**: B and H each have more lenders than a
/// record has names for, and no record to go on in: B a socket under each, H a file. V lent only to B, first. Once B's end, H's file that does not end keeps
/// every revoke of its own lenders waiting, those whose names it lost too, and V's revoke ends.
///
/// **Canary (mutants `crowd-by-anyone`, `crowd-forgets-who`).** Every crowded record answers for every Domain crowded out anywhere: V
/// waits for H. Or the names it lost answer for nobody: a lender of H hears 0 with H's file open below its folder.
#[test]
fn crowded_stranger_waits_for_nobody() {
    let _g = wguard();
    let _k = Kernel::new();
    let _r = Room;
    let names = crate::cap::WARRANT_DEPTH_MAX.max(8);
    // A number past its table is counted nowhere.
    let mut socks = (0..azos_limits::MAX_SOCKETS as u32).filter(|&s| s != GUEST);
    assert!(names + 2 < azos_limits::MAX_SOCKETS && names < azos_limits::MAX_FDS, "{names} names: a socket or a file short");
    let mut streams = |t: &Task, under: &Under| {
        cap_store::grant_under::<NetStream>(t.tid, CapPerms::RW, socks.next().expect("a socket"), under).expect("a socket");
    };
    let (v, b, h) = (wtask(44), wtask(45), wtask(46));
    let lenders: Vec<_> = (47..48 + names).map(wtask).collect();
    crate::cap::set_clock(ticking);
    cap_store::__set_room_for_tests(Some((0, 64)));
    cap_store::__set_rests_for_tests(Some(0));
    let (of_v, of_b) = lent_folder(&v, &b);
    streams(&b, &under(&b, of_b));
    let (of_v, over) = revoked(&v, of_v);
    assert!(!over, "B's socket is open");
    STUCK.store(0, Ordering::SeqCst);
    let mut of_h = Vec::new();
    for (i, l) in lenders.iter().enumerate() {
        for t in [&b, &h] {
            let (d, lent) = lent_folder(l, t);
            if t.tid == h.tid {
                opened(t, &under(t, lent), i as u32);
            } else {
                streams(t, &under(t, lent));
            }
            let (d, over) = revoked(l, d);
            assert!(!over, "lender {i}: what is below it is open");
            if t.tid == h.tid {
                of_h.push(d);
            }
        }
    }
    cap_store::end_withdrawn();
    assert_eq!(ended().len(), 2 * lenders.len(), "every socket of B and every file of H but the first");
    for (i, (l, d)) in lenders.iter().zip(&mut of_h).enumerate() {
        let (now, over) = revoked(l, *d);
        assert!(!over, "lender {i}: H's first file is open, and H's record has every name of its lenders");
        *d = now;
    }
    let (of_v, over) = revoked(&v, of_v);
    assert!(over, "V lent nothing to H");
    STUCK.store(u32::MAX, Ordering::SeqCst);
    cap_store::end_withdrawn();
    assert!(lenders.iter().zip(of_h).all(|(l, d)| revoked(l, d).1));
    assert!(revoked(&v, of_v).1);
    no_link_unknown();
}

/// **A Domain started where another's file still ends is counted apart from it, and its lender waits for it**: no record is free, O's
/// file at the place does not end, and V lends to N, which has O's place. V's revoke waits while N's file is open and ends with it,
/// whatever O's file does.
///
/// **Canary (mutant `kept-shared-by-heir`).** N is counted in the record O's place keeps: V waits for O's file.
#[test]
fn heir_holds_only_its_lender() {
    let _g = wguard();
    let _k = Kernel::new();
    let _r = Room;
    let (v, o) = (wtask(44), wtask(46));
    crate::cap::set_clock(ticking);
    cap_store::__set_room_for_tests(Some((0, 0)));
    cap_store::__set_rests_for_tests(Some(0));
    let own = folder(&o);
    opened(&o, &under(&o, own), 9);
    STUCK.store(9, Ordering::SeqCst);
    revoke_raw(&o, own);
    cap_store::end_withdrawn();
    cap_store::reset(o.tid);
    let n = wtask(46);
    crate::cap::set_clock(ticking);
    let (of_v, of_n) = lent_folder(&v, &n);
    opened(&n, &under(&n, of_n), 10);
    let (of_v, over) = revoked(&v, of_v);
    assert!(!over, "N's file is open");
    cap_store::end_withdrawn();
    assert_eq!(ended(), vec![(ty::FILE, 10)], "N's file, and only it");
    let (of_v, over) = revoked(&v, of_v);
    assert!(over, "what is left is O's, which had nothing of V");
    STUCK.store(u32::MAX, Ordering::SeqCst);
    cap_store::end_withdrawn();
    assert!(revoked(&v, of_v).1);
    no_link_unknown();
}

/// The task this thread is for the wait queue, until dropped.
struct AsTask;

impl AsTask {
    fn new(t: &Task) -> Self {
        azos_sync::waitqueue::set_caller_tid(t.tid);
        AsTask
    }
}

impl Drop for AsTask {
    fn drop(&mut self) {
        azos_sync::waitqueue::set_caller_tid(u32::MAX);
    }
}

/// **A revoke that waits for another's call sleeps**, in a kernel with no sweeping task, until its bound: the call is B's, under A's
/// loan, and A's revoke has nothing of its own to do.
///
/// **Canary (mutant `confirm-spins`).** The confirm spins through its 20 ms and never sleeps.
#[test]
fn confirm_sleeps_for_another_call() {
    let _g = wguard();
    let _k = Kernel::new();
    let _i = Idle;
    let (a, b) = (wtask(44), wtask(45));
    crate::cap::set_clock(counted);
    cap_store::__clear_sweeper_hook_for_tests();
    let _t = AsTask::new(&a);
    let (d, lent) = lent_folder(&a, &b);
    let f = opened(&b, &under(&b, lent), 5);
    run(&b);
    let call = cap_store::Call::begin();
    cap_store::uses(b.tid, f);
    let before = azos_sync::waitqueue::sleeps();
    let ((d, over), ms) = spent(|| revoked(&a, d));
    let slept = azos_sync::waitqueue::sleeps() - before;
    assert!(!over, "B's call is under way");
    assert!(slept > 0 && ms <= WAIT_MAX_MS, "{slept} sleeps in {ms} ms");
    drop(call);
    assert!(revoked(&a, d).1);
    let _ = ended();
}
