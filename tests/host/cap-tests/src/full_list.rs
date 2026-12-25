// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The list of what acts with more in it than it has places: who waits then, and who does not. `made.rs` includes this file.

/// `n` files of `t` opened under `h`, from the descriptor `first` on.
fn open_many(t: &Task, h: CapHandle, first: u32, n: u32) {
    let made_under = under(t, h);
    (first..first + n).for_each(|fd| {
        opened(t, &made_under, fd);
    });
}

fn no_link_unknown() {
    assert_eq!(cap_store::__unknown_links_for_tests(), 0, "a link went and nothing says where it hung");
}

/// **A program with more files than the list has places is waited for by those above it and by nobody else**: files nobody closes yet,
/// each with a copy below it. Who lent it a folder waits when it takes that one back, and for no other of its folders.
///
/// **Canary (mutants `full-list-holds-all`, `full-list-forgets-who`).** One program with a slow stick keeps every revoke of the others
/// pending; its own lender hears 0 while the files are open.
#[test]
fn full_list_holds_those_above() {
    let _g = wguard();
    let _k = Kernel::new();
    let _r = Room;
    let (a, b, c) = (wtask(44), wtask(45), wtask(46));
    crate::cap::set_clock(ticking);
    let (of_a, of_b) = lent_folder(&a, &b);
    let (other, of_c) = (folder(&a), folder(&c));
    cap_store::__set_room_for_tests(Some((8, 4)));
    for fd in 5..17 {
        let f = opened(&b, &under(&b, of_b), fd);
        opened(&b, &under(&b, f), fd);
    }
    let (of_a, over) = revoked(&a, of_a);
    assert!(!over, "its files are open");
    let (other, over) = revoked(&a, other);
    assert!(over, "a folder it lent to nobody");
    let (of_c, over) = revoked(&c, of_c);
    assert!(over, "a stranger's");
    cap_store::end_withdrawn();
    assert_eq!(ended().len(), 12);
    assert!([(&a, of_a), (&a, other), (&c, of_c)].into_iter().all(|(t, h)| revoked(t, h).1));
    no_link_unknown();
}

/// **Whoever had a write of its own past a full list waits for that write alone.** Another program's file never ends meanwhile.
///
/// **Canary (mutant `one-count-for-all`).** A program with a slow stick holds every revoke of whoever once wrote while the list was full.
#[test]
fn full_list_counted_by_domain() {
    let _g = wguard();
    let _k = Kernel::new();
    let _i = Idle;
    let _r = Room;
    let (a, b, c) = (wtask(44), wtask(45), wtask(46));
    crate::cap::set_clock(ticking);
    let (of_a, of_b) = lent_folder(&a, &b);
    let of_c = folder(&c);
    cap_store::__set_room_for_tests(Some((0, 4)));
    STUCK.store(5, Ordering::SeqCst);
    open_many(&b, of_b, 5, 3);
    let (of_a, over) = revoked(&a, of_a);
    assert!(!over);
    let f = opened(&c, &under(&c, of_c), 20);
    run(&c);
    let write = cap_store::Call::begin();
    cap_store::uses(c.tid, f);
    let (of_c, over) = revoked(&c, of_c);
    assert!(!over, "its own write");
    cap_store::end_withdrawn();
    let (of_c, over) = revoked(&c, of_c);
    assert!(!over, "still");
    drop(write);
    assert!(revoked(&c, of_c).1, "what is left is another's");
    let (of_a, over) = revoked(&a, of_a);
    assert!(!over, "the stuck file was below this one");
    STUCK.store(u32::MAX, Ordering::SeqCst);
    cap_store::end_withdrawn();
    assert!(revoked(&a, of_a).1);
    no_link_unknown();
}

/// **What is kept of a Domain that is gone is not said of the one that has its place.** More lenders than a count has names for, and one
/// count for all.
///
/// **Canary (mutant `name-by-place`).** A program started where a lender was waits for files it never had to do with.
/// **`one-count-forgets-who`:** a lender whose name found no place hears 0 with the file open.
#[test]
fn lenders_heir_waits_for_nobody() {
    let _g = wguard();
    let _k = Kernel::new();
    let _r = Room;
    let b = wtask(45);
    crate::cap::set_clock(ticking);
    cap_store::__set_room_for_tests(Some((0, 64)));
    cap_store::__set_rests_for_tests(Some(0));
    let mut lenders = Vec::new();
    for (i, slot) in (46..46 + 16).enumerate() {
        let l = wtask(slot);
        crate::cap::set_clock(ticking);
        let (d, lent) = lent_folder(&l, &b);
        open_many(&b, lent, 5 + i as u32, 1);
        let (d, over) = revoked(&l, d);
        assert!(!over, "lender {i}");
        lenders.push((l, d));
    }
    for (i, (l, d)) in lenders.iter_mut().enumerate() {
        let (new, over) = revoked(l, *d);
        assert!(!over, "lender {i} has no name of its own any more");
        *d = new;
    }
    // The first name is the first that found no place.
    let (first, _) = lenders.remove(0);
    cap_store::reset(first.tid);
    let heir = wtask(first.slot);
    crate::cap::set_clock(ticking);
    let own = folder(&heir);
    assert!(revoked(&heir, own).1, "it lent nothing");
    cap_store::end_withdrawn();
    assert_eq!(ended().len(), 16);
    assert!(lenders.iter().all(|(l, d)| revoked(l, *d).1));
    no_link_unknown();
}

/// **One count for the loans of many lenders forgets none of them**: a program in the middle took them all back while the files were
/// open, and each lender takes back what it lent to that one.
///
/// **Canary (mutant `climb-forgets-who`).** A lender hears 0 with a file open below its folder.
#[test]
fn many_lenders_all_wait() {
    let _g = wguard();
    let _k = Kernel::new();
    let _r = Room;
    for rests in [None, Some(0)] {
        let (b, m) = (wtask(45), wtask(46));
        crate::cap::set_clock(ticking);
        cap_store::__set_room_for_tests(Some((0, 64)));
        cap_store::__set_rests_for_tests(rests);
        let lenders: Vec<_> = (47..53).map(wtask).collect();
        crate::cap::set_clock(ticking);
        let lent: Vec<_> = lenders.iter().map(|l| lent_folder(l, &m)).collect();
        for (i, &(_, of_m)) in lent.iter().enumerate() {
            let mut out = [azos_abi::cap::CAP_NULL; 1];
            cap_store::move_kernel(m.tid, b.tid, &[CapXfer::new(of_m, true)], &mut out).expect("lent on");
            open_many(&b, out[0], 5 + i as u32, 1);
            assert!(!revoked(&m, of_m).1);
        }
        if rests.is_none() {
            let other = folder(&lenders[0]);
            assert!(revoked(&lenders[0], other).1, "a folder nothing was below");
        }
        let lent: Vec<_> = lenders
            .iter()
            .zip(lent)
            .map(|(l, (d, _))| {
                let (new, over) = revoked(l, d);
                assert!(!over, "{rests:?}: a file below it is open");
                new
            })
            .collect();
        cap_store::end_withdrawn();
        assert_eq!(ended().len(), 6);
        assert!(lenders.iter().zip(lent).all(|(l, d)| revoked(l, d).1), "{rests:?}: all ended");
        no_link_unknown();
        lenders.iter().chain([&b, &m]).for_each(|t| cap_store::reset(t.tid));
        sweep_now();
    }
}

/// **A folder given away in the middle of a call leaves nothing unknown**, with a count that has no place for one more link: the row that says
/// where the folder went is written before the count climbs through it.
#[test]
fn moved_folder_of_full_count() {
    let _g = wguard();
    let _k = Kernel::new();
    let _i = Idle;
    let _r = Room;
    let (b, x, y) = (wtask(45), wtask(46), wtask(47));
    crate::cap::set_clock(ticking);
    cap_store::__set_room_for_tests(Some((0, 64)));
    cap_store::__set_rests_for_tests(Some(0));
    let own: Vec<_> = (0..4)
        .map(|i| {
            let (d, lent) = lent_folder(&x, &b);
            open_many(&b, lent, 5 + i, 1);
            let (lent, over) = revoked(&b, lent);
            assert!(!over);
            assert!(cap_store::with_table(b.tid, |t| t.delete_raw(lent)).unwrap(), "B's loan is closed: only its mark says where it hung");
            d
        })
        .collect();
    sweep_now();
    run(&x);
    let write = cap_store::Call::begin();
    cap_store::uses(x.tid, own[0]);
    let given = cap_store::move_cap(x.tid, y.tid, own[0], None).expect("given");
    no_link_unknown();
    let (given, over) = revoked(&y, given);
    assert!(!over, "a file below it is open");
    drop(write);
    cap_store::end_withdrawn();
    assert!(revoked(&y, given).1);
    no_link_unknown();
}

/// `to`'s own copy of `h`, which `from` holds.
fn lend(from: &Task, to: &Task, h: CapHandle) -> CapHandle {
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    cap_store::move_kernel(from.tid, to.tid, &[CapXfer::new(h, true)], &mut out).expect("lent");
    out[0]
}

/// **A record of lost links holds the Domains below it apart**: X lent one folder to V and to W, V lent it on to C, and no mark finds a
/// place. X takes the folder back while C and W have a file open, then V ends under an order. Both files count under X's record of
/// lost links. Once C's file is closed the order on V has ended, while W's file, which nothing of V was above, keeps X's revoke waiting.
///
/// **Canary (mutant `lost-record-joins-all`).** The records below X's are one ring: the order on V waits for W's file as long as W wants.
#[test]
fn lost_links_hold_no_sibling() {
    let _g = wguard();
    let _k = Kernel::new();
    let _r = Room;
    let (x, v, c, w) = (wtask(44), wtask(45), wtask(46), wtask(47));
    crate::cap::set_clock(ticking);
    let d = folder(&x);
    let (of_v, of_w) = (lend(&x, &v, d), lend(&x, &w, d));
    let of_c = lend(&v, &c, of_v);
    opened(&c, &under(&c, of_c), 5);
    opened(&w, &under(&w, of_w), 6);
    STUCK.store(6, Ordering::SeqCst);
    cap_store::__set_room_for_tests(Some((0, 0)));
    let (d, over) = revoked(&x, d);
    assert!(!over, "both files are open");
    cap_store::withdraw_at_end(key(&v), false);
    cap_store::reset(v.tid);
    assert_eq!(cap_store::withdrawn(key(&v)), Some(Withdrawn::Pending), "C's file is below what V lent");
    cap_store::end_withdrawn();
    assert_eq!(ended().len(), 1);
    assert_eq!(cap_store::withdrawn(key(&v)), Some(Withdrawn::All), "W's file was below nothing V lent");
    let (d, over) = revoked(&x, d);
    assert!(!over, "W's file is below X's folder");
    STUCK.store(u32::MAX, Ordering::SeqCst);
    cap_store::end_withdrawn();
    assert!(revoked(&x, d).1);
    no_link_unknown();
}

/// **Records that hold each other go together**: X and Y lent each other a folder, C has a file open under each, and no mark finds a
/// place. Both lenders end, so the record of the lost links of each is held by the other's. With the files closed nothing is counted.
///
/// **Canary (mutant `dead-records-hold`).** The two records keep each other for good, and every step of the kernel looks for work.
#[test]
fn mutual_records_go() {
    let _g = wguard();
    let _k = Kernel::new();
    let _r = Room;
    let (x, y, c) = (wtask(44), wtask(45), wtask(46));
    crate::cap::set_clock(ticking);
    let (d, e) = (folder(&x), folder(&y));
    let (of_y, of_x) = (lend(&x, &y, d), lend(&y, &x, e));
    let (by_y, by_x) = (lend(&y, &c, of_y), lend(&x, &c, of_x));
    opened(&c, &under(&c, by_y), 5);
    opened(&c, &under(&c, by_x), 6);
    STUCK.store(5, Ordering::SeqCst);
    cap_store::__set_room_for_tests(Some((0, 0)));
    for t in [&x, &y] {
        cap_store::withdraw_at_end(key(t), false);
        cap_store::reset(t.tid);
    }
    cap_store::end_withdrawn();
    assert_ne!(cap_store::__rested_for_tests(), 0, "one file is open yet");
    STUCK.store(u32::MAX, Ordering::SeqCst);
    cap_store::end_withdrawn();
    cap_store::reset(c.tid);
    sweep_now();
    sweep_now();
    assert_eq!(cap_store::__rested_for_tests(), 0, "records that only hold each other are left");
    no_link_unknown();
}

/// **A record with no place for one more that holds it takes in nobody**: C has files under loans of five lenders, one more than its
/// record can name, and there is no other record for it. C lent the folder of the last lender, X, on to W, who has a file open too.
/// The first lender's revoke waits for C's file, and once that is closed it has ended, whatever W does.
///
/// **Canary (mutant `full-holders-joined`).** C's record and that of its lost link are one ring: W's file is below every folder C had.
#[test]
fn full_record_takes_in_nobody() {
    let _g = wguard();
    let _k = Kernel::new();
    let _r = Room;
    let (c, w) = (wtask(44), wtask(45));
    crate::cap::set_clock(ticking);
    let lenders: Vec<_> = (46..51).map(wtask).collect();
    let mut of_c = Vec::new();
    let mut lent: Vec<_> = (5u32..).zip(&lenders).map(|(fd, l)| {
        let d = folder(l);
        of_c.push(lend(l, &c, d));
        opened(&c, &under(&c, of_c[of_c.len() - 1]), fd);
        d
    }).collect();
    let of_w = lend(&c, &w, of_c[4]);
    opened(&w, &under(&w, of_w), 15);
    cap_store::__set_room_for_tests(Some((0, 0)));
    cap_store::__set_rests_for_tests(Some(15));
    for (l, d) in lenders.iter().zip(&mut lent) {
        let (now, over) = revoked(l, *d);
        assert!(!over, "C's file is open");
        *d = now;
    }
    STUCK.store(15, Ordering::SeqCst);
    cap_store::end_withdrawn();
    for (i, (l, d)) in lenders.iter().zip(&mut lent).enumerate() {
        let (now, over) = revoked(l, *d);
        assert_eq!(over, i < 4, "lender {i}: W has only what X lent");
        *d = now;
    }
    STUCK.store(u32::MAX, Ordering::SeqCst);
    cap_store::end_withdrawn();
    assert!(revoked(&lenders[4], lent[4]).1);
    no_link_unknown();
}

/// The file `n` under `under`, or the socket past the last file: what this build has room for together.
fn object(t: &Task, under: &Under, n: u32) {
    match n.checked_sub(azos_limits::MAX_FDS as u32) {
        None => drop(opened(t, under, n)),
        Some(at) => {
            cap_store::grant_under::<crate::cap::targets::Socket>(t.tid, CapPerms::RW_DELEGATE, at, under).expect("a socket");
        }
    }
}

/// `n` loans of `lender` to `t`, a file or a socket under each from the number `first` on, and `t` takes each loan back from it: the
/// lender's folders.
fn files_past_their_loans(lender: &Task, t: &Task, first: u32, n: u32) -> Vec<CapHandle> {
    (first..first + n)
        .map(|at| {
            let (d, lent) = lent_folder(lender, t);
            object(t, &under(t, lent), at);
            revoke_raw(t, lent);
            d
        })
        .collect()
}

/// **A Domain takes no more than its share of the records**: four others have one each, and B has 13 files open under 13 loans of A,
/// more than its share has room for. C, with five loans of E, still gets the two records it needs, so a folder E lent to nobody hears
/// 0. What B could not say in its own records it says of A as a whole: every folder A lent waits.
///
/// **Canary (mutant `records-past-the-share`).** B's files take half the records, C names E as a whole and E's other folder waits for
/// C's files.
#[test]
fn records_kept_to_a_share() {
    let _g = wguard();
    let _k = Kernel::new();
    let _r = Room;
    let (a, b, c, e) = (wtask(44), wtask(45), wtask(46), wtask(47));
    crate::cap::set_clock(ticking);
    let other = folder(&e);
    cap_store::__set_room_for_tests(Some((0, 64)));
    cap_store::__set_rests_for_tests(Some(16));
    for (at, slot) in (48..52).enumerate() {
        let t = wtask(slot);
        crate::cap::set_clock(ticking);
        let d = folder(&t);
        object(&t, &under(&t, d), at as u32);
        revoke_raw(&t, d);
    }
    let of_a = files_past_their_loans(&a, &b, 4, 13);
    sweep_now();
    let of_e = files_past_their_loans(&e, &c, 17, 5);
    sweep_now();
    let (other, over) = revoked(&e, other);
    assert!(over, "a folder E lent to nobody");
    let (lent_a, over) = revoked(&a, of_a[0]);
    assert!(!over, "B's file is below it");
    let (lent_e, over) = revoked(&e, of_e[4]);
    assert!(!over, "C's file is below it");
    cap_store::end_withdrawn();
    assert_eq!(ended().len(), 22);
    assert!([(&a, lent_a), (&e, lent_e), (&e, other)].into_iter().all(|(t, h)| revoked(t, h).1));
    no_link_unknown();
}

/// **An order on a parent waits for what its child lent, when that is past the list**, though the parent is above none of it.
///
/// **Canary (mutant `order-named-by-the-child`).** Whoever cut the parent hears that all ended while a file is open below the child's
/// loan.
#[test]
fn parents_order_awaits_full_child() {
    let _g = wguard();
    let _k = Kernel::new();
    let _r = Room;
    let (a, b, d, p, q) = (wtask(44), wtask(45), wtask(46), wtask(47), wtask(48));
    crate::cap::set_clock(ticking);
    let (of_a, of_d) = lent_folder(&a, &d);
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    cap_store::move_kernel(d.tid, b.tid, &[CapXfer::new(of_d, true)], &mut out).expect("lent on");
    open_many(&b, out[0], 5, 3);
    cap_store::__set_room_for_tests(Some((0, 4)));
    let _ = (folder(&p), folder(&q));
    let (parent, other) = (key(&p), key(&q));
    azos_sched::domain::shim_child(key(&d), parent);
    cap_store::withdraw_at_end(parent, true);
    cap_store::withdraw_at_end(other, true);
    assert_eq!(cap_store::withdrawn(parent), Some(Withdrawn::Pending), "both live");
    for t in [&d, &p, &q] {
        cap_store::reset(t.tid);
    }
    assert_eq!(cap_store::withdrawn(parent), Some(Withdrawn::Pending), "the files are open");
    assert_eq!(cap_store::withdrawn(other), Some(Withdrawn::All), "another order");
    let (of_a, over) = revoked(&a, of_a);
    assert!(!over, "they were below this one too");
    cap_store::end_withdrawn();
    assert_eq!(cap_store::withdrawn(parent), Some(Withdrawn::All));
    assert!(revoked(&a, of_a).1);
    no_link_unknown();
}
