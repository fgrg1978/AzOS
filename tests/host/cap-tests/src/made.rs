// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// What is made through a capability falls with it: open files and sockets, in their own table and in another one, and when a revoke may
// say that they ended.

use super::*;
use crate::cap::targets::{File, NetListener, NetStream};
use crate::cap::{ty, CapHandle, CapType, DirRights, Warrant};
use crate::cap_store::net_scope::Under;
use crate::cap_store::{RevokeError, Withdrawn};

static ENDED: Mutex<Vec<(CapType, u32)>> = Mutex::new(Vec::new());

fn ended() -> Vec<(CapType, u32)> {
    std::mem::take(&mut *ENDED.lock().unwrap_or_else(|e| e.into_inner()))
}

/// The descriptor with a step of a transfer that does not end.
static STUCK: AtomicU32 = AtomicU32::new(u32::MAX);

fn tell(kind: CapType, at: u32) {
    ENDED.lock().unwrap_or_else(|e| e.into_inner()).push((kind, at));
}

/// A socket that is another Domain's, whoever has a handle on it.
const GUEST: u32 = 9;

/// Files are taken and then closed, as the kernel does; a socket ends at once.
static HOOK: cap_store::EndHook = cap_store::EndHook {
    owns: |resource, _| resource != GUEST,
    take: |kind, resource| {
        if kind != ty::FILE {
            tell(kind, resource);
        }
        kind == ty::FILE
    },
    close: |kind, at| {
        let over = STUCK.load(Ordering::SeqCst) != at;
        if over {
            tell(kind, at);
        }
        over
    },
};

/// The kernel's hook, and a sweeping task that only runs when the test says so.
struct Kernel;

impl Kernel {
    fn new() -> Self {
        let _ = ended();
        cap_store::set_end_hook(&HOOK);
        cap_store::set_sweeper_hook(|| {});
        Kernel
    }
}

impl Drop for Kernel {
    fn drop(&mut self) {
        STUCK.store(u32::MAX, Ordering::SeqCst);
        cap_store::end_withdrawn();
        cap_store::__clear_end_hook_for_tests();
        cap_store::__clear_sweeper_hook_for_tests();
        sweep_now();
    }
}

/// A clock that moves by itself, so a wait for something that never comes ends.
fn ticking() -> u64 {
    static T: AtomicU32 = AtomicU32::new(0);
    u64::from(T.fetch_add(1, Ordering::SeqCst)) * 1_000_000
}

fn folder(t: &Task) -> CapHandle {
    crate::file_cap::file_tree_grant_cap(t.tid, "/fat", DirRights::ALL).expect("a folder").raw()
}

fn under(t: &Task, h: CapHandle) -> Under {
    cap_store::made_under(t.tid, h, false).expect("live")
}

fn opened(t: &Task, under: &Under, fd: u32) -> CapHandle {
    cap_store::grant_under::<File>(t.tid, CapPerms::RW_DELEGATE, fd, under).expect("a file").raw()
}

fn revoke_raw(t: &Task, h: CapHandle) {
    assert!(cap_store::with_table(t.tid, |tb| tb.revoke_raw(h)).unwrap());
}

fn there(t: &Task, h: CapHandle) -> bool {
    cap_store::with_table(t.tid, |tb| tb.peek_stored(h).is_some()).unwrap()
}

/// The capability `h` hangs under, 0 none.
fn parent(t: &Task, h: CapHandle) -> u64 {
    cap_store::with_table(t.tid, |tb| tb.warrant_of(h)).unwrap().expect("live").parent
}

/// A file and what a listener accepted fall with the folder and the listener, each with its end told once.
///
/// **Canary (mutant `made-not-swept`).** Nothing is told: the descriptor stays open for whoever kept its number.
#[test]
fn made_falls_with_its_maker() {
    let _g = wguard();
    let _k = Kernel::new();
    let a = wtask(44);
    let d = folder(&a);
    let f = opened(&a, &under(&a, d), 5);
    let l = cap_store::grant_under::<NetListener>(a.tid, CapPerms::RW, 1, &under(&a, d)).unwrap().raw();
    let s = cap_store::grant_under::<NetStream>(a.tid, CapPerms::RW, 2, &under(&a, l)).unwrap().raw();
    assert!([f, l, s].iter().all(|&h| there(&a, h)));
    revoke_raw(&a, d);
    assert!(cap_store::with_table(a.tid, |t| t.is_void(f) && t.is_void(s)).unwrap(), "no use from the revoke on");
    cap_store::sweep();
    assert!(![f, l, s].iter().any(|&h| there(&a, h)));
    assert_eq!(ended(), [], "the sweep closes nothing itself");
    cap_store::end_withdrawn();
    let mut told = ended();
    told.sort_by_key(|&(k, r)| (k.raw(), r));
    let mut want = vec![(ty::FILE, 5), (ty::SOCKET, 1), (ty::SOCKET, 2)];
    want.sort_by_key(|&(k, r)| (k.raw(), r));
    assert_eq!(told, want);
}

/// What moved here and reached nobody ends with its capability; a close of the same handle tells nobody. A socket another handle here
/// names stays, and so does one that is another Domain's.
///
/// **Canary (mutant `lost-object-stays-open`).** The file stays open.
#[test]
fn undelivered_object_ends() {
    let _g = wguard();
    let _k = Kernel::new();
    let a = wtask(44);
    let d = folder(&a);
    let (f, kept) = (opened(&a, &under(&a, d), 5), opened(&a, &under(&a, d), 6));
    let [one, two, guest] = [2, 2, GUEST].map(|s| cap_store::grant::<NetStream>(a.tid, CapPerms::RW, s).unwrap().raw());
    let gone = |h| {
        assert!(cap_store::delete_moved(a.tid, h) && !there(&a, h));
        cap_store::end_withdrawn();
        ended()
    };
    assert_eq!(gone(f), [(ty::FILE, 5)]);
    assert_eq!(gone(one), [], "another handle names it");
    assert_eq!(gone(two), [(ty::SOCKET, 2)]);
    assert_eq!(gone(guest), []);
    assert!(cap_store::with_table(a.tid, |t| t.delete_raw(kept)).unwrap());
    cap_store::end_withdrawn();
    assert_eq!(ended(), [], "who closes a handle closes the file");
}

/// Closing the folder ends no file, and owes nobody a sweep: the file hangs where the folder did.
///
/// **Canary (mutant `made-dies-with-close`).** The file goes with the folder's handle.
#[test]
fn closed_folder_keeps_its_files() {
    let _g = wguard();
    let _k = Kernel::new();
    let a = wtask(44);
    let d = folder(&a);
    let f = opened(&a, &under(&a, d), 5);
    sweep_now();
    assert_ne!(parent(&a, f), 0);
    cap_store::with_table(a.tid, |t| assert!(t.delete_raw(d))).unwrap();
    assert!(!crate::cap::sweep_pending(), "an ordinary close costs the others nothing");
    assert_eq!(cap_store::with_table(a.tid, |t| t.warrant_of(f)).flatten().expect("live").depth, 1);
    sweep_now();
    assert!(there(&a, f));
}

/// A file given away still falls with the folder it was opened through, whose holder kept it, and outlives the close of the folder.
///
/// **Canary (mutant `made-leaves-unmarked`).** The folder does not know of a child in another table: its close cuts the file off, and
/// the next sweep takes it.
#[test]
fn moved_file_keeps_its_folder() {
    let _g = wguard();
    let _k = Kernel::new();
    let (a, b) = (wtask(44), wtask(45));
    for revoked in [true, false] {
        let d = folder(&a);
        let f = opened(&a, &under(&a, d), 5);
        let got = cap_store::move_cap(a.tid, b.tid, f, None).expect("moved");
        assert!(there(&b, got) && !there(&a, f));
        if revoked {
            revoke_raw(&a, d);
        } else {
            cap_store::with_table(a.tid, |t| assert!(t.delete_raw(d))).unwrap();
        }
        sweep_now();
        assert_eq!(there(&b, got), !revoked);
        cap_store::end_withdrawn();
        assert_eq!(ended().len(), usize::from(revoked));
    }
}

/// A folder that goes while a file is being opened through it leaves no file behind.
///
/// **Canary (mutant `made-under-the-dead`).** The file is granted under a slot that is no more.
#[test]
fn dead_folder_gets_no_file() {
    let _g = wguard();
    let _k = Kernel::new();
    let a = wtask(44);
    for revoked in [true, false] {
        let d = folder(&a);
        let meanwhile = under(&a, d);
        if revoked {
            revoke_raw(&a, d);
        } else {
            cap_store::with_table(a.tid, |t| assert!(t.delete_raw(d))).unwrap();
        }
        let got = cap_store::grant_under::<File>(a.tid, CapPerms::READ, 5, &meanwhile);
        assert_eq!(got.map(|c| c.raw()), Err(CapError::Stale), "revoked: {revoked}");
        assert_eq!(cap_store::made_under(a.tid, d, false), Err(CapError::Stale));
    }
}

/// A detached file stays when the folder it was opened through goes, and falls with what that folder was made from.
///
/// **Canary (mutant `detached-is-a-root`).** Nobody above can take it back.
#[test]
fn detached_file_falls_from_above() {
    let _g = wguard();
    let _k = Kernel::new();
    let a = wtask(44);
    let d = folder(&a);
    let sub = cap_store::grant_under::<NetListener>(a.tid, CapPerms::RW, 1, &under(&a, d)).unwrap().raw();
    let tied = opened(&a, &under(&a, sub), 5);
    let free = opened(&a, &cap_store::made_under(a.tid, sub, true).unwrap(), 6);
    assert_eq!(parent(&a, free), parent(&a, sub));
    revoke_raw(&a, sub);
    sweep_now();
    assert_eq!((there(&a, tied), there(&a, free)), (false, true));
    revoke_raw(&a, d);
    sweep_now();
    assert!(!there(&a, free));
}

/// A socket ends with the last capability that names it: the revoke of a copy leaves the one it was made from.
#[test]
fn swept_copy_leaves_the_socket() {
    let _g = wguard();
    let _k = Kernel::new();
    let a = wtask(44);
    let d = folder(&a);
    let s = cap_store::grant_under::<NetStream>(a.tid, CapPerms::RW_DELEGATE, 2, &under(&a, d)).unwrap().raw();
    let copy = |h, r| cap_store::derive_copy(a.tid, h, r, 0, &crate::cap::Caveats::NONE, None).expect("a copy");
    let mid = copy(s, CapPerms::RW_DELEGATE);
    let leaf = copy(mid, CapPerms::READ);
    revoke_raw(&a, mid);
    sweep_now();
    cap_store::end_withdrawn();
    assert_eq!((there(&a, leaf), there(&a, s), ended().len()), (false, true, 0));
    let _again = copy(s, CapPerms::READ);
    revoke_raw(&a, d);
    sweep_now();
    cap_store::end_withdrawn();
    assert_eq!(ended(), [(ty::SOCKET, 2)], "once, with the last");
}

/// A copy past its deadline keeps nothing: the socket ends with the last handle that can be used.
#[test]
fn expired_copy_holds_nothing() {
    let _g = wguard();
    let _k = Kernel::new();
    let a = wtask(44);
    let d = folder(&a);
    let s = cap_store::grant_under::<NetStream>(a.tid, CapPerms::RW_DELEGATE, 2, &under(&a, d)).unwrap().raw();
    cap_store::derive_copy(a.tid, s, CapPerms::READ, 100, &crate::cap::Caveats::NONE, None).expect("a copy");
    let held = || cap_store::with_table(a.tid, |t| t.named_beside(s.slot() as usize, ty::NET_STREAM, 2)).unwrap();
    assert!(held());
    NOW.store(200, Ordering::SeqCst);
    let after = held();
    NOW.store(0, Ordering::SeqCst);
    assert!(!after);
}

/// A socket that went to another Domain is not closed by the sweep of a handle its first holder still has.
///
/// **Canary (mutant `swept-guest-ends-the-socket`).** Its new owner loses it.
#[test]
fn swept_guest_ends_nothing() {
    let _g = wguard();
    let _k = Kernel::new();
    let a = wtask(44);
    let d = folder(&a);
    let made = |fd| cap_store::grant_under::<NetStream>(a.tid, CapPerms::READ, fd, &under(&a, d)).unwrap().raw();
    let (guest, own) = (made(GUEST), made(3));
    revoke_raw(&a, d);
    sweep_now();
    cap_store::end_withdrawn();
    assert_eq!((there(&a, guest), there(&a, own)), (false, false));
    assert_eq!(ended(), [(ty::SOCKET, 3)]);
}

/// A copy past its deadline goes on naming the socket in its table, so the socket moves only when it is closed. It is not taken back: its
/// holder closes it, where what was revoked is the sweep's.
///
/// **Canary (mutants `lapsed-copy-left-behind`, `taken-back-unseen`).** The sender keeps a handle on what is another's; a close and the
/// sweep both end one object.
#[test]
fn lapsed_copy_stops_a_move() {
    let _g = wguard();
    let _k = Kernel::new();
    let (a, b) = (wtask(44), wtask(45));
    let d = folder(&a);
    let s = cap_store::grant_under::<NetStream>(a.tid, CapPerms::RW_DELEGATE, 2, &under(&a, d)).unwrap().raw();
    let copy = cap_store::derive_copy(a.tid, s, CapPerms::READ, 100, &crate::cap::Caveats::NONE, None).expect("a copy");
    let taken = |h| cap_store::with_table(a.tid, |t| t.taken_back(h)).unwrap();
    let send = || cap_store::move_caps(a.tid, b.tid, &[cap_store::CapXfer::new(s, false)], true, &mut [azos_abi::cap::CAP_NULL; 1]);
    NOW.store(200, Ordering::SeqCst);
    let (lapsed, refused) = (taken(copy), send());
    NOW.store(0, Ordering::SeqCst);
    assert_eq!((lapsed, refused), (false, Err(CapError::MissingPerms)));
    revoke_raw(&a, d);
    assert!(taken(s) && taken(copy));
    sweep_now();
    let s = cap_store::grant::<NetStream>(a.tid, CapPerms::RW_DELEGATE, 2).unwrap().raw();
    assert_eq!(cap_store::move_caps(a.tid, b.tid, &[cap_store::CapXfer::new(s, false)], true, &mut [azos_abi::cap::CAP_NULL; 1]), Ok(1));
}

/// **A revoke says that all ended only when the files are closed.** Until then it is unconfirmed, though no use passes.
///
/// **Canary (mutant `end-not-in-flight`).** It says so with the file still open.
#[test]
fn revoke_waits_for_the_close() {
    let _g = wguard();
    let _k = Kernel::new();
    let a = wtask(44);
    crate::cap::set_clock(ticking);
    let d = folder(&a);
    let f = opened(&a, &under(&a, d), 5);
    let Err(RevokeError::Unconfirmed(new)) = cap_store::revoke_confirmed(a.tid, d) else { panic!("confirmed with the file open") };
    assert!(!there(&a, f) && there(&a, new));
    assert!(cap_store::sweep_ready(), "the sweeping task has work");
    cap_store::end_withdrawn();
    assert_eq!(ended(), [(ty::FILE, 5)]);
    assert!(cap_store::revoke_confirmed(a.tid, new).is_ok(), "ended");
}

/// A file keeps the deadline of its folder, and a chain at its depth limit takes no more.
///
/// **Canary (mutant `made-sheds-deadline`).** The file is good for ever.
#[test]
fn made_keeps_the_limits() {
    let _g = wguard();
    let _k = Kernel::new();
    let a = wtask(44);
    let d = folder(&a);
    let w = Warrant { expiry_ns: 100, ..Warrant::ROOT };
    let short = cap_store::with_table(a.tid, |t| t.grant_warranted(ty::NET_LISTENER, CapPerms::RW, 1, crate::cap::CapExt::NONE, w)).unwrap().unwrap();
    let f = opened(&a, &under(&a, short), 5);
    let read = || cap_store::with_table(a.tid, |t| t.get(Cap::<File>::from_raw(f), CapPerms::READ)).unwrap();
    assert_eq!(read(), Ok(5));
    NOW.store(200, Ordering::SeqCst);
    assert!(read().is_err());
    NOW.store(0, Ordering::SeqCst);

    let mut last = d;
    for _ in 0..crate::cap::WARRANT_DEPTH_MAX {
        last = cap_store::grant_under::<NetListener>(a.tid, CapPerms::RW, 1, &under(&a, last)).unwrap().raw();
    }
    let deeper = cap_store::grant_under::<File>(a.tid, CapPerms::READ, 6, &under(&a, last));
    assert_eq!(deeper.map(|c| c.raw()), Err(CapError::TooDeep));
}

/// **The end of a Domain keeps what it lent, and takes it back when somebody asked so.** A capability it gave away is not a loan and
/// stays.
///
/// **Canary (mutant `end-withdraws-nothing`).** What an agent lent on outlives the order that cut it.
#[test]
fn asked_end_takes_back_loans() {
    let _g = wguard();
    let _k = Kernel::new();
    for asked in [false, true] {
        let (a, b) = (wtask(44), wtask(45));
        if asked {
            cap_store::withdraw_at_end(key(&a), true);
        }
        let lent = dup(&a, &b, root(&a, CapPerms::RW_DELEGATE, 5)).unwrap();
        let f = opened(&a, &under(&a, folder(&a)), 5);
        let file = cap_store::move_cap(a.tid, b.tid, f, None).expect("moved");
        let given = cap_store::move_cap(a.tid, b.tid, root(&a, CapPerms::RW_DELEGATE, 6), None).expect("moved");
        let ends = key(&a);
        assert_eq!(cap_store::withdrawn(ends), asked.then_some(Withdrawn::Pending), "it lives");
        cap_store::reset(a.tid);
        sweep_now();
        cap_store::end_withdrawn();
        assert_eq!((live(&b, lent), there(&b, file), live(&b, given)), (!asked, !asked, true), "asked: {asked}");
        assert_eq!(cap_store::withdrawn(ends), asked.then_some(Withdrawn::All));
        assert_eq!(ended().len(), usize::from(asked));
    }
}

/// **Closing what one lent on is no way out of the order.** The copy stays with who has it while the Domain lives, falls with the Domain
/// when it was cut, falls with the lender's revoke whoever closed what, and stays after an ordinary end.
///
/// **Canary (mutant `closed-loans-escape`).** An agent lends its row's endpoint, closes its own and is cut: the accomplice goes on.
#[test]
fn closed_loan_stays_a_loan() {
    let _g = wguard();
    let _k = Kernel::new();
    for of_a_lender in [false, true] {
        for end in ["cut", "ends", "lender"] {
            let (l, a, b) = (wtask(46), wtask(44), wtask(45));
            let whole = root(&l, CapPerms::RW_DELEGATE, 5);
            let own = if of_a_lender { dup(&l, &a, whole).unwrap() } else { root(&a, CapPerms::RW_DELEGATE, 5) };
            let copy = dup(&a, &b, own).unwrap();
            close(&a, own);
            assert!(live(&b, copy));
            let depth = warrant(&b, copy).depth;
            assert_eq!(usize::from(depth), 1 + usize::from(of_a_lender), "no nearer to the limit than it was");
            match end {
                "lender" if !of_a_lender => continue,
                "lender" => {
                    cap_store::revoke(l.tid, ch(whole));
                }
                _ => {
                    if end == "cut" {
                        cap_store::withdraw_at_end(key(&a), true);
                    }
                    cap_store::reset(a.tid);
                    sweep_now();
                }
            }
            assert_eq!(live(&b, copy), end == "ends", "{end}, of a lender: {of_a_lender}");
            if end == "ends" {
                assert_eq!(warrant(&b, copy).parent, if of_a_lender { rref(&l, whole) } else { 0 });
                cap_store::revoke(l.tid, ch(whole));
                assert_eq!(live(&b, copy), !of_a_lender);
            }
        }
    }
}

/// What a Domain closed after lending it on from more lenders than its table remembers goes back to them, and the order says so.
///
/// **Canary (mutant `loans-left-unsaid`).** The answer is that all was taken back.
#[test]
fn too_many_lenders_are_told() {
    let _g = wguard();
    let _k = Kernel::new();
    let (l, a, b) = (wtask(46), wtask(44), wtask(45));
    let lenders: Vec<_> = (0..=8).map(|i| root(&l, CapPerms::RW_DELEGATE, 5 + i)).collect();
    let copies: Vec<_> = lenders
        .iter()
        .map(|&whole| {
            let own = dup(&l, &a, whole).unwrap();
            let copy = dup(&a, &b, own).unwrap();
            close(&a, own);
            copy
        })
        .collect();
    let ends = key(&a);
    cap_store::withdraw_at_end(ends, false);
    cap_store::reset(a.tid);
    sweep_now();
    let left: Vec<bool> = copies.iter().map(|&c| live(&b, c)).collect();
    assert_eq!(left.iter().filter(|&&l| l).count(), 1, "{left:?}");
    assert_eq!(cap_store::withdrawn(ends), Some(Withdrawn::LoansLeft));
    lenders.iter().for_each(|&whole| cap_store::revoke(l.tid, ch(whole)));
    assert!(!copies.iter().any(|&c| live(&b, c)), "the lenders still can");
}

/// The task `t` runs, until the next one does.
fn run(t: &Task) {
    azos_sched::shim_run(Some((t.slot, t.tid)));
}

struct Idle;

impl Drop for Idle {
    fn drop(&mut self) {
        azos_sched::shim_run(None);
    }
}

fn shut(t: &Task, h: CapHandle) {
    assert!(cap_store::with_table(t.tid, |tb| tb.delete_raw(h)).unwrap());
}

/// `b`'s own copy of a folder of `a`.
fn lent_folder(a: &Task, b: &Task) -> (CapHandle, CapHandle) {
    let d = folder(a);
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    cap_store::move_kernel(a.tid, b.tid, &[CapXfer::new(d, true)], &mut out).expect("lent");
    (d, out[0])
}

/// The replacement, and whether all had ended.
fn revoked(t: &Task, h: CapHandle) -> (CapHandle, bool) {
    match cap_store::revoke_confirmed(t.tid, h) {
        Ok(new) => (new, true),
        Err(RevokeError::Unconfirmed(new)) => (new, false),
        Err(e) => panic!("{e:?}"),
    }
}

/// **A call that passed its check holds the 0 of the revoke that takes its folder**, a change by name and a file's step alike: also when
/// its own program closed or gave away the handle meanwhile. Nobody else's revoke waits for it.
///
/// **Canary (mutants `late-call-unseen`, `closed-in-a-call-unseen`, `stuck-call-holds-all`).** The owner hears that all ended and writes
/// the name again; the late call removes the new file.
#[test]
fn revoke_waits_for_late_calls() {
    let _g = wguard();
    let _k = Kernel::new();
    let _i = Idle;
    for meanwhile in ["nothing", "closed", "folder closed", "given", "ended"] {
        let (a, b, c) = (wtask(44), wtask(45), wtask(46));
        crate::cap::set_clock(ticking);
        let (d, lent) = lent_folder(&a, &b);
        let f = opened(&b, &under(&b, lent), 5);
        run(&b);
        let call = cap_store::Call::begin();
        cap_store::uses(b.tid, f);
        match meanwhile {
            "closed" => shut(&b, f),
            "folder closed" => {
                shut(&b, f);
                shut(&b, lent);
            }
            "given" => {
                cap_store::move_cap(b.tid, c.tid, f, None).expect("moved");
            }
            // A ring's pass for a program that is gone.
            "ended" => cap_store::reset(b.tid),
            _ => {}
        }
        let other = folder(&c);
        let (new, over) = revoked(&a, d);
        cap_store::end_withdrawn();
        assert!(!over, "{meanwhile}: it acts yet");
        assert!(revoked(&c, other).1, "{meanwhile}: another's revoke");
        let (new, over) = revoked(&a, new);
        assert!(!over, "{meanwhile}: still");
        drop(call);
        assert!(revoked(&a, new).1, "{meanwhile}: over");
        cap_store::reset(a.tid);
        cap_store::reset(b.tid);
        cap_store::reset(c.tid);
        sweep_now();
        cap_store::end_withdrawn();
        let _ = ended();
    }
}

/// **A revoke higher up waits for what one lower down left ending.** B took C's folder back while C writes; when A takes B's back there is
/// no capability of C any more, and the write goes on.
///
/// **Canary (mutant `lower-revoke-forgotten`).** A hears 0, and the write lands after.
#[test]
fn revoke_sees_what_lower_left() {
    let _g = wguard();
    let _k = Kernel::new();
    let _i = Idle;
    let (a, b, c) = (wtask(44), wtask(45), wtask(46));
    crate::cap::set_clock(ticking);
    let (of_a, of_b) = lent_folder(&a, &b);
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    cap_store::move_kernel(b.tid, c.tid, &[CapXfer::new(of_b, true)], &mut out).expect("lent on");
    let f = opened(&c, &under(&c, out[0]), 5);
    run(&c);
    let write = cap_store::Call::begin();
    cap_store::uses(c.tid, f);
    let (of_b, over) = revoked(&b, of_b);
    assert!(!over);
    cap_store::end_withdrawn();
    let (of_a, over) = revoked(&a, of_a);
    assert!(!over, "C writes yet");
    assert!(!there(&b, of_b), "B's went with it");
    drop(write);
    assert!(revoked(&a, of_a).1);
}

/// The same for a send on a socket, and for the program an order stops while a ring still sends for it.
#[test]
fn late_send_holds_the_revoke() {
    let _g = wguard();
    let _k = Kernel::new();
    let _i = Idle;
    let (a, b) = (wtask(44), wtask(45));
    crate::cap::set_clock(ticking);
    let l = cap_store::grant::<NetListener>(a.tid, CapPerms::RW, 1).unwrap().raw();
    let s = cap_store::grant_under::<NetStream>(a.tid, CapPerms::RW, 2, &under(&a, l)).unwrap().raw();
    run(&b);
    let call = cap_store::Call::begin();
    cap_store::uses(a.tid, s);
    let (new, over) = revoked(&a, l);
    assert!(!over);
    drop(call);
    cap_store::end_withdrawn();
    assert!(revoked(&a, new).1);
    let ring = cap_store::Call::begin();
    let s = cap_store::grant::<NetStream>(a.tid, CapPerms::RW, 3).unwrap().raw();
    cap_store::uses(a.tid, s);
    let ends = key(&a);
    cap_store::withdraw_at_end(ends, true);
    cap_store::reset(a.tid);
    assert_eq!(cap_store::withdrawn(ends), Some(Withdrawn::Pending), "the datagram may leave yet");
    drop(ring);
    assert_eq!(cap_store::withdrawn(ends), Some(Withdrawn::All));
}

/// **One file whose step never ends keeps no other open**, and only the revoke it belongs to waits for it.
///
/// **Canary (mutant `stuck-file-holds-all`).** A dying stick keeps every file taken back later open, and every revoke pending.
#[test]
fn stuck_file_holds_one_revoke() {
    let _g = wguard();
    let _k = Kernel::new();
    let (a, b) = (wtask(44), wtask(45));
    crate::cap::set_clock(ticking);
    let (da, db) = (folder(&a), folder(&b));
    opened(&a, &under(&a, da), 5);
    opened(&b, &under(&b, db), 6);
    STUCK.store(5, Ordering::SeqCst);
    let (da, over) = revoked(&a, da);
    assert!(!over);
    cap_store::end_withdrawn();
    let (db, over) = revoked(&b, db);
    assert!(!over, "closed by the sweeping task, which has not run");
    cap_store::end_withdrawn();
    assert_eq!(ended(), [(ty::FILE, 6)]);
    assert!(revoked(&b, db).1, "nothing of its own is left");
    let (da, over) = revoked(&a, da);
    assert!(!over && cap_store::withdrawn_waits());
    STUCK.store(u32::MAX, Ordering::SeqCst);
    cap_store::end_withdrawn();
    assert!(revoked(&a, da).1 && !cap_store::withdrawn_waits());
}

/// The number of a file whose close waits for the device is given again, and the new file loses its capability before that close ends:
/// it is closed too, and its revoke waits for that.
///
/// **Canary (mutant `number-given-again-lost`).** The second file stays open for good, and its owner hears that it ended.
#[test]
fn file_opened_in_close_closed() {
    static AGAIN: Mutex<Option<(u32, CapHandle)>> = Mutex::new(None);
    static SECOND: AtomicU32 = AtomicU32::new(0);
    static CLOSED: Mutex<Vec<u32>> = Mutex::new(Vec::new());
    static REUSED: cap_store::EndHook = cap_store::EndHook {
        owns: |_, _| true,
        take: |_, resource| {
            CLOSED.lock().unwrap().push(resource);
            // The descriptor is free by now, and the flush goes on.
            if let Some((tid, d)) = AGAIN.lock().unwrap().take() {
                let second = crate::cap::objref::pack(ty::FILE, 5, 9);
                SECOND.store(second, Ordering::SeqCst);
                cap_store::grant_under::<File>(tid, CapPerms::READ, second, &cap_store::made_under(tid, d, false).unwrap()).unwrap();
                let Err(RevokeError::Unconfirmed(_)) = cap_store::revoke_confirmed(tid, d) else { panic!("the second file is open") };
            }
            false
        },
        close: |_, _| true,
    };
    let _g = wguard();
    let _k = Kernel::new();
    cap_store::__clear_end_hook_for_tests();
    cap_store::set_end_hook(&REUSED);
    let (a, b) = (wtask(44), wtask(45));
    crate::cap::set_clock(ticking);
    let d = folder(&a);
    opened(&a, &under(&a, d), crate::cap::objref::pack(ty::FILE, 5, 8));
    *AGAIN.lock().unwrap() = Some((b.tid, folder(&b)));
    let _ = revoked(&a, d);
    cap_store::end_withdrawn();
    let closed = std::mem::take(&mut *CLOSED.lock().unwrap());
    assert_eq!(closed, [crate::cap::objref::pack(ty::FILE, 5, 8), SECOND.load(Ordering::SeqCst)]);
}

/// **A mapped file leaves no mark**, however many a folder has: nothing that acts hangs below a mapping.
///
/// **Canary (mutant `mapped-file-leaves-a-mark`).** 70 of them take every mark, the folder lent to another program finds none, and a
/// revoke of the lender that has nothing to do with it waits for that program's file.
#[test]
fn mapped_files_leave_no_marks() {
    let _g = wguard();
    let _k = Kernel::new();
    let _r = Room;
    let (a, b) = (wtask(44), wtask(45));
    crate::cap::set_clock(ticking);
    let (of_a, of_b) = lent_folder(&a, &b);
    let other = folder(&a);
    for fd in 5..11 {
        let f = opened(&a, &under(&a, of_a), fd);
        cap_store::derive_lease(a.tid, f, fd).expect("mapped");
    }
    opened(&b, &under(&b, of_b), 20);
    // A mark for the folder and one for the copy of it.
    cap_store::__set_room_for_tests(Some((16, 2)));
    let (of_a, over) = revoked(&a, of_a);
    assert!(!over, "the files are not closed yet");
    assert!(revoked(&a, other).1, "nothing below the other folder acts");
    cap_store::end_withdrawn();
    assert!(revoked(&a, of_a).1);
}

include!("full_list.rs");
include!("revoke_model.rs");
include!("hostile_wait.rs");
