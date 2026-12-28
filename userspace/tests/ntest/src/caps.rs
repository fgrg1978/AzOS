// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Area `caps`: what `SYS_CAP_DERIVE` mints and refuses, what `CAP_INFO_QUERY` reads back of a copy, a revoke while a
//! second thread uses a copy two derives deep, and a pledge that narrows one way.
//!
//! A child's Domain handle lent with `DUP` is the source of the Domain copies. A child of another row is lent only when
//! its launch grant may be passed on, and `NTEST.ELF`'s may not (its row holds more than this one): that child is
//! `ABICHILD.ELF`. A child that pledges is a process of its own, since a pledge binds the whole Domain: this image again,
//! argument `caps-<mode>`.

use crate::{join, report_steps, run_child, st, steps_code, until, Tap, STACK};
use azos_abi::invoke::{DomainMemory, DOMAIN_MEMORY, MEMORY_COMMITTED};
use azos_abi::syscall_nr::SYS_CAP_REVOKE;
use azos_abi::ushell::SPAWN_REQ_SIZE;
use azos_libsys as sys;
use core::sync::atomic::{AtomicIsize, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use sys::caps::Revoked;
use sys::targets::Domain;
use sys::{Cap, CapPerms, CapRef, Status};

const PATIENCE_MS: u64 = 5_000;
/// The lent child: it sleeps a minute, far past the checks, and is stopped when they end.
const LENT_IMAGE: &[u8] = b"/fat/ABICHILD.ELF\0";
const LENT_ARGV: &[u8] = b"abichild\0nap\060000\0";
const ROUNDS: u32 = 8;
/// Uses the worker makes before the revoke, so the revoke meets it running.
const USES_BEFORE: u32 = 64;
/// Uses the worker tries once it has seen the revoke answered.
const TRIES_AFTER: u32 = 64;

pub fn run(t: &mut Tap) {
    endpoint_copies(t);
    region_copy(t);
    full_table(t);
    match lent_child() {
        Ok(mut dom) => {
            domain_copies(t, &dom);
            revoke_race(t, &mut dom);
            withdrawing_stop(t, &dom);
            crate::end(dom);
        }
        Err(rc) => t.check(b"a child to lend its Domain", false, rc),
    }
    pledge(t);
}

pub fn child(mode: &[u8]) {
    match mode {
        b"pledge" => pledge_child(),
        _ => {}
    }
}

/// Stop `dom` so that its end takes back what it lent: the first answer says that this is not over, a later one that it is.
fn withdrawing_stop(t: &mut Tap, dom: &Cap<Domain>) {
    let how = sys::domain::Stop::force(sys::StopReason::TEST);
    let first = sys::domain::stop_and_withdraw(dom.as_ref(), how);
    let mut last = first;
    let over = until(PATIENCE_MS, || {
        last = sys::domain::stop_and_withdraw(dom.as_ref(), how);
        last == Ok((0, Revoked::Done))
    });
    t.check(b"a stop that withdraws says when all has ended", first == Ok((1, Revoked::Pending)) && over, last.map_or_else(|e| e.word(), |(n, _)| n as isize));
}

fn lent_child() -> Result<Cap<Domain>, isize> {
    let mut storage = [0u8; SPAWN_REQ_SIZE + LENT_ARGV.len()];
    let flags = sys::SPAWN_F_DOMAIN_CAP | sys::SPAWN_F_DOMAIN_LEND | sys::SPAWN_F_DIE_WITH_PARENT;
    let req = sys::spawn::encode(&mut storage, flags, &[], LENT_ARGV, &[]).ok_or(sys::E_INVAL)?;
    let launch = sys::domain::launch_for(LENT_IMAGE).map_err(|e| e.word())?;
    let child = sys::domain::spawn(launch, LENT_IMAGE, Some(req)).map_err(|e| e.word())?;
    child.task.ok_or(sys::E_INVAL)
}

// ── Endpoint copies ─────────────────────────────────────────────────────────

// covers: SYS_CAP_REVOKE err:Invalid
fn endpoint_copies(t: &mut Tap) {
    let Ok(mut ep) = sys::ipc::create_endpoint() else {
        t.check(b"an endpoint to derive from", false, -1);
        return;
    };
    let src = sys::caps::info(ep.as_ref());
    t.check(b"a new endpoint is unbadged and may be copied", src.is_ok_and(|i| i.badge == 0 && i.rights & CapPerms::DUP.bits() != 0), src.map_or_else(|e| e.word(), |i| i.rights as isize));

    let narrow = sys::caps::derive(&ep, CapPerms::WRITE, 0x5A, 0);
    let seen = narrow.as_ref().map_err(|e| e.word()).and_then(|c| sys::caps::info(c.as_ref()).map_err(|e| e.word()));
    t.check(
        b"a derived copy has only the rights asked, its badge, no expiry",
        seen.is_ok_and(|i| i.ty == sys::ty::ENDPOINT.raw() && i.rights == CapPerms::WRITE.bits() && i.badge == 0x5A && i.expiry_ns == 0),
        seen.map_or_else(|e| e, |i| i.rights as isize),
    );

    let expiry = sys::vdso_now_ns() + 60_000_000_000;
    let timed = sys::caps::derive(&ep, CapPerms::WRITE, 0x5B, expiry);
    let seen = timed.as_ref().map_err(|e| e.word()).and_then(|c| sys::caps::info(c.as_ref()).map_err(|e| e.word()));
    t.check(b"CAP_INFO reads back the expiry a derive set", seen.is_ok_and(|i| i.expiry_ns == expiry && i.badge == 0x5B), seen.map_or_else(|e| e, |i| (i.expiry_ns != expiry) as isize));

    let past = sys::vdso_now_ns().saturating_sub(1_000_000).max(1);
    let rc = sys::caps::derive(&ep, CapPerms::WRITE, 0x5C, past).map_or_else(|e| e.word(), |c| c.into_raw() as isize);
    t.check(b"a copy born expired is refused [Deadline]", rc == st(Status::Deadline), rc);

    let rc = sys::caps::derive(&ep, CapPerms::WRITE, 0, 0).map_or_else(|e| e.word(), |c| c.into_raw() as isize);
    t.check(b"an endpoint copy without a badge is refused", rc == st(Status::CapPerms), rc);

    if let Ok(c) = narrow.as_ref() {
        let rc = sys::caps::derive(c.raw(), CapPerms::WRITE, 0x77, 0).map_or_else(|e| e.word(), |c| c.into_raw() as isize);
        t.check(b"a badged copy cannot mint another badge", rc == st(Status::CapPerms), rc);
    }

    // SAFETY: a handle word and a reserved argument; the call reads and writes no memory.
    let rc = unsafe { azos_rt_core::syscall5(SYS_CAP_REVOKE, ep.raw() as u64, 1, 0, 0, 0) };
    let kept = narrow.as_ref().is_ok_and(|c| sys::caps::info(c.as_ref()).is_ok()) && sys::caps::info(ep.as_ref()).is_ok();
    t.check(b"a revoke with a reserved argument is Invalid and takes nothing back", rc == st(Status::Invalid) && kept, rc);

    let said = revoke_done(&mut ep);
    let gone = [narrow.as_ref(), timed.as_ref()].into_iter().all(|c| c.map_or(true, |c| stale(sys::caps::info(c.as_ref()))));
    let kept = sys::caps::info(ep.as_ref()).is_ok_and(|i| i.badge == 0 && i.rights & CapPerms::DUP.bits() != 0);
    t.check(b"an endpoint revoke ends its copies and keeps the source", said && gone && kept, (said as isize) | (gone as isize) << 1 | (kept as isize) << 2);
}

fn stale<T>(r: Result<T, sys::call_error::TableError>) -> bool {
    r.map_or_else(|e| e.word() == st(Status::CapStale), |_| false)
}

/// Revoke `cap` until the answer is [`Revoked::Done`], within [`PATIENCE_MS`].
pub(crate) fn revoke_done<T: sys::CapTarget>(cap: &mut Cap<T>) -> bool {
    let mut said = sys::caps::revoke(cap);
    until(PATIENCE_MS, || {
        if said == Ok(Revoked::Pending) {
            said = sys::caps::revoke(cap);
        }
        said != Ok(Revoked::Pending)
    }) && said == Ok(Revoked::Done)
}

// ── Domain copies: DUP and widening ─────────────────────────────────────────

fn domain_copies(t: &mut Tap, dom: &Cap<Domain>) {
    let lent = sys::caps::info(dom.as_ref());
    t.check(b"a lent child Domain handle may be copied", lent.is_ok_and(|i| i.rights & CapPerms::DUP.bits() != 0), lent.map_or_else(|e| e.word(), |i| i.rights as isize));
    let mut memory = DomainMemory::NONE;
    let rc = sys::invoke_args::<DOMAIN_MEMORY, _>(dom.raw(), (&mut memory,)).0;
    let told = if azos_limits::DOMAIN_CAP { rc > 0 && memory.get(MEMORY_COMMITTED).is_some_and(|m| m.used > 0) } else { rc == st(Status::Unsupported) };
    t.check(b"a child tells its memory to who may read it", told, rc);
    let Ok(blind) = sys::caps::narrow(dom.as_ref(), CapPerms::WRITE, 0, 0) else {
        t.check(b"a Domain copy that only writes", false, -1);
        return;
    };
    let mut memory = DomainMemory::NONE;
    let rc = sys::invoke_args::<DOMAIN_MEMORY, _>(blind.raw(), (&mut memory,)).0;
    let refused = rc == st(Status::CapPerms) || !azos_limits::DOMAIN_CAP && rc == st(Status::Unsupported);
    t.check(b"a child tells its memory to no copy that may not read it", refused && memory.told == 0, rc);
    let Ok(dup) = sys::caps::narrow(dom.as_ref(), CapPerms::READ.union(CapPerms::DUP), 0, 0) else {
        t.check(b"a Domain copy that keeps DUP", false, -1);
        return;
    };
    let rc = sys::caps::narrow(dup.as_ref(), CapPerms::READ.union(CapPerms::WRITE), 0, 0).map_or_else(|e| e.word(), |c| c.into_raw() as isize);
    t.check(b"a copy cannot be wider than its source", rc == st(Status::CapPerms), rc);
    let leaf = sys::caps::narrow(dup.as_ref(), CapPerms::READ, 0, 0);
    let seen = leaf.as_ref().map_err(|e| e.word()).and_then(|c| sys::caps::info(c.as_ref()).map_err(|e| e.word()));
    t.check(b"a copy of a copy keeps only the rights asked", seen.is_ok_and(|i| i.rights == CapPerms::READ.bits()), seen.map_or_else(|e| e, |i| i.rights as isize));
    if let Ok(leaf) = leaf {
        let rc = sys::caps::narrow(leaf.as_ref(), CapPerms::READ, 0, 0).map_or_else(|e| e.word(), |c| c.into_raw() as isize);
        t.check(b"a copy without DUP cannot be copied", rc == st(Status::CapPerms), rc);
    }
}

/// A copy of a region reads and no more, and its close leaves the region to the handle it was made from.
fn region_copy(t: &mut Tap) {
    let Ok(mem) = sys::mem::create(1, sys::SHM_RW) else {
        t.check(b"a region to copy", false, -1);
        return;
    };
    let told = sys::mem::describe(&mem);
    // covers: SYS_INVOKE good
    t.check(
        b"a region tells its pages, its access and that its owner borrows nothing",
        told.is_ok_and(|o| o.region.pages == 1 && o.region.writable && o.borrows == 0),
        told.map_or_else(|e| e.word(), |o| o.borrows as isize),
    );
    let Ok(blind) = sys::caps::narrow(mem.as_ref(), CapPerms::MAP, 0, 0) else {
        t.check(b"a region copy that only maps", false, -1);
        return;
    };
    let rc = sys::mem::describe(&blind).map_or_else(|e| e.word(), |o| o.region.pages as isize);
    // covers: SYS_INVOKE right
    t.check(b"a region tells nothing to a copy that may not read it", rc == st(Status::CapPerms), rc);
    let read = CapPerms::READ.union(CapPerms::MAP);
    let copy = sys::caps::narrow(mem.as_ref(), read, 0, 0);
    let seen = copy.as_ref().map_err(|e| e.word()).and_then(|c| sys::caps::info(c.as_ref()).map_err(|e| e.word()));
    t.check(b"a copy of a region has the rights asked", seen.is_ok_and(|i| i.rights == read.bits()), seen.map_or_else(|e| e, |i| i.rights as isize));
    if let Ok(copy) = copy {
        let rc = sys::caps::narrow(copy.as_ref(), CapPerms::RW, 0, 0).map_or_else(|e| e.word(), |c| c.into_raw() as isize);
        t.check(b"a read copy of a region gives no write", rc == st(Status::CapPerms), rc);
    }
    let left = sys::caps::info(mem.as_ref());
    t.check(b"closing the copy leaves the region", left.is_ok_and(|i| i.rights & CapPerms::WRITE.bits() != 0), left.map_or_else(|e| e.word(), |i| i.rights as isize));
}

static HELD: [AtomicU64; azos_limits::MAX_CAPS_PER_TASK] = [const { AtomicU64::new(0) }; azos_limits::MAX_CAPS_PER_TASK];

/// Copies of one region until the task's table is full: the refusal says so, and one closed copy makes room for one.
fn full_table(t: &mut Tap) {
    let Ok(mem) = sys::mem::create(1, sys::SHM_RW) else {
        t.check(b"a region to fill the table with", false, -1);
        return;
    };
    let copy = || sys::caps::narrow(mem.as_ref(), CapPerms::READ, 0, 0);
    let mut end = 0;
    for held in &HELD {
        match copy() {
            Ok(c) => held.store(c.into_raw() as u64, Ordering::Relaxed),
            Err(e) => {
                end = e.word();
                break;
            }
        }
    }
    // covers: SYS_CAP_DERIVE exhaust
    t.check(b"a copy past a full table is TableFull", end == st(Status::TableFull), end);
    let close = |held: &AtomicU64| match held.swap(0, Ordering::Relaxed) {
        0 => false,
        raw => sys::caps::close(raw as azos_abi::cap::HandleWord).is_ok(),
    };
    let room = close(&HELD[0]) && copy().is_ok();
    t.check(b"one closed copy makes room for one", room, isize::from(room));
    for held in &HELD {
        close(held);
    }
}

// ── Revoke while another thread uses a copy ─────────────────────────────────

static TARGET: AtomicUsize = AtomicUsize::new(0);
/// Set once the revoke answered done.
static DONE: AtomicU32 = AtomicU32::new(0);
static USES: AtomicU32 = AtomicU32::new(0);
/// Uses served that began after `DONE` was seen.
static LATE: AtomicU32 = AtomicU32::new(0);
static LAST_ERR: AtomicIsize = AtomicIsize::new(0);
static GIVE_UP_NS: AtomicU64 = AtomicU64::new(0);

extern "C" fn worker(_: u64, _: u64, _: u64) -> ! {
    let word = TARGET.load(Ordering::Acquire);
    let mut after = 0;
    while after < TRIES_AFTER && crate::now_ns() < GIVE_UP_NS.load(Ordering::Relaxed) {
        let revoked = DONE.load(Ordering::Acquire) != 0;
        let used = CapRef::<Domain>::from_raw(word).map_or(Err(st(Status::CapStale)), |r| sys::domain::label(r).map_err(|e| e.word()));
        match used {
            Ok(_) if revoked => {
                LATE.fetch_add(1, Ordering::Relaxed);
            }
            Ok(_) => {
                USES.fetch_add(1, Ordering::Release);
            }
            Err(e) => LAST_ERR.store(e, Ordering::Relaxed),
        }
        after += u32::from(revoked);
    }
    sys::thread_exit(0)
}

/// What a round saw: the revoke done, no late use, every copy stale, the replacement still names the child.
#[derive(Default)]
struct Rounds {
    done: u32,
    ran: u32,
    late: u32,
    stale: u32,
    kept: u32,
}

// covers: SYS_CAP_REVOKE good
fn revoke_race(t: &mut Tap, dom: &mut Cap<Domain>) {
    let label = sys::domain::label(dom.as_ref()).map_err(|e| e.word());
    let rights = sys::caps::info(dom.as_ref()).map(|i| i.rights).map_err(|e| e.word());
    let mut r = Rounds::default();
    for _ in 0..ROUNDS {
        if !round(dom, &mut r, label, rights) {
            break;
        }
    }
    let late = r.late as isize;
    t.check(b"revoke of a used copy answers done", r.done == ROUNDS, r.done as isize);
    t.check(b"the worker used the copy before each revoke", r.ran == ROUNDS, r.ran as isize);
    t.check(b"no use of a revoked copy after done, on another thread", r.ran == ROUNDS && late == 0, late);
    t.check(b"both copies of the subtree are stale after done", r.stale == ROUNDS, r.stale as isize);
    t.check(b"the revoker's replacement keeps its rights and child", r.kept == ROUNDS, r.kept as isize);
}

// covers: SYS_CAP_REVOKE race
/// One round: false when the worker could not be started or did not end, which stops the rounds.
fn round(dom: &mut Cap<Domain>, r: &mut Rounds, label: Result<u64, isize>, rights: Result<u8, isize>) -> bool {
    let Ok(mid) = sys::caps::narrow(dom.as_ref(), CapPerms::READ.union(CapPerms::DUP), 0, 0) else { return false };
    let Ok(leaf) = sys::caps::narrow(mid.as_ref(), CapPerms::READ, 0, 0) else { return false };
    TARGET.store(leaf.raw(), Ordering::Release);
    DONE.store(0, Ordering::Release);
    USES.store(0, Ordering::Release);
    LAST_ERR.store(0, Ordering::Relaxed);
    GIVE_UP_NS.store(crate::now_ns().saturating_add(2 * PATIENCE_MS * 1_000_000), Ordering::Relaxed);
    if sys::thread::start(worker, &STACK, 0).is_err() {
        return false;
    }
    r.ran += u32::from(until(PATIENCE_MS, || USES.load(Ordering::Acquire) >= USES_BEFORE));
    let done = revoke_done(dom);
    if done {
        DONE.store(1, Ordering::Release);
    }
    r.done += u32::from(done);
    let ended = join(&STACK, 2 * PATIENCE_MS);
    r.late += LATE.swap(0, Ordering::Relaxed);
    let worker_saw = LAST_ERR.load(Ordering::Relaxed) == st(Status::CapStale);
    let copies = stale(sys::caps::info(mid.as_ref())) && stale(sys::caps::info(leaf.as_ref()));
    r.stale += u32::from(done && worker_saw && copies);
    let same_label = sys::domain::label(dom.as_ref()).map_err(|e| e.word()) == label;
    let same_rights = sys::caps::info(dom.as_ref()).map(|i| i.rights).map_err(|e| e.word()) == rights;
    r.kept += u32::from(label.is_ok() && same_label && same_rights);
    let _ = (mid.into_raw(), leaf.into_raw());
    ended
}

// ── Pledge ──────────────────────────────────────────────────────────────────

const PLEDGE_STEPS: [&[u8]; 7] = [
    b"a read-class op works before the pledge",
    b"a pledge answers the mask it keeps",
    b"a dropped class is refused [Denied]",
    b"a kept call still works (a page mapped, stored, read back)",
    b"a pledge cannot widen [Denied]",
    b"the dropped class stays refused after the widen",
    b"a pledge bit that names nothing is refused [Invalid]",
];

// covers: DOMAIN_PLEDGE good
fn pledge(t: &mut Tap) {
    let code = run_child(b"caps", b"pledge", PATIENCE_MS);
    report_steps(t, b"the pledge child reported", code, &PLEDGE_STEPS);
}

fn pledge_child() -> ! {
    use sys::invoke_abi::{CLASS_READ, DOMAIN_SELF, DOMAIN_UPTIME, PLEDGE_ALL, PLEDGE_ALWAYS};
    let uptime = || sys::invoke_values::<DOMAIN_UPTIME>(DOMAIN_SELF.to_word(), [0; 4]).0;
    let keep = PLEDGE_ALL & !sys::invoke_abi::pledge_class(CLASS_READ);
    let denied = st(Status::Denied);
    let steps = [
        uptime() == 0,
        sys::domain::pledge(keep).map_err(|e| e.word()) == Ok(keep | PLEDGE_ALWAYS),
        uptime() == denied,
        page_round_trip(),
        sys::domain::pledge(PLEDGE_ALL).map_err(|e| e.word()) == Err(denied),
        uptime() == denied,
        sys::domain::pledge(keep | 1 << 31).map_err(|e| e.word()) == Err(st(Status::Invalid)),
    ];
    sys::exit(steps_code(&steps))
}

fn page_round_trip() -> bool {
    let page = sys::page_size();
    let Ok(at) = sys::mem::pages(page, sys::Prot::READ_WRITE) else { return false };
    let back = at.shared().and_then(|m| m.cells::<AtomicU8>(0, page)).map(|bytes| {
        let ends = [&bytes[0], &bytes[page - 1]];
        ends[0].store(0xA5, Ordering::Relaxed);
        ends[1].store(0x5A, Ordering::Relaxed);
        core::hint::black_box(ends).map(|b| b.load(Ordering::Relaxed))
    });
    sys::mem::unmap_pages(at).is_ok() && back == Some([0xA5, 0x5A])
}
