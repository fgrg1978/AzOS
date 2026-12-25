// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Calls and replies from ring 3, the other side a child of this image: the server that dies in service, the caller
//! stopped in a call, a deadline the server holds past and one that ends the call still queued, a reply warrant
//! handed to a second thread, and a region whose creator dies while this process reads it.
//!
//! A child reaches its parent through `endpoint.ntest`, which the parent serves: each child is lent a badged call
//! right at the start. A server child creates its own endpoint and moves a call right to it in its first call, its
//! hello; a check ends with a report call, which the child answers with what it saw.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use azos_abi::call_error::IpcError;
use azos_abi::cap::{CapHandle, CAP_NULL};
use azos_abi::exit_note::ExitNote;
use azos_abi::ipc_msg::{CapDesc, MsgDesc, CAP_MODE_MOVE, CAP_MODE_SAME_RIGHTS, MSG_VERSION};
use azos_libsys as sys;
use sys::targets::{Domain, Endpoint, Shm};
use sys::{Cap, CapPerms, CapRef, HandleWord, Move, Role};

use crate::memory::{fill, holds, pages_used};
use crate::{now_ns, reap, spawn, st, Tap};

const HELLO: u64 = 0x6e74_0001;
const CALL: u64 = 0x6e74_0002;
const REPORT: u64 = 0x6e74_0003;
const ANSWER: u64 = 0x6e74_0004;
const WRONG: u64 = 0x6e74_0bad;
/// What the region of a creator that dies is filled with.
const RING_TAG: u64 = 0x6e74_0005;
/// The number the caller gives its request.
const REQUEST: u64 = 0x6e74_5157;

/// The exit codes of a server child.
const EXIT_TOOK_CALL: i32 = 0x11;
const EXIT_NO_CALL: i32 = 0x12;
const EXIT_NO_HELLO: i32 = 0x13;
const EXIT_CALL_RETURNED: i32 = 0x21;

/// Every wait of a check, on the guest's clock: far above what any machine takes, so a slow one is not a failure.
const WAIT_MS: u64 = 10_000;
/// How long a deadline call waits.
const DEADLINE_MS: u64 = 200;
/// How long after the deadline a server that must find the call withdrawn waits before it accepts.
const LATE_MS: u64 = 100;
/// Tries of the queued deadline check, which a host that leaves the caller unscheduled past `LATE_MS` can spoil.
const QUEUED_TRIES: u32 = 3;

static NEXT_BADGE: AtomicU32 = AtomicU32::new(0x4e00);

fn badge() -> u32 {
    NEXT_BADGE.fetch_add(1, Ordering::Relaxed)
}

fn word<T>(r: &Result<T, IpcError>) -> isize {
    r.as_ref().map_or_else(|e| e.word(), |_| 0)
}

fn desc(words: [u64; 4]) -> MsgDesc {
    let mut m = MsgDesc { version: MSG_VERSION, n_words: 4, ..MsgDesc::default() };
    m.words[..4].copy_from_slice(&words);
    m
}

/// `m` moving `cap` with the rights it has.
fn moving(mut m: MsgDesc, cap: HandleWord) -> MsgDesc {
    m.n_caps = 1;
    m.caps[0] = CapDesc {
        handle: CapHandle::from_wire(cap as u64).unwrap_or(CAP_NULL).to_wire(),
        mode: CAP_MODE_MOVE | CAP_MODE_SAME_RIGHTS,
        ..CapDesc::default()
    };
    m
}

/// A call right on the parent's meeting point, badged for one child.
fn right(meet: CapRef<'_, Endpoint>, badge: u32) -> Result<Cap<Endpoint>, isize> {
    sys::caps::derive(meet, CapPerms::WRITE.union(CapPerms::TRANSFER), badge, 0).map_err(|e| e.word())
}

/// A badged call right on the meeting point, to move in a call: no table but its holder's has it.
fn token(meet: CapRef<'_, Endpoint>) -> Result<(Cap<Endpoint>, u32), isize> {
    let b = badge();
    right(meet, b).map(|c| (c, b))
}

/// A child started as `ipc-<mode>` with its call right on `meet`, and the badge that right carries.
fn start_child(mode: &[u8], meet: CapRef<'_, Endpoint>) -> Result<(Cap<Domain>, u32), isize> {
    let b = badge();
    let call = right(meet, b)?;
    let task = spawn(b"ipc", mode, 0, &[Move::endpoint(Role::Grant(0), call.raw() as u64, false)])?;
    Ok((task, b))
}

/// The next call on the meeting point from the child badged `b` whose first word is `what`, accepted, and its handle.
/// Calls of anyone else are answered empty.
fn accept_from(b: u32, what: u64, m: &mut MsgDesc) -> Option<u64> {
    let end = now_ns().saturating_add(WAIT_MS * 1_000_000);
    while now_ns() < end {
        let Ok(Some(h)) = sys::ipc::accept_msg_taking(m, 1) else { continue };
        if m.badge == u64::from(b) && m.words[0] == what {
            return Some(h);
        }
        let _ = sys::ipc::reply_msg(h, &mut desc([0; 4]));
    }
    None
}

/// A server child, reached through the endpoint it moved in its hello.
struct Server {
    task: Cap<Domain>,
    ep: Cap<Endpoint>,
}

/// Start the server `mode` and take its hello, answering it with `say`.
fn start_server(mode: &[u8], meet: CapRef<'_, Endpoint>, say: impl FnOnce() -> u64) -> Result<Server, isize> {
    let (task, b) = start_child(mode, meet)?;
    let mut m = MsgDesc::default();
    let Some(h) = accept_from(b, HELLO, &mut m) else {
        crate::end(task);
        return Err(st(sys::Status::TimedOut));
    };
    let ep = (m.n_caps == 1).then(|| m.caps[0].handle as HandleWord).and_then(Cap::<Endpoint>::from_raw);
    let r = sys::ipc::reply_msg(h, &mut desc([say(), 0, 0, 0]));
    match (ep, r) {
        (Some(ep), Ok(())) => Ok(Server { task, ep }),
        (_, r) => {
            crate::end(task);
            Err(r.err().map_or(sys::E_INVAL, |e| e.word()))
        }
    }
}

/// The report the server `s` gives when asked.
fn report(s: &Server) -> Result<[u64; 4], IpcError> {
    let mut m = desc([REPORT, 0, 0, 0]);
    sys::ipc::call_msg(s.ep.as_ref(), &mut m)?;
    let mut w = [0; 4];
    w.copy_from_slice(&m.words[..4]);
    Ok(w)
}

/// Whether the failed call of `m`, which moved `sent`, handed nothing back: what comes back has a new handle, written
/// over the entry.
fn gone(m: &MsgDesc, sent: HandleWord, badge: u32) -> bool {
    m.caps[0].handle == sent as u64 && !live_with(sent, badge)
}

fn live_with(cap: HandleWord, badge: u32) -> bool {
    sys::caps::describe(cap).is_ok_and(|i| i.badge == badge)
}

pub fn run(t: &mut Tap) {
    let meet = match sys::caps::lookup_endpoint(b"ntest", CapPerms::RW, CapPerms::NONE) {
        Ok(c) => c,
        Err(e) => {
            t.check(b"the meeting point endpoint.ntest is served by this row", false, e.word());
            return;
        }
    };
    let meet = meet.as_ref();
    server_dies(t, meet);
    caller_dies(t, meet);
    deadline_held(t, meet);
    deadline_queued(t, meet);
    delegated(t, meet);
    creator_dies(t, meet);
}

/// Kernel faults: a server's death that leaves its caller blocked or answers it with something else than `PeerDied`;
/// a capability the call moved that the death hands back while the server's table had it.
// covers: SYS_IPC_CALL death
fn server_dies(t: &mut Tap, meet: CapRef<'_, Endpoint>) {
    let s = match start_server(b"die", meet, || 0) {
        Ok(s) => s,
        Err(e) => return t.check(b"a server that dies in service: started", false, e),
    };
    let (cap, b) = match token(meet) {
        Ok(x) => x,
        Err(e) => {
            crate::end(s.task);
            return t.check(b"a server that dies in service: a capability to move", false, e);
        }
    };
    let held = cap.raw();
    let mut m = moving(desc([CALL, 0, 0, 0]), held);
    let r = sys::ipc::call_msg(s.ep.as_ref(), &mut m);
    let _moved = cap.into_raw();
    t.check(b"a server that dies in service ends the call PeerDied", r == Err(IpcError::PeerDied), word(&r));
    let note = reap(&s.task, WAIT_MS);
    t.check(
        b"the server had taken the call when it died",
        note == Some(ExitNote::Exited(EXIT_TOOK_CALL as u16)),
        note.map_or(-1, |n| n.code() as isize),
    );
    t.check(b"the capability that call moved is not back in the caller", gone(&m, held, b), 0);
    crate::end(s.task);
}

/// Kernel faults: a reply delivered to a caller that was stopped in its call, or one that blocks the server.
// covers: SYS_IPC_REPLY death
fn caller_dies(t: &mut Tap, meet: CapRef<'_, Endpoint>) {
    let (task, b) = match start_child(b"caller", meet) {
        Ok(x) => x,
        Err(e) => return t.check(b"a caller stopped in its call: started", false, e),
    };
    let mut m = MsgDesc::default();
    let Some(h) = accept_from(b, CALL, &mut m) else {
        crate::end(task);
        return t.check(b"a caller stopped in its call: its call came", false, -1);
    };
    let stop = sys::domain::stop(task.as_ref(), sys::domain::Stop::force(sys::StopReason::TEST));
    let note = reap(&task, WAIT_MS);
    t.check(
        b"the caller was stopped in its call",
        stop.is_ok() && matches!(note, Some(ExitNote::Stopped { forced: true, .. })),
        note.map_or(-1, |n| n.code() as isize),
    );
    let r = sys::ipc::reply_msg(h, &mut desc([ANSWER, 0, 0, 0]));
    // The call ended with its caller, so no one holds its warrant: a reply asks for that before anything else.
    t.check(b"the reply to a caller that died is refused NotHolder", r == Err(IpcError::NotHolder), word(&r));
    crate::end(task);
}

/// Kernel faults: a deadline word the call path ignores or ends early, a withdrawn call a late reply still reaches,
/// a capability the server took that the withdrawal also hands back to the caller, or that the late reply takes from it.
fn deadline_held(t: &mut Tap, meet: CapRef<'_, Endpoint>) {
    let s = match start_server(b"hold", meet, || 0) {
        Ok(s) => s,
        Err(e) => return t.check(b"a deadline the server holds past: started", false, e),
    };
    let (cap, b) = match token(meet) {
        Ok(x) => x,
        Err(e) => {
            crate::end(s.task);
            return t.check(b"a deadline the server holds past: a capability to move", false, e);
        }
    };
    let held = cap.raw();
    let deadline = now_ns().saturating_add(DEADLINE_MS * 1_000_000);
    let mut m = moving(desc([CALL, 0, 0, 0]), held);
    m.deadline = deadline;
    let r = sys::ipc::call_msg(s.ep.as_ref(), &mut m);
    let back = now_ns();
    let _moved = cap.into_raw();
    t.check(b"a call the server holds past its deadline ends Deadline", r == Err(IpcError::Deadline), word(&r));
    t.check(b"and not before the deadline", back >= deadline, ((back as i64 - deadline as i64) / 1_000) as isize);
    let rep = report(&s);
    let w = rep.unwrap_or([0; 4]);
    t.check(b"the server read the caller's deadline", rep.is_ok() && w[3] == deadline, word(&rep));
    t.check(b"the late reply to the withdrawn call is refused NotHolder", w[0] as i64 as isize == IpcError::NotHolder.word(), w[0] as i64 as isize);
    t.check(
        b"the capability the server took is in its table and not the caller's",
        w[1] & 1 != 0 && w[2] == u64::from(b) && gone(&m, held, b),
        w[1] as isize,
    );
    t.check(b"a late reply that moves a capability leaves the server a handle to it", w[1] & 2 != 0, w[1] as isize);
    let mut m = desc([REPORT, 0, 0, 0]);
    m.request = REQUEST;
    let r = sys::ipc::call_msg(s.ep.as_ref(), &mut m);
    t.check(b"an answer has the number of its request", r.is_ok() && m.request == REQUEST, word(&r));
    let mut m = desc([REPORT, 0, 0, 0]);
    (m.flags, m.origin) = (azos_abi::ipc_msg::MSG_FOR, 1);
    let r = sys::ipc::call_msg(s.ep.as_ref(), &mut m);
    t.check(b"a call made for one not in service is refused NotHolder", r == Err(IpcError::NotHolder), word(&r));
    crate::end(s.task);
}

/// Kernel faults: a call that times out in the queue and keeps the capability it moved (canary
/// `call-timeout-strands-caps`) or gives it back under a handle the descriptor does not say, or stays queued and
/// reaches the server after its caller gave up.
fn deadline_queued(t: &mut Tap, meet: CapRef<'_, Endpoint>) {
    static DEADLINE: AtomicU64 = AtomicU64::new(0);
    for left in (0..QUEUED_TRIES).rev() {
        let s = match start_server(b"late", meet, || {
            let d = now_ns().saturating_add(DEADLINE_MS * 1_000_000);
            DEADLINE.store(d, Ordering::Relaxed);
            d
        }) {
            Ok(s) => s,
            Err(e) => return t.check(b"a deadline that ends a queued call: started", false, e),
        };
        let deadline = DEADLINE.load(Ordering::Relaxed);
        let (cap, b) = match token(meet) {
            Ok(x) => x,
            Err(e) => {
                crate::end(s.task);
                return t.check(b"a deadline that ends a queued call: a capability to move", false, e);
            }
        };
        let sent = cap.into_raw();
        let mut m = moving(desc([CALL, 0, 0, 0]), sent);
        m.deadline = deadline;
        let r = sys::ipc::call_msg(s.ep.as_ref(), &mut m);
        let back = now_ns();
        let returned = m.caps[0].handle as HandleWord;
        let is_back = returned != sent && live_with(returned, b) && !live_with(sent, b);
        // Closed as this try ends.
        let _back = Cap::<Endpoint>::from_raw(returned);
        let rep = report(&s);
        let w = rep.unwrap_or([0; 4]);
        crate::end(s.task);
        if rep.is_ok() && w[0] == 0 && left > 0 {
            continue;
        }
        t.check(b"a call still queued at its deadline ends Deadline", r == Err(IpcError::Deadline), word(&r));
        t.check(b"and not before the deadline", back >= deadline, ((back as i64 - deadline as i64) / 1_000) as isize);
        t.check(b"the capability it moved is back in the caller", is_back, 0);
        t.check(b"the server never receives the withdrawn call", rep.is_ok() && w[0] == 1 && w[1] == 0, w[0] as isize);
        return;
    }
}

/// Kernel faults: a delegated warrant the delegate cannot answer with, an answer that never reaches the caller, or
/// a thread that gave the warrant away still able to answer.
// covers: SYS_IPC_REPLY_DELEGATE good
fn delegated(t: &mut Tap, meet: CapRef<'_, Endpoint>) {
    let s = match start_server(b"delegate", meet, || 0) {
        Ok(s) => s,
        Err(e) => return t.check(b"a delegated reply: started", false, e),
    };
    let mut m = desc([CALL, 41, 0, 0]);
    let r = sys::ipc::call_msg(s.ep.as_ref(), &mut m);
    t.check(
        b"the caller sees the answer of the thread the reply was delegated to",
        r.is_ok() && m.words[0] == ANSWER && m.words[1] == 42,
        word(&r),
    );
    let rep = report(&s);
    let w = rep.unwrap_or([u64::MAX; 4]);
    t.check(b"the delegation and the delegate's reply are taken", rep.is_ok() && w[0] == 0 && w[2] == 0, w[2] as i64 as isize);
    t.check(
        b"the thread that gave the warrant away is refused NotHolder",
        w[1] as i64 as isize == IpcError::NotHolder.word(),
        w[1] as i64 as isize,
    );
    crate::end(s.task);
}

/// A region a child made, wrote and shared, mapped here at the address given; the child has ended.
fn region_of_the_dead(meet: CapRef<'_, Endpoint>) -> Result<(Cap<Shm>, usize), isize> {
    let (task, b) = start_child(b"creator", meet)?;
    let mut m = MsgDesc::default();
    let Some(h) = accept_from(b, CALL, &mut m) else {
        crate::end(task);
        return Err(st(sys::Status::TimedOut));
    };
    let shm = (m.n_caps == 1).then(|| m.caps[0].handle as HandleWord).and_then(Cap::<Shm>::from_raw).ok_or(sys::E_INVAL);
    let mapped = shm.and_then(|s| sys::mem::map(&s).map(|p| (s, p.as_ptr() as usize)).map_err(|e| e.word()));
    let _ = sys::ipc::reply_msg(h, &mut desc([ANSWER, 0, 0, 0]));
    let died = reap(&task, WAIT_MS).is_some();
    crate::end(task);
    if died { mapped } else { Err(st(sys::Status::TimedOut)) }
}

/// Bytes of other processes' memory this one uses, or -1 when it cannot be read.
fn borrowed() -> isize {
    let told = sys::domain::memory().ok().and_then(|m| m.get(azos_abi::invoke::MEMORY_BORROWED));
    told.map_or(-1, |u| u.used as isize)
}

/// A child makes a region, writes it, shares it and dies while this process has it mapped. Kernel faults: a page that goes
/// with its creator, or one counted in this process's own memory. Then ten do. Kernel fault: a death that leaves this process
/// unable to make an endpoint or map a page. Mutant `memobj-payer-end-unsettled`.
fn creator_dies(t: &mut Tap, meet: CapRef<'_, Endpoint>) {
    let (own, lent) = (pages_used(), borrowed());
    let (shm, at) = match region_of_the_dead(meet) {
        Ok(x) => x,
        Err(e) => return t.check(b"a region whose creator dies: mapped", false, e),
    };
    t.check(b"a region reads the same once its creator died", holds(at, 1, RING_TAG), at as isize);
    let took = borrowed() - lent;
    // One page, its header, and at most two tables for the mapping, which are this process's own.
    let grew = pages_used() - own;
    t.check(b"it counts as borrowed and not as this process's own", took >= sys::page_size() as isize && grew <= 2, took);
    let freed = sys::mem::release(shm).is_ok();
    t.check(b"until it releases the region", freed && borrowed() == lent, borrowed() - lent);

    let held: [Option<Cap<Shm>>; 10] = core::array::from_fn(|_| region_of_the_dead(meet).ok().map(|(shm, _)| shm));
    let all = held.iter().flatten().count();
    let page = sys::mem::map_anon(sys::page_size(), sys::Prot::READ_WRITE);
    let works = sys::ipc::create_endpoint().is_ok() && page.is_ok();
    if let Ok(p) = page {
        // SAFETY: the page mapped just above; nothing else names it.
        let _ = unsafe { sys::mem::unmap_anon(p, sys::page_size()) };
    }
    let back = held.into_iter().flatten().fold(true, |ok, shm| sys::mem::release(shm).is_ok() && ok);
    t.check(b"ten creators die and this process goes on", all == 10 && works && back && borrowed() == lent, all as isize);
}

pub fn child(mode: &[u8]) {
    match mode {
        b"creator" => create_and_die(),
        b"die" => serve_die(),
        b"hold" => serve_hold(),
        b"late" => serve_late(),
        b"delegate" => serve_delegate(),
        b"caller" => call_and_wait(),
        _ => {}
    }
}

/// The parent's meeting point, lent at the start.
fn meeting_point() -> CapRef<'static, Endpoint> {
    sys::roles::cap::<Endpoint>(Role::Grant(0)).unwrap_or_else(|_| sys::exit(EXIT_NO_HELLO))
}

/// Create this child's endpoint and move a call right to it to the parent; the words the parent answered.
fn hello() -> (Cap<Endpoint>, [u64; 4]) {
    let meet = meeting_point();
    let Ok(ep) = sys::ipc::create_endpoint() else { sys::exit(EXIT_NO_HELLO) };
    let Ok(call) = sys::caps::derive(&ep, CapPerms::WRITE.union(CapPerms::TRANSFER), 1, 0) else { sys::exit(EXIT_NO_HELLO) };
    match sys::ipc::call_moving(meet, [HELLO, 0, 0, 0], call) {
        Ok(w) => (ep, w),
        Err(_) => sys::exit(EXIT_NO_HELLO),
    }
}

/// The next call on this child's endpoint, at most `caps` moved with it.
fn take(m: &mut MsgDesc, caps: u8) -> u64 {
    let end = now_ns().saturating_add(WAIT_MS * 1_000_000);
    while now_ns() < end {
        if let Ok(Some(h)) = sys::ipc::accept_msg_taking(m, caps) {
            return h;
        }
    }
    sys::exit(EXIT_NO_CALL)
}

fn answer(h: u64, words: [u64; 4]) -> isize {
    word(&sys::ipc::reply_msg(h, &mut desc(words)))
}

fn serve_die() -> ! {
    let _ep = hello();
    let mut m = MsgDesc::default();
    let _ = take(&mut m, 1);
    sys::exit(EXIT_TOOK_CALL)
}

fn serve_hold() -> ! {
    let _ep = hello();
    let mut m = MsgDesc::default();
    let h = take(&mut m, 1);
    let (cap, deadline) = (m.caps[0].handle as HandleWord, m.deadline);
    let r = take(&mut m, 0);
    let badge = sys::caps::describe(cap).map_or(0, |i| i.badge);
    let mut rep = moving(desc([ANSWER, 0, 0, 0]), cap);
    let late = word(&sys::ipc::reply_msg(h, &mut rep));
    let left = badge != 0 && live_with(rep.caps[0].handle as HandleWord, badge);
    let words = [late as u64, u64::from(badge != 0) | u64::from(left) << 1, u64::from(badge), deadline];
    answer(r, words);
    // The numbered request; then the parent makes one that must not come, and ends this child.
    let r = take(&mut m, 0);
    answer(r, words);
    let _ = take(&mut m, 0);
    sys::exit(EXIT_CALL_RETURNED)
}

/// Accepts only once the caller's deadline is `LATE_MS` behind it: the first call it takes then must be the report.
fn serve_late() -> ! {
    let (_ep, said) = hello();
    let at = said[0].saturating_add(LATE_MS * 1_000_000);
    while now_ns() < at {
        sys::sleep(10);
    }
    let mut m = MsgDesc::default();
    let first = take(&mut m, 1);
    if m.words[0] == REPORT {
        answer(first, [1, u64::from(m.n_caps), 0, 0]);
        sys::exit(0);
    }
    let stale = answer(first, [WRONG, 0, 0, 0]);
    let r = take(&mut m, 0);
    answer(r, [0, 0, stale as u64, 0]);
    sys::exit(0)
}

static GO: AtomicU32 = AtomicU32::new(0);
static DONE: AtomicU32 = AtomicU32::new(0);
static DELEGATE_RC: AtomicU64 = AtomicU64::new(u64::MAX);

#[repr(C, align(16))]
struct Stack([u8; 4096]);
static mut STACK: Stack = Stack([0; 4096]);

extern "C" fn delegate(_z: u64, _stack: u64, h: u64) -> ! {
    while GO.load(Ordering::Acquire) == 0 {
        let _ = sys::futex::wait(&GO, 0, WAIT_MS * 1_000_000);
    }
    DELEGATE_RC.store(answer(h, [ANSWER, 42, 0, 0]) as u64, Ordering::Relaxed);
    DONE.store(1, Ordering::Release);
    let _ = sys::futex::wake(&DONE, 1);
    sys::thread_exit(0)
}

fn serve_delegate() -> ! {
    let _ep = hello();
    let mut m = MsgDesc::default();
    let h = take(&mut m, 0);
    let top = core::ptr::addr_of_mut!(STACK) as usize + core::mem::size_of::<Stack>();
    // SAFETY: the one thread of this process that runs on STACK, whose top is 16-byte aligned.
    let Ok(thread) = (unsafe { sys::thread::create_with_tls(delegate, top, h, core::ptr::null_mut(), 0) }) else { sys::exit(EXIT_NO_CALL) };
    let handed = word(&sys::ipc::reply_delegate(h, thread.as_ref()));
    let mine = answer(h, [WRONG, 0, 0, 0]);
    GO.store(1, Ordering::Release);
    let _ = sys::futex::wake(&GO, 1);
    let end = now_ns().saturating_add(WAIT_MS * 1_000_000);
    while DONE.load(Ordering::Acquire) == 0 && now_ns() < end {
        let _ = sys::futex::wait(&DONE, 0, 10_000_000);
    }
    let r = take(&mut m, 0);
    answer(r, [handed as u64, mine as u64, DELEGATE_RC.load(Ordering::Relaxed), 0]);
    sys::exit(0)
}

/// Shares a written region with the parent and exits once the parent has it mapped.
fn create_and_die() -> ! {
    let Ok((shm, at)) = sys::mem::create_mapped(1, sys::SHM_RW) else { sys::exit(EXIT_NO_CALL) };
    fill(at.as_ptr() as usize, 1, RING_TAG);
    let r = sys::ipc::call_sharing(meeting_point(), [CALL, 0, 0, 0], shm.as_ref());
    sys::exit(if r.is_ok() { 0 } else { EXIT_NO_CALL })
}

/// Calls the parent and waits: the parent stops it in the call.
fn call_and_wait() -> ! {
    let mut m = desc([CALL, 0, 0, 0]);
    let _ = sys::ipc::call_msg(meeting_point(), &mut m);
    sys::exit(EXIT_CALL_RETURNED)
}
