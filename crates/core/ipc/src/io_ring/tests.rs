// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering as AOrd};
use std::sync::Mutex;

const OWNER: u32 = 1;
const OTHER: u32 = 2;

/// `crate::harness::serial()` serialises this suite with the port
/// and irq_bind suites, which share the scheduler shim, and resets both
/// shims.
fn setup() -> std::sync::MutexGuard<'static, ()> {
    let g = crate::harness::serial();
    __io_ring_reset_for_tests();
    reset_hooks();
    // Kernel-mode creator → `owner_privileged`, so `dispatch_sqe`'s
    // capability checks pass and the submit path is drivable.
    azos_sched::shim_set_current(OWNER, 0);
    g
}

// ── The orphan window ──────────────────────────────────────────────────
//
// Reproduces "the owning task dies while a submit pass is in flight"
// deterministically and single-threaded: `dispatch_sqe` runs with the
// table lock dropped, so an opcode handler that calls
// `io_ring_release_all` re-enters the table from exactly the window the
// `in_flight` flag exists to protect.

/// The Domain's frame charge right after the exit hook, with the pass still running.
static CHARGED_DURING_PASS: AtomicU32 = AtomicU32::new(u32::MAX);
static ORPHAN_ARMED: AtomicBool = AtomicBool::new(false);
static ORPHAN_TID: AtomicU32 = AtomicU32::new(0);
static ORPHAN_PHYS: AtomicUsize = AtomicUsize::new(0);
static ORPHAN_RING: AtomicU32 = AtomicU32::new(0);
/// Frees observed on the ring's page *while the pass was still running*.
static FREES_DURING_PASS: AtomicU32 = AtomicU32::new(u32::MAX);
/// Owner reported by `io_ring_owner` during the pass.
static OWNER_DURING_PASS: AtomicUsize = AtomicUsize::new(0);
/// When non-zero, the hook also creates a ring for this TID inside the
/// window and starts a pass on it, standing for another hart.
static CREATE_IN_WINDOW_FOR: AtomicU32 = AtomicU32::new(0);
/// `(ring_id, phys_addr, claimed)` of the ring created inside the window.
static CREATED_IN_WINDOW: Mutex<Option<(u32, usize, bool)>> = Mutex::new(None);
/// The orphan's slot, as `__io_ring_slot_for_tests` saw it right after
/// that create.
static ORPHAN_SLOT_IN_WINDOW: Mutex<Option<(bool, bool, bool, usize)>> = Mutex::new(None);

/// Calls that reached `idl_call`, so a refusal can be shown to have
/// executed nothing.
static CALLS: AtomicU32 = AtomicU32::new(0);
static OWNER_PASS_GAP: crate::port_link::TestHook = crate::port_link::TestHook::new();

/// The orphan window, from inside the pass: the owner dies (and, when
/// asked, another ring is created) while the entry runs.
fn orphan_window() {
    if ORPHAN_ARMED.swap(false, AOrd::SeqCst) {
        io_ring_release_all(ORPHAN_TID.load(AOrd::SeqCst));
        FREES_DURING_PASS.store(
            azos_mm::shim_free_count(ORPHAN_PHYS.load(AOrd::SeqCst)),
            AOrd::SeqCst,
        );
        OWNER_DURING_PASS.store(
            io_ring_owner(ORPHAN_RING.load(AOrd::SeqCst)).unwrap_or(usize::MAX),
            AOrd::SeqCst,
        );
        CHARGED_DURING_PASS.store(azos_sched::shim_charged(ORPHAN_TID.load(AOrd::SeqCst)), AOrd::SeqCst);
        let creator = CREATE_IN_WINDOW_FOR.swap(0, AOrd::SeqCst);
        if creator != 0 {
            let made = io_ring_create(creator as usize)
                .map(|(id, phys)| (id, phys, claim_ring(id).is_some()));
            *CREATED_IN_WINDOW.lock().unwrap_or_else(|e| e.into_inner()) = made;
            *ORPHAN_SLOT_IN_WINDOW.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(__io_ring_slot_for_tests(ORPHAN_RING.load(AOrd::SeqCst)));
        }
    }
}

/// A window over a test's own buffer.
fn over(buf: &mut [u8]) -> SharedWindow<'_> {
    buf.into()
}

/// Takes a window's bytes as a hook of the kernel does: one copy.
fn taken(win: SharedWindow<'_>) -> Vec<u8> {
    let mut v = vec![0; win.len()];
    win.copy_out(&mut v);
    v
}

/// `(owner, cap, len)` of every send that reached the socket.
static NET_SEEN: Mutex<Vec<(u32, u64, usize)>> = Mutex::new(Vec::new());
fn hook_net_send(owner: u32, cap: u64, d: SharedWindow<'_>) -> OpResult {
    if CONTAINED.load(AOrd::SeqCst) {
        return Err(IO_ERR_CONTAINED);
    }
    if cap == BAD_CAP as u64 {
        return Err(E_STALE);
    }
    let l = taken(d).len();
    NET_SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((owner, cap, l));
    Ok(l as i32)
}
/// `(owner, cap, len, buffer address)` of every receive that reached the
/// socket.
static RECV_SEEN: Mutex<Vec<(u32, u64, usize, usize)>> = Mutex::new(Vec::new());
/// What a receive on the test socket delivers.
const RECV_BYTES: &[u8; 4] = b"RECV";
fn hook_net_recv(owner: u32, cap: u64, buf: SharedWindow<'_>) -> OpResult {
    if cap == BAD_CAP as u64 {
        return Err(E_STALE);
    }
    RECV_SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((owner, cap, buf.len(), buf.addr()));
    Ok(buf.copy_in(RECV_BYTES) as i32)
}

/// Connections waiting on the test listener.
static ACCEPT_WAITING: AtomicU32 = AtomicU32::new(0);
/// The handle the test listener's accept mints: its type bits make it
/// negative as an `i32`, as a real `Cap<Socket>` is.
const ACCEPTED: u64 = 0x1234_5678_9A00_0042;
/// A socket handle that was good at the submit and is revoked now; 0 for none.
static SOCK_REVOKED: AtomicU64 = AtomicU64::new(0);
fn hook_net_accept(_owner: u32, cap: u64) -> Option<Result<u64, i32>> {
    if cap == BAD_CAP as u64 || cap == SOCK_REVOKED.load(AOrd::SeqCst) {
        return Some(Err(E_STALE));
    }
    let n = ACCEPT_WAITING.load(AOrd::SeqCst);
    if n == 0 {
        return None;
    }
    ACCEPT_WAITING.store(n - 1, AOrd::SeqCst);
    Some(Ok(ACCEPTED))
}
/// Whether the test socket's handshake has ended (connected).
static CONNECTED: AtomicU32 = AtomicU32::new(0);
/// `(cap, peer port, deadline)` of every connect started.
static CONNECT_SEEN: Mutex<Vec<(u64, u16, u64)>> = Mutex::new(Vec::new());
/// The attempt id the test socket's connect start answers.
static CONNECT_ATTEMPT: AtomicU32 = AtomicU32::new(1);
/// The attempt the last look at a parked connect asked about.
static CONNECT_POLLED: AtomicU32 = AtomicU32::new(0);
fn hook_net_connect(_owner: u32, cap: u64, req: &azos_abi::net::ConnectReq) -> OpResult {
    if cap == BAD_CAP as u64 {
        return Err(E_STALE);
    }
    CONNECT_SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((cap, req.to.port(), req.deadline()));
    Ok(CONNECT_ATTEMPT.load(AOrd::SeqCst) as i32)
}
fn hook_net_connect_poll(_owner: u32, cap: u64, deadline_ns: u64, attempt: u32) -> Option<OpResult> {
    CONNECT_POLLED.store(attempt, AOrd::SeqCst);
    if cap == SOCK_REVOKED.load(AOrd::SeqCst) {
        return Some(Err(E_STALE));
    }
    if attempt != CONNECT_ATTEMPT.load(AOrd::SeqCst) {
        return Some(Ok(-1));
    }
    if CONNECTED.load(AOrd::SeqCst) != 0 {
        return Some(Ok(0));
    }
    if deadline_ns != u64::MAX && hook_deadline_reached(deadline_ns) {
        return Some(Ok(azos_abi::error::Status::TimedOut.to_syscall_ret() as i32));
    }
    None
}

/// The arena the test "pins": registered buffers live in it, as the kernel's
/// do in the direct map of the frames it pinned.
const ARENA_LEN: usize = 8192;
fn arena() -> usize {
    static BASE: AtomicUsize = AtomicUsize::new(0);
    let b = BASE.load(AOrd::SeqCst);
    if b != 0 {
        return b;
    }
    let fresh = Box::leak(vec![0u8; ARENA_LEN].into_boxed_slice()).as_ptr() as usize;
    match BASE.compare_exchange(0, fresh, AOrd::SeqCst, AOrd::SeqCst) {
        Ok(_) => fresh,
        Err(won) => won,
    }
}
fn arena_byte(i: usize) -> u8 {
    // SAFETY: inside the leaked arena.
    unsafe { *((arena() + i) as *const u8) }
}
/// The objects the test hooks hold a pin on, and the order they were taken.
static BUF_PINS: Mutex<Vec<u32>> = Mutex::new(Vec::new());
static BUF_NEXT: AtomicU32 = AtomicU32::new(1);
/// `(owner, cap, offset, len)` of every registration that reached the pin hook.
static BUF_PIN_SEEN: Mutex<Vec<(u32, u64, u32, u32)>> = Mutex::new(Vec::new());
/// A clone shares a frame of every pinned object: the kernel may not write.
static BUF_SHARED: AtomicBool = AtomicBool::new(false);
fn pins() -> Vec<u32> {
    BUF_PINS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}
fn hook_buf_pin(owner: u32, cap: u64, offset: u32, len: u32) -> Result<PinnedBuf, i32> {
    if cap == BAD_CAP as u64 {
        return Err(E_STALE);
    }
    BUF_PIN_SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((owner, cap, offset, len));
    match (offset as usize).checked_add(len as usize) {
        Some(end) if len != 0 && end <= ARENA_LEN => {}
        _ => return Err(IO_ERR_INVALID_PARAM),
    }
    let r = BUF_NEXT.fetch_add(1, AOrd::SeqCst);
    BUF_PINS.lock().unwrap_or_else(|e| e.into_inner()).push(r);
    Ok(PinnedBuf { r, holder: !r, kva: arena() + offset as usize })
}
fn hook_buf_unpin(r: u32, holder: u32) {
    let mut v = BUF_PINS.lock().unwrap_or_else(|e| e.into_inner());
    let at = v.iter().position(|&x| x == r && holder == !r).expect("a pin given back twice, never taken, or for another Domain");
    v.remove(at);
}
/// The owner released or moved the object: no use of any pin is allowed.
static BUF_UNMAPPED: AtomicBool = AtomicBool::new(false);
fn hook_buf_usable(_owner: u32, _r: u32, sink: bool) -> bool {
    !BUF_UNMAPPED.load(AOrd::SeqCst) && !(sink && BUF_SHARED.load(AOrd::SeqCst))
}

/// `(owner, endpoint, request words)` of every call that reached
/// `idl_call`. The test endpoint answers status 7 (a value no refusal
/// carries) and each request word past the header plus one; [`BAD_CAP`]
/// is refused as a stale handle.
static CALLS_SEEN: Mutex<Vec<(u32, u64, Vec<u64>)>> = Mutex::new(Vec::new());
/// The pass deadline of every call that reached `idl_call`.
static DEADLINES_SEEN: Mutex<Vec<u64>> = Mutex::new(Vec::new());
/// The test clock: calls made with a deadline so far, and how many of them
/// find it still ahead.
static CLOCK: AtomicU32 = AtomicU32::new(0);
static CLOCK_LIMIT: AtomicU32 = AtomicU32::new(u32::MAX);
/// The receipt the test endpoint hands back for an expired deadline, and the
/// errno it refuses with.
const RECEIPT: u64 = 0xEC1E_0001;
const E_EXPIRED: i32 = -216;
fn hook_idl_call(owner: u32, ep: u64, req: &[u64; CALL_WORDS], n: usize, deadline: u64, rep: &mut [u64; CALL_WORDS]) -> Result<(), i32> {
    if ep == BAD_CAP as u64 {
        return Err(E_STALE);
    }
    DEADLINES_SEEN.lock().unwrap_or_else(|e| e.into_inner()).push(deadline);
    // The test's clock: a call at or past `CLOCK_LIMIT` finds the deadline
    // expired, and its refusal carries a receipt.
    if deadline != 0 && CLOCK.fetch_add(1, AOrd::SeqCst) >= CLOCK_LIMIT.load(AOrd::SeqCst) {
        rep[..3].copy_from_slice(&[RECEIPT, 0, deadline]);
        return Err(E_EXPIRED);
    }
    CALLS.fetch_add(1, AOrd::SeqCst);
    CALLS_SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((owner, ep, req[..n].to_vec()));
    orphan_window();
    OWNER_PASS_GAP.run(true);
    rep[0] = 7;
    for (o, w) in rep.iter_mut().zip(req.iter()).take(n).skip(1) {
        *o = w + 1;
    }
    Ok(())
}
fn calls_seen() -> Vec<(u32, u64, Vec<u64>)> {
    CALLS_SEEN.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// An admission question an entry asked, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asked {
    Gate(OpGate),
    Pledge(u64, u8),
}
static ASKED: Mutex<Vec<Asked>> = Mutex::new(Vec::new());
fn asked() -> Vec<Asked> {
    ASKED.lock().unwrap_or_else(|e| e.into_inner()).clone()
}
fn ask(q: Asked) {
    ASKED.lock().unwrap_or_else(|e| e.into_inner()).push(q);
}
/// Refuse every seccomp question / every pledge question.
static DENY_ALL_SECCOMP: AtomicBool = AtomicBool::new(false);
static DENY_ALL_PLEDGE: AtomicBool = AtomicBool::new(false);

/// The one syscall number the test profile denies; 0 for none.
static SECCOMP_DENIES: AtomicU64 = AtomicU64::new(0);
fn hook_syscall_allowed(_owner: u32, nr: u64) -> bool {
    ask(Asked::Gate(OpGate::Syscall(nr)));
    !DENY_ALL_SECCOMP.load(AOrd::SeqCst) && SECCOMP_DENIES.load(AOrd::SeqCst) != nr
}
/// The one interface host key the test profile denies; 0 for none.
static IFACE_DENIES: AtomicU32 = AtomicU32::new(0);
fn hook_iface_allowed(_owner: u32, key: u16) -> bool {
    ask(Asked::Gate(OpGate::Iface(key)));
    !DENY_ALL_SECCOMP.load(AOrd::SeqCst) && IFACE_DENIES.load(AOrd::SeqCst) != key as u32
}
/// The one op the test profile denies; 0 for none.
static OP_DENIES: AtomicU32 = AtomicU32::new(0);
fn hook_op_allowed(_owner: u32, op: u16) -> bool {
    ask(Asked::Gate(OpGate::Op(op)));
    !DENY_ALL_SECCOMP.load(AOrd::SeqCst) && OP_DENIES.load(AOrd::SeqCst) != op as u32
}
/// The one pledge mask bit the test Domain has given up; 255 for none.
static PLEDGE_DROPPED: AtomicU32 = AtomicU32::new(255);
fn hook_pledge_allowed(_owner: u32, nr: u64, bit: u8) -> bool {
    ask(Asked::Pledge(nr, bit));
    !DENY_ALL_PLEDGE.load(AOrd::SeqCst) && PLEDGE_DROPPED.load(AOrd::SeqCst) != bit as u32
}
/// What `write_contained` answers.
static CONTAINED: AtomicBool = AtomicBool::new(false);
fn hook_write_contained() -> bool {
    CONTAINED.load(AOrd::SeqCst)
}

/// `(owner, kind)` of every refusal `note_denial` was asked to record.
static DENIALS: Mutex<Vec<(u32, CapType)>> = Mutex::new(Vec::new());
fn hook_note_denial(owner: u32, kind: CapType) {
    DENIALS.lock().unwrap_or_else(|e| e.into_inner()).push((owner, kind));
}
fn denials() -> Vec<(u32, CapType)> {
    DENIALS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}
/// The handle the file and channel hooks refuse, as a stale one.
const BAD_CAP: u32 = 0xDEAD;
const E_STALE: i32 = azos_abi::error::Status::CapStale.to_syscall_ret() as i32;
/// `(owner, cap, write, len)` of every call that reached a file or
/// channel hook (`write` is `true` for a channel send).
static IO_SEEN: Mutex<Vec<(u32, u64, bool, usize)>> = Mutex::new(Vec::new());
fn io_seen() -> Vec<(u32, u64, bool, usize)> {
    IO_SEEN.lock().unwrap_or_else(|e| e.into_inner()).clone()
}
fn io_hook(owner: u32, cap: u64, write: bool, len: usize) -> OpResult {
    if cap == BAD_CAP as u64 {
        return Err(E_STALE);
    }
    IO_SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((owner, cap, write, len));
    Ok(len as i32)
}
fn hook_file_io(owner: u32, cap: u64, place: azos_abi::fs::Place, write: bool, b: SharedWindow<'_>) -> OpResult {
    FILE_PLACES.lock().unwrap().push(place);
    if write {
        taken(b);
    }
    io_hook(owner, cap, write, b.len())
}
static FILE_PLACES: Mutex<Vec<azos_abi::fs::Place>> = Mutex::new(Vec::new());
/// `(badge, write, sector, len)` of every block entry that reached the
/// op table.
static BLOCK_SEEN: Mutex<Vec<(u32, bool, u64, usize)>> = Mutex::new(Vec::new());
/// Block entries that ran on the synchronous path (`block_io`).
static BLOCK_INLINE: AtomicU32 = AtomicU32::new(0);
fn hook_block_io(badge: u32, write: bool, sector: u64, b: SharedWindow<'_>) -> OpResult {
    let len = b.len();
    if write {
        taken(b);
    }
    BLOCK_SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((badge, write, sector, len));
    BLOCK_INLINE.fetch_add(1, AOrd::SeqCst);
    Ok(len as i32)
}

/// What the test's block request layer does with a run: 0 queues it, 1
/// cannot take it ([`BlockStart::Unqueueable`]), 2 refuses it, 3 answers a
/// READ [`BlockStart::Dirty`] (the write-back cache holds its range).
static BLOCK_MODE: AtomicU32 = AtomicU32::new(0);
/// The device fails every request it completes.
static BLOCK_FAILS: AtomicBool = AtomicBool::new(false);
/// The start-by time of a failed request went by: it never started.
static BLOCK_LATE: AtomicBool = AtomicBool::new(false);
/// The device holds every request: `block_service` completes none.
static BLOCK_HOLD: AtomicBool = AtomicBool::new(false);
static BLOCK_NEXT: AtomicU32 = AtomicU32::new(1);
static BLOCK_SERVICED: AtomicU32 = AtomicU32::new(0);
/// One queued request: its token, whether it writes, its length, its state
/// (`Q` queued, `OK` / `BAD` over, `GONE` orphaned) and what a write
/// carried when it was queued.
#[derive(Clone, Debug, PartialEq)]
struct Req { token: u32, write: bool, len: usize, state: u8, data: Vec<u8> }
const Q: u8 = 0;
const OK: u8 = 1;
const BAD: u8 = 2;
const GONE: u8 = 3;
static BLOCK_REQS: Mutex<Vec<Req>> = Mutex::new(Vec::new());
/// The deadline each queued request was given.
static BLOCK_DUE: Mutex<Vec<u64>> = Mutex::new(Vec::new());
static BLOCK_ORPHANS: Mutex<Vec<u32>> = Mutex::new(Vec::new());
fn block_reqs() -> Vec<Req> {
    BLOCK_REQS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}
fn block_orphans() -> Vec<u32> {
    BLOCK_ORPHANS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}
/// The byte a completed read of token `t` leaves in the window.
fn pattern(t: u32) -> u8 {
    0xA0 | (t as u8 & 0x0F)
}
fn hook_block_start(_owner: u32, badge: u32, write: bool, sector: u64, buf: SharedWindow<'_>, deadline: u64) -> BlockStart {
    let len = buf.len();
    match BLOCK_MODE.load(AOrd::SeqCst) {
        1 => return BlockStart::Unqueueable,
        2 => return BlockStart::Refused(IO_ERR_PERM),
        3 if !write => return BlockStart::Dirty,
        _ => {}
    }
    BLOCK_SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((badge, write, sector, len));
    let token = BLOCK_NEXT.fetch_add(1, AOrd::SeqCst);
    // A write's bytes are taken NOW, as the kernel's entry takes them.
    let data = if write { taken(buf) } else { Vec::new() };
    BLOCK_DUE.lock().unwrap_or_else(|e| e.into_inner()).push(deadline);
    BLOCK_REQS.lock().unwrap_or_else(|e| e.into_inner()).push(Req { token, write, len, state: Q, data });
    BlockStart::Queued(token)
}
fn hook_block_poll(token: u32, out: SharedWindow<'_>) -> Option<i32> {
    let mut q = BLOCK_REQS.lock().unwrap_or_else(|e| e.into_inner());
    let i = q.iter().position(|r| r.token == token)?;
    match q[i].state {
        Q => None,
        OK => {
            let r = q.remove(i);
            if !r.write {
                out.copy_in(&vec![pattern(token); out.len()]);
            }
            Some(r.len as i32)
        }
        _ => {
            q.remove(i);
            let why = if BLOCK_LATE.load(AOrd::SeqCst) { azos_abi::error::Status::Deadline } else { azos_abi::error::Status::Io };
            Some(why.to_syscall_ret() as i32)
        }
    }
}
fn hook_block_orphan(token: u32) {
    BLOCK_ORPHANS.lock().unwrap_or_else(|e| e.into_inner()).push(token);
    if let Some(r) = BLOCK_REQS.lock().unwrap_or_else(|e| e.into_inner()).iter_mut().find(|r| r.token == token) {
        r.state = GONE;
    }
}
/// The worker's turn: the oldest queued request ends (or none, with the
/// device held), and what orphaned requests held is freed.
fn hook_block_service() -> bool {
    BLOCK_SERVICED.fetch_add(1, AOrd::SeqCst);
    let mut q = BLOCK_REQS.lock().unwrap_or_else(|e| e.into_inner());
    q.retain(|r| r.state != GONE);
    // The real service sleeps until one request ends, so "more" always
    // follows progress; a held device is the test's way to have none, and
    // answers "nothing to wait for" so the pass returns.
    if BLOCK_HOLD.load(AOrd::SeqCst) {
        return false;
    }
    if let Some(r) = q.iter_mut().find(|r| r.state == Q) {
        r.state = if BLOCK_FAILS.load(AOrd::SeqCst) { BAD } else { OK };
    }
    q.iter().any(|r| r.state == Q)
}
fn block_seen() -> Vec<(u32, bool, u64, usize)> {
    BLOCK_SEEN.lock().unwrap_or_else(|e| e.into_inner()).clone()
}
/// The time counter, in nanoseconds, as `deadline_reached` reads it.
static NOW_NS: AtomicU64 = AtomicU64::new(0);
fn hook_deadline_reached(deadline: u64) -> bool {
    NOW_NS.load(AOrd::SeqCst) >= deadline
}
/// The clock offsets the ring timers convert with, and the step generation.
static OFFSETS: Mutex<azos_abi::time::ClockOffsets> = Mutex::new(azos_abi::time::ClockOffsets::ZERO);
fn hook_clock_now() -> (azos_abi::time::ClockOffsets, u64) {
    (*OFFSETS.lock().unwrap_or_else(|e| e.into_inner()), NOW_NS.load(AOrd::SeqCst))
}
/// Flush tickets: the last one asked for, and the last one done (the
/// test plays the flusher). `FLUSH_FAILS`: the done flush failed.
static FLUSH_ASKED: AtomicU64 = AtomicU64::new(0);
static FLUSH_DONE: AtomicU64 = AtomicU64::new(0);
static FLUSH_FAILS: AtomicBool = AtomicBool::new(false);
fn hook_file_fsync(owner: u32, cap: u64) -> OpResult64 {
    if cap == BAD_CAP as u64 {
        return Err(E_STALE);
    }
    IO_SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((owner, cap, false, 0));
    Ok(FLUSH_ASKED.fetch_add(1, AOrd::SeqCst) + 1)
}
fn hook_fsync_done(ticket: u64) -> Option<i32> {
    if FLUSH_DONE.load(AOrd::SeqCst) < ticket {
        None
    } else if FLUSH_FAILS.load(AOrd::SeqCst) {
        Some(azos_abi::error::Status::Io.to_syscall_ret() as i32)
    } else {
        Some(0)
    }
}
/// The flusher finishes every flush asked so far, and posts.
fn flush_now(fail: bool) {
    FLUSH_FAILS.store(fail, AOrd::SeqCst);
    FLUSH_DONE.store(FLUSH_ASKED.load(AOrd::SeqCst), AOrd::SeqCst);
    io_ring_flush_posted();
}
/// `false`: the submitting task is real-time (no block I/O).
static MAY_BLOCK: AtomicBool = AtomicBool::new(true);
fn hook_may_block() -> bool { MAY_BLOCK.load(AOrd::SeqCst) }
/// The ring's owner is real-time: `block_gate` refuses every block entry.
static RT_OWNER: AtomicBool = AtomicBool::new(false);
/// `block_gate` asks, one `(write, sector)` per entry.
static GATE_ASKED: Mutex<Vec<(bool, u64)>> = Mutex::new(Vec::new());
const RT_REFUSED: i32 = azos_abi::error::Status::RtProxy.to_syscall_ret() as i32;
fn hook_block_gate(_owner: u32, write: bool, sector: u64) -> Result<(), i32> {
    GATE_ASKED.lock().unwrap_or_else(|e| e.into_inner()).push((write, sector));
    if RT_OWNER.load(AOrd::SeqCst) { Err(RT_REFUSED) } else { Ok(()) }
}
/// `false`: a task that may block still hands its file entries to the
/// worker (Kconfig `IORING_ASYNC`); a test sets it to put the canary back.
static FILE_INLINE: AtomicBool = AtomicBool::new(!azos_limits::IORING_ASYNC);
fn hook_file_inline() -> bool { FILE_INLINE.load(AOrd::SeqCst) }
/// Worker wake-ups asked for.
static KICKS: AtomicU32 = AtomicU32::new(0);
fn hook_kick() { KICKS.fetch_add(1, AOrd::SeqCst); }
/// The notify word every `notify_word` look reads.
static WORD: AtomicU32 = AtomicU32::new(0);
/// Every `notify_word` look refuses, as for a revoked capability.
static REVOKED: AtomicBool = AtomicBool::new(false);
fn hook_notify_word(_owner: u32, cap: u64, _offset: u32) -> Result<u32, i32> {
    if cap == BAD_CAP as u64 || REVOKED.load(AOrd::SeqCst) { Err(E_STALE) } else { Ok(WORD.load(AOrd::SeqCst)) }
}

static TEST_OPS: IoRingOps = IoRingOps {
    syscall_allowed: hook_syscall_allowed,
    iface_allowed: hook_iface_allowed,
    op_allowed: hook_op_allowed,
    pledge_allowed: hook_pledge_allowed,
    write_contained: hook_write_contained,
    net_send:    hook_net_send,
    net_recv:    hook_net_recv,
    note_denial: hook_note_denial,
    file_io:     hook_file_io,
    block_io:    hook_block_io,
    block_start: hook_block_start,
    block_gate:  hook_block_gate,
    block_poll:  hook_block_poll,
    block_orphan: hook_block_orphan,
    block_service: hook_block_service,
    deadline_reached: hook_deadline_reached,
    clock_now: hook_clock_now,
    notify_word: hook_notify_word,
    file_fsync:  hook_file_fsync,
    fsync_done:  hook_fsync_done,
    may_block:   hook_may_block,
    file_inline: hook_file_inline,
    handoff_kick: Some(hook_kick),
    buf_pin:     hook_buf_pin,
    buf_unpin:   hook_buf_unpin,
    buf_usable:  hook_buf_usable,
    idl_call:    hook_idl_call,
    net_accept:  hook_net_accept,
    net_connect: hook_net_connect,
    net_connect_poll: hook_net_connect_poll,
    child_note:  hook_child_note,
};

/// `(handle, exit note)` of every child that ended and nobody has reaped.
static CHILD_NOTES: Mutex<Vec<(u64, i32)>> = Mutex::new(Vec::new());
/// A handle whose Domain holds no child of the owner.
const NOT_A_CHILD: u32 = 0xC0;
const E_NOT_CHILD: i32 = azos_abi::error::Status::NotChild.to_syscall_ret() as i32;
fn hook_child_note(_owner: u32, cap: u64) -> Option<OpResult> {
    if cap == SOCK_REVOKED.load(AOrd::SeqCst) {
        return Some(Err(E_STALE));
    }
    if cap == NOT_A_CHILD as u64 {
        return Some(Err(E_NOT_CHILD));
    }
    let mut notes = CHILD_NOTES.lock().unwrap_or_else(|e| e.into_inner());
    let i = notes.iter().position(|n| n.0 == cap)?;
    Some(Ok(notes.remove(i).1))
}

/// Put the test table's hooks back to "allow, not contained, nothing seen".
fn reset_hooks() {
    CLAIM_GAP.set(None);
    VACATE_GAP.set(None);
    HANDOFF_GAP.set(None);
    PARKED_GAP.set(None);
    OWNER_PASS_GAP.set(None);
    CALLS.store(0, AOrd::SeqCst);
    CONNECT_ATTEMPT.store(1, AOrd::SeqCst);
    SOCK_REVOKED.store(0, AOrd::SeqCst);
    CONNECT_POLLED.store(0, AOrd::SeqCst);
    CONNECT_SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    BLOCK_SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    BLOCK_INLINE.store(0, AOrd::SeqCst);
    BLOCK_MODE.store(0, AOrd::SeqCst);
    BLOCK_FAILS.store(false, AOrd::SeqCst);
    BLOCK_HOLD.store(false, AOrd::SeqCst);
    BLOCK_LATE.store(false, AOrd::SeqCst);
    BLOCK_DUE.lock().unwrap_or_else(|e| e.into_inner()).clear();
    BLOCK_NEXT.store(1, AOrd::SeqCst);
    BLOCK_SERVICED.store(0, AOrd::SeqCst);
    BLOCK_REQS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    BLOCK_ORPHANS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    for f in BLOCK_PARKED.iter() { f.store(false, AOrd::SeqCst); }
    SECCOMP_DENIES.store(0, AOrd::SeqCst);
    IFACE_DENIES.store(0, AOrd::SeqCst);
    OP_DENIES.store(0, AOrd::SeqCst);
    PLEDGE_DROPPED.store(255, AOrd::SeqCst);
    DENY_ALL_SECCOMP.store(false, AOrd::SeqCst);
    DENY_ALL_PLEDGE.store(false, AOrd::SeqCst);
    ASKED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    CONTAINED.store(false, AOrd::SeqCst);
    DENIALS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    CALLS_SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    DEADLINES_SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    CLOCK.store(0, AOrd::SeqCst);
    CLOCK_LIMIT.store(u32::MAX, AOrd::SeqCst);
    IO_SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    NOW_NS.store(0, AOrd::SeqCst);
    WORD.store(0, AOrd::SeqCst);
    REVOKED.store(false, AOrd::SeqCst);
    FLUSH_ASKED.store(0, AOrd::SeqCst);
    FLUSH_DONE.store(0, AOrd::SeqCst);
    FLUSH_FAILS.store(false, AOrd::SeqCst);
    for f in FLUSH_PARKED.iter().chain(&CHILD_ENDED) { f.store(false, AOrd::SeqCst); }
    for i in 0..MAX_IO_RINGS { set_child_waiter(i, 0); }
    CHILD_NOTES.lock().unwrap_or_else(|e| e.into_inner()).clear();
    for f in HANDOFF.iter() { f.store(false, AOrd::SeqCst); }
    for t in HANDOFF_TAIL.iter() { t.store(0, AOrd::SeqCst); }
    MAY_BLOCK.store(true, AOrd::SeqCst);
    RT_OWNER.store(false, AOrd::SeqCst);
    GATE_ASKED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    FILE_INLINE.store(!azos_limits::IORING_ASYNC, AOrd::SeqCst);
    KICKS.store(0, AOrd::SeqCst);
    NET_SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    RECV_SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    BUF_PINS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    BUF_PIN_SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    BUF_SHARED.store(false, AOrd::SeqCst);
    BUF_UNMAPPED.store(false, AOrd::SeqCst);
    // SAFETY: inside the leaked arena; no pass runs between tests.
    unsafe { core::ptr::write_bytes(arena() as *mut u8, 0, ARENA_LEN) };
}

/// An unassigned opcode must REFUSE, not report success: from the
/// submitter's side an `IO_OK` for work not done is indistinguishable
/// from work done. 10 and 11 once named camera capture and IRQ wait,
/// which answered `IO_OK` without doing either; they are the buffer
/// opcodes now. 1 to 7 were the device opcodes (`OP_CALL` carries every
/// device now), and 15 was never assigned; 22 and 23 (connect, accept) park, so
/// the completes-now `dispatch_sqe` refuses them. The op-table hooks are shared
/// state: the test holds the suite's serial lock.
///
/// **The positive control is what gives this teeth.** Asserting only that
/// two opcodes fail passes against a `dispatch_sqe` that fails on
/// everything, which would be a far worse regression than the one being
/// fixed. `OP_NOP` must still succeed.
///
/// **Canary.** Make the `_` arm answer `IO_OK`: this must go red while the
/// `OP_NOP` assertion stays green.
#[test]
fn an_unimplemented_opcode_refuses_instead_of_reporting_success() {
    let _g = setup();
    let mut buf = [0u8; RING_DATA_BUF_SIZE];
    let mut bufs = RegBufSet::EMPTY;
    let sqe_for = |op: u16| SqEntry {
        opcode: op,
        flags: 0,
        param0: 0,
        param1: 0,
        param2: 0,
        addr: 0,
        reg: 0,
        param3: 0,
        user_data: 0,
    };
    assert_eq!(IO_ERR_INVALID_OP, azos_abi::error::Status::Unsupported.to_syscall_ret() as i32, "an unknown opcode is Unsupported");
    let step = |op: u16, buf: &mut [u8; RING_DATA_BUF_SIZE], bufs: &mut RegBufSet| -> OpResult {
        let a = admit_entry(&TEST_OPS, 1, op)?;
        dispatch_sqe(&sqe_for(op), over(buf), bufs, &TEST_OPS, 1, 0, &a)
    };
    for op in [1u16, 2, 3, 4, 5, 6, 7, 15, 22, 23] {
        assert_eq!(
            step(op, &mut buf, &mut bufs),
            Err(IO_ERR_INVALID_OP),
            "opcode {op} is not implemented and must not answer IO_OK"
        );
    }
    // Positive control: the dispatch still works.
    assert_eq!(
        match dispatch_entry(&sqe_for(OP_NOP), over(&mut buf), &mut bufs, &TEST_OPS, 1, true, true, false, true, 0, &Limits::of(0)) {
            Step::Done(r) => r,
            _ => Err(IO_ERR_INVALID_OP),
        },
        Ok(IO_OK),
        "OP_NOP must still succeed — otherwise this test passes against a \
         dispatch that refuses everything"
    );
}

/// Queue one `OP_CALL` on the ring page (endpoint 0, the window at 0).
unsafe fn queue_call_sqe(phys: usize) {
    // `phys` is PHYSICAL; the kernel writes the ring through its own
    // view of that page — identity on riscv64, upper half on aarch64.
    let ring = azos_mm::addr::phys_to_virt(phys) as *mut IoRing;
    (*ring).sq_entries[0] = SqEntry {
        opcode: OP_CALL,
        flags: 0,
        param0: 0,
        param1: 0,
        param2: 1,
        addr: 0,
        reg: 0,
        param3: 0,
        user_data: 0xABCD_1234,
    };
    (*ring).sq_tail.store(1, Ordering::Release);
}

/// Submit exactly one SQE and return its completion `result`.
///
/// Goes through the real `io_ring_submit`, so the claim/release discipline
/// and the owner/privilege plumbing are exercised too — a test that called
/// `dispatch_sqe` directly would prove nothing about what ring 3 reaches.
/// Submit ring `id`, then (when the kernel hands every file entry and queues
/// every block entry to the worker, Kconfig `IORING_ASYNC`, and the
/// submitter may block) the worker's turn, the way the kernel's worker task
/// takes it after the wake-up. Answers the completions written in all, or
/// the submit's error. An RT submitter's hand-off is the test's to run.
fn submit_settled(id: u32) -> i32 {
    let ring = azos_mm::addr::phys_to_virt(IO_RINGS.lock_irqsave()[ring_slot(id)].phys_addr) as *mut IoRing;
    // SAFETY: a live ring of this test; the page is only read.
    let before = unsafe { (*ring).cq_tail.load(Ordering::Acquire) };
    let n = io_ring_submit(id);
    if n < 0 {
        return n;
    }
    if azos_limits::IORING_ASYNC && MAY_BLOCK.load(AOrd::SeqCst) {
        io_ring_worker_pass();
    }
    // SAFETY: `ring` is this test's live ring page; this is an atomic access.
    unsafe { (*ring).cq_tail.load(Ordering::Acquire) }.wrapping_sub(before) as i32
}

/// Queue `sqe`, submit ring `id` through [`submit_settled`] and consume
/// its one completion, answering that completion's `result`.
///
/// # Safety
///
/// `phys` is the physical address of a live ring page created by the
/// calling test as ring `id`, and nothing else touches that ring meanwhile.
unsafe fn submit_one(id: u32, phys: usize, sqe: SqEntry) -> i32 {
    // `phys` is PHYSICAL; the kernel writes the ring through its own
    // view of that page — identity on riscv64, upper half on aarch64.
    let ring = azos_mm::addr::phys_to_virt(phys) as *mut IoRing;
    let head = (*ring).sq_head.load(Ordering::Acquire);
    let tail = (*ring).sq_tail.load(Ordering::Acquire);
    (*ring).sq_entries[(tail as usize) % RING_SQ_SIZE] = sqe;
    (*ring).sq_tail.store(tail.wrapping_add(1), Ordering::Release);
    let cq_before = (*ring).cq_tail.load(Ordering::Acquire);
    assert_eq!(submit_settled(id), 1, "submit did not produce one completion");
    let _ = head;
    // Consume it, as a ring client does: an undrained CQ stops the ring
    // after `RING_CQ_SIZE` completions.
    (*ring).cq_head.store(cq_before.wrapping_add(1), Ordering::Release);
    (*ring).cq_entries[(cq_before as usize) % RING_CQ_SIZE].result
}

fn sqe(opcode: u16, param0: u32, param1: u32, param2: u32, addr: u16, reg: u16) -> SqEntry {
    SqEntry { opcode, flags: 0, param0, param1, param2, addr, reg, param3: 0, user_data: 0 }
}

/// [`sqe`] with each field the opcode does not read left zero.
fn shaped(opcode: u16, param0: u32, param1: u32, param2: u32) -> SqEntry {
    use azos_abi::io_ring::{sqe_fields, SQE_P0, SQE_P1, SQE_P2};
    let f = sqe_fields(opcode, false);
    let keep = |bit: u8, v: u32| if f & bit != 0 { v } else { 0 };
    sqe(opcode, keep(SQE_P0, param0), keep(SQE_P1, param1), keep(SQE_P2, param2), 0, 0)
}

/// **A ring is kernel memory kept for its creator's Domain, and its page a
/// frame of the budget.** Both are charged at create to the calling process
/// and refused together (nothing stays charged when either refuses), and both
/// go back with the ring.
/// **Canary** (by hand): drop the kmem discharge in `uncharge_owner`: the
/// `used == 0` row goes red.
#[test]
fn a_ring_is_charged_a_frame_and_its_entry_and_both_are_given_back() {
    use crate::cap_store::{kmem_fake, KMEM_IO_RING};
    let _g = setup();
    kmem_fake::install();
    let key = crate::cap_store::domain_key_of(OWNER);
    kmem_fake::forget(key);
    kmem_fake::set_limit(key, RING_KMEM_BYTES);
    let before = azos_sched::shim_charged(OWNER);
    let (id, _phys) = io_ring_create(OWNER as usize).unwrap();
    assert_eq!(azos_sched::shim_charged(OWNER), before + 1, "the page, a frame");
    assert_eq!(kmem_fake::used(key, KMEM_IO_RING), RING_KMEM_BYTES, "the entry, kernel memory");
    assert!(io_ring_create(OWNER as usize).is_none(), "the ledger is full");
    assert_eq!(azos_sched::shim_charged(OWNER), before + 1, "a refusal left no frame charged");
    assert_eq!(kmem_fake::used(key, KMEM_IO_RING), RING_KMEM_BYTES);
    assert!(io_ring_destroy(id));
    assert_eq!(azos_sched::shim_charged(OWNER), before);
    assert_eq!(kmem_fake::used(key, KMEM_IO_RING), 0, "destroy gave the entry back");
    let (_id2, _p2) = io_ring_create(OWNER as usize).unwrap();
    io_ring_release_all(OWNER);
    assert_eq!(kmem_fake::used(key, KMEM_IO_RING), 0, "the owner's exit gave it back");
    kmem_fake::forget(key);
}

#[test]
fn owner_death_mid_pass_defers_the_page_free_to_release_ring() {
    use crate::cap_store::{kmem_fake, KMEM_IO_RING};
    let _g = setup();
    kmem_fake::install();
    let key = crate::cap_store::domain_key_of(OWNER);
    kmem_fake::forget(key);
    // Three pages the Domain holds for something else: a ring given back
    // twice (or not at all) would show against them.
    assert!(azos_sched::mm_charge(3));
    let before = azos_sched::shim_charged(OWNER);
    io_ring_register_ops(&TEST_OPS);

    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    assert_eq!(azos_sched::shim_charged(OWNER), before + 1);
    ORPHAN_ARMED.store(true, AOrd::SeqCst);
    ORPHAN_TID.store(OWNER, AOrd::SeqCst);
    ORPHAN_PHYS.store(phys, AOrd::SeqCst);
    ORPHAN_RING.store(id, AOrd::SeqCst);
    FREES_DURING_PASS.store(u32::MAX, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `queue_call_sqe`).
    unsafe { queue_call_sqe(phys) };

    let completions = io_ring_submit(id);

    // The handler ran, so the task really did "die" mid-pass.
    assert_eq!(completions, 1);
    assert_ne!(FREES_DURING_PASS.load(AOrd::SeqCst), u32::MAX, "hook never ran");

    // THE PROPERTY: the exit hook must NOT free the page under a live
    // pass — that is the use-after-free `in_flight` exists to prevent.
    assert_eq!(
        FREES_DURING_PASS.load(AOrd::SeqCst), 0,
        "page was freed while a submit pass was still writing to it"
    );
    // ...but the slot is already closed to new claims.
    assert_eq!(OWNER_DURING_PASS.load(AOrd::SeqCst), usize::MAX);
    // The Domain's page and entry went back at the exit, once, from the key
    // stored at create: not at the pass's end, after the owner's slot may be
    // reused. Canary `io-ring-exit-keeps-charge-canary`.
    assert_eq!(CHARGED_DURING_PASS.load(AOrd::SeqCst), before, "the ring's page went back at the exit, with the pass still running");
    assert_eq!(azos_sched::shim_charged(OWNER), before, "and once, not again at the pass's end");
    assert_eq!(kmem_fake::used(key, KMEM_IO_RING), 0, "and its entry");
    kmem_fake::forget(key);

    // And once the claim is released, the page is freed exactly once.
    assert_eq!(azos_mm::shim_free_count(phys), 1);
    let (active, in_flight, orphaned, _) = __io_ring_slot_for_tests(id);
    assert!(!active && !in_flight && !orphaned);
    assert_eq!(azos_mm::shim_pages_in_use(), 0);

    // The completion the dying task's pass produced is still coherent —
    // it was written into a page that stayed valid throughout.
    // (Read before reuse; the slot is reusable immediately after.)
    let (id2, _phys2) = io_ring_create(OTHER as usize).unwrap();
    assert_eq!(id2, id);
}

#[test]
fn a_ring_orphaned_mid_pass_accepts_no_new_claim() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    ORPHAN_ARMED.store(true, AOrd::SeqCst);
    ORPHAN_TID.store(OWNER, AOrd::SeqCst);
    ORPHAN_PHYS.store(phys, AOrd::SeqCst);
    ORPHAN_RING.store(id, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `queue_call_sqe`).
    unsafe { queue_call_sqe(phys) };
    io_ring_submit(id);

    // After the deferred free the slot is empty, so every accessor that
    // could dereference `phys_addr` refuses first.
    assert!(io_ring_owner(id).is_none());
    assert!(!io_ring_destroy(id));
    assert_eq!(azos_mm::shim_free_count(phys), 1);
}

/// A slot whose owner died mid-pass is not free until that pass ends.
///
/// `io_ring_create` took any `!active` slot, and `io_ring_release_all`
/// leaves exactly that shape (`active = false, orphaned = true`) while a
/// pass is in flight. A create in that window overwrote the record: the
/// orphan's page was never freed, and the pass's `release_ring` then
/// cleared `in_flight` on the NEW ring, opening `io_ring_destroy` on a ring
/// still being submitted on another hart.
///
/// Driven from inside the pass, like the orphan test above. The second
/// ring's own pass is a direct `claim_ring`, standing for another hart.
///
/// **Canary.** Make the free-slot test in `io_ring_create` `!active` again:
/// the first assertion goes red.
#[test]
fn a_create_while_an_orphan_is_in_flight_does_not_take_its_slot() {
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    *CREATED_IN_WINDOW.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *ORPHAN_SLOT_IN_WINDOW.lock().unwrap_or_else(|e| e.into_inner()) = None;

    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    ORPHAN_ARMED.store(true, AOrd::SeqCst);
    ORPHAN_TID.store(OWNER, AOrd::SeqCst);
    ORPHAN_PHYS.store(phys, AOrd::SeqCst);
    ORPHAN_RING.store(id, AOrd::SeqCst);
    CREATE_IN_WINDOW_FOR.store(OTHER, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `queue_call_sqe`).
    unsafe { queue_call_sqe(phys) };

    assert_eq!(io_ring_submit(id), 1);
    let (new_id, new_phys, claimed) = CREATED_IN_WINDOW
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .expect("the hook did not create a ring inside the window");

    assert_ne!(new_id, id, "a create during the orphan's pass took the orphan's slot");
    assert_eq!(
        *ORPHAN_SLOT_IN_WINDOW.lock().unwrap_or_else(|e| e.into_inner()),
        Some((false, true, true, phys)),
        "the create overwrote the orphan's slot record while its pass was running"
    );
    assert!(claimed, "the second ring's pass could not start");
    // The orphan's page came back exactly once, when its pass ended.
    assert_eq!(azos_mm::shim_free_count(phys), 1, "the orphan's page was never freed");
    // The ending pass left the second ring, its page and its claim alone.
    assert_eq!(
        __io_ring_slot_for_tests(new_id),
        (true, true, false, new_phys),
        "the orphan's pass ending touched the new ring"
    );
    assert_eq!(azos_mm::shim_free_count(new_phys), 0);

    release_ring(new_id);
    assert!(io_ring_destroy(new_id));
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
}

// ── The ordinary (not in flight) path ──────────────────────────────────

#[test]
fn release_all_frees_only_the_dying_tasks_rings_and_their_pages() {
    let _g = setup();
    let (a, pa) = io_ring_create(OWNER as usize).unwrap();
    let (b, pb) = io_ring_create(OTHER as usize).unwrap();
    let (c, pc) = io_ring_create(OWNER as usize).unwrap();
    assert_eq!(azos_mm::shim_pages_in_use(), 3);

    io_ring_release_all(OWNER);

    assert!(io_ring_owner(a).is_none());
    assert!(io_ring_owner(c).is_none());
    assert_eq!(azos_mm::shim_free_count(pa), 1);
    assert_eq!(azos_mm::shim_free_count(pc), 1);
    // The other task's ring and page are untouched.
    assert_eq!(io_ring_owner(b), Some(OTHER as usize));
    assert_eq!(azos_mm::shim_free_count(pb), 0);
    assert_eq!(azos_mm::shim_pages_in_use(), 1);
}

#[test]
fn release_all_is_idempotent_and_never_double_frees() {
    let _g = setup();
    let (_a, pa) = io_ring_create(OWNER as usize).unwrap();
    io_ring_release_all(OWNER);
    io_ring_release_all(OWNER);
    io_ring_release_all(OWNER);
    assert_eq!(azos_mm::shim_free_count(pa), 1);
}

#[test]
fn exhausting_the_table_then_killing_an_owner_restores_capacity() {
    let _g = setup();
    // TWO owners: one can no longer fill the table, because the per-task
    // quota landed with the rule that minting without one is
    // exhaustion. The property under test is unchanged — reclaiming a dead
    // task's rings returns both the slots and the PAGES.
    const THIRD: u32 = 4242;
    for i in 0..MAX_IO_RINGS_PER_TASK {
        assert!(io_ring_create(OWNER as usize).is_some(), "owner, slot {i}");
    }
    for i in 0..MAX_IO_RINGS_PER_TASK {
        assert!(io_ring_create(OTHER as usize).is_some(), "other, slot {i}");
    }
    // The permanent-failure state before IPC-3: enough dead tasks and
    // SYS_IO_SETUP never succeeds again, with every page gone for good.
    assert!(io_ring_create(THIRD as usize).is_none(), "the table is full");

    io_ring_release_all(OWNER);

    // Only the dead owner's pages come back; the other owner still holds
    // its own, so this is no longer 0 — asserting 0 here would be
    // asserting that a live task's memory was freed underneath it.
    assert!(io_ring_create(THIRD as usize).is_some());
}

#[test]
fn one_task_cannot_take_every_io_ring_on_the_machine() {
    let _g = setup();
    for i in 0..MAX_IO_RINGS_PER_TASK {
        assert!(io_ring_create(OWNER as usize).is_some(), "slot {i}");
    }
    assert!(io_ring_create(OWNER as usize).is_none(), "took more than its share");
    // The negative half: the refusal is the quota, not an empty pool.
    assert!(io_ring_create(OTHER as usize).is_some(), "another task has room");
}

/// A quota refusal gives back the page `io_ring_create` allocated before
/// it took the lock. The refusal returned from inside the lock block and
/// kept the page: one PMM page per refused call, from ring 3.
///
/// **Canary.** Return `None` from the quota check again: the page count
/// goes red.
#[test]
fn a_quota_refusal_gives_its_page_back() {
    let _g = setup();
    for i in 0..MAX_IO_RINGS_PER_TASK {
        assert!(io_ring_create(OWNER as usize).is_some(), "slot {i}");
    }
    assert_eq!(azos_mm::shim_pages_in_use(), MAX_IO_RINGS_PER_TASK);

    for _ in 0..3 {
        assert!(io_ring_create(OWNER as usize).is_none(), "took more than its share");
    }
    assert_eq!(
        azos_mm::shim_pages_in_use(),
        MAX_IO_RINGS_PER_TASK,
        "a quota refusal kept the page it allocated"
    );

    // Positive control: a create that is admitted still holds its page.
    assert!(io_ring_create(OTHER as usize).is_some());
    assert_eq!(azos_mm::shim_pages_in_use(), MAX_IO_RINGS_PER_TASK + 1);
}

#[test]
fn release_all_ignores_uninvolved_tasks() {
    let _g = setup();
    let (a, pa) = io_ring_create(OWNER as usize).unwrap();
    io_ring_release_all(999);
    assert_eq!(io_ring_owner(a), Some(OWNER as usize));
    // `owner_task` holds `usize::MAX` when unowned; a u32 TID can never
    // equal it, so an absurd TID must not sweep inactive slots.
    io_ring_release_all(u32::MAX);
    assert_eq!(io_ring_owner(a), Some(OWNER as usize));
    assert_eq!(azos_mm::shim_free_count(pa), 0);
}

// ── Rings owned by ring 3 ──────────────────────────────────────────────
//
// Every test here drives a **ring-3-owned** ring (`user_pt != 0`), which
// is the only configuration where the block entries' capability check
// does anything.

// `IoRing` in this module is the shared ring page; the capability target
// goes by another name here.
use crate::cap::targets::IoRing as RingTarget;
use crate::cap::Cap;
use crate::cap_store;

/// Grant `tid` an endpoint capability to the kernel-hosted interface `key`
/// for the resource `badge`, with `perms` as its op classes.
fn grant_dev(tid: u32, key: u16, badge: u32, perms: CapPerms) {
    crate::endpoint::kernel_endpoint_cap(tid, perms, key, badge).expect("cap table full");
}

/// A ring owned by an unprivileged task, with both tasks' capability
/// tables wiped.
fn setup_unpriv() -> (std::sync::MutexGuard<'static, ()>, u32, usize) {
    let g = crate::harness::serial();
    __io_ring_reset_for_tests();
    reset_hooks();
    cap_store::reset(OWNER);
    cap_store::reset(OTHER);
    crate::endpoint::__endpoint_reset_for_tests();
    ORPHAN_ARMED.store(false, AOrd::SeqCst);
    io_ring_register_ops(&TEST_OPS);
    // Non-zero user page table = ring 3 ⇒ `owner_privileged == false`.
    azos_sched::shim_set_current(OWNER, 0x1000);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    (g, id, phys)
}

/// `OP_NET_SEND` and `OP_NET_RECV` name a `Cap<Socket>`: the op-table entry
/// resolves it in the OWNER's table, so the dispatcher hands it the owner
/// and the handle, a refusal it answers completes flagged, and the bytes
/// land in the window the entry named.
///
#[test]
fn net_opcodes_hand_the_owner_and_the_socket_cap_to_the_op_table() {
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one`).
    assert_eq!(unsafe { submit_one(id, phys, sqe(OP_NET_SEND, 0x77, 0, 4, 0, 0)) }, 4);
    assert_eq!(*NET_SEEN.lock().unwrap(), vec![(OWNER, 0x77, 4)], "the send reached the socket with the owner and handle");
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one`).
    assert_eq!(unsafe { submit_one(id, phys, sqe(OP_NET_SEND, BAD_CAP, 0, 4, 0, 0)) }, E_STALE);
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let c = unsafe { submit_one_cqe(id, phys, sqe(OP_NET_RECV, 0x78, 16, 4, 0, 0)) };
    assert_eq!(done(c), (4, 0), "a receive that delivered completes unflagged");
    let seen = RECV_SEEN.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, OWNER, "the receive resolves the handle in the ring's owner's table");
    assert_eq!(seen[0].1, 0x78);
    assert_eq!(seen[0].2, 4);
    assert_eq!(ring_data(phys)[16..20], RECV_BYTES[..], "the bytes land at the data-buffer offset the entry named");
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let c = unsafe { submit_one_cqe(id, phys, sqe(OP_NET_RECV, BAD_CAP, 0, 4, 0, 0)) };
    assert_eq!(done(c), (E_STALE, CQE_F_REFUSED));
    // An unbounded window never reaches the socket.
    let before = RECV_SEEN.lock().unwrap().len();
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let c = unsafe { submit_one_cqe(id, phys, sqe(OP_NET_RECV, 0x78, RING_DATA_BUF_SIZE as u32 - 2, 4, 0, 0)) };
    assert_eq!(done(c), (IO_ERR_INVALID_PARAM, CQE_F_REFUSED));
    assert_eq!(RECV_SEEN.lock().unwrap().len(), before);
}

/// A ring owned by a *different* unprivileged task resolves the socket in
/// that task's OWN table: the dispatcher hands the op table the owner of
/// the ring, never the task that happens to run the pass.
#[test]
fn net_opcodes_resolve_the_handle_for_the_rings_owner() {
    let _g = crate::harness::serial();
    __io_ring_reset_for_tests();
    reset_hooks();
    io_ring_register_ops(&TEST_OPS);
    azos_sched::shim_set_current(OTHER, 0x2000);
    let (id, phys) = io_ring_create(OTHER as usize).unwrap();
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one`).
    let _ = unsafe { submit_one(id, phys, sqe(OP_NET_SEND, 0x77, 0, 4, 0, 0)) };
    assert_eq!(*NET_SEEN.lock().unwrap(), vec![(OTHER, 0x77, 4)]);
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one`).
    let _ = unsafe { submit_one(id, phys, sqe(OP_NET_RECV, 0x77, 0, 4, 0, 0)) };
    assert_eq!(RECV_SEEN.lock().unwrap()[0].0, OTHER);
}

/// A copy of ring page `phys`'s data buffer.
fn ring_data(phys: usize) -> Vec<u8> {
    let ring = azos_mm::addr::phys_to_virt(phys) as *const IoRing;
    // SAFETY: `phys` is a live ring page of the calling test, no pass running.
    unsafe { (&(*ring).data_buf)[..].to_vec() }
}

/// An entry as the SQ holds it with `SQE_F_FIXED` set.
fn fixed(opcode: u16, p0: u32, off: u32, len: u32, slot: u16) -> SqEntry {
    SqEntry { flags: SQE_F_FIXED, ..sqe(opcode, p0, off, len, 0, slot) }
}

/// Register `len` bytes at `offset` of the object `cap` names into `slot`.
fn register(id: u32, phys: usize, cap: u32, offset: u32, len: u32, slot: u16) -> (i32, u32) {
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    done(unsafe { submit_one_cqe(id, phys, sqe(OP_BUF_REGISTER, cap, offset, len, 0, slot)) })
}

/// **A registered buffer is named once and reached by slot.** The pin hook
/// sees the owner, the handle and the range exactly as the entry gave them;
/// a receive with `SQE_F_FIXED` lands in the pinned range at the entry's
/// offset and nowhere in the data buffer; a send reads from it.
///
/// **Canary.** Ignore `SQE_F_FIXED` in `sqe_window`: the bytes land in
/// `data_buf`.
#[test]
fn a_registered_buffer_is_reached_by_slot_and_offset() {
    if !azos_limits::IORING_REGBUFS { return; }
    let (_g, id, phys) = setup_unpriv();
    assert_eq!(register(id, phys, 0x31, 100, 512, 1), (0, 0));
    assert_eq!(*BUF_PIN_SEEN.lock().unwrap(), vec![(OWNER, 0x31, 100, 512)]);
    assert_eq!(pins().len(), 1);
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let c = unsafe { submit_one_cqe(id, phys, fixed(OP_NET_RECV, 0x78, 8, 4, 1)) };
    assert_eq!(done(c), (4, 0));
    let seen = RECV_SEEN.lock().unwrap().clone();
    assert_eq!(seen[0].3, arena() + 100 + 8, "the window starts at the buffer plus the entry's offset");
    for k in 0..4 {
        assert_eq!(arena_byte(108 + k), RECV_BYTES[k]);
    }
    assert!(ring_data(phys).iter().all(|&b| b == 0), "a fixed receive wrote the data buffer");
    // A send names it too, and the file opcodes.
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let c = unsafe { submit_one_cqe(id, phys, fixed(OP_NET_SEND, 0x77, 0, 512, 1)) };
    assert_eq!(done(c), (512, CQE_F_QUEUED));
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let c = unsafe { submit_one_cqe(id, phys, fixed(OP_FILE_READ, 0x55, 0, 512, 1)) };
    assert_eq!(done(c), (512, 0));
    assert!(io_seen().contains(&(OWNER, 0x55, false, 512)));
}

/// The window of a fixed entry is bounded by the BUFFER, not by the data
/// buffer: the last byte works, one past it is refused, a length that would
/// wrap does not panic, a slot beyond the table or an empty one is refused,
/// and none of them reaches the socket.
///
/// **Canary.** Bound the window by `RING_DATA_BUF_SIZE`: the last four
/// bytes of the 4 KiB buffer are refused.
#[test]
fn a_fixed_window_is_bounded_by_its_buffer() {
    if !azos_limits::IORING_REGBUFS { return; }
    let (_g, id, phys) = setup_unpriv();
    assert_eq!(register(id, phys, 0x31, 0, 4096, 0), (0, 0));
    let run = |e: SqEntry| {
        // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
        done(unsafe { submit_one_cqe(id, phys, e) })
    };
    let inval = (IO_ERR_INVALID_PARAM, CQE_F_REFUSED);
    assert_eq!(run(fixed(OP_NET_RECV, 0x78, 4092, 4, 0)), (4, 0), "the last four bytes");
    assert_eq!(run(fixed(OP_NET_RECV, 0x78, 4096, 0, 0)), (0, 0), "the empty window at the end");
    assert_eq!(run(fixed(OP_NET_RECV, 0x78, 4093, 4, 0)), inval, "one past the end");
    assert_eq!(run(fixed(OP_NET_RECV, 0x78, u32::MAX, u32::MAX, 0)), inval, "a wrapping window");
    assert_eq!(run(fixed(OP_NET_RECV, 0x78, 0, 4, 1)), inval, "a slot holding nothing");
    assert_eq!(run(fixed(OP_NET_RECV, 0x78, 0, 4, RING_MAX_REGBUFS as u16)), inval, "a slot past the table");
    assert_eq!(run(fixed(OP_NET_RECV, 0x78, 0, 4, u16::MAX)), inval, "the largest slot");
    assert_eq!(RECV_SEEN.lock().unwrap().len(), 2, "only the two legal windows reached the socket");
    assert_eq!(run(fixed(OP_NET_SEND, 0x77, 4093, 4, 0)), inval);
    assert_eq!(run(fixed(OP_FILE_WRITE, 0x55, 4093, 4, 0)), inval);
    assert!(NET_SEEN.lock().unwrap().is_empty() && io_seen().is_empty());
}

/// `SQE_F_FIXED` is refused on every opcode that does not move bytes to a
/// window of ring 3 memory, before the entry is read: the block opcodes
/// (their `reg` is half a sector number), a call (its window is the data
/// buffer's), a timer, and an opcode no kernel knows.
#[test]
fn the_fixed_flag_is_refused_where_reg_means_something_else() {
    let (_g, id, phys) = setup_unpriv();
    for op in [OP_NOP, OP_CALL, OP_BLOCK_READ, OP_BLOCK_WRITE,
               OP_TIMER, OP_FSYNC, OP_BUF_REGISTER, OP_BUF_UNREGISTER, 77] {
        // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
        let c = unsafe { submit_one_cqe(id, phys, SqEntry { flags: SQE_F_FIXED, ..sqe(op, 0, 0, 512, 0, 0) }) };
        assert_eq!(done(c), (IO_ERR_INVALID_PARAM, CQE_F_REFUSED), "opcode {op}");
    }
    assert!(block_seen().is_empty() && pins().is_empty() && calls_seen().is_empty());
}

/// The slot table: a slot is filled once, freed by an unregister, and a
/// table-full or double-use is refused without pinning anything more. The
/// refusals of the pin hook come back as the entry's.
#[test]
fn registering_fills_slots_once_and_unregistering_gives_the_pin_back() {
    if !azos_limits::IORING_REGBUFS { return; }
    let (_g, id, phys) = setup_unpriv();
    let inval = (IO_ERR_INVALID_PARAM, CQE_F_REFUSED);
    for slot in 0..RING_MAX_REGBUFS as u16 {
        assert_eq!(register(id, phys, 0x31, 64 * slot as u32, 64, slot), (0, 0), "slot {slot}");
    }
    assert_eq!(pins().len(), RING_MAX_REGBUFS);
    assert_eq!(register(id, phys, 0x31, 0, 64, 0), inval, "a slot in use");
    assert_eq!(register(id, phys, 0x31, 0, 64, RING_MAX_REGBUFS as u16), inval, "past the table");
    assert_eq!(pins().len(), RING_MAX_REGBUFS, "a refused registration pinned something");
    assert_eq!(register(id, phys, BAD_CAP, 0, 64, 0), inval, "a busy slot is refused before the capability is asked");
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let c = unsafe { submit_one_cqe(id, phys, sqe(OP_BUF_UNREGISTER, 0, 0, 0, 0, 2)) };
    assert_eq!(done(c), (0, 0));
    assert_eq!(pins().len(), RING_MAX_REGBUFS - 1);
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let c = unsafe { submit_one_cqe(id, phys, sqe(OP_BUF_UNREGISTER, 0, 0, 0, 0, 2)) };
    assert_eq!(done(c), (IO_ERR_INVALID_PARAM, CQE_F_REFUSED), "an empty slot");
    // The freed slot takes a new buffer; a stale handle comes back as the hook's refusal.
    assert_eq!(register(id, phys, BAD_CAP, 0, 64, 2), (E_STALE, CQE_F_REFUSED));
    assert_eq!(register(id, phys, 0x31, 0, 0, 2), inval, "an empty range");
    assert_eq!(register(id, phys, 0x31, 0, 64, 2), (0, 0));
    assert_eq!(pins().len(), RING_MAX_REGBUFS);
}

/// Every pin a ring holds is given back when the ring goes, by each of the
/// ways it can: destroyed, its owner exiting, and its owner exiting under a
/// pass in flight (the pass's release frees the slot). A pin left behind is
/// an object the kernel keeps for good.
///
/// **Canary** `ioring-regbuf-leak-canary` (skip the pin list in
/// `vacate_resources`): every line goes red.
#[test]
fn a_vacated_ring_gives_every_pin_back() {
    if !azos_limits::IORING_REGBUFS { return; }
    // Destroyed.
    let (_g, id, phys) = setup_unpriv();
    assert_eq!(register(id, phys, 0x31, 0, 64, 0), (0, 0));
    assert_eq!(register(id, phys, 0x31, 64, 64, 1), (0, 0));
    assert_eq!(pins().len(), 2);
    assert!(io_ring_destroy(id));
    assert!(pins().is_empty(), "destroy left a pin");

    // The owner exits.
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    assert_eq!(register(id, phys, 0x31, 0, 64, 3), (0, 0));
    assert_eq!(pins().len(), 1);
    io_ring_release_all(OWNER);
    assert!(pins().is_empty(), "the owner's exit left a pin");

    // The owner exits while a pass holds the ring: the claim's release frees it.
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    assert_eq!(register(id, phys, 0x31, 0, 64, 0), (0, 0));
    let claim = claim_ring(id).expect("a free ring");
    io_ring_release_all(OWNER);
    assert_eq!(pins().len(), 1, "a pin was given back under a pass that still uses it");
    release_ring(id);
    assert!(pins().is_empty(), "the orphaned ring's release left a pin");
    let _ = (claim, phys);

    // A slot of a destroyed ring starts empty for the ring that takes its place.
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let c = unsafe { submit_one_cqe(id, phys, fixed(OP_NET_RECV, 0x78, 0, 4, 0)) };
    assert_eq!(done(c), (IO_ERR_INVALID_PARAM, CQE_F_REFUSED), "a new ring inherited a buffer");
}

/// The worker's per-slot flags end with the ring: a hand-off or flush mark left
/// for a slot must not make the worker run the ring that takes the slot next.
///
/// **Canary** `ioring-vacate-keeps-handoff-canary` (leave the flags in `vacate_resources`).
#[test]
fn vacated_ring_clears_worker_flag() {
    let flags = |i: usize| (HANDOFF[i].load(AOrd::SeqCst), HANDOFF_TAIL[i].load(AOrd::SeqCst), FLUSH_PARKED[i].load(AOrd::SeqCst));
    let mark = |i: usize| {
        HANDOFF[i].store(true, AOrd::SeqCst);
        HANDOFF_TAIL[i].store(7, AOrd::SeqCst);
        FLUSH_PARKED[i].store(true, AOrd::SeqCst);
    };
    let (_g, id, _phys) = setup_unpriv();
    mark(id as usize);
    assert!(io_ring_destroy(id));
    assert_eq!(flags(id as usize), (false, 0, false), "destroy left a flag");

    let (id, _phys) = io_ring_create(OWNER as usize).unwrap();
    mark(id as usize);
    io_ring_release_all(OWNER);
    assert_eq!(flags(id as usize), (false, 0, false), "the owner's exit left a flag");

    let (id, _phys) = io_ring_create(OWNER as usize).unwrap();
    mark(id as usize);
    let claim = claim_ring(id).expect("a free ring");
    io_ring_release_all(OWNER);
    release_ring(id);
    let _ = claim;
    assert_eq!(flags(id as usize), (false, 0, false), "the orphaned ring's release left a flag");
}

/// A buffer the kernel may no longer write is refused to a SINK and still
/// read from: a clone sharing a frame of the pinned object makes a receive
/// or a file read into it a write into the clone's memory, not a send.
///
/// **Canary.** Ask `buf_usable` with `sink` false for every use: the
/// receive completes.
#[test]
fn a_shared_buffer_is_refused_as_a_sink_and_read_as_a_source() {
    if !azos_limits::IORING_REGBUFS { return; }
    let (_g, id, phys) = setup_unpriv();
    assert_eq!(register(id, phys, 0x31, 0, 64, 0), (0, 0));
    BUF_SHARED.store(true, AOrd::SeqCst);
    let run = |e: SqEntry| {
        // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
        done(unsafe { submit_one_cqe(id, phys, e) })
    };
    assert_eq!(run(fixed(OP_NET_RECV, 0x78, 0, 4, 0)), (IO_ERR_BUF_GONE, CQE_F_REFUSED));
    assert_eq!(run(fixed(OP_FILE_READ, 0x55, 0, 4, 0)), (IO_ERR_BUF_GONE, CQE_F_REFUSED));
    assert!(RECV_SEEN.lock().unwrap().is_empty() && io_seen().is_empty());
    assert_eq!(run(fixed(OP_NET_SEND, 0x77, 0, 4, 0)), (4, CQE_F_QUEUED));
    assert_eq!(run(fixed(OP_FILE_WRITE, 0x55, 0, 4, 0)), (4, CQE_F_QUEUED));
}

/// A pin outlives what it was granted for: once the owner no longer maps
/// the object (released, or MOVEd to a task that maps the same frames) NO
/// use of the slot is allowed, a send included: it would read the new
/// holder's memory into the owner's socket.
///
/// **Canary.** Ask `buf_usable` only for a sink: the send completes.
#[test]
fn a_pin_the_owner_no_longer_maps_is_refused_for_every_use() {
    if !azos_limits::IORING_REGBUFS { return; }
    let (_g, id, phys) = setup_unpriv();
    assert_eq!(register(id, phys, 0x31, 0, 64, 0), (0, 0));
    BUF_UNMAPPED.store(true, AOrd::SeqCst);
    let run = |e: SqEntry| {
        // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
        done(unsafe { submit_one_cqe(id, phys, e) })
    };
    for e in [fixed(OP_NET_RECV, 0x78, 0, 4, 0), fixed(OP_NET_SEND, 0x77, 0, 4, 0),
              fixed(OP_FILE_READ, 0x55, 0, 4, 0), fixed(OP_FILE_WRITE, 0x55, 0, 4, 0)] {
        assert_eq!(run(e), (IO_ERR_BUF_GONE, CQE_F_REFUSED), "opcode {}", e.opcode);
    }
    assert!(RECV_SEEN.lock().unwrap().is_empty() && NET_SEEN.lock().unwrap().is_empty() && io_seen().is_empty());
    // The slot can still be given back.
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let c = unsafe { submit_one_cqe(id, phys, sqe(OP_BUF_UNREGISTER, 0, 0, 0, 0, 0)) };
    assert_eq!(done(c), (0, 0));
    assert!(pins().is_empty());
}

/// `data_buf` windows: the last legal byte works, one past it is refused,
/// and a length that would wrap `usize` does not panic (the kernel builds
/// with `overflow-checks = true` and `panic = "abort"`).
#[test]
fn data_buffer_windows_are_bounded_without_panicking() {
    let (_g, id, phys) = setup_unpriv();
    let last = RING_DATA_BUF_SIZE as u32;
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one`).
    assert_eq!(unsafe { submit_one(id, phys, sqe(OP_NET_RECV, 0x78, last - 1, 1, 0, 0)) }, 1);
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one`).
    assert_eq!(unsafe { submit_one(id, phys, sqe(OP_NET_RECV, 0x78, last, 0, 0, 0)) }, 0);
    assert_eq!(
        // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one`).
        unsafe { submit_one(id, phys, sqe(OP_NET_RECV, 0x78, last, 1, 0, 0)) },
        IO_ERR_INVALID_PARAM
    );
    assert_eq!(
        // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one`).
        unsafe { submit_one(id, phys, sqe(OP_NET_RECV, 0x78, u32::MAX, u32::MAX, 0, 0)) },
        IO_ERR_INVALID_PARAM
    );
}

#[test]
fn out_of_range_and_boundary_ring_ids_never_panic() {
    let _g = setup();
    for id in [MAX_IO_RINGS as u32, MAX_IO_RINGS as u32 + 1, u32::MAX, u32::MAX - 1] {
        assert!(io_ring_owner(id).is_none());
        assert!(!io_ring_destroy(id));
        assert_eq!(io_ring_submit(id), IO_ERR_INVALID_PARAM);
    }
    let last = MAX_IO_RINGS as u32 - 1;
    assert!(io_ring_owner(last).is_none());
    assert!(!io_ring_destroy(last));
}

/// Spectre v1: a ring id that passed its bound reaches the table through
/// `ring_slot`, which keeps an in-range id and sends any other to slot 0
/// (branch-free, so also under speculation). The mask is compiled out when
/// `MITIGATION_SPECTRE_V1_INDEX` is off, so the out-of-range half is
/// asserted only with it on.
///
/// **Canary.** Make `ring_slot` return `ring_id as usize`: the second half
/// goes red (with the mitigation on).
#[test]
fn a_ring_id_reaches_the_table_through_the_index_mask() {
    for id in 0..MAX_IO_RINGS as u32 {
        assert_eq!(ring_slot(id), id as usize, "an in-range id is kept");
    }
    if azos_limits::nospec::ENABLED {
        for id in [MAX_IO_RINGS as u32, MAX_IO_RINGS as u32 + 1, u32::MAX] {
            assert_eq!(ring_slot(id), 0, "id {id} is masked to slot 0");
        }
    }
}

// ── Generation ─────────────────────────────────────────────────────────
//
// Destroys here go through `io_ring_destroy_cap`, which resolves without
// containment, so no assertion depends on the degrade level another suite
// in this binary may be holding.

const THIRD: u32 = 3;
const STALE: IoRingCapError = IoRingCapError::Cap(CapError::Stale);

fn setup_gen() -> std::sync::MutexGuard<'static, ()> {
    let g = setup();
    for tid in [OWNER, OTHER, THIRD] {
        cap_store::reset(tid);
    }
    g
}

/// A ring created by `tid` through the typed path: its capability and the
/// packed reference the capability stores.
fn create_for(tid: u32) -> (Cap<RingTarget>, u32) {
    let (cap, _) = io_ring_create_cap(tid).expect("create");
    (cap, cap_store::get(tid, cap, CapPerms::READ).expect("a fresh capability resolves"))
}

/// Another table's capability for `r`, minted the way every packed
/// capability is.
fn mint(tid: u32, r: u32) -> Cap<RingTarget> {
    objref::grant_packed::<RingTarget>(tid, CapPerms::RW, r).expect("mint")
}

fn destroy(tid: u32, cap: Cap<RingTarget>) -> Result<(), IoRingCapError> {
    cap_store::with_table(tid, |t| io_ring_destroy_cap(t, cap)).expect("a live tid")
}

/// (1) A ring destroyed and recreated at the same index is another object:
/// the old capability is `Stale` in the creator's table and in a second
/// table, and the new ring survives. The destroy is the untyped one, which
/// revokes nothing, so only the generation can refuse.
///
/// **Canary.** Drop `rings[i].generation != g` from `live_index`: A's old
/// capability destroys the new ring.
#[test]
fn a_recreated_ring_index_is_stale_in_every_table_that_named_the_old_ring() {
    let _g = setup_gen();
    io_ring_register_ops(&TEST_OPS);
    let (cap_a, old) = create_for(OWNER);
    let in_b = mint(OTHER, old);
    assert!(io_ring_destroy(LAYOUT.idx(old)));
    let (cap_c, new) = create_for(THIRD);
    assert_eq!(LAYOUT.idx(new), LAYOUT.idx(old), "precondition: the index was reused");
    assert_ne!(LAYOUT.gen(new), LAYOUT.gen(old), "precondition: another generation");

    assert_eq!(destroy(OWNER, cap_a), Err(STALE), "the creator's table");
    assert_eq!(destroy(OTHER, in_b), Err(STALE), "a second table");
    assert_eq!(io_ring_submit_ref(OWNER, old), Err(STALE), "submit");
    assert_eq!(io_ring_owner(LAYOUT.idx(new)), Some(THIRD as usize), "the new ring survived");
    assert_eq!(destroy(THIRD, cap_c), Ok(()));
}

/// (2) A kernel-context destroy of a ring-3 task's ring, with no recreate,
/// stales that task's capability; the vacated slot's generation is 0.
///
/// **Canary.** Keep the generation across `*state = IoRingState::empty()`
/// in `destroy_locked`: the slot's generation reads non-zero.
#[test]
fn a_kernel_destroy_stales_a_ring3_holder() {
    let _g = setup_gen();
    azos_sched::shim_set_current(OWNER, 0x1000);
    let (cap, r) = create_for(OWNER);
    azos_sched::shim_set_current(0, 0);
    assert!(io_ring_destroy(LAYOUT.idx(r)), "the kernel destroys it");
    assert_eq!(__io_ring_generation_for_tests(LAYOUT.idx(r)), 0);
    assert_eq!(destroy(OWNER, cap), Err(STALE));
}

/// (3) The owner's exit (`io_ring_release_all`) stales the capabilities
/// naming its rings in other tables.
///
/// **Canary.** `continue` in `io_ring_release_all` for a ring not in
/// flight: the ring stays live and the second table's destroy succeeds.
#[test]
fn the_owners_exit_stales_the_other_tables() {
    let _g = setup_gen();
    let (_cap, r) = create_for(OWNER);
    let in_b = mint(OTHER, r);
    io_ring_release_all(OWNER);
    assert_eq!(__io_ring_generation_for_tests(LAYOUT.idx(r)), 0);
    assert_eq!(destroy(OTHER, in_b), Err(STALE));
}

/// (5) An orphaned slot (owner died mid-pass) is not reusable and keeps its
/// generation, but nothing resolves through it. When the pass ends the slot
/// is freed with its generation, and the next ring there carries another.
///
/// **Canaries.** Drop `!rings[i].orphaned` from `create_core`'s free test:
/// the create during the pass takes the orphan's index. Drop
/// `!rings[i].active` from `live_index`: the orphan's capability reads
/// `Closed` instead of `Stale`.
#[test]
fn an_orphaned_slot_is_not_reused_until_its_pass_ends_and_then_changes_generation() {
    let _g = setup_gen();
    let (cap, r) = create_for(OWNER);
    let in_b = mint(OTHER, r);
    let idx = LAYOUT.idx(r);
    assert!(claim_ring(idx).is_some(), "a pass in flight, standing for another hart");
    io_ring_release_all(OWNER);
    assert!(__io_ring_slot_for_tests(idx).2, "precondition: orphaned");
    assert_eq!(__io_ring_generation_for_tests(idx), LAYOUT.gen(r), "the orphan keeps it");
    assert_eq!(destroy(OTHER, in_b), Err(STALE), "nothing resolves through an orphan");

    let (_during, r_during) = create_for(THIRD);
    assert_ne!(LAYOUT.idx(r_during), idx, "the orphan's slot is not free");

    release_ring(idx);
    assert_eq!(__io_ring_generation_for_tests(idx), 0, "freed with its generation");
    let (_after, r_after) = create_for(THIRD);
    assert_eq!(LAYOUT.idx(r_after), idx, "precondition: the freed slot was reused");
    assert_ne!(LAYOUT.gen(r_after), LAYOUT.gen(r), "another generation");
    assert_eq!(destroy(OWNER, cap), Err(STALE));
    assert_eq!(destroy(OTHER, in_b), Err(STALE));
}

/// (6) The fix: a slot that reaches
/// `LAYOUT.gen_max()` is swept **at its own index only**
/// (`objref::sweep_index`) and reused from generation 1 — instead of the
/// old design's pool-wide counter, whose exhaustion swept every
/// `Cap<IoRing>` in every table, live or not. OWNER's ring (slot 0) and an
/// unrelated `Cap<Shm>` read exactly as before A's churn on slot 1 crosses
/// the same ceiling. THIRD's stale capability on slot 1's previous
/// incarnation — the targeted sweep's one job — is gone afterward, and
/// slot 1 itself comes back, not lost.
///
/// **Canary.** Drop the `rings.next_gen[i] != 0` guard from
/// `create_core`'s free-slot scan: a concurrent create could select slot 1
/// while it is mid-sweep.
#[test]
fn a_slots_own_wrap_sweeps_only_that_index_and_the_slot_still_comes_back() {
    let _g = setup_gen();

    // OWNER's ring: the "other task's live capability" the old sweep
    // revoked. Created first so it lands on slot 0.
    let (cap_owner, r_owner) = create_for(OWNER);
    assert_eq!(LAYOUT.idx(r_owner), 0, "precondition: OWNER's ring is slot 0");
    let shm: Cap<crate::cap::targets::Shm> =
        cap_store::grant(OWNER, CapPerms::RW, objref::SHM.pack(2, 9)).unwrap();

    // OTHER churns slot 1 right up to and past its own generation
    // ceiling.
    let (cap1, r1) = create_for(OTHER);
    assert_eq!(LAYOUT.idx(r1), 1, "precondition: OTHER's churn lands on slot 1");
    assert_eq!(destroy(OTHER, cap1), Ok(()));
    __io_ring_set_next_gen_for_tests(1, LAYOUT.gen_max() - 1);

    let (cap1, r1) = create_for(OTHER);
    assert_eq!(LAYOUT.idx(r1), 1);
    assert_eq!(LAYOUT.gen(r1), LAYOUT.gen_max() - 1);
    assert_eq!(destroy(OTHER, cap1), Ok(()));

    let (cap1, r1) = create_for(OTHER);
    assert_eq!(LAYOUT.idx(r1), 1);
    assert_eq!(LAYOUT.gen(r1), LAYOUT.gen_max(), "the last generation slot 1 can carry");
    // THIRD holds a capability on THIS incarnation, already unreachable
    // through the generation compare the moment it is destroyed below.
    let in_third = mint(THIRD, r1);
    assert_eq!(destroy(OTHER, cap1), Ok(()));

    // The next create on slot 1 wraps: swept at index 1 only, then reused.
    let (_cap_new, r_new) = create_for(OTHER);
    assert_eq!(LAYOUT.idx(r_new), 1, "the slot comes back — no permanent loss");
    assert_eq!(LAYOUT.gen(r_new), 1, "reused from generation 1 after its own wrap");

    assert_eq!(cap_store::get(OWNER, cap_owner, CapPerms::READ), Ok(r_owner), "OWNER's capability");
    assert_eq!(cap_store::get(OWNER, shm, CapPerms::READ), Ok(objref::SHM.pack(2, 9)), "another kind");
    assert_eq!(io_ring_ref(0), Some(r_owner), "OWNER's ring is still live");
    assert_eq!(
        cap_store::get(THIRD, in_third, CapPerms::READ),
        Err(CapError::Stale),
        "THIRD's stale capability, swept"
    );
    assert_eq!(io_ring_ref(1), Some(r_new), "slot 1 now answers for the new incarnation");
}

/// (7) A bare index (generation 0) resolves to nothing — live ring or free
/// slot, with or without an op table. With no table (the kernel today) a
/// live reference answers `IO_ERR_NO_OPS` and executes nothing.
///
/// **Canary.** Drop `g == 0` and the generation compare from `live_index`:
/// the bare capability destroys the live ring.
#[test]
fn a_bare_ring_index_never_resolves() {
    let _g = setup_gen();
    let (_cap, r) = create_for(OWNER);
    let idx = LAYOUT.idx(r);
    let bare: Cap<RingTarget> = cap_store::grant(OTHER, CapPerms::RW, idx).unwrap();
    let bare_free: Cap<RingTarget> = cap_store::grant(OTHER, CapPerms::RW, idx + 1).unwrap();

    __io_ring_unregister_ops_for_tests();
    assert_eq!(io_ring_submit_ref(OWNER, idx), Err(STALE), "no op table, bare index");
    assert_eq!(
        io_ring_submit_ref(OWNER, r),
        Err(IoRingCapError::SubmitError(IO_ERR_NO_OPS)),
        "no op table, live reference"
    );
    io_ring_register_ops(&TEST_OPS);
    assert_eq!(io_ring_submit_ref(OWNER, idx), Err(STALE), "with a table");
    assert_eq!(destroy(OTHER, bare), Err(STALE), "a live ring");
    assert_eq!(destroy(OTHER, bare_free), Err(STALE), "a free slot");
    assert_eq!(io_ring_owner(idx), Some(OWNER as usize), "the ring survived");
}

/// A task that receives a MOVED `Cap<IoRing>` (decision
/// 38, `cap_store::move_cap`, kind-erased — this needs no `Cap<Socket>`
/// dressing, only a capability a task did not create) must not borrow the
/// ring's ORIGINAL creator's device authority. Every entry is authorized
/// against `state.owner_task`, stamped once at create and never updated by
/// a move — so before this fix, `OTHER` submitting through a capability it
/// received from `OWNER` executed with `OWNER`'s sensor endpoint, which
/// `OTHER` never held.
///
/// `mint` stands in for the far side of a completed move: after
/// `cap_store::move_cap`, the receiver holds exactly this — a live,
/// correctly-generationed capability in its own table, naming an object it
/// did not create.
///
/// **Canary.** Delete the `caller_tid != owner_tid` check from
/// `io_ring_submit_ref`: `OTHER`'s submit succeeds, `CALLS` reads 1
/// instead of 0, and the final assertion (`OWNER` submitting its own entry)
/// finds nothing queued.
#[test]
fn a_moved_capability_does_not_borrow_the_creators_device_authority() {
    let (_g, id, phys) = setup_unpriv();
    let r = io_ring_ref(id).expect("live");

    // OTHER now holds a live Cap<IoRing> to a ring it did not create and
    // no sensor endpoint at all — exactly what a completed move leaves behind.
    let _in_other: Cap<RingTarget> = mint(OTHER, r);

    // SAFETY: `phys` is this test's live ring page, no other user (see `queue_calls`).
    unsafe { queue_calls(phys, 1); }
    assert_eq!(
        io_ring_submit_ref(OTHER, r),
        Err(IoRingCapError::Cap(CapError::MissingPerms)),
        "a task holding a moved Cap<IoRing> ran a device op under its \
         creator's authority",
    );
    assert_eq!(CALLS.load(AOrd::SeqCst), 0, "nothing ran under borrowed authority");

    // The queued entry is untouched: OWNER, the actual owner, still
    // submits it successfully.
    assert_eq!(io_ring_submit_ref(OWNER, r), Ok(1));
    assert_eq!(CALLS.load(AOrd::SeqCst), 1);
}

#[test]
fn nonowner_never_claims_ring() {
    let (_g, id, phys) = setup_unpriv();
    let r = io_ring_ref(id).unwrap();
    let cap = mint(OTHER, r);
    let resolved = cap_store::get(OTHER, cap, CapPerms::WRITE).unwrap();
    let denied = Err(IoRingCapError::Cap(CapError::MissingPerms));
    // SAFETY: this test is the only user of the live ring page.
    unsafe { queue_calls(phys, 1); }
    CLAIM_GAP.set(Some(|| panic!("a nonowner marked in_flight")));
    assert_eq!(io_ring_submit_ref(OTHER, resolved), denied);
    CLAIM_GAP.set(None);
    assert!(!IO_RINGS.lock_irqsave()[id as usize].in_flight);

    // Another holder submits during the owner's pass, with its claim held.
    assert_eq!(id, 0);
    OWNER_PASS_GAP.set(Some(|| {
        let r = io_ring_ref(0).unwrap();
        assert_eq!(io_ring_submit_ref(OTHER, r), Err(IoRingCapError::Cap(CapError::MissingPerms)));
    }));
    assert_eq!(io_ring_submit_ref(OWNER, r), Ok(1));
    assert_eq!(CALLS.load(AOrd::SeqCst), 1);
}

// ── Completion-queue back-pressure ─────────────────────────────────────

/// Queue `n` calls at the ring's `sq_tail`, each tagged with
/// `0x100 + ` its SQ position.
///
/// # Safety
///
/// `phys` is the physical address of a live ring page created by the
/// calling test, and nothing else touches that ring meanwhile.
unsafe fn queue_calls(phys: usize, n: u32) {
    let ring = phys as *mut IoRing;
    for _ in 0..n {
        let tail = (*ring).sq_tail.load(Ordering::Acquire);
        (*ring).sq_entries[(tail as usize) % RING_SQ_SIZE] =
            SqEntry { user_data: 0x100 + tail as u64, ..sqe(OP_CALL, 0, 0, 1, 0, 0) };
        (*ring).sq_tail.store(tail.wrapping_add(1), Ordering::Release);
    }
}

/// **A full CQ executes nothing more.** Thirty-two completions nobody has
/// read fill the queue; the thirty-third entry does not run, `sq_head`
/// stays on it, the oldest unread completion is intact, and the submit
/// answers `IO_ERR_CQ_FULL` (`CqFull` on the typed path). Once the consumer
/// reads one, exactly one more runs, into the slot it freed.
///
/// **Canaries.** Delete the `break`: the thirty-third read runs and
/// overwrites CQE 0. Make the test `>` instead of `>=`: the same.
#[test]
fn a_full_cq_executes_nothing_more() {
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    let r = io_ring_ref(id).expect("live");
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        queue_calls(phys, RING_SQ_SIZE as u32);
        assert_eq!(io_ring_submit(id), RING_SQ_SIZE as i32);
        assert_eq!(CALLS.load(AOrd::SeqCst), 32);

        queue_calls(phys, 1);
        assert_eq!(io_ring_submit(id), IO_ERR_CQ_FULL, "a full CQ answered as a submit that ran");
        assert_eq!(io_ring_submit_ref(OWNER, r), Err(IoRingCapError::CqFull), "the typed path");
        assert_eq!(CALLS.load(AOrd::SeqCst), 32, "an entry ran with no room for its completion");
        assert_eq!((*ring).sq_head.load(Ordering::Acquire), 32, "sq_head passed an entry that did not run");
        assert_eq!((*ring).cq_tail.load(Ordering::Acquire), 32);
        assert_eq!((*ring).cq_entries[0].user_data, 0x100, "an unread completion was overwritten");

        (*ring).cq_head.store(1, Ordering::Release);
        assert_eq!(io_ring_submit(id), 1, "one slot drained, one entry runs");
        assert_eq!(CALLS.load(AOrd::SeqCst), 33);
        assert_eq!((*ring).sq_head.load(Ordering::Acquire), 33);
        assert_eq!((*ring).cq_entries[0].user_data, 0x100 + 32, "written into the slot the consumer freed");
        assert_eq!(io_ring_submit(id), 0, "nothing pending");
    }
}

/// A pass that meets a full CQ part-way runs what fits, stops, and the
/// rest waits for the next submit.
///
/// **Canary.** Check the CQ once before the loop instead of per entry: the
/// second submit runs all three.
#[test]
fn a_pass_stops_where_the_cq_fills() {
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        queue_calls(phys, 30);
        assert_eq!(io_ring_submit(id), 30);
        queue_calls(phys, 3);
        assert_eq!(io_ring_submit(id), 2, "two completions fit");
        assert_eq!((*ring).sq_head.load(Ordering::Acquire), 32);
        assert_eq!(CALLS.load(AOrd::SeqCst), 32);
        assert_eq!(io_ring_submit(id), IO_ERR_CQ_FULL);
        assert_eq!(CALLS.load(AOrd::SeqCst), 32);
    }
}

/// A `cq_head` ahead of `cq_tail` is not an empty queue: it reads full,
/// and nothing runs.
///
/// **Canary.** `saturating_sub` for `wrapping_sub` in the CQ test: the
/// hostile head reads as 0 outstanding and the read runs.
#[test]
fn a_cq_head_ahead_of_its_tail_reads_full() {
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        (*ring).cq_head.store(1, Ordering::Release);
        queue_calls(phys, 1);
        assert_eq!(io_ring_submit(id), IO_ERR_CQ_FULL);
        assert_eq!(CALLS.load(AOrd::SeqCst), 0);
        assert_eq!((*ring).cq_tail.load(Ordering::Acquire), 0);
        assert_eq!((*ring).sq_head.load(Ordering::Acquire), 0);
    }
}

// ── Refusals in the completion ─────────────────────────────────────────

/// Submit one entry and return its whole completion.
///
/// # Safety
///
/// `phys` is the physical address of a live ring page created by the
/// calling test as ring `id`, and nothing else touches that ring meanwhile.
unsafe fn submit_one_cqe(id: u32, phys: usize, e: SqEntry) -> CqEntry {
    let ring = phys as *mut IoRing;
    let cq_before = (*ring).cq_tail.load(Ordering::Acquire);
    let _ = submit_one(id, phys, e);
    (*ring).cq_entries[(cq_before as usize) % RING_CQ_SIZE]
}

fn done(c: CqEntry) -> (i32, u32) {
    (c.result, c.flags)
}

#[path = "clock_tests.rs"]
mod clock_tests;

/// **An entry with a flag bit this ABI does not name is refused unread,
/// `Invalid` with `CQE_F_REFUSED`;** the two it names pass. Canary
/// `ioring-sqe-flags-unchecked-canary`: the unknown bit runs the no-op.
#[test]
fn an_entry_with_an_unknown_flag_bit_is_refused_unread() {
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let run = |flags| unsafe { done(submit_one_cqe(id, phys, SqEntry { flags, ..sqe(OP_NOP, 0, 0, 0, 0, 0) })) };
    assert_eq!(run(0), (IO_OK, 0));
    assert_eq!(run(SQE_F_LINK), (IO_OK, 0), "a link is a known bit");
    for bit in 2..16 {
        assert_eq!(run(1 << bit), (IO_ERR_INVALID_PARAM, CQE_F_REFUSED), "bit {bit}");
    }
}

/// **The opcodes after `OP_DOMAIN_WAIT` complete refused, `OP_BUF_PROVIDE`
/// included:** the reserved number is no no-op, and an entry carrying the
/// reserved `SQE_F_MULTISHOT` is refused unread. Canary
/// `ring-reserved-op-honoured-canary`: opcode 26 completes 0.
#[test]
fn a_reserved_opcode_completes_invalid() {
    use azos_abi::io_ring::{OP_BUF_PROVIDE, SQE_F_MULTISHOT};
    assert_eq!(OP_BUF_PROVIDE, OP_DOMAIN_WAIT + 1);
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let run = |e| unsafe { done(submit_one_cqe(id, phys, e)) };
    for op in OP_BUF_PROVIDE..=31 {
        assert_eq!(run(sqe(op, 0, 0, 0, 0, 0)), (IO_ERR_INVALID_OP, CQE_F_REFUSED), "opcode {op}");
    }
    assert_eq!(run(SqEntry { flags: SQE_F_MULTISHOT, ..sqe(OP_NOP, 0, 0, 0, 0, 0) }), (IO_ERR_INVALID_PARAM, CQE_F_REFUSED));
}

/// **An entry with a non-zero field its opcode does not read is refused
/// unread** (`azos_abi::io_ring::sqe_fields`): any field of a no-op, an
/// accept's `param1`, a sync's `param2`, a timer's `param2`, an unregister's
/// `param0`, a block-less entry's `addr`, and a send's `reg` without
/// `SQE_F_FIXED`. The same entries with those fields zero are not refused
/// for their shape. Canary `ioring-sqe-params-unchecked-canary`: they run.
#[test]
fn an_entry_with_a_field_its_opcode_does_not_read_is_refused() {
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: as above.
    let run = |e| unsafe { done(submit_one_cqe(id, phys, e)) };
    let refused = (IO_ERR_INVALID_PARAM, CQE_F_REFUSED);
    for e in [
        sqe(OP_NOP, 1, 0, 0, 0, 0),
        sqe(OP_NOP, 0, 0, 0, 0, 1),
        sqe(OP_NET_ACCEPT, 5, 1, 0, 0, 0),
        sqe(OP_FSYNC, 5, 0, 8, 0, 0),
        sqe(OP_TIMER, 0, 0, 0, 1, 0),
        sqe(OP_BUF_UNREGISTER, 1, 0, 0, 0, 0),
        sqe(OP_CALL, 5, 0, 1, 1, 0),
        sqe(OP_NET_SEND, 5, 0, 4, 0, 3),
    ] {
        assert_eq!(run(e), refused, "opcode {} with an unread field", e.opcode);
    }
    assert_eq!(run(sqe(OP_NOP, 0, 0, 0, 0, 0)), (IO_OK, 0));
    assert_ne!(run(sqe(OP_NET_SEND, 5, 0, 4, 0, 0)).0, IO_ERR_INVALID_PARAM, "a send reads what it was given");
}

/// **Only the block opcodes read `param3`** (the sector's high half): an entry of
/// any other named opcode with it set is refused `Invalid` unread.
/// Canary `ioring-sqe-params-unchecked-canary`: they run.
#[test]
fn param3_is_refused_unread() {
    use azos_abi::io_ring::{sqe_fields, SQE_P3};
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: the page is this test's ring.
    let run = |e| unsafe { done(submit_one_cqe(id, phys, e)) };
    for op in [OP_NOP, OP_BUF_UNREGISTER, OP_SQPOLL_START, OP_CANCEL] {
        assert_eq!(sqe_fields(op, false) & SQE_P3, 0, "opcode {op} reads param3");
        assert_eq!(run(SqEntry { param3: 1, ..sqe(op, 0, 0, 0, 0, 0) }), (IO_ERR_INVALID_PARAM, CQE_F_REFUSED), "opcode {op}");
    }
    assert_eq!(run(sqe(OP_NOP, 0, 0, 0, 0, 0)), (IO_OK, 0));
    for op in [OP_TIMER, OP_BLOCK_READ, OP_BLOCK_WRITE] {
        assert_ne!(sqe_fields(op, false) & SQE_P3, 0, "opcode {op} reads param3");
    }
}

/// Every entry that names a capability hands its whole 64-bit word to the resolver.
#[test]
fn entries_carry_whole_handle() {
    use azos_abi::io_ring::{sqe_fields, SQE_HANDLE};
    let (_g, id, phys) = setup_unpriv();
    let wide = |e: SqEntry| SqEntry { param3: 0xFEED_0001, ..e };
    let word = |low: u64| 0xFEED_0001u64 << 32 | low;
    // SAFETY: the page is this test's ring.
    let run = |e| unsafe { done(submit_one_cqe(id, phys, wide(e))) };
    for op in [OP_FSYNC, OP_NET_CONNECT] {
        assert_eq!(sqe_fields(op, false) & SQE_HANDLE, SQE_HANDLE, "opcode {op}");
    }
    ACCEPT_WAITING.store(1, AOrd::SeqCst);
    for op in [OP_NET_SEND, OP_NET_RECV, OP_FILE_READ, OP_FILE_WRITE, OP_CALL, OP_NOTIFY_WAIT, OP_BUF_REGISTER, OP_NET_ACCEPT] {
        if opcode_gate(op).is_none() { continue; }
        assert_eq!(sqe_fields(op, false) & SQE_HANDLE, SQE_HANDLE, "opcode {op}");
        // The low half alone is the stale handle: a resolver that sees only it refuses.
        let c = run(shaped(op, BAD_CAP, 0, 8));
        assert_ne!(c.0, E_STALE, "opcode {op} cut the handle to its low half");
    }
    assert_eq!(NET_SEEN.lock().unwrap().last().map(|e| e.1), Some(word(BAD_CAP as u64)));
    assert_eq!(RECV_SEEN.lock().unwrap().last().map(|e| e.1), Some(word(BAD_CAP as u64)));
    if azos_limits::IORING_REGBUFS {
        assert_eq!(BUF_PIN_SEEN.lock().unwrap().last().map(|e| e.1), Some(word(BAD_CAP as u64)));
    }
    assert!(io_seen().iter().all(|e| e.1 == word(BAD_CAP as u64)));
}

/// **A block entry needs the partition's endpoint with the op class, whole
/// sectors inside the data window, and (a write) no containment; the first
/// sector is the entry's `addr` and `reg`, low half first.**
///
/// **Canaries.** Drop `ring_dev_ok` from `dispatch_block`: the unheld entry
/// reaches the op table. Drop the containment test from it: the contained
/// write reaches it. Take the sector from `addr` alone: the sector line
/// reads 2.
#[test]
fn a_block_entry_needs_its_partition_the_class_and_whole_sectors_in_the_window() {
    let (_g, id, phys) = setup_unpriv();
    let blk = azos_devif::key::BLOCK;
    let run = |op, badge, off, len, addr, reg| {
        // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
        let c = unsafe { submit_one_cqe(id, phys, sqe(op, badge, off, len, addr, reg)) };
        done(c)
    };

    // Not held: refused, and the op table is not reached.
    assert_eq!(run(OP_BLOCK_READ, 1, 0, 512, 0, 0), (IO_ERR_PERM, CQE_F_REFUSED));
    assert!(block_seen().is_empty());

    // READ on partition 0 (badge 1): reads of it run, with the sector the
    // entry's two halves spell; a write and another partition do not.
    grant_dev(OWNER, blk, 1, CapPerms::READ);
    assert_eq!(run(OP_BLOCK_READ, 1, 512, 1024, 2, 1), (1024, 0));
    assert_eq!(block_seen(), vec![(1, false, 0x0001_0002, 1024)]);
    assert_eq!(run(OP_BLOCK_WRITE, 1, 0, 512, 0, 0), (IO_ERR_PERM, CQE_F_REFUSED), "READ is not WRITE");
    assert_eq!(run(OP_BLOCK_READ, 2, 0, 512, 0, 0), (IO_ERR_PERM, CQE_F_REFUSED), "another partition");
    assert_eq!(block_seen().len(), 1);

    // The run is whole sectors inside the 2 KiB window.
    for (off, len) in [(0u32, 0u32), (0, 100), (0, 513), (1536, 1024), (u32::MAX, 512), (0, 2560)] {
        assert_eq!(
            run(OP_BLOCK_READ, 1, off, len, 0, 0),
            (IO_ERR_INVALID_PARAM, CQE_F_REFUSED),
            "offset {off} len {len}"
        );
    }
    assert_eq!(run(OP_BLOCK_READ, 1, 1536, 512, 0, 0), (512, 0), "the last sector of the window");
    assert_eq!(block_seen().len(), 2);

    // WRITE: runs with the class, and containment refuses it.
    grant_dev(OWNER, blk, 1, CapPerms::RW);
    // A write the device completed is on the device, not durable.
    let queued = if azos_limits::IORING_ASYNC { CQE_F_QUEUED } else { 0 };
    assert_eq!(run(OP_BLOCK_WRITE, 1, 0, 512, 7, 0), (512, queued));
    assert_eq!(block_seen().last(), Some(&(1, true, 7, 512)));
    CONTAINED.store(true, AOrd::SeqCst);
    let before = block_seen().len();
    assert_eq!(run(OP_BLOCK_WRITE, 1, 0, 512, 7, 0), (IO_ERR_CONTAINED, CQE_F_REFUSED));
    assert_eq!(run(OP_BLOCK_READ, 1, 0, 512, 7, 0), (512, 0), "a read is not contained");
    assert_eq!(block_seen().len(), before + 1);
}

/// **A block entry's sector is 64 bits: `param3` is its bits 32..64.** A read
/// past 2 TiB reaches the op table whole.
///
/// **Canary.** Take the sector from `addr` and `reg` alone: the sector line
/// reads `0x0001_0002`.
/// A block entry names no method, so a partition's capability with a method mask does not serve it.
#[test]
fn masked_block_grant_is_refused() {
    use crate::cap::{caveat, Caveat, Caveats, Warrant};
    let (_g, id, phys) = setup_unpriv();
    let run = |op| unsafe { done(submit_one_cqe(id, phys, sqe(op, 1, 0, 512, 0, 0))) };
    let whole = crate::endpoint::kernel_endpoint_cap(OWNER, CapPerms::RW, azos_devif::key::BLOCK, 1).expect("cap table full").raw();
    cap_store::with_table(OWNER, |t| {
        let ((kind, perms, res), ext) = t.peek_raw(whole).zip(t.ext_of(whole)).expect("live");
        let caveats = Caveats::NONE.with(Caveat::new(caveat::OP_MASK, 0b10)).expect("a mask");
        t.grant_warranted(kind, perms, res, ext, Warrant { caveats, ..Warrant::ROOT }).expect("a slot");
        assert!(t.delete_raw(whole));
    })
    .expect("a table");
    let before = block_seen().len();
    for op in [OP_BLOCK_READ, OP_BLOCK_WRITE] {
        assert_eq!(run(op), (IO_ERR_PERM, CQE_F_REFUSED), "opcode {op}");
    }
    assert_eq!(block_seen().len(), before, "a refused entry reached the device");
    grant_dev(OWNER, azos_devif::key::BLOCK, 1, CapPerms::READ);
    assert_eq!(run(OP_BLOCK_READ), (512, 0), "an unmasked one serves it");
}

#[test]
fn sector_high_half_in_param3() {
    let (_g, id, phys) = setup_unpriv();
    grant_dev(OWNER, azos_devif::key::BLOCK, 1, CapPerms::READ);
    let before = block_seen().len();
    let e = SqEntry { param3: 7, ..sqe(OP_BLOCK_READ, 1, 0, 512, 2, 1) };
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let c = unsafe { submit_one_cqe(id, phys, e) };
    assert_eq!(done(c), (512, 0));
    assert_eq!(block_seen().get(before), Some(&(1, false, 0x7_0001_0002, 512)));
}

/// Every executable opcode asks the profile for its own gate (the typed
/// syscall it stands for, the op of a handle, or the kernel-hosted
/// interface whose op it is), on a kernel ring where no capability can
/// refuse first.
///
/// **Canaries.** Swap two entries of `opcode_gate`: the literal pins go
/// red. Map an opcode to `None`: its entry reads `Unsupported`, not `Refused`.
#[test]
fn every_executable_opcode_asks_seccomp_for_its_own_gate() {
    use azos_devif::key;
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    let dev = OpGate::Iface;
    let opg = OpGate::Op;
    let table = [
        (OP_CALL, OpGate::Syscall(azos_abi::syscall_nr::SYS_IPC_CALL), 21),
        (OP_NET_SEND, opg(azos_abi::invoke::NODE_SEND), 0x6806),
        (OP_NET_RECV, opg(azos_abi::invoke::NODE_RECV), 0x6807),
        (OP_FILE_READ, opg(azos_abi::invoke::NODE_READ), 0x6001),
        (OP_FILE_WRITE, opg(azos_abi::invoke::NODE_WRITE), 0x6102),
        (OP_FSYNC, opg(azos_abi::invoke::NODE_FSYNC), 0x6103),
        (OP_NOTIFY_WAIT, OpGate::Syscall(azos_abi::syscall_nr::SYS_FUTEX_WAIT), 28),
        (OP_BLOCK_READ, dev(key::BLOCK), 14),
        (OP_BLOCK_WRITE, dev(key::BLOCK), 14),
        (OP_BUF_REGISTER, opg(azos_abi::invoke::MEMOBJ_ACQUIRE), 0x2301),
        (OP_BUF_UNREGISTER, opg(azos_abi::invoke::MEMOBJ_ACQUIRE), 0x2301),
        (OP_NET_CONNECT, opg(azos_abi::invoke::NODE_CONNECT), 0x6805),
        (OP_NET_ACCEPT, opg(azos_abi::invoke::NODE_ACCEPT), 0x680F),
        (OP_DOMAIN_WAIT, opg(azos_abi::invoke::DOMAIN_WAIT), azos_abi::invoke::DOMAIN_WAIT as u64),
    ];
    for (op, gate, literal) in table {
        if !azos_limits::IORING_REGBUFS && matches!(op, OP_BUF_REGISTER | OP_BUF_UNREGISTER) {
            assert_eq!(opcode_gate(op), None, "opcode {op} is not in this build");
            continue;
        }
        assert_eq!(opcode_gate(op), Some(gate), "opcode {op}");
        SECCOMP_DENIES.store(0, AOrd::SeqCst);
        IFACE_DENIES.store(0, AOrd::SeqCst);
        OP_DENIES.store(0, AOrd::SeqCst);
        match gate {
            OpGate::Op(o) => {
                assert_eq!(o as u64, literal, "opcode {op}");
                OP_DENIES.store(o as u32, AOrd::SeqCst);
            }
            OpGate::Syscall(nr) => {
                assert_eq!(nr, literal, "opcode {op}");
                SECCOMP_DENIES.store(nr, AOrd::SeqCst);
            }
            OpGate::Iface(k) => {
                assert_eq!(k as u64, literal, "opcode {op}");
                IFACE_DENIES.store(k as u32, AOrd::SeqCst);
            }
        }
        // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
        let c = unsafe { submit_one_cqe(id, phys, shaped(op, 0, 0, 1)) };
        assert_eq!(done(c), (-1, CQE_F_REFUSED), "opcode {op} ran past a profile denying {gate:?}");
    }
    assert_eq!(CALLS.load(AOrd::SeqCst), 0, "a denied call reached its endpoint");
    assert!(io_seen().is_empty(), "a denied file or channel entry reached its hook");
    for op in [OP_NOP, 1, 7, 15, 24, u16::MAX] {
        assert_eq!(opcode_gate(op), None, "opcode {op}");
    }
}

/// One admission per entry, at the top of the step. For every opcode number
/// below 64, an entry asks the profile for its gate and the Domain's pledge
/// mask for the gate's bit exactly once each, in that order, and a refusal at
/// either ends the entry before any hook of the opcode runs. An opcode with no
/// row asks nothing and is `Unsupported`; `OP_NOP` is the only opcode that
/// completes without being asked.
///
/// **Canaries.** `ioring-admit-skipped-canary` skips the question from
/// `OP_TIMER` up: the allow pass finds no question. Delete the `admit` of
/// `admit_entry`, admit twice in an arm, or give `opcode_gate` a row for an
/// opcode with no arm: the counts of the allow pass go red.
#[test]
fn one_admission_per_opcode() {
    use azos_abi::invoke::{pledge_case, pledge_class, CLASS_CTL, CLASS_NET, CLASS_READ, CLASS_WAIT, CLASS_WRITE};
    use azos_abi::syscall_nr::CASE_BLOCK_WAKE;
    let _g = setup();
    let bw = pledge_case(CASE_BLOCK_WAKE);
    let mask_of = |op: u16| -> Option<u32> {
        Some(match op {
            OP_SQPOLL_START if !azos_limits::IORING_SQPOLL => return None,
            OP_BUF_REGISTER | OP_BUF_UNREGISTER if !azos_limits::IORING_REGBUFS => return None,
            OP_CALL | OP_BLOCK_READ | OP_BLOCK_WRITE | OP_TIMER | OP_NOTIFY_WAIT | OP_SQPOLL_START => bw,
            OP_NET_SEND | OP_NET_CONNECT | OP_NET_ACCEPT | OP_NET_RECV => pledge_class(CLASS_NET),
            OP_DOMAIN_WAIT => pledge_class(CLASS_WAIT),
            OP_FILE_READ => pledge_class(CLASS_READ),
            OP_FILE_WRITE | OP_FSYNC => pledge_class(CLASS_WRITE),
            OP_BUF_REGISTER | OP_BUF_UNREGISTER => pledge_class(CLASS_CTL),
            _ => return None,
        })
    };
    let run = |op: u16| -> Option<OpResult> {
        let mut buf = [0u8; RING_DATA_BUF_SIZE];
        let mut bufs = RegBufSet::EMPTY;
        ASKED.lock().unwrap_or_else(|e| e.into_inner()).clear();
        match dispatch_entry(&sqe(op, 0, 0, 0, 0, 0), over(&mut buf), &mut bufs, &TEST_OPS, OWNER, true, true, false, true, 0, &Limits::of(0)) {
            Step::Done(r) => Some(r),
            _ => None,
        }
    };
    for op in 0..64u16 {
        if op == OP_CANCEL {
            ASKED.lock().unwrap_or_else(|e| e.into_inner()).clear();
            let mut buf = [0u8; RING_DATA_BUF_SIZE];
            let mut bufs = RegBufSet::EMPTY;
            let step = dispatch_entry(&sqe(op, 7, 0, 0, 0, 0), over(&mut buf), &mut bufs, &TEST_OPS, OWNER, true, true, false, true, 0, &Limits::of(0));
            assert!(matches!(step, Step::Cancel(7)), "a cancel is the pass's own, not an admitted op");
            assert!(asked().is_empty(), "a cancel asks nothing: it only withdraws the ring's own parked entries");
            continue;
        }
        let Some(mask) = mask_of(op) else {
            if op == OP_CANCEL {
                ASKED.lock().unwrap_or_else(|e| e.into_inner()).clear();
                let step = dispatch_entry(&sqe(op, 7, 0, 0, 0, 0), over(&mut [0u8; RING_DATA_BUF_SIZE]), &mut RegBufSet::EMPTY, &TEST_OPS, OWNER, true, true, false, true, 0, &Limits::of(0));
                assert!(matches!(step, Step::Cancel(7)), "a cancel is answered by the pass, with no row");
                assert!(asked().is_empty(), "a cancel needs no authority and asked {:?}", asked());
                continue;
            }
            let want = if op == OP_NOP { Ok(IO_OK) } else { Err(IO_ERR_INVALID_OP) };
            assert_eq!(run(op), Some(want), "opcode {op} has no row");
            assert!(asked().is_empty(), "opcode {op} has no row and asked {:?}", asked());
            continue;
        };
        let gate = opcode_gate(op).expect("an executable opcode has a row");
        let (nr, bit) = gate.pledge();
        assert_eq!(1u32 << bit, mask, "opcode {op}: the bit {gate:?} is judged by");
        run(op);
        assert_eq!(asked(), [Asked::Gate(gate), Asked::Pledge(nr, bit)], "opcode {op} allowed");
    }
    reset_hooks();
    DENY_ALL_SECCOMP.store(true, AOrd::SeqCst);
    for op in (0..64u16).filter(|&op| mask_of(op).is_some()) {
        assert_eq!(run(op), Some(Err(IO_ERR_SECCOMP)), "opcode {op} ran past a profile");
        assert_eq!(asked(), [Asked::Gate(opcode_gate(op).unwrap())], "opcode {op} asked past a seccomp refusal");
    }
    reset_hooks();
    DENY_ALL_PLEDGE.store(true, AOrd::SeqCst);
    for op in (0..64u16).filter(|&op| mask_of(op).is_some()) {
        assert_eq!(run(op), Some(Err(IO_ERR_PLEDGE)), "opcode {op} ran past a mask");
        assert_eq!(asked().len(), 2, "opcode {op}");
    }
    assert_eq!(CALLS.load(AOrd::SeqCst), 0, "a refused call reached its endpoint");
    assert!(io_seen().is_empty() && block_seen().is_empty(), "a refused entry reached its hook");
    assert!(CONNECT_SEEN.lock().unwrap_or_else(|e| e.into_inner()).is_empty(), "a refused connect started");
    assert!(pins().is_empty(), "a refused registration pinned");
}

/// A mask that gives up one bit stops the entries of that bit only.
///
/// **Canary.** Ask the bit of a wrong gate: the device call goes red.
#[test]
fn net_mask_spares_device_call() {
    use azos_abi::invoke::{pledge_class, CLASS_NET};
    let _g = setup();
    io_ring_register_ops(&TEST_OPS);
    let (id, phys) = io_ring_create(OWNER as usize).unwrap();
    PLEDGE_DROPPED.store(pledge_class(CLASS_NET).trailing_zeros(), AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let c = unsafe { submit_one_cqe(id, phys, sqe(OP_CALL, 0, 0, 1, 0, 0)) };
    assert_eq!(done(c), (7, 0), "dropping the net class stopped a device call");
}

// ── The user mapping of the ring page ──────────────────────────────────

/// `(va, frees of the ring page when the unmap ran)` for each unmap call.
static UNMAPS: Mutex<Vec<(usize, u32)>> = Mutex::new(Vec::new());
static UNMAP_PHYS: AtomicUsize = AtomicUsize::new(0);
fn record_unmap(va: usize, _phys: usize, _pages: usize) {
    let frees = azos_mm::shim_free_count(UNMAP_PHYS.load(AOrd::SeqCst));
    UNMAPS.lock().unwrap_or_else(|e| e.into_inner()).push((va, frees));
}

/// **A mapped ring's page is freed only by the destroy that unmaps it,
/// only after the unmap, and only for its owner.** The plain destroys
/// refuse it; the owner's exit frees it without an unmap, since the dead
/// address space never runs again.
///
/// **Canaries.** Drop `state.user_va != 0` from `destroy_locked`: the plain
/// destroy frees a mapped page. Free before calling `unmap` in
/// `io_ring_destroy_mapped_ref`: the unmap sees one free. Drop the owner
/// test there: the stranger's destroy succeeds.
#[test]
fn a_mapped_ring_is_freed_only_after_its_unmap_and_only_for_its_owner() {
    const VA: usize = 0x6000_0000;
    let _g = setup_gen();
    UNMAPS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    let (cap, r) = create_for(OWNER);
    let idx = LAYOUT.idx(r);
    let phys = __io_ring_slot_for_tests(idx).3;
    UNMAP_PHYS.store(phys, AOrd::SeqCst);

    assert_eq!(io_ring_record_user_va(r, OTHER, VA), Err(IoRingCapError::Closed), "not the owner");
    assert_eq!(io_ring_record_user_va(r, OWNER, VA), Ok(()));
    assert_eq!(io_ring_record_user_va(r, OWNER, VA + 0x1000), Err(IoRingCapError::Closed), "one mapping");
    assert_eq!(io_ring_user_va(r), Ok(VA));

    assert!(!io_ring_destroy(idx), "the untyped destroy freed a mapped page");
    assert_eq!(destroy(OWNER, cap), Err(IoRingCapError::Closed), "the unmapping-blind typed destroy");
    assert_eq!(
        io_ring_destroy_mapped_ref(r, OTHER, record_unmap),
        Err(IoRingCapError::Closed),
        "a stranger cannot reach the owner's PTE"
    );
    assert_eq!(azos_mm::shim_free_count(phys), 0);
    assert!(UNMAPS.lock().unwrap_or_else(|e| e.into_inner()).is_empty());

    assert_eq!(io_ring_destroy_mapped_ref(r, OWNER, record_unmap), Ok(()));
    assert_eq!(*UNMAPS.lock().unwrap_or_else(|e| e.into_inner()), vec![(VA, 0)], "unmapped, before the free");
    assert_eq!(azos_mm::shim_free_count(phys), 1);
    assert_eq!(io_ring_owner(idx), None);
    assert_eq!(io_ring_destroy_mapped_ref(r, OWNER, record_unmap), Err(STALE), "once");

    // The exit path: freed with no unmap.
    let (_cap2, r2) = create_for(OWNER);
    let phys2 = __io_ring_slot_for_tests(LAYOUT.idx(r2)).3;
    // The allocator may hand the first page back; count from here.
    let frees = azos_mm::shim_free_count(phys2);
    assert_eq!(io_ring_record_user_va(r2, OWNER, VA), Ok(()));
    io_ring_release_all(OWNER);
    assert_eq!(azos_mm::shim_free_count(phys2), frees + 1);
    assert_eq!(UNMAPS.lock().unwrap_or_else(|e| e.into_inner()).len(), 1);
}

// ── File, channel, timer and wait entries ────────────────────────────────

/// Put one entry on the SQ without submitting it.
///
/// # Safety
///
/// `phys` is the physical address of a live ring page created by the
/// calling test, and nothing else touches that ring meanwhile.
unsafe fn queue(phys: usize, e: SqEntry) {
    let ring = phys as *mut IoRing;
    let tail = (*ring).sq_tail.load(Ordering::Acquire);
    (*ring).sq_entries[(tail as usize) % RING_SQ_SIZE] = e;
    (*ring).sq_tail.store(tail.wrapping_add(1), Ordering::Release);
}

fn tagged(mut e: SqEntry, user_data: u64) -> SqEntry {
    e.user_data = user_data;
    e
}

/// **The file entries reach their typed call's function with
/// the ring's OWNER, the handle and the bounded window**, and a refusal the
/// entry reports completes flagged. The window is checked before the
/// handle is: an out-of-range window never reaches the hook.
///
/// **Canaries.** Pass `sqe.opcode == OP_FILE_READ` as `write`: the file
/// rows swap. Take `addr` itself for the place: the third one is `At(1024)`.
/// Drop the window check: the 4000-byte read reaches the hook.
#[test]
fn file_entries_reach_the_typed_call_with_the_owner_and_window() {
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let r = |e| unsafe { done(submit_one_cqe(id, phys, e)) };
    assert_eq!(r(sqe(OP_FILE_READ, 0x11, 0, 16, 0, 0)), (16, 0));
    assert_eq!(r(sqe(OP_FILE_WRITE, 0x12, 64, 8, 0, 0)), (8, CQE_F_QUEUED), "a write completes queued");
    assert_eq!(
        io_seen(),
        vec![(OWNER, 0x11, false, 16), (OWNER, 0x12, true, 8)]
    );
    use azos_abi::fs::{Place, FILE_CURSOR, FILE_END, OFFSET_MAX};
    // SAFETY: as above; the page is this test's.
    let place = |at: usize, word: u64| unsafe { (&mut (*(phys as *mut IoRing)).data_buf)[at..at + 8].copy_from_slice(&word.to_le_bytes()) };
    place(1024, OFFSET_MAX);
    place(1032, FILE_END);
    assert_eq!(r(SqEntry { addr: 1024, ..sqe(OP_FILE_READ, 0x11, 0, 4, 0, 0) }), (4, 0));
    assert_eq!(r(SqEntry { addr: 1032, ..sqe(OP_FILE_WRITE, 0x12, 0, 4, 0, 0) }), (4, CQE_F_QUEUED));
    let places = FILE_PLACES.lock().unwrap().split_off(0);
    assert_eq!(places[places.len() - 4..], [Place::At(0), Place::At(0), Place::At(OFFSET_MAX), Place::End]);
    place(1024, FILE_CURSOR);
    place(1032, OFFSET_MAX + 1);
    for addr in [1024, 1032, 1028, 2044, 2048, u16::MAX] {
        let e = SqEntry { addr, ..sqe(OP_FILE_READ, 0x11, 0, 4, 0, 0) };
        assert_eq!(r(e), (IO_ERR_INVALID_PARAM, CQE_F_REFUSED), "place word at {addr}");
    }
    assert_eq!(r(sqe(OP_FILE_READ, 0x11, 0, 4000, 0, 0)), (IO_ERR_INVALID_PARAM, CQE_F_REFUSED));
    assert_eq!(r(sqe(OP_FILE_READ, BAD_CAP, 0, 16, 0, 0)), (E_STALE, CQE_F_REFUSED));
    assert_eq!(io_seen().len(), 4, "a refused entry reached its hook");
}

/// **A refused block entry is recorded, charged to the ring's owner**, the
/// way the typed call records its refusal; a granted one records nothing.
///
/// **Canary.** Delete the `note_denial` call in `dispatch_block`:
/// `denials()` stays empty after the refusal.
#[test]
fn a_refused_block_entry_is_recorded_for_the_owner() {
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let c = unsafe { submit_one_cqe(id, phys, sqe(OP_BLOCK_READ, 1, 0, 512, 0, 0)) };
    assert_eq!(done(c), (IO_ERR_PERM, CQE_F_REFUSED));
    assert_eq!(denials(), vec![(OWNER, ty::ENDPOINT)]);
    grant_dev(OWNER, azos_devif::key::BLOCK, 1, CapPerms::READ);
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let c = unsafe { submit_one_cqe(id, phys, sqe(OP_BLOCK_READ, 1, 0, 512, 0, 0)) };
    assert_eq!(done(c), (512, 0));
    assert_eq!(denials().len(), 1, "a granted entry was recorded as a denial");
}

/// **A timer parks, and completes in the first pass at or after its
/// deadline, with its own tag.** A deadline already passed completes at
/// once with 1, as `SYS_SLEEP_UNTIL` answers 1 without blocking.
///
/// **Canaries.** Skip `reap_parked`: the third submit completes nothing.
/// Complete a parked timer without checking `deadline_reached`: the second
/// submit completes it early.
#[test]
fn a_timer_parks_until_its_deadline_and_completes_with_its_tag() {
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    NOW_NS.store(100, AOrd::SeqCst);
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        queue(phys, tagged(sqe(OP_TIMER, 200, 0, 0, 0, 0), 0x7171));
        assert_eq!(io_ring_submit(id), 0, "a future deadline completed at once");
        assert_eq!(__io_ring_parked_for_tests(id as usize), 1);
        assert_eq!((*ring).sq_head.load(Ordering::Acquire), 1, "the entry was consumed");
        NOW_NS.store(199, AOrd::SeqCst);
        assert_eq!(io_ring_submit(id), 0, "completed before its deadline");
        NOW_NS.store(200, AOrd::SeqCst);
        assert_eq!(io_ring_submit(id), 1, "an empty submit reaps the timer");
        assert_eq!((*ring).cq_entries[0].user_data, 0x7171);
        assert_eq!(done((*ring).cq_entries[0]), (0, 0));
        assert_eq!(__io_ring_parked_for_tests(id as usize), 0);
        // The high word is part of the deadline.
        queue(phys, sqe(OP_TIMER, 0, 1, 0, 0, 0));
        assert_eq!(io_ring_submit(id), 0, "a deadline of 2^32 ns read as 0");
        queue(phys, sqe(OP_TIMER, 50, 0, 0, 0, 0));
        assert_eq!(io_ring_submit(id), 1);
        assert_eq!(done((*ring).cq_entries[1]), (1, 0), "a passed deadline answers 1");
    }
}

/// **`OP_CANCEL` withdraws the parked entries a 64-bit tag names**: each
/// completes `Canceled` with its own tag, the cancel completes with how many,
/// and a tag nothing is parked under answers 0. The tag's high word is read.
///
/// **Canaries.** Skip the `p.user_data == tag` filter: the other timer is
/// withdrawn too. Read `param0` alone: the high-word tag withdraws nothing.
/// Leave `parked.n` alone: the parked count stays 2.
#[test]
fn cancel_withdraws_parked_entries() {
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    NOW_NS.store(100, AOrd::SeqCst);
    const WIDE: u64 = 0x5_0000_0001;
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        queue(phys, tagged(sqe(OP_TIMER, 900, 0, 0, 0, 0), WIDE));
        queue(phys, tagged(sqe(OP_TIMER, 900, 0, 0, 0, 0), 0x22));
        assert_eq!(io_ring_submit(id), 0);
        assert_eq!(__io_ring_parked_for_tests(id as usize), 2);
        queue(phys, tagged(sqe(OP_CANCEL, WIDE as u32, (WIDE >> 32) as u32, 0, 0, 0), 0xCA));
        assert_eq!(io_ring_submit(id), 2, "the withdrawn entry and the cancel complete");
        assert_eq!(__io_ring_parked_for_tests(id as usize), 1);
        let cq = |i: usize| ((*ring).cq_entries[i].user_data, done((*ring).cq_entries[i]));
        assert_eq!(cq(0), (WIDE, (IO_ERR_CANCELED, CQE_F_REFUSED)));
        assert_eq!(cq(1), (0xCA, (1, 0)));
        queue(phys, tagged(sqe(OP_CANCEL, WIDE as u32, (WIDE >> 32) as u32, 0, 0, 0), 0xCB));
        assert_eq!(io_ring_submit(id), 1);
        assert_eq!(cq(2), (0xCB, (0, 0)), "nothing is parked under the tag any more");
        NOW_NS.store(900, AOrd::SeqCst);
        assert_eq!(io_ring_submit(id), 1, "the timer under the other tag still ran its course");
        assert_eq!(cq(3), (0x22, (0, 0)));
    }
}

/// **An accept's completion carries the handle it minted.** With a
/// connection waiting it completes at once with [`CQE_F_HANDLE`] and the
/// whole handle word, negative as an `i32`, and the entry linked after it
/// runs; with none it parks, and a later look completes it the same way.
///
/// **Canary** `accept-cqe-no-handle-canary`: the completion carries 0 and
/// no flag.
#[test]
fn an_accept_completes_with_the_handle_it_minted() {
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    ACCEPT_WAITING.store(1, AOrd::SeqCst);
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        let mut a = tagged(sqe(OP_NET_ACCEPT, 0x79, 0, 0, 0, 0), 0xACC1);
        a.flags = SQE_F_LINK;
        queue(phys, a);
        queue(phys, tagged(sqe(OP_NOP, 0, 0, 0, 0, 0), 0xACC2));
        assert_eq!(io_ring_submit(id), 2);
        let given = |i: usize| ((*ring).cq_entries[i].user_data, done((*ring).cq_entries[i]), (*ring).cq_handles[i].load(AOrd::SeqCst));
        assert_eq!(given(0), (0xACC1, (0, CQE_F_HANDLE), ACCEPTED));
        assert_eq!(done((*ring).cq_entries[1]), (0, 0), "the linked entry ran: a handle is not a failure");

        queue(phys, tagged(sqe(OP_NET_ACCEPT, 0x79, 0, 0, 0, 0), 0xACC3));
        assert_eq!(io_ring_submit(id), 0, "nothing waiting: the accept parks");
        assert_eq!(__io_ring_parked_for_tests(id as usize), 1);
        ACCEPT_WAITING.store(1, AOrd::SeqCst);
        assert_eq!(io_ring_submit(id), 1, "a later look takes the connection");
        assert_eq!(given(2), (0xACC3, (0, CQE_F_HANDLE), ACCEPTED));
        assert_eq!(__io_ring_parked_for_tests(id as usize), 0);

        queue(phys, sqe(OP_NET_ACCEPT, BAD_CAP, 0, 0, 0, 0));
        assert_eq!(io_ring_submit(id), 1);
        assert_eq!(done((*ring).cq_entries[3]), (E_STALE, CQE_F_REFUSED));
        assert_eq!(given(3).2, 0, "a refused accept gives no handle");
    }
}

/// **A connect is started from a request read once, and parks until its
/// handshake ends or its deadline passes.** A window that is not one
/// `ConnectReq`, or whose peer is malformed, is refused before anything
/// starts.
#[test]
fn a_connect_parks_until_the_handshake_or_its_deadline() {
    use azos_abi::net::{ConnectReq, SockAddr, CONNECT_REQ_LEN};
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    CONNECT_SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    CONNECTED.store(0, AOrd::SeqCst);
    NOW_NS.store(100, AOrd::SeqCst);
    let len = CONNECT_REQ_LEN as u32;
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        let req = ConnectReq::new(SockAddr::v4([127, 0, 0, 1], 7), 300);
        (&mut (*ring).data_buf)[64..64 + CONNECT_REQ_LEN].copy_from_slice(&req.to_bytes());
        queue(phys, tagged(sqe(OP_NET_CONNECT, 0x77, 64, len, 0, 0), 0xC0));
        assert_eq!(io_ring_submit(id), 0, "the handshake runs: parked");
        assert_eq!(*CONNECT_SEEN.lock().unwrap(), vec![(0x77, 7, 300)]);
        (&mut (*ring).data_buf)[64] = 0xEE;
        CONNECTED.store(1, AOrd::SeqCst);
        assert_eq!(io_ring_submit(id), 1);
        assert_eq!(done((*ring).cq_entries[0]), (0, 0), "connected, from the request read when it started");

        CONNECTED.store(0, AOrd::SeqCst);
        (&mut (*ring).data_buf)[64..64 + CONNECT_REQ_LEN].copy_from_slice(&req.to_bytes());
        queue(phys, sqe(OP_NET_CONNECT, 0x77, 64, len, 0, 0));
        assert_eq!(io_ring_submit(id), 0);
        NOW_NS.store(300, AOrd::SeqCst);
        assert_eq!(io_ring_submit(id), 1);
        assert_eq!(done((*ring).cq_entries[1]), (azos_abi::error::Status::TimedOut.to_syscall_ret() as i32, 0));

        let before = CONNECT_SEEN.lock().unwrap().len();
        for (off, l) in [(64u32, len - 1), (64, len + 1), (RING_DATA_BUF_SIZE as u32 - 8, len)] {
            queue(phys, sqe(OP_NET_CONNECT, 0x77, off, l, 0, 0));
            assert_eq!(io_ring_submit(id), 1, "offset {off} len {l}");
        }
        (&mut (*ring).data_buf)[64] = 2;
        queue(phys, sqe(OP_NET_CONNECT, 0x77, 64, len, 0, 0));
        assert_eq!(io_ring_submit(id), 1, "a Linux family word");
        for i in 2..6 {
            assert_eq!(done((*ring).cq_entries[i]), (IO_ERR_INVALID_PARAM, CQE_F_REFUSED));
        }
        assert_eq!(CONNECT_SEEN.lock().unwrap().len(), before, "nothing was started");
    }
}

/// **A parked connect looks at the attempt its start answered, not at
/// whatever the socket holds by then.**
#[test]
fn a_parked_connect_looks_at_its_own_attempt() {
    use azos_abi::net::{ConnectReq, SockAddr, CONNECT_REQ_LEN};
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    CONNECTED.store(0, AOrd::SeqCst);
    CONNECT_ATTEMPT.store(7, AOrd::SeqCst);
    CONNECT_POLLED.store(0, AOrd::SeqCst);
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        let req = ConnectReq::new(SockAddr::v4([127, 0, 0, 1], 7), u64::MAX);
        (&mut (*ring).data_buf)[64..64 + CONNECT_REQ_LEN].copy_from_slice(&req.to_bytes());
        queue(phys, tagged(sqe(OP_NET_CONNECT, 0x77, 64, CONNECT_REQ_LEN as u32, 0, 0), 0xC7));
        assert_eq!(io_ring_submit(id), 0, "attempt 7 runs: parked");
        assert_eq!(io_ring_submit(id), 0, "a look while attempt 7 runs");
        assert_eq!(CONNECT_POLLED.load(AOrd::SeqCst), 7, "the look asked about attempt 7");
        CONNECTED.store(1, AOrd::SeqCst);
        assert_eq!(io_ring_submit(id), 1);
        assert_eq!(CONNECT_POLLED.load(AOrd::SeqCst), 7);
        assert_eq!(done((*ring).cq_entries[0]), (0, 0), "attempt 7 connected");
    }
    CONNECTED.store(0, AOrd::SeqCst);
    CONNECT_ATTEMPT.store(1, AOrd::SeqCst);
}

/// **A parked accept or connect ends when its capability is revoked**: refused, with no handle, its slot free, the entry linked behind
/// it canceled, and the waiting connection left for who may still take it.
///
/// Mutant `ring-parked-refusal-unsaid`.
#[test]
fn revoke_ends_parked_socket_entries() {
    use azos_abi::net::{ConnectReq, SockAddr, CONNECT_REQ_LEN};
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    CONNECTED.store(0, AOrd::SeqCst);
    ACCEPT_WAITING.store(0, AOrd::SeqCst);
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        let req = ConnectReq::new(SockAddr::v4([127, 0, 0, 1], 7), u64::MAX);
        (&mut (*ring).data_buf)[64..64 + CONNECT_REQ_LEN].copy_from_slice(&req.to_bytes());
        queue(phys, tagged(sqe(OP_NET_CONNECT, 0x79, 64, CONNECT_REQ_LEN as u32, 0, 0), 0xE1));
        queue(phys, SqEntry { flags: SQE_F_LINK, ..tagged(sqe(OP_NET_ACCEPT, 0x79, 0, 0, 0, 0), 0xE2) });
        queue(phys, tagged(sqe(OP_NOP, 0, 0, 0, 0, 0), 0xE3));
        assert_eq!(io_ring_submit(id), 0);
        assert_eq!(__io_ring_parked_for_tests(id as usize), 2);

        SOCK_REVOKED.store(0x79, AOrd::SeqCst);
        ACCEPT_WAITING.store(1, AOrd::SeqCst);
        CONNECTED.store(1, AOrd::SeqCst);
        assert_eq!(io_ring_submit(id), 3);
        let seen = |i: usize| ((*ring).cq_entries[i].user_data, done((*ring).cq_entries[i]), (*ring).cq_handles[i].load(AOrd::SeqCst));
        assert_eq!(seen(0), (0xE1, (E_STALE, CQE_F_REFUSED), 0), "the connect answers as if it still had its socket");
        assert_eq!(seen(1), (0xE2, (E_STALE, CQE_F_REFUSED), 0), "a connection given through a revoked handle");
        assert_eq!((seen(2).0, seen(2).1.1), (0xE3, CQE_F_REFUSED), "the entry behind it ran");
        assert_eq!(__io_ring_parked_for_tests(id as usize), 0);
    }
    assert_eq!(ACCEPT_WAITING.swap(0, AOrd::SeqCst), 1);
    CONNECTED.store(0, AOrd::SeqCst);
}

/// **A block entry is admitted once, at its submit**: the device has the request, so a revoke does not take it back. It completes with
/// what the device did, and the next entry is refused.
#[test]
fn revoke_leaves_queued_block_entry() {
    if !azos_limits::IORING_ASYNC {
        return;
    }
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    grant_dev(OWNER, azos_devif::key::BLOCK, 1, CapPerms::RW);
    BLOCK_HOLD.store(true, AOrd::SeqCst);
    // SAFETY: as above.
    unsafe {
        queue(phys, tagged(sqe(OP_BLOCK_WRITE, 1, 0, 512, 7, 0), 0xB1));
        assert_eq!(submit_settled(id), 0, "the device holds it");
        assert_eq!(block_reqs().len(), 1);
        cap_store::reset(OWNER);
        BLOCK_HOLD.store(false, AOrd::SeqCst);
        queue(phys, tagged(sqe(OP_BLOCK_WRITE, 1, 0, 512, 8, 0), 0xB2));
        assert_eq!(submit_settled(id), 2);
        let mut seen = [0, 1].map(|i| ((*ring).cq_entries[i].user_data, done((*ring).cq_entries[i])));
        seen.sort_unstable();
        assert_eq!(seen, [(0xB1, (512, CQE_F_QUEUED)), (0xB2, (IO_ERR_PERM, CQE_F_REFUSED))]);
    }
    assert_eq!(block_seen(), vec![(1, true, 7, 512)], "the revoked owner's entry reached the device");
}

/// **Every parked entry holds its completion slot.** With eight timers
/// parked only 24 other entries run before the CQ reads full, a ninth
/// timer is refused with `Busy`, and all eight still complete.
///
/// **Canary.** Drop `- parked.n` from the back-pressure test: 32 NOPs
/// run, and the parked timers have no slot to complete into.
#[test]
fn parked_entries_reserve_their_completion_slots() {
    // This test must have CQ room for a refused entry after filling the parked set.
    if RING_MAX_PARKED >= RING_CQ_SIZE { return; }
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    NOW_NS.store(0, AOrd::SeqCst);
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        for i in 0..RING_MAX_PARKED as u32 {
            queue(phys, tagged(sqe(OP_TIMER, 10 + i, 0, 0, 0, 0), 0x500 + i as u64));
        }
        queue(phys, tagged(sqe(OP_TIMER, 99, 0, 0, 0, 0), 0x5FF));
        assert_eq!(io_ring_submit(id), 1, "only the ninth timer completes, refused");
        assert_eq!(done((*ring).cq_entries[0]), (IO_ERR_PARKED_FULL, CQE_F_REFUSED));
        assert_eq!((*ring).cq_entries[0].user_data, 0x5FF);
        (*ring).cq_head.store(1, Ordering::Release);
        for _ in 0..RING_SQ_SIZE {
            queue(phys, sqe(OP_NOP, 0, 0, 0, 0, 0));
        }
        assert_eq!(io_ring_submit(id), (RING_CQ_SIZE - RING_MAX_PARKED) as i32);
        assert_eq!(io_ring_submit(id), IO_ERR_CQ_FULL, "a NOP took a parked entry's slot");
        // The consumer drains everything; the deadlines pass.
        let t = (*ring).cq_tail.load(Ordering::Acquire);
        (*ring).cq_head.store(t, Ordering::Release);
        NOW_NS.store(1000, AOrd::SeqCst);
        let n = io_ring_submit(id);
        assert_eq!(n, (2 * RING_MAX_PARKED).min(RING_CQ_SIZE) as i32, "the timers and the NOPs that fit");
        assert_eq!(__io_ring_parked_for_tests(id as usize), 0);
    }
}

/// **A wait completes when the word differs from the expected value**:
/// at once with 1 if it already does, else parked until a pass sees it
/// change; a capability refused on a later look completes it flagged.
///
/// **Canaries.** Compare `v == expected` for completion: the parked wait
/// completes on the unchanged word. Keep a refused look parked: the
/// revoked wait never completes.
#[test]
fn a_wait_completes_when_its_word_changes() {
    let (_g, id, phys) = setup_unpriv();
    let ring = phys as *mut IoRing;
    WORD.store(5, AOrd::SeqCst);
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        queue(phys, sqe(OP_NOTIFY_WAIT, 0x21, 0, 4, 0, 0));
        assert_eq!(io_ring_submit(id), 1);
        assert_eq!(done((*ring).cq_entries[0]), (1, 0), "a word already changed answers 1");
        queue(phys, tagged(sqe(OP_NOTIFY_WAIT, 0x21, 0, 5, 0, 0), 0x9A));
        assert_eq!(io_ring_submit(id), 0);
        assert_eq!(io_ring_submit(id), 0, "completed on an unchanged word");
        WORD.store(6, AOrd::SeqCst);
        assert_eq!(io_ring_submit(id), 1);
        assert_eq!(done((*ring).cq_entries[1]), (0, 0));
        assert_eq!((*ring).cq_entries[1].user_data, 0x9A);
        // Seccomp is asked with `SYS_FUTEX_WAIT`, the call a wait stands for.
        SECCOMP_DENIES.store(azos_abi::syscall_nr::SYS_FUTEX_WAIT, AOrd::SeqCst);
        queue(phys, sqe(OP_NOTIFY_WAIT, 0x21, 0, 6, 0, 0));
        assert_eq!(io_ring_submit(id), 1);
        assert_eq!(done((*ring).cq_entries[2]), (IO_ERR_SECCOMP, CQE_F_REFUSED));
        SECCOMP_DENIES.store(0, AOrd::SeqCst);
        // A handle refused at submit completes at once, flagged...
        queue(phys, sqe(OP_NOTIFY_WAIT, BAD_CAP, 0, 6, 0, 0));
        assert_eq!(io_ring_submit(id), 1);
        assert_eq!(done((*ring).cq_entries[3]), (E_STALE, CQE_F_REFUSED));
        // ...and one revoked while its wait is parked ends that wait.
        queue(phys, tagged(sqe(OP_NOTIFY_WAIT, 0x21, 0, 6, 0, 0), 0x9B));
        assert_eq!(io_ring_submit(id), 0);
        REVOKED.store(true, AOrd::SeqCst);
        assert_eq!(io_ring_submit(id), 1, "a revoked wait stayed parked");
        assert_eq!(done((*ring).cq_entries[4]), (E_STALE, CQE_F_REFUSED));
        assert_eq!((*ring).cq_entries[4].user_data, 0x9B);
    }
}

/// A timer is checked against `SYS_SLEEP_UNTIL`'s row before it parks.
#[test]
fn a_timer_asks_seccomp_for_sleep_until() {
    let (_g, id, phys) = setup_unpriv();
    SECCOMP_DENIES.store(azos_abi::syscall_nr::SYS_SLEEP_UNTIL, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `submit_one_cqe`).
    let c = unsafe { submit_one_cqe(id, phys, sqe(OP_TIMER, 1000, 0, 0, 0, 0)) };
    assert_eq!(done(c), (IO_ERR_SECCOMP, CQE_F_REFUSED));
    assert_eq!(__io_ring_parked_for_tests(id as usize), 0, "a denied timer parked");
}

/// A recreated ring at a slot starts with nothing parked.
#[test]
fn a_destroyed_rings_parked_entries_do_not_reach_the_next_ring() {
    let (_g, id, phys) = setup_unpriv();
    NOW_NS.store(0, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `queue`).
    unsafe { queue(phys, sqe(OP_TIMER, 10, 0, 0, 0, 0)); }
    assert_eq!(io_ring_submit(id), 0);
    assert_eq!(__io_ring_parked_for_tests(id as usize), 1);
    assert!(io_ring_destroy(id));
    let (id2, _phys2) = io_ring_create(OWNER as usize).unwrap();
    assert_eq!(id2, id, "the slot was reused");
    assert_eq!(__io_ring_parked_for_tests(id2 as usize), 0, "the old ring's timer survived");
}

#[test]
fn reused_ring_has_no_flush() {
    let (_g, id, phys) = setup_unpriv();
    // SAFETY: this test owns the live ring and is its only producer.
    unsafe { queue(phys, sqe(OP_FSYNC, 7, 0, 0, 0, 0)); }
    assert_eq!(io_ring_submit(id), 0);
    assert!(FLUSH_PARKED[id as usize].load(AOrd::SeqCst));
    assert_eq!(__io_ring_parked_for_tests(id as usize), 1);
    assert!(io_ring_destroy(id));
    let (new, _) = io_ring_create(OTHER as usize).unwrap();
    assert_eq!(new, id);
    CLAIM_GAP.set(Some(|| panic!("flusher claimed the replacement")));
    flush_now(false);
    CLAIM_GAP.set(None);
    assert!(!FLUSH_PARKED[id as usize].load(AOrd::SeqCst));
}

#[test]
fn flush_scan_respects_reuse() {
    let (_g, id, phys) = setup_unpriv();
    assert_eq!(id, 0);
    // SAFETY: this test is the only user of the live ring page.
    unsafe { queue(phys, sqe(OP_FSYNC, 7, 0, 0, 0, 0)); }
    assert_eq!(io_ring_submit(id), 0);
    assert!(FLUSH_PARKED[0].load(AOrd::SeqCst));
    PARKED_GAP.set(Some(replace_before_reap));
    flush_now(false);
    CLAIM_GAP.set(None);
}

#[test]
fn deferred_flush_respects_reuse() {
    let (_g, id, phys) = setup_unpriv();
    assert_eq!(id, 0);
    // SAFETY: this test is the only user of the live ring page.
    unsafe { queue(phys, sqe(OP_FSYNC, 7, 0, 0, 0, 0)); }
    assert_eq!(io_ring_submit(id), 0);
    assert!(claim_ring(id).is_some());
    flush_now(false);
    assert!(IO_RINGS.lock_irqsave()[0].reap_again);
    PARKED_GAP.set(Some(replace_before_reap));
    release_ring(id);
    CLAIM_GAP.set(None);
}

fn replace_before_reap() {
    assert!(io_ring_destroy(0));
    let (new, _) = io_ring_create(OTHER as usize).unwrap();
    assert_eq!(new, 0);
    CLAIM_GAP.set(Some(|| panic!("reap claimed the replacement")));
}

// ── SQ polling ─────────────────────────────────────────────────────────

const POLLER: u32 = 0x5A5A;
/// `(r, owner)` of every spawn asked for.
static SPAWNS: Mutex<Vec<(u32, u32)>> = Mutex::new(Vec::new());
/// Every poller TID a wake was sent to.
static WAKES: Mutex<Vec<u32>> = Mutex::new(Vec::new());
fn hook_spawn(r: u32, owner: u32) -> Option<u32> {
    SPAWNS.lock().unwrap_or_else(|e| e.into_inner()).push((r, owner));
    Some(POLLER)
}
fn hook_wake(t: u32) {
    WAKES.lock().unwrap_or_else(|e| e.into_inner()).push(t);
}
fn wakes() -> Vec<u32> {
    WAKES.lock().unwrap_or_else(|e| e.into_inner()).clone()
}
static TEST_SQPOLL: SqpollHooks = SqpollHooks { spawn: hook_spawn, wake: hook_wake };

/// An unprivileged ring with the poller hooks registered and nothing
/// permitted: `(guard, slot, page, packed reference)`.
fn setup_sqpoll() -> (std::sync::MutexGuard<'static, ()>, u32, usize, u32) {
    let (g, id, phys) = setup_unpriv();
    __io_ring_sqpoll_reset_for_tests();
    io_ring_register_sqpoll(&TEST_SQPOLL);
    SPAWNS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    WAKES.lock().unwrap_or_else(|e| e.into_inner()).clear();
    let r = io_ring_ref(id).expect("live");
    (g, id, phys, r)
}

fn sq_flags(phys: usize) -> u32 {
    // SAFETY: `ring` is this test's live ring page; this is an atomic access.
    unsafe { (*(phys as *mut IoRing)).sq_flags.load(Ordering::SeqCst) }
}

/// **A poller starts only for an owner the topology permits**, in-band:
/// refused `Refused` without a permit (no task spawned, the entries behind
/// it still run inline), and with one the START completes 0, the page
/// says `SQ_F_SQPOLL`, and the entries queued behind it are left for the
/// poller.
///
/// **Canaries.** Drop the `idle_ms == 0` refusal: the first START spawns.
/// Drop `stop = res.is_ok()`: the NOP behind the START runs inline.
#[test]
fn a_poller_starts_only_when_the_topology_permits_it() {
    if !azos_limits::IORING_SQPOLL { return; }
    let (_g, id, phys, r) = setup_sqpoll();
    let ring = phys as *mut IoRing;
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        queue(phys, sqe(OP_SQPOLL_START, 0, 0, 0, 0, 0));
        queue(phys, sqe(OP_NOP, 0, 0, 0, 0, 0));
        assert_eq!(io_ring_submit_ref(OWNER, r), Ok(2));
        assert_eq!(done((*ring).cq_entries[0]), (IO_ERR_SQPOLL_DENIED, CQE_F_REFUSED));
        assert!(SPAWNS.lock().unwrap().is_empty(), "a poller was spawned without a permit");
        assert_eq!(sq_flags(phys), 0);

        assert!(io_ring_permit_sqpoll(OWNER, 20));
        queue(phys, sqe(OP_SQPOLL_START, 0, 0, 0, 0, 0));
        queue(phys, sqe(OP_NOP, 0, 0, 0, 0, 0));
        assert_eq!(io_ring_submit_ref(OWNER, r), Ok(1), "the NOP behind START ran inline");
        assert_eq!(done((*ring).cq_entries[2]), (0, 0));
        assert_eq!(*SPAWNS.lock().unwrap(), vec![(r, OWNER)]);
        assert_eq!(sq_flags(phys) & SQ_F_SQPOLL, SQ_F_SQPOLL);
        assert_eq!(__io_ring_poller_for_tests(id), (POLLER, 20));
        assert_eq!((*ring).sq_head.load(Ordering::Acquire), 3, "the NOP was consumed inline");
    }
}

/// **Once a poller runs the ring, a submit is only its wake-up**: it
/// claims nothing, runs nothing, answers 0 and wakes the poller; a task
/// that is not the owner is refused. The poller's own pass runs the entry.
#[test]
fn a_submit_on_a_polled_ring_only_wakes_the_poller() {
    if !azos_limits::IORING_SQPOLL { return; }
    let (_g, _id, phys, r) = setup_sqpoll();
    assert!(io_ring_permit_sqpoll(OWNER, 20));
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        queue(phys, sqe(OP_SQPOLL_START, 0, 0, 0, 0, 0));
        assert_eq!(io_ring_submit_ref(OWNER, r), Ok(1));
        queue(phys, sqe(OP_NOP, 0, 0, 0, 0, 0));
        assert_eq!(io_ring_submit_ref(OWNER, r), Ok(0), "a polled ring's submit ran an entry");
        assert_eq!(wakes(), vec![POLLER]);
        assert_eq!(
            io_ring_submit_ref(OTHER, r),
            Err(IoRingCapError::Cap(crate::cap::CapError::MissingPerms))
        );
        assert_eq!(io_ring_sqpoll_pass(r), SqpollPass::Done { owner: OWNER, ran: 1, idle_ms: 20, next_deadline_ns: u64::MAX, words: false });
        assert_eq!(done((*(phys as *mut IoRing)).cq_entries[1]), (0, 0));
    }
}

/// **The poller's pass authorizes each entry as a submit does, and a
/// refusal is recorded for the OWNER.** The pass runs with a different
/// current task (the poller); the capability is the owner's.
///
/// **Canary.** Key `ring_dev_ok` on `current_task_tid()`: the block read the
/// owner holds is refused; hand `idl_call` the current task: the call is
/// the poller's.
#[test]
fn a_poller_pass_authorizes_on_the_owner_and_records_its_refusals() {
    if !azos_limits::IORING_SQPOLL { return; }
    let (_g, _id, phys, r) = setup_sqpoll();
    assert!(io_ring_permit_sqpoll(OWNER, 20));
    grant_dev(OWNER, azos_devif::key::BLOCK, 1, CapPerms::READ);
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        queue(phys, sqe(OP_SQPOLL_START, 0, 0, 0, 0, 0));
        assert_eq!(io_ring_submit_ref(OWNER, r), Ok(1));
        azos_sched::shim_set_current(POLLER, 0);
        queue(phys, sqe(OP_CALL, 9, 0, 1, 0, 0));
        queue(phys, sqe(OP_BLOCK_WRITE, 1, 0, 512, 0, 0));
        let p = io_ring_sqpoll_pass(r);
        assert!(matches!(p, SqpollPass::Done { ran: 2, .. }), "{p:?}");
        let ring = phys as *mut IoRing;
        assert_eq!(done((*ring).cq_entries[1]), (7, 0), "the owner's call");
        assert_eq!(calls_seen(), vec![(OWNER, 9, vec![0])], "the call was not made as the owner's");
        assert_eq!(done((*ring).cq_entries[2]), (IO_ERR_PERM, CQE_F_REFUSED), "no WRITE grant");
        assert_eq!(denials(), vec![(OWNER, ty::ENDPOINT)], "recorded for someone else");
    }
}

/// **The park handshake.** An empty SQ parks with `SQ_F_NEED_WAKEUP` set,
/// the next pass clears it, and an entry already published keeps the
/// poller from parking.
///
/// **Canary.** Skip the `sq_tail` re-read: the pending case parks.
#[test]
fn a_poller_parks_only_on_an_empty_queue_and_its_pass_clears_the_flag() {
    if !azos_limits::IORING_SQPOLL { return; }
    let (_g, _id, phys, r) = setup_sqpoll();
    assert!(io_ring_permit_sqpoll(OWNER, 20));
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        queue(phys, sqe(OP_SQPOLL_START, 0, 0, 0, 0, 0));
        assert_eq!(io_ring_submit_ref(OWNER, r), Ok(1));
    }
    assert_eq!(io_ring_sqpoll_prepare_park(r), SqpollPark::Parked);
    assert_eq!(sq_flags(phys), SQ_F_SQPOLL | SQ_F_NEED_WAKEUP);
    assert!(matches!(io_ring_sqpoll_pass(r), SqpollPass::Done { ran: 0, .. }));
    assert_eq!(sq_flags(phys), SQ_F_SQPOLL, "the pass left NEED_WAKEUP set");
    // SAFETY: `phys` is this test's live ring page, no other user (see `queue`).
    unsafe { queue(phys, sqe(OP_NOP, 0, 0, 0, 0, 0)); }
    assert_eq!(io_ring_sqpoll_prepare_park(r), SqpollPark::NotIdle);
    assert_eq!(sq_flags(phys), SQ_F_SQPOLL, "NEED_WAKEUP left set on a busy ring");
    // A parked timer is reported for the poller's sleep.
    NOW_NS.store(0, AOrd::SeqCst);
    // SAFETY: `phys` is this test's live ring page, no other user (see `queue`).
    unsafe { queue(phys, sqe(OP_TIMER, 500, 0, 0, 0, 0)); }
    let p = io_ring_sqpoll_pass(r);
    assert!(matches!(p, SqpollPass::Done { ran: 1, next_deadline_ns: 500, .. }), "{p:?}");
}

/// **A destroyed ring wakes its poller, whose next pass finds it gone**;
/// the owner's exit does the same and withdraws its permit.
///
/// **Canary.** Drop `sqpoll_wake(poller)` from `io_ring_destroy_ref`: no
/// wake is recorded and a parked poller would sleep forever.
#[test]
fn destroy_and_exit_wake_the_poller_and_the_ring_reads_gone() {
    if !azos_limits::IORING_SQPOLL { return; }
    let (_g, id, phys, r) = setup_sqpoll();
    assert!(io_ring_permit_sqpoll(OWNER, 20));
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        queue(phys, sqe(OP_SQPOLL_START, 0, 0, 0, 0, 0));
        assert_eq!(io_ring_submit_ref(OWNER, r), Ok(1));
    }
    assert_eq!(io_ring_destroy_ref(r), Ok(()));
    assert_eq!(wakes(), vec![POLLER]);
    assert_eq!(io_ring_sqpoll_pass(r), SqpollPass::Gone);
    assert_eq!(io_ring_sqpoll_prepare_park(r), SqpollPark::Gone);

    let (id2, phys2) = io_ring_create(OWNER as usize).unwrap();
    assert_eq!(id2, id);
    let r2 = io_ring_ref(id2).unwrap();
    // SAFETY: `phys` and `ring` are this test's live ring page; every access is by the test thread,
    // between passes, and each helper called here states the same contract.
    unsafe {
        queue(phys2, sqe(OP_SQPOLL_START, 0, 0, 0, 0, 0));
        assert_eq!(io_ring_submit_ref(OWNER, r2), Ok(1));
    }
    io_ring_release_all(OWNER);
    assert_eq!(wakes(), vec![POLLER, POLLER]);
    assert_eq!(io_ring_sqpoll_pass(r2), SqpollPass::Gone);
    assert_eq!(sqpoll_permit(OWNER), 0, "the exit left the permit behind");
}

// ── A ring bound to an event port ─────────────────

/// A pass that writes a completion signals the port the ring is linked
/// to (one event, type 2); a pass that writes none does not; a completion
/// unread at link time is reported (`ready`); a pass whose port is gone
/// clears the link.
///
/// **Canaries.** Signal on every release (`completed` ignored in
/// `release_ring_with`): the empty submit leaves an event. Skip
/// `io_ring_clear_link`: the last link is still set and `P2` is `Busy`.
#[test]
fn a_pass_with_completions_signals_the_bound_port() {
    use crate::port::{self, PortCapError, PortSourceKind, PORT_EVENT_RING};
    use crate::port_link::{LinkSet, PortLink};
    let (_g, id, phys) = setup_unpriv();
    port::__port_reset_for_tests();
    let r = io_ring_ref(id).expect("live");
    let p = port::port_create_ref(OWNER as usize).expect("port");
    let kind = PortSourceKind::Ring(r);
    let (link, _) = port::port_bind_object(p, kind, 0x99, 0xB0).expect("bind");
    assert_eq!(io_ring_set_link(r, link, PortLink::NONE), Ok(LinkSet::Stored { ready: false }));

    assert_eq!(io_ring_submit(id), 0, "an empty SQ");
    assert_eq!(port::port_poll_ref(p), Err(PortCapError::Empty), "no completion, no event");
    // SAFETY: `phys` is this test's live ring page, no other user (see `queue`).
    unsafe { queue(phys, sqe(OP_NOP, 0, 0, 0, 0, 0)); }
    assert_eq!(io_ring_submit(id), 1);
    let e = port::port_poll_ref(p).expect("an event");
    assert_eq!((e.key, e.source_type, e.source_id), (0xB0, PORT_EVENT_RING, 0x99));

    // The completion is still unread: a new link reports it at once.
    assert_eq!(io_ring_set_link(r, link, PortLink::NONE), Ok(LinkSet::Stored { ready: true }));

    assert_eq!(port::port_destroy_ref(p), Ok(()));
    // SAFETY: `phys` is this test's live ring page, no other user (see `queue`).
    unsafe { queue(phys, sqe(OP_NOP, 0, 0, 0, 0, 0)); }
    assert_eq!(io_ring_submit(id), 1);
    let p2 = PortLink { port: 0x4242, epoch: 0, slot: 0 };
    assert_eq!(io_ring_set_link(r, p2, PortLink::NONE), Ok(LinkSet::Stored { ready: true }), "the dead link was cleared");
}

#[path = "tests/queued.rs"]
mod queued;

#[path = "tests/port_lend.rs"]
mod port_lend;

#[path = "tests/sq_head.rs"]
mod sq_head_tests;

#[path = "tests/window.rs"]
mod window_tests;

#[path = "tests/urgency.rs"]
mod urgency_tests;

#[path = "tests/sized.rs"]
mod sized_tests;

#[path = "tests/options.rs"]
mod options_tests;

#[path = "tests/restrict.rs"]
mod restrict_tests;

#[path = "tests/child_wait.rs"]
mod child_wait_tests;

#[path = "tests/debt.rs"]
mod debt_tests;

/// **A refused grant's rollback destroys the ring it created and no other.** The creator's
/// reference is `(slot 0, last generation)`. Before the grant resolves, that ring goes, the slot
/// wraps, and another task draws the same packed reference under the next epoch: the rollback
/// must leave that ring alone.
///
/// **Canary** `create-rollback-epochless-canary`: the rollback compares the generation alone and
/// destroys the other task's ring.
#[test]
fn grant_rollback_spares_wrapped_ring() {
    let _g = setup_gen();
    __io_ring_set_next_gen_for_tests(0, LAYOUT.gen_max());
    let mut theirs = 0;
    let made = create_granted(OWNER, &RING_GEOMETRY, |r| {
        assert_eq!((LAYOUT.idx(r), LAYOUT.gen(r)), (0, LAYOUT.gen_max()), "precondition: the last generation of slot 0");
        assert_eq!(io_ring_destroy_ref(r), Ok(()));
        let (wrapped, _) = io_ring_create_ref(OTHER as usize).expect("the slot wraps and is reused");
        assert_eq!(LAYOUT.gen(wrapped), 1);
        assert_eq!(io_ring_destroy_ref(wrapped), Ok(()));
        __io_ring_set_next_gen_for_tests(0, LAYOUT.gen_max());
        theirs = io_ring_create_ref(OTHER as usize).expect("create").0;
        assert_eq!(theirs, r, "precondition: the same packed reference again");
        None
    });
    assert!(made.is_err());
    assert_eq!(io_ring_owner(0), Some(OTHER as usize), "the other task's ring survived the rollback");
    assert_eq!(io_ring_ref(0), Some(theirs));
}

/// The rollback of the create syscall's later steps takes the ring it created, not a reused one.
///
/// **Canary** `create-rollback-epochless-canary`.
#[test]
fn create_rollback_spares_wrapped_ring() {
    fn unmap(_va: usize, _phys: usize, _pages: usize) {}
    let _g = setup_gen();
    __io_ring_set_next_gen_for_tests(0, LAYOUT.gen_max());
    let (cap, r, _, epoch) = io_ring_create_cap_ref(OWNER, &RING_GEOMETRY).expect("create");
    assert_eq!(destroy(OWNER, cap), Ok(()));
    let (wrapped, _) = io_ring_create_ref(OTHER as usize).expect("the slot wraps and is reused");
    assert_eq!(io_ring_destroy_ref(wrapped), Ok(()));
    __io_ring_set_next_gen_for_tests(0, LAYOUT.gen_max());
    let theirs = io_ring_create_ref(OTHER as usize).expect("create").0;
    assert_eq!(theirs, r, "precondition: the same packed reference again");
    assert_eq!(io_ring_destroy_mapped_created(r, epoch, OWNER, unmap), Err(STALE));
    assert_eq!(io_ring_ref(0), Some(theirs), "the other task's ring survived");
    assert_eq!(io_ring_destroy_mapped_created(theirs, epoch.wrapping_add(1), OTHER, unmap), Ok(()), "its own epoch destroys it");
}

/// **A create is undone under a pass that holds the ring.** The worker, woken for the slot's last ring, holds the new one while
/// its create fails: the page leaves the creator's space at once and is freed as that pass ends.
/// Mutant `ring-undo-refused-busy`: the undo is refused, and the ring stays until its owner exits.
#[test]
fn held_ring_is_undone() {
    static UNMAPPED: AtomicUsize = AtomicUsize::new(0);
    fn unmap(va: usize, _phys: usize, _pages: usize) {
        UNMAPPED.store(va, AOrd::SeqCst);
    }
    const VA: usize = 0x4000_0000;
    let _g = setup_gen();
    let (r, phys, epoch) = io_ring_create_unnamed(OWNER, &RING_GEOMETRY).expect("create");
    let i = LAYOUT.idx(r);
    assert_eq!(io_ring_record_user_va(r, OWNER, VA), Ok(()));
    assert!(claim_ring(i).is_some(), "the worker holds it");
    assert_eq!(io_ring_destroy_mapped_created(r, epoch, OWNER, unmap), Ok(()));
    assert_eq!(UNMAPPED.load(AOrd::SeqCst), VA, "the page left the address space");
    assert_eq!(azos_mm::shim_free_count(phys as usize), 0, "freed under the pass");
    release_ring(i);
    assert_eq!(azos_mm::shim_free_count(phys as usize), 1, "the ring stayed after the pass");
    assert_eq!(io_ring_ref(i), None);
}

/// The rollback still frees the ring when nothing intervened.
#[test]
fn refused_grant_destroys_its_ring() {
    let _g = setup_gen();
    let mut made_ref = 0;
    let made = create_granted(OWNER, &RING_GEOMETRY, |r| {
        made_ref = r;
        None
    });
    assert!(made.is_err());
    assert_eq!(io_ring_ref(LAYOUT.idx(made_ref)), None, "the ring went with the refused grant");
}
