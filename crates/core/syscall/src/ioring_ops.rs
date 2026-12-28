// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The owner's profile and pledge decide, never the poller's. A window is a bounded slice of the ring buffer. No ring-table lock is held.

use azos_abi::cap::ty;
use azos_abi::error::Status;
use azos_decision::{record, Rule, Verdict};
use azos_ipc::io_ring::{BlockStart, IoRingOps, OpResult, PinnedBuf, SharedWindow, CALL_WORDS, IO_ERR_INVALID_PARAM};
use azos_net::socket::{
    socket_connect_abort, socket_connect_poll, socket_connect_start, socket_datagram_max, socket_is_datagram, socket_recv_labeled, socket_live,
    socket_send, socket_stream_ended, Use, WireAddr, CONNECT_PENDING,
};
use azos_net::{ip::ETH_MTU, net_poll, poller_running};
use crate::handlers::{REFUSED, SOCKET_REFUSED};

/// The most bytes one call moves between a ring window and the kernel: ring 3 can write the window
/// meanwhile, so the consumer sees a kernel copy, never the window. A stream or a file takes the
/// rest in the next call. At least a full Ethernet frame, so a datagram is never cut.
const BOUNCE: usize = azos_abi::syscall_nr::IO_MAX_BYTES;
const _: () = assert!(BOUNCE >= ETH_MTU + 14);

fn bounce(owner_tid: u32) -> Result<crate::io_bounce::IoBounce, i32> {
    crate::io_bounce::IoBounce::for_ring(owner_tid).map_err(errno)
}

pub static KERNEL_IORING_OPS: IoRingOps = KERNEL_IORING_OPS_TABLE;

/// A constant so a ktest can replace entries with struct-update syntax.
pub const KERNEL_IORING_OPS_TABLE: IoRingOps = IoRingOps {
    syscall_allowed,
    iface_allowed,
    op_allowed,
    pledge_allowed,
    write_contained,
    net_send,
    net_recv,
    note_denial,
    file_io,
    block_io: crate::block_host::block_io,
    block_start,
    block_gate,
    block_poll,
    block_orphan,
    block_service,
    deadline_reached,
    clock_now,
    notify_word,
    file_fsync,
    fsync_done,
    may_block,
    file_inline,
    handoff_kick: if azos_limits::IORING_WORKER { Some(handoff_kick) } else { None },
    buf_pin,
    buf_unpin,
    buf_usable,
    idl_call,
    net_accept,
    net_connect,
    net_connect_poll,
    child_note,
};

azos_common::ro_hook! {
    /// 0 until the kernel creates the worker.
    static WORKER_WAKE: fn();
}
/// Runtime canary `ioring-rt-inline`: an RT submitter's file entries run inline again, so the RT block-I/O check fires.
pub static RT_INLINE_CANARY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);


pub fn set_worker_wake(f: fn()) {
    WORKER_WAKE.set(f);
}

/// Base priority, not a donation. A real-time task may not wait.
fn may_block() -> bool {
    azos_sched::scheduler::current_task_base_priority() >= azos_sched::RT_PRIORITY_THRESHOLD
        || RT_INLINE_CANARY.load(core::sync::atomic::Ordering::Relaxed)
}

/// Not under `IORING_ASYNC`. The runtime canary `ioring-rt-inline` puts the inline run back.
fn file_inline() -> bool {
    !azos_limits::IORING_ASYNC || RT_INLINE_CANARY.load(core::sync::atomic::Ordering::Relaxed)
}

/// Before the worker exists, the hand-off waits for the first pass.
fn handoff_kick() {
    if let Some(f) = WORKER_WAKE.get() {
        f();
    }
}

#[inline]
const fn errno(e: Status) -> i32 {
    e.to_syscall_ret() as i32
}

/// Does the running task belong to the process `owner_tid` names, so its own slot answers for the owner?
fn runs_as(owner_tid: u32) -> bool {
    azos_sched::current_proc_tid() == owner_tid
}

/// The owner's Domain key, `NONE` for one that is gone: every task that is there has a Domain.
fn owner_domain(owner_tid: u32) -> u32 {
    azos_sched::domain_of_tid(owner_tid)
}

/// Always the owner's profile. The poller reads the owner's slot. A dead owner refuses every entry.
fn syscall_allowed(owner_tid: u32, nr: u64) -> bool {
    use azos_sched::filter::FilterVerdict;
    let verdict = if runs_as(owner_tid) {
        azos_sched::scheduler::current_syscall_verdict(nr)
    } else {
        match azos_sched::scheduler::task_syscall_verdict(owner_tid, nr) {
            Some(v) => v,
            None => return false,
        }
    };
    match verdict {
        FilterVerdict::Allow => true,
        // `Audit` is only answered for `nr <= u16::MAX`, so the narrowing is exact.
        FilterVerdict::Audit => {
            crate::handlers::record_seccomp_audit_for(owner_tid, nr as u16);
            true
        }
        // The filter, never the Linux tag. Refused if a later change routes it here.
        FilterVerdict::Deny | FilterVerdict::Personality => false,
    }
}


fn iface_allowed(owner_tid: u32, key: u16) -> bool {
    use azos_sched::filter::FilterVerdict;
    let verdict = if runs_as(owner_tid) {
        azos_sched::scheduler::current_iface_verdict(key)
    } else {
        match azos_sched::scheduler::task_iface_verdict(owner_tid, key) {
            Some(v) => v,
            None => return false,
        }
    };
    match verdict {
        FilterVerdict::Allow => true,
        FilterVerdict::Audit => {
            crate::handlers::record_seccomp_audit_for(owner_tid, azos_abi::syscall_nr::SYS_IPC_CALL as u16);
            true
        }
        FilterVerdict::Deny | FilterVerdict::Personality => false,
    }
}


/// The admission of an entry that stands for op `op`. An entry on a socket is admitted when the profile lists the op of either form
/// a socket is held in; [`ring_socket_as`] asks for the one its handle is.
fn op_allowed(owner_tid: u32, op: u16) -> bool {
    use azos_sched::filter::FilterVerdict::Allow;
    let object = crate::net_cap::object_op(op);
    object.is_some_and(|o| op_verdict(owner_tid, o) == Some(Allow)) || op_listed(owner_tid, op)
}

fn op_verdict(owner_tid: u32, op: u16) -> Option<azos_sched::filter::FilterVerdict> {
    use azos_abi::invoke::{op_class, op_kind};
    let (kind, class) = (op_kind(op), op_class(op));
    if runs_as(owner_tid) {
        return Some(azos_sched::scheduler::current_op_verdict(kind, class));
    }
    azos_sched::scheduler::task_op_verdict(owner_tid, kind, class)
}

/// Does the owner's profile list `op` itself?
fn op_listed(owner_tid: u32, op: u16) -> bool {
    use azos_sched::filter::FilterVerdict;
    match op_verdict(owner_tid, op) {
        Some(FilterVerdict::Allow) => true,
        Some(FilterVerdict::Audit) => {
            crate::handlers::record_seccomp_audit_for(owner_tid, azos_abi::syscall_nr::SYS_INVOKE as u16);
            true
        }
        Some(FilterVerdict::Deny | FilterVerdict::Personality) | None => false,
    }
}

/// The owner's Domain, never the poller's. An owner that ended since its profile was asked is held to no mask here, and the table every
/// entry then looks its capability up in answers nothing for it.
fn pledge_allowed(owner_tid: u32, nr: u64, bit: u8) -> bool {
    azos_sched::domain::admit(owner_domain(owner_tid), owner_tid, nr, bit)
}

fn write_contained() -> bool {
    azos_caps::cap::degraded_active()
}

/// Not a task-hosted endpoint, and not a driver that may sleep. Neither goes to the worker: a nap there holds every ring's file entries.
/// An expired deadline does not refuse the entry. A stop must land. The effect gate holds the effect to what is left.
/// The deadline is the owner's, as `SYS_IPC_CALL` gives it. `label` is the entry's: a drive ordered while the owner served
/// an agent is the agent's, whoever runs it and whenever.
fn idl_call(owner_tid: u32, ep: u64, req: &[u64; CALL_WORDS], n: usize, deadline: u64, label: u32, rep: &mut [u64; CALL_WORDS]) -> Result<(), i32> {
    use azos_abi::ipc_msg::{MsgDesc, MSG_VERSION};
    use crate::ipc_deadline::Chain;
    let ep = crate::caps::open_handle(owner_tid, ep).map_err(|e| e as i32)?.to_word();
    let me = azos_sched::current_task_slot().filter(|&(_, tid)| tid == owner_tid).map(|(idx, _)| idx);
    let dest = match me {
        Some(idx) => crate::handlers::endpoint_dest_at(idx, owner_tid, ep as azos_abi::cap::HandleWord),
        None => owner_dest(owner_tid, ep),
    };
    let Some(dest) = dest else { return Err(errno(Status::CapPerms)) };
    let Some(key) = azos_ipc::endpoint::host_key(dest.owner) else { return Err(errno(Status::Unsupported)) };
    let who = match crate::khost::admit(key, owner_tid, ep as azos_abi::cap::HandleWord, req[0]) {
        Ok(who) => who,
        Err(azos_caps::cap::CapError::Stale | azos_caps::cap::CapError::Revoked) => return Err(errno(Status::CapStale)),
        Err(azos_caps::cap::CapError::Contained) => return Err(errno(Status::Contained)),
        Err(azos_caps::cap::CapError::Spent) => return Err(errno(Status::Quota)),
        Err(_) => return Err(errno(Status::CapPerms)),
    };
    if !crate::khost::ring_served(key, who.badge) {
        return Err(errno(Status::Unsupported));
    }
    if !iface_allowed(owner_tid, key) {
        return Err(errno(Status::Refused));
    }

    let asked = if azos_limits::IPC_DEADLINE_CHAIN { deadline } else { 0 };
    let now = azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ);
    if asked != 0 && crate::ipc_deadline::hosted_refuse() && asked <= now {
        return Err(errno(Status::Deadline));
    }
    let mut d = MsgDesc { version: MSG_VERSION, n_words: n as u8, deadline: asked, ..MsgDesc::default() };
    d.words[..n].copy_from_slice(&req[..n]);
    let slot = me.or_else(|| azos_sched::idx_for_tid(owner_tid)).unwrap_or(usize::MAX);
    d.deadline = match crate::ipc_deadline::held_chain_soft(now, asked, slot, owner_tid, dest.owner, true) {
        Ok(eff) => eff,
        Err(Chain::Expired) => return Err(errno(Status::Deadline)),
        Err(Chain::Over(r)) => {
            *rep = crate::ipc_deadline::refused_desc(&d, r).words;
            return Err(errno(Status::Admission));
        }
    };
    // From another task the owner may run elsewhere: its scope is not ours to swap, nor its declassify warrant ours to spend.
    let judged = if cfg!(feature = "ring-call-unlabelled-canary") { 0 } else { label };
    let _acting = me.is_none().then(|| azos_ipc::endpoint::label::acting(owner_tid, judged));
    let _scope = me.map(|_| {
        let through = azos_abi::cap::CapHandle::from_word(ep).unwrap_or(azos_abi::cap::CAP_NULL);
        let label = azos_ipc::endpoint::label::declassified(owner_tid, through, label);
        azos_ipc::endpoint::label::scope(owner_tid, label)
    });
    let mut out = MsgDesc::default();
    crate::khost::serve_admitted(key, &who, &d, &mut out);
    for (o, w) in rep.iter_mut().zip(out.words.iter()).take(out.n_words as usize) {
        *o = *w;
    }
    Ok(())
}

/// The poller's cache and denial bucket are not the owner's.
#[cold]
fn owner_dest(owner_tid: u32, ep: azos_abi::cap::HandleWord) -> Option<azos_ipc::endpoint::Dest> {
    match azos_ipc::endpoint::endpoint_resolve(owner_tid, ep as azos_abi::cap::HandleWord) {
        Ok(d) => Some(d),
        Err(e) => {
            if let azos_ipc::endpoint::EndpointCapError::Cap(e) = e {
                crate::handlers::note_typed_denial_for(owner_tid, ty::ENDPOINT, e);
            }
            None
        }
    }
}

/// Queued, never waited. `Ok(0)` is a closed window.
fn net_send(owner_tid: u32, cap_raw: u64, data: SharedWindow<'_>, label: &dyn Fn() -> u32) -> OpResult {
    use azos_abi::cap::CapPerms;
    let _call = azos_caps::cap_store::Call::begin();
    let fd = ring_socket(owner_tid, cap_raw, CapPerms::WRITE, azos_abi::invoke::NODE_SEND)?;
    // A stream takes up to its MSS and says how much; a datagram the link cannot carry is refused, as the call refuses it.
    if socket_is_datagram(fd) && data.len() > socket_datagram_max(fd) {
        return Ok(errno(Status::MessageTooLong));
    }
    let mut page = bounce(owner_tid)?;
    let src = page.zeroed(data.len().min(BOUNCE));
    data.copy_out(src);
    let label = label();
    let _acting = azos_ipc::endpoint::label::acting(owner_tid, label);
    socket_answer(owner_tid, fd, socket_send(ring_use(owner_tid, fd).carrying(label), src))
}

/// Straight into the window. It is kernel memory. `0` on a stream is also an empty datagram.
fn net_recv(owner_tid: u32, cap_raw: u64, buf: SharedWindow<'_>, arrived: &dyn Fn(u32)) -> OpResult {
    use azos_abi::cap::CapPerms;
    crate::rt_socket::rt_ring_socket_open(owner_tid)?;
    if buf.is_empty() {
        return Err(IO_ERR_INVALID_PARAM);
    }
    let fd = ring_socket(owner_tid, cap_raw, CapPerms::READ, azos_abi::invoke::NODE_RECV)?;
    // Only when no net-poll task runs, as the typed call does.
    if !poller_running() {
        net_poll();
    }
    let mut page = bounce(owner_tid)?;
    let dst = page.zeroed(buf.len().min(BOUNCE));
    let (n, label) = socket_recv_labeled(fd, dst);
    // Never a request of its own: a pass may take several before the owner looks at the first.
    arrived(label);
    if n == SOCKET_REFUSED && socket_stream_ended(fd) {
        return Ok(Status::Eof.to_syscall_ret() as i32);
    }
    if n > 0 {
        buf.copy_in(&dst[..(n as usize).min(dst.len())]);
    }
    socket_answer(owner_tid, fd, n)
}

/// The socket a capability in the owner's table names. Holding it is the whole authority, as in the typed calls.
fn ring_socket(owner_tid: u32, cap_raw: u64, need: azos_abi::cap::CapPerms, op: u16) -> Result<i32, i32> {
    ring_socket_as(owner_tid, cap_raw, need, op).map(|(fd, ..)| fd)
}

/// [`ring_socket`], the op the entry is on this handle, which the owner's profile must list, and what an accept holds its
/// peer to: no other entry on a network object names an address.
fn ring_socket_as(owner_tid: u32, cap_raw: u64, need: azos_abi::cap::CapPerms, op: u16) -> Result<(i32, u16, azos_caps::cap_store::net_scope::Under), i32> {
    use crate::net_cap;
    crate::rt_socket::rt_ring_socket_open(owner_tid)?;
    let handle = crate::caps::open_handle(owner_tid, cap_raw).map_err(|e| e as i32)?;
    let Some(op) = net_cap::ring_op(handle, op) else {
        return Err(cap_errno(azos_caps::cap::CapError::WrongKind));
    };
    azos_caps::cap_store::uses(owner_tid, handle);
    let kind = net_cap::type_of_op(op);
    if !op_listed(owner_tid, op) {
        return Err(azos_ipc::io_ring::IO_ERR_SECCOMP);
    }
    match azos_caps::cap_store::with_table(owner_tid, |t| net_cap::resolve_in(t, handle, need, op)) {
        Some(Ok((fd, under))) if socket_live(fd as i32) || cfg!(feature = "socket-closed-unnamed-canary") => Ok((fd as i32, op, under)),
        Some(Ok(_)) => Err(refused(owner_tid, kind, azos_caps::cap::CapError::Stale)),
        Some(Err(e)) => Err(refused(owner_tid, kind, e)),
        None => Err(errno(Status::Invalid)),
    }
}

/// The entry is the ring owner's use of the socket, whoever owns the socket and whichever task runs the pass.
fn ring_use(owner_tid: u32, fd: i32) -> Use {
    if cfg!(feature = "ring-caller-unasked-canary") {
        return fd.into();
    }
    crate::handlers::socket_use_by(fd, owner_tid)
}

/// `n`, or `CapStale` for a plain refusal from an operation whose socket closed while it ran.
fn socket_answer(owner_tid: u32, fd: i32, n: i32) -> OpResult {
    if n == SOCKET_REFUSED && !socket_live(fd) && !cfg!(feature = "socket-closed-unnamed-canary") {
        return refuse(owner_tid, ty::SOCKET, azos_caps::cap::CapError::Stale);
    }
    Ok(n)
}

/// Stamped the owner's. The poller's task owns nothing. `None` parks the entry.
fn net_accept(owner_tid: u32, cap_raw: u64) -> Option<Result<u64, i32>> {
    use azos_abi::cap::CapPerms;
    let (fd, op, under) = match ring_socket_as(owner_tid, cap_raw, CapPerms::READ, azos_abi::invoke::NODE_ACCEPT) {
        Ok(r) => r,
        Err(e) => return Some(Err(e)),
    };
    if write_contained() {
        return Some(Err(crate::handlers::E_CONTAINED as i32));
    }
    if !poller_running() {
        net_poll();
    }
    match crate::handlers::accept_into(fd, owner_tid, owner_tid, op, &under) {
        Ok((h, _)) => Some(Ok(crate::caps::seal_handle(owner_tid, h))),
        Err(e) if e == errno(Status::Again) as i64 => None,
        Err(REFUSED) => Some(Err(socket_answer(owner_tid, fd, SOCKET_REFUSED).unwrap_or_else(|e| e))),
        Err(e) => Some(Err(e as i32)),
    }
}

/// No wait. A deadline already past is `Deadline`, before anything leaves.
fn net_connect(owner_tid: u32, cap_raw: u64, req: &azos_abi::net::ConnectReq, label: u32) -> OpResult {
    use azos_abi::cap::CapPerms;
    let _call = azos_caps::cap_store::Call::begin();
    let fd = ring_socket(owner_tid, cap_raw, CapPerms::WRITE, azos_abi::invoke::NODE_CONNECT)?;
    if write_contained() {
        return Err(crate::handlers::E_CONTAINED as i32);
    }
    let d = req.deadline();
    if d != u64::MAX && deadline_reached(d) {
        return Err(errno(Status::Deadline));
    }
    let _acting = azos_ipc::endpoint::label::acting(owner_tid, label);
    socket_answer(owner_tid, fd, socket_connect_start(ring_use(owner_tid, fd), &WireAddr::from_native(&req.to)))
}

/// Resolved again. A revoke ends the entry. No deadline of its own means the SYN retries end it.
fn net_connect_poll(owner_tid: u32, cap_raw: u64, deadline_ns: u64, attempt: u32) -> Option<OpResult> {
    use azos_abi::cap::CapPerms;
    let _call = azos_caps::cap_store::Call::begin();
    let fd = match ring_socket(owner_tid, cap_raw, CapPerms::WRITE, azos_abi::invoke::NODE_CONNECT) {
        Ok(fd) => fd,
        Err(e) => return Some(Err(e)),
    };
    match socket_connect_poll(fd, attempt) {
        CONNECT_PENDING if deadline_ns != u64::MAX && deadline_reached(deadline_ns) => {
            socket_connect_abort(fd, attempt);
            Some(Ok(errno(Status::TimedOut)))
        }
        CONNECT_PENDING => None,
        r => Some(socket_answer(owner_tid, fd, r)),
    }
}


fn cap_errno(e: azos_caps::cap::CapError) -> i32 {
    use azos_caps::cap::CapError;
    errno(match e {
        CapError::Stale | CapError::Revoked => Status::CapStale,
        CapError::WrongKind => Status::CapKind,
        CapError::MissingPerms => Status::CapPerms,
        CapError::Contained => Status::Contained,
        CapError::Spent | CapError::OverQuota => Status::Quota,
        CapError::NoSpace => Status::TableFull,
        CapError::TooDeep => Status::TooDeep,
    })
}


fn refuse(owner_tid: u32, kind: azos_abi::cap::CapType, e: azos_caps::cap::CapError) -> OpResult {
    Err(refused(owner_tid, kind, e))
}

/// The errno of a refusal, recorded.
fn refused(owner_tid: u32, kind: azos_abi::cap::CapType, e: azos_caps::cap::CapError) -> i32 {
    crate::handlers::note_typed_denial_for(owner_tid, kind, e);
    cap_errno(e)
}

/// The reason a typed call gives a handle without the permission.
fn note_denial(owner_tid: u32, kind: azos_abi::cap::CapType) {
    crate::handlers::note_typed_denial_for(owner_tid, kind, azos_caps::cap::CapError::MissingPerms);
}


fn file_io(owner_tid: u32, cap_raw: u64, place: azos_abi::fs::Place, write: bool, buf: SharedWindow<'_>) -> OpResult {
    use azos_abi::cap::CapPerms;
    use azos_caps::cap::{targets::File, Cap};
    let (need, op) = if write {
        (CapPerms::WRITE, azos_abi::invoke::NODE_WRITE)
    } else {
        (CapPerms::READ, azos_abi::invoke::NODE_READ)
    };
    let Some(ops) = crate::file_ops::file_ops() else { return Err(errno(Status::Unsupported)) };
    // Before the handle is resolved: the look-up that finds the file is the owner's last, so one that sees the owner gone stops the write.
    let mut page = bounce(owner_tid)?;
    let cap: Cap<File> = Cap::from_raw(crate::caps::open_handle(owner_tid, cap_raw).map_err(|e| e as i32)?);
    let _call = azos_caps::cap_store::Call::begin();
    azos_caps::cap_store::uses(owner_tid, cap.raw());
    let fd = match azos_caps::cap_store::with_table(owner_tid, |t| t.get_op(cap, need, op)) {
        Some(Ok(fd)) if azos_caps::file_cap::is_tree_resource(fd) => {
            return refuse(owner_tid, ty::FILE, azos_caps::cap::CapError::WrongKind)
        }
        Some(Ok(fd)) => fd as i32,
        Some(Err(e)) => return refuse(owner_tid, ty::FILE, e),
        None => return Err(errno(Status::Invalid)),
    };
    let mut done = 0usize;
    let mut first = 0i64;
    loop {
        let step = (buf.len() - done).min(BOUNCE);
        let Some(win) = buf.part(done, step) else { break };
        let chunk = page.zeroed(step);
        let n = if write {
            win.copy_out(chunk);
            ops.write(fd, place.after(done), chunk)
        } else {
            let n = ops.read(fd, place.after(done), chunk);
            if n > 0 {
                win.copy_in(&chunk[..(n as usize).min(step)]);
            }
            n
        };
        if done == 0 {
            first = n;
        }
        if n <= 0 {
            break;
        }
        let took = (n as usize).min(step);
        done += took;
        if took < step || done == buf.len() {
            break;
        }
    }
    let n = if done > 0 { done as i64 } else { first };
    Ok(n.clamp(i32::MIN as i64, i32::MAX as i64) as i32)
}

/// Asked, not waited. The flusher completes the entry.
fn file_fsync(owner_tid: u32, cap_raw: u64) -> azos_ipc::io_ring::OpResult64 {
    use azos_abi::cap::CapPerms;
    use azos_caps::cap::{targets::File, Cap};
    let Some(ops) = crate::file_ops::file_ops() else { return Err(errno(Status::Unsupported)) };
    let cap: Cap<File> = Cap::from_raw(crate::caps::open_handle(owner_tid, cap_raw).map_err(|e| e as i32)?);
    let fd = match azos_caps::cap_store::with_table(owner_tid, |t| t.get_op(cap, CapPerms::NONE, azos_abi::invoke::NODE_FSYNC)) {
        Some(Ok(fd)) if azos_caps::file_cap::is_tree_resource(fd) => {
            return refuse(owner_tid, ty::FILE, azos_caps::cap::CapError::WrongKind).map(|_| 0)
        }
        Some(Ok(fd)) => fd as i32,
        Some(Err(e)) => return refuse(owner_tid, ty::FILE, e).map(|_| 0),
        None => return Err(errno(Status::Invalid)),
    };
    ops.fsync_request(fd).map_err(|e| e.clamp(i32::MIN as i64, -1) as i32)
}


fn fsync_done(ticket: u64) -> Option<i32> {
    match crate::file_ops::file_ops() {
        Some(ops) => ops.fsync_done(ticket).map(|r| r.clamp(i32::MIN as i64, 0) as i32),
        None => Some(errno(Status::Unsupported)),
    }
}

/// Rounded up to a tick, as `sys_sleep_until` does.
fn deadline_reached(deadline_ns: u64) -> bool {
    use azos_time::{now, TIMER_FREQ};
    now() >= azos_abi::time::ns_to_ticks_ceil(deadline_ns, TIMER_FREQ)
}

/// The offsets and the monotonic time they apply to, read in one place.
fn clock_now() -> (azos_abi::time::ClockOffsets, u64) {
    (azos_mm::vdso::clock_offsets(), azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ))
}

/// The word is loaded with the region table locked. Frames return to the PMM only under that lock.
fn notify_word(owner_tid: u32, shm_cap: u64, offset: u32) -> Result<u32, i32> {
    use azos_abi::cap::CapPerms;
    use azos_caps::cap::{targets::Shm, Cap};
    if offset % 4 != 0 {
        return Err(errno(Status::Invalid));
    }
    let cap: Cap<Shm> = Cap::from_raw(crate::caps::open_handle(owner_tid, shm_cap).map_err(|e| e as i32)?);
    let r = match azos_caps::cap_store::with_table(owner_tid, |t| {
        t.get_op(cap, CapPerms::READ, crate::invoke::class_op(ty::SHM, azos_abi::invoke::CLASS_WAIT))
    }) {
        Some(Ok(r)) => r,
        Some(Err(e)) => {
            crate::handlers::note_typed_denial_for(owner_tid, ty::SHM, e);
            return Err(cap_errno(e));
        }
        None => return Err(errno(Status::Invalid)),
    };
    match azos_ipc::memobj::memobj_with_word_ref(r, offset as usize, |w| {
        w.load(core::sync::atomic::Ordering::Acquire)
    }) {
        Ok(Some(v)) => Ok(v),
        Ok(None) => Err(errno(Status::Invalid)),
        Err(_) => Err(errno(Status::CapStale)),
    }
}

/// The notice goes to the process that owns the ring, as `DOMAIN_WAIT` gives it to the process that calls.
fn child_note(owner_tid: u32, domain: u64) -> Option<OpResult> {
    use azos_sched::WaitpidMiss;
    let key = match crate::domain_cap::resolve_end(owner_tid, domain, azos_abi::cap::CapPerms::READ, azos_abi::invoke::DOMAIN_WAIT) {
        Ok(k) => k,
        Err(e) => return Some(Err(e as i32)),
    };
    match azos_sched::take_exit_note_of_domain(owner_tid, key) {
        Ok((_, note)) => Some(Ok(note)),
        Err(WaitpidMiss::NotYet) => None,
        Err(WaitpidMiss::NotOurs) => Some(Err(errno(Status::NotChild))),
    }
}

/// A pin is a reference, not an object-table slot, so `MAX_MEMOBJS` is untouched. One contiguous run. A shared frame is `Busy`.
fn memobj_errno(owner_tid: u32, e: azos_ipc::memobj::MemObjError) -> i32 {
    use azos_ipc::memobj::MemObjError;
    match e {
        MemObjError::Cap(c) => shm_refusal(owner_tid, c),
        other => crate::ipc_handlers::errno_for_memobj_err(other) as i32,
    }
}


fn shm_refusal(owner_tid: u32, c: azos_caps::cap::CapError) -> i32 {
    crate::handlers::note_typed_denial_for(owner_tid, ty::SHM, c);
    cap_errno(c)
}

fn buf_pin(owner_tid: u32, shm_cap: u64, offset: u32, len: u32) -> Result<PinnedBuf, i32> {
    use azos_caps::cap::{targets::Shm, Cap, CapError};
    use azos_ipc::memobj::{self, MemKind, ATTR_NO_KERNEL_MAP, MEMOBJ_RUN_PAGES};
    let page = azos_arch::PAGE_SIZE;
    let Some(end) = (offset as usize).checked_add(len as usize).filter(|_| len != 0) else {
        return Err(IO_ERR_INVALID_PARAM);
    };
    let cap: Cap<Shm> = Cap::from_raw(crate::caps::open_handle(owner_tid, shm_cap).map_err(|e| e as i32)?);
    let grant = match azos_caps::cap_store::with_table(owner_tid, |t| {
        memobj::memobj_resolve_map(t, cap, azos_abi::invoke::MEMOBJ_ACQUIRE)
    }) {
        Some(Ok(g)) => g,
        Some(Err(e)) => return Err(memobj_errno(owner_tid, e)),
        None => return Err(errno(Status::Invalid)),
    };
    // The kernel writes the buffer. A READ capability maps read-only.
    if !grant.writable {
        return Err(shm_refusal(owner_tid, CapError::MissingPerms));
    }
    let d = grant.desc;
    if !matches!(d.kind, MemKind::Anon | MemKind::Contig) || d.attrs & ATTR_NO_KERNEL_MAP != 0 || end > d.page_count * page {
        return Err(IO_ERR_INVALID_PARAM);
    }
    match memobj::memobj_mapping_of_ref(owner_tid, grant.r) {
        Ok(Some(_)) => {}
        Ok(None) => return Err(IO_ERR_INVALID_PARAM),
        Err(e) => return Err(memobj_errno(owner_tid, e)),
    }
    let (first, last) = (offset as usize / page, (end - 1) / page);
    let mut frames = [0usize; MEMOBJ_RUN_PAGES];
    let frames = frames.get_mut(..last - first + 1).ok_or(IO_ERR_INVALID_PARAM)?;
    let holder = memobj::memobj_buffer_pin(owner_tid, grant.r, first, frames).map_err(|e| memobj_errno(owner_tid, e))?;
    // After the pin, so a share taken since the capability check is seen.
    let shared = !memobj::memobj_describe_ref(grant.r).is_ok_and(|d| d.cow_shared == 0);
    let contiguous = frames.iter().enumerate().all(|(k, &f)| f == frames[0] + k * page);
    if shared || !contiguous {
        memobj::memobj_buffer_unpin(grant.r, holder);
        return Err(if shared { errno(Status::Busy) } else { IO_ERR_INVALID_PARAM });
    }
    Ok(PinnedBuf { r: grant.r, holder, kva: frames[0] + offset as usize % page })
}

fn buf_unpin(r: u32, holder: u32) {
    azos_ipc::memobj::memobj_buffer_unpin(r, holder);
}

/// Released or moved, the frames are somebody else's. A use would leak them or overwrite them. The kernel writes into a buffer only while the owner's mapping was made with write authority: a mapping made again through a read capability is no sink.
///
/// Canary `buf-sink-rights-ignored-canary`: any mapping is a sink.
fn buf_usable(owner_tid: u32, r: u32, sink: bool) -> bool {
    use azos_ipc::memobj::{self, MemPerms, PurgeState};
    if !matches!(memobj::memobj_mapping_of_ref(owner_tid, r), Ok(Some(_))) {
        return false;
    }
    memobj::memobj_describe_ref(r).is_ok_and(|d| {
        d.purge != PurgeState::Purged && (!sink || d.perms == MemPerms::ReadWrite)
    }) && (!sink || cfg!(feature = "buf-sink-rights-ignored-canary") || memobj::memobj_mapping_may_write_ref(owner_tid, r))
}

// The table keeps the bounce buffer. The ring holds a token. Orphan free runs under the ring lock, where nothing may be freed.

use azos_drv_block::blkdev::{self, RawTicket, Unqueued};
use azos_drv_block::registry::Disk;
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicU32, Ordering};

/// The smaller of the request layer and every ring's park slots. Nothing with `IORING_ASYNC` off.
const PENDING_SLOTS: usize = if azos_limits::IORING_ASYNC {
    let layer = azos_limits::NR_CPUS * azos_limits::BLK_QUEUE_DEPTH as usize;
    let rings = azos_limits::MAX_IO_RINGS * (azos_limits::IORING_MAX_PARKED + 1);
    if layer < rings { layer } else { rings }
} else {
    0
};

const _: () = assert!(PENDING_SLOTS <= u16::MAX as usize);

#[derive(Clone, Copy, PartialEq, Eq)]
enum PState {
    Free,
    Queued,
    Waiting,
    Done,
}

struct Pending {
    state: PState,
    /// Free it when it is over. The ring that parked it is gone.
    orphan: bool,
    write: bool,
    disk: Disk,
    /// Never 0, so a token is never 0.
    gen: u16,
    seq: u32,
    lba: u64,
    count: u32,
    result: i32,
    ticket: Option<RawTicket>,
    kbuf: crate::block_host::BilledBounce,
}

impl Pending {
    const FREE: Pending = Pending {
        state: PState::Free,
        orphan: false,
        write: false,
        disk: Disk::Boot,
        gen: 0,
        seq: 0,
        lba: 0,
        count: 0,
        result: 0,
        ticket: None,
        kbuf: crate::block_host::BilledBounce::EMPTY,
    };
}

// A scan and a field store. Never across a wait. Interrupts off: `block_orphan` runs under the ring lock.
static PENDING: SpinLock<[Pending; PENDING_SLOTS]> = SpinLock::new([const { Pending::FREE }; PENDING_SLOTS]);
/// The worker's cost when nothing is in flight is one load.
static LIVE: AtomicU32 = AtomicU32::new(0);
static SEQ: AtomicU32 = AtomicU32::new(0);

const fn token_of(idx: usize, gen: u16) -> u32 {
    (gen as u32) << 16 | idx as u32
}

/// A shared SQ entry has no authenticated writer. A departing RT writer's identity survives until the queue drains.
fn block_gate(owner_tid: u32, write: bool, sector: u64, previous: &dyn Fn() -> Option<(u32, u32)>) -> Result<(), i32> {
    if cfg!(feature = "ioring-block-rt-allowed-canary") {
        return Ok(());
    }
    let deny = |tid: u32, prio: u32| {
        let op = if write { blkdev::RT_OP_WRITE } else { blkdev::RT_OP_READ };
        record(Rule::RtBlockIo, Verdict::Deny, tid, [prio as u64, op as u64, sector]);
    };
    let refuse = |tid| {
        if !azos_sched::thread_is_realtime(tid) {
            return false;
        }
        deny(tid, azos_sched::scheduler::task_base_priority(tid).unwrap_or(0));
        true
    };
    let me = crate::denial_record::running_tid();
    let live = (me != owner_tid && runs_as(owner_tid) && refuse(me))
        || azos_sched::group::any_member(owner_tid, refuse);
    if live {
        return Err(errno(Status::RtProxy));
    }
    if let Some((tid, priority)) = previous() {
        deny(tid, priority);
        return Err(errno(Status::RtProxy));
    }
    Ok(())
}

/// When the device must have started a run, absolute on the monotonic clock, or 0: the ceiling of the call
/// the ring's owner works under, which the kernel keeps. The deadline ring 3 wrote counts only with Kconfig
/// `IORING_BLOCK_OWN_DEADLINE`: an earlier one starts before other Domains' requests.
/// Canary `ring-block-deadline-dropped-canary`: neither reaches the request.
fn block_due(owner_tid: u32, asked: u64) -> u64 {
    if cfg!(feature = "ring-block-deadline-dropped-canary") {
        return 0;
    }
    let held = azos_sched::idx_for_tid(owner_tid).map_or(0, |idx| crate::ipc_deadline::held_ceiling(idx, owner_tid));
    let own = azos_limits::IORING_BLOCK_OWN_DEADLINE || cfg!(feature = "ioring-own-deadline-always-canary");
    if own { crate::ipc_deadline::sooner(asked, held) } else { held }
}

fn block_start(owner_tid: u32, badge: u32, write: bool, sector: u64, buf: SharedWindow<'_>, asked: u64) -> BlockStart {
    let len = buf.len();
    if PENDING_SLOTS == 0 {
        return BlockStart::Unqueueable;
    }
    let (disk, lba, count) = match crate::block_host::scope(badge, write, sector, len) {
        Ok(run) => run,
        Err(e) => return BlockStart::Refused(e),
    };
    let Some(max) = blkdev::raw_max_sectors(disk) else { return BlockStart::Unqueueable };
    if count > max {
        return BlockStart::Unqueueable;
    }
    if !write && disk == Disk::Boot && blkdev::read_would_wait(lba, count) {
        // A write of this range has not reached the device. That waits, so the submit does not do it.
        return BlockStart::Dirty;
    }
    let due = block_due(owner_tid, asked);
    if due != 0 && deadline_reached(due) {
        return BlockStart::Refused(errno(Status::Deadline));
    }
    // Before a buffer is charged and filled: the worker tries an entry that waits again and again.
    if LIVE.load(Ordering::Acquire) as usize >= PENDING_SLOTS || !blkdev::raw_has_room(disk) {
        return BlockStart::Full;
    }
    // The submit may be a real-time task's own pass, so the charge is atomic.
    let Some(mut kbuf) = crate::block_host::BilledBounce::new(owner_tid, len, true) else {
        return BlockStart::Refused(errno(Status::NoMemory));
    };
    if write {
        buf.copy_out(&mut kbuf);
    }
    // After the charge: an owner that is there now was there to be billed. The request of one that ended is nobody's, the kernel's least of all.
    let owner = owner_domain(owner_tid);
    if owner == azos_sched::domain::NONE {
        return BlockStart::Refused(errno(Status::Refused));
    }
    let queued = {
        let mut t = PENDING.lock_irqsave();
        match t.iter().position(|p| p.state == PState::Free) {
            None => Err((kbuf, Unqueued::Full)),
            Some(i) => {
                // SAFETY: the buffer is `count * 512` bytes and moves into the
                // slot below, where it stays until the request is collected;
                // moving a `Vec` does not move its heap block.
                match unsafe { blkdev::submit_raw(disk, owner, write, lba, count, kbuf.as_mut_ptr(), due) } {
                    Err(why) => Err((kbuf, why)),
                    Ok(ticket) => {
                        let p = &mut t[i];
                        p.gen = p.gen.wrapping_add(1).max(1);
                        *p = Pending {
                            state: PState::Queued,
                            orphan: false,
                            write,
                            disk,
                            gen: p.gen,
                            seq: SEQ.fetch_add(1, Ordering::Relaxed),
                            lba,
                            count,
                            result: 0,
                            ticket: Some(ticket),
                            kbuf,
                        };
                        LIVE.fetch_add(1, Ordering::AcqRel);
                        Ok(token_of(i, p.gen))
                    }
                }
            }
        }
    };
    match queued {
        Ok(token) => BlockStart::Queued(token),
        Err((_unused, Unqueued::Full)) => BlockStart::Full,
        Err((_unused, Unqueued::Never)) => BlockStart::Unqueueable,
    }
}


fn block_poll(token: u32, out: SharedWindow<'_>) -> Option<i32> {
    let (idx, gen) = ((token & 0xFFFF) as usize, (token >> 16) as u16);
    let (result, write, kbuf) = {
        let mut t = PENDING.lock_irqsave();
        let Some(p) = t.get_mut(idx).filter(|p| p.gen == gen && p.state != PState::Free) else {
            // Nothing will complete it. Fail rather than wait: no device failed.
            return Some(errno(Status::Invalid));
        };
        match p.state {
            PState::Done => {}
            _ => return None,
        }
        let r = (p.result, p.write, core::mem::take(&mut p.kbuf));
        p.state = PState::Free;
        p.ticket = None;
        LIVE.fetch_sub(1, Ordering::AcqRel);
        r
    };
    if result > 0 && !write {
        out.copy_in(&kbuf);
    }
    Some(result)
}


fn block_orphan(token: u32) {
    let (idx, gen) = ((token & 0xFFFF) as usize, (token >> 16) as u16);
    let mut t = PENDING.lock_irqsave();
    if let Some(p) = t.get_mut(idx).filter(|p| p.gen == gen && p.state != PState::Free) {
        p.orphan = true;
    }
}


fn block_service(held: bool) -> bool {
    if PENDING_SLOTS == 0 || LIVE.load(Ordering::Acquire) == 0 {
        // No ring's request to wait for: other submitters have the slots.
        return held && blkdev::sleep_for_room();
    }
    // One buffer per unlock. The lock is not held across the free.
    loop {
        let garbage = {
            let mut t = PENDING.lock_irqsave();
            t.iter_mut().find(|p| p.state == PState::Done && p.orphan).map(|p| {
                p.state = PState::Free;
                p.orphan = false;
                p.ticket = None;
                LIVE.fetch_sub(1, Ordering::AcqRel);
                core::mem::take(&mut p.kbuf)
            })
        };
        if garbage.is_none() {
            break;
        }
    }

    let next = {
        let mut t = PENDING.lock_irqsave();
        let mut oldest: Option<usize> = None;
        for (i, p) in t.iter().enumerate() {
            if p.state == PState::Queued
                && oldest.map_or(true, |o| (p.seq.wrapping_sub(t[o].seq) as i32) < 0)
            {
                oldest = Some(i);
            }
        }
        oldest.and_then(|i| {
            let p = &mut t[i];
            p.state = PState::Waiting;
            p.ticket.map(|ticket| (i, p.gen, ticket, p.write && p.disk == Disk::Boot, p.lba, p.count))
        })
    };
    let Some((idx, gen, ticket, cached, lba, count)) = next else {
        let more = PENDING.lock_irqsave().iter().any(|p| matches!(p.state, PState::Queued | PState::Waiting));
        return more || held && blkdev::sleep_for_room();
    };

    let r = blkdev::wait_raw(ticket);
    if cached {
        // Whatever the device answered. The cache may hold these sectors of the boot disk.
        blkdev::note_external_write(lba, count);
    }
    let (garbage, more) = {
        let mut t = PENDING.lock_irqsave();
        let p = &mut t[idx];
        let mut garbage = crate::block_host::BilledBounce::EMPTY;
        if p.gen == gen {
            if p.orphan {
                p.state = PState::Free;
                p.orphan = false;
                p.ticket = None;
                LIVE.fetch_sub(1, Ordering::AcqRel);
                garbage = core::mem::take(&mut p.kbuf);
            } else {
                p.result = match r {
                    Ok(()) => (count as usize * azos_devif::block::SECTOR_BYTES) as i32,
                    Err(e) => errno(crate::block_host::status_of(e)),
                };
                p.state = PState::Done;
            }
        }
        (garbage, t.iter().any(|p| matches!(p.state, PState::Queued | PState::Waiting)))
    };
    drop(garbage);
    more || held
}

#[cfg(test)]
mod size_tests {
    use super::*;

    /// An empty `Vec` points at its alignment, so the table is `.data`, not `.bss`.
    #[test]
    fn a_pending_slot_is_the_size_the_kconfig_help_quotes() {
        if usize::BITS == 64 {
            assert_eq!(core::mem::size_of::<Pending>(), 80, "update the Kconfig help");
        }
    }
}
