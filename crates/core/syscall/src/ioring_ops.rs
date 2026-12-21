// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The owner's profile and pledge decide, never the poller's. A window is a bounded slice of the ring buffer. No ring-table lock is held.

use azos_abi::cap::ty;
use azos_abi::error::Status;
use azos_decision::{record, Rule, Verdict};
use azos_ipc::io_ring::{BlockStart, IoRingOps, OpResult, PinnedBuf, CALL_WORDS, IO_ERR_INVALID_PARAM};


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

/// The owner's Domain key, `NONE` for a task in none (the poller is one).
fn owner_domain(owner_tid: u32) -> u32 {
    azos_sched::idx_for_tid(owner_tid).map_or(azos_sched::domain::NONE, azos_sched::task_domain)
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


fn op_allowed(owner_tid: u32, op: u16) -> bool {
    use azos_abi::invoke::{op_class, op_kind};
    use azos_sched::filter::FilterVerdict;
    let (kind, class) = (op_kind(op), op_class(op));
    let verdict = if runs_as(owner_tid) {
        azos_sched::scheduler::current_op_verdict(kind, class)
    } else {
        match azos_sched::scheduler::task_op_verdict(owner_tid, kind, class) {
            Some(v) => v,
            None => return false,
        }
    };
    match verdict {
        FilterVerdict::Allow => true,
        FilterVerdict::Audit => {
            crate::handlers::record_seccomp_audit_for(owner_tid, azos_abi::syscall_nr::SYS_INVOKE as u16);
            true
        }
        FilterVerdict::Deny | FilterVerdict::Personality => false,
    }
}

/// The owner's Domain, never the poller's. The poller is a kernel task and is in none.
fn pledge_allowed(owner_tid: u32, nr: u64, bit: u8) -> bool {
    azos_sched::domain::admit(owner_domain(owner_tid), owner_tid, nr, bit)
}

fn write_contained() -> bool {
    azos_caps::cap::degraded_active()
}

/// Not a task-hosted endpoint, and not a driver that may sleep. Neither goes to the worker: a nap there holds every ring's file entries.
/// An expired deadline does not refuse the entry. A stop must land. The effect gate holds the effect to what is left.
/// Deadline and label are the owner's, as `SYS_IPC_CALL` gives them; from the poller the deadline only.
fn idl_call(owner_tid: u32, ep: u32, req: &[u64; CALL_WORDS], n: usize, deadline: u64, rep: &mut [u64; CALL_WORDS]) -> Result<(), i32> {
    use azos_abi::ipc_msg::{MsgDesc, MSG_VERSION};
    use crate::ipc_deadline::Chain;
    let me = azos_sched::current_task_slot().filter(|&(_, tid)| tid == owner_tid).map(|(idx, _)| idx);
    let dest = match me {
        Some(idx) => crate::handlers::endpoint_dest_at(idx, owner_tid, ep),
        None => owner_dest(owner_tid, ep),
    };
    let Some(dest) = dest else { return Err(errno(Status::CapPerms)) };
    let Some(key) = azos_ipc::endpoint::host_key(dest.owner) else { return Err(errno(Status::Unsupported)) };
    let who = match crate::khost::admit(key, owner_tid, ep, req[0]) {
        Ok(who) => who,
        Err(azos_caps::cap::CapError::Stale | azos_caps::cap::CapError::Revoked) => return Err(errno(Status::CapStale)),
        Err(azos_caps::cap::CapError::Contained) => return Err(errno(Status::Again)),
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
    // From the poller the owner runs elsewhere: its scope slot is not ours to swap.
    let _scope = me.map(|_| {
        let label = match azos_ipc::endpoint::label::outgoing(owner_tid, 0) {
            0 => 0,
            l => azos_caps::cap_store::with_table(owner_tid, |t| {
                azos_ipc::endpoint::label::declassified(t, azos_abi::cap::CapHandle(ep), l)
            })
            .unwrap_or(l),
        };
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
fn owner_dest(owner_tid: u32, ep: u32) -> Option<azos_ipc::endpoint::Dest> {
    match azos_ipc::endpoint::endpoint_resolve(owner_tid, ep) {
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
fn net_send(owner_tid: u32, cap_raw: u32, data: *const u8, len: usize) -> OpResult {
    use azos_abi::cap::{CapHandle, CapPerms};
    use azos_caps::cap::{targets::Socket, Cap};
    crate::rt_socket::rt_ring_socket_open(owner_tid)?;
    let cap: Cap<Socket> = Cap::from_raw(CapHandle::from_raw(cap_raw));
    let fd = match azos_caps::cap_store::with_table(owner_tid, |t| t.get_op(cap, CapPerms::WRITE, azos_abi::invoke::NODE_SEND)) {
        Some(Ok(fd)) => fd as i32,
        Some(Err(e)) => return refuse(owner_tid, ty::SOCKET, e),
        None => return Err(errno(Status::Invalid)),
    };
    if azos_net::socket_owner(fd) != Some(owner_tid) {
        crate::handlers::note_typed_denial_for(owner_tid, ty::SOCKET, azos_caps::cap::CapError::MissingPerms);
        return Err(crate::handlers::E_PERM as i32);
    }
    // The stack bounds the send: a stream takes up to its MSS and says how much, a datagram the link cannot carry is refused.
    // SAFETY: `dispatch_sqe` bounded the window inside the ring's buffer.
    let src = unsafe { core::slice::from_raw_parts(data, len) };
    Ok(azos_net::socket::socket_send(fd, src))
}

/// Straight into the window. It is kernel memory. `0` on a stream is also an empty datagram.
fn net_recv(owner_tid: u32, cap_raw: u32, buf: *mut u8, len: usize) -> OpResult {
    use azos_abi::cap::{CapHandle, CapPerms};
    use azos_caps::cap::{targets::Socket, Cap};
    crate::rt_socket::rt_ring_socket_open(owner_tid)?;
    if len == 0 {
        return Err(IO_ERR_INVALID_PARAM);
    }
    let cap: Cap<Socket> = Cap::from_raw(CapHandle::from_raw(cap_raw));
    let fd = match azos_caps::cap_store::with_table(owner_tid, |t| t.get_op(cap, CapPerms::READ, azos_abi::invoke::NODE_RECV)) {
        Some(Ok(fd)) => fd as i32,
        Some(Err(e)) => return refuse(owner_tid, ty::SOCKET, e),
        None => return Err(errno(Status::Invalid)),
    };
    if azos_net::socket_owner(fd) != Some(owner_tid) {
        crate::handlers::note_typed_denial_for(owner_tid, ty::SOCKET, azos_caps::cap::CapError::MissingPerms);
        return Err(crate::handlers::E_PERM as i32);
    }
    // Only when no net-poll task runs, as the typed call does.
    if !azos_net::poller_running() {
        azos_net::net_poll();
    }
    // SAFETY: `dispatch_sqe` bounded `buf..buf + len` inside the ring's data
    // buffer or a registered buffer, both kernel memory its claim keeps alive.
    let dst = unsafe { core::slice::from_raw_parts_mut(buf, len.min(i32::MAX as usize)) };
    let n = azos_net::socket::socket_recv(fd, dst);
    if n == -1 && azos_net::socket::socket_stream_ended(fd) {
        return Ok(Status::Eof.to_syscall_ret() as i32);
    }
    Ok(n)
}


fn ring_socket(owner_tid: u32, cap_raw: u32, need: azos_abi::cap::CapPerms, op: u16) -> Result<i32, i32> {
    use azos_abi::cap::CapHandle;
    use azos_caps::cap::{targets::Socket, Cap};
    crate::rt_socket::rt_ring_socket_open(owner_tid)?;
    let cap: Cap<Socket> = Cap::from_raw(CapHandle::from_raw(cap_raw));
    let fd = match azos_caps::cap_store::with_table(owner_tid, |t| t.get_op(cap, need, op)) {
        Some(Ok(fd)) => fd as i32,
        Some(Err(e)) => return refuse(owner_tid, ty::SOCKET, e),
        None => return Err(errno(Status::Invalid)),
    };
    if azos_net::socket_owner(fd) != Some(owner_tid) {
        crate::handlers::note_typed_denial_for(owner_tid, ty::SOCKET, azos_caps::cap::CapError::MissingPerms);
        return Err(crate::handlers::E_PERM as i32);
    }
    Ok(fd)
}

/// Stamped the owner's. The poller's task owns nothing. `None` parks the entry.
fn net_accept(owner_tid: u32, cap_raw: u32) -> Option<OpResult> {
    use azos_abi::cap::CapPerms;
    let fd = match ring_socket(owner_tid, cap_raw, CapPerms::READ, azos_abi::invoke::NODE_ACCEPT) {
        Ok(fd) => fd,
        Err(e) => return Some(Err(e)),
    };
    if write_contained() {
        return Some(Err(crate::handlers::E_CONTAINED as i32));
    }
    if !azos_net::poller_running() {
        azos_net::net_poll();
    }
    match crate::handlers::accept_into(fd, owner_tid, owner_tid) {
        Ok(h) => Some(Ok(h as i32)),
        Err(e) if e == errno(Status::Again) as i64 => None,
        Err(e) => Some(Err(e as i32)),
    }
}

/// No wait. A deadline already past is `Deadline`, before anything leaves.
fn net_connect(owner_tid: u32, cap_raw: u32, req: &azos_abi::net::ConnectReq) -> OpResult {
    use azos_abi::cap::CapPerms;
    let fd = ring_socket(owner_tid, cap_raw, CapPerms::WRITE, azos_abi::invoke::NODE_CONNECT)?;
    if write_contained() {
        return Err(crate::handlers::E_CONTAINED as i32);
    }
    let d = req.deadline();
    if d != u64::MAX && deadline_reached(d) {
        return Err(errno(Status::Deadline));
    }
    Ok(azos_net::socket::socket_connect_start(fd, &azos_net::socket::WireAddr::from_native(&req.to)))
}

/// Resolved again. A revoke ends the entry. No deadline of its own means the SYN retries end it.
fn net_connect_poll(owner_tid: u32, cap_raw: u32, deadline_ns: u64, attempt: u32) -> Option<OpResult> {
    use azos_abi::cap::CapPerms;
    let fd = match ring_socket(owner_tid, cap_raw, CapPerms::WRITE, azos_abi::invoke::NODE_CONNECT) {
        Ok(fd) => fd,
        Err(e) => return Some(Err(e)),
    };
    match azos_net::socket::socket_connect_poll(fd, attempt) {
        azos_net::socket::CONNECT_PENDING if deadline_ns != u64::MAX && deadline_reached(deadline_ns) => {
            azos_net::socket::socket_connect_abort(fd, attempt);
            Some(Ok(errno(Status::TimedOut)))
        }
        azos_net::socket::CONNECT_PENDING => None,
        r => Some(Ok(r)),
    }
}


fn cap_errno(e: azos_caps::cap::CapError) -> i32 {
    use azos_caps::cap::CapError;
    errno(match e {
        CapError::Stale | CapError::Revoked => Status::CapStale,
        CapError::WrongKind => Status::CapKind,
        CapError::MissingPerms => Status::CapPerms,
        CapError::Contained => Status::Again,
        CapError::NoSpace => Status::TableFull,
    })
}


fn refuse(owner_tid: u32, kind: azos_abi::cap::CapType, e: azos_caps::cap::CapError) -> OpResult {
    crate::handlers::note_typed_denial_for(owner_tid, kind, e);
    Err(cap_errno(e))
}

/// The reason a typed call gives a handle without the permission.
fn note_denial(owner_tid: u32, kind: azos_abi::cap::CapType) {
    crate::handlers::note_typed_denial_for(owner_tid, kind, azos_caps::cap::CapError::MissingPerms);
}


fn file_io(owner_tid: u32, cap_raw: u32, write: bool, buf: *mut u8, len: usize) -> OpResult {
    use azos_abi::cap::{CapHandle, CapPerms};
    use azos_caps::cap::{targets::File, Cap};
    let (need, op) = if write {
        (CapPerms::WRITE, azos_abi::invoke::NODE_WRITE)
    } else {
        (CapPerms::READ, azos_abi::invoke::NODE_READ)
    };
    let Some(ops) = crate::file_ops::file_ops() else { return Err(errno(Status::Unsupported)) };
    let cap: Cap<File> = Cap::from_raw(CapHandle::from_raw(cap_raw));
    let fd = match azos_caps::cap_store::with_table(owner_tid, |t| t.get_op(cap, need, op)) {

        Some(Ok(fd)) if azos_caps::file_cap::is_tree_resource(fd) => {
            return refuse(owner_tid, ty::FILE, azos_caps::cap::CapError::WrongKind)
        }
        Some(Ok(fd)) => fd as i32,
        Some(Err(e)) => return refuse(owner_tid, ty::FILE, e),
        None => return Err(errno(Status::Invalid)),
    };
    // The owner's descriptor. `read`/`write` ask about the runner, and the poller admits every descriptor.
    let n = if write {
        // SAFETY: `dispatch_sqe` bounded `[buf, buf + len)` inside the ring's
        // data buffer, which the in-flight claim keeps allocated. Ring 3 maps
        // that page RW and may write it during the pass, so the slice is not
        // kept past the call: the filesystem copies each byte once, as payload.
        ops.write_as(owner_tid, fd, unsafe { core::slice::from_raw_parts(buf, len) })
    } else {
        // SAFETY: the same bound and claim as the write arm; the filesystem
        // fills the slice once and keeps no reference to it.
        ops.read_as(owner_tid, fd, unsafe { core::slice::from_raw_parts_mut(buf, len) })
    };
    Ok(n.clamp(i32::MIN as i64, i32::MAX as i64) as i32)
}

/// Asked, not waited. The flusher completes the entry.
fn file_fsync(owner_tid: u32, cap_raw: u32) -> azos_ipc::io_ring::OpResult64 {
    use azos_abi::cap::{CapHandle, CapPerms};
    use azos_caps::cap::{targets::File, Cap};
    let Some(ops) = crate::file_ops::file_ops() else { return Err(errno(Status::Unsupported)) };
    let cap: Cap<File> = Cap::from_raw(CapHandle::from_raw(cap_raw));
    let fd = match azos_caps::cap_store::with_table(owner_tid, |t| t.get_op(cap, CapPerms::NONE, azos_abi::invoke::NODE_FSYNC)) {
        Some(Ok(fd)) if azos_caps::file_cap::is_tree_resource(fd) => {
            return refuse(owner_tid, ty::FILE, azos_caps::cap::CapError::WrongKind).map(|_| 0)
        }
        Some(Ok(fd)) => fd as i32,
        Some(Err(e)) => return refuse(owner_tid, ty::FILE, e).map(|_| 0),
        None => return Err(errno(Status::Invalid)),
    };
    ops.fsync_request_as(owner_tid, fd).map_err(|e| e.clamp(i32::MIN as i64, -1) as i32)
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

/// The word is loaded with the region table locked. Frames return to the PMM only under that lock.
fn notify_word(owner_tid: u32, shm_cap: u32, offset: u32) -> Result<u32, i32> {
    use azos_abi::cap::{CapHandle, CapPerms};
    use azos_caps::cap::{targets::Shm, Cap};
    if offset % 4 != 0 {
        return Err(errno(Status::Invalid));
    }
    let cap: Cap<Shm> = Cap::from_raw(CapHandle::from_raw(shm_cap));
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

fn buf_pin(owner_tid: u32, shm_cap: u32, offset: u32, len: u32) -> Result<PinnedBuf, i32> {
    use azos_abi::cap::CapHandle;
    use azos_caps::cap::{targets::Shm, Cap, CapError};
    use azos_ipc::memobj::{self, MemKind, ATTR_NO_KERNEL_MAP, MAX_MEMOBJ_PAGES};
    let page = azos_arch::PAGE_SIZE;
    let Some(end) = (offset as usize).checked_add(len as usize).filter(|_| len != 0) else {
        return Err(IO_ERR_INVALID_PARAM);
    };
    let cap: Cap<Shm> = Cap::from_raw(CapHandle::from_raw(shm_cap));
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
    let mut frames = [0usize; MAX_MEMOBJ_PAGES];
    if let Err(e) = memobj::memobj_frames_pin(grant.r, &mut frames) {
        return Err(memobj_errno(owner_tid, e));
    }
    let (first, last) = (offset as usize / page, (end - 1) / page);
    // After the pin, so a share taken since the capability check is seen.
    let cow = azos_ipc::memobj::memobj_describe_ref(grant.r).map_or(u64::MAX, |d| d.cow_shared);
    let shared = (first..=last).any(|k| cow & (1u64 << k) != 0);
    let contiguous = (first..=last).all(|k| frames[k] == frames[first] + (k - first) * page);
    if shared || !contiguous {
        memobj::memobj_frames_unpin(grant.r);
        return Err(if shared { errno(Status::Busy) } else { IO_ERR_INVALID_PARAM });
    }
    Ok(PinnedBuf { r: grant.r, kva: frames[first] + offset as usize % page })
}

fn buf_unpin(r: u32) {
    azos_ipc::memobj::memobj_frames_unpin(r);
}

/// Released or moved, the frames are somebody else's. A use would leak them or overwrite them.
fn buf_usable(owner_tid: u32, r: u32, sink: bool) -> bool {
    use azos_ipc::memobj::{self, MemPerms, PurgeState};
    if !matches!(memobj::memobj_mapping_of_ref(owner_tid, r), Ok(Some(_))) {
        return false;
    }
    memobj::memobj_describe_ref(r).is_ok_and(|d| {
        d.purge != PurgeState::Purged && (!sink || d.perms == MemPerms::ReadWrite)
    })
}

// The table keeps the bounce buffer. The ring holds a token. Orphan free runs under the ring lock, where nothing may be freed.

use azos_drv_block::blkdev::{self, RawTicket};
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicU32, Ordering};

/// The smaller of the request layer and every ring's park slots. Nothing with `IORING_ASYNC` off.
const PENDING_SLOTS: usize = if azos_limits::IORING_ASYNC {
    let layer = azos_limits::NR_CPUS * azos_limits::BLK_QUEUE_DEPTH as usize;
    let rings = azos_limits::MAX_IO_RINGS * azos_limits::IORING_MAX_PARKED;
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

/// The kernel's Domain when the owner has none.
fn owner_key(owner_tid: u32) -> u32 {
    let key = owner_domain(owner_tid);
    if key == azos_sched::domain::NONE { azos_devif::block::OWNER_KERNEL } else { key }
}


/// A real-time owner, or a real-time thread running its process's entry, never reaches the block layer: the worker that would run the entry is fair. Refused with `RtProxy` and recorded as the block layer records a real-time task's own request.
fn block_gate(owner_tid: u32, write: bool, sector: u64) -> Result<(), i32> {
    let me = crate::denial_record::running_tid();
    let submitter = (runs_as(owner_tid) && me != owner_tid).then_some(me);
    for tid in [Some(owner_tid), submitter].into_iter().flatten() {
        if azos_sched::thread_is_realtime(tid) && !cfg!(feature = "ioring-block-rt-allowed-canary") {
            let prio = azos_sched::scheduler::task_base_priority(tid).unwrap_or(0);
            let op = if write { blkdev::RT_OP_WRITE } else { blkdev::RT_OP_READ };
            record(Rule::RtBlockIo, Verdict::Deny, tid, [prio as u64, op as u64, sector]);
            return Err(errno(Status::RtProxy));
        }
    }
    Ok(())
}

fn block_start(owner_tid: u32, badge: u32, write: bool, sector: u64, buf: *const u8, len: usize) -> BlockStart {
    let max = match blkdev::raw_max_sectors() {
        Some(m) if PENDING_SLOTS != 0 => m,
        _ => return BlockStart::Unqueueable,
    };
    let (lba, count) = match crate::block_host::scope(badge, write, sector, len) {
        Ok(run) => run,
        Err(e) => return BlockStart::Refused(e),
    };
    if count > max {
        return BlockStart::Unqueueable;
    }
    if !write && blkdev::read_would_wait(lba, count) {
        // A write of this range has not reached the device. That waits, so the submit does not do it.
        return BlockStart::Dirty;
    }
    // The submit may be a real-time task's own pass, so the charge is atomic.
    let Some(mut kbuf) = crate::block_host::BilledBounce::new(owner_tid, len, true) else {
        return BlockStart::Refused(errno(Status::NoMemory));
    };
    if write {
        // SAFETY: `dispatch_block` bounded `[buf, buf + len)` inside the
        // ring's data buffer, which ring 3 maps RW: copied once, as payload.
        unsafe { core::ptr::copy_nonoverlapping(buf, kbuf.as_mut_ptr(), len) };
    }
    let owner = owner_key(owner_tid);
    let queued = {
        let mut t = PENDING.lock_irqsave();
        match t.iter().position(|p| p.state == PState::Free) {
            None => Err(kbuf),
            Some(i) => {
                // SAFETY: the buffer is `count * 512` bytes and moves into the
                // slot below, where it stays until the request is collected;
                // moving a `Vec` does not move its heap block.
                match unsafe { blkdev::submit_raw(owner, write, lba, count, kbuf.as_mut_ptr()) } {
                    Err(()) => Err(kbuf),
                    Ok(ticket) => {
                        let p = &mut t[i];
                        p.gen = p.gen.wrapping_add(1).max(1);
                        *p = Pending {
                            state: PState::Queued,
                            orphan: false,
                            write,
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

        Err(_unused) => BlockStart::Unqueueable,
    }
}


fn block_poll(token: u32, out: *mut u8, len: usize) -> Option<i32> {
    let (idx, gen) = ((token & 0xFFFF) as usize, (token >> 16) as u16);
    let (result, write, kbuf) = {
        let mut t = PENDING.lock_irqsave();
        let Some(p) = t.get_mut(idx).filter(|p| p.gen == gen && p.state != PState::Free) else {
            // Nothing will complete it. Fail rather than wait.
            return Some(errno(Status::Io));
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
        let n = kbuf.len().min(len);
        // SAFETY: `out` is the entry's window of the ring page, bounded when
        // the entry parked, and the pass that asks holds the ring's claim.
        unsafe { core::ptr::copy_nonoverlapping(kbuf.as_ptr(), out, n) };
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


fn block_service() -> bool {
    if PENDING_SLOTS == 0 || LIVE.load(Ordering::Acquire) == 0 {
        return false;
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
            p.ticket.map(|ticket| (i, p.gen, ticket, p.write, p.lba, p.count))
        })
    };
    let Some((idx, gen, ticket, write, lba, count)) = next else {
        return PENDING.lock_irqsave().iter().any(|p| matches!(p.state, PState::Queued | PState::Waiting));
    };

    let r = blkdev::wait_raw(ticket);
    if write {
        // Whatever the device answered. The cache may hold these sectors.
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
                p.result = if r.is_ok() { (count as usize * azos_devif::block::SECTOR_BYTES) as i32 } else { errno(Status::Io) };
                p.state = PState::Done;
            }
        }
        (garbage, t.iter().any(|p| matches!(p.state, PState::Queued | PState::Waiting)))
    };
    drop(garbage);
    more
}

#[cfg(test)]
mod size_tests {
    use super::*;

    /// An empty `Vec` points at its alignment, so the table is `.data`, not `.bss`.
    #[test]
    fn a_pending_slot_is_the_size_the_kconfig_help_quotes() {
        if usize::BITS == 64 {
            assert_eq!(core::mem::size_of::<Pending>(), 72, "update the Kconfig help");
        }
    }
}
