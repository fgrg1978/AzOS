// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's `io_ring` op table.
//!
//! Each entry calls what the matching typed call calls once that call has
//! resolved its capability: a device call (`OP_CALL`) is the kernel-hosted
//! interface's own dispatch behind `SYS_IPC_CALL`'s resolve and mask
//! (`idl_call`), a socket or file entry the op of its handle. There is no
//! second implementation of any operation. What the trap decides is decided
//! per entry by `io_ring::dispatch_sqe` instead: the submitter's seccomp
//! verdict (`syscall_allowed` below), its Domain's pledge mask
//! (`pledge_allowed`), the capability of the ring's owner, and containment for
//! a write (`write_contained`).
//!
//! The kernel registers the table once at boot, before any task runs:
//! `azos_ipc::io_ring::io_ring_register_ops(&KERNEL_IORING_OPS)`.
//!
//! Every entry receives a window of the ring's data buffer that
//! `dispatch_sqe` has bounded, on a page its in-flight claim keeps alive, and
//! runs with no lock of the ring table held.

use azos_abi::cap::ty;
use azos_abi::error::Status;
use azos_ipc::io_ring::{BlockStart, IoRingOps, OpResult, PinnedBuf, CALL_WORDS, IO_ERR_INVALID_PARAM};

/// The table `io_ring_register_ops` installs.
pub static KERNEL_IORING_OPS: IoRingOps = KERNEL_IORING_OPS_TABLE;

/// [`KERNEL_IORING_OPS`] as a constant, for a table that replaces a few
/// entries with struct-update syntax (the K1 ktest's file stand-in).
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
    /// The io_ring worker's waker, registered by the kernel when it creates the
    /// worker task (Kconfig `IORING_WORKER`); 0 until then.
    static WORKER_WAKE: fn();
}
/// Runtime canary `ioring-rt-inline` (set by the kernel at boot): an RT
/// submitter's file entries run inline again, so the RT block-I/O check
/// fires.
pub static RT_INLINE_CANARY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Register the io_ring worker's waker (the kernel, once its task exists).
pub fn set_worker_wake(f: fn()) {
    WORKER_WAKE.set(f);
}

/// May the running task wait for the block layer? Not a real-time one (its
/// own base priority in the RT band; a donation does not count).
fn may_block() -> bool {
    azos_sched::scheduler::current_task_base_priority() >= azos_sched::RT_PRIORITY_THRESHOLD
        || RT_INLINE_CANARY.load(core::sync::atomic::Ordering::Relaxed)
}

/// May a task that may block run a file entry in its own pass? Not under
/// Kconfig `IORING_ASYNC`, where the worker is the file seam's queue for every
/// submitter; the runtime canary `ioring-rt-inline` puts the inline run back.
fn file_inline() -> bool {
    !azos_limits::IORING_ASYNC || RT_INLINE_CANARY.load(core::sync::atomic::Ordering::Relaxed)
}

/// Wake the worker. Before it exists the hand-off waits for its first pass,
/// which runs every hand-off marked so far.
fn handoff_kick() {
    if let Some(f) = WORKER_WAKE.get() {
        f();
    }
}

#[inline]
const fn errno(e: Status) -> i32 {
    e.to_syscall_ret() as i32
}

/// The seccomp question `syscall_dispatch_out` asks of a trap, asked of one
/// ring entry: `Allow` runs it, `Audit` runs it and records it the way the
/// dispatcher records an audited call, `Deny` refuses it.
///
/// **The profile is always the ring OWNER's**, the task whose capabilities
/// authorize the entry, so a capability and a profile of two different tasks
/// never combine to admit one:
///  * inline, in the owner's own `SYS_RING_ENTER`, the owner is the
///    current task and its verdict is read as the dispatcher reads it
///    (`io_ring_submit_ref` refuses a submitter that is not the owner before
///    any entry is dispatched);
///  * from the SQ poller, a kernel task running the owner's ring, the verdict
///    is read from the owner's slot (`task_syscall_verdict`), and an owner
///    that is no longer a live task refuses every entry.
///
/// An audited entry is recorded against the owner's per-task bound.
fn syscall_allowed(owner_tid: u32, nr: u64) -> bool {
    use azos_sched::filter::FilterVerdict;
    let verdict = if azos_sched::current_proc_tid() == owner_tid {
        azos_sched::scheduler::current_syscall_verdict(nr)
    } else {
        match azos_sched::scheduler::task_syscall_verdict(owner_tid, nr) {
            Some(v) => v,
            None => return false,
        }
    };
    match verdict {
        FilterVerdict::Allow => true,
        // `Audit` is only answered for `nr <= u16::MAX`, so the narrowing is
        // exact, as in the dispatcher.
        FilterVerdict::Audit => {
            crate::handlers::record_seccomp_audit_for(owner_tid, nr as u16);
            true
        }
        // `task_syscall_verdict` reads the filter itself, never the Linux
        // tag; refused all the same if a later change routes it here.
        FilterVerdict::Deny | FilterVerdict::Personality => false,
    }
}

/// degraded-mode containment, the test `CapTable::get` applies to a WRITE.
/// [`syscall_allowed`] for an interface op: the owner's profile lists the
/// kernel-hosted interface `key` (`ImageProfile::ifaces`), or audits it.
fn iface_allowed(owner_tid: u32, key: u16) -> bool {
    use azos_sched::filter::FilterVerdict;
    let verdict = if azos_sched::current_proc_tid() == owner_tid {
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

/// [`syscall_allowed`] for an op of a handle: the owner's profile lists the
/// class of the `invoke` op on its kind (`ImageProfile::ops`), or audits it.
fn op_allowed(owner_tid: u32, op: u16) -> bool {
    use azos_abi::invoke::{op_class, op_kind};
    use azos_sched::filter::FilterVerdict;
    let (kind, class) = (op_kind(op), op_class(op));
    let verdict = if azos_sched::current_proc_tid() == owner_tid {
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

/// The pledge question of a trap's prologue, asked of one ring entry: the
/// mask of the Domain the ring's OWNER is in (never the current task's: the SQ
/// poller is a kernel task, in none), for the call the entry stands for.
/// `false` refuses the entry and writes the `pledge` receipt (door: ring). An owner
/// that is no longer a live task has no Domain, and `syscall_allowed` already
/// refuses it.
fn pledge_allowed(owner_tid: u32, nr: u64, bit: u8) -> bool {
    let key = azos_sched::idx_for_tid(owner_tid).map_or(azos_sched::domain::NONE, azos_sched::task_domain);
    azos_sched::domain::admit(key, owner_tid, nr, bit)
}

fn write_contained() -> bool {
    azos_caps::cap::degraded_active()
}

/// `OP_CALL`: `SYS_IPC_CALL` on an endpoint the kernel hosts, for the ring's
/// owner and with the call's own functions in the call's order (the register
/// form, `dispatch::fast_ipc_call_arm`): the handle resolved in the owner's
/// table (through its resolve cache when the owner runs the pass itself), a
/// refusal recorded against the owner, `khost::admit` (the capability's op
/// mask), the
/// owner's profile listing the interface, and the hosted row's IDL dispatch
/// (`khost::serve_admitted`), which checks the op's class against the
/// capability's rights. A task-hosted endpoint, and a kernel-hosted device
/// whose backing driver may sleep (`khost::ring_served`), is not served from
/// a pass: `Unsupported`, and the client makes the typed call. Neither is handed to the worker: the worker is the file
/// seam's queue, and a suspend or a DNS nap there would hold every ring's
/// file entries behind it.
///
/// The pass's `deadline` (`IoRing::deadline`, 0 = none; ignored with Kconfig
/// `IPC_DEADLINE_CHAIN` off) is the call's: the descriptor the interface reads
/// carries it, so the effect it causes is held to what is left of it
/// (`khost::serve_admitted`). The entry itself is never refused for it: an
/// expired deadline leaves the gate to refuse an effect that needs time, and a
/// stop lands.
fn idl_call(owner_tid: u32, ep: u32, req: &[u64; CALL_WORDS], n: usize, deadline: u64, rep: &mut [u64; CALL_WORDS]) -> Result<(), i32> {
    use azos_abi::ipc_msg::{MsgDesc, MSG_VERSION};
    let dest = match azos_sched::current_task_slot() {
        Some((idx, tid)) if tid == owner_tid => crate::handlers::endpoint_dest_at(idx, owner_tid, ep),
        _ => owner_dest(owner_tid, ep),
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
    // The pass's deadline is the call's, whatever its state: never a reason to refuse
    // here (a stop must land); the effect gate holds an effect to what is left.
    let deadline = if azos_limits::IPC_DEADLINE_CHAIN { deadline } else { 0 };
    if deadline != 0 && crate::ipc_deadline::hosted_refuse() {
        let now = azos_abi::time::ticks_to_ns(azos_drv_sys::timebase::now(), azos_drv_sys::timebase::TIMER_FREQ);
        if deadline <= now {
            return Err(errno(Status::Deadline));
        }
    }
    let mut d = MsgDesc { version: MSG_VERSION, n_words: n as u8, deadline, ..MsgDesc::default() };
    d.words[..n].copy_from_slice(&req[..n]);
    let mut out = MsgDesc::default();
    crate::khost::serve_admitted(key, &who, &d, &mut out);
    for (o, w) in rep.iter_mut().zip(out.words.iter()).take(out.n_words as usize) {
        *o = *w;
    }
    Ok(())
}

/// The resolve of a pass the owner does not run (the SQ poller's): neither the
/// running task's resolve cache nor its denial bucket is the owner's.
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

/// `NODE_SEND` on a ring (K1): the `Cap<Socket>` handle resolved in the
/// OWNER's table with `WRITE` and containment, a refusal recorded as the typed
/// call records it, the socket's owner stamp checked as `socket_access_ok`
/// checks it, then the bytes QUEUED with `socket_send`: one segment (at most
/// 1460 bytes, the typed call's clamp) into the TCP send ring or a UDP
/// datagram onto the NIC's TX queue, never waiting (no ARP or window wait:
/// the typed call's yield loop is not taken). `Ok(bytes queued)`, `Ok(0)` for
/// a closed window, `Ok(-1)` for a socket that cannot send.
fn net_send(owner_tid: u32, cap_raw: u32, data: *const u8, len: usize) -> OpResult {
    use azos_abi::cap::{CapHandle, CapPerms};
    use azos_caps::cap::{targets::Socket, Cap};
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
    // SAFETY: `dispatch_sqe` bounded the window inside the ring's buffer.
    let src = unsafe { core::slice::from_raw_parts(data, len.min(1460)) };
    Ok(azos_net::socket::socket_send(fd, src))
}

/// `NODE_RECV` on a ring: the `Cap<Socket>` handle resolved in the OWNER's table
/// with `READ`, a refusal recorded as the typed call records it, the socket's
/// owner stamp checked as `socket_access_ok` checks it, then the bytes taken
/// off the socket with `socket_recv` straight into the window the dispatcher
/// bounded: no bounce buffer and no `copy_to_user`, because the window is
/// kernel memory (the ring's data buffer, or a registered buffer). Never waits.
///
/// The answers are the typed call's: the byte count, `Again` with nothing queued
/// on a datagram socket (`0` on a stream, `0` is also an empty datagram),
/// `-1` for a socket that cannot receive, `Eof` once a stream has ended.
/// Like the typed call it drains the NIC itself when no net-poll task runs.
fn net_recv(owner_tid: u32, cap_raw: u32, buf: *mut u8, len: usize) -> OpResult {
    use azos_abi::cap::{CapHandle, CapPerms};
    use azos_caps::cap::{targets::Socket, Cap};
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
    if len == 0 {
        return Ok(-1);
    }
    // N8: only when no net-poll task runs, as the typed call does.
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

/// The socket a ring entry's `Cap<Socket>` handle names in the OWNER's table
/// (`need`, the op's mask and containment), its refusal recorded as the typed
/// call records it, and its owner stamp checked as `socket_access_ok` does.
fn ring_socket(owner_tid: u32, cap_raw: u32, need: azos_abi::cap::CapPerms, op: u16) -> Result<i32, i32> {
    use azos_abi::cap::CapHandle;
    use azos_caps::cap::{targets::Socket, Cap};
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

/// `NODE_ACCEPT` on a ring: the listener resolved in the owner's table, then
/// one waiting connection taken and its `Cap<Socket>` minted into the OWNER's
/// table, stamped the owner's: the pass may be the SQ poller's, whose own task
/// owns nothing. Like the typed call it drains the NIC itself when no net-poll
/// task runs. `None` with nothing waiting: the entry parks and is looked at
/// again on the ring's next pass.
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

/// `NODE_CONNECT` on a ring: the socket resolved with `WRITE` (containment
/// refuses it, as it refuses the typed call), then the connect started with
/// no wait: `Ok(1)` while its handshake runs. A deadline already past is
/// `Deadline`, before anything leaves.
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
    let r = azos_net::socket::socket_connect_start(fd, &azos_net::socket::WireAddr::from_native(&req.to));
    Ok(if r == azos_net::socket::CONNECT_PENDING { 1 } else { r })
}

/// A look at a ring connect's handshake: the handle resolved again (one
/// revoked meanwhile ends the entry), the handshake given up at its deadline.
/// With no deadline of its own the connection's own SYN retries end it.
fn net_connect_poll(owner_tid: u32, cap_raw: u32, deadline_ns: u64) -> Option<OpResult> {
    use azos_abi::cap::CapPerms;
    let fd = match ring_socket(owner_tid, cap_raw, CapPerms::WRITE, azos_abi::invoke::NODE_CONNECT) {
        Ok(fd) => fd,
        Err(e) => return Some(Err(e)),
    };
    match azos_net::socket::socket_connect_poll(fd) {
        azos_net::socket::CONNECT_PENDING if deadline_ns != u64::MAX && deadline_reached(deadline_ns) => {
            azos_net::socket::socket_connect_abort(fd);
            Some(Ok(errno(Status::TimedOut)))
        }
        azos_net::socket::CONNECT_PENDING => None,
        r => Some(Ok(r)),
    }
}

/// The typed calls' errno for a capability refusal (`errno_for_file_err`).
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

/// A capability refusal of the ring's owner: recorded as the typed call
/// records it, charged to the owner's bound, and answered with its errno.
fn refuse(owner_tid: u32, kind: azos_abi::cap::CapType, e: azos_caps::cap::CapError) -> OpResult {
    crate::handlers::note_typed_denial_for(owner_tid, kind, e);
    Err(cap_errno(e))
}

/// A device entry the ring refused for want of the owner's capability. The
/// ring asks "does the owner hold this kind for this resource", so the reason
/// is the one a typed call gives a handle without the permission.
fn note_denial(owner_tid: u32, kind: azos_abi::cap::CapType) {
    crate::handlers::note_typed_denial_for(owner_tid, kind, azos_caps::cap::CapError::MissingPerms);
}

/// `NODE_READ` / `NODE_WRITE` on a ring: the handle is
/// resolved in the OWNER's table with `CapTable::get` — `READ`, or `WRITE`
/// with containment — as `file_fd_for` resolves it, then the descriptor is
/// read or written through the same `FileOps` seam `sys_read`/`sys_write`
/// reach. The window is the ring's buffer, so there is no user copy.
fn file_io(owner_tid: u32, cap_raw: u32, write: bool, buf: *mut u8, len: usize) -> OpResult {
    use azos_abi::cap::{CapHandle, CapPerms};
    use azos_caps::cap::{targets::File, Cap};
    let (need, op) = if write {
        (CapPerms::WRITE, azos_abi::invoke::NODE_WRITE)
    } else {
        (CapPerms::READ, azos_abi::invoke::NODE_READ)
    };
    let cap: Cap<File> = Cap::from_raw(CapHandle::from_raw(cap_raw));
    let fd = match azos_caps::cap_store::with_table(owner_tid, |t| t.get_op(cap, need, op)) {
        // A directory-tree `Cap<File>` names no descriptor.
        Some(Ok(fd)) if azos_caps::file_cap::is_tree_resource(fd) => {
            return refuse(owner_tid, ty::FILE, azos_caps::cap::CapError::WrongKind)
        }
        Some(Ok(fd)) => fd as i32,
        Some(Err(e)) => return refuse(owner_tid, ty::FILE, e),
        None => return Err(errno(Status::Invalid)),
    };
    let Some(ops) = crate::file_ops::file_ops() else { return Ok(-1) };
    // `read_as`/`write_as`, not `read`/`write`: the descriptor must be the
    // OWNER's. `read`/`write` ask about the running task, and from the SQ
    // poller that is a kernel task every descriptor admits, so a gifted or
    // stale `Cap<File>` (a bare number, reused after its opener closed it)
    // reached whichever task's file now held the number (OVSwrap review F1).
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

/// `OP_FSYNC` (K1): the handle resolved in the OWNER's table as
/// `NODE_FSYNC` resolves it (any permission; a directory-tree handle is
/// the wrong kind), then a flush is ASKED for the owner's descriptor. The
/// submitter never waits on the device: the flusher (`fs-wb`) does the I/O
/// and `io_ring_flush_posted` completes the entry.
fn file_fsync(owner_tid: u32, cap_raw: u32) -> azos_ipc::io_ring::OpResult64 {
    use azos_abi::cap::{CapHandle, CapPerms};
    use azos_caps::cap::{targets::File, Cap};
    let cap: Cap<File> = Cap::from_raw(CapHandle::from_raw(cap_raw));
    let fd = match azos_caps::cap_store::with_table(owner_tid, |t| t.get_op(cap, CapPerms::NONE, azos_abi::invoke::NODE_FSYNC)) {
        Some(Ok(fd)) if azos_caps::file_cap::is_tree_resource(fd) => {
            return refuse(owner_tid, ty::FILE, azos_caps::cap::CapError::WrongKind).map(|_| 0)
        }
        Some(Ok(fd)) => fd as i32,
        Some(Err(e)) => return refuse(owner_tid, ty::FILE, e).map(|_| 0),
        None => return Err(errno(Status::Invalid)),
    };
    let Some(ops) = crate::file_ops::file_ops() else { return Err(-1) };
    ops.fsync_request_as(owner_tid, fd).map_err(|e| e.clamp(i32::MIN as i64, -1) as i32)
}

/// Has flush `ticket` completed (`FileOps::fsync_done`)?
fn fsync_done(ticket: u64) -> Option<i32> {
    match crate::file_ops::file_ops() {
        Some(ops) => ops.fsync_done(ticket).map(|r| r.clamp(i32::MIN as i64, 0) as i32),
        None => Some(-1),
    }
}

/// `OP_TIMER`'s clock: the deadline rounded up to a tick, as
/// `sys_sleep_until` rounds it.
fn deadline_reached(deadline_ns: u64) -> bool {
    use azos_drv_sys::timebase::{now, TIMER_FREQ};
    now() >= azos_abi::time::ns_to_ticks_ceil(deadline_ns, TIMER_FREQ)
}

/// `OP_NOTIFY_WAIT`'s look at its word: the `Cap<Shm>` handle resolved in the
/// owner's table (`READ`), the offset 4-aligned and inside the region, the
/// word read through the kernel's view of its page.
///
/// **The page is pinned across the read** (OVSwrap review F5):
/// `memobj_with_word_ref` loads the word with the region table locked, and a
/// region's frames go back to the PMM only under that lock. This used to take
/// the page address under the lock and load after releasing it, so a
/// last-holder release on another hart in between left the load on a freed —
/// possibly reissued — frame, and the completion (`word == expected`) became an
/// equality oracle on someone else's memory.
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

// ── Registered buffers (OP_BUF_REGISTER) ─────────────────────────────────
//
// A registered buffer is a range of a `MemObj` the ring's owner already maps,
// pinned with a kernel reference (`memobj_frames_pin`: a reference of the
// object, not a slot of the object table, so `MAX_MEMOBJS` is not touched) and
// reached afterwards through the direct map. The refusals, in order: the
// owner's capability (`READ | MAP`, and `WRITE` on a read-write object: the
// kernel writes into it), an object the kernel can reach (anonymous or
// contiguous, not `ATTR_NO_KERNEL_MAP`, not purged), a mapping of the owner's
// (so the bytes the kernel leaves are bytes the owner can read), a range inside
// the object and inside ONE physically contiguous run of its frames (a single
// kernel pointer must cover it), and no frame a clone shares (a write would
// show in the clone). A pin taken and then refused is given back at once.

/// The errno of a `MemObjError`: a capability refusal is recorded for the
/// ring's owner as a typed call records its own.
fn memobj_errno(owner_tid: u32, e: azos_ipc::memobj::MemObjError) -> i32 {
    use azos_ipc::memobj::MemObjError;
    match e {
        MemObjError::Cap(c) => shm_refusal(owner_tid, c),
        other => crate::ipc_handlers::errno_for_memobj_err(other) as i32,
    }
}

/// A capability refusal on a `Cap<Shm>` of `owner_tid`, recorded as the typed
/// calls record theirs, and its errno.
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
    // The kernel writes into the buffer: the object must be writable and the
    // capability must say so (an attenuated READ capability maps read-only).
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
    // Read after the pin, so a share taken since the capability check is seen.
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

/// May the kernel reach the pin on `r` for `owner_tid` now: the owner still
/// maps the object (released, or MOVEd away, the frames are somebody else's and
/// a use would leak them or overwrite them), the object is not purged, and for
/// a sink it is still read-write. The pin keeps a clone from sharing a frame.
fn buf_usable(owner_tid: u32, r: u32, sink: bool) -> bool {
    use azos_ipc::memobj::{self, MemPerms, PurgeState};
    if !matches!(memobj::memobj_mapping_of_ref(owner_tid, r), Ok(Some(_))) {
        return false;
    }
    memobj::memobj_describe_ref(r).is_ok_and(|d| {
        d.purge != PurgeState::Purged && (!sink || d.perms == MemPerms::ReadWrite)
    })
}

// ── Queued block requests (Kconfig IORING_ASYNC) ──────────────────────────
//
// An `OP_BLOCK_READ` / `OP_BLOCK_WRITE` is put on the block request layer by
// the submit, which starts no device command and sleeps for nothing; the
// io_ring worker (`io_ring_worker_pass` -> [`block_service`]) starts the queue,
// sleeps until the oldest request is over and collects it, and the ring's
// parked entry is completed from the answer ([`block_poll`]).
//
// **The table owns the request.** What the request layer lends the device is a
// kernel bounce buffer, which this table keeps from the submit to the
// collection; the ring holds only a token. So a ring destroyed with a request
// in flight cannot hand the device a freed page, and the one task that
// collects tickets, the worker, is the only one that does (a ticket is
// collected once; two collectors would make the second read "not live").
// A vacated ring orphans its tokens ([`block_orphan`]) and the worker frees
// them: that path runs under the ring table's lock with interrupts off, where
// nothing may be freed or waited for.

use alloc::vec::Vec;
use azos_drv_block::blkdev::{self, RawTicket};
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicU32, Ordering};

/// Requests the table holds at once: as many as the request layer can hold
/// (`NR_CPUS` queues of `BLK_QUEUE_DEPTH` slots) and no more than every ring
/// can park. Nothing with `IORING_ASYNC` off.
const PENDING_SLOTS: usize = if azos_limits::IORING_ASYNC {
    let layer = azos_limits::NR_CPUS * azos_limits::BLK_QUEUE_DEPTH as usize;
    let rings = azos_limits::MAX_IO_RINGS * azos_limits::IORING_MAX_PARKED;
    if layer < rings { layer } else { rings }
} else {
    0
};
// A token is `generation << 16 | slot`.
const _: () = assert!(PENDING_SLOTS <= u16::MAX as usize);

#[derive(Clone, Copy, PartialEq, Eq)]
enum PState {
    Free,
    /// On the request layer, not yet awaited by the worker.
    Queued,
    /// The worker sleeps for it.
    Waiting,
    /// Over; the ring has not asked yet.
    Done,
}

struct Pending {
    state: PState,
    /// The ring that parked it is gone: free it when it is over.
    orphan: bool,
    write: bool,
    /// Never 0, so a token is never 0.
    gen: u16,
    /// Arrival order (wrapping): the worker awaits the oldest.
    seq: u32,
    /// The absolute run, for the write observer.
    lba: u64,
    count: u32,
    /// `len` or a negative errno, once `Done`.
    result: i32,
    ticket: Option<RawTicket>,
    /// The request layer's buffer: a write's source, a read's destination.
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

// Held for a scan and a field store; never across an allocation, a wait or a
// device call (the buffers are moved out and dropped after the unlock). Taken
// with interrupts off because `block_orphan` runs under the ring table's lock.
static PENDING: SpinLock<[Pending; PENDING_SLOTS]> = SpinLock::new([const { Pending::FREE }; PENDING_SLOTS]);
/// Slots not `Free`: the worker's whole cost when no block entry is in flight.
static LIVE: AtomicU32 = AtomicU32::new(0);
static SEQ: AtomicU32 = AtomicU32::new(0);

const fn token_of(idx: usize, gen: u16) -> u32 {
    (gen as u32) << 16 | idx as u32
}

/// The Domain a request is made for: the ring owner's, or the kernel's where
/// the owner has none (a dead task, a kernel ring).
fn owner_key(owner_tid: u32) -> u32 {
    let key = azos_sched::idx_for_tid(owner_tid).map_or(azos_sched::domain::NONE, azos_sched::task_domain);
    if key == azos_sched::domain::NONE { azos_devif::block::OWNER_KERNEL } else { key }
}

/// `IoRingOps::block_start`: queue the run, start nothing.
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
        // FAT32's write-back cache holds a write of this range that has not
        // reached the device: it must go out before the read starts, and that
        // waits for the device. Not in a submit: the entry goes to the worker,
        // whose `block_io` writes it back (`note_external_read`) and reads.
        return BlockStart::Dirty;
    }
    // The submit may be a real-time task's, in its own pass: the atomic charge.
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
        // Nothing took the buffer: freed here, outside the lock.
        Err(_unused) => BlockStart::Unqueueable,
    }
}

/// `IoRingOps::block_poll`: the answer of a request that is over; its slot is
/// freed and a read's bytes are in `out`.
fn block_poll(token: u32, out: *mut u8, len: usize) -> Option<i32> {
    let (idx, gen) = ((token & 0xFFFF) as usize, (token >> 16) as u16);
    let (result, write, kbuf) = {
        let mut t = PENDING.lock_irqsave();
        let Some(p) = t.get_mut(idx).filter(|p| p.gen == gen && p.state != PState::Free) else {
            // Not a live request: nothing will ever complete it. The entry
            // fails instead of waiting for good.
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

/// `IoRingOps::block_orphan`: the ring that parked `token` is gone. Flags the
/// slot; the worker frees it.
fn block_orphan(token: u32) {
    let (idx, gen) = ((token & 0xFFFF) as usize, (token >> 16) as u16);
    let mut t = PENDING.lock_irqsave();
    if let Some(p) = t.get_mut(idx).filter(|p| p.gen == gen && p.state != PState::Free) {
        p.orphan = true;
    }
}

/// `IoRingOps::block_service`, run by the worker: free what orphaned requests
/// held, then sleep until the oldest queued request is over and record its
/// outcome. Answers whether any request remains.
fn block_service() -> bool {
    if PENDING_SLOTS == 0 || LIVE.load(Ordering::Acquire) == 0 {
        return false;
    }
    // Orphans that are over: freed here, one buffer per unlock.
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
    // The oldest request nobody awaits yet.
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
    // Starts every queued request, then sleeps for this one.
    let r = blkdev::wait_raw(ticket);
    if write {
        // After the device answered, whatever it answered: the FAT32 block
        // cache may hold these sectors.
        blkdev::note_external_write(lba, count);
    }
    let (garbage, more) = {
        let mut t = PENDING.lock_irqsave();
        let p = &mut t[idx];
        let mut garbage = Vec::new();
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

    /// The bytes per queued request that Kconfig `IORING_ASYNC` quotes. The
    /// table is not all zero (an empty `Vec` points at its alignment), so it
    /// is `.data`, not `.bss`.
    #[test]
    fn a_pending_slot_is_the_size_the_kconfig_help_quotes() {
        if usize::BITS == 64 {
            assert_eq!(core::mem::size_of::<Pending>(), 72, "update the Kconfig help");
        }
    }
}
