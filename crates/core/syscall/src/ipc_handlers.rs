// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! IPC syscall handlers: the `Cap<Port>`, `Cap<Shm>` and
//! `Cap<IoRing>` typed calls. The untyped channel, shared-memory, port and
//! io_ring calls by index are retired.
//!
//! Moved out of `handlers.rs`, so that work on the IPC ABI and work on hardware
//! authority edit different files. `dispatch.rs` and the host tests import this
//! module directly. Helpers shared with the other handlers stay in
//! `handlers.rs`.

use azos_abi::cap::{ty, CapType};
use azos_abi::invoke::{CLASS_CTL, CLASS_WAIT, CLASS_WRITE};
use crate::handlers::note_typed_denial;
use crate::invoke::class_op;

/// The op `PORT_BIND` resolves a source it binds with: a bind steers the
/// source's life (`CLASS_CTL`), whatever type it is.
fn bind_op(source: CapType) -> u16 {
    class_op(source, CLASS_CTL)
}

/// Does a descriptor a task sends (`SYS_IPC_CALL`, `SYS_IPC_REPLY`) leave the
/// words only the kernel writes alone: no flag but `MSG_KEEP` (`MSG_BADGED`
/// and `MSG_MORE` are the receiver's), and no badge (the receiver reads the
/// one the kernel stamps from the sender's capability), and the minor-1 tail
/// (`origin`, `label_wide`) zero? A descriptor that sets one is refused, so a
/// later version can give it a meaning on send. Canaries
/// `ipc-send-badge-canary` (a badge passes) and `msg-tail-ignored-canary`.
#[inline(always)]
pub(crate) const fn sent_desc_kernel_words_clear(d: &azos_abi::ipc_msg::MsgDesc) -> bool {
    d.flags & !azos_abi::ipc_msg::MSG_KEEP == 0 && (d.badge == 0 || cfg!(feature = "ipc-send-badge-canary")) && d.tail_zero()
}

// ── Cap<Port> typed handlers ──────────────────────────────────────────────

pub(crate) fn errno_for_port_err(e: azos_ipc::port::PortCapError) -> i64 {
    use azos_abi::error::Status;
    use azos_caps::cap::CapError;
    use azos_ipc::port::PortCapError;
    // Every typed refusal in this file reaches the recorder here — the one
    // choke point all twelve of these functions share. `Contained` is filtered
    // inside `note_typed_denial`, not here.
    if let PortCapError::Cap(c) = e {
        note_typed_denial(azos_abi::cap::ty::PORT, c);
    }
    match e {
        PortCapError::Cap(CapError::Stale | CapError::Revoked) => Status::CapStale.to_syscall_ret(),
        PortCapError::Cap(CapError::WrongKind) => Status::CapKind.to_syscall_ret(),
        PortCapError::Cap(CapError::MissingPerms) => Status::CapPerms.to_syscall_ret(),
        PortCapError::Cap(CapError::Contained) => Status::Again.to_syscall_ret(),
        PortCapError::Cap(CapError::NoSpace) => Status::TableFull.to_syscall_ret(),
        PortCapError::Full => Status::TableFull.to_syscall_ret(),
        PortCapError::Empty => Status::Again.to_syscall_ret(),
        PortCapError::Closed => Status::BadHandle.to_syscall_ret(),
        PortCapError::Refused => Status::Busy.to_syscall_ret(),
    }
}

/// `DOMAIN_CREATE_PORT`: no args. Allocates a port + grants
/// a `Cap<Port>` into the calling task's cap-table. Returns the raw
/// cap handle as `i64` (always > 0) on success, or `-Status`.
pub fn sys_port_create_typed() -> i64 {
    use azos_abi::error::Status;
    // Booked to the process, not the creating thread,
    // so it outlives the thread (`port_release_all` at the process's exit).
    let tid = if cfg!(feature = "thread-objects-canary") {
        azos_sched::current_task_tid()
    } else {
        azos_sched::current_proc_tid()
    };
    if let Err(e) = crate::families::creation_gate(azos_sched::domain::Create::Port) {
        return e;
    }
    match azos_ipc::port::port_create_cap(tid) {
        Some(cap) => cap.raw().as_raw() as i64,
        None => Status::TableFull.to_syscall_ret(),
    }
}

/// `DOMAIN_CREATE_ENDPOINT`: no arguments.
///
/// Creates an endpoint owned by the caller and mints its `Cap<Endpoint>` into
/// the caller's own table with `RW` — `READ` is what lets it accept, `WRITE`
/// what lets it (or whoever it moves the capability to) call.
///
/// Returns the handle, or `TableFull`. The endpoint pool is machine-wide and
/// bounded; `endpoint_create_cap` destroys the endpoint if the grant fails, so
/// a full capability table cannot leak a pool slot.
pub fn sys_endpoint_create_typed() -> i64 {
    use azos_abi::error::Status;
    use azos_caps::cap::CapPerms;
    let tid = azos_sched::current_task_tid();
    if let Err(e) = crate::families::creation_gate(azos_sched::domain::Create::Endpoint) {
        return e;
    }
    match azos_ipc::endpoint::endpoint_create_cap(tid, CapPerms::RW) {
        Some(cap) => cap.raw().as_raw() as i64,
        None => Status::TableFull.to_syscall_ret(),
    }
}

/// `PORT_POLL`: a0=cap_handle, a1=out_ptr. Copies a
/// 16-byte `PortEvent` (key, source_type, source_id + padding) to
/// `out_ptr` on success. Returns 16 on success, Again if empty, or
/// -Status on cap / arg failure.
pub fn sys_port_poll_typed(cap_raw: u64, out_ptr: u64) -> i64 {
    use azos_abi::cap::CapHandle;
    use azos_abi::error::Status;
    use azos_caps::cap::{targets::Port, Cap};

    if out_ptr == 0 {
        return Status::Invalid.to_syscall_ret();
    }
    // validated BEFORE `port_poll_cap`, which DEQUEUES the event on
    // success — the same order `sys_port_wait_typed` (577) already uses.
    // Without this, a bad `out_ptr` discovered only after the dequeue loses
    // the event: the caller gets `Fault` and the port never re-delivers it.
    if azos_sched::current_user_pt() != 0
        && !azos_sched::user_range_prepare_write(out_ptr as usize, PORT_EVENT_OUT_BYTES)
    {
        return Status::Fault.to_syscall_ret();
    }
    let cap: Cap<Port> = Cap::from_raw(CapHandle::from_raw(cap_raw as u32));
    let tid = azos_sched::current_task_tid();
    let now_ns = port_now_ns();
    let result = azos_caps::cap_store::with_table(tid, |table| {
        azos_ipc::port::port_poll_cap_at(table, cap, now_ns, azos_abi::invoke::PORT_POLL)
    });
    match result {
        Some(Ok(event)) => copy_port_event_out(out_ptr, &event),
        Some(Err(e)) => errno_for_port_err(e),
        None => Status::Invalid.to_syscall_ret(),
    }
}

/// Width of the `PortEvent` blob `PORT_POLL` and
/// `SYS_PORT_WAIT` write.
const PORT_EVENT_OUT_BYTES: usize = 16;

/// Write `event` through `out_ptr` in the 16-byte ABI-stable encoding (key:u64,
/// source_type:u8, cpu:u8, code:u16, source_id:u32, little-endian) and return 16, or
/// `Fault`. Shared by 531 and 577.
fn copy_port_event_out(out_ptr: u64, event: &azos_ipc::port::PortEvent) -> i64 {
    use azos_abi::error::Status;
    let mut buf = [0u8; PORT_EVENT_OUT_BYTES];
    buf[..8].copy_from_slice(&event.key.to_le_bytes());
    buf[8] = event.source_type;
    buf[azos_abi::syscall_nr::PORT_EVENT_CPU_OFFSET] = event.cpu;
    let c = azos_abi::syscall_nr::PORT_EVENT_CODE_OFFSET;
    buf[c..c + 2].copy_from_slice(&event.code.to_le_bytes());
    buf[12..16].copy_from_slice(&event.source_id.to_le_bytes());
    if azos_sched::current_user_pt() != 0 {
        if azos_sched::UserPtr::<[u8; PORT_EVENT_OUT_BYTES]>::new(out_ptr).write(&buf).is_err() {
            return Status::Fault.to_syscall_ret();
        }
    } else {
        unsafe {
            core::ptr::copy_nonoverlapping(buf.as_ptr(), out_ptr as *mut u8, PORT_EVENT_OUT_BYTES);
        }
    }
    PORT_EVENT_OUT_BYTES as i64
}

/// `PORT_DESTROY`: a0=cap_handle. Frees the port slot
/// **and revokes the cap** (W3-F5) — see `port::port_destroy_cap` for why
/// leaving it live was a confused-deputy path onto the next task that gets
/// the recycled port id.
pub fn sys_port_destroy_typed(cap_raw: u64) -> i64 {
    use azos_abi::cap::CapHandle;
    use azos_abi::error::Status;
    use azos_caps::cap::{targets::Port, Cap};

    let cap: Cap<Port> = Cap::from_raw(CapHandle::from_raw(cap_raw as u32));
    let tid = azos_sched::current_task_tid();
    let result = azos_caps::cap_store::with_table(tid, |table| {
        azos_ipc::port::port_destroy_cap(table, cap, azos_abi::invoke::PORT_DESTROY)
    });
    match result {
        Some(Ok(())) => 0,
        Some(Err(e)) => errno_for_port_err(e),
        None => Status::Invalid.to_syscall_ret(),
    }
}

/// Port source types in `SYS_PORT_BIND`'s (512) encoding, which 575 keeps.
use azos_abi::syscall_nr::{
    PORT_SRC_CALLS, PORT_SRC_DOMAIN, PORT_SRC_DOORBELL, PORT_SRC_ENDPOINT, PORT_SRC_LAZY, PORT_SRC_PRESSURE, PORT_SRC_RING,
    PORT_SRC_STOP, PORT_SRC_TIMER,
};

/// The time counter in nanoseconds: the clock a port's timer sources and
/// 604's deadline are read against (`SYS_SLEEP_UNTIL`'s unit).
fn port_now_ns() -> u64 {
    azos_abi::time::ticks_to_ns(
        azos_time::now(),
        azos_time::TIMER_FREQ,
    )
}

/// The reason a port waiter blocks on: `Port(r)` with no deadline,
/// `Timer(ticks)` until `until_ns` otherwise (rounded up to a tick, so it is
/// never reached early). The registration made the same choice
/// (`port::PortWaitStart::Registered::until`), so the wake matches it.
fn port_block_reason(r: u32, until_ns: Option<u64>) -> azos_sched::WaitReason {
    match until_ns {
        None => azos_sched::WaitReason::Port(r),
        Some(ns) => azos_sched::WaitReason::Timer(azos_abi::time::ns_to_ticks_ceil(
            ns,
            azos_time::TIMER_FREQ,
        )),
    }
}

/// A source capability's refusal, recorded under its own kind.
fn errno_for_source_cap(kind: azos_abi::cap::CapType, e: azos_caps::cap::CapError) -> i64 {
    use azos_abi::error::Status;
    use azos_caps::cap::CapError;
    note_typed_denial(kind, e);
    match e {
        CapError::Stale | CapError::Revoked => Status::CapStale.to_syscall_ret(),
        CapError::WrongKind => Status::CapKind.to_syscall_ret(),
        CapError::MissingPerms => Status::CapPerms.to_syscall_ret(),
        CapError::Contained => Status::Again.to_syscall_ret(),
        CapError::NoSpace => Status::TableFull.to_syscall_ret(),
    }
}

/// Bind an io_ring or endpoint (`kind`) to port `r`: the port's slot first
/// (`port_bind_object`), then the object's link (`set_link`, the object's own
/// lock). A link to another port is replaced only when that port no longer
/// answers to it (`port_link_valid`); a live one answers `Busy`. On any
/// refusal after the slot was added the slot is freed again. When the object
/// already had something to report under the hold that stored the link, the
/// port is signalled once here, so a message sent before the bind is not
/// missed.
///
/// **Tied to the capability.** The source records the
/// binder's cap-table slot, so revoking the capability (or the binder's exit)
/// removes it and moving it carries it along (`port::port_cap_event`). The
/// capability was resolved in an earlier hold, so `still_held` re-reads it
/// after the source is stored: a revoke or move in between found no source to
/// act on, and the bind is undone with `CapStale`.
fn bind_object(
    r: u32,
    kind: azos_ipc::port::PortSourceKind,
    handle: u32,
    key: u64,
    binder: Option<usize>,
    still_held: impl Fn() -> bool,
    set_link: impl Fn(azos_ipc::port::PortLink, azos_ipc::port::PortLink)
        -> Result<azos_ipc::port_link::LinkSet, i64>,
) -> i64 {
    use azos_abi::error::Status;
    use azos_ipc::port::{self, PortLink};
    use azos_ipc::port_link::LinkSet;
    let (link, added) = match port::port_bind_object_as(r, kind, handle, key, binder) {
        Ok(v) => v,
        Err(e) => return errno_for_port_err(e),
    };
    if !still_held() {
        if added {
            port::port_unbind_link(link, kind);
        }
        return Status::CapStale.to_syscall_ret();
    }
    let mut replace = PortLink::NONE;
    for _ in 0..2 {
        match set_link(link, replace) {
            Ok(LinkSet::Stored { ready }) => {
                if ready {
                    let _ = port::port_signal(link, kind);
                }
                return 0;
            }
            Ok(LinkSet::Busy(cur)) => {
                if port::port_link_valid(cur, kind) {
                    break;
                }
                replace = cur;
            }
            Err(errno) => {
                if added {
                    port::port_unbind_link(link, kind);
                }
                return errno;
            }
        }
    }
    if added {
        port::port_unbind_link(link, kind);
    }
    Status::Busy.to_syscall_ret()
}

/// The doorbell word a `PORT_BIND` offset names in a region of `bytes`: a
/// 4-aligned word wholly inside it, whose offset fits the futex key's `u32`.
/// `offset` is the caller's raw word, so the end is computed checked.
/// Canary `doorbell-wrap-canary`: the end wraps, so an offset near `u64::MAX`
/// passes (and is truncated).
fn doorbell_word(offset: u64, bytes: u64) -> Option<u32> {
    let end = if cfg!(feature = "doorbell-wrap-canary") { Some(offset.wrapping_add(4)) } else { offset.checked_add(4) };
    if offset % 4 != 0 || !end.is_some_and(|e| e <= bytes) {
        return None;
    }
    Some(offset as u32).filter(|_| cfg!(feature = "doorbell-wrap-canary") || offset <= u64::from(u32::MAX))
}

/// `PORT_BIND`: a0=port cap (`Cap<Port>`), a1=source type
/// (0 channel, 1 ring, 2 IRQ, 3 timer, 4 endpoint) or-ed with `PORT_BIND_F_REMOVE`,
/// a2=source, a3=key. Binds (or removes) a source and returns 0, or `-Status`.
///
/// The typed form of `SYS_PORT_BIND`. The port capability needs `WRITE`
/// and resolves with `get`, so while containment is armed a bind answers
/// `Again` (a bind adds a source; the destroy, a release, stays live). The
/// source, by type, with the capability the caller must hold for it, resolved
/// in the same hold of the caller's table as the port's:
/// - 1: a `Cap<IoRing>` with `READ` (`bind_object`, `io_ring_set_link`);
/// - 2: a timer, `a2` its absolute deadline in nanoseconds on the time
///   counter; no capability (`port_arm_timer`; a known key re-arms);
/// - 3: an endpoint's notices: a `Cap<Endpoint>` with `READ`, and the caller
///   must serve it (`bind_object`, `endpoint_set_link`, `Refused` otherwise);
///   reports no-senders;
/// - 5: an endpoint's queued calls: the same capability and rule
///   (`bind_object`, `endpoint::calls_set_link`);
/// - 6: a doorbell word: a `Cap<Shm>` with `READ`, `offset` the word's byte
///   offset (4-aligned, inside the region; `port_bind_doorbell`). Every other
///   source takes `offset` 0.
///
/// - 8: a child Domain's end (`PORT_SRC_DOMAIN`): a `Cap<Domain>` with `READ`
///   whose Domain is live (`port_bind_domain`); reports once, when the last member
///   ends, and the binding follows the handle (a revoke or a close drops it);
/// - 7: an interrupt line (`PORT_SRC_IRQ`) is bound by the op's own arm
///   (`invoke::port_bind_irq`), which replies the message of an MSI slot;
///   it never reaches this function.
///
/// With `PORT_BIND_F_REMOVE`, the ring or timer sources of that type bound
/// with key `a3` are removed (`port_unbind_key`) and each ring's link cleared;
/// `NotFound` when none was bound.
///
/// In order:
/// - `CapStale` / `CapKind` / `CapPerms` / `Again` for the port
///   capability, recorded under `Port`;
/// - `Invalid` for a source type this build does not have (0, 9 and above,
///   [`PORT_SRC_DOMAIN`] without Kconfig `DOMAIN_DEATH_NOTICE`), or an unknown flag bit, or for
///   [`PORT_SRC_PRESSURE`] with a source word other than `DOMAIN_SELF`, or an
///   `offset` that is not a doorbell's (not 0 for another source; for a
///   doorbell misaligned or past the region);
/// - `CapStale` / `CapKind` / `CapPerms` for the source capability,
///   recorded under its own kind;
/// - `CapStale` when the port (or the ring) was destroyed before the
///   binding was stored;
/// - `TableFull` when the port's source table is full;
/// - `Refused` when the caller does not serve the endpoint;
/// - `Busy` when the ring or endpoint already reports to another live port.
pub fn sys_port_bind_typed(port_raw: u64, source_type: u64, source: u64, key: u64, offset: u64) -> i64 {
    use azos_abi::cap::{CapHandle, CapPerms};
    use azos_abi::error::Status;
    use azos_abi::syscall_nr::PORT_BIND_F_REMOVE;
    use azos_caps::cap::{targets::{Domain, Endpoint, IoRing, Port, Shm}, Cap, CapError};
    use azos_ipc::port::{self, PortCapError, PortSourceKind};

    enum Refusal {
        Port(CapError),
        Source(CapType, CapError),
        Status(Status),
    }
    enum Source {
        Ring(u32),
        Endpoint(u32),
        Calls(u32),
        Doorbell(u32),
        /// The key of a child Domain.
        Domain(u32),
        Timer(u64),
        Pressure,
        Lazy,
        Remove(u8),
    }
    // A const, so a build without the death notice drops the Domain arms.
    const DOMAIN_BIND: bool =
        azos_limits::DOMAIN_DEATH_NOTICE || cfg!(feature = "domain-bind-ignores-option-canary");
    let flags = source_type & !0xFF;
    let ty = source_type & 0xFF;
    let port: Cap<Port> = Cap::from_raw(CapHandle::from_raw(port_raw as u32));
    // A source that is a handle is one only in 32 bits; a timer's is a deadline.
    let handle = crate::invoke::handle_word(source);
    let tid = azos_sched::current_task_tid();
    let resolved = azos_caps::cap_store::with_table(tid, |table| {
        let r = table.get_op(port, CapPerms::WRITE, azos_abi::invoke::PORT_BIND).map_err(Refusal::Port)?;
        // Kconfig IPC_PORT_NOTICES off: no count is kept, so an endpoint
        // source would report "no senders" falsely; it is not a source then.
        // The pressure source is the Domain's frame budget, whose marks exist
        // only with reclaim on (Kconfig MM_RECLAIM_COMPRESS). Type 0 was the
        // channel; no source has it now.
        let known = match ty {
            PORT_SRC_RING | PORT_SRC_TIMER | PORT_SRC_CALLS => true,
            PORT_SRC_ENDPOINT => azos_limits::IPC_PORT_NOTICES,
            PORT_SRC_PRESSURE => azos_limits::MM_RECLAIM_COMPRESS,
            // A doorbell is a shared futex word: none without shared keys.
            PORT_SRC_DOORBELL => azos_sched::futex_table::SHARED,
            // A child Domain's end: the death notice needs the handle for it.
            PORT_SRC_DOMAIN => DOMAIN_BIND,
            PORT_SRC_STOP => cfg!(feature = "stop-source-open-canary"),
            PORT_SRC_LAZY => azos_limits::LAZY_START,
            _ => false,
        };
        if !known || flags & !PORT_BIND_F_REMOVE != 0 || (ty != PORT_SRC_DOORBELL && offset != 0) {
            return Err(Refusal::Status(Status::Invalid));
        }
        if flags != 0 {
            let ev = match ty {
                PORT_SRC_RING => port::PORT_EVENT_RING,
                PORT_SRC_TIMER => port::PORT_EVENT_TIMER,
                PORT_SRC_ENDPOINT => port::PORT_EVENT_NO_SENDERS,
                PORT_SRC_CALLS => port::PORT_EVENT_CALLS,
                PORT_SRC_DOORBELL => port::PORT_EVENT_DOORBELL,
                PORT_SRC_PRESSURE => port::PORT_EVENT_PRESSURE,
                PORT_SRC_DOMAIN => port::PORT_EVENT_SOURCE_GONE,
                PORT_SRC_LAZY => port::PORT_EVENT_LAZY,
                _ => return Err(Refusal::Status(Status::Invalid)),
            };
            return Ok((r, Source::Remove(ev)));
        }
        let src = match ty {
            PORT_SRC_RING => {
                let c: Cap<IoRing> = Cap::from_raw(handle.ok_or(Refusal::Source(ty::IORING, CapError::Stale))?);
                Source::Ring(table.get_op(c, CapPerms::READ, bind_op(ty::IORING)).map_err(|e| Refusal::Source(ty::IORING, e))?)
            }
            PORT_SRC_ENDPOINT | PORT_SRC_CALLS => {
                let c: Cap<Endpoint> = Cap::from_raw(handle.ok_or(Refusal::Source(ty::ENDPOINT, CapError::Stale))?);
                let e = table.get_op(c, CapPerms::READ, bind_op(ty::ENDPOINT)).map_err(|e| Refusal::Source(ty::ENDPOINT, e))?;
                if ty == PORT_SRC_CALLS { Source::Calls(e) } else { Source::Endpoint(e) }
            }
            PORT_SRC_DOORBELL => {
                let c: Cap<Shm> = Cap::from_raw(handle.ok_or(Refusal::Source(ty::SHM, CapError::Stale))?);
                Source::Doorbell(table.get_op(c, CapPerms::READ, bind_op(ty::SHM)).map_err(|e| Refusal::Source(ty::SHM, e))?)
            }
            PORT_SRC_DOMAIN => {
                if !DOMAIN_BIND {
                    return Err(Refusal::Status(Status::Invalid));
                }
                let c: Cap<Domain> = Cap::from_raw(handle.ok_or(Refusal::Source(ty::DOMAIN, CapError::Stale))?);
                let key = table.get_op(c, CapPerms::READ, bind_op(ty::DOMAIN)).map_err(|e| Refusal::Source(ty::DOMAIN, e))?;
                if !azos_sched::domain::held(key) {
                    return Err(Refusal::Source(ty::DOMAIN, CapError::Stale));
                }
                Source::Domain(key)
            }
            // The Domain's own budget: nothing to resolve, only to name.
            PORT_SRC_PRESSURE if source == u64::from(azos_abi::invoke::DOMAIN_SELF.as_raw()) => Source::Pressure,
            PORT_SRC_PRESSURE => return Err(Refusal::Status(Status::Invalid)),
            // Only the component manager hears of the wake of a lazy row.
            PORT_SRC_LAZY if source == 0 && is_manager(tid) => Source::Lazy,
            PORT_SRC_LAZY => return Err(Refusal::Status(if source == 0 { Status::Denied } else { Status::Invalid })),
            _ => Source::Timer(source),
        };
        Ok((r, src))
    });
    let binder = azos_caps::cap_store::table_slot(tid);
    let (r, src) = match resolved {
        Some(Ok(v)) => v,
        Some(Err(Refusal::Port(e))) => return errno_for_port_err(PortCapError::Cap(e)),
        Some(Err(Refusal::Source(kind, e))) => return errno_for_source_cap(kind, e),
        Some(Err(Refusal::Status(e))) => return e.to_syscall_ret(),
        None => return Status::Invalid.to_syscall_ret(),
    };
    // A source that names a handle resolved it above, so it is 32 bits.
    let handle = handle.unwrap_or(CapHandle::from_raw(0));
    match src {
        // The gate canary: the bind answers 0 and no timer is armed.
        #[cfg(feature = "portwait-timer-canary")]
        Source::Timer(deadline_ns) => {
            let _ = deadline_ns;
            0
        }
        #[cfg(not(feature = "portwait-timer-canary"))]
        Source::Timer(deadline_ns) => match port::port_arm_timer(r, key, deadline_ns) {
            Ok(()) => 0,
            Err(e) => errno_for_port_err(e),
        },
        Source::Ring(g) => {
            let held = || azos_caps::cap_store::with_table(tid, |t| {
                t.get_op(Cap::<IoRing>::from_raw(handle), CapPerms::READ, bind_op(ty::IORING)) == Ok(g)
            }) == Some(true);
            bind_object(r, PortSourceKind::Ring(g), source as u32, key, binder, held, |link, replace| {
                azos_ipc::io_ring::io_ring_set_link(g, link, replace).map_err(errno_for_ioring_err)
            })
        }
        Source::Endpoint(e) => {
            let held = || azos_caps::cap_store::with_table(tid, |t| {
                t.get_op(Cap::<Endpoint>::from_raw(handle), CapPerms::READ, bind_op(ty::ENDPOINT)) == Ok(e)
            }) == Some(true);
            bind_object(r, PortSourceKind::Endpoint(e), source as u32, key, binder, held, |link, replace| {
                azos_ipc::endpoint::endpoint_set_link(e, tid, link, replace).map_err(|err| match err {
                    azos_ipc::endpoint::EndpointCapError::NotOwner => Status::Refused.to_syscall_ret(),
                    _ => Status::CapStale.to_syscall_ret(),
                })
            })
        }
        Source::Calls(e) => {
            let held = || azos_caps::cap_store::with_table(tid, |t| {
                t.get_op(Cap::<Endpoint>::from_raw(handle), CapPerms::READ, bind_op(ty::ENDPOINT)) == Ok(e)
            }) == Some(true);
            bind_object(r, PortSourceKind::Calls(e), source as u32, key, binder, held, |link, replace| {
                azos_ipc::endpoint::calls_set_link(e, tid, link, replace).map_err(|err| match err {
                    azos_ipc::endpoint::EndpointCapError::NotOwner => Status::Refused.to_syscall_ret(),
                    _ => Status::CapStale.to_syscall_ret(),
                })
            })
        }
        Source::Doorbell(obj) => {
            let bytes = azos_ipc::memobj::memobj_describe_ref(obj)
                .map(|d| (d.page_count as u64).saturating_mul(azos_arch::PAGE_SIZE as u64));
            let offset = match bytes {
                Ok(bytes) => match doorbell_word(offset, bytes) {
                    Some(o) => o,
                    None => return Status::Invalid.to_syscall_ret(),
                },
                Err(e) => return errno_for_memobj_err(e),
            };
            let r2 = port::port_bind_doorbell(r, obj, offset, source as u32, key, binder);
            let held = azos_caps::cap_store::with_table(tid, |t| {
                t.get_op(Cap::<Shm>::from_raw(handle), CapPerms::READ, bind_op(ty::SHM)) == Ok(obj)
            }) == Some(true);
            match r2 {
                Ok(()) if held => 0,
                Ok(()) => {
                    port::port_unbind_kind(r, PortSourceKind::Doorbell { obj, offset });
                    Status::CapStale.to_syscall_ret()
                }
                Err(e) => errno_for_port_err(e),
            }
        }
        Source::Domain(_) if !DOMAIN_BIND => Status::Invalid.to_syscall_ret(),
        Source::Domain(dom) => {
            let bound = port::port_bind_domain(r, dom, source as u32, key, binder);
            if let Err(e) = bound {
                return errno_for_port_err(e);
            }
            let held = azos_caps::cap_store::with_table(tid, |t| {
                t.get_op(Cap::<Domain>::from_raw(handle), CapPerms::READ, bind_op(ty::DOMAIN)) == Ok(dom)
            }) == Some(true);
            if !held {
                port::port_unbind_kind(r, PortSourceKind::Domain(dom));
                return Status::CapStale.to_syscall_ret();
            }
            // The Domain's end was told between the resolve and the bind: the
            // hook found no binding, so the end is reported here, with the code
            // it kept.
            if let Some(code) = azos_sched::domain::exit_code(dom) {
                port::port_domain_gone(dom, code);
            }
            0
        }
        Source::Pressure => {
            // A port destroyed (or its slot reused) after the epoch is read is
            // found stale by the first delivery, which clears the binding.
            let Ok(epoch) = port::port_live_epoch(r) else { return Status::CapStale.to_syscall_ret() };
            let dom = azos_sched::idx_for_tid(tid).map_or(azos_sched::domain::NONE, azos_sched::task_domain);
            let bind = azos_sched::domain::PressureBind { port: r, epoch, key };
            if azos_sched::domain::set_pressure_port(dom, bind) { 0 } else { Status::CapStale.to_syscall_ret() }
        }
        Source::Lazy => {
            let Ok(epoch) = port::port_live_epoch(r) else { return Status::CapStale.to_syscall_ret() };
            azos_ipc::lazy_wake::bind(r, epoch, key);
            0
        }
        // A lazy binding has no slot in the port's source table.
        Source::Remove(port::PORT_EVENT_LAZY) => {
            if azos_ipc::lazy_wake::unbind(r, key) { 0 } else { Status::NotFound.to_syscall_ret() }
        }
        // A pressure binding has no slot in the port's source table.
        Source::Remove(port::PORT_EVENT_PRESSURE) => {
            let dom = azos_sched::idx_for_tid(tid).map_or(azos_sched::domain::NONE, azos_sched::task_domain);
            if azos_sched::domain::clear_pressure_port(dom, |b| b.port == r && b.key == key) {
                0
            } else {
                Status::NotFound.to_syscall_ret()
            }
        }
        Source::Remove(ev) => {
            let gone = match port::port_unbind_key(r, ev, key) {
                Ok(g) => g,
                Err(e) => return errno_for_port_err(e),
            };
            for &(kind, link) in &gone.items[..gone.n] {
                match kind {
                    PortSourceKind::Ring(g) => azos_ipc::io_ring::io_ring_clear_link(g, link),
                    PortSourceKind::Endpoint(e) => azos_ipc::endpoint::endpoint_clear_link(e, link),
                    PortSourceKind::Calls(e) => azos_ipc::endpoint::calls_clear_link(e, link),
                    _ => {}
                }
            }
            if gone.n == 0 { Status::NotFound.to_syscall_ret() } else { 0 }
        }
    }
}

/// Is task `tid` the component manager (the row of its image is the
/// manager's)? The one task that may bind [`PORT_SRC_LAZY`].
fn is_manager(tid: u32) -> bool {
    azos_sched::task_row(tid).is_some_and(|r| r.name.split(|b| *b == 0).next() == Some(azos_topology::builder::TASK_COMPMGR_IMAGE))
}

/// `SYS_PORT_WAIT`: a0=cap (`Cap<Port>`), a1=out_ptr,
/// a2=deadline (absolute nanoseconds on the time counter; `u64::MAX` none; a
/// passed instant polls). The multi-source wait with a deadline:
/// returns 16 with the event written, 0 when the
/// deadline passed with nothing ready (nothing written), or `-Status`.
///
/// The checks and their order are: the buffer, the capability, the buffer's mapping. The wait is
/// `port::port_wait_until_ref`: take an event or register in one `PORTS` hold,
/// then block — on `WaitReason::Port(reference)` with no deadline and no armed
/// timer source, on `WaitReason::Timer` until the earlier of the two otherwise
/// — and take an event in the hold that deregisters. Turns are not counted:
/// the deadline bounds them. A block the scheduler refuses that
/// brings nothing answers `Busy` at once, instead of spinning to the deadline.
pub fn sys_port_wait(cap_raw: u64, out_ptr: u64, deadline_ns: u64) -> i64 {
    use azos_abi::cap::CapPerms;
    use azos_abi::error::Status;
    use azos_caps::cap::{targets::Port, Cap};
    use azos_ipc::port::PortCapError;
    use azos_sched::{task_block_killable, BlockOutcome};

    if out_ptr == 0 {
        return Status::Invalid.to_syscall_ret();
    }
    let Some(h) = crate::invoke::handle_word(cap_raw) else {
        return errno_for_port_err(PortCapError::Cap(azos_caps::cap::CapError::Stale));
    };
    let cap: Cap<Port> = Cap::from_raw(h);
    let tid = azos_sched::current_task_tid();
    let r = match azos_caps::cap_store::with_table(tid, |table| table.get_op(cap, CapPerms::READ, class_op(ty::PORT, CLASS_WAIT))) {
        Some(Ok(r)) => r,
        Some(Err(e)) => return errno_for_port_err(PortCapError::Cap(e)),
        None => return Status::Invalid.to_syscall_ret(),
    };
    if azos_sched::current_user_pt() != 0
        && !azos_sched::user_range_prepare_write(out_ptr as usize, PORT_EVENT_OUT_BYTES)
    {
        return Status::Fault.to_syscall_ret();
    }
    let waited = azos_ipc::port::port_wait_until_ref(r, tid, deadline_ns, port_now_ns, |until| {
        task_block_killable(port_block_reason(r, until)) == BlockOutcome::Refused
    });
    match waited {
        Ok(Some(event)) => copy_port_event_out(out_ptr, &event),
        Ok(None) => 0,
        Err(e) => errno_for_port_err(e),
    }
}

// ── Cap<Shm> typed handlers ───────────────────────────────────────────────

/// `shm_acquire_typed` out-blob layout: 8 bytes total.
/// `[0..4] page_count u32 LE, [4] perms u8 (0=RO,1=RW), [5..8] pad`.
const SHM_ACQUIRE_OUT_BYTES: usize = 8;

pub(crate) fn errno_for_memobj_err(e: azos_ipc::memobj::MemObjError) -> i64 {
    use azos_abi::error::Status;
    use azos_caps::cap::CapError;
    use azos_ipc::memobj::MemObjError;
    // Every typed refusal in this file reaches the recorder here — the one
    // choke point all twelve of these functions share. `Contained` is filtered
    // inside `note_typed_denial`, not here.
    if let MemObjError::Cap(c) = e {
        note_typed_denial(azos_abi::cap::ty::SHM, c);
    }
    match e {
        MemObjError::Cap(CapError::Stale | CapError::Revoked) => Status::CapStale.to_syscall_ret(),
        MemObjError::Cap(CapError::WrongKind) => Status::CapKind.to_syscall_ret(),
        MemObjError::Cap(CapError::MissingPerms) => Status::CapPerms.to_syscall_ret(),
        MemObjError::Cap(CapError::Contained) => Status::Again.to_syscall_ret(),
        MemObjError::Cap(CapError::NoSpace) => Status::TableFull.to_syscall_ret(),
        MemObjError::NoMem => Status::NoMemory.to_syscall_ret(),
        MemObjError::BadArg => Status::Invalid.to_syscall_ret(),
        MemObjError::Closed => Status::BadHandle.to_syscall_ret(),
        MemObjError::Full => Status::TableFull.to_syscall_ret(),
        MemObjError::Busy => Status::Busy.to_syscall_ret(),
        MemObjError::Purged => Status::Purged.to_syscall_ret(),
    }
}

/// The creation word of `SYS_MO_CREATE` (`azos_abi::syscall_nr`), decoded.
struct ShmCreate {
    spec: azos_ipc::memobj::MemSpec,
    /// `Some(handle)`: snapshot the object that capability names.
    clone_of: Option<u32>,
}

/// `None` for a reserved or unknown field: a kind other than Anon or Contig
/// (Phys is the kernel's, Paged is reserved), an attribute a Contig object
/// cannot carry (it is never reclaimed or purged), an
/// attribute the kernel does not know, a source
/// capability without the clone bit, or any other bit.
fn decode_shm_create(raw: u64) -> Option<ShmCreate> {
    use azos_abi::syscall_nr::*;
    use azos_ipc::memobj::{MemPerms, MemSpec, ATTR_NO_KERNEL_MAP, ATTR_SWAPPABLE, ATTR_VOLATILE};
    let perms = match raw & 0x3 {
        0 => MemPerms::ReadOnly,
        1 => MemPerms::ReadWrite,
        _ => return None,
    };
    let kind = (raw >> SHM_CREATE_KIND_SHIFT) & 0xFF;
    let attrs = (raw >> SHM_CREATE_ATTR_SHIFT) & 0xFF;
    let clone = raw & SHM_CREATE_CLONE != 0;
    let src = (raw >> SHM_CREATE_SRC_SHIFT) as u32;
    let known = 0x3 | (0xFF << SHM_CREATE_KIND_SHIFT) | (0xFF << SHM_CREATE_ATTR_SHIFT) | SHM_CREATE_CLONE
        | azos_abi::mobility::MO_CREATE_MASK
        | (u64::from(u32::MAX) << SHM_CREATE_SRC_SHIFT);
    if raw & !known != 0
        || !azos_abi::mobility::served(azos_abi::mobility::mo_create_class(raw))
        || !matches!(kind, SHM_KIND_ANON | SHM_KIND_CONTIG)
        || attrs & !(SHM_ATTR_SWAPPABLE | SHM_ATTR_NO_KERNEL_MAP | SHM_ATTR_VOLATILE) != 0
        || (kind == SHM_KIND_CONTIG && attrs & (SHM_ATTR_SWAPPABLE | SHM_ATTR_VOLATILE) != 0)
    {
        return None;
    }
    // A snapshot shares frames; only an Anon object's can be shared copy-on-write.
    if kind == SHM_KIND_CONTIG && raw & SHM_CREATE_CLONE != 0 {
        return None;
    }
    if clone != (src != 0) {
        return None;
    }
    let mut a = 0u8;
    if attrs & SHM_ATTR_SWAPPABLE != 0 {
        a |= ATTR_SWAPPABLE;
    }
    if attrs & SHM_ATTR_NO_KERNEL_MAP != 0 {
        a |= ATTR_NO_KERNEL_MAP;
    }
    if attrs & SHM_ATTR_VOLATILE != 0 {
        a |= ATTR_VOLATILE;
    }
    let spec = if kind == SHM_KIND_CONTIG { MemSpec::contig(perms, true) } else { MemSpec::anon(perms) };
    Some(ShmCreate { spec: spec.with_attrs(a), clone_of: clone.then_some(src) })
}

/// `SYS_MO_CREATE`: a0=page_count, a1=the creation word
/// (`azos_abi::syscall_nr::SYS_MO_CREATE`: access mode, kind,
/// attributes, clone). Allocates a MemObj, charges its frames to the caller's
/// Domain, and grants a `Cap<Shm>` into the caller's cap-table. Returns the raw
/// cap handle as `i64` (always > 0) on success, or `-Status`.
pub fn sys_shm_create_typed(page_count: u64, creation: u64) -> i64 {
    use azos_abi::error::Status;
    use azos_caps::cap::{targets::Shm, Cap};
    let Some(c) = decode_shm_create(creation) else {
        return Status::Invalid.to_syscall_ret();
    };
    // The process owns and holds it, not the thread.
    let tid = azos_sched::current_proc_tid();
    // SUBTREE-POLICY: a clone that does not state its size is asked as the
    // largest object, so a ceiling refuses it.
    let pages = if c.clone_of.is_some() && page_count == 0 { u32::MAX } else { page_count.min(u64::from(u32::MAX)) as u32 };
    if let Err(e) = crate::families::creation_gate(azos_sched::domain::Create::MemObj(pages)) {
        return e;
    }
    let made = match c.clone_of {
        None => azos_ipc::memobj::memobj_create_cap(tid, page_count as usize, &c.spec),
        Some(src) => {
            let cap: Cap<Shm> = Cap::from_raw(azos_abi::cap::CapHandle::from_raw(src));
            // The size is the source's: 0 asks for it, anything else must agree.
            match azos_ipc::memobj::memobj_clone_cap(tid, cap, c.spec.perms, page_count as usize) {
                Err(e) => return errno_for_memobj_err(e),
                Ok(cap) => Ok(cap),
            }
        }
    };
    match made {
        Ok(cap) => cap.raw().as_raw() as i64,
        Err(e) => errno_for_memobj_err(e),
    }
}

/// `MEMOBJ_ACQUIRE`: a0=cap_handle, a1=out_ptr. Bumps
/// the region refcount and writes an 8-byte blob (page_count u32 LE,
/// perms u8, 3-byte pad) to `out_ptr`. Returns `SHM_ACQUIRE_OUT_BYTES`
/// on success or `-Status`. The reference is booked to the caller and given
/// back, with the caller's others, by `SYS_MO_UNMAP`.
pub fn sys_shm_acquire_typed(cap_raw: u64, out_ptr: u64) -> i64 {
    use azos_abi::cap::CapHandle;
    use azos_abi::error::Status;
    use azos_caps::cap::{targets::Shm, Cap};
    use azos_ipc::memobj::MemPerms;

    if out_ptr == 0 {
        return Status::Invalid.to_syscall_ret();
    }
    // U07-2 (the "plus" site): validated BEFORE `memobj_acquire_cap`, which
    // books a live reference on success. Unlike the queue-based sites above,
    // this one is not lost data on a bad pointer — it is a reference that
    // stays booked forever after the caller is told `Fault`, since nothing
    // downstream of the failed copy releases it. Validating first means the
    // destination is already known-good by the time `memobj_acquire_cap` runs.
    if azos_sched::current_user_pt() != 0
        && !azos_sched::user_range_prepare_write(out_ptr as usize, SHM_ACQUIRE_OUT_BYTES)
    {
        return Status::Fault.to_syscall_ret();
    }
    let cap: Cap<Shm> = Cap::from_raw(CapHandle::from_raw(cap_raw as u32));
    // The process owns and holds it, not the thread.
    let tid = azos_sched::current_proc_tid();
    let result = azos_caps::cap_store::with_table(tid, |table| {
        azos_ipc::memobj::memobj_acquire_cap(tid, table, cap, azos_abi::invoke::MEMOBJ_ACQUIRE)
    });
    match result {
        Some(Ok((page_count, perms))) => {
            let mut buf = [0u8; SHM_ACQUIRE_OUT_BYTES];
            buf[..4].copy_from_slice(&(page_count as u32).to_le_bytes());
            buf[4] = match perms {
                MemPerms::ReadOnly => 0,
                MemPerms::ReadWrite => 1,
            };
            if azos_sched::current_user_pt() != 0 {
                if azos_sched::UserPtr::<[u8; SHM_ACQUIRE_OUT_BYTES]>::new(out_ptr).write(&buf).is_err() {
                    return Status::Fault.to_syscall_ret();
                }
            } else {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        buf.as_ptr(),
                        out_ptr as *mut u8,
                        SHM_ACQUIRE_OUT_BYTES,
                    );
                }
            }
            SHM_ACQUIRE_OUT_BYTES as i64
        }
        Some(Err(e)) => errno_for_memobj_err(e),
        None => Status::Invalid.to_syscall_ret(),
    }
}

/// `MEMOBJ_END_DROP`: a0=cap (`Cap<Shm>`, `READ`), a1=the ends to give up
/// (`azos_abi::invoke::SHM_END_READ`, `SHM_END_WRITE`). The caller's hold on
/// those ends of a POSIX pipe region is dropped; the last holder of an end
/// wakes its peers (`azos_ipc::memobj::memobj_pipe_drop`). `Invalid` for no
/// end, an unknown bit, or an end the caller does not hold.
pub fn sys_shm_end_drop_typed(cap_raw: u64, ends: u64) -> i64 {
    use azos_abi::cap::{CapHandle, CapPerms};
    use azos_abi::error::Status;
    use azos_caps::cap::{targets::Shm, Cap};

    let cap: Cap<Shm> = Cap::from_raw(CapHandle::from_raw(cap_raw as u32));
    let tid = azos_sched::current_proc_tid();
    use azos_abi::invoke::{SHM_END_READ, SHM_END_WRITE};
    if ends == 0 || ends & !(SHM_END_READ | SHM_END_WRITE) != 0 {
        return Status::Invalid.to_syscall_ret();
    }
    let mut bits = 0u8;
    if ends & SHM_END_READ != 0 {
        bits |= azos_ipc::memobj::PIPE_END_READ;
    }
    if ends & SHM_END_WRITE != 0 {
        bits |= azos_ipc::memobj::PIPE_END_WRITE;
    }
    let ends = bits;
    // The reference is resolved under the table; the drop (which may wake
    // sleepers) runs after it.
    let resolved = azos_caps::cap_store::with_table(tid, |table| table.get_op(cap, CapPerms::READ, azos_abi::invoke::MEMOBJ_END_DROP));
    match resolved {
        Some(Ok(r)) => match azos_ipc::memobj::memobj_pipe_drop(tid, r, ends) {
            Ok(()) => 0,
            Err(e) => errno_for_memobj_err(e),
        },
        Some(Err(e)) => errno_for_memobj_err(e.into()),
        None => Status::Invalid.to_syscall_ret(),
    }
}

/// `SYS_MO_MAP`: a0=cap (`Cap<Shm>`), a1=0 to map (or the protect
/// form, below). Maps the region into the
/// caller's address space and returns the base address, or `-Status`.
///
/// The typed form of `SYS_IPC_MAP`, on the packed reference the
/// capability stores: the same sequence, and the mapping is recorded the same
/// way (one per task and region), so `SYS_MO_UNMAP` finds and removes
/// it. Mints nothing. Requires `READ`; a writable region also requires `WRITE`,
/// resolved with `get`, so while containment is armed a writable region answers
/// `Again` and a read-only one maps. The region is mapped with its own access
/// mode, as 115 maps it; `memobj_create_cap` mints `WRITE` exactly for a writable
/// region.
///
/// In order:
/// - `CapStale` / `CapKind` / `CapPerms` / `Again` for the capability;
/// - `Invalid` for a kernel caller, which has no user address space;
/// - `Busy` when the caller already maps the region;
/// - `BadHandle` when the region has no room for another holder;
/// - `NoMemory` when the pages could not be mapped or the mapping recorded. The
///   reference is kept then, as 115 keeps it, and pinned (`memobj_pin_ref`): a
///   partial mapping is not reported page by page, and releasing it could free
///   frames under live PTEs. `SYS_MO_UNMAP` gives back every other
///   reference the task holds and leaves this one to the task's exit.
///
/// The map's reference is booked to the caller with the others it holds on the
/// region (the creation reference, `MEMOBJ_ACQUIRE`'s), and the one
/// release gives them back together.
pub fn sys_shm_map_typed(cap_raw: u64, op: u64) -> i64 {
    use azos_abi::cap::CapHandle;
    use azos_abi::error::Status;
    use azos_abi::syscall_nr::{SHM_MAP_OP_PROTECT, SHM_MAP_PROT_WRITE};
    use azos_caps::cap::{targets::Shm, Cap};

    let cap: Cap<Shm> = Cap::from_raw(CapHandle::from_raw(cap_raw as u32));
    // The process owns and holds it, not the thread.
    let tid = azos_sched::current_proc_tid();
    if op != 0 {
        // The protect form: the caller's mapping of the object the capability
        // names becomes read-only, or writable again within what the map was
        // allowed.
        if op & !(SHM_MAP_OP_PROTECT | SHM_MAP_PROT_WRITE) != 0 || op & SHM_MAP_OP_PROTECT == 0 {
            return Status::Invalid.to_syscall_ret();
        }
        let write = op & SHM_MAP_PROT_WRITE != 0;
        return match azos_caps::cap_store::with_table(tid, |table| {
            let r = table.get_op(cap, azos_caps::cap::CapPerms::READ, class_op(ty::SHM, CLASS_CTL))?;
            azos_ipc::memobj::memobj_protect_ref(tid, r, write)
        }) {
            Some(Ok(())) => 0,
            Some(Err(e)) => errno_for_memobj_err(e),
            None => Status::Invalid.to_syscall_ret(),
        };
    }
    // `READ` and `MAP` to map at all; the mapping is writable when the object is and the
    // capability holds `WRITE` — an attenuated capability maps read-only
    // (`memobj_resolve_map`). Containment still answers `Again` for a
    // writable object, as before.
    match azos_caps::cap_store::with_table(tid, |table| azos_ipc::memobj::memobj_resolve_map(table, cap, class_op(ty::SHM, CLASS_CTL))) {
        Some(Ok(g)) => map_region_ref(tid, g.r, g.writable, g.writable),
        Some(Err(e)) => errno_for_memobj_err(e),
        None => Status::Invalid.to_syscall_ret(),
    }
}

/// Drop the records of the calling space's mappings a MOVE, a revoke or a
/// purge took from their object: the PTEs went with the transfer, the records
/// are the space's to drop. Called after a transfer that may have moved a
/// MemObj capability and before the next map, `mmap` or `munmap`; one load
/// when nothing moved since the space last looked.
pub(crate) fn reap_stale_mappings() {
    let Some(space) = azos_sched::current_aspace() else { return };
    // Canary `stale-record-kept-canary`: nothing is dropped.
    if !azos_mm::pager::stale_pending(space) || cfg!(feature = "stale-record-kept-canary") {
        return;
    }
    let _mm = azos_sched::group::mm_lock();
    azos_mm::pager::reap_stale(space, |start, end| {
        // The address goes back: a sender that MOVEs mappings in a loop would
        // otherwise walk the cursor of its mmap area down until it ran out.
        // Canary `stale-va-kept-canary`: it does not.
        if !cfg!(feature = "stale-va-kept-canary") {
            crate::handlers::mmap_unmapped(start, end);
        }
    });
}

/// A map, by a process that pins memory, of a shared swappable object with a
/// page out. The caller's reference is already held, so no storm takes another
/// page; what was taken before is out:
/// * with no real-time thread in the group (a `mem = "locked"` Domain alone) the
///   map is not on a real-time path and waits for the pages, as an admission
///   does; refused (`pin-restore`, site 1) when one cannot come back;
/// * with one, the map is refused (`Busy`, `pin-restore`, site 1) instead of
///   waiting on the pool or the swap device on its real-time path; the process
///   brings the object back first with `MEMOBJ_RESTORE`, in its setup phase.
///
/// Canary `pinned-map-pages-out-canary`: the map goes ahead with the page out.
/// Canary `pinned-map-rt-restores-canary`: a real-time caller waits too.
pub(crate) fn admit_pinned_map(tid: u32, r: u32, pages: usize) -> Result<(), i64> {
    use azos_abi::error::Status;
    if cfg!(feature = "pinned-map-pages-out-canary") || azos_ipc::memobj::memobj_pins_with_pages_away(tid, r) != Ok(true) {
        return Ok(());
    }
    let realtime = azos_sched::group::any_member(tid, azos_sched::thread_is_realtime);
    if !realtime || cfg!(feature = "pinned-map-rt-restores-canary") {
        return azos_mm::pager::restore_object(r, pages).map_err(|e| refused_pin_restore(tid, u64::from(r), 1, e));
    }
    let errno = Status::Busy;
    azos_decision::record(azos_decision::Rule::PinRestore, azos_decision::Verdict::Refuse, tid, [u64::from(r), 1, errno.to_syscall_ret().unsigned_abs()]);
    Err(errno.to_syscall_ret())
}

/// `MEMOBJ_RESTORE`: a0=cap (`Cap<Shm>`, `READ`). The caller's reference on the
/// object, then every page of it that is out back in memory
/// (`azos_abi::invoke::MEMOBJ_RESTORE` has the contract). 0, or the refusal of
/// [`refused_pin_restore`] (site 5) with the reference given back.
pub fn sys_shm_restore_typed(cap_raw: u64) -> i64 {
    use azos_abi::cap::CapHandle;
    use azos_caps::cap::{targets::Shm, Cap};
    let cap: Cap<Shm> = Cap::from_raw(CapHandle::from_raw(cap_raw as u32));
    use azos_caps::cap::CapPerms;
    let tid = azos_sched::current_proc_tid();
    // The op precedes a map, so it needs what a map needs. Canary
    // `memobj-restore-op-read-only-canary`: `READ` alone is enough.
    let rights = if cfg!(feature = "memobj-restore-op-read-only-canary") { CapPerms::READ } else { CapPerms::READ.union(CapPerms::MAP) };
    let resolved = azos_caps::cap_store::with_table(tid, |table| table.get_op(cap, rights, azos_abi::invoke::MEMOBJ_RESTORE));
    let r = match resolved {
        Some(Ok(r)) => r,
        Some(Err(e)) => return errno_for_memobj_err(e.into()),
        None => return azos_abi::error::Status::Invalid.to_syscall_ret(),
    };
    // For a process that does not pin memory the next storm takes the pages
    // again: the op would only make another Domain's owner pay for restores.
    // Canary `memobj-restore-op-unpinned-canary`: any caller restores.
    if !cfg!(feature = "memobj-restore-op-unpinned-canary") && !azos_ipc::memobj::memobj_holder_pins(tid) {
        return azos_abi::error::Status::Invalid.to_syscall_ret();
    }
    let pages = match azos_ipc::memobj::memobj_acquire_ref(tid, r) {
        Ok((pages, _)) => pages,
        Err(e) => return errno_for_memobj_err(e),
    };
    // Canary `memobj-restore-op-skip-canary`: nothing is brought back.
    if cfg!(feature = "memobj-restore-op-skip-canary") {
        return 0;
    }
    match azos_mm::pager::restore_object(r, pages) {
        Ok(()) => 0,
        Err(e) => {
            let _ = azos_ipc::memobj::memobj_release_ref(tid, r);
            refused_pin_restore(tid, u64::from(r), 5, e)
        }
    }
}

/// A task has just become real-time (`SYS_SCHEDCTL` class or priority, already
/// in force, so a storm finds the process pinned): every swappable object it
/// holds has its pages brought back, and the change is undone by the caller if
/// one cannot be (recorded as `pin-restore`, site 3).
///
/// Canary `swap-class-change-no-restore-canary`: nothing is brought back.
pub(crate) fn restore_before_pinning(tid: u32) -> Result<(), i64> {
    if cfg!(feature = "swap-class-change-no-restore-canary") {
        return Ok(());
    }
    azos_mm::pager::restore_objects_of(azos_sched::group::proc_tid(tid)).map_err(|e| refused_pin_restore(tid, 0, 3, e))
}

fn refused_pin_restore(tid: u32, object: u64, site: u64, e: azos_common::error::KernelError) -> i64 {
    use azos_abi::error::Status;
    let errno = if e == azos_common::error::KernelError::OutOfMemory { Status::NoMemory } else { Status::Busy };
    azos_decision::record(azos_decision::Rule::PinRestore, azos_decision::Verdict::Refuse, tid, [object, site, errno.to_syscall_ret().unsigned_abs()]);
    errno.to_syscall_ret()
}

/// The mapping half of [`sys_shm_map_typed`], once an authority has resolved
/// region `r` for `tid` (a `Cap<Shm>` there; a `Cap<Trace>` for the tracer's
/// region, `crate::trace_ctl`): map it into the caller, book the mapping,
/// and answer its base address or the errno 574 documents. `max_write` is the
/// most a later `SYS_MPROTECT` of the mapping may give back (what the
/// authority allowed), `writable` what it is mapped with now.
pub(crate) fn map_region_ref(tid: u32, r: u32, writable: bool, max_write: bool) -> i64 {
    use azos_abi::error::Status;
    use azos_ipc::memobj;
    if azos_sched::current_user_pt() == 0 {
        return Status::Invalid.to_syscall_ret();
    }
    reap_stale_mappings();
    let _mm = azos_sched::group::mm_lock();
    match memobj::memobj_has_mapping_ref(tid, r) {
        Ok(false) => {}
        Ok(true) => return Status::Busy.to_syscall_ret(),
        Err(e) => return errno_for_memobj_err(e),
    }
    let page_count = match memobj::memobj_acquire_ref(tid, r) {
        Ok((n, _)) => n,
        Err(e) => return errno_for_memobj_err(e),
    };
    map_acquired(tid, r, page_count, writable, max_write)
}

/// [`map_region_ref`] once the caller holds its reference on `r`: place the
/// mapping, record it, map the object's frames and book it. The address
/// space's layout lock is held.
fn map_acquired(tid: u32, r: u32, page_count: usize, writable: bool, max_write: bool) -> i64 {
    use azos_abi::error::Status;
    use azos_ipc::memobj::{self, MapAccess, MAX_MEMOBJ_PAGES};
    let desc = match memobj::memobj_describe_ref(r) {
        Ok(d) => d,
        Err(e) => {
            let _ = memobj::memobj_release_ref(tid, r);
            return errno_for_memobj_err(e);
        }
    };
    if let Err(e) = admit_pinned_map(tid, r, desc.page_count) {
        let _ = memobj::memobj_release_ref(tid, r);
        return e;
    }
    // A clone's shared frames are read-only to every mapper: a write mapping
    // gives the object frames of its own first.
    if writable && desc.cow_shared != 0 {
        if let Err(e) = memobj::memobj_cow_break_all(r) {
            let _ = memobj::memobj_release_ref(tid, r);
            return errno_for_memobj_err(e);
        }
    }
    let mut pages = [0usize; MAX_MEMOBJ_PAGES];
    if let Err(e) = memobj::memobj_map_begin_ref(tid, r, writable, &mut pages[..page_count]) {
        let _ = memobj::memobj_release_ref(tid, r);
        return errno_for_memobj_err(e);
    }
    let Some(space) = azos_sched::current_aspace() else {
        // No leaf was made: nothing the reference has to outlive.
        memobj::memobj_unmap_end_ref(tid, r);
        let _ = memobj::memobj_release_ref(tid, r);
        return Status::Invalid.to_syscall_ret();
    };
    let span = page_count * azos_arch::PAGE_SIZE;
    let placed = crate::handlers::mmap_place_shared(space.root(), span)
        .ok()
        .filter(|&va| azos_mm::pager::reserve_obj(space, va, va + span, r).is_ok());
    let Some(va) = placed else {
        // No leaf was made: nothing the reference has to outlive.
        memobj::memobj_unmap_end_ref(tid, r);
        let _ = memobj::memobj_release_ref(tid, r);
        return Status::NoMemory.to_syscall_ret();
    };
    if !azos_sched::process::shm_map_at(va, &pages[..page_count], writable) {
        // Canary `shm-partial-map-kept-canary`: the pages done stay, named by
        // no booking, and the reference is pinned for them.
        if cfg!(feature = "shm-partial-map-kept-canary") {
            memobj::memobj_map_abandon_ref(tid, r);
            return Status::NoMemory.to_syscall_ret();
        }
        // The pages done go with the record, shot down, so the reference need
        // not be kept for them.
        let _ = azos_mm::pager::release_range(space, va, va + span);
        memobj::memobj_unmap_end_ref(tid, r);
        let _ = memobj::memobj_release_ref(tid, r);
        return Status::NoMemory.to_syscall_ret();
    }
    let access = MapAccess { write: writable, max_write: max_write && writable };
    match memobj::memobj_map_commit_ref(tid, r, space, va, page_count, access) {
        Ok(true) => {
            crate::handlers::mmap_area_placed(va);
            va as i64
        }
        _ => {
            // The holder lost its references while the leaves were installed:
            // with the record they go, and nothing is left for a pin to guard.
            let _ = azos_mm::pager::release_range(space, va, va + span);
            memobj::memobj_unmap_end_ref(tid, r);
            let _ = memobj::memobj_release_ref(tid, r);
            Status::BadHandle.to_syscall_ret()
        }
    }
}

/// `SYS_MO_UNMAP`: a0=cap_handle. Tears down **this task's**
/// mapping of the region, then gives back **every** reference this task holds
/// on it (`memobj_release_holder_ref`: the creation reference, 534's and 574's);
/// frees pages when no task holds one, and revokes the cap (W3-F5). References
/// are booked per task (W3-F1), so a task can only give back references it
/// actually took, and another task's keep the region and its capabilities
/// live. All of them, not one: the capability is the task's only name for its
/// references and the call revokes it, so a reference left behind could not be
/// named again before the task's exit. The one exception is a reference a
/// failed 574 pinned, which may guard a partial mapping: it stays until exit.
/// A task that holds no reference answers `BadHandle`, and loses the capability.
///
/// **The mapping goes first**, the order `SYS_IPC_UNSHARE` enforces: a
/// reference is never dropped while the dropper still has PTEs into the region.
/// Before handles were generation-stamped this call unmapped nothing, so a task that had mapped
/// the region (`SYS_MO_MAP`) was refused with `BadHandle` and lost its
/// capability anyway. The record is taken in one hold of the caller's table
/// (the capability resolved with `READ`, the record cleared under the region
/// lock inside it), the pages are unmapped after that hold and their window
/// addresses given back to the task, and the release
/// resolves the capability again. The task keeps its reference until the
/// release, so no frame is freed under the PTEs being removed. A forged or stale
/// capability unmaps nothing and is answered, and recorded, once, by the
/// release.
pub fn sys_shm_release_typed(cap_raw: u64) -> i64 {
    use azos_abi::cap::{CapHandle, CapPerms};
    use azos_abi::error::Status;
    use azos_caps::cap::{targets::Shm, Cap};

    let cap: Cap<Shm> = Cap::from_raw(CapHandle::from_raw(cap_raw as u32));
    // The process owns and holds it, not the thread.
    let tid = azos_sched::current_proc_tid();
    // Letting go of the region lets go of any pipe end still held on it (its
    // peers may be woken, so this is outside the table's hold).
    if let Some(r) = azos_caps::cap_store::with_table(tid, |table| table.get_op(cap, CapPerms::READ, class_op(ty::SHM, CLASS_CTL)).ok()).flatten() {
        azos_ipc::memobj::memobj_pipe_drop_all_ref(tid, r);
    }
    let mapping = azos_caps::cap_store::with_table(tid, |table| {
        let r = table.get_op(cap, CapPerms::READ, class_op(ty::SHM, CLASS_CTL)).ok()?;
        azos_ipc::memobj::memobj_unmap_begin_ref(tid, r).ok().flatten().map(|m| (r, m))
    })
    .flatten();
    if let Some((r, (va, pages))) = mapping {
        // The record goes with its leaves, shot down on every hart; then the
        // booking's marker ends.
        let _mm = azos_sched::group::mm_lock();
        let end = va.saturating_add(pages.saturating_mul(azos_arch::PAGE_SIZE));
        // Canary `shm-release-record-kept-canary`: the record and the leaves stay.
        if let Some(space) = azos_sched::current_aspace().filter(|_| !cfg!(feature = "shm-release-record-kept-canary")) {
            let _ = azos_mm::pager::release_range(space, va, end);
        }
        azos_ipc::memobj::memobj_unmap_end_ref(tid, r);
        crate::handlers::mmap_unmapped(va, end);
    }
    let result = azos_caps::cap_store::with_table(tid, |table| {
        azos_ipc::memobj::memobj_release_cap_op(tid, table, cap, class_op(ty::SHM, CLASS_CTL))
    });
    match result {
        Some(Ok(())) => 0,
        Some(Err(e)) => errno_for_memobj_err(e),
        None => Status::Invalid.to_syscall_ret(),
    }
}

// ── Cap<IoRing> typed handlers ────────────────────────────────────────────

/// Width in bytes of the phys-addr out-blob for SYS_RING_SETUP.
const IORING_PHYS_OUT_BYTES: usize = 8;

pub(crate) fn errno_for_ioring_err(e: azos_ipc::io_ring::IoRingCapError) -> i64 {
    use azos_abi::error::Status;
    use azos_caps::cap::CapError;
    use azos_ipc::io_ring::IoRingCapError;
    // Every typed refusal in this file reaches the recorder here — the one
    // choke point all twelve of these functions share. `Contained` is filtered
    // inside `note_typed_denial`, not here.
    if let IoRingCapError::Cap(c) = e {
        note_typed_denial(azos_abi::cap::ty::IORING, c);
    }
    match e {
        IoRingCapError::Cap(CapError::Stale | CapError::Revoked) => Status::CapStale.to_syscall_ret(),
        IoRingCapError::Cap(CapError::WrongKind) => Status::CapKind.to_syscall_ret(),
        IoRingCapError::Cap(CapError::MissingPerms) => Status::CapPerms.to_syscall_ret(),
        IoRingCapError::Cap(CapError::Contained) => Status::Again.to_syscall_ret(),
        IoRingCapError::Cap(CapError::NoSpace) => Status::TableFull.to_syscall_ret(),
        IoRingCapError::NoMem => Status::NoMemory.to_syscall_ret(),
        IoRingCapError::Closed => Status::BadHandle.to_syscall_ret(),
        IoRingCapError::Full => Status::TableFull.to_syscall_ret(),
        // SubmitError reuses Io (the underlying integer status is
        // not surfaced through errno; userspace polls the CQ for
        // per-op results in the same way as legacy io_ring_submit).
        IoRingCapError::SubmitError(_) => Status::Io.to_syscall_ret(),
        // Nothing ran: drain the CQ and submit again.
        IoRingCapError::CqFull => Status::Busy.to_syscall_ret(),
        IoRingCapError::ReservedTail => Status::Invalid.to_syscall_ret(),
    }
}

/// The unmap `io_ring_destroy_mapped_ref` runs for a ring page that
/// `SYS_RING_SETUP` mapped: its record and leaf, and the address they held.
/// Runs in the owner's context, the only one the destroy lets through for a
/// mapped ring. The ring keeps its address across an `exec`, so the record is
/// released only when it is this ring's page.
fn unmap_ring_page(va: usize, phys: usize) {
    crate::phys_map::unmap_user(va, phys, 1);
}

/// Undo a ring-3 create that could not complete: the ring, its mapping if one
/// was recorded, and the capability. The caller hands back `code`.
fn ioring_create_rollback(
    tid: u32,
    cap: azos_caps::cap::Cap<azos_caps::cap::targets::IoRing>,
    r: u32,
    code: i64,
) -> i64 {
    let _ = azos_ipc::io_ring::io_ring_destroy_mapped_ref(r, tid, unmap_ring_page);
    let _ = azos_caps::cap_store::with_table(tid, |t| t.delete(cap));
    code
}

/// `a1` and `a2` of `SYS_RING_SETUP` and `SYS_RING_ENTER` are zero, the two
/// calls whose unread registers are refused rather than ignored, so a later
/// version can give them a meaning. Checked before anything is allocated or
/// resolved. Canary `ring-args-ignored-canary`: any value passes.
#[inline(always)]
fn ring_args_zero(a1: u64, a2: u64) -> bool {
    a1 | a2 == 0 || cfg!(feature = "ring-args-ignored-canary")
}

/// `SYS_RING_SETUP`'s registers: `a1` the mobility class (only pinned is
/// served), `a2` zero.
#[inline(always)]
fn ring_setup_args_ok(a1: u64, a2: u64) -> bool {
    (azos_abi::mobility::served(a1) && a2 == 0) || cfg!(feature = "ring-args-ignored-canary")
}

/// `SYS_RING_SETUP`: a0=out_ptr, a1=a2=0. Allocates a ring, grants a
/// `Cap<IoRing>` into the caller's cap-table and writes one `u64 LE` to
/// `out_ptr`. Returns the raw cap handle (`i64` > 0) on success, or `-Status`.
///
/// **Ring 3 receives the user virtual address of the ring page**, mapped into
/// its own address space user RW and never executable, as a physical range
/// placed in the mmap area (`crate::phys_map`). The layout
/// at that address is `io_ring::IoRing`, pinned by its offset assertions. The
/// mapping goes with the ring: `SYS_IORING_DESTROY_TYPED` unmaps it and gives
/// the address back before the page is freed, and a task that exits with the
/// ring gets its page freed by the exit hook while its address space, whose
/// record clears the leaf without a free, is discarded. A fork does not give
/// the child the range, so a child never shares the page; the address its
/// runtime still holds lies above the child's mmap cursor, and nothing the
/// child maps lands there. The ring keeps its address across an `exec`, and its
/// destroy then releases nothing of the new image's. `NoMemory`
/// when the page cannot be mapped, `Fault` when the address cannot be
/// written; either way the ring and its capability are undone.
///
/// A kernel caller receives the physical address, as before.
///
/// **Why ring 3 never receives the physical address (W3-F6):** it hands an
/// attacker a known-valid physical frame to feed to any syscall that takes
/// one, and leaks the PMM layout. Until the page was mapped ring 3 received
/// zero here.
pub fn sys_ioring_create_typed(out_ptr: u64, a1: u64, a2: u64) -> i64 {
    use azos_abi::error::Status;
    if out_ptr == 0 || !ring_setup_args_ok(a1, a2) {
        return Status::Invalid.to_syscall_ret();
    }
    // The process owns and holds it, not the thread.
    let tid = azos_sched::current_proc_tid();
    let (cap, r, phys_addr) = match azos_ipc::io_ring::io_ring_create_cap_ref(tid) {
        Ok(v) => v,
        Err(e) => return errno_for_ioring_err(e),
    };
    if azos_sched::current_user_pt() == 0 {
        let buf = phys_addr.to_le_bytes();
        unsafe {
            core::ptr::copy_nonoverlapping(buf.as_ptr(), out_ptr as *mut u8, IORING_PHYS_OUT_BYTES);
        }
        return cap.raw().as_raw() as i64;
    }
    let grant = crate::phys_map::Grant { pa: phys_addr as usize, pages: 1, write: true, mem: azos_arch_api::MemType::WB };
    let Some(va) = crate::phys_map::map_user(&grant) else {
        return ioring_create_rollback(tid, cap, r, Status::NoMemory.to_syscall_ret());
    };
    if azos_ipc::io_ring::io_ring_record_user_va(r, tid, va).is_err() {
        // Unreachable for a ring this call created: nothing else can destroy
        // it or record a mapping for it. The PTE is removed here because the
        // rollback's destroy does not know of an unrecorded one.
        unmap_ring_page(va, phys_addr as usize);
        return ioring_create_rollback(tid, cap, r, Status::NoMemory.to_syscall_ret());
    }
    let buf = (va as u64).to_le_bytes();
    if azos_sched::UserSlice::<u8>::new(out_ptr, IORING_PHYS_OUT_BYTES).write_from(&buf[..IORING_PHYS_OUT_BYTES]).is_err() {
        return ioring_create_rollback(tid, cap, r, Status::Fault.to_syscall_ret());
    }
    cap.raw().as_raw() as i64
}

/// `SYS_RING_ENTER`: a0=cap_handle, a1=a2=0. Executes the pending SQEs
/// through the kernel's op table and returns how many completed
/// (≥ 0), `Busy` when an entry was pending and the CQ had no room for its
/// completion (nothing ran), or `-Status` for the capability. A refused entry
/// completes: its CQE carries `io_ring::CQE_F_REFUSED` and the errno, and the
/// submit still counts it.
///
/// **The capability is resolved without the containment step; containment is
/// per entry.** Resolving through `get` refused the whole submit with `Again`
/// while contained, so a batch of sensor reads stopped with the writes. Each
/// write entry is refused in `io_ring::dispatch_sqe` instead, with the typed
/// call's code in its completion, and reads keep running.
/// Deciding per entry, as the entry is copied off the page, leaves no gap
/// between a batch inspected and a batch executed for ring 3 to rewrite.
///
/// **The pass runs after the table hold, never inside it.** Each entry's
/// capability check reads the owner's table through `cap_store::with_table`,
/// which USED TO be this task's table unconditionally — sound only while a
/// capability could never leave the task that minted it. Decision 38 allows
/// a capability MOVE, so `tid` here and the ring's
/// recorded owner can now differ; `io_ring_submit_ref` takes `tid` explicitly
/// and refuses before dispatch when they do (see its doc) —
/// otherwise a moved `Cap<IoRing>` would run this task's batch authorized
/// against a DIFFERENT task's capabilities. A pass inside this hold would
/// also take the same lock again and never return, and would run every
/// driver call of the batch with preemption off, which the GPIO handlers
/// above keep out of the hold for the same reason. So the reference is
/// resolved in one hold, and `io_ring_submit_ref` — which compares its
/// generation under the ring table's lock — runs with none.
pub fn sys_ioring_submit_typed(cap_raw: u64, a1: u64, a2: u64) -> i64 {
    use azos_abi::cap::{CapHandle, CapPerms};
    use azos_abi::error::Status;
    use azos_caps::cap::{targets::IoRing, Cap};
    use azos_ipc::io_ring::IoRingCapError;

    if !ring_args_zero(a1, a2) {
        return Status::Invalid.to_syscall_ret();
    }

    let cap: Cap<IoRing> = Cap::from_raw(CapHandle::from_raw(cap_raw as u32));
    // The process owns and holds it, not the thread.
    let tid = azos_sched::current_proc_tid();
    let r = match azos_caps::cap_store::with_table(tid, |table| {
        table.get_op_uncontained(cap, CapPerms::WRITE, class_op(ty::IORING, CLASS_WRITE))
    }) {
        Some(Ok(r)) => r,
        Some(Err(e)) => return errno_for_ioring_err(IoRingCapError::Cap(e)),
        None => return Status::Invalid.to_syscall_ret(),
    };
    // `tid` — the task that actually resolved `cap` through its OWN table
    // above, not the ring's creator — closes the moved-ring hole: a `Cap<IoRing>`
    // reaching here by a capability MOVE (decision 38) would otherwise let
    // `io_ring_submit_ref` authorize every device op in the batch against the
    // ring's original owner's capabilities instead of this caller's. See that
    // function's doc.
    match azos_ipc::io_ring::io_ring_submit_ref(tid, r) {
        Ok(n) => n as i64,
        Err(e) => errno_for_ioring_err(e),
    }
}

/// `SYS_IORING_DESTROY_TYPED`: a0=cap_handle. Unmaps the ring page from
/// the caller, frees the ring + its backing page **and revokes the cap**
/// (W3-F5) — see `io_ring::io_ring_destroy_cap` for why leaving it live let a
/// stale cap drive the next task that received the recycled ring id. Returns
/// `BadHandle` if a submit pass is in flight on the ring (retry), or if the page is
/// mapped and the caller is not the ring's owner.
///
/// Resolved without containment, as a release.
/// Shaped like `SYS_MO_UNMAP`: the capability is resolved in one hold
/// of the caller's table, the page is unmapped and freed outside it
/// (`io_ring_destroy_mapped_ref`: unmap first, free after), and the capability
/// is revoked in a second hold. Between the two holds only this task writes
/// its table, and `revoke` compares the slot generation, so it cannot revoke
/// a different capability.
pub fn sys_ioring_destroy_typed(cap_raw: u64) -> i64 {
    use azos_abi::cap::{CapHandle, CapPerms};
    use azos_abi::error::Status;
    use azos_caps::cap::{targets::IoRing, Cap};
    use azos_ipc::io_ring::IoRingCapError;

    let cap: Cap<IoRing> = Cap::from_raw(CapHandle::from_raw(cap_raw as u32));
    // The process owns and holds it, not the thread.
    let tid = azos_sched::current_proc_tid();
    let r = match azos_caps::cap_store::with_table(tid, |table| {
        table.get_op_uncontained(cap, CapPerms::WRITE, class_op(ty::IORING, CLASS_CTL))
    }) {
        Some(Ok(r)) => r,
        Some(Err(e)) => return errno_for_ioring_err(IoRingCapError::Cap(e)),
        None => return Status::Invalid.to_syscall_ret(),
    };
    if let Err(e) = azos_ipc::io_ring::io_ring_destroy_mapped_ref(r, tid, unmap_ring_page) {
        return errno_for_ioring_err(e);
    }
    let _ = azos_caps::cap_store::with_table(tid, |table| table.delete(cap));
    0
}
