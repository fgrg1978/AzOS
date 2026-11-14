// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `Cap<Domain>`: the handle a spawn gives its caller for the child's Domain
//! (`ty::DOMAIN`) and the ops behind it. Every build that spawns mints it and
//! stops a Domain through it (`SYS_STOP`); Kconfig `DOMAIN_CAP` adds the ops
//! that describe and narrow the Domain (`DOMAIN_INFO`, `DOMAIN_NARROW`).
//!
//! The handle's resource is the Domain's key, so it resolves only while that
//! Domain is the one the key names ([`azos_sched::domain::held`]): a Domain
//! that ended answers `Stale`, and so does a slot another Domain has taken
//! since. Holding the handle with the right rights is the whole authority: no
//! ancestry is looked at, except in `DOMAIN_CHILD_CAP`, which only a caller
//! hosting a foreign program has, and which mints a Domain's handle once.

use azos_abi::cap::{ty, CapHandle, CapPerms};
use azos_abi::error::Status;
use azos_abi::ushell::{stop_args_ok, StopReason, KILL_FORCE, KILL_SUBTREE};
use azos_abi::invoke::{
    CLASS_CTL, DOMAIN_INFO, DOMAIN_INFO_F_SECURITY_BOUNDARY, DOMAIN_NARROW, DOMAIN_NARROW_NO_ENDPOINTS,
    DOMAIN_NARROW_NO_PORTS,
};
use azos_ipc::cap::{targets, Cap, CapError};
use azos_sched::domain::{self, Key};

use crate::invoke::{class_op, errno_cap, Call};

/// Give `me` a handle to the Domain of the task `child` (`READ | WRITE`, no
/// `DUP`, no `TRANSFER`: a handle is lent by a derive the parent chooses to
/// make), and mark the Domain as given its one relationship handle, so
/// `DOMAIN_CHILD_CAP` mints none after it. `None` when `child` has no Domain
/// or `me`'s table is full. Canary `spawn-mint-unclaimed-canary`: the Domain
/// is left unmarked.
pub(crate) fn mint(me: u32, child: u32) -> Option<CapHandle> {
    let key = azos_sched::idx_for_tid(child).map_or(domain::NONE, azos_sched::task_domain);
    if key == domain::NONE {
        return None;
    }
    if !cfg!(feature = "spawn-mint-unclaimed-canary") {
        let _ = domain::claim_handle(key);
    }
    azos_ipc::cap_store::grant::<targets::Domain>(me, CapPerms::RW, key).map(|c| c.raw())
}

/// The Domain the handle `raw` names in `tid`'s table, with `need` rights, for
/// the op `op`. The refusal is the errno, recorded as a typed denial.
pub(crate) fn resolve(tid: u32, raw: u32, need: CapPerms, op: u16) -> Result<Key, i64> {
    let cap: Cap<targets::Domain> = Cap::from_raw(CapHandle::from_raw(raw));
    let r = azos_ipc::cap_store::read_table(tid, |t| t.get_op(cap, need, op)).unwrap_or(Err(CapError::Stale));
    // Canary `domain-cap-no-gen-check-canary`: the handle names its slot, whoever holds it now.
    #[cfg(feature = "domain-cap-no-gen-check-canary")]
    let r = r.map(|key| domain::key_at(domain::index(key)));
    let e = match r {
        Ok(key) if domain::held(key) => return Ok(key),
        Ok(_) => CapError::Stale,
        Err(e) => e,
    };
    crate::handlers::note_typed_denial_for(tid, ty::DOMAIN, e);
    Err(errno_cap(e))
}

/// Does the caller host a foreign program's process model: a Linux task, or
/// a thread that registered a foreign entry (the test `SYS_FOREIGN_FORK`
/// makes)? A native program has no fork, so it has no child no spawn gave a
/// handle for. Canary `child-cap-any-caller-canary`: every caller does;
/// canary `child-cap-linux-only-canary`: the foreign entry is not asked.
#[cfg(any(feature = "linux-abi", feature = "domain-child-cap-canary"))]
fn hosts_foreign_children() -> bool {
    #[cfg(feature = "personality-foreign")]
    if !cfg!(feature = "child-cap-linux-only-canary") && azos_sched::foreign::current_entry() != 0 {
        return true;
    }
    cfg!(feature = "child-cap-any-caller-canary") || azos_sched::scheduler::current_is_linux()
}

/// `DOMAIN_CHILD_CAP`: a handle to the Domain of `tid`, a child of `me` (its
/// parent now: the task that forked it, or the subreaper that adopted it),
/// minted once. Only a caller that hosts a foreign program has it
/// ([`hosts_foreign_children`]); any other caller, and a build without the
/// Linux personality, answers `Invalid` before `tid` is looked at. Absent, not
/// a child, and a task of the caller's own Domain answer alike (`NoTask`); a
/// Domain already given its handle (by this op or by a `SPAWN_F_DOMAIN_CAP`
/// spawn, closed since or not, to this caller or to a parent the child had
/// before it was adopted) is `Denied`. Canary `child-cap-ancestry-canary`:
/// any ancestor within the bound mints; canary `child-cap-remint-canary`: the
/// mark is not asked.
#[cfg(any(feature = "linux-abi", feature = "domain-child-cap-canary"))]
pub(crate) fn child_cap(me: u32, tid: u64) -> i64 {
    if !hosts_foreign_children() {
        return Status::Invalid.to_syscall_ret();
    }
    let esrch = Status::NoTask.to_syscall_ret();
    let Ok(tid) = u32::try_from(tid) else { return esrch };
    let own = azos_sched::idx_for_tid(me).map(azos_sched::task_domain);
    let Some(theirs) = azos_sched::idx_for_tid(tid).map(azos_sched::task_domain) else { return esrch };
    let related = if cfg!(feature = "child-cap-ancestry-canary") {
        azos_sched::scheduler::task_is_ancestor(me, tid)
    } else {
        azos_sched::scheduler::parent_of_tid(tid) == me
    };
    if tid == me || theirs == domain::NONE || Some(theirs) == own || !related {
        return esrch;
    }
    if !domain::claim_handle(theirs) && !cfg!(feature = "child-cap-remint-canary") {
        return Status::Denied.to_syscall_ret();
    }
    match azos_ipc::cap_store::grant::<targets::Domain>(me, CapPerms::RW, theirs) {
        Some(c) => i64::from(c.raw().as_raw()),
        None => {
            domain::unclaim_handle(theirs);
            Status::TableFull.to_syscall_ret()
        }
    }
}

/// The Domain `SYS_STOP` is asked to stop: the handle `handle` names in
/// `tid`'s table, which must carry `WRITE`. A handle to the caller's own
/// Domain is `Invalid` (a task does not stop itself this way) and a word that
/// is no handle `CapStale`, with or without Kconfig DOMAIN_CAP. Canary
/// `alert-any-domain-canary`: the rights are not asked. Canary
/// `alert-needs-domain-cap-canary`: a build without DOMAIN_CAP cannot stop.
pub(crate) fn resolve_alert(tid: u32, handle: u64) -> Result<Key, i64> {
    if cfg!(feature = "alert-needs-domain-cap-canary") && !azos_limits::DOMAIN_CAP {
        return Err(Status::Unsupported.to_syscall_ret());
    }
    let Ok(raw) = u32::try_from(handle) else { return Err(Status::CapStale.to_syscall_ret()) };
    let need = if cfg!(feature = "alert-any-domain-canary") { CapPerms::NONE } else { CapPerms::WRITE };
    let key = resolve(tid, raw, need, class_op(ty::DOMAIN, CLASS_CTL))?;
    if azos_sched::idx_for_tid(tid).map(azos_sched::task_domain) == Some(key) {
        return Err(Status::Invalid.to_syscall_ret());
    }
    Ok(key)
}

/// `SYS_STOP`: see `azos_abi::syscall_nr::SYS_STOP`. The reason is checked
/// against the native table before the handle is looked at, and goes into every
/// target's stop record. Canary `stop-reason-unrecorded-canary`: every stop is
/// recorded as `OPERATOR`.
pub fn sys_stop(handle: u64, how: u64, reason: u64, flags: u64, a4: u64) -> i64 {
    let einval = Status::Invalid.to_syscall_ret();
    let Some(reason) = StopReason::from_word(reason) else { return einval };
    if !stop_args_ok(how, flags, a4) {
        return einval;
    }
    let me = azos_sched::current_task_tid();
    let key = match resolve_alert(me, handle) {
        Ok(k) => k,
        Err(e) => return e,
    };
    let reason = if cfg!(feature = "stop-reason-unrecorded-canary") { StopReason::OPERATOR } else { reason };
    match azos_sched::scheduler::domain_stop(key, flags & KILL_SUBTREE != 0, how == KILL_FORCE, reason) {
        0 => Status::NoTask.to_syscall_ret(),
        n => n as i64,
    }
}

/// `SYS_CAP_CLOSE` of a Domain handle: the slot is let go, and with the
/// table's last `READ` handle to the Domain the port bindings made through it
/// go too (`cap_store::close`). The Domain itself is untouched (closing is not
/// stopping), and a handle to a Domain that has ended is closed like any other.
pub(crate) fn close(raw: CapHandle) -> i64 {
    let tid = azos_sched::current_task_tid();
    if azos_ipc::cap_store::close(tid, raw, ty::DOMAIN).is_some() {
        return 0;
    }
    crate::handlers::note_typed_denial_for(tid, ty::DOMAIN, CapError::Stale);
    Status::CapStale.to_syscall_ret()
}

/// The ops on a `ty::DOMAIN` handle: none without Kconfig DOMAIN_CAP.
pub(crate) fn domain_op(c: &mut Call) -> i64 {
    if !azos_limits::DOMAIN_CAP {
        return Status::Unsupported.to_syscall_ret();
    }
    let need = match c.op {
        DOMAIN_INFO => CapPerms::READ,
        DOMAIN_NARROW => CapPerms::WRITE,
        _ => return Status::Invalid.to_syscall_ret(),
    };
    let key = match resolve(c.tid, c.handle, need, c.op) {
        Ok(k) => k,
        Err(e) => return e,
    };
    if c.op == DOMAIN_NARROW {
        return narrow(key, c.w);
    }
    let Some(i) = domain::info(key) else { return Status::CapStale.to_syscall_ret() };
    let (used, limit) = domain::used_limit(key);
    let flags = if i.security_boundary { DOMAIN_INFO_F_SECURITY_BOUNDARY } else { 0 };
    c.rep[..4].copy_from_slice(&[
        u64::from(i.live) | u64::from(i.depth) << 32,
        u64::from(used) | u64::from(limit) << 32,
        flags | u64::from(i.partition_id) << 32,
        u64::from(i.owner_root),
    ]);
    c.nrep = 4;
    0
}

/// [`DOMAIN_NARROW`] on the Domain `key`: `w0` the bits to forbid, `w1` the
/// MemObj ceiling, `w2` the page limit.
fn narrow(key: Key, w: [u64; azos_abi::ipc_msg::MSG_WORDS_MAX]) -> i64 {
    use domain::{Narrow, NarrowError};
    let known = DOMAIN_NARROW_NO_ENDPOINTS | DOMAIN_NARROW_NO_PORTS;
    let (Ok(ceiling), Ok(pages)) = (u32::try_from(w[1]), u32::try_from(w[2])) else {
        return Status::Invalid.to_syscall_ret();
    };
    if w[0] & !known != 0 {
        return Status::Invalid.to_syscall_ret();
    }
    let n = Narrow {
        no_endpoints: w[0] & DOMAIN_NARROW_NO_ENDPOINTS != 0,
        no_ports: w[0] & DOMAIN_NARROW_NO_PORTS != 0,
        memobj_max_pages: ceiling,
        pages,
    };
    match domain::narrow(key, n) {
        Ok(()) => 0,
        Err(NarrowError::Widen) => Status::Denied.to_syscall_ret(),
        Err(NarrowError::NoDomain) => Status::CapStale.to_syscall_ret(),
    }
}
