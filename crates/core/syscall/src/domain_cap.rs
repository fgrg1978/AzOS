// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Resolves only while [`domain::held`] still names that key. End ops keep the key as stored. Rights are the authority, except `DOMAIN_CHILD_CAP`.

use azos_abi::cap::{ty, CapHandle, CapPerms};
use azos_abi::error::Status;
use azos_abi::ushell::{stop_args_ok, StopReason, KILL_FORCE, KILL_SUBTREE};
use azos_abi::invoke::{
    CLASS_ADMIN, CLASS_CTL, DOMAIN_INFO, DOMAIN_WAIT, DOMAIN_INFO_F_SECURITY_BOUNDARY, DOMAIN_NARROW, DOMAIN_NARROW_NO_ENDPOINTS,
    DOMAIN_NARROW_NO_PORTS,
};
use azos_caps::cap::{targets, Cap, CapError};
use azos_sched::domain::{self, Key};

use crate::invoke::{class_op, errno_cap, Call};

/// One relationship handle, so `DOMAIN_CHILD_CAP` mints none after. Canary `spawn-mint-unclaimed-canary`: the Domain is left unmarked.
pub(crate) fn mint(me: u32, child: u32) -> Option<CapHandle> {
    let key = azos_sched::idx_for_tid(child).map_or(domain::NONE, azos_sched::task_domain);
    if key == domain::NONE {
        return None;
    }
    if !cfg!(feature = "spawn-mint-unclaimed-canary") {
        let _ = domain::claim_handle(key);
    }
    azos_caps::cap_store::grant::<targets::Domain>(me, CapPerms::RW, key).map(|c| c.raw())
}

/// Refusal is the errno of a typed denial.
pub(crate) fn resolve(tid: u32, raw: u32, need: CapPerms, op: u16) -> Result<Key, i64> {
    let cap: Cap<targets::Domain> = Cap::from_raw(CapHandle::from_raw(raw));
    let r = azos_caps::cap_store::read_table(tid, |t| t.get_op(cap, need, op)).unwrap_or(Err(CapError::Stale));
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

/// The stored key, including after the Domain ended, so a reused slot is not this one.
fn resolve_end(tid: u32, raw: u64, need: CapPerms, op: u16) -> Result<Key, i64> {
    let r = match u32::try_from(raw) {
        Ok(raw) => {
            let cap: Cap<targets::Domain> = Cap::from_raw(CapHandle::from_raw(raw));
            azos_caps::cap_store::read_table(tid, |t| t.get_op(cap, need, op)).unwrap_or(Err(CapError::Stale))
        }
        Err(_) => Err(CapError::Stale),
    };
    r.map_err(|e| {
        crate::handlers::note_typed_denial_for(tid, ty::DOMAIN, e);
        errno_cap(e)
    })
}

/// Only the child of the Domain this handle names. Canary `wait-any-domain-canary`: any child's notice answers.
/// Canary `wait-needs-domain-cap-canary`: a build without DOMAIN_CAP refuses.
pub(crate) fn wait(c: &mut Call) -> i64 {
    if cfg!(feature = "wait-needs-domain-cap-canary") && !azos_limits::DOMAIN_CAP {
        return Status::Unsupported.to_syscall_ret();
    }
    if c.w[1..4].iter().any(|&x| x != 0) {
        return Status::Invalid.to_syscall_ret();
    }
    let key = match resolve_end(c.tid, u64::from(c.handle), CapPerms::READ, c.op) {
        Ok(k) => k,
        Err(e) => return e,
    };
    let taken = crate::handlers::domain_wait(c.w[0], false, |me| {
        if cfg!(feature = "wait-any-domain-canary") {
            return azos_sched::take_exit_note(me).ok_or(azos_sched::WaitpidMiss::NotYet);
        }
        azos_sched::take_exit_note_of_domain(me, key)
    });
    match taken {
        Ok((child, code)) => {
            c.rep[0] = u64::from(code as u32);
            c.nrep = 1;
            i64::from(child)
        }
        Err(e) => e,
    }
}

/// The supervisor hook checks the caller spawned it. Canary `give-up-by-tid-canary`: the word is the dead child's task id.
pub(crate) fn give_up(tid: u32, w0: u64) -> i64 {
    let key = if cfg!(feature = "give-up-by-tid-canary") {
        let child = u32::try_from(w0).unwrap_or(0);
        azos_sched::idx_for_tid(child).map_or(domain::NONE, azos_sched::task_domain)
    } else {
        match resolve_end(tid, w0, CapPerms::WRITE, class_op(ty::DOMAIN, CLASS_ADMIN)) {
            Ok(k) => k,
            Err(e) => return e,
        }
    };
    crate::ushell::sys_sup_give_up(tid, key)
}

/// A native program has no child a spawn did not hand a handle for. Canary `child-cap-any-caller-canary`: every caller does.
/// Canary `child-cap-linux-only-canary`: the foreign entry is not asked.
#[cfg(any(feature = "personality-linux", feature = "domain-child-cap-canary"))]
fn hosts_foreign_children() -> bool {
    #[cfg(feature = "personality-foreign")]
    if !cfg!(feature = "child-cap-linux-only-canary") && azos_sched::foreign::current_entry() != 0 {
        return true;
    }
    cfg!(feature = "child-cap-any-caller-canary") || azos_sched::scheduler::current_is_linux()
}

/// Once, and only for a caller hosting a foreign program. An ended unreaped child gets the Domain `DOMAIN_WAIT` takes.
/// Canary `child-cap-ancestry-canary`: any ancestor within the bound mints.
/// Canary `child-cap-remint-canary`: the mark is not asked.
/// Canary `child-cap-live-only-canary`: an ended child gets none.
#[cfg(any(feature = "personality-linux", feature = "domain-child-cap-canary"))]
pub(crate) fn child_cap(me: u32, tid: u64) -> i64 {
    if !hosts_foreign_children() {
        return Status::Invalid.to_syscall_ret();
    }
    let esrch = Status::NoTask.to_syscall_ret();
    let Ok(tid) = u32::try_from(tid) else { return esrch };
    let own = azos_sched::idx_for_tid(me).map(azos_sched::task_domain);
    let Some(theirs) = azos_sched::idx_for_tid(tid).map(azos_sched::task_domain) else {
        if tid == me || cfg!(feature = "child-cap-live-only-canary") {
            return esrch;
        }
        // A child that ended and is not reaped: the handle names its Domain for the wait.
        let Some(key) = azos_sched::exit_note_domain(azos_sched::current_proc_tid(), tid) else { return esrch };
        return match azos_caps::cap_store::grant::<targets::Domain>(me, CapPerms::RW, key) {
            Some(h) => i64::from(h.raw().as_raw()),
            None => Status::TableFull.to_syscall_ret(),
        };
    };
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
    match azos_caps::cap_store::grant::<targets::Domain>(me, CapPerms::RW, theirs) {
        Some(c) => i64::from(c.raw().as_raw()),
        None => {
            domain::unclaim_handle(theirs);
            Status::TableFull.to_syscall_ret()
        }
    }
}

/// The caller's own Domain is `Invalid`. Canary `alert-any-domain-canary`: the rights are not asked.
/// Canary `alert-needs-domain-cap-canary`: a build without DOMAIN_CAP cannot stop.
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

/// Reason is checked before the handle, and stored on every target. Canary `stop-reason-unrecorded-canary`: every stop is recorded as `OPERATOR`.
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

/// Closing drops port bindings with the last `READ`. It does not stop the Domain.
pub(crate) fn close(raw: CapHandle) -> i64 {
    let tid = azos_sched::current_task_tid();
    if azos_caps::cap_store::close(tid, raw, ty::DOMAIN).is_some() {
        return 0;
    }
    crate::handlers::note_typed_denial_for(tid, ty::DOMAIN, CapError::Stale);
    Status::CapStale.to_syscall_ret()
}


pub(crate) fn domain_op(c: &mut Call) -> i64 {
    if c.op == DOMAIN_WAIT {
        return wait(c);
    }
    if !azos_limits::DOMAIN_CAP {
        return Status::Unsupported.to_syscall_ret();
    }
    let need = match c.op {
        DOMAIN_INFO => CapPerms::READ,
        DOMAIN_NARROW => CapPerms::WRITE,
        _ => return crate::invoke::UNKNOWN_OP,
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
