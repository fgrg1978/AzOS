// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Calls on the capability itself: info, close, derive, revoke.

use azos_abi::cap::{ty, CapHandle, CapPerms, CapType};
use azos_abi::error::Status;
use azos_abi::syscall_nr::{CAP_REVOKE_PENDING, CAP_INFO_ENDPOINT, CAP_INFO_LAUNCH, CAP_INFO_LOOKUP, CAP_INFO_QUERY, CAP_INFO_VICTIM, CAP_INFO_SWAP};

pub(crate) use azos_caps::cap_store::{close_lease, derive_lease, domain_key_of, revoke_confirmed, RevokeError};
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
pub(crate) use azos_caps::cap_store::copy_lease;

use azos_caps::cap::CapError;
use crate::dispatch::SyscallOut;
use crate::invoke::errno_cap;

/// The handle a word `tid` presents names. One that names none is a guess or a word of another Domain, and is recorded like any other
/// refusal: canary (mutant `guessed-word-unrecorded`).
#[inline]
pub fn open_handle(tid: u32, w: u64) -> Result<CapHandle, i64> {
    peek_handle(tid, w).ok_or_else(|| no_handle(tid, w))
}

/// [`open_handle`] for a caller that records the refusal itself, or asks whether a word is a handle at all.
#[inline]
pub fn peek_handle(tid: u32, w: u64) -> Option<CapHandle> {
    azos_caps::cap_store::open_handle(tid, w)
}

#[cold]
#[inline(never)]
fn no_handle(tid: u32, w: u64) -> i64 {
    let named = wire_kind(w).and_then(CapType::from_raw).unwrap_or(CapType::NULL);
    crate::handlers::note_typed_denial_for(tid, named, CapError::Stale);
    Status::CapStale.to_syscall_ret()
}

/// The handle a word names, not opened: of a sealed one only the kind says something.
pub(crate) fn unopened_handle(w: u64) -> Option<CapHandle> {
    CapHandle::from_wire(w)
}

/// The visible type tag, with the register width checked before dispatch.
pub(crate) fn wire_kind(w: u64) -> Option<u8> {
    unopened_handle(w).map(|h| h.kind())
}

pub use azos_caps::cap_store::seal_handle;

/// A kernel handle as the word a startup `RoleEntry` carries until `seal_role_word` runs for the child. Never reaches ring 3.
#[inline]
pub(crate) fn raw_role_word(h: CapHandle) -> u64 {
    h.to_wire()
}

/// The kernel handle of a `RoleEntry` word not yet sealed, in the table of the child that holds it.
#[inline]
pub(crate) fn raw_role_handle(w: u64) -> Option<CapHandle> {
    CapHandle::from_wire(w)
}

/// The word ring 3 of `tid` reads for a `RoleEntry` word not yet sealed.
#[inline]
pub(crate) fn seal_role_word(tid: u32, w: u64) -> Option<u64> {
    raw_role_handle(w).map(|h| seal_handle(tid, h))
}

/// The capability entry delivered to the receiver of an IPC transfer.
pub(crate) fn seal_cap_desc(receiver_tid: u32, h: CapHandle) -> azos_abi::ipc_msg::CapDesc {
    use azos_abi::ipc_msg::{CapDesc, CAP_MODE_MOVE, CAP_MODE_SAME_RIGHTS};
    CapDesc { handle: seal_handle(receiver_tid, h), mode: CAP_MODE_MOVE | CAP_MODE_SAME_RIGHTS, _pad: 0, rights: 0, _pad2: 0, expiry_ns: 0 }
}

/// A sealed handle returned in the syscall result register.
#[inline]
pub(crate) fn seal_ret(tid: u32, h: CapHandle) -> i64 {
    if cfg!(feature = "cap-seal-skipped-canary") {
        return h.to_ret();
    }
    CapHandle::ret_word(seal_handle(tid, h))
}

/// [`open_handle`] in a handler that returns the syscall word itself.
macro_rules! handle_or_return {
    ($w:expr) => {
        match $crate::caps::open_handle(azos_sched::current_task_tid(), $w) {
            Ok(h) => h,
            Err(e) => return e,
        }
    };
}
pub(crate) use handle_or_return;

/// `SYS_CAP_INFO`: see the number's doc.
pub(crate) fn sys_cap_info(h: u64, query: u64, a2: u64, a3: u64, out: &mut SyscallOut) -> i64 {
    match query {
        CAP_INFO_LOOKUP => crate::handlers::sys_cap_lookup(a2, a3),
        CAP_INFO_ENDPOINT => crate::named_cap::sys_lookup(h, a2, a3),
        CAP_INFO_LAUNCH => crate::exec_grant::sys_lookup(h, a2),
        CAP_INFO_VICTIM => crate::victim_cap::sys_lookup(a2, a3),
        CAP_INFO_SWAP => crate::swap_ctl::sys_lookup(h, a2),
        CAP_INFO_QUERY => {
            let handle = handle_or_return!(h);
            let tid = azos_sched::current_task_tid();
            let got = azos_caps::cap_store::read_table(tid, |t| {
                let (ty, perms, r) = t.peek_raw(handle)?;
                let badge = t.ext_of(handle).map_or(0, |e| e.badge);
                let above = t.dir_rights(handle).map_or(0, azos_abi::cap::DirRights::above);
                let expiry = t.warrant_of(handle).map_or(0, |w| w.expiry_ns);
                // Its server's word for the endpoint: who may only call learns nothing.
                let endpoint = if ty == azos_abi::cap::ty::ENDPOINT && perms.contains(CapPerms::READ) {
                    azos_ipc::endpoint::word_of_ref(r)
                } else {
                    0
                };
                Some((ty, perms, above, badge, expiry, endpoint))
            })
            .flatten();
            match got {
                Some((ty, perms, above, badge, expiry, endpoint)) => {
                    out.set_no_cap([badge as u64, expiry, endpoint, 0, 0]);
                    i64::from(ty.raw()) | i64::from(perms.bits()) << 8 | i64::from(above) << 16
                }
                None => Status::CapStale.to_syscall_ret(),
            }
        }
        _ => UNKNOWN_QUERY,
    }
}

/// The answer to a `SYS_CAP_INFO` query this kernel does not have (a newer
/// minor's, or none): `Unsupported`. Canary `cap-info-unknown-invalid-canary`:
/// `Invalid`.
pub(crate) const UNKNOWN_QUERY: i64 = if cfg!(feature = "cap-info-unknown-invalid-canary") {
    Status::Invalid.to_syscall_ret()
} else {
    Status::Unsupported.to_syscall_ret()
};

/// `SYS_CAP_CLOSE`: release what the handle names, by its type, and revoke it.
pub(crate) fn sys_cap_close(h: u64) -> i64 {
    let Some(kind) = wire_kind(h) else { return Status::CapStale.to_syscall_ret() };
    match azos_abi::cap::CapType::from_raw(kind) {
        Some(ty::IORING) => crate::ipc_handlers::sys_ioring_destroy_typed(h),
        Some(ty::PORT) => crate::ipc_handlers::sys_port_destroy_typed(h),
        Some(ty::SHM) => crate::ipc_handlers::sys_shm_close_typed(h),
        _ => crate::handlers::sys_close_typed(h),
    }
}

/// Close the capability `w` of the running task, which could not be told of it. A type no call closes is revoked, and one that was taken
/// back is left to its sweep.
pub(crate) fn close_unnamed(w: u64) {
    if sys_cap_close(w) < 0 {
        let tid = azos_sched::current_task_tid();
        let swept = |h| azos_caps::cap_store::read_table(tid, |t| t.taken_back(h)).unwrap_or(true);
        if let Some(h) = peek_handle(tid, w).filter(|&h| !swept(h)) {
            azos_caps::cap_store::delete_moved(tid, h);
        }
    }
}

fn note_copy_refused(tid: u32, source: azos_abi::cap::CapHandle, e: azos_caps::cap::CapError) {
    let kind = azos_abi::cap::CapType::from_raw(source.kind()).unwrap_or(azos_abi::cap::CapType::NULL);
    crate::handlers::note_typed_denial_for(tid, kind, e);
}

/// The descriptor a copy of the open file `source` names: a duplicate, the caller's, which closes and moves on its own. `None` for any
/// other kind. Asked once the caller is known to be one that may copy it.
fn own_descriptor(tid: u32, source: azos_abi::cap::CapHandle) -> Result<Option<u32>, i64> {
    use azos_caps::cap::CapError;
    let (kind, fd) = azos_caps::cap_store::read_table(tid, |t| t.copy_source(source)).unwrap_or(Err(CapError::Stale)).map_err(|e| {
        note_copy_refused(tid, source, e);
        errno_cap(e)
    })?;
    if kind != ty::FILE {
        return Ok(None);
    }
    let ops = crate::file_ops::file_ops().ok_or(Status::Unsupported.to_syscall_ret())?;
    match ops.dup(fd as i32) {
        new if new < 0 => Err(new),
        new => Ok(Some(new as u32)),
    }
}

/// `SYS_CAP_DERIVE`: see the number's doc.
pub(crate) fn sys_cap_derive(src_raw: u64, rights: u64, badge: u64, expiry_ns: u64, classes: u64) -> i64 {
    use azos_caps::cap::{caveat, Caveat, Caveats};
    let source = handle_or_return!(src_raw);
    let Ok(badge) = u32::try_from(badge) else { return Status::Invalid.to_syscall_ret() };
    if rights & !(CapPerms::ALL.bits() as u64) != 0 || classes >> azos_abi::invoke::CLASSES != 0 {
        return Status::Invalid.to_syscall_ret();
    }
    let endpoint = source.kind() == ty::ENDPOINT.raw();
    if !endpoint && badge != 0 {
        return Status::Invalid.to_syscall_ret();
    }
    let caveats = match classes {
        0 => Caveats::NONE,
        mask => match Caveats::NONE.with(Caveat::new(caveat::OP_MASK, mask)) {
            Ok(c) => c,
            Err(e) => return errno_cap(e),
        },
    };
    let tid = azos_sched::current_task_tid();
    // A copy born expired is refused before anything is minted (the rule of a
    // capability entry of a message: `ipc_deadline::check_caps`).
    let now = azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ);
    if azos_decision::rederive::expired(expiry_ns, now) {
        azos_decision::record_slack(
            azos_decision::Rule::DeadlineExpired,
            azos_decision::Verdict::Refuse,
            tid,
            crate::handlers::durable_bucket(tid),
            [expiry_ns, now, azos_decision::numbers::expired_handle(source.to_word() as u64)],
            crate::ipc_deadline::expired_slack(expiry_ns, now),
        );
        return Status::Deadline.to_syscall_ret();
    }
    let rights = CapPerms::from_bits_truncate(rights as u8);
    let minted = if endpoint {
        crate::handlers::mint_badged_recording(tid, source.to_word(), badge, rights, expiry_ns, &caveats)
    } else {
        let names = match own_descriptor(tid, source) { Ok(n) => n, Err(e) => return e };
        azos_caps::cap_store::derive_copy(tid, source, rights, expiry_ns, &caveats, names).inspect_err(|&e| {
            if let (Some(fd), Some(ops)) = (names, crate::file_ops::file_ops()) {
                let _ = ops.close(fd as i32);
            }
            note_copy_refused(tid, source, e);
        })
    };
    match minted {
        Ok(h) => seal_ret(tid, h),
        Err(e) => errno_cap(e),
    }
}

/// Runtime canary `write-notice-skip` (set by the kernel at boot). Read only in a `canary-runtime` build.
static WRITE_NOTICE_SKIP: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the runtime canary `write-notice-skip`: a revoke tells nobody of the write mappings it takes.
pub fn canary_write_notice_skip() {
    WRITE_NOTICE_SKIP.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// A revoke of a `Cap<Shm>` with `WRITE` first tells the Domains whose write mappings it will take, and waits until they have
/// unmapped, the revoker is asked to stop, or `MM_WRITE_REVOKE_NOTICE_MS` passed.
fn notice_writers(tid: u32, handle: CapHandle) {
    use azos_ipc::memobj;
    if cfg!(feature = "canary-runtime") && WRITE_NOTICE_SKIP.load(core::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let Some(Some((kind, perms, resource))) = azos_caps::cap_store::with_table(tid, |t| t.peek_stored(handle)) else { return };
    if kind != ty::SHM || !perms.contains(CapPerms::WRITE) {
        return;
    }
    let revoker = azos_caps::cap_store::domain_key_of(tid);
    let told = memobj::memobj_write_revoke_tell(
        resource,
        revoker,
        azos_sched::thread_is_realtime(tid),
        |key| azos_caps::cap_store::held_below(tid, handle, key, ty::SHM, resource),
        |key| azos_ipc::port::port_object_going(resource, azos_sched::domain::index(key)),
    );
    if !told.is_empty() {
        crate::sleep::wait_until_ms(memobj::WRITE_REVOKE_NOTICE_MS, 1, || {
            crate::sleep::stop_requested() || memobj::memobj_write_revoke_settled(resource, &told)
        });
    }
}

/// `SYS_CAP_REVOKE`: see the number's doc.
pub(crate) fn sys_cap_revoke(h: u64, out: &mut SyscallOut) -> i64 {
    let handle = handle_or_return!(h);
    let tid = azos_sched::current_task_tid();
    notice_writers(tid, handle);
    match revoke_confirmed(tid, handle) {
        Ok(new) => {
            out.set([0; 6]);
            seal_ret(tid, new)
        }
        Err(RevokeError::Cap(e)) => errno_cap(e),
        Err(RevokeError::Unconfirmed(_)) if cfg!(feature = "revoke-pending-drops-handle-canary") => Status::Busy.to_syscall_ret(),
        Err(RevokeError::Unconfirmed(new)) => {
            out.set([CAP_REVOKE_PENDING, 0, 0, 0, 0, 0]);
            seal_ret(tid, new)
        }
    }
}
