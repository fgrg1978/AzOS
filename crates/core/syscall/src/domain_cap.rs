// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Resolves only while [`domain::held`] still names that key. End ops keep the key as stored. Rights are the authority, except `DOMAIN_CHILD_CAP`.

use azos_abi::cap::{ty, CapHandle, CapPerms};
use azos_abi::error::Status;
use azos_abi::syscall_nr::{CAP_REVOKE_PENDING, STOP_LOANS_LEFT};
use azos_abi::ushell::{stop_args_ok, StopReason, KILL_FORCE, KILL_SUBTREE, STOP_WITHDRAW};
use azos_abi::invoke::{
    CLASS_ADMIN, CLASS_CTL, DOMAIN_INFO, DOMAIN_LABEL, DOMAIN_WAIT, WAIT_SUBTREE, DOMAIN_INFO_F_SECURITY_BOUNDARY, DOMAIN_NARROW, DOMAIN_NARROW_NO_ENDPOINTS,
    DOMAIN_MEMORY, DOMAIN_NARROW_NO_PORTS, DOMAIN_TRIM, TRIM_WAIT_MS_MAX,
};
use azos_caps::cap::{targets, Cap, CapError};
use azos_caps::cap_store::Withdrawn;
use azos_sched::domain::{self, Key};

use crate::invoke::{class_op, errno_cap, Call};
use crate::syscall_out::SyscallOut;

/// What a parent holds over a child's Domain unless its spawn asked to lend the handle ([`handed`]).
const HANDED: CapPerms = CapPerms::RW;

/// The rights of the handle a spawn gives its caller. One that may be lent (`SPAWN_F_DOMAIN_LEND`) names a child of the
/// caller's own row, or one whose launch row says `transfer`: a child may hold a stronger row than its parent.
pub(crate) fn handed(lend: bool, own_row: Option<usize>, child_row: Option<usize>, launch_lends: impl FnOnce() -> bool) -> Result<CapPerms, Status> {
    if !lend {
        return Ok(HANDED);
    }
    if (own_row.is_some() && own_row == child_row) || launch_lends() { Ok(CapPerms::RW_DELEGATE) } else { Err(Status::Denied) }
}

/// One relationship handle, so `DOMAIN_CHILD_CAP` mints none after. A refused grant gives its claim back.
/// Canary `spawn-mint-unclaimed-canary`: the Domain is left unmarked.
/// Canary `spawn-mint-claim-kept-canary`: a refused grant keeps the claim.
pub(crate) fn mint(me: u32, child: u32, rights: CapPerms) -> Option<CapHandle> {
    let key = azos_sched::domain_of_tid(child);
    if key == domain::NONE {
        return None;
    }
    let claimed = !cfg!(feature = "spawn-mint-unclaimed-canary") && domain::claim_handle(key);
    let granted = azos_caps::cap_store::grant::<targets::Domain>(me, rights, key);
    if granted.is_none() && claimed && !cfg!(feature = "spawn-mint-claim-kept-canary") {
        domain::unclaim_handle(key);
    }
    granted.map(|c| c.raw())
}

/// Refusal is the errno of a typed denial.
pub(crate) fn resolve(tid: u32, raw: azos_abi::cap::HandleWord, need: CapPerms, op: u16) -> Result<Key, i64> {
    let cap: Cap<targets::Domain> = Cap::from_raw(CapHandle::from_word(raw).unwrap_or(azos_abi::cap::CAP_NULL));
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
pub(crate) fn resolve_end(tid: u32, raw: u64, need: CapPerms, op: u16) -> Result<Key, i64> {
    let r = match crate::caps::peek_handle(tid, raw) {
        Some(h) => {
            let cap: Cap<targets::Domain> = Cap::from_raw(h);
            azos_caps::cap_store::read_table(tid, |t| t.get_op(cap, need, op)).unwrap_or(Err(CapError::Stale))
        }
        None => Err(CapError::Stale),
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
    if c.w[1] & !WAIT_SUBTREE != 0 || c.w[2..4].iter().any(|&x| x != 0) {
        return Status::Invalid.to_syscall_ret();
    }
    let subtree = c.w[1] & WAIT_SUBTREE != 0;
    let mut refused = None;
    let key = match resolve_end(c.tid, c.word, CapPerms::READ, c.op) {
        Ok(k) => k,
        Err(e) => return e,
    };
    let taken = crate::handlers::domain_wait(c.w[0], false, |me| {
        if cfg!(feature = "wait-any-domain-canary") {
            return azos_sched::take_exit_note(me).ok_or(azos_sched::WaitpidMiss::NotYet);
        }
        // The child's notice stays until all beneath it ended, so a wait that is given up has taken nothing. The last to end has often
        // been adopted by another process, whose child it then is: the bound of the sleep finds that end, not a wake.
        let beneath = if subtree { domain::beneath(key) } else { domain::Beneath::Ended };
        // When the generations of the key's place start over the handles go first and then what the lines keep of it: with the handle
        // gone, that nothing is found says nothing.
        if !still_held(c.tid, c.word) {
            refused = Some(Status::CapStale);
            return Err(azos_sched::WaitpidMiss::NotOurs);
        }
        match beneath {
            domain::Beneath::Ended => azos_sched::take_exit_note_of_domain(me, key),
            domain::Beneath::Live if azos_sched::has_child_of_domain(me, key) => Err(azos_sched::WaitpidMiss::NotYet),
            domain::Beneath::Live => Err(azos_sched::WaitpidMiss::NotOurs),
            domain::Beneath::Untold => {
                refused = azos_sched::has_child_of_domain(me, key).then_some(Status::TooDeep);
                Err(azos_sched::WaitpidMiss::NotOurs)
            }
        }
    });
    match taken {
        Ok((child, code)) => {
            c.rep[0] = u64::from(code as u32);
            c.nrep = 1;
            i64::from(child)
        }
        Err(e) => refused.map_or(e, |s| s.to_syscall_ret()),
    }
}

/// Is `raw` still a handle of `tid`, and not taken back? One past its deadline is, and none of its quota is charged.
fn still_held(tid: u32, raw: u64) -> bool {
    let held = |h| azos_caps::cap_store::read_table(tid, |t| t.peek_raw(h).is_some() && !t.taken_back(h)).unwrap_or(false);
    crate::caps::peek_handle(tid, raw).is_some_and(held)
}

/// The supervisor hook checks the caller spawned it. Canary `give-up-by-tid-canary`: the word is the dead child's task id.
pub(crate) fn give_up(tid: u32, w0: u64) -> i64 {
    let key = if cfg!(feature = "give-up-by-tid-canary") {
        let child = u32::try_from(w0).unwrap_or(0);
        azos_sched::domain_of_tid(child)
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
#[cfg(any(feature = "personality-linux", feature = "personality-foreign", feature = "domain-child-cap-canary"))]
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
#[cfg(any(feature = "personality-linux", feature = "personality-foreign", feature = "domain-child-cap-canary"))]
pub(crate) fn child_cap(me: u32, tid: u64) -> i64 {
    if !hosts_foreign_children() {
        return Status::Invalid.to_syscall_ret();
    }
    let esrch = Status::NoTask.to_syscall_ret();
    let Ok(tid) = u32::try_from(tid) else { return esrch };
    let own = azos_sched::tid_domain(me);
    let Some(theirs) = azos_sched::tid_domain(tid) else {
        if tid == me || cfg!(feature = "child-cap-live-only-canary") {
            return esrch;
        }
        // A child that ended and is not reaped: the handle names its Domain for the wait.
        let Some(key) = azos_sched::exit_note_domain(azos_sched::current_proc_tid(), tid) else { return esrch };
        return match azos_caps::cap_store::grant::<targets::Domain>(me, HANDED, key) {
            Some(h) => crate::caps::seal_ret(me, h.raw()),
            None => Status::TableFull.to_syscall_ret(),
        };
    };
    let related = if cfg!(feature = "child-cap-ancestry-canary") {
        azos_sched::scheduler::task_is_ancestor(me, tid)
    } else {
        azos_sched::scheduler::parent_of_tid(tid) == azos_sched::current_proc_tid()
    };
    if tid == me || Some(theirs) == own || !related {
        return esrch;
    }
    if !domain::claim_handle(theirs) && !cfg!(feature = "child-cap-remint-canary") {
        return Status::Denied.to_syscall_ret();
    }
    match azos_caps::cap_store::grant::<targets::Domain>(me, HANDED, theirs) {
        Some(c) => crate::caps::seal_ret(me, c.raw()),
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
    let handle = crate::caps::open_handle(tid, handle)?;
    let need = if cfg!(feature = "alert-any-domain-canary") { CapPerms::NONE } else { CapPerms::WRITE };
    let key = resolve(tid, handle.to_word(), need, class_op(ty::DOMAIN, CLASS_CTL))?;
    if own(tid, key) {
        return Err(Status::Invalid.to_syscall_ret());
    }
    Ok(key)
}

fn own(tid: u32, key: Key) -> bool {
    azos_sched::tid_domain(tid) == Some(key)
}

/// Reason is checked before the handle, and stored on every target. Canary `stop-reason-unrecorded-canary`: every stop is recorded as `OPERATOR`.
pub fn sys_stop([handle, how, reason, flags, a4]: [u64; 5], out: &mut SyscallOut) -> i64 {
    let einval = Status::Invalid.to_syscall_ret();
    let Some(reason) = StopReason::from_word(reason) else { return einval };
    if !stop_args_ok(how, flags, a4) {
        return einval;
    }
    let me = azos_sched::current_task_tid();
    let withdraw = flags & STOP_WITHDRAW != 0;
    let subtree = flags & KILL_SUBTREE != 0;
    // One that asked for the loans back asks again after the end, to hear that all is over; what an ended top started still runs.
    let resolved = if withdraw || subtree { resolve_end(me, handle, CapPerms::WRITE, class_op(ty::DOMAIN, CLASS_CTL)) } else { resolve_alert(me, handle) };
    let key = match resolved {
        Ok(k) if own(me, k) => return einval,
        Ok(k) => k,
        Err(e) => return e,
    };
    let reason = if cfg!(feature = "stop-reason-unrecorded-canary") { StopReason::OPERATOR } else { reason };
    if withdraw {
        // Before the stop: an end that is quicker than this call is one too.
        azos_caps::cap_store::withdraw_at_end(key, subtree);
    }
    let told = azos_sched::scheduler::domain_stop(key, subtree, how == KILL_FORCE, reason);
    // The Domain can end between two calls, and so can this one's look: its table says how it ended.
    let over = if told == 0 && withdraw { azos_caps::cap_store::withdrawn(key) } else { None };
    if told == 0 && over.is_none() {
        if !domain::held(key) {
            crate::handlers::note_typed_denial_for(me, ty::DOMAIN, CapError::Stale);
            return Status::CapStale.to_syscall_ret();
        }
        return Status::NoTask.to_syscall_ret();
    }
    if withdraw {
        out.set([match over {
            Some(Withdrawn::All) => 0,
            Some(Withdrawn::LoansLeft) => STOP_LOANS_LEFT,
            _ => CAP_REVOKE_PENDING,
        }, 0, 0, 0, 0, 0]);
    }
    if told != 0 {
        crate::victim_cap::note_if_service(me, Some((key, how == KILL_FORCE)));
    }
    told as i64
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


/// Ended or not: a parent asks after a short child is gone and its slot taken. Read under the lock of the table that
/// holds the handle, which the sweep of a wrapped slot needs, so the answer is never the next Domain's.
fn label(c: &mut Call) -> i64 {
    let cap: Cap<targets::Domain> = Cap::from_raw(CapHandle::from_word(c.handle).unwrap_or(azos_abi::cap::CAP_NULL));
    match azos_caps::cap_store::with_table(c.tid, |t| t.get_op(cap, CapPerms::READ, c.op).map(domain::launch_id)).unwrap_or(Err(CapError::Stale)) {
        Ok(l) => {
            c.rep[0] = l;
            c.nrep = 1;
            0
        }
        Err(e) => {
            crate::handlers::note_typed_denial_for(c.tid, ty::DOMAIN, e);
            errno_cap(e)
        }
    }
}

pub(crate) fn domain_op(c: &mut Call) -> i64 {
    match c.op {
        DOMAIN_WAIT => return wait(c),
        DOMAIN_LABEL => return label(c),
        _ => {}
    }
    if !azos_limits::DOMAIN_CAP {
        return Status::Unsupported.to_syscall_ret();
    }
    let need = match c.op {
        // Canary `read-asks-no-right-canary`: any handle of the child describes its memory.
        DOMAIN_MEMORY if cfg!(feature = "read-asks-no-right-canary") => CapPerms::NONE,
        DOMAIN_INFO | DOMAIN_MEMORY => CapPerms::READ,
        DOMAIN_NARROW => CapPerms::WRITE,
        DOMAIN_TRIM if cfg!(feature = "trim-needs-read-canary") => CapPerms::READ,
        DOMAIN_TRIM => CapPerms::WRITE,
        _ => return crate::invoke::UNKNOWN_OP,
    };
    let key = match resolve(c.tid, c.handle, need, c.op) {
        Ok(k) => k,
        Err(e) => return e,
    };
    if c.op == DOMAIN_NARROW {
        return narrow(key, c.w);
    }
    if c.op == DOMAIN_MEMORY {
        return memory(key, c.w);
    }
    if c.op == DOMAIN_TRIM {
        return trim(c.tid, key, c.w);
    }
    let Some(i) = domain::info(key) else { return Status::CapStale.to_syscall_ret() };
    let (used, limit) = domain::used_limit(key);
    let flags = if i.security_boundary { DOMAIN_INFO_F_SECURITY_BOUNDARY } else { 0 };
    c.rep[..4].copy_from_slice(&[
        u64::from(i.live) | u64::from(i.depth) << 32,
        pages_word(used, limit),
        flags | u64::from(i.partition_id) << 32,
        i.owner_root,
    ]);
    c.nrep = 4;
    0
}

/// `DOMAIN_INFO` on `DOMAIN_SELF`: the caller's own members, pages and limit, in every build. The other fields
/// tell what is above it, and are 0.
pub(crate) fn own_info(c: &mut Call) -> i64 {
    let own = azos_sched::scheduler::current_domain().and_then(|k| Some((domain::info(k)?, domain::used_limit(k))));
    let Some((i, (used, limit))) = own else { return Status::CapStale.to_syscall_ret() };
    c.rep[..4].copy_from_slice(&[u64::from(i.live), pages_word(used, limit), 0, 0]);
    c.nrep = 4;
    0
}

/// [`DOMAIN_MEMORY`] of the Domain `key`. The words the kernel does not count yet are left out of the mask.
pub(crate) fn memory(key: Key, w: [u64; azos_abi::ipc_msg::MSG_WORDS_MAX]) -> i64 {
    use azos_abi::invoke::{DomainMemory, DOMAIN_MEMORY_BYTES, MEMORY_BORROWED, MEMORY_COMMITTED, MEMORY_KERNEL, MEMORY_RESIDENT};
    let (at, len) = (w[0], w[1].min(DOMAIN_MEMORY_BYTES as u64) as usize);
    if at == 0 || len < core::mem::size_of::<u64>() {
        return Status::Invalid.to_syscall_ret();
    }
    // The budgets count in the 4 KiB pages of a row.
    let bytes = |frames: u32| u64::from(frames) * azos_arch::PAGE_SIZE as u64;
    let (kernel, most, _) = domain::kmem_used_limit(key, domain::KmemClass::CapTable);
    let (borrowed, ceiling) = domain::borrowed_limit(key);
    let (used, limit) = domain::used_limit(key);
    let resident = used.saturating_sub(azos_sched::domain_untouched(key));
    let told = DomainMemory::NONE.with(MEMORY_KERNEL, kernel, most).with(MEMORY_BORROWED, bytes(borrowed), bytes(ceiling))
        .with(MEMORY_COMMITTED, bytes(used), bytes(limit)).with(MEMORY_RESIDENT, bytes(resident), 0);
    let mut block = [0u64; DOMAIN_MEMORY_BYTES / 8];
    block[0] = told.told;
    for (to, u) in block[1..].chunks_exact_mut(2).zip(told.uses) {
        to.copy_from_slice(&[u.used, u.limit]);
    }
    match azos_sched::UserPtr::<[u64; DOMAIN_MEMORY_BYTES / 8]>::new(at).write_prefix(&block, len) {
        Ok(()) => len as i64,
        Err(e) => e.to_syscall_ret(),
    }
}

fn pages_word(used: u32, limit: u32) -> u64 {
    u64::from(used) | u64::from(limit) << 32
}

/// [`DOMAIN_TRIM`]: one `PORT_EVENT_TRIM` on the Port the Domain told its pressure to, or the status that says nobody was asked.
/// A request is recorded either way (`trim-request`).
/// Canary `trim-no-clamp-canary`: the pages asked for are not held to what the Domain has charged.
/// Canary `trim-no-listener-ok-canary`: a Domain with no Port is answered 0.
/// Canary `trim-unused-word-canary`: `w2` and `w3` pass.
/// Canary `trim-needs-read-canary`: `READ` is enough.
fn trim(tid: u32, key: Key, w: [u64; azos_abi::ipc_msg::MSG_WORDS_MAX]) -> i64 {
    use azos_decision::{Rule, Verdict};
    use azos_ipc::port::{self, PortEvent, PortPost};
    let (Ok(pages), wait) = (u32::try_from(w[0]), w[1]) else { return Status::Invalid.to_syscall_ret() };
    let words_ok = w[2] | w[3] == 0 || cfg!(feature = "trim-unused-word-canary");
    if pages == 0 || wait == 0 || wait > TRIM_WAIT_MS_MAX || !words_ok {
        return Status::Invalid.to_syscall_ret();
    }
    let Some(_) = domain::info(key) else { return Status::CapStale.to_syscall_ret() };
    let pages = if cfg!(feature = "trim-no-clamp-canary") { pages } else { pages.min(domain::used_limit(key).0.max(1)) };
    let refusal = match domain::pressure_port(key) {
        None => Some(Status::NotFound),
        Some(bind) => {
            let event = PortEvent { key: bind.key, source_type: azos_abi::syscall_nr::PORT_EVENT_TRIM, source_id: u64::from(pages), code: wait as u16, cpu: 0 };
            match port::port_post_event_bound(bind.port, bind.epoch, event) {
                PortPost::Queued => None,
                PortPost::Full => Some(Status::Again),
                PortPost::Gone => {
                    domain::clear_pressure_port(key, |now| *now == bind);
                    Some(Status::NotFound)
                }
            }
        }
    };
    let verdict = if refusal.is_none() { Verdict::Admit } else { Verdict::Deny };
    let outcome = refusal.map_or(0, |e| e as u64);
    azos_decision::record_keyed(Rule::TrimRequest, verdict, key, crate::handlers::durable_bucket(tid), [u64::from(pages), wait, outcome]);
    crate::victim_cap::note_if_service(tid, None);
    match refusal {
        Some(Status::NotFound) if cfg!(feature = "trim-no-listener-ok-canary") => 0,
        Some(e) => e.to_syscall_ret(),
        None => 0,
    }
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

/// Hold the fresh Domain of the spawned `child`, which has not run, to `pages` (`SpawnReq::page_limit`, not 0), one way as
/// [`narrow`]: what its image took already stays, and the next charge past the limit is refused. `Invalid` past 32 bits or for
/// a child in the spawner's own Domain, `Denied` above the limit in force, `NoTask` for a child in no Domain.
pub(crate) fn limit_spawned(spawner: u32, child: u32, pages: u64) -> Result<(), Status> {
    use domain::{Narrow, NarrowError};
    let pages = u32::try_from(pages).map_err(|_| Status::Invalid)?;
    let key = azos_sched::tid_domain(child).ok_or(Status::NoTask)?;
    if azos_sched::tid_domain(spawner) == Some(key) {
        return Err(Status::Invalid);
    }
    domain::narrow(key, Narrow { no_endpoints: false, no_ports: false, memobj_max_pages: 0, pages }).map_err(|e| match e {
        NarrowError::Widen => Status::Denied,
        NarrowError::NoDomain => Status::NoTask,
    })
}
