// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's side of a file mapping's lease: one group per (process, `Cap<File>`) that lists the cache objects the process maps shared through it, so the lease hook can end exactly those mappings, and counts the private mappings of any process, whose pages are copied from the cache only while the group lives.
//! A fork child's private mappings stay in the parent's group, one hold per mapping record: a revoke ends the group for parent and child, and the group outlives the owner's unmap or exit until the last record goes. The owner's exit takes the lease slot with its table and leaves the group `orphan`: nothing can revoke it, it ends with its last mapping.
//! A group is `Live` until the sweep that frees its lease slot runs the hook, then `Dead`; an id carries the slot's generation, so a stale id finds nothing.
//! Lock order: `LEASES` is a leaf. Taken under a space's lock (the fault's install check), under `mm_lock`, and never above either; the capability table lock is taken only after `LEASES` is released.

use azos_abi::cap::CapHandle;
use azos_sync::SpinLock;

use crate::caps::{close_lease, copy_lease, derive_lease};
use crate::file_map::MAX_PIECES;

/// Objects one group lists: two full maps of a file.
const GROUP_OBJS: usize = 2 * MAX_PIECES;

/// Groups system-wide: one per (process, file capability) with a mapping, shared or private, so it is sized by mappings and not by cache objects.
const MAX_GROUPS: usize = 1 << INDEX_BITS;
/// Groups one Domain may own: a quarter of its capability table, since each takes a lease slot there.
const GROUPS_PER_DOMAIN: usize = azos_limits::MAX_CAPS_PER_TASK / 4;
/// A Domain below this many groups is served from the reserve; past it, only while more than `RESERVE` groups are free, so greedy Domains cannot take the groups the others still need.
const RESERVE_SHARE: usize = GROUPS_PER_DOMAIN / 4;
const RESERVE: usize = MAX_GROUPS / 4;
const ORPHAN: u32 = u32::MAX;

/// An id stays below `NO_LEASE`, which a mapping uses for "no lease".
const INDEX_BITS: u32 = 10;
const GEN_BITS: u32 = 21;

#[derive(Clone, Copy)]
struct Lease {
    used: bool,
    dead: bool,
    gen: u32,
    /// The mapper's process: its capability table holds the lease slot.
    proc: u32,
    dom: u32,
    file: u32,
    lease: u32,
    n: usize,
    objs: [u32; GROUP_OBJS],
    /// Private mappings that copy from the cache under the lease.
    privates: usize,
}

const NONE: Lease = Lease { used: false, dead: false, gen: 0, proc: 0, dom: 0, file: 0, lease: 0, n: 0, objs: [0; GROUP_OBJS], privates: 0 };

static LEASES: SpinLock<[Lease; MAX_GROUPS]> = SpinLock::new([NONE; MAX_GROUPS]);

fn id_of(i: usize, gen: u32) -> u32 {
    (gen & ((1 << GEN_BITS) - 1)) << INDEX_BITS | i as u32
}

fn slot_of(id: u32) -> (usize, u32) {
    ((id & ((1 << INDEX_BITS) - 1)) as usize, id >> INDEX_BITS)
}

fn named<'a>(l: &'a mut [Lease], id: u32) -> Option<&'a mut Lease> {
    let (i, gen) = slot_of(id);
    l.get_mut(i).filter(|e| e.used && e.gen & ((1 << GEN_BITS) - 1) == gen)
}

fn live<'a>(l: &'a mut [Lease], id: u32) -> Option<&'a mut Lease> {
    named(l, id).filter(|e| !e.dead)
}

fn unlist(e: &mut Lease, objs: &[u32]) {
    let mut k = 0;
    for j in 0..e.n {
        if !objs.contains(&e.objs[j]) {
            e.objs[k] = e.objs[j];
            k += 1;
        }
    }
    e.n = k;
}

fn may_open(l: &[Lease], dom: u32) -> bool {
    let mine = l.iter().filter(|e| e.used && e.dom == dom).count();
    mine < GROUPS_PER_DOMAIN && (mine < RESERVE_SHARE || l.iter().filter(|e| !e.used).count() > RESERVE)
}

fn unreferenced(e: &Lease) -> bool {
    e.n == 0 && (e.privates == 0 || cfg!(feature = "file-lease-scrub-ignores-privates-canary"))
}

fn free(e: &mut Lease) {
    *e = Lease { gen: e.gen.wrapping_add(1), ..NONE };
}

/// The mapper's group for `file`, made if there is none, with `objs` listed in it (a private mapping lists none and counts its pieces in `privates`) and its lease derived. The lease exists before any holder is booked, so a revoke that lands later finds the holders. `-errno` as the capability refusal names it.
pub(crate) fn enter(proc: u32, dom: u32, file: u32, objs: &[u32], privates: usize) -> Result<(u32, u32), i64> {
    let (id, fresh) = {
        let mut l = LEASES.lock_irqsave();
        // A mapping a revoke ended is no longer this domain's, whatever group still lists it.
        for e in l.iter_mut().filter(|e| e.used && e.dead && e.proc == proc) {
            unlist(e, objs);
            if unreferenced(e) {
                free(e);
            }
        }
        let found = l.iter().position(|e| e.used && !e.dead && e.proc == proc && e.file == file);
        let (i, fresh) = match found {
            Some(i) => (i, false),
            None => match l.iter().position(|e| !e.used).or(cfg!(feature = "file-lease-full-steals-canary").then_some(0)) {
                Some(i) if may_open(&l[..], dom) => (i, true),
                _ => return Err(azos_abi::error::Status::NoMemory.to_syscall_ret()),
            },
        };
        let e = &mut l[i];
        if fresh {
            *e = Lease { used: true, gen: e.gen, proc, dom, file, ..NONE };
        }
        if e.n + objs.len() > GROUP_OBJS {
            if fresh {
                free(e);
            }
            return Err(azos_abi::error::Status::NoMemory.to_syscall_ret());
        }
        (id_of(i, e.gen), fresh)
    };
    if fresh {
        match derive_lease(proc, CapHandle::from_raw(file), id) {
            Ok(h) => {
                let kept = {
                    let mut l = LEASES.lock_irqsave();
                    live(&mut *l, id).map(|e| e.lease = h.as_raw()).is_some()
                };
                if !kept {
                    close_lease(proc, h);
                }
            }
            Err(e) => {
                if let Some(g) = named(&mut *LEASES.lock_irqsave(), id).filter(|g| g.n == 0) {
                    free(g);
                }
                return Err(crate::invoke::errno_cap(e));
            }
        }
    }
    let mut l = LEASES.lock_irqsave();
    let Some(e) = live(&mut *l, id) else {
        if let Some(e) = named(&mut *l, id).filter(|e| unreferenced(e)) {
            free(e);
        }
        return Err(azos_abi::error::Status::CapStale.to_syscall_ret());
    };
    let mut added = 0;
    for (k, &o) in objs.iter().enumerate() {
        if e.n < GROUP_OBJS && !e.objs[..e.n].contains(&o) {
            e.objs[e.n] = o;
            e.n += 1;
            added |= 1 << k;
        }
    }
    e.privates += privates;
    Ok((id, added))
}

/// `false` once the sweep has run the hook for the group: whatever was booked after that is the caller's to take back. A private mapping's fault asks the same.
pub fn alive(id: u32) -> bool {
    live(&mut *LEASES.lock_irqsave(), id).is_some()
}

/// `proc` no longer maps `obj`. The lease slot goes with the group's last object.
pub(crate) fn forget(proc: u32, obj: u32) {
    let closing = {
        let mut l = LEASES.lock_irqsave();
        let Some(e) = l.iter_mut().find(|e| e.used && e.proc == proc && e.objs[..e.n].contains(&obj)) else { return };
        unlist(e, &[obj]);
        let Some(closing) = empty_to_free(e) else { return };
        closing
    };
    close_entry(closing);
}
fn empty_to_free(e: &mut Lease) -> Option<(u32, u32)> {
    if !unreferenced(e) {
        return None;
    }
    let closing = (e.proc, e.lease);
    free(e);
    Some(closing)
}
fn close_entry(closing: (u32, u32)) {
    if closing.1 != 0 {
        close_lease(closing.0, CapHandle::from_raw(closing.1));
    }
}
/// A private mapping made through the group `id` is gone.
pub(crate) fn forget_private(id: u32) {
    let closing = {
        let mut l = LEASES.lock_irqsave();
        let Some(e) = named(&mut *l, id) else { return };
        e.privates = e.privates.saturating_sub(1);
        let Some(closing) = empty_to_free(e) else { return };
        closing
    };
    close_entry(closing);
}

/// One more mapping record holds the group `id` names, live or dead: a fork child's copy of a private mapping.
pub(crate) fn take_private(id: u32) -> bool {
    let mut l = LEASES.lock_irqsave();
    let Some(e) = named(&mut *l, id) else { return false };
    e.privates += 1;
    true
}

/// A fork child of `parent` names `group` in a mapping (once per mapping): give it a lease of its own, so a revoke still
/// reaches the group when the owner and its table are gone. A group that is not alive needs none, and
/// the child's records refuse it. `false` when the child cannot get the lease (the fork is refused).
pub(crate) fn share_with_child(parent: u32, child: u32, group: u32) -> bool {
    if cfg!(feature = "file-lease-child-lease-skipped-canary") {
        return true;
    }
    let (owner, file) = {
        let mut l = LEASES.lock_irqsave();
        let Some(e) = live(&mut *l, group) else { return true };
        (e.proc, e.file)
    };
    copy_lease(parent, child, group, (owner == parent).then(|| CapHandle::from_raw(file))).is_ok()
}

pub(crate) fn forget_added(id: u32, objs: &[u32], added: u32) {
    let closing = {
        let mut l = LEASES.lock_irqsave();
        let Some(e) = named(&mut *l, id) else { return };
        for (k, o) in objs.iter().enumerate() {
            if added >> k & 1 != 0 {
                unlist(e, core::slice::from_ref(o));
            }
        }
        let Some(closing) = empty_to_free(e) else { return };
        closing
    };
    close_entry(closing);
}

#[cfg(test)]
pub(crate) fn forget_all(proc: u32, objs: &[u32]) {
    objs.iter().for_each(|&o| forget(proc, o));
}

/// The process exits and its table goes with every lease slot in it. A group a fork child still maps stays, owned by nobody, until its last mapping goes.
pub(crate) fn release_owner(proc: u32) {
    let mut l = LEASES.lock_irqsave();
    for e in l.iter_mut().filter(|e| e.used && e.proc == proc) {
        if e.privates == 0 || cfg!(feature = "file-lease-owner-exit-frees-canary") {
            free(e);
        } else {
            e.n = 0;
            e.proc = ORPHAN;
            e.lease = 0;
        }
    }
}

/// The lease hook: the sweep freed the lease slot `id` named. Every holder of the group's objects in the mapper's domain is revoked, and no other domain's, also when another lease of the group was swept first and marked it dead.
pub fn lease_swept(id: u32, owner: u32) {
    let (objs, n) = {
        let mut l = LEASES.lock_irqsave();
        let found = if cfg!(feature = "file-lease-swept-dead-skips-canary") { live(&mut *l, id) } else { named(&mut *l, id) };
        let Some(e) = found else { return };
        e.dead = true;
        (e.objs, e.n)
    };
    for &o in &objs[..n] {
        crate::file_map::revoke_holders(o, owner);
    }
}

#[cfg(test)]
pub fn __reset_for_tests() {
    LEASES.lock_irqsave().iter_mut().for_each(|e| *e = NONE);
    __set_after_enter(None);
}

#[cfg(test)]
pub fn __group_limits_for_tests() -> (usize, usize, usize, usize) {
    (GROUPS_PER_DOMAIN, RESERVE_SHARE, RESERVE, MAX_GROUPS)
}

/// `n` groups owned by `dom`, with no lease slot behind them.
#[cfg(test)]
pub fn __fill_for_tests(dom: u32, n: usize) {
    for e in LEASES.lock_irqsave().iter_mut().filter(|e| !e.used).take(n) {
        *e = Lease { used: true, gen: e.gen, proc: ORPHAN, dom, ..NONE };
    }
}

/// Groups in use.
#[cfg(test)]
pub fn __live_for_tests() -> usize {
    LEASES.lock_irqsave().iter().filter(|e| e.used).count()
}

/// The lease slot of `proc`'s first group, as the table names it.
#[cfg(test)]
pub fn __lease_handle_for_tests(proc: u32) -> Option<u32> {
    LEASES.lock_irqsave().iter().find(|e| e.used && e.proc == proc).map(|e| e.lease)
}

/// What a test runs right after a mapping's lease exists and before its holders are booked.
#[cfg(test)]
static AFTER_ENTER: SpinLock<Option<fn()>> = SpinLock::new(None);

#[cfg(test)]
pub fn __set_after_enter(f: Option<fn()>) {
    *AFTER_ENTER.lock_irqsave() = f;
}

#[cfg(test)]
pub(crate) fn __after_enter() {
    let f = *AFTER_ENTER.lock_irqsave();
    if let Some(f) = f {
        f();
    }
}
