// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The server group of an endpoint: who serves it besides its owner, which member a call goes to, and how a member
//! leaves, is promoted or is revoked. The queue, its records and its locks are the parent's.

use super::*;

/// A task that serves an endpoint, with its task slot.
pub type Server = (u32, usize);

/// What the pick of a member reads of each: [`pick_member`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemberState {
    /// Exiting, or no longer a task: never picked.
    Gone,
    /// Not in its accept: it takes the call when it gets back to it.
    Running,
    /// Waiting in its accept, with this priority (a smaller number is more urgent).
    Parked(u32),
}

/// The member of a group a call goes to, from `members` (the owner first). The most urgent member parked in its accept: the call wakes it at once, and it serves on its own priority. Members of equal urgency take turns, by the caller's slot. With none parked, the first running one in that order. The caller never picks itself (a call to its own endpoint is refused). `None` when no member is left. At most `members.len()` calls of `state`, which `IPC_GROUP_MAX` bounds.
pub fn pick_member(
    members: &[Server], caller_idx: usize, caller_tid: u32, state: impl Fn(Server) -> MemberState,
) -> Option<Server> {
    let n = members.len();
    let mut best: Option<(Server, u32)> = None;
    let mut running: Option<Server> = None;
    for k in 0..n {
        let m = members[(k + caller_idx) % n];
        if m.0 == caller_tid {
            continue;
        }
        match state(m) {
            MemberState::Gone => {}
            MemberState::Running => running = running.or(Some(m)),
            MemberState::Parked(p) => {
                if !matches!(best, Some((_, b)) if p >= b) {
                    best = Some((m, p));
                }
            }
        }
    }
    best.map(|(m, _)| m).or(running)
}

/// The member the call of the task in slot `caller_idx` is queued for, while no one has taken it. `None` for a call that is not queued, one that was taken, and one no member was named for.
pub fn named_pending(caller_idx: usize) -> Option<u32> {
    let r = RECORDS.get(caller_idx)?;
    let t = r.tag.load(Ordering::Acquire);
    let s = r.server.load(Ordering::Relaxed);
    (tag_state(t) == S_PENDING && s != 0 && r.tag.load(Ordering::Acquire) == t).then_some(s)
}

/// The tasks that serve the endpoint the queued call of slot `caller_idx` waits on: owner first, then the members in join order. How many; none once the call is taken or the endpoint is gone.
pub fn group_of_call(caller_idx: usize, out: &mut [u32; GROUP_MAX]) -> usize {
    let Some(r) = RECORDS.get(caller_idx) else { return 0 };
    let t = r.tag.load(Ordering::Acquire);
    if tag_state(t) != S_PENDING {
        return 0;
    }
    let Some(l) = QUEUES.get(tag_ep(t)) else { return 0 };
    let q = l.lock_irqsave();
    if r.tag.load(Ordering::Acquire) != t || matches!(q.owner, UNCLAIMED | HANDOVER | 0) {
        return 0;
    }
    out[0] = q.owner;
    for (o, m) in out[1..].iter_mut().zip(q.joined[..q.n_joined as usize].iter()) {
        *o = m.tid;
    }
    1 + q.n_joined as usize
}

/// The tasks that serve endpoint slot `ep` (generation `gen`): the owner (slot `owner_idx`) first, then the members in join order. How many.
pub fn servers(ep: usize, gen: u32, owner_idx: usize, out: &mut [Server; GROUP_MAX]) -> usize {
    let Some(l) = QUEUES.get(ep) else { return 0 };
    let q = l.lock_irqsave();
    if q.gen != gen || gen == 0 || matches!(q.owner, UNCLAIMED | HANDOVER | 0) {
        return 0;
    }
    out[0] = (q.owner, owner_idx);
    for (o, m) in out[1..].iter_mut().zip(q.joined[..q.n_joined as usize].iter()) {
        *o = (m.tid, m.idx as usize);
    }
    1 + q.n_joined as usize
}

/// Why a group step was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GroupError {
    /// The slot holds no endpoint of that generation.
    Stale,
    /// Nobody serves the endpoint: there is no group to join.
    Unserved,
    /// A live update is under way: the endpoint is handed over whole, never
    /// grown.
    Handover,
    /// The task serves it already (it is the owner or joined).
    Member,
    /// The task is not in the group.
    NotMember,
    /// The owner does not leave: it ends the endpoint (`endpoint_destroy`).
    Owner,
    /// The group has `GROUP_MAX` tasks.
    Full,
    /// The member holds `n` calls in service: it answers them first.
    InService(usize),
}

/// Add `tid` (task slot `idx`) to the group of endpoint slot `ep`
/// (generation `gen`). Returns the tasks that serve it now. Who may join is
/// the caller's question (`endpoint::endpoint_join`).
pub fn join(ep: usize, gen: u32, tid: u32, idx: usize) -> Result<usize, GroupError> {
    let l = QUEUES.get(ep).ok_or(GroupError::Stale)?;
    let mut q = l.lock_irqsave();
    if q.gen != gen || gen == 0 {
        return Err(GroupError::Stale);
    }
    match q.owner {
        UNCLAIMED | 0 => return Err(GroupError::Unserved),
        HANDOVER => return Err(GroupError::Handover),
        _ => {}
    }
    if q.owner == tid || q.joined(tid) {
        return Err(GroupError::Member);
    }
    let n = q.n_joined as usize;
    let slot = q.joined.get_mut(n).ok_or(GroupError::Full)?;
    *slot = Member { tid, idx: idx as u32 };
    if let Some(l) = LOST.get(idx) {
        let _ = l.compare_exchange(tid, 0, Ordering::AcqRel, Ordering::Relaxed);
    }
    q.n_joined += 1;
    JOINED_TOTAL.fetch_add(1, Ordering::Relaxed);
    Ok(n + 2)
}

/// Wake the members of a group that has calls queued, with no lock held: one parked member, else every one is stamped (`fastcall::wake_members`).
#[cfg(not(test))]
fn wake_members(tids: &[u32]) {
    crate::fastcall::wake_members(0, tids);
}

/// The wakes a test would have made, in order.
#[cfg(test)]
pub(super) static WOKEN: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
fn wake_members(tids: &[u32]) {
    WOKEN.lock().unwrap_or_else(|e| e.into_inner()).extend_from_slice(tids);
}

/// Endpoint slot `ep` has no member left: its identity word drops the group bit.
#[cfg(not(test))]
fn group_emptied(ep: usize, gen: u32) {
    crate::endpoint::group_emptied(ep, gen);
}

/// The endpoints a test saw left with no member.
#[cfg(test)]
pub(super) static EMPTIED: std::sync::Mutex<Vec<(usize, u32)>> = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
fn group_emptied(ep: usize, gen: u32) {
    EMPTIED.lock().unwrap_or_else(|e| e.into_inner()).push((ep, gen));
}

/// The calls queued on `q` for the task `from` are for `to` now, and their donation goes with them. A cycle marks the call for [`DEADLOCK`], as a rebind does: the next accept answers it.
fn rename_named(q: &mut Queue, from: u32, to: u32) {
    let mut p = q.send_head;
    while p != NIL {
        let r = rec(p as usize);
        if r.server.load(Ordering::Relaxed) == from {
            r.server.store(to, Ordering::Relaxed);
            if r.donee.load(Ordering::Relaxed) == from {
                match move_edge(p as usize, to) {
                    Some(d) => r.donee.store(d, Ordering::Relaxed),
                    None => {
                        r.donee.store(DONEE_REFUSED, Ordering::Relaxed);
                        q.refused += 1;
                    }
                }
            }
        }
        p = r.tail.next();
    }
}

/// Member `pos` of `q`'s table is out. Its queued calls go to the owner.
fn drop_member(q: &mut Queue, pos: usize) {
    let n = q.n_joined as usize;
    let tid = q.joined[pos].tid;
    q.joined.copy_within(pos + 1..n, pos);
    q.n_joined -= 1;
    JOINED_TOTAL.fetch_sub(1, Ordering::Relaxed);
    let owner = q.owner;
    rename_named(q, tid, owner);
}

/// The owner and the members of `q`, in order. How many.
fn tids_of(q: &Queue, out: &mut [u32; GROUP_MAX]) -> usize {
    out[0] = q.owner;
    for (o, m) in out[1..].iter_mut().zip(q.joined[..q.n_joined as usize].iter()) {
        *o = m.tid;
    }
    1 + q.n_joined as usize
}

/// Remove `tid` from the group of endpoint slot `ep` (generation `gen`).
/// Returns the tasks that serve it now. The calls queued for it go to the owner; the members are woken for them when any is queued.
pub fn leave(ep: usize, gen: u32, tid: u32) -> Result<usize, GroupError> {
    let l = QUEUES.get(ep).ok_or(GroupError::Stale)?;
    let mut tids = [0u32; GROUP_MAX];
    let (n, woke) = {
        let mut q = l.lock_irqsave();
        if q.gen != gen || gen == 0 {
            return Err(GroupError::Stale);
        }
        if q.owner == tid {
            return Err(GroupError::Owner);
        }
        let n = q.n_joined as usize;
        let pos = q.joined[..n].iter().position(|m| m.tid == tid).ok_or(GroupError::NotMember)?;
        let busy = count_in_service(ep, tid);
        if busy != 0 {
            return Err(GroupError::InService(busy));
        }
        drop_member(&mut q, pos);
        (n, if q.send_head != NIL { tids_of(&q, &mut tids) } else { 0 })
    };
    if woke != 0 {
        wake_members(&tids[..woke]);
    }
    Ok(n)
}

/// `tid` is exiting: it leaves every group it joined. Its calls in service
/// are completed by [`release_holder`], which runs first. One load when no
/// group exists. An endpoint left with no member is told (`endpoint::group_emptied`), and the members of one with calls queued are woken: the exiting one may be the member they were waiting for.
pub fn leave_all(tid: u32) {
    if JOINED_TOTAL.load(Ordering::Relaxed) == 0 {
        return;
    }
    for (ep, l) in QUEUES.iter().enumerate() {
        let mut tids = [0u32; GROUP_MAX];
        let (gen, emptied, woke) = {
            let mut q = l.lock_irqsave();
            let n = q.n_joined as usize;
            let Some(pos) = q.joined[..n].iter().position(|m| m.tid == tid) else { continue };
            drop_member(&mut q, pos);
            (q.gen, q.n_joined == 0, if q.send_head != NIL { tids_of(&q, &mut tids) } else { 0 })
        };
        if emptied {
            group_emptied(ep, gen);
        }
        if woke != 0 {
            wake_members(&tids[..woke]);
        }
    }
}

/// What [`promote_owner`] made of a group whose founder left.
pub struct Promoted {
    /// The first member, the owner now.
    pub tid: u32,
    /// Members left besides it.
    pub left: usize,
    /// The tasks that serve now, when calls are queued (to wake), else none.
    pub tids: [u32; GROUP_MAX],
    pub woke: usize,
}

/// The owner `old` of endpoint slot `ep` is gone and members remain: the first member is the owner from now on, and the queued calls stay for the group. `None` when there is no member (the endpoint ends as today). The binding to a port is the old owner's and goes with it. The calls `old` had in service are completed by the caller ([`drain_served`]).
pub fn promote_owner(ep: usize, gen: u32, old: u32) -> Option<Promoted> {
    let l = QUEUES.get(ep)?;
    let mut q = l.lock_irqsave();
    if q.gen != gen || gen == 0 || q.owner != old || q.n_joined == 0 {
        return None;
    }
    let first = *q.joined.first()?;
    let n = q.n_joined as usize;
    q.joined.copy_within(1..n, 0);
    q.n_joined -= 1;
    JOINED_TOTAL.fetch_sub(1, Ordering::Relaxed);
    q.owner = first.tid;
    q.link = PortLink::NONE;
    OWNERS[ep].store(first.tid, Ordering::Relaxed);
    rename_named(&mut q, old, first.tid);
    let mut tids = [0u32; GROUP_MAX];
    let woke = if q.send_head != NIL {
        ready_set(first.idx as usize, ep);
        tids_of(&q, &mut tids)
    } else {
        0
    };
    Some(Promoted { tid: first.tid, left: q.n_joined as usize, tids, woke })
}

/// Per task slot: the TID of a member a revoke took out, until an accept tells it. A different TID in the slot is no one's news.
pub(super) static LOST: [AtomicU32; RECS] = [const { AtomicU32::new(0) }; RECS];

/// The task `tid` in slot `idx` was taken out of a group by a revoke and no accept has told it yet.
#[inline]
pub fn serve_lost(idx: usize, tid: u32) -> bool {
    tid != 0 && LOST.get(idx).is_some_and(|l| l.load(Ordering::Acquire) == tid)
}

/// [`serve_lost`], and the notice is spent: the one accept that answers `Revoked`.
pub fn take_serve_lost(idx: usize, tid: u32) -> bool {
    tid != 0 && LOST.get(idx).is_some_and(|l| l.compare_exchange(tid, 0, Ordering::AcqRel, Ordering::Relaxed).is_ok())
}

/// What [`revoke_members`] took out of a group.
pub struct Revoked {
    /// The members that left, `n` of them.
    pub gone: [u32; GROUP_MAX],
    pub n: usize,
    /// The tasks that serve now, when calls are queued (to wake), else none.
    pub tids: [u32; GROUP_MAX],
    pub woke: usize,
}

/// The serve capability of the group of endpoint slot `ep` (generation `gen`) is gone: every member is out at once, so none takes a call after this. Calls queued for them go to the owner with their donation and the owner is to be woken for them. The calls the members had in service are completed by the caller ([`drain_served`]). `None` when there is no member.
pub fn revoke_members(ep: usize, gen: u32) -> Option<Revoked> {
    let l = QUEUES.get(ep)?;
    let mut q = l.lock_irqsave();
    if q.gen != gen || gen == 0 || q.n_joined == 0 {
        return None;
    }
    let mut r = Revoked { gone: [0; GROUP_MAX], n: 0, tids: [0; GROUP_MAX], woke: 0 };
    while q.n_joined != 0 {
        let Some(m) = q.joined.first().copied() else { break };
        if let Some(slot) = r.gone.get_mut(r.n) {
            *slot = m.tid;
            r.n += 1;
        }
        ready_clear(m.idx as usize, ep);
        if let Some(l) = LOST.get(m.idx as usize) {
            l.store(m.tid, Ordering::Release);
        }
        drop_member(&mut q, 0);
    }
    if q.send_head != NIL {
        r.woke = tids_of(&q, &mut r.tids);
    }
    Some(r)
}

/// Complete with `code` the calls `server` has in service on endpoint slot `ep`, and no other: the queued calls stay. Each handed to `done` with no lock held, which must wake its caller. How many.
pub fn drain_served(ep: usize, code: i32, server: u32, done: impl FnMut(Completed)) -> usize {
    end_in_service(ep, code, server, |_, r| r.server.load(Ordering::Relaxed) == server, done)
}

/// Complete with `code` each call in service on endpoint slot `ep` that `ends` names under the endpoint's lock, one per hold of it.
pub(super) fn end_in_service(
    ep: usize, code: i32, server: u32, ends: impl Fn(&Queue, &Rec) -> bool, mut done: impl FnMut(Completed),
) -> usize {
    let Some(l) = QUEUES.get(ep) else { return 0 };
    let dying = if code == PEER_DIED { server } else { NO_DONEE };
    let mut n = 0usize;
    for (i, r) in RECORDS.iter().enumerate() {
        let t = r.tag.load(Ordering::Acquire);
        if tag_ep(t) != ep || tag_state(t) != S_ACCEPTED {
            continue;
        }
        let c = {
            let q = l.lock_irqsave();
            let t = r.tag.load(Ordering::Relaxed);
            if tag_ep(t) != ep || tag_state(t) != S_ACCEPTED || !ends(&q, r) {
                continue;
            }
            complete_locked(i, ep, code, server, false, dying)
        };
        n += 1;
        done(c);
    }
    n
}

/// Tasks that serve endpoint slot `ep` (generation `gen`): the owner and the
/// members. 0 for a stale reference or an endpoint nobody serves.
pub fn group_size(ep: usize, gen: u32) -> usize {
    let Some(l) = QUEUES.get(ep) else { return 0 };
    let q = l.lock_irqsave();
    if q.gen != gen || gen == 0 || matches!(q.owner, UNCLAIMED | HANDOVER | 0) {
        return 0;
    }
    1 + q.n_joined as usize
}
