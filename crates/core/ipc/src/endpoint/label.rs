// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::ipc_msg::{principal_bit, send_label, LABEL_AGENT, LABEL_KNOWN, LABEL_REMOTE, LABEL_SYSTEM};
use core::sync::atomic::{fence, AtomicU32, AtomicU64, AtomicU8, Ordering};

/// `IPC_LABELS`. Off, every function below answers "no label" and the tables have no slots.
pub const ENABLED: bool = azos_limits::IPC_LABELS;
const SLOTS: usize = if ENABLED { azos_sched::task::MAX_TASKS } else { 0 };
/// Kinds the ABI knows (`LABEL_KNOWN`).
const KINDS: usize = 4;
/// `Envelope::Contained`.
pub const LEVEL_MAX: u8 = 3;

static PRINCIPAL: [AtomicU32; SLOTS] = [const { AtomicU32::new(0) }; SLOTS];
static SCOPE: [AtomicU32; SLOTS] = [const { AtomicU32::new(0) }; SLOTS];
/// The task in each slot runs work of the tid in the upper half, on data of the label in the lower ([`acting`]). Written
/// and read by that task alone.
static ACTING: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
/// In the slot of a process's leader: the labels one of its threads read, on their way to the others, and in the upper half those
/// every thread [`KEPT`]. Neither goes down while the process lives ([`share`]).
static SHARED: [AtomicU32; SLOTS] = [const { AtomicU32::new(0) }; SLOTS];
/// In a scope word: an IPC request or a call guard set this scope, and no socket request replaces it. Never part of a label.
const SERVING: u32 = 1 << 31;
/// A scope word's upper half: labels read off sockets by a task that does not keep its requests [`apart`]. No accept, reply or read takes them out.
const KEPT_SHIFT: u32 = 16;
const KEPT: u32 = LABEL_KNOWN << KEPT_SHIFT;
/// In a scope word: a call guard set it, and no accept or reply has replaced it since.
const GUARD: u32 = 1 << 30;
/// In the scope word of the task [`set_apart`] named: its row keeps its requests apart. In the word, so the fast
/// path reads it from the line it writes.
const APART: u32 = 1 << 29;
/// Beside [`APART`], in the leader's word: the row keeps what one thread reads from the others ([`set_threads_apart`]).
const THREADS_APART: u32 = 1 << 27;
/// What the row says.
const ROW: u32 = APART | THREADS_APART;
/// In a scope word: a ring of the task's holds labels of bytes it received and the task has not read ([`receive`]).
/// Every accept and reply takes it out, and [`carry_unread`] puts it back while that is so.
const UNREAD: u32 = 1 << 28;
/// In a scope word: the task was told to [`forget`] what it held. For one that ends, nobody knows from then on.
const FORGOTTEN: u32 = 1 << 26;
/// What no accept, reply or request takes out of a word.
const STICKY: u32 = KEPT | ROW;
const _: () = assert!(LABEL_KNOWN < 1 << KEPT_SHIFT && STICKY & (SERVING | GUARD | UNREAD | FORGOTTEN) == 0 && KEPT & ROW == 0);
static ENVELOPE: [AtomicU8; KINDS] = [const { AtomicU8::new(0) }; KINDS];
/// The labels a ring's entries keep once their task sheds them: what a socket passes on, and every kind with an envelope.
static KEEP: AtomicU32 = AtomicU32::new(LABEL_AGENT | LABEL_REMOTE);

fn slot(tid: u32) -> Option<usize> {
    if !ENABLED {
        return None;
    }
    azos_sched::idx_for_tid(tid)
}

/// Set `tid`'s principal to `kind`. `false` when the task is gone or the ABI does not know `kind`.
pub fn set_principal(tid: u32, kind: u8) -> bool {
    let bit = principal_bit(kind);
    ENABLED && bit != 0 && azos_sched::in_slot_of(tid, |i| PRINCIPAL[i].store(bit, Ordering::Release)).is_some()
}

/// The thread in slot `from` execs, and its process's leader in `to` runs the image: it sheds neither who the thread
/// was besides the process nor what it had read. The leader's own scope was the old image's: it stays with what the leader
/// had published on a ring. The new image declared no [`apart`], nor its threads to be: its socket reads add to its scope.
#[cfg(any(test, feature = "personality-linux"))]
pub fn carry(from: usize, to: usize) {
    if cfg!(feature = "exec-principal-lost-canary") {
        return;
    }
    if let (Some(a), Some(b)) = (PRINCIPAL.get(from), PRINCIPAL.get(to)) {
        b.fetch_or(a.load(Ordering::Acquire), Ordering::AcqRel);
    }
    if let (Some(a), Some(b)) = (SCOPE.get(from), SCOPE.get(to)) {
        let kept = a.load(Ordering::Acquire) & !(ROW | UNREAD);
        let _ = b.fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| {
            shed(to, labels_in(old), kept);
            Some(kept)
        });
    }
}

/// What the tables say of a task, read while its slot was its own.
struct Held {
    scope: u32,
    principal: u32,
    /// The leader of its process, itself for one.
    lead: u32,
    /// It ends, and what it held is [`forget`]-ed already. Until then it is answered for as any other.
    ending: bool,
}

/// What `tid` holds. `None` once its slot is another's, whose labels are never answered for it. No lock: the fast path asks.
#[inline]
fn held(tid: u32) -> Option<Held> {
    if !ENABLED {
        return None;
    }
    azos_sched::read_slot_of(tid, |i| {
        let lead = azos_sched::group::lead_of_idx(i);
        if lead != 0 {
            // What `tid` says was loaded from memory its threads share before the label is: [`tell`] writes them the other way round.
            fence(Ordering::Acquire);
        }
        // The other way round than `forget`: no principal is read as none while the scope says nothing of it.
        let principal = PRINCIPAL[i].load(Ordering::Acquire);
        let scope = SCOPE[i].load(Ordering::Acquire);
        let ending = scope & FORGOTTEN != 0 && azos_sched::scheduler::slot_is_exiting(i);
        Held { scope, principal, lead: if lead == 0 { tid } else { lead }, ending }
    })
}

/// The principal of a task that is gone, or has been told to [`forget`]: what it was is lost. An agent is held to the most, and a
/// user's rights are not its.
const GONE_PRINCIPAL: u32 = LABEL_AGENT;
/// The labels of what such a task says or orders. None of them would let its data out unmarked.
const GONE: u32 = LABEL_KNOWN;

/// [`held`] of a task whose labels are known, else `gone`. TID 0 is no task, and is nobody's.
#[inline]
fn of_live(tid: u32, gone: u32, read: impl FnOnce(&Held) -> u32) -> u32 {
    match held(tid).filter(|h| !h.ending) {
        Some(h) => read(&h),
        None => if ENABLED && tid != 0 { gone } else { 0 },
    }
}

/// `tid`'s principal bits, or'd with its process leader's. A thread of an agent is an agent, and so is a task that is gone.
pub fn principal_of(tid: u32) -> u32 {
    of_live(tid, GONE_PRINCIPAL, |h| principal(tid, h))
}

fn principal(tid: u32, h: &Held) -> u32 {
    // The leader ends after its threads.
    h.principal | if h.lead == tid { 0 } else { of_live(h.lead, GONE_PRINCIPAL, |l| l.principal) }
}

/// The labels of a scope word, kept or not.
fn labels_in(word: u32) -> u32 {
    (word | (word >> KEPT_SHIFT)) & LABEL_KNOWN
}

/// Label of a message `tid` sends: `label`, its principal, and its scope. Every label for a task that is gone.
pub fn outgoing(tid: u32, label: u32) -> u32 {
    if !ENABLED {
        return 0;
    }
    label | of_live(tid, GONE, |h| sent(tid, h))
}

fn sent(tid: u32, h: &Held) -> u32 {
    send_label(labels_in(h.scope), principal(tid, h))
}

/// What thread `tid` of a ring's process works on, to the pass that runs the ring. None for one that is gone: before its slot went,
/// it left its labels with the ring ([`forget`]).
pub fn of_thread(tid: u32) -> u32 {
    held(tid).map_or(0, |h| sent(tid, &h))
}

/// The badge and outgoing label of a call resolved through this handle. `None` for one that is closed.
pub fn call_metadata(tid: u32, h: azos_abi::cap::CapHandle, label: u32) -> Option<(u32, u32)> {
    // `ext_of` reads the slot's word again after the badge, so the badge is of this very capability.
    let badge = crate::cap_store::read_table(tid, |t| t.ext_of(h)).flatten()?.badge;
    Some((badge, declassified(tid, h, label)))
}

/// `label` sent through `h` of `tid`, less what a declassify warrant on `h` lowers (spending it). The table is locked for a label that
/// meets a warrant, and for nothing else. A handle that closes between the two looks lowers nothing.
#[inline]
pub fn declassified(tid: u32, h: azos_abi::cap::CapHandle, label: u32) -> u32 {
    if label == 0 || !crate::cap_store::read_table(tid, |t| t.declassifies(h)).flatten().unwrap_or(false) {
        return label;
    }
    crate::cap_store::with_table(tid, |t| t.take_declassify(h, label)).flatten().map_or(label, |lowered| label & !lowered)
}

/// The task in slot `i`, whose scope word is `was`, goes on to work under `new`. The entries it has published on a ring
/// and nobody has run are still of the data it had read. Before the word changes.
#[inline(always)]
fn shed(i: usize, was: u32, new: u32) {
    let gone = was & KEEP.load(Ordering::Relaxed) & !labels_in(new);
    if gone != 0 {
        crate::io_ring::shed(i, gone);
    }
}

/// `tid` accepted `label`. Its scope is that, and what it keeps of its sockets, until it replies ([`leave`]).
pub fn enter(tid: u32, label: u32) {
    if let Some(i) = slot(tid) {
        settle_slot(i);
        enter_slot(i, label);
    }
}

/// `tid` replied: out of the request. Its scope is what it keeps of its sockets.
pub fn leave(tid: u32) {
    if let Some(i) = slot(tid) {
        leave_slot(i);
    }
}

/// `tid` read an answer labelled `label`: data like a socket [`read`], held as one.
pub fn absorb(tid: u32, label: u32) {
    read(tid, label);
}

/// `tid`'s row says it keeps its socket requests apart (`requests_apart`): one request's data never reaches the next.
pub fn set_apart(tid: u32, on: bool) {
    set_row(tid, APART, on);
}

/// `tid`'s row says each of its threads works on data of its own (`threads_apart`): what one reads marks no other. For a server
/// that gives each connection a thread, and hands nothing from one to the next.
pub fn set_threads_apart(tid: u32, on: bool) {
    set_row(tid, THREADS_APART, on);
}

fn set_row(tid: u32, says: u32, on: bool) {
    if ENABLED {
        azos_sched::in_slot_of(tid, |i| match on {
            true => SCOPE[i].fetch_or(says, Ordering::AcqRel),
            false => SCOPE[i].fetch_and(!says, Ordering::AcqRel),
        });
    }
}

/// `tid`'s process keeps its requests apart: the row is the process's, and each thread has a scope of its own. Not a task that is
/// gone: what is told of it is then held as read, the stricter of the two.
pub fn apart(tid: u32) -> bool {
    row(tid) & APART != 0
}

/// The [`ROW`] bits of `tid`'s process.
fn row(tid: u32) -> u32 {
    let lead = held(tid).and_then(|h| if h.lead == tid { Some(h) } else { held(h.lead) });
    lead.map_or(0, |h| h.scope & ROW)
}

/// What of `label` goes to other threads. `system` marks no data as anybody's.
#[inline(always)]
fn of_data(label: u32) -> u32 {
    label & LABEL_KNOWN & !LABEL_SYSTEM
}

/// Must the other threads of the task in slot `i` still be told that it read `label`? `Some` of its leader; `None` too for a
/// process of one thread.
#[inline(always)]
fn to_tell(i: usize, label: u32) -> Option<u32> {
    let label = of_data(label);
    if !ENABLED || azos_limits::IPC_LABELS_PER_THREAD || label == 0 {
        return None;
    }
    let lead = azos_sched::group::lead_of_idx(i);
    if lead == 0 {
        return None;
    }
    let (told, row) = azos_sched::read_slot_of(lead, |l| (SHARED[l].load(Ordering::Acquire), SCOPE[l].load(Ordering::Acquire)))?;
    (row & THREADS_APART == 0 && (told >> KEPT_SHIFT) & label != label).then_some(lead)
}

/// [`to_tell`] for the fast path: an answer that says yes takes the ordinary one, which tells them ([`absorb`]) with no endpoint locked.
#[inline(always)]
pub fn untold(idx: usize, label: u32) -> bool {
    to_tell(idx, label).is_some()
}

/// `tid` has read `label`, and its other threads share the memory the bytes go to: each keeps it until it ends, since nothing says when
/// it is done with what another one read. After `tid`'s own scope has it and before the bytes land, so whatever a thread begins to
/// send once the read is over is marked. A send looks up its own thread only.
pub(crate) fn share(tid: u32, label: u32) {
    let label = of_data(label);
    if !ENABLED || label == 0 {
        return;
    }
    // With the one in `descend`: a thread `tid` is making is found here, or finds the label in `tid`'s scope.
    fence(Ordering::SeqCst);
    if let Some(lead) = azos_sched::read_slot_of(tid, |i| to_tell(i, label)).flatten() {
        tell(tid, lead, label);
    }
}

/// One thread at a time, each written while its slot is held, and no lock over the list.
#[cold]
#[inline(never)]
fn tell(tid: u32, lead: u32, label: u32) {
    azos_sched::in_slot_of(lead, |l| SHARED[l].fetch_or(label, Ordering::SeqCst));
    // With the second one in `descend`: a thread that joins too late to be in the list finds the label in `SHARED`.
    fence(Ordering::SeqCst);
    azos_sched::group::any_member(lead, |t| {
        if t != tid {
            keep(t, label);
        }
        false
    });
    // One that keeps its requests apart holds it for this request only: a later read by another thread is news to it.
    if held(tid).is_some_and(|h| (h.scope >> KEPT_SHIFT) & label == label) {
        azos_sched::in_slot_of(lead, |l| SHARED[l].fetch_or(label << KEPT_SHIFT, Ordering::AcqRel));
    }
    // Every mark before the bytes, which the caller stores next: the release of the lock they were written under does not say so.
    fence(Ordering::Release);
}

/// `tid` took a request of its own off a socket (an unconnected datagram, a new connection). Its label adds to the
/// scope. Only a task that keeps its requests [`apart`] starts again from that label, and only outside an IPC
/// request or a call guard, whose scope a socket request never lowers. No other thread of its lets go of anything then.
pub fn request(tid: u32, label: u32) {
    let Some(i) = slot(tid) else { return };
    if !apart(tid) {
        return read(tid, label);
    }
    let label = label & LABEL_KNOWN;
    let swap = |s: u32| {
        let new = if s & SERVING != 0 { s | label } else { (s & STICKY) | label };
        shed(i, s, new);
        Some(new)
    };
    let was = SCOPE[i].fetch_update(Ordering::AcqRel, Ordering::Acquire, swap).unwrap_or_else(|s| s);
    carry_unread(i, was, true);
    share(tid, label);
}

/// `tid` read bytes labelled `label` off a socket. They add to its scope, and stay in it past the next accept or
/// reply unless `tid` keeps its requests [`apart`]. The other threads of its program hold them too ([`share`]).
/// `tid` may be another task that ends meanwhile, a caller that is answered or a ring's owner: the label goes to it or to nobody.
/// So it is for [`receive`] and [`keep`].
pub fn read(tid: u32, label: u32) {
    let label = label & LABEL_KNOWN;
    let add = if apart(tid) { label } else { label << KEPT_SHIFT };
    add_new(tid, add);
    share(tid, label);
}

/// Most labels are nothing new to the scope, and those hold no slot.
fn add_new(tid: u32, add: u32) {
    let Some(i) = slot(tid).filter(|_| add != 0) else { return };
    if SCOPE[i].load(Ordering::Acquire) & add != add {
        azos_sched::in_slot_of(tid, |i| SCOPE[i].fetch_or(add, Ordering::AcqRel));
    }
}

/// A ring of `tid`'s received bytes labelled `label`, and `tid` keeps its requests [`apart`]: they stay in its scope,
/// through accepts and replies, until it has read them. Written even when the scope has them: an accept or a reply that takes them
/// out must find this write, or this write its new word ([`carry_unread`]), and a plain look promises neither.
pub fn receive(tid: u32, label: u32) {
    if ENABLED {
        azos_sched::in_slot_of(tid, |i| SCOPE[i].fetch_or((label & LABEL_KNOWN) | UNREAD, Ordering::AcqRel));
    }
}

/// `tid` has data labelled `label`, and nothing will tell when it is done with it: the label stays until `tid` ends.
pub fn keep(tid: u32, label: u32) {
    add_new(tid, (label & LABEL_KNOWN) << KEPT_SHIFT);
}

/// The running task, in slot `idx`, is between requests: what it has read off its rings leaves with its last one. Before
/// it parks, since the CPU that claims it for a call ([`enter_slot`]) does not look at the rings.
#[inline(always)]
pub fn settle_slot(idx: usize) {
    if SCOPE.get(idx).is_some_and(|s| s.load(Ordering::Relaxed) & UNREAD != 0) {
        crate::io_ring::let_go(idx);
    }
}

/// The scope word `was` of the task in slot `idx` gave way to another: what its rings hold unread goes into that one.
/// `own`: the task itself runs this, so what it has read is let go first. After the word changed: a label that arrives
/// is in its ring's before it is in the word, so it is seen here or added to the new word.
#[inline(always)]
fn carry_unread(idx: usize, was: u32, own: bool) {
    if was & UNREAD != 0 {
        hold_unread(idx, own);
    }
}

#[cold]
#[inline(never)]
fn hold_unread(idx: usize, own: bool) {
    if own {
        crate::io_ring::let_go(idx);
    }
    let labels = crate::io_ring::unread(idx);
    if labels != 0 {
        SCOPE[idx].fetch_or(labels | UNREAD, Ordering::AcqRel);
    }
}

/// Register-only accept. No label word, so the label is the caller's. The caller stays parked, so its scope cannot move.
pub fn accepted(server: u32, caller: u32) {
    if ENABLED {
        enter(server, outgoing(caller, 0));
    }
}

/// Before the reply is published. By collect time the server may already be in the next request, and a fast-path caller never collects.
pub fn answering(server: u32, caller: u32) {
    if ENABLED {
        absorb(caller, outgoing(server, 0));
    }
}

/// [`enter`] by slot. The fast path already holds the slot, under the endpoint lock.
#[inline(always)]
pub fn enter_slot(idx: usize, label: u32) {
    if let Some(s) = SCOPE.get(idx) {
        // One step: a ring's pass on another hart may add to the word, or read it.
        let swap = |w: u32| {
            let new = (w & STICKY) | label | SERVING;
            shed(idx, w, new);
            Some(new)
        };
        let was = s.fetch_update(Ordering::AcqRel, Ordering::Relaxed, swap).unwrap_or_else(|w| w);
        carry_unread(idx, was, false);
    }
}

/// [`leave`] by slot, as [`enter_slot`]. The task in the slot runs it.
#[inline(always)]
pub fn leave_slot(idx: usize) {
    if let Some(s) = SCOPE.get(idx) {
        let swap = |w: u32| {
            shed(idx, w, w & STICKY);
            Some(w & STICKY)
        };
        let was = s.fetch_update(Ordering::AcqRel, Ordering::Relaxed, swap).unwrap_or_else(|w| w);
        carry_unread(idx, was, true);
    }
}

/// [`absorb`] by slot, as [`enter_slot`]. The opt-in is read from the slot's own word: a thread other than the one
/// the row named keeps the answer, the safe side of [`apart`].
#[inline(always)]
pub fn absorb_slot(idx: usize, label: u32) {
    let label = label & LABEL_KNOWN;
    if let (Some(s), true) = (SCOPE.get(idx), label != 0) {
        let _ = s.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |w| {
            Some(w | if w & APART != 0 { label } else { label << KEPT_SHIFT })
        });
    }
}

/// Holds `tid`'s scope at `label` for one call. The drop gives back the scope it held, plus what was read meanwhile;
/// after an accept or a reply inside the call, only what `tid` keeps of its sockets comes back.
pub struct Scope {
    slot: Option<usize>,
    prev: u32,
    set: u32,
}

pub fn scope(tid: u32, label: u32) -> Scope {
    let slot = slot(tid);
    let set = (label & LABEL_KNOWN) | SERVING | GUARD;
    let prev = slot.map_or(0, |i| {
        let swap = |w: u32| {
            shed(i, labels_in(w), set);
            Some(set | (w & (ROW | UNREAD)))
        };
        SCOPE[i].fetch_update(Ordering::AcqRel, Ordering::Acquire, swap).unwrap_or_else(|w| w)
    });
    Scope { slot, prev, set: set | (prev & ROW) }
}

impl Drop for Scope {
    fn drop(&mut self) {
        if let Some(i) = self.slot {
            let (prev, set) = (self.prev, self.set);
            let swap = |w: u32| Some(if w & GUARD != 0 { prev | (w & !set) } else { w | (prev & KEPT) });
            let was = SCOPE[i].fetch_update(Ordering::AcqRel, Ordering::Relaxed, swap).unwrap_or_else(|w| w);
            // One that came during the call may be among the labels of the call itself.
            carry_unread(i, was, false);
        }
    }
}

/// While it lives, what the running task does for `tid` is judged on `label` too ([`provenance_of`]).
#[must_use]
pub struct Acting {
    word: Option<&'static AtomicU64>,
    prev: u64,
}

/// The running task's word.
fn running() -> Option<&'static AtomicU64> {
    if !ENABLED {
        return None;
    }
    azos_sched::current_task_slot().and_then(|(i, _)| ACTING.get(i))
}

/// For work `tid` ordered and another task runs. `tid` may be running elsewhere, so its own scope is left alone.
pub fn acting(tid: u32, label: u32) -> Acting {
    let word = running();
    let new = (tid as u64) << 32 | (label & LABEL_KNOWN) as u64;
    Acting { word, prev: word.map_or(0, |w| w.swap(new, Ordering::Relaxed)) }
}

impl Drop for Acting {
    fn drop(&mut self) {
        if let Some(w) = self.word {
            w.store(self.prev, Ordering::Relaxed);
        }
    }
}

/// The label the running task holds for work of `tid`'s, 0 for none.
fn acted(tid: u32) -> u32 {
    let word = running().map_or(0, |w| w.load(Ordering::Relaxed));
    if (word >> 32) as u32 == tid { word as u32 } else { 0 }
}

/// Scope plus own principal.
pub fn effective(tid: u32) -> u32 {
    outgoing(tid, 0)
}

/// Meet `kind`'s envelope with `level`. Several classes keep the most restrictive. Clamped to [`LEVEL_MAX`].
pub fn set_envelope(kind: u8, level: u8) {
    if !ENABLED {
        return;
    }
    if let Some(e) = ENVELOPE.get(kind as usize) {
        e.fetch_max(level.min(LEVEL_MAX), Ordering::AcqRel);
        if level != 0 {
            KEEP.fetch_or(principal_bit(kind), Ordering::AcqRel);
        }
    }
}

/// Most restrictive envelope of the kinds in `label`. 0 (`Full`) when empty.
pub fn envelope_of(label: u32) -> u8 {
    let mut meet = 0u8;
    for (k, e) in ENVELOPE.iter().enumerate() {
        if label >> k & 1 != 0 {
            meet = meet.max(e.load(Ordering::Acquire));
        }
    }
    meet
}

/// Label of the data `tid` works on, or that the running task handles for it, and the meet of the envelopes over it.
pub fn provenance_of(tid: u32) -> (u32, u8) {
    if !ENABLED {
        return (0, 0);
    }
    let label = outgoing(tid, acted(tid));
    (label, envelope_of(label))
}

/// `tid` is gone or restarting. What a thread published on its process's ring outlives it.
pub(super) fn forget(tid: u32) {
    if let Some(i) = slot(tid) {
        let who = PRINCIPAL[i].load(Ordering::Acquire);
        let _ = SCOPE[i].fetch_update(Ordering::AcqRel, Ordering::Acquire, |w| {
            shed(i, who | labels_in(w), 0);
            Some(FORGOTTEN)
        });
        PRINCIPAL[i].store(0, Ordering::Release);
        ACTING[i].store(0, Ordering::Relaxed);
        SHARED[i].store(0, Ordering::Release);
    }
}

/// `tid` is new, and starts on nobody's data. The task that had its slot before may have been told of a label, an answer's
/// or a ring's, after it was [`forget`]-ed. A program another one starts gets that one's ([`descend`]).
pub fn begin(tid: u32) {
    if let Some(i) = slot(tid) {
        PRINCIPAL[i].store(0, Ordering::Release);
        SCOPE[i].store(0, Ordering::Release);
        SHARED[i].store(0, Ordering::Release);
    }
}

/// A fork child keeps the parent's principal, how it serves requests and every label the parent holds: the bytes are
/// in its copy of the memory, so no reply of the child's takes them out. It starts out of any request.
#[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
pub(super) fn inherit(parent: u32, child: u32) {
    let (Some(p), Some(c)) = (slot(parent), slot(child)) else { return };
    PRINCIPAL[c].store(PRINCIPAL[p].load(Ordering::Acquire), Ordering::Release);
    SHARED[c].store(0, Ordering::Release);
    SCOPE[c].store(row(parent) | labels_in(SCOPE[p].load(Ordering::Acquire)) << KEPT_SHIFT, Ordering::Release);
}

/// `starter` spawns `child`, a program or a thread, which has not run: what it is told to do comes from the data `starter`
/// works on, so it keeps those labels past every reply of its own. Who it acts as is its row's to say, but what an agent starts stays an agent's.
/// `system` marks no data as anybody's. A thread is in its program's group already, and starts with what any thread of it has read too.
pub fn descend(starter: u32, child: u32) {
    let (Some(s), Some(c)) = (slot(starter), slot(child)) else { return };
    // A label another task gives `starter` now, and which finds no thread to tell, is in the scope read here.
    fence(Ordering::SeqCst);
    let data = labels_in(SCOPE[s].load(Ordering::Acquire)) & !LABEL_SYSTEM;
    SHARED[c].store(0, Ordering::Release);
    SCOPE[c].store((data | (principal_of(starter) & LABEL_AGENT)) << KEPT_SHIFT, Ordering::Release);
    // One on its way to the threads is written over the word above, or is on the leader by now.
    fence(Ordering::SeqCst);
    let lead = azos_sched::group::lead_of_idx(c);
    if lead != 0 {
        let told = azos_sched::read_slot_of(lead, |l| SHARED[l].load(Ordering::Acquire)).unwrap_or(LABEL_KNOWN);
        SCOPE[c].fetch_or((told & LABEL_KNOWN) << KEPT_SHIFT, Ordering::AcqRel);
    }
}

/// `child`, which has not run, is the session of a person who has just proved who they are: nothing its starter had read is theirs.
pub fn begin_session(child: u32) {
    if let Some(i) = slot(child) {
        SCOPE[i].fetch_and(!KEPT, Ordering::AcqRel);
    }
}

#[doc(hidden)]
pub fn __reset_for_tests() {
    for i in 0..SLOTS {
        PRINCIPAL[i].store(0, Ordering::Relaxed);
        SCOPE[i].store(0, Ordering::Relaxed);
        ACTING[i].store(0, Ordering::Relaxed);
        SHARED[i].store(0, Ordering::Relaxed);
    }
    for e in ENVELOPE.iter() {
        e.store(0, Ordering::Relaxed);
    }
    KEEP.store(LABEL_AGENT | LABEL_REMOTE, Ordering::Relaxed);
}
