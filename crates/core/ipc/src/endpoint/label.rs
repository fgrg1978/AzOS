// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::ipc_msg::{principal_bit, send_label, LABEL_AGENT, LABEL_KNOWN, LABEL_REMOTE};
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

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
/// What no accept, reply or request takes out of a word.
const STICKY: u32 = KEPT | APART;
const _: () = assert!(LABEL_KNOWN < 1 << KEPT_SHIFT && STICKY & (SERVING | GUARD) == 0 && KEPT & APART == 0);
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
    match (slot(tid), principal_bit(kind)) {
        (Some(i), b) if b != 0 => {
            PRINCIPAL[i].store(b, Ordering::Release);
            true
        }
        _ => false,
    }
}

/// The thread in slot `from` execs, and its process's leader in `to` runs the image: it sheds neither who the thread
/// was besides the process nor what it had read. The leader's own scope was the old image's. The new image declared no
/// [`apart`], so its socket reads add to its scope.
#[cfg(any(test, feature = "personality-linux"))]
pub fn carry(from: usize, to: usize) {
    if cfg!(feature = "exec-principal-lost-canary") {
        return;
    }
    if let (Some(a), Some(b)) = (PRINCIPAL.get(from), PRINCIPAL.get(to)) {
        b.fetch_or(a.load(Ordering::Acquire), Ordering::AcqRel);
    }
    if let (Some(a), Some(b)) = (SCOPE.get(from), SCOPE.get(to)) {
        b.store(a.load(Ordering::Acquire) & !APART, Ordering::Release);
    }
}

/// `tid`'s principal bits, or'd with its process leader's. A thread of an agent is an agent.
pub fn principal_of(tid: u32) -> u32 {
    if !ENABLED {
        return 0;
    }
    let own = slot(tid).map_or(0, |i| PRINCIPAL[i].load(Ordering::Acquire));
    let lead = azos_sched::group::proc_tid(tid);
    if lead == tid {
        return own;
    }
    own | slot(lead).map_or(0, |i| PRINCIPAL[i].load(Ordering::Acquire))
}

/// The labels of a scope word, kept or not.
fn labels_in(word: u32) -> u32 {
    (word | (word >> KEPT_SHIFT)) & LABEL_KNOWN
}

/// Label of a message `tid` sends: `label`, its principal, and its scope.
pub fn outgoing(tid: u32, label: u32) -> u32 {
    if !ENABLED {
        return 0;
    }
    send_label(label | slot(tid).map_or(0, |i| labels_in(SCOPE[i].load(Ordering::Acquire))), principal_of(tid))
}

/// The badge and outgoing label of a call resolved through this handle.
pub fn call_metadata(tid: u32, h: azos_abi::cap::CapHandle, label: u32) -> Option<(u32, u32)> {
    crate::cap_store::with_table(tid, |t| {
        let badge = t.ext_of(h)?.badge;
        Some((badge, declassified(t, h, label)))
    })?
}

/// `label` sent through `h` of `t`, less what a declassify warrant on `h` lowers (spending it).
#[inline]
pub fn declassified(t: &crate::cap::CapTable, h: azos_abi::cap::CapHandle, label: u32) -> u32 {
    if label == 0 { 0 } else { t.take_declassify(h, label).map_or(label, |lowered| label & !lowered) }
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
    if let Some(i) = slot(tid) {
        if on {
            SCOPE[i].fetch_or(APART, Ordering::AcqRel);
        } else {
            SCOPE[i].fetch_and(!APART, Ordering::AcqRel);
        }
    }
}

/// `tid`'s process keeps its requests apart: the row is the process's, and each thread has a scope of its own.
pub fn apart(tid: u32) -> bool {
    slot(azos_sched::group::proc_tid(tid)).is_some_and(|i| SCOPE[i].load(Ordering::Acquire) & APART != 0)
}

/// `tid` took a request of its own off a socket (an unconnected datagram, a new connection). Its label adds to the
/// scope. Only a task that keeps its requests [`apart`] starts again from that label, and only outside an IPC
/// request or a call guard, whose scope a socket request never lowers.
pub fn request(tid: u32, label: u32) {
    let Some(i) = slot(tid) else { return };
    if !apart(tid) {
        return read(tid, label);
    }
    let label = label & LABEL_KNOWN;
    let _ = SCOPE[i].fetch_update(Ordering::AcqRel, Ordering::Acquire, |s| {
        let new = if s & SERVING != 0 { s | label } else { (s & STICKY) | label };
        shed(i, s, new);
        Some(new)
    });
}

/// `tid` read bytes labelled `label` off a socket. They add to its scope, and stay in it past the next accept or
/// reply unless `tid` keeps its requests [`apart`].
pub fn read(tid: u32, label: u32) {
    let Some(i) = slot(tid) else { return };
    let label = label & LABEL_KNOWN;
    if label != 0 {
        SCOPE[i].fetch_or(if apart(tid) { label } else { label << KEPT_SHIFT }, Ordering::AcqRel);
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
        let _ = s.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |w| {
            let new = (w & STICKY) | label | SERVING;
            shed(idx, w, new);
            Some(new)
        });
    }
}

/// [`leave`] by slot, as [`enter_slot`].
#[inline(always)]
pub fn leave_slot(idx: usize) {
    if let Some(s) = SCOPE.get(idx) {
        let _ = s.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |w| {
            shed(idx, w, w & STICKY);
            Some(w & STICKY)
        });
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
            Some(set | (w & APART))
        };
        SCOPE[i].fetch_update(Ordering::AcqRel, Ordering::Acquire, swap).unwrap_or_else(|w| w)
    });
    Scope { slot, prev, set: set | (prev & APART) }
}

impl Drop for Scope {
    fn drop(&mut self) {
        if let Some(i) = self.slot {
            let (prev, set) = (self.prev, self.set);
            let _ = SCOPE[i].fetch_update(Ordering::AcqRel, Ordering::Relaxed, |w| {
                Some(if w & GUARD != 0 { prev | (w & !set) } else { w | (prev & KEPT) })
            });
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
            Some(0)
        });
        PRINCIPAL[i].store(0, Ordering::Release);
        ACTING[i].store(0, Ordering::Relaxed);
    }
}

/// A fork child keeps the parent's principal, how it serves requests and every label the parent holds: the bytes are
/// in its copy of the memory, so no reply of the child's takes them out. It starts out of any request.
#[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
pub(super) fn inherit(parent: u32, child: u32) {
    let (Some(p), Some(c)) = (slot(parent), slot(child)) else { return };
    PRINCIPAL[c].store(PRINCIPAL[p].load(Ordering::Acquire), Ordering::Release);
    let opt = if apart(parent) { APART } else { 0 };
    SCOPE[c].store(opt | labels_in(SCOPE[p].load(Ordering::Acquire)) << KEPT_SHIFT, Ordering::Release);
}

#[doc(hidden)]
pub fn __reset_for_tests() {
    for i in 0..SLOTS {
        PRINCIPAL[i].store(0, Ordering::Relaxed);
        SCOPE[i].store(0, Ordering::Relaxed);
        ACTING[i].store(0, Ordering::Relaxed);
    }
    for e in ENVELOPE.iter() {
        e.store(0, Ordering::Relaxed);
    }
    KEEP.store(LABEL_AGENT | LABEL_REMOTE, Ordering::Relaxed);
}
