// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The descriptor-form message beside a call record: the request, then the answer.

use super::*;

/// A v2 message as it waits in its record: the inline words and the
/// receiver's handles of the capabilities moved with it (the move happened
/// in the sender's trap, before the message was published).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Payload {
    /// Inline words used, `0..=V2_WORDS`.
    pub n_words: u8,
    /// Capability handles used, `0..=V2_CAPS`.
    pub n_caps: u8,
    /// Inline data.
    pub words: [u64; V2_WORDS],
    /// The receiver's handles.
    pub caps: [azos_abi::cap::HandleWord; V2_CAPS],
    /// The caller's deadline (`MsgDesc::deadline`): absolute ns on
    /// `clock_id`, 0 = none. Carried so the server reads it (deadline
    /// inheritance); an answer carries none.
    pub deadline: u64,
    /// The clock `deadline` is on (`ClockId` raw value, 0 = MONO).
    pub clock_id: u32,
    /// The provenance label (`MsgDesc::label`): the sender's own principal
    /// already ORed in by the syscall layer. Travels with the message in
    /// both directions, so the server reads the union in the request and the
    /// caller in the answer (innovation B4).
    pub label: u32,
    /// The kernel's flags of the message (`MSG_LATE` on an answer): set by the
    /// syscall layer, never copied from what a task sent.
    pub flags: u32,
    /// Whose work the message is: the launch id of the Domain it acts for, 0 not told. Written by the syscall layer.
    pub origin: u64,
    /// The number of the request it belongs to, 0 none. An answer has the number of its call.
    pub request: u64,
}

impl Payload {
    /// No words, no capabilities, no deadline, no label, no flag.
    pub const EMPTY: Self = Payload {
        n_words: 0, n_caps: 0, words: [0; V2_WORDS], caps: [0; V2_CAPS], deadline: 0, clock_id: 0, label: 0, flags: 0, origin: 0,
        request: 0,
    };

    /// What a sent descriptor carries: the words its count names, never one past them, and `got`, the receiver's
    /// handles of the capabilities that moved. `label` has the sender's principal added.
    #[inline(always)]
    pub fn of(d: &azos_abi::ipc_msg::MsgDesc, got: &[azos_abi::cap::CapHandle], label: u32) -> Self {
        let mut p = Payload { n_words: d.n_words, n_caps: got.len() as u8, label, ..Self::EMPTY };
        for (w, s) in p.words.iter_mut().zip(d.words.iter()).take(d.n_words as usize) {
            *w = *s;
        }
        for (c, h) in p.caps.iter_mut().zip(got.iter()) {
            *c = h.to_word();
        }
        p
    }
}

/// Per record, beside it like [`BADGES`]: the v2 request (valid while `gen`
/// is the record's generation) and then the v2 answer (`gen` with
/// [`REPLY_MARK`]). One slot serves both: the request is read on accept,
/// before any answer can be staged. What the call says of itself is kept
/// apart, in `told`: its holder may ask for it after an answer was staged.
/// A v1 call never writes it.
pub(super) struct V2Msg {
    pub(super) gen: AtomicU64,
    pub(super) counts: AtomicU32,
    words: [AtomicU64; V2_WORDS],
    pub(super) caps: [core::sync::atomic::AtomicUsize; V2_CAPS],
    deadline: AtomicU64,
    clock_id: AtomicU32,
    label: AtomicU32,
    origin: AtomicU64,
    request: AtomicU64,
    told: ToldCell,
}

/// [`Told`] of the request, valid while [`BADGES`] has the record's generation. No answer writes it.
struct ToldCell {
    label: AtomicU32,
    origin: AtomicU64,
    request: AtomicU64,
}

impl V2Msg {
    pub(super) const fn new() -> Self {
        V2Msg {
            gen: AtomicU64::new(NO_BADGE_GEN),
            counts: AtomicU32::new(0),
            words: [const { AtomicU64::new(0) }; V2_WORDS],
            caps: [const { core::sync::atomic::AtomicUsize::new(0) }; V2_CAPS],
            deadline: AtomicU64::new(0),
            clock_id: AtomicU32::new(0),
            label: AtomicU32::new(0),
            origin: AtomicU64::new(0),
            request: AtomicU64::new(0),
            told: ToldCell { label: AtomicU32::new(0), origin: AtomicU64::new(0), request: AtomicU64::new(0) },
        }
    }
}

/// Marks a [`V2Msg`] that holds an answer, not a request.
pub(super) const REPLY_MARK: u64 = 1 << 63;

/// [`V2Msg::counts`] bit: a register-form accept may take this request (it
/// fits the registers: see [`stamp_msg`]).
pub(super) const FITS_REGS: u32 = 1 << 16;

/// [`V2Msg::counts`] bit: the message is an answer given after its ceiling. It is
/// `MSG_LATE` (bit 29 of the descriptor's flags, `KERNEL_FLAG_SHIFT`) in `Payload::flags`.
const LATE_BIT: u32 = 17;
const KERNEL_FLAG_SHIFT: u32 = 29;

pub(super) fn put_msg(m: &V2Msg, p: &Payload, gen: u64) {
    let nw = (p.n_words as usize).min(V2_WORDS);
    let nc = (p.n_caps as usize).min(V2_CAPS);
    for (d, s) in m.words.iter().zip(p.words.iter()).take(nw) {
        d.store(*s, Ordering::Relaxed);
    }
    for (d, s) in m.caps.iter().zip(p.caps.iter()).take(nc) {
        d.store(*s, Ordering::Relaxed);
    }
    m.deadline.store(p.deadline, Ordering::Relaxed);
    m.clock_id.store(p.clock_id, Ordering::Relaxed);
    m.label.store(p.label, Ordering::Relaxed);
    m.origin.store(p.origin, Ordering::Relaxed);
    m.request.store(p.request, Ordering::Relaxed);
    // The one kernel flag a message carries (`MSG_LATE`, bit 29) rides in a spare bit
    // of `counts`, so a message costs no word more.
    let late = if cfg!(feature = "ipc-flag-drop-canary") { 0 } else { (p.flags >> KERNEL_FLAG_SHIFT) & 1 };
    m.counts.store(nw as u32 | (nc as u32) << 8 | late << LATE_BIT, Ordering::Relaxed);
    m.gen.store(gen, Ordering::Relaxed);
}

/// [`put_msg`] for a request.
pub(super) fn put_request(m: &V2Msg, p: &Payload, gen: u64) {
    m.told.label.store(p.label, Ordering::Relaxed);
    m.told.origin.store(p.origin, Ordering::Relaxed);
    m.told.request.store(p.request, Ordering::Relaxed);
    put_msg(m, p, gen);
}

/// The call of record `i`, generation `gen`, has another holder: an answer the one before staged and did not publish is not its
/// answer. Under the record's endpoint lock.
pub(super) fn unstage(i: usize, gen: u64) {
    let m = &V2MSGS[i];
    if m.gen.load(Ordering::Relaxed) == gen | REPLY_MARK {
        m.gen.store(NO_BADGE_GEN, Ordering::Relaxed);
    }
}

pub(super) fn get_msg(m: &V2Msg) -> Payload {
    let c = m.counts.load(Ordering::Relaxed);
    let mut p = Payload::EMPTY;
    p.deadline = m.deadline.load(Ordering::Relaxed);
    p.clock_id = m.clock_id.load(Ordering::Relaxed);
    p.label = m.label.load(Ordering::Relaxed);
    p.origin = m.origin.load(Ordering::Relaxed);
    p.request = m.request.load(Ordering::Relaxed);
    p.flags = ((c >> LATE_BIT) & 1) << KERNEL_FLAG_SHIFT;
    p.n_words = ((c & 0xff) as usize).min(V2_WORDS) as u8;
    p.n_caps = (((c >> 8) & 0xff) as usize).min(V2_CAPS) as u8;
    for (d, s) in p.words.iter_mut().zip(m.words.iter()).take(p.n_words as usize) {
        *d = s.load(Ordering::Relaxed);
    }
    for (d, s) in p.caps.iter_mut().zip(m.caps.iter()).take(p.n_caps as usize) {
        *d = s.load(Ordering::Relaxed);
    }
    p
}

/// A call that a task has in service, as one that acts for it has to know it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Served {
    pub caller: u32,
    /// Of a descriptor-form call: its label, origin and request. `None` for a register-form one, which tells none.
    pub told: Option<Told>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Told {
    pub label: u32,
    pub origin: u64,
    pub request: u64,
}

/// The unanswered call `handle` names, when `holder` holds its reply warrant.
pub fn served(handle: u64, holder: u32) -> Option<Served> {
    let i = handle_rec(handle)?;
    let (_, t, q) = lock_rec(i)?;
    let (r, said) = (rec(i), &V2MSGS[i].told);
    if tag_state(t) != S_ACCEPTED || tag_gen(t) != handle_gen(handle) || r.server.load(Ordering::Relaxed) != holder {
        return None;
    }
    // A caller stamps its message and its badge before it queues the call, and only while the record is free.
    let told = (BADGES[i].gen.load(Ordering::Relaxed) == tag_gen(t)).then(|| Told {
        label: said.label.load(Ordering::Relaxed),
        origin: said.origin.load(Ordering::Relaxed),
        request: said.request.load(Ordering::Relaxed),
    });
    let caller = r.caller.load(Ordering::Relaxed);
    drop(q);
    Some(Served { caller, told })
}
