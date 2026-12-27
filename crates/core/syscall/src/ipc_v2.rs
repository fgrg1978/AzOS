// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The descriptor form of the call family: `SYS_IPC_CALL`,
//! `SYS_IPC_ACCEPT` and `SYS_IPC_REPLY` with a `MsgDesc`, and
//! `SYS_CAP_DERIVE` (`SYS_IPC_REPLY_DELEGATE` is `crate::thread_cap`'s).
//!
//! The register form is in `dispatch.rs` (`a1 == 0`; the accept's `a0 == 0`).
//! Both share the call queue (`azos_ipc::fastcall`), so a descriptor-form
//! server may accept a register-form call (no `MSG_BADGED`). A register-form
//! accept takes a descriptor-form call only when the registers can hold it
//! (N11c: `fits_regs` below); any other it refuses, the
//! call ends `MsgForm`, and the caller takes back every capability it moved. The descriptor also
//! carries the caller's deadline (see `ipc_deadline`): a call whose deadline has
//! passed is refused before it is queued, and the server reads the deadline in
//! what it accepts. Each capability entry carries its own `expiry_ns`, the
//! deadline of the receiver's copy (an entry born expired is refused the same
//! way; the kernel takes the earlier of it and the sender's own). The message is one `MsgDesc` in the caller's memory,
//! read and written with the checked user copies; nothing comes back in
//! registers but `a0`, so libsys uses its plain syscall helpers.

use azos_abi::cap::CapHandle;
use azos_abi::error::Status;
use azos_abi::ipc_msg::{
    CapDesc, CapDescError, MsgDesc, MSG_BADGED, MSG_FOR, MSG_KEEP, MSG_LATE, MSG_VERSION,
};
use azos_abi::version::Header;
use azos_caps::cap_store::{self, CapXfer};
use azos_ipc::fastcall::{self, Payload, V2_CAPS, V2_WORDS, WORDS};
use azos_time::TIMER_FREQ;
use crate::ipc_deadline::Chain;
use crate::ipc_fast_gate;

const _: () = assert!(ipc_fast_gate::REG_WORDS == WORDS);

/// One code for every refusal that would otherwise report on a table the
/// caller does not hold (same rule as the register-form call).
const REFUSED: i64 = Status::Refused.to_syscall_ret();
/// The call is over (the register-form reply's answer too).
const OVER: i64 = Status::Over.to_syscall_ret();
/// Not the holder of an unanswered call's warrant (the reply-accept's answer
/// for any other refusal of the reply).
const NOT_HOLDER: i64 = Status::NotOwner.to_syscall_ret();

fn einval() -> i64 {
    Status::Invalid.to_syscall_ret()
}

fn efault() -> i64 {
    Status::Fault.to_syscall_ret()
}

/// Runtime canary `ipc-desc-as-regs` (boot flag): the descriptor-form accept
/// reads every call as a register-form call (four words, no badge, one
/// capability), so the ktest
/// `ipc_v2_call_carries_caps_words_and_badge` must fail.
static CANARY_DESC_AS_REGS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `ipc-desc-as-regs` canary (boot only).
pub fn canary_desc_as_regs() {
    CANARY_DESC_AS_REGS.store(true, core::sync::atomic::Ordering::Relaxed);
}


use crate::acting_for::{self, Carried};
use crate::ipc_handlers::{label_mask, read_msg_desc as read_desc, sent_desc_ok, take_back, tell, write_back_desc};

/// Write `d` at `ptr`, into a descriptor whose header is `declared`: never past the size its writer declared
/// (`MsgDesc::write_back_len`). Before the operation takes effect: the copy says why it failed. After, [`write_back_desc`].
fn write_desc(ptr: u64, d: &MsgDesc, declared: Header) -> Result<(), i64> {
    azos_sched::UserPtr::<MsgDesc>::new(ptr).write_prefix(d, MsgDesc::write_back_len(declared)).map_err(azos_sched::UserError::to_syscall_ret)
}

const NO_XFER: CapXfer = CapXfer::new(azos_abi::cap::CAP_NULL, false);

/// Where the capabilities of a message go: an open file goes only where the receiver took files.
#[derive(Clone, Copy)]
enum Via {
    /// A call through this endpoint capability.
    Call(u64),
    /// A reply. Its caller took files by declaring a count (`MsgDesc::reply_caps`), which the reply is held to once its
    /// warrant is checked.
    Reply,
}

impl Via {
    fn takes_files(self, sender_tid: u32) -> bool {
        match self {
            Via::Call(ep_raw) => crate::caps::open_handle(sender_tid, ep_raw)
                .is_ok_and(|ep| cap_store::endpoint_takes_files(sender_tid, ep)),
            Via::Reply => true,
        }
    }
}

/// The kernel's checks of a descriptor a task sends: its fixed fields
/// ([`sent_desc_ok`]) and each capability entry its count names, well formed.
/// The entries go to `xs`; how many.
fn xfers(d: &MsgDesc, now_ns: u64, sender_tid: u32, via: Via, xs: &mut [CapXfer; V2_CAPS]) -> Result<usize, i64> {
    if !sent_desc_ok(d, V2_WORDS, V2_CAPS) {
        return Err(einval());
    }
    let n = d.n_caps as usize;
    // A copy born expired is refused before anything moves.
    crate::ipc_deadline::check_caps(d, now_ns, sender_tid)?;
    for (x, c) in xs.iter_mut().zip(d.caps.iter()).take(n) {
        let e = c.decode().map_err(|e| match e {
            CapDescError::Stale => Status::CapStale.to_syscall_ret(),
            CapDescError::Invalid => einval(),
        })?;
        let handle = crate::caps::open_handle(sender_tid, c.handle)?;
        if e.dup {
            crate::lazy_call::note_lend(sender_tid, handle.to_word());
        }
        *x = CapXfer { rights: e.rights, expiry_ns: e.expiry_ns, asked: matches!(via, Via::Reply), ..CapXfer::new(handle, e.dup) };
    }
    if n > 0 {
        cap_store::check_message_caps(sender_tid, &xs[..n], via.takes_files(sender_tid)).map_err(crate::invoke::errno_cap)?;
    }
    Ok(n)
}

/// The v1 words of payload `p`: its first four (0 past `n_words`).
fn first_words(p: &Payload) -> [u64; WORDS] {
    let mut w = [0u64; WORDS];
    for (k, d) in w.iter_mut().enumerate().take(p.n_words as usize) {
        *d = p.words[k];
    }
    w
}

/// The descriptor a receiver reads for payload `p`; `badge` `Some` sets
/// `MSG_BADGED`.
fn desc_of(receiver_tid: u32, p: &Payload, badge: Option<u32>) -> MsgDesc {
    let mut d = MsgDesc { version: MSG_VERSION, n_words: p.n_words, n_caps: p.n_caps, ..MsgDesc::default() };
    for (w, s) in d.words.iter_mut().zip(p.words.iter()).take(p.n_words as usize) {
        *w = *s;
    }
    for (c, h) in d.caps.iter_mut().zip(p.caps.iter()).take(p.n_caps as usize) {
        *c = crate::caps::seal_cap_desc(receiver_tid, CapHandle::from_word(*h).unwrap_or(azos_abi::cap::CAP_NULL));
    }
    d.deadline = p.deadline;
    d.clock_id = p.clock_id;
    d.label = p.label;
    d.request = p.request;
    d.flags |= p.flags & MSG_LATE;
    if let Some(b) = badge {
        d.flags |= MSG_BADGED;
        d.badge = b as u64;
    }
    d
}

/// The descriptor of a v1 message: four words, and the one capability a v1
/// call moves (`cap`, 0 for none).
fn desc_of_v1(receiver_tid: u32, words: [u64; WORDS], cap: azos_abi::cap::HandleWord) -> MsgDesc {
    let mut p = Payload::EMPTY;
    p.n_words = WORDS.min(V2_WORDS) as u8;
    for (d, s) in p.words.iter_mut().zip(words.iter()) {
        *d = *s;
    }
    if cap != 0 && V2_CAPS > 0 {
        p.n_caps = 1;
        p.caps[0] = cap;
    }
    desc_of(receiver_tid, &p, None)
}

/// [`take_back`] for a failed call: `out` tells its caller the new handles.
fn call_undone(server: u32, caller_tid: u32, xs: &[CapXfer], got: &[CapHandle], d: &MsgDesc, out: &mut MsgDesc) {
    if let Some(told) = take_back(server, caller_tid, xs, got, d) {
        *out = told;
    }
}

/// Whether the call that ended in `r` left its caller something to read in `out`, which it was given empty: the answer,
/// the counter-offer of a refused admission, or the capabilities that came back ([`call_undone`]).
pub(crate) fn writes_back(r: i64, out: &MsgDesc) -> bool {
    r == 0 || r == ADMISSION || out.n_caps != 0
}

/// What a call hands to [`Hop::parked`].
pub(crate) struct HopCall<'a> {
    pub caller_idx: usize,
    pub caller_tid: u32,
    pub dest: azos_ipc::endpoint::Dest,
    /// The serving task's slot as the resolve cache last saw it (`usize::MAX`: none).
    pub hint: usize,
    pub words: [u64; WORDS],
    /// The request's label as the server will read it, after the sender's principal and any warrant.
    pub label: u32,
    pub badge: u32,
    pub msg: &'a Payload,
}

/// Delivery of a call that [`ipc_fast_gate::fast_desc_eligible`] accepts, tried before the call is queued. Every check of the call has been made by then.
pub(crate) trait Hop {
    /// Whether [`Hop::parked`] is ever tried.
    const ON: bool;
    /// The call is in the server's hands and the caller has been resumed with the hand-off made: the call's handle. `None`: nothing was done and the call is queued.
    fn parked(&mut self, c: &HopCall<'_>) -> Option<u64>;
}

/// The ordinary path: every call is queued.
pub(crate) struct NoHop;

impl Hop for NoHop {
    const ON: bool = false;
    #[inline(always)]
    fn parked(&mut self, _: &HopCall<'_>) -> Option<u64> {
        None
    }
}

/// `SYS_IPC_CALL` — `a0 = Cap<Endpoint>`, `a1 = *mut MsgDesc`. See the
/// number's doc in `azos_abi::syscall_nr`.
pub fn sys_ipc_call_v2(ep_raw: u64, msg_ptr: u64) -> i64 {
    sys_ipc_call_v2_with(ep_raw, msg_ptr, &mut NoHop)
}

/// [`sys_ipc_call_v2`] with `hop` trying the delivery to a parked server first (`crate::fastpath`).
pub(crate) fn sys_ipc_call_v2_with<H: Hop>(ep_raw: u64, msg_ptr: u64, hop: &mut H) -> i64 {
    let d = match read_desc(msg_ptr) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let mut out = MsgDesc::default();
    let r = call_v2_after(ep_raw, &d, &mut out, false, hop);
    // The caller has a word for each entry of a call that failed, and none for what an answer brought.
    let known: &[CapDesc] = if r == 0 { &[] } else { &d.caps };
    if writes_back(r, &out) && !tell(known, &out, |m| write_back_desc(msg_ptr, m, d.version).is_ok()) {
        return efault();
    }
    r
}

/// `Admission`: the server cannot meet the call's deadline (`ipc_deadline`
/// rule 4); the descriptor holds the counter-offer.
const ADMISSION: i64 = Status::Admission.to_syscall_ret();

/// The call of `SYS_IPC_CALL` on a request in kernel memory: the middle of
/// the syscall, which only reads `d` from and writes `out` to the caller's
/// memory around it (`sys_ipc_call_v2`), and the one body the kernel's own
/// calls to a task-served endpoint use (`crate::kcall`). 0 when answered, with
/// the answer in `*out`; else the call's negative code. `*out` is given empty;
/// [`writes_back`] says whether a failed call wrote it.
///
/// The caller is the running task, whatever its ring: it needs a `WRITE`
/// capability on the endpoint in its own table, blocks until the server
/// replies or, when the call carries a deadline, until it passes (`Deadline`:
/// the call is withdrawn unless an answer published first), and must not hold a
/// spinlock while it does (`crate::kcall::call` checks that before it gets here).
pub(crate) fn call_v2(ep_raw: u64, d: &MsgDesc, out: &mut MsgDesc) -> i64 {
    call_v2_after(ep_raw, d, out, false, &mut NoHop)
}

/// [`call_v2`]; `waited`: the call already waited for the server of a lazy
/// row's endpoint, so its clock, checks and chain are read again from the
/// top and it does not wait a second time.
fn call_v2_after<H: Hop>(ep_raw: u64, d: &MsgDesc, out: &mut MsgDesc, waited: bool, hop: &mut H) -> i64 {
    let (caller_idx, caller_tid) = azos_sched::current_task_slot().unwrap_or((usize::MAX, 0));
    // A deadline already past (or a clock this kernel does not serve), or a
    // capability entry born expired, is refused before anything moves or is
    // queued: nothing to give back.
    let now = azos_abi::time::ticks_to_ns(azos_time::now(), TIMER_FREQ);
    let mut xs = [NO_XFER; V2_CAPS];
    let nx = match xfers(d, now, caller_tid, Via::Call(ep_raw), &mut xs) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if let Err(e) = crate::ipc_deadline::check(d, now, caller_tid) {
        return e;
    }
    let with = match acting_for::carried(caller_tid, d) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let (dest, hint) = match crate::dispatch::resolve_endpoint_dest_slot(caller_idx, caller_tid, ep_raw) {
        Some(r) => r,
        // Unserved: for the endpoint of a lazy row the wake, bounded by the
        // call's deadline (`lazy_call`); for any other, the refusal.
        None if waited => return REFUSED,
        None => match crate::lazy_call::await_server(caller_idx, caller_tid, ep_raw, d.deadline) {
            Ok(()) => return call_v2_after(ep_raw, d, out, true, hop),
            Err(e) => return e,
        },
    };
    // A proxy endpoint is a service on another node: a real-time caller is
    // refused before anything is queued (`ipc_deadline::check_proxy`).
    if let Err(e) = crate::ipc_deadline::check_proxy(
        azos_ipc::endpoint::is_proxy(&dest),
        || azos_sched::current_sched_params().1,
        caller_tid,
    ) {
        return e;
    }
    // The badge of the capability the call goes through: its slot's
    // extension word (0 unbadged, and always 0 without Kconfig CAP_SLOT_EXT).
    // The same lock hold spends the capability's one-shot `declassify`
    // warrant if it carries one: the message goes out with the warranted
    // bits taken off its label (`Rule::Declassify`). The warrant is spent by
    // the call that presents it, whether or not the call is then queued.
    // A deadline the server's scheduling context cannot meet is refused
    // with a counter-offer before anything moves (`ipc_deadline` rule 4). Only
    // a call that carries a deadline is asked, and only of a task-served
    // endpoint (a kernel-hosted interface runs on the caller's own stack).
    // A server working on a call that carries a deadline holds a ceiling: a
    // call it makes meanwhile is held to it (`ipc_deadline` module doc). A
    // task that holds none pays one load.
    // A kernel-hosted destination is never refused by the chain: the deadline it
    // is held to travels to the effect gate, which refuses what no longer fits and
    // lands a stop (`ipc_deadline::held_chain_soft`).
    let hosted = azos_ipc::endpoint::host_key(dest.owner).is_some();
    let chained = if hosted {
        crate::ipc_deadline::held_chain_soft(now, d.deadline, caller_idx, caller_tid, dest.owner, true)
    } else {
        crate::ipc_deadline::held_chain(now, d.deadline, caller_idx, caller_tid, dest.owner)
    };
    let eff = match chained {
        Ok(e) => e,
        Err(Chain::Expired) => return Status::Deadline.to_syscall_ret(),
        Err(Chain::Over(r)) => {
            *out = crate::ipc_deadline::refused_desc(d, r);
            return ADMISSION;
        }
    };
    if eff != 0 && !hosted {
        if let Err(r) = admit_call(now, eff, caller_idx, caller_tid, dest.owner) {
            *out = crate::ipc_deadline::refused_desc(d, r);
            return ADMISSION;
        }
    }
    let label = azos_ipc::endpoint::label::outgoing(caller_tid, d.label | with.label);
    let Some((badge, label)) = crate::caps::peek_handle(caller_tid, ep_raw)
        .and_then(|ep| azos_ipc::endpoint::label::call_metadata(caller_tid, ep, label))
    else {
        return REFUSED;
    };
    // An interface the kernel hosts is served here, on the caller's own
    // stack: no queue, no task switch.
    if let Some(key) = azos_ipc::endpoint::host_key(dest.owner) {
        return call_kernel_hosted(key, caller_tid, ep_raw, d, eff, label, with, nx, out);
    }
    call_task_served(caller_idx, caller_tid, dest, hint, &xs[..nx], badge, label, with, d, eff, hop, out)
}

/// The kernel's own call to the task-served endpoint `r` (a packed
/// endpoint reference), made in the running task's context but with no
/// capability of it: `crate::kcall::call_named`. The running task is still the
/// one that blocks, lends and is answered, as in [`call_v2`]; what differs is
/// the authority, which is the kernel's (`badge` is its own, no capability moved, no
/// declassify warrant spent), so nothing is looked up in, or minted into, the
/// caller's table. `REFUSED` when `r` is stale, unserved, hosted by the
/// kernel or a proxy to another node, or when the request carries a
/// capability (the kernel lends none of the caller's).
///
/// Containment (`azos_caps::cap::degraded_active`) refuses it, as it refuses
/// a `WRITE` use of a capability, unless the call only reads (`observe`: the
/// caller says so, as the power read does); a refusal is recorded like the
/// capability's.
pub(crate) fn call_v2_kernel(r: u32, observe: bool, badge: u32, d: &MsgDesc, out: &mut MsgDesc) -> i64 {
    if d.n_caps != 0 {
        return REFUSED;
    }
    if !kernel_call_admitted(observe, azos_caps::cap::degraded_active()) {
        crate::handlers::note_typed_denial(azos_abi::cap::ty::ENDPOINT, azos_caps::cap::CapError::Contained);
        return REFUSED;
    }
    let (caller_idx, caller_tid) = azos_sched::current_task_slot().unwrap_or((usize::MAX, 0));
    let now = azos_abi::time::ticks_to_ns(azos_time::now(), TIMER_FREQ);
    if let Err(e) = crate::ipc_deadline::check(d, now, caller_tid) {
        return e;
    }
    let with = match acting_for::carried(caller_tid, d) {
        Ok(c) => c,
        Err(e) => return e,
    };
    let owner = match azos_ipc::endpoint::endpoint_owner_ref(r) {
        Ok(o) if o != azos_ipc::endpoint::UNCLAIMED && azos_ipc::endpoint::host_key(o).is_none() => o,
        _ => return REFUSED,
    };
    let dest = azos_ipc::endpoint::Dest { r, owner, charge: 0, badge: 0, grouped: false };
    if azos_ipc::endpoint::is_proxy(&dest) {
        return REFUSED;
    }
    // The kernel's own call is never refused by the chain (a stop, a sensor read):
    // it takes the ceiling if one is live, and none past it.
    let eff = match crate::ipc_deadline::held_chain_soft(now, d.deadline, caller_idx, caller_tid, owner, false) {
        Ok(e) => e,
        Err(Chain::Expired) => return Status::Deadline.to_syscall_ret(),
        Err(Chain::Over(r)) => {
            *out = crate::ipc_deadline::refused_desc(d, r);
            return ADMISSION;
        }
    };
    if eff != 0 {
        if let Err(rf) = admit_call(now, eff, caller_idx, caller_tid, owner) {
            *out = crate::ipc_deadline::refused_desc(d, rf);
            return ADMISSION;
        }
    }
    let label = azos_ipc::endpoint::label::outgoing(caller_tid, d.label | with.label);
    call_task_served(caller_idx, caller_tid, dest, usize::MAX, &[], badge, label, with, d, eff, &mut NoHop, out)
}

/// May the kernel make a call by name while containment is `contained`? Only
/// one that only reads. Runtime canary `kcall-contain-skip`
/// ([`canary_contain_skip`]): always, and the ktest
/// `kernel_named_act_call_is_refused_under_containment` goes red.
fn kernel_call_admitted(observe: bool, contained: bool) -> bool {
    CANARY_CONTAIN_SKIP.load(core::sync::atomic::Ordering::Relaxed) || observe || !contained
}

static CANARY_CONTAIN_SKIP: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `kcall-contain-skip` canary (boot only).
pub fn canary_contain_skip() {
    CANARY_CONTAIN_SKIP.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// Runtime canary `call-timeout-strands-caps`: a call that times out in the
/// queue does not give its capabilities back (the ktest
/// `a_user_call_that_times_out_in_the_queue_gets_its_capability_back` goes red).
static CANARY_TIMEOUT_STRANDS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `call-timeout-strands-caps` canary (boot only).
pub fn canary_timeout_strands() {
    CANARY_TIMEOUT_STRANDS.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// [`call_v2`] past the resolution: queue the call on the task serving
/// `dest`, moving `xs`, and wait for the answer. `eff` is the deadline the
/// call carries: the caller's own, or the ceiling it inherits
/// (`ipc_deadline::held_chain`).
#[allow(clippy::too_many_arguments, reason = "one parameter per field of the call")]
fn call_task_served<H: Hop>(
    caller_idx: usize, caller_tid: u32, dest: azos_ipc::endpoint::Dest, hint: usize, xs: &[CapXfer], badge: u32, label: u32,
    with: Carried, d: &MsgDesc, eff: u64, hop: &mut H, out: &mut MsgDesc,
) -> i64 {
    let nx = xs.len();
    let server = dest.owner;
    // Refused before the move, so a message the server did not ask for never takes a slot of its table.
    if nx > usize::from(fastcall::server_takes(server)) {
        return Status::MsgForm.to_syscall_ret();
    }
    fastcall::declare_reply_caps(caller_idx, d.reply_caps);
    // The capabilities move BEFORE the call is published, for the reason the
    // v1 arm gives: a server woken on it may accept at once on another hart.
    let mut got = [azos_abi::cap::CAP_NULL; V2_CAPS];
    if nx > 0 {
        // Not folded into one code: `TableFull` (the receiver's table is full) says the
        // sender still holds what it sent, unlike a refusal of its own entries.
        if let Err(e) = cap_store::move_caps(caller_tid, server, &xs[..nx], d.flags & MSG_KEEP != 0, &mut got[..nx]) {
            return crate::invoke::errno_cap(e);
        }
    }
    // A MemObj capability that moved took the caller's mapping of it along.
    if nx > 0 {
        crate::ipc_handlers::reap_stale_mappings();
    }
    let got = &got[..nx];
    // The call's `QUOTA` use: the checks that can refuse it are behind us, and
    // the call is given back below when it finds no slot.
    if let Err(e) = azos_ipc::endpoint::charge_dest(caller_tid, &dest) {
        call_undone(server, caller_tid, xs, got, d, out);
        return crate::invoke::errno_cap(e);
    }
    let mut p = Payload::of(d, got, label);
    // The deadline travels with the message: the server reads it in the
    // descriptor it receives (inheritance).
    p.deadline = eff;
    p.clock_id = d.clock_id;
    (p.origin, p.request) = (with.origin, with.request);
    // The first capability fills the v1 record's `moved_cap`, which the exit
    // and drain paths revoke, and which a register-form accept delivers in
    // `a6` when the whole request fits its registers: at most four words, at
    // most one capability, no deadline and no label bit of its own (the
    // accept enters the caller's scope, `label::accepted`, which is the rest
    // of the label). Any other call it refuses (N11c).
    let moved_cap = got.first().map_or(0, |h| h.to_word());
    let own_label = (d.label | with.label) & label_mask();
    let fits_regs = ipc_fast_gate::fits_regs(d, eff, own_label, with.request);
    // Every call lends the caller to its server (the wait-graph call edge), as
    // the register form does: the server runs at the caller's urgency and, as a
    // passive server, on the caller's reservation (`azos_sched::rt` proxy
    // execution). A caller that waits with no timeout would otherwise be
    // inverted behind a server below it for as long as the server takes.
    let lend = !cfg!(feature = "ipc-desc-no-lend-canary") || eff != 0;
    let v1_words = first_words(&p);
    // The hand-off to a parked server leaves the caller resumed: its answer is waited for from the collect on.
    let hopped = if H::ON && ipc_fast_gate::fast_desc_eligible(d, eff, own_label, with.request, lend) {
        hop.parked(&HopCall { caller_idx, caller_tid, dest, hint, words: v1_words, label, badge, msg: &p })
    } else {
        None
    };
    let handle = match hopped {
        Some(h) => h,
        None => match fastcall::call_v2_msg(caller_idx, caller_tid, dest, v1_words, moved_cap, lend, badge, &p, fits_regs) {
            Ok(h) => h,
            Err(e) => {
                call_undone(server, caller_tid, xs, got, d, out);
                return match e {
                    fastcall::NoCall::Deadlock => Status::Deadlock.to_syscall_ret(),
                    fastcall::NoCall::Refused | fastcall::NoCall::Badged => REFUSED,
                };
            }
        },
    };

    let words = match wait_task_reply(caller_idx, caller_tid, server, handle, eff, d.clock_id, hopped.is_some(), || {
        call_undone(server, caller_tid, xs, got, d, out);
    }) {
        Ok(words) => words,
        Err(e) => return e,
    };
    *out = match fastcall::take_reply(caller_idx, handle) {
        Some(rp) => desc_of(caller_tid, &rp, None),
        None => desc_of_v1(caller_tid, words, 0),
    };
    0
}

fn wait_task_reply(
    caller_idx: usize, caller_tid: u32, server: u32, handle: u64, deadline: u64, clock_id: u32, handed_off: bool,
    return_caps: impl FnOnce(),
) -> Result<[u64; WORDS], i64> {
    let until = match azos_devif::call_slot::call_wait_for(deadline, clock_id, TIMER_FREQ) {
        azos_devif::call_slot::CallWait::Timer(t) => Some(t),
        azos_devif::call_slot::CallWait::Handoff => None,
    };
    #[cfg(feature = "ktest")]
    wait_hit(caller_idx, until.is_some());
    if !handed_off {
        crate::fastpath::slow_call(caller_idx);
    }
    let result = fastcall::wait_for_reply(handle, caller_tid, |turn| {
        match until {
            // Not the direct hand-off: a timer sleeper is armed by the ordinary block.
            Some(t) => {
                if turn == 0 {
                    fastcall::wake_call(server, handle);
                }
                if turn == 0 || !timed_expired(t) {
                    azos_sched::task_block_unless_killed(azos_sched::WaitReason::Timer(t));
                }
            }
            None if turn == 0 => {
                if !handed_off {
                    fastcall::call_handoff(server, handle);
                }
            }
            None => azos_sched::task_block_unless_killed(azos_sched::WaitReason::FastIpcClient(handle)),
        }
    }, || {
        let over = until.is_some_and(timed_expired);
        #[cfg(feature = "ktest")]
        if over {
            settle_held(caller_idx, caller_tid, handle);
        }
        over
    });
    match result {
        Ok(azos_ipc::ep_queue::Collected::Reply(w, _)) => Ok(w),
        Ok(azos_ipc::ep_queue::Collected::Done(code, _)) => {
            if code == azos_ipc::ep_queue::V1_ACCEPT || code == azos_ipc::ep_queue::DEADLOCK {
                return_caps();
            }
            Err(i64::from(code))
        }
        Ok(azos_ipc::ep_queue::Collected::Nothing) => Err(REFUSED),
        Err((a, timed_out)) => {
            if a.was_queued && !(timed_out && CANARY_TIMEOUT_STRANDS.load(core::sync::atomic::Ordering::Relaxed)) {
                return_caps();
            }
            Err(if timed_out { Status::Deadline.to_syscall_ret() } else { REFUSED })
        }
    }
}

/// A register call under a warrant still returns four words and accepts no reply capabilities.

#[inline(never)]
pub(crate) fn call_regs_timed(
    slot: usize, tid: u32, dest: azos_ipc::endpoint::Dest, words: [u64; WORDS], ceiling: u64,
    out: &mut crate::dispatch::SyscallOut,
) -> i64 {
    let now = azos_abi::time::ticks_to_ns(azos_time::now(), TIMER_FREQ);
    let deadline = match crate::ipc_deadline::chain(now, 0, ceiling, tid, dest.owner) {
        Ok(d) => d,
        Err(Chain::Expired) => return Status::Deadline.to_syscall_ret(),
        Err(Chain::Over(_)) => return ADMISSION,
    };
    if admit_call(now, deadline, slot, tid, dest.owner).is_err() { return ADMISSION; }
    if let Err(e) = azos_ipc::endpoint::charge_dest(tid, &dest) { return crate::invoke::errno_cap(e); }
    azos_ipc::ep_queue::stamp_ceiling(slot, deadline);
    let handle = match fastcall::call(slot, tid, dest, words, 0, true) {
        Ok(h) => h,
        Err(e) => {
            azos_ipc::ep_queue::unstamp_ceiling(slot);
            return match e {
                fastcall::NoCall::Deadlock => Status::Deadlock.to_syscall_ret(),
                fastcall::NoCall::Badged => Status::MsgForm.to_syscall_ret(),
                fastcall::NoCall::Refused => REFUSED,
            };
        }
    };
    match wait_task_reply(slot, tid, dest.owner, handle, deadline, azos_abi::time::ClockId::MONO.0, false, || {}) {
        Ok(words) => out.answer(words),
        Err(e) => e,
    }
}

/// Per caller task slot: the waits of its calls to a task-served endpoint that
/// slept on a timer (`.0`) and that took the direct hand-off (`.1`); ktest
/// builds only, read by the ktests of the call's wait (`wait_hits_of`).
#[cfg(feature = "ktest")]
static WAIT_HITS: [[core::sync::atomic::AtomicU32; 2]; azos_limits::MAX_TASKS] =
    [const { [core::sync::atomic::AtomicU32::new(0), core::sync::atomic::AtomicU32::new(0)] }; azos_limits::MAX_TASKS];

#[cfg(feature = "ktest")]
fn wait_hit(slot: usize, timed: bool) {
    if let Some(w) = WAIT_HITS.get(slot) {
        w[usize::from(!timed)].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
}

/// The (timer, hand-off) waits slot `slot` made; ktest builds only.
#[cfg(feature = "ktest")]
pub fn wait_hits_of(slot: usize) -> (u32, u32) {
    WAIT_HITS.get(slot).map_or((0, 0), |w| {
        (w[0].load(core::sync::atomic::Ordering::Relaxed), w[1].load(core::sync::atomic::Ordering::Relaxed))
    })
}

/// Has the clock reached `until`, the tick a timed wait ends at
/// (`azos_devif::call_slot::timed_wait_step`)?
#[inline(always)]
fn timed_expired(until: u64) -> bool {
    azos_devif::call_slot::timed_wait_step(azos_time::now(), until) == azos_devif::call_slot::TimedWait::Settle
}

/// Runtime canary `ipc-reg-reply-canary`: the register-form reply answers a call that
/// carries a ceiling instead of refusing it.
static CANARY_REG_REPLY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `ipc-reg-reply-canary` canary (boot only).
pub fn canary_reg_reply() {
    CANARY_REG_REPLY.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// May the register-form reply answer a call with a ceiling (canary only)?
pub(crate) fn reg_reply_allowed() -> bool {
    CANARY_REG_REPLY.load(core::sync::atomic::Ordering::Relaxed)
}

/// A proxy in slot `server_slot` used up the per-call budget of its server on
/// the call it serves, `spent` and `limit` in counter ticks
/// (`azos_sched::rt::set_call_budget_hook`): one `PORT_EVENT_CALL_NOTICE` with
/// code `CALL_NOTICE_BUDGET` for the server on the endpoint it serves the call
/// on, and the record of `ipc_deadline::budget_record`. From the pick or the
/// tick, interrupts off, no run-queue lock held.
pub fn call_budget_spent(server_slot: usize, spent: u64, limit: u64) {
    let Some((ep, handle, caller)) = fastcall::in_service_of(server_slot) else { return };
    let server = azos_sched::tid_for_idx(server_slot).unwrap_or(0);
    let us = |t: u64| azos_abi::time::ticks_to_ns(t, TIMER_FREQ) / 1_000;
    crate::ipc_deadline::budget_record(caller, server, us(limit), us(spent));
    let urge = azos_sched::idx_for_tid(caller).map_or(azos_ipc::lend::NONE, azos_ipc::lend::urge_of);
    azos_ipc::endpoint::post_call_notice(
        ep, handle, azos_abi::syscall_nr::CALL_NOTICE_BUDGET, azos_ipc::lend::Hand::Later(urge));
}

static CANARY_LATE_OFF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `ipc-late-canary` canary (boot only): no answer is late.
pub fn canary_late_off() {
    CANARY_LATE_OFF.store(true, core::sync::atomic::Ordering::Relaxed);
}

#[inline(always)]
fn late_on() -> bool {
    !CANARY_LATE_OFF.load(core::sync::atomic::Ordering::Relaxed)
}

/// `ipc_deadline` rule 4 for the call `caller_tid` (slot `caller_idx`, the
/// running task) makes with absolute `deadline` at `now` to the task `server`:
/// what the server's SC promises, and the reservation the caller runs on (its
/// own, or the one it serves a call on as a passive server: a chain of calls
/// is admitted hop by hop on the budget its first caller lent). Out of line:
/// a call without a deadline never comes here.
#[inline(never)]
fn admit_call(now: u64, deadline: u64, caller_idx: usize, caller_tid: u32, server: u32) -> Result<(), crate::ipc_deadline::Refused> {
    use crate::ipc_deadline::{Lent, ServerSc};
    let ns = |t: u64| azos_abi::time::ticks_to_ns(t, TIMER_FREQ);
    let us = |u: u64| u.saturating_mul(1_000);
    let sc = match azos_sched::idx_for_tid(server).and_then(azos_sched::classes::sc_of) {
        Some(sc) if sc.class() == azos_sched::sc::Class::Dl => {
            ServerSc::Reserved { budget: us(sc.budget_us()), deadline: us(sc.deadline_us()) }
        }
        Some(sc) if sc.call_budget_us() != 0 => ServerSc::Passive { call_budget: us(sc.call_budget_us()) },
        _ => ServerSc::None,
    };
    let lent = azos_sched::rt::running_reservation(caller_idx).map(|(b, dl)| Lent { budget: ns(b), deadline: ns(dl) });
    crate::ipc_deadline::admit(now, deadline, sc, lent, caller_tid, server)
}

/// A v2 call to an endpoint the kernel hosts (`crate::khost`): decode, run the
/// interface's op for the capability's badge and rights, write the reply into `out`. A
/// request that carries capabilities is refused (`Invalid`) unless the interface
/// takes queues or memory (`khost::takes_caps`: `Uart`, `Adc`, `Vm`), whose server resolves the
/// entries in the caller's table and moves none; nothing moved before this point.
fn call_kernel_hosted(key: u16, caller_tid: u32, ep_raw: u64, d: &MsgDesc, eff: u64, label: u32, with: Carried, n_caps: usize, out: &mut MsgDesc) -> i64 {
    if n_caps != 0 && !crate::khost::takes_caps(key) {
        return einval();
    }
    // The interface reads the deadline the call is held to: its own, or the
    // ceiling it inherits (`ipc_deadline::held_chain_soft`).
    let held = acting_for::hosted(d, eff, with);
    let d = held.as_ref().unwrap_or(d);
    let header = if d.n_words > 0 { d.words[0] } else { 0 };
    let who = match crate::khost::admit_word(key, caller_tid, ep_raw, header) {
        Ok(who) => who,
        Err(e) => return crate::khost::refusal_code(e, REFUSED),
    };
    // The interface works for this caller on this request: the effect it
    // causes is held to the request's label (innovation B4).
    let _scope = azos_ipc::endpoint::label::scope(caller_tid, label);
    crate::khost::serve(key, &who, d, out);
    out.request = with.request;
    0
}

/// `SYS_IPC_ACCEPT` — `a0 = *mut MsgDesc`, `a1` = flags. See the number's doc.
pub fn sys_ipc_accept_v2(msg_ptr: u64, flags: u64) -> i64 {
    use azos_abi::syscall_nr::IPC_ACCEPT_F_POLL;
    if flags & !IPC_ACCEPT_F_POLL != 0 {
        return einval();
    }
    let (declared, takes) = match crate::ipc_handlers::read_accept_desc(msg_ptr) {
        Ok(asked) => asked,
        Err(e) => return e,
    };
    // Written before a call is taken, so an unwritable buffer never strands an accepted call.
    if let Err(e) = write_desc(msg_ptr, &MsgDesc { version: declared, ..MsgDesc::default() }, declared) {
        return e;
    }
    if let Some((idx, _)) = azos_sched::current_task_slot() {
        fastcall::declare_takes(idx, takes);
    }
    let (idx, tid) = azos_sched::current_task_slot().unwrap_or((usize::MAX, 0));
    // A server that polls is never parked, so no fast-path deposit can be
    // waiting for it.
    let nothing = |otherwise: i64| if fastcall::take_serve_lost(idx, tid) { Status::Revoked.to_syscall_ret() } else { otherwise };
    let taken = if flags & IPC_ACCEPT_F_POLL != 0 {
        crate::dispatch::accept_as::<false>(idx, tid).ok_or_else(|| nothing(Status::Again.to_syscall_ret()))
    } else {
        crate::dispatch::accept_waking::<false>(idx, tid, None, None).ok_or_else(|| nothing(REFUSED))
    };
    let (handle, caller, words, moved, endpoint) = match taken {
        Ok(req) => req,
        Err(e) => return e,
    };
    let v2 = if CANARY_DESC_AS_REGS.load(core::sync::atomic::Ordering::Relaxed) {
        None
    } else {
        fastcall::accept_msg(handle, tid)
    };
    let origin = acting_for::seen_by(tid, caller, v2.as_ref().map(|p| p.origin));
    let d = match v2 {
        Some(p) => desc_of(tid, &p, Some(fastcall::accept_badge(handle, tid).unwrap_or(0))),
        // A v1 call: four words and a moved capability. It has
        // no label of its own; the caller's principal is the label it gets.
        None => MsgDesc {
            deadline: fastcall::ceiling_of(handle).filter(|_| !CANARY_DESC_AS_REGS.load(core::sync::atomic::Ordering::Relaxed)).unwrap_or(0),
            label: azos_ipc::endpoint::label::outgoing(caller, 0),
            ..desc_of_v1(tid, words, moved)
        },
    };
    let d = MsgDesc { endpoint, origin, ..d };
    // A call that carries a deadline: the server works under its warrant until
    // it answers, and a call it makes meanwhile is held to its ceiling.
    if d.deadline != 0 {
        fastcall::hold(idx, tid, handle);
        // On a reservation it borrowed, the call's budget now bounds this run.
        azos_sched::rt::call_began(idx);
    }
    let d = if fastcall::more_queued(idx) { MsgDesc { flags: d.flags | azos_abi::ipc_msg::MSG_MORE, ..d } } else { d };
    // The server works on this request's data until it replies.
    azos_ipc::endpoint::label::enter(tid, d.label);
    if tell(&[], &d, |m| write_back_desc(msg_ptr, m, declared).is_ok()) { handle as i64 } else { efault() }
}

/// `SYS_IPC_REPLY` — `a0` = call handle, `a1 = *mut MsgDesc`. See the
/// number's doc.
pub fn sys_ipc_reply_v2(handle: u64, msg_ptr: u64) -> i64 {
    let d = match read_desc(msg_ptr) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let tid = azos_sched::current_task_tid();
    let now = azos_abi::time::ticks_to_ns(azos_time::now(), TIMER_FREQ);
    let mut xs = [NO_XFER; V2_CAPS];
    let nx = match xfers(&d, now, tid, Via::Reply, &mut xs) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let Some(call) = fastcall::served(handle, tid) else {
        fastcall::retained_answered(tid, handle);
        return NOT_HOLDER;
    };
    let (caller, v2, request) = (call.caller, call.told.is_some(), call.told.map_or(0, |t| t.request));
    // The ceiling of a call that carried a deadline, read before the reply is
    // published: this reply ends the warrant the server worked under, and one
    // given after the ceiling says so (`MSG_LATE`, one record).
    let ceiling = fastcall::ceiling_of(handle);
    let held_to = ceiling.is_some();
    let late = ceiling.filter(|&c| late_on() && crate::ipc_deadline::is_late(now, c));
    // A v1 caller collects four words and no capability.
    // An answer is made for nobody else, and to the request the call was.
    if d.flags & MSG_FOR != 0 || (d.request != 0 && d.request != request) || d.reply_caps != 0 || (!v2 && (nx > 0 || d.n_words as usize > WORDS)) {
        return einval();
    }
    // Refused before the move, so a server cannot fill the table of a caller that asked for nothing. The call stays open.
    if !cap_store::reply_fits(fastcall::reply_takes(handle), nx) {
        return Status::MsgForm.to_syscall_ret();
    }
    let mut got = [azos_abi::cap::CAP_NULL; V2_CAPS];
    if nx > 0 {
        // Not folded into one code: `TableFull` (the receiver's table is full) says the
        // sender still holds what it sent, unlike a refusal of its own entries.
        if let Err(e) = cap_store::move_caps(tid, caller, &xs[..nx], d.flags & MSG_KEEP != 0, &mut got[..nx]) {
            return crate::invoke::errno_cap(e);
        }
    }
    if nx > 0 {
        crate::ipc_handlers::reap_stale_mappings();
    }
    let got = &got[..nx];
    #[cfg(feature = "ktest")]
    while REPLIES_HELD.load(core::sync::atomic::Ordering::Acquire) == tid && fastcall::warrant_peer(handle, tid).is_some() {
        azos_sched::task_block(azos_sched::WaitReason::Timer(azos_time::now() + TIMER_FREQ / 1000));
    }
    let reply_label = azos_ipc::endpoint::label::outgoing(tid, d.label);
    let mut p = Payload::of(&d, got, reply_label);
    p.request = request;
    if late.is_some() {
        p.flags |= MSG_LATE;
    }
    // What the answer says is part of what the caller works on from the
    // moment it reads it (the label the payload carries, whether or not the
    // caller's call takes a descriptor back), so it goes into the caller's
    // scope before the reply is published. A reply that is then refused
    // leaves the caller holding a label it did not need: the safe side.
    azos_ipc::endpoint::label::absorb(caller, reply_label);
    let replied = if v2 && !fastcall::stage_reply(handle, tid, &p) {
        fastcall::retained_answered(tid, handle);
        azos_ipc::FastIpcReply::Refused
    } else {
        fastcall::reply_warrant_waking(handle, tid, first_words(&p), |_| azos_ipc::endpoint::label::leave(tid))
    };
    let refusal = match replied {
        azos_ipc::FastIpcReply::Woke { caller_tid, .. } => {
            if let Some(c) = late {
                crate::ipc_deadline::late(now, c, caller_tid, tid);
            }
            // After the wake: the release may pass over the call records (bounded by their
            // number), and the caller does not wait for it. A reader that meets the word
            // before then finds the answered warrant gone and checks the records itself.
            if held_to {
                if let Some((idx, _)) = azos_sched::current_task_slot() {
                    fastcall::unhold(idx, tid);
                }
            }
            return 0;
        }
        // The server keeps its scope: a reply to an exchange that is gone
        // answers nothing, and must not be a way to leave the request it
        // is still working on.
        azos_ipc::FastIpcReply::Stale => OVER,
        azos_ipc::FastIpcReply::Refused => NOT_HOLDER,
    };
    match take_back(caller, tid, &xs[..nx], got, &d) {
        Some(told) if !tell(&d.caps, &told, |m| write_back_desc(msg_ptr, m, d.version).is_ok()) => efault(),
        _ => refusal,
    }
}

/// The caller whose timed-out waits settle only once their call is answered (0: none).
#[cfg(feature = "ktest")]
static SETTLES_HELD: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Hold `tid` between the end of its timed wait and its withdrawal until the server that has its call answers; 0 ends it.
#[cfg(feature = "ktest")]
pub fn hold_settle_of(tid: u32) {
    SETTLES_HELD.store(tid, core::sync::atomic::Ordering::Release);
}

/// How many timed-out waits [`hold_settle_of`] held until their answer: a test that holds none did not run its race.
#[cfg(feature = "ktest")]
static SETTLE_HOLDS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[cfg(feature = "ktest")]
pub fn settle_holds() -> u32 {
    SETTLE_HOLDS.load(core::sync::atomic::Ordering::Acquire)
}

#[cfg(feature = "ktest")]
fn settle_held(caller_idx: usize, tid: u32, handle: u64) {
    let mut held = false;
    while SETTLES_HELD.load(core::sync::atomic::Ordering::Acquire) == tid
        && azos_ipc::ep_queue::in_service_call(caller_idx).is_some_and(|(_, h)| h == handle)
    {
        held = true;
        azos_sched::task_block(azos_sched::WaitReason::Timer(azos_time::now() + TIMER_FREQ / 1000));
    }
    if held {
        SETTLE_HOLDS.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
    }
}

/// The task whose replies wait, their capabilities moved, until their call is over (0: none).
#[cfg(feature = "ktest")]
static REPLIES_HELD: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Hold the replies of `tid` between their move and their answer, where a caller that gives up finds them; 0 ends it.
#[cfg(feature = "ktest")]
pub fn hold_replies_of(tid: u32) {
    REPLIES_HELD.store(tid, core::sync::atomic::Ordering::Release);
}

