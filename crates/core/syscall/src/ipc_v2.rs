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

use azos_abi::cap::{CapHandle, CapPerms};
use azos_abi::error::Status;
use azos_abi::ipc_msg::{
    CapDesc, MsgDesc, CAP_MODE_DUP, CAP_MODE_MOVE, LABEL_KNOWN, MSG_BADGED, MSG_KEEP, MSG_LATE, MSG_MAJOR, MSG_MIN_MINOR,
    MSG_MIN_SIZE, MSG_VERSION,
};
use azos_abi::version::{check, Header};
use azos_caps::cap_store::{self, CapXfer};
use azos_ipc::fastcall::{self, Collected, Held, Payload, V2_CAPS, V2_WORDS, WORDS};
use crate::ipc_deadline::Chain;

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


/// The descriptor at `ptr`.
fn read_desc(ptr: u64) -> Option<MsgDesc> {
    azos_sched::UserPtr::<MsgDesc>::new(ptr).read().ok()
}

/// Write `d` at `ptr`, into a descriptor whose header is `declared`: never
/// past the size its writer declared (`MsgDesc::write_back_len`).
fn write_desc(ptr: u64, d: &MsgDesc, declared: Header) -> bool {
    azos_sched::UserPtr::<MsgDesc>::new(ptr).write_prefix(d, MsgDesc::write_back_len(declared)).is_ok()
}

const NO_XFER: CapXfer = CapXfer::new(CapHandle(0), false);

/// The label bits a descriptor may carry: the kinds the ABI knows, or none
/// with Kconfig `IPC_LABELS` off (nothing would enforce a label, so one is
/// refused instead of silently dropped).
#[inline(always)]
fn label_mask() -> u32 {
    if azos_ipc::endpoint::label::ENABLED { LABEL_KNOWN } else { 0 }
}

/// The kernel's checks of a descriptor a task sends: its version header
/// (`MsgDesc::version_ok`: two compares against constants) and reserved
/// half-word, counts
/// within the Kconfig limits, none of the words the kernel writes
/// (`ipc_handlers::sent_desc_kernel_words_clear`), no reserved label bit, and
/// each capability entry well formed. The entries go to `xs`; how many.
fn xfers(d: &MsgDesc, now_ns: u64, sender_tid: u32, xs: &mut [CapXfer; V2_CAPS]) -> Result<usize, i64> {
    if !d.version_ok()
        || d.reserved != 0
        || d.n_words as usize > V2_WORDS
        || d.n_caps as usize > V2_CAPS
        || !crate::ipc_handlers::sent_desc_kernel_words_clear(d)
        || d.label & !label_mask() != 0
    {
        return Err(einval());
    }
    let n = d.n_caps as usize;
    // A copy born expired is refused before anything moves.
    crate::ipc_deadline::check_caps(d, now_ns, sender_tid)?;
    for (x, c) in xs.iter_mut().zip(d.caps.iter()).take(n) {
        let dup = match c.mode {
            CAP_MODE_MOVE => false,
            CAP_MODE_DUP => true,
            _ => return Err(einval()),
        };
        if c._pad != 0 || c.rights & !(CapPerms::ALL.bits() as u16) != 0 {
            return Err(einval());
        }
        let rights = (c.rights != 0).then(|| CapPerms::from_bits_truncate(c.rights as u8));
        if dup {
            crate::lazy_call::note_lend(sender_tid, c.handle);
        }
        *x = CapXfer { rights, expiry_ns: c.expiry_ns, ..CapXfer::new(CapHandle(c.handle), dup) };
    }
    if n > 0 {
        cap_store::check_message_caps(sender_tid, &xs[..n]).map_err(crate::invoke::errno_cap)?;
    }
    Ok(n)
}

/// The payload of `d` with the receiver's handles `got`, labelled `label`
/// (the descriptor's own label with the sender's principal added,
/// `azos_ipc::endpoint::label::outgoing`).
fn payload_of(d: &MsgDesc, got: &[CapHandle], label: u32) -> Payload {
    let mut p = Payload::EMPTY;
    p.label = label;
    p.n_words = d.n_words;
    p.n_caps = got.len() as u8;
    for (w, s) in p.words.iter_mut().zip(d.words.iter()).take(d.n_words as usize) {
        *w = *s;
    }
    for (c, h) in p.caps.iter_mut().zip(got.iter()) {
        *c = h.0;
    }
    p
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
fn desc_of(p: &Payload, badge: Option<u32>) -> MsgDesc {
    let mut d = MsgDesc { version: MSG_VERSION, n_words: p.n_words, n_caps: p.n_caps, ..MsgDesc::default() };
    for (w, s) in d.words.iter_mut().zip(p.words.iter()).take(p.n_words as usize) {
        *w = *s;
    }
    for (c, h) in d.caps.iter_mut().zip(p.caps.iter()).take(p.n_caps as usize) {
        *c = CapDesc { handle: *h, mode: CAP_MODE_MOVE, _pad: 0, rights: 0, expiry_ns: 0 };
    }
    d.deadline = p.deadline;
    d.clock_id = p.clock_id;
    d.label = p.label;
    d.flags |= p.flags & MSG_LATE;
    if let Some(b) = badge {
        d.flags |= MSG_BADGED;
        d.badge = b as u64;
    }
    d
}

/// The descriptor of a v1 message: four words, and the one capability a v1
/// call moves (`cap`, 0 for none).
fn desc_of_v1(words: [u64; WORDS], cap: u32) -> MsgDesc {
    let mut p = Payload::EMPTY;
    p.n_words = WORDS.min(V2_WORDS) as u8;
    for (d, s) in p.words.iter_mut().zip(words.iter()) {
        *d = *s;
    }
    if cap != 0 && V2_CAPS > 0 {
        p.n_caps = 1;
        p.caps[0] = cap;
    }
    desc_of(&p, None)
}

/// Undo the transfer of `xs` from `to` to `from` (`hs`: the handles they
/// took in `from`'s table) after its message went nowhere: a MOVE entry goes
/// back to `to`, a DUP entry's copy is destroyed (`to` kept its own handle),
/// and one that cannot go back is destroyed and reported, never left in
/// `from`'s table (`cap_store::undo_move_caps`).
fn give_back(from: u32, to: u32, xs: &[CapXfer], hs: &[CapHandle]) {
    if hs.is_empty() {
        return;
    }
    let lost = cap_store::undo_move_caps(to, from, xs, hs);
    if lost != 0 {
        azos_records::kerr!("[SAFETY_CAP_STRANDED] v2: tid={} -> tid={} {} cap(s) not given back, revoked", from, to, lost);
    }
}

/// `SYS_IPC_CALL` — `a0 = Cap<Endpoint>`, `a1 = *mut MsgDesc`. See the
/// number's doc in `azos_abi::syscall_nr`.
pub fn sys_ipc_call_v2(ep_raw: u64, msg_ptr: u64) -> i64 {
    let Some(d) = read_desc(msg_ptr) else { return efault() };
    let mut out = MsgDesc::default();
    match call_v2(ep_raw, &d, &mut out) {
        0 => if write_desc(msg_ptr, &out, d.version) { 0 } else { efault() },
        // The counter-offer of a refused admission goes back the same way.
        e if e == ADMISSION => if write_desc(msg_ptr, &out, d.version) { e } else { efault() },
        e => e,
    }
}

/// `Admission`: the server cannot meet the call's deadline (`ipc_deadline`
/// rule 4); the descriptor holds the counter-offer.
const ADMISSION: i64 = Status::Admission.to_syscall_ret();

/// The call of `SYS_IPC_CALL` on a request in kernel memory: the middle of
/// the syscall, which only reads `d` from and writes `out` to the caller's
/// memory around it (`sys_ipc_call_v2`), and the one body the kernel's own
/// calls to a task-served endpoint use (`crate::kcall`). 0 when answered, with
/// the answer in `*out`; else the call's negative code, `*out` untouched
/// except for `Admission`, where it holds the counter-offer
/// (`ipc_deadline::refused_desc`).
///
/// The caller is the running task, whatever its ring: it needs a `WRITE`
/// capability on the endpoint in its own table, blocks until the server
/// replies or, when the call carries a deadline, until it passes (`Deadline`:
/// the call is withdrawn unless an answer published first), and must not hold a
/// spinlock while it does (`crate::kcall::call` checks that before it gets here).
pub(crate) fn call_v2(ep_raw: u64, d: &MsgDesc, out: &mut MsgDesc) -> i64 {
    call_v2_after(ep_raw, d, out, false)
}

/// [`call_v2`]; `waited`: the call already waited for the server of a lazy
/// row's endpoint, so its clock, checks and chain are read again from the
/// top and it does not wait a second time.
fn call_v2_after(ep_raw: u64, d: &MsgDesc, out: &mut MsgDesc, waited: bool) -> i64 {
    let (caller_idx, caller_tid) = azos_sched::current_task_slot().unwrap_or((usize::MAX, 0));
    // A deadline already past (or a clock this kernel does not serve), or a
    // capability entry born expired, is refused before anything moves or is
    // queued: nothing to give back.
    let now = azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ);
    let mut xs = [NO_XFER; V2_CAPS];
    let nx = match xfers(d, now, caller_tid, &mut xs) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if let Err(e) = crate::ipc_deadline::check(d, now, caller_tid) {
        return e;
    }
    let dest = match crate::dispatch::resolve_endpoint_dest(caller_idx, caller_tid, ep_raw) {
        Some(d) => d,
        // Unserved: for the endpoint of a lazy row the wake, bounded by the
        // call's deadline (`lazy_call`); for any other, the refusal.
        None if waited => return REFUSED,
        None => match crate::lazy_call::await_server(caller_idx, caller_tid, ep_raw, d.deadline) {
            Ok(()) => return call_v2_after(ep_raw, d, out, true),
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
    // lands a stop (`chain_deadline_hosted`).
    let hosted = azos_ipc::endpoint::host_key(dest.owner).is_some();
    let chained = if hosted {
        chain_deadline_soft(now, d.deadline, caller_idx, caller_tid, dest.owner, true)
    } else {
        chain_deadline(now, d.deadline, caller_idx, caller_tid, dest.owner)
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
    let label = azos_ipc::endpoint::label::outgoing(caller_tid, d.label);
    let (badge, label) = cap_store::with_table(caller_tid, |t| {
        let h = CapHandle(ep_raw as u32);
        let badge = t.ext_of(h).map_or(0, |e| e.badge);
        (badge, if label == 0 { 0 } else { t.take_declassify(h, label).map_or(label, |lowered| label & !lowered) })
    })
    .unwrap_or((0, label));
    // An interface the kernel hosts is served here, on the caller's own
    // stack: no queue, no task switch.
    if let Some(key) = azos_ipc::endpoint::host_key(dest.owner) {
        return call_kernel_hosted(key, caller_tid, ep_raw, d, eff, label, nx, out);
    }
    call_task_served(caller_idx, caller_tid, dest, &xs[..nx], badge, label, d, eff, out)
}

/// The kernel's own call to the task-served endpoint `r` (a packed
/// endpoint reference), made in the running task's context but with no
/// capability of it: `crate::kcall::call_named`. The running task is still the
/// one that blocks, lends and is answered, as in [`call_v2`]; what differs is
/// the authority, which is the kernel's (badge 0, no capability moved, no
/// declassify warrant spent), so nothing is looked up in, or minted into, the
/// caller's table. `REFUSED` when `r` is stale, unserved, hosted by the
/// kernel or a proxy to another node, or when the request carries a
/// capability (the kernel lends none of the caller's).
///
/// Containment (`azos_caps::cap::degraded_active`) refuses it, as it refuses
/// a `WRITE` use of a capability, unless the call only reads (`observe`: the
/// caller says so, as the power read does); a refusal is recorded like the
/// capability's.
pub(crate) fn call_v2_kernel(r: u32, observe: bool, d: &MsgDesc, out: &mut MsgDesc) -> i64 {
    if d.n_caps != 0 {
        return REFUSED;
    }
    if !kernel_call_admitted(observe, azos_caps::cap::degraded_active()) {
        crate::handlers::note_typed_denial(azos_abi::cap::ty::ENDPOINT, azos_caps::cap::CapError::Contained);
        return REFUSED;
    }
    let (caller_idx, caller_tid) = azos_sched::current_task_slot().unwrap_or((usize::MAX, 0));
    let now = azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ);
    if let Err(e) = crate::ipc_deadline::check(d, now, caller_tid) {
        return e;
    }
    let owner = match azos_ipc::endpoint::endpoint_owner_ref(r) {
        Ok(o) if o != azos_ipc::endpoint::UNCLAIMED && azos_ipc::endpoint::host_key(o).is_none() => o,
        _ => return REFUSED,
    };
    let dest = azos_ipc::endpoint::Dest { r, owner, charge: 0 };
    if azos_ipc::endpoint::is_proxy(&dest) {
        return REFUSED;
    }
    // The kernel's own call is never refused by the chain (a stop, a sensor read):
    // it takes the ceiling if one is live, and none past it.
    let eff = match chain_deadline_soft(now, d.deadline, caller_idx, caller_tid, owner, false) {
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
    let label = azos_ipc::endpoint::label::outgoing(caller_tid, d.label);
    call_task_served(caller_idx, caller_tid, dest, &[], 0, label, d, eff, out)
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
/// ([`chain_deadline`]).
#[allow(clippy::too_many_arguments)]
fn call_task_served(
    caller_idx: usize, caller_tid: u32, dest: azos_ipc::endpoint::Dest, xs: &[CapXfer], badge: u32, label: u32,
    d: &MsgDesc, eff: u64, out: &mut MsgDesc,
) -> i64 {
    let nx = xs.len();
    let server = dest.owner;
    // The capabilities move BEFORE the call is published, for the reason the
    // v1 arm gives: a server woken on it may accept at once on another hart.
    let mut got = [CapHandle(0); V2_CAPS];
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
        give_back(server, caller_tid, &xs[..nx], got);
        return crate::invoke::errno_cap(e);
    }
    let mut p = payload_of(d, got, label);
    // The deadline travels with the message: the server reads it in the
    // descriptor it receives (inheritance).
    p.deadline = eff;
    p.clock_id = d.clock_id;
    // The first capability fills the v1 record's `moved_cap`, which the exit
    // and drain paths revoke, and which a register-form accept delivers in
    // `a6` when the whole request fits its registers: at most four words, at
    // most one capability, no deadline and no label bit of its own (the
    // accept enters the caller's scope, `label::accepted`, which is the rest
    // of the label). Any other call it refuses (N11c).
    let moved_cap = got.first().map_or(0, |h| h.0);
    let fits_regs = usize::from(d.n_words) <= WORDS && d.n_caps <= 1 && eff == 0 && d.label & label_mask() == 0;
    // A call with a deadline lends the caller to its server (the wait-graph
    // call edge): the server runs at the caller's urgency and, as a passive
    // server, on the caller's reservation (`azos_sched::rt` proxy execution).
    // One without a deadline lends nothing, as before.
    let lend = eff != 0;
    let handle =
        match fastcall::call_v2_msg(caller_idx, caller_tid, dest, first_words(&p), moved_cap, lend, badge, &p, fits_regs) {
            Ok(h) => h,
            Err(e) => {
                azos_ipc::endpoint::refund_dest(caller_tid, &dest);
                give_back(server, caller_tid, &xs[..nx], got);
                return match e {
                    fastcall::NoCall::Deadlock => Status::Deadlock.to_syscall_ret(),
                    fastcall::NoCall::Refused => REFUSED,
                };
            }
        };

    // The wait: the v1 arm's, without its census (same bound, same rule for
    // spurious wakes; a forced kill spends the turns without blocking).
    let mut answer: Option<[u64; WORDS]> = None;
    let mut result = REFUSED;
    let mut completed = false;
    // A call with a deadline sleeps on a timer, which the reply ends as it ends
    // the untimed wait (`azos_sched::wait::client_waits_on`); one without takes
    // the direct hand-off to the server, as before.
    let until = match azos_devif::call_slot::call_wait_for(eff, d.clock_id, azos_time::TIMER_FREQ) {
        azos_devif::call_slot::CallWait::Timer(t) => Some(t),
        azos_devif::call_slot::CallWait::Handoff => None,
    };
    #[cfg(feature = "ktest")]
    wait_hit(caller_idx, until.is_some());
    let mut timed_out = false;
    for turn in 0..azos_limits::IPC_CALL_WAKE_RETRIES as u32 {
        match until {
            // Not the direct hand-off: a timer sleeper is armed by the ordinary block.
            Some(t) => {
                if turn == 0 {
                    azos_sched::wait::wake_fast_ipc_server(server);
                }
                if turn == 0 || !timed_expired(t) {
                    azos_sched::task_block_unless_killed(azos_sched::WaitReason::Timer(t));
                }
            }
            None if turn == 0 => azos_sched::scheduler::fast_ipc_call_handoff(server, handle),
            None => azos_sched::task_block_unless_killed(azos_sched::WaitReason::FastIpcClient(handle)),
        }
        match fastcall::collect(handle, caller_tid) {
            Collected::Reply(w) => {
                answer = Some(w);
                break;
            }
            Collected::Done(code) => {
                // Refused by a v1 accept, or by a live swap that found no
                // donation for it: the server never saw the call, so
                // every capability it carried comes back, on the path of a
                // call withdrawn before it was taken (a caller that exits
                // before this point has them revoked by its exit sweep).
                // (`PeerDied` and `Revoked` keep their rule: every one
                // the queued call moved is revoked.)
                if code == i64::from(azos_ipc::ep_queue::V1_ACCEPT) || code == i64::from(azos_ipc::ep_queue::DEADLOCK) {
                    give_back(server, caller_tid, &xs[..nx], got);
                }
                result = code;
                completed = true;
                break;
            }
            Collected::Nothing => match fastcall::wait_state(handle, caller_tid) {
                azos_ipc::FastIpcWait::Waiting | azos_ipc::FastIpcWait::Ready => {
                    if until.is_some_and(timed_expired) {
                        match fastcall::abandon_unanswered(handle, caller_tid) {
                            // The reply published first: the next turn collects it.
                            fastcall::Settled::Answered => continue,
                            fastcall::Settled::Abandoned(a) => {
                                if a.was_queued && !CANARY_TIMEOUT_STRANDS.load(core::sync::atomic::Ordering::Relaxed) {
                                    give_back(server, caller_tid, &xs[..nx], got);
                                }
                                timed_out = true;
                                break;
                            }
                        }
                    }
                    continue;
                }
                azos_ipc::FastIpcWait::Gone => break,
            },
        }
    }
    if timed_out {
        return Status::Deadline.to_syscall_ret();
    }
    if let Some(w) = answer {
        *out = match fastcall::take_reply(caller_idx, handle) {
            Some(rp) => desc_of(&rp, None),
            // A v1 reply (109/580): its four words are the whole answer and
            // there is no label word to carry.
            None => desc_of_v1(w, 0),
        };
        // The label of the answer is already in the caller's scope: the
        // replier put it there before it left the request's scope, which the
        // caller cannot do at collect time (`label::answered`).
        return 0;
    }
    if !completed {
        let a = fastcall::abandon(handle, caller_tid);
        if a.was_queued {
            give_back(server, caller_tid, &xs[..nx], got);
        }
    }
    result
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

/// The deadline the call `caller_tid` (slot `caller_idx`) makes at `now` to the
/// task `server` carries, asking `asked`: its own, or, when the caller works on a
/// call that carries a deadline, held to that call's ceiling
/// (`ipc_deadline::chain`). A caller that holds no live warrant, or holds
/// several (which one it works under is not known), is a root: its own deadline,
/// as before. One load for a task that never accepted a deadline call.
/// Runtime canary `ipc-chain-canary`: no call is held to a ceiling.
#[inline(always)]
fn chain_deadline(now: u64, asked: u64, caller_idx: usize, caller_tid: u32, server: u32) -> Result<u64, Chain> {
    match fastcall::held(caller_idx, caller_tid) {
        Held::Live { ceiling, .. } if !CANARY_CHAIN_OFF.load(core::sync::atomic::Ordering::Relaxed) => {
            crate::ipc_deadline::chain(now, asked, ceiling, caller_tid, server)
        }
        _ => Ok(asked),
    }
}

/// [`chain_deadline`] for a call to a kernel-hosted interface
/// (`ipc_deadline::for_hosted`) or the kernel's own call by name (`for_kernel`):
/// never refused by the chain.
#[inline(always)]
fn chain_deadline_soft(
    now: u64, asked: u64, caller_idx: usize, caller_tid: u32, server: u32, hosted: bool,
) -> Result<u64, Chain> {
    match fastcall::held(caller_idx, caller_tid) {
        Held::Live { ceiling, .. } if !CANARY_CHAIN_OFF.load(core::sync::atomic::Ordering::Relaxed) => {
            if crate::ipc_deadline::hosted_refuse() {
                crate::ipc_deadline::chain(now, asked, ceiling, caller_tid, server)
            } else if hosted {
                crate::ipc_deadline::for_hosted(now, asked, ceiling, caller_tid, server)
            } else {
                crate::ipc_deadline::for_kernel(now, asked, ceiling, caller_tid, server)
            }
        }
        _ => Ok(asked),
    }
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

static CANARY_CHAIN_OFF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `ipc-chain-canary` canary (boot only).
pub fn canary_chain_off() {
    CANARY_CHAIN_OFF.store(true, core::sync::atomic::Ordering::Relaxed);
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
    let us = |t: u64| azos_abi::time::ticks_to_ns(t, azos_time::TIMER_FREQ) / 1_000;
    crate::ipc_deadline::budget_record(caller, server, us(limit), us(spent));
    azos_ipc::endpoint::post_call_notice(ep, handle, azos_abi::syscall_nr::CALL_NOTICE_BUDGET);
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
    let ns = |t: u64| azos_abi::time::ticks_to_ns(t, azos_time::TIMER_FREQ);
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
fn call_kernel_hosted(key: u16, caller_tid: u32, ep_raw: u64, d: &MsgDesc, eff: u64, label: u32, n_caps: usize, out: &mut MsgDesc) -> i64 {
    if n_caps != 0 && !crate::khost::takes_caps(key) {
        return einval();
    }
    // The interface reads the deadline the call is held to: its own, or the
    // ceiling it inherits (`chain_deadline`).
    let held;
    let d = if eff != d.deadline {
        held = MsgDesc { deadline: eff, ..*d };
        &held
    } else {
        d
    };
    let header = if d.n_words > 0 { d.words[0] } else { 0 };
    let who = match u32::try_from(ep_raw).map_err(|_| azos_caps::cap::CapError::Stale).and_then(|h| crate::khost::admit(key, caller_tid, h, header)) {
        Ok(who) => who,
        Err(e) => return crate::khost::refusal_code(e, REFUSED),
    };
    // The interface works for this caller on this request: the effect it
    // causes is held to the request's label (innovation B4).
    let _scope = azos_ipc::endpoint::label::scope(caller_tid, label);
    crate::khost::serve(key, &who, d, out);
    0
}

/// `SYS_IPC_ACCEPT` — `a0 = *mut MsgDesc`, `a1` = flags. See the number's doc.
pub fn sys_ipc_accept_v2(msg_ptr: u64, flags: u64) -> i64 {
    use azos_abi::syscall_nr::IPC_ACCEPT_F_POLL;
    if flags & !IPC_ACCEPT_F_POLL != 0 {
        return einval();
    }
    // The buffer is checked before a call is taken, so an unwritable one
    // never strands an accepted call: its header (one 8-byte read) names a
    // descriptor of this ABI and the bytes the server laid out, and those are
    // writable.
    let Ok(declared) = azos_sched::UserPtr::<Header>::new(msg_ptr).read() else { return efault() };
    if check(declared, MSG_MAJOR, MSG_MIN_MINOR, MSG_MIN_SIZE).is_err() {
        return einval();
    }
    if !write_desc(msg_ptr, &MsgDesc { version: declared, ..MsgDesc::default() }, declared) {
        return efault();
    }
    let (idx, tid) = azos_sched::current_task_slot().unwrap_or((usize::MAX, 0));
    let mut o = crate::dispatch::SyscallOut::new();
    let h = if flags & IPC_ACCEPT_F_POLL != 0 {
        crate::dispatch::fast_ipc_accept_poll_v2(&mut o, idx, tid)
    } else {
        crate::dispatch::fast_ipc_accept_into_waking_as::<false>(&mut o, idx, tid, None, None)
    };
    if h < 0 {
        return h;
    }
    let handle = h as u64;
    let v2 = if CANARY_DESC_AS_REGS.load(core::sync::atomic::Ordering::Relaxed) {
        None
    } else {
        fastcall::accept_msg(handle, tid)
    };
    // A call that carries a deadline: the server works under its warrant until
    // it answers, and a call it makes meanwhile is held to its ceiling.
    if v2.as_ref().is_some_and(|p| p.deadline != 0) {
        fastcall::hold(idx, tid, handle);
        // On a reservation it borrowed, the call's budget now bounds this run.
        azos_sched::rt::call_began(idx);
    }
    let d = match v2 {
        Some(p) => desc_of(&p, Some(fastcall::accept_badge(handle, tid).unwrap_or(0))),
        // A v1 call: `o` holds (caller, four words, moved capability). It has
        // no label of its own; the caller's principal is the label it gets.
        None => MsgDesc {
            label: azos_ipc::endpoint::label::outgoing(o.regs[0] as u32, 0),
            ..desc_of_v1([o.regs[1], o.regs[2], o.regs[3], o.regs[4]], o.regs[5] as u32)
        },
    };
    let d = if fastcall::more_queued(idx) { MsgDesc { flags: d.flags | azos_abi::ipc_msg::MSG_MORE, ..d } } else { d };
    // The server works on this request's data until it replies.
    azos_ipc::endpoint::label::enter(tid, d.label);
    if write_desc(msg_ptr, &d, declared) { h } else { efault() }
}

/// `SYS_IPC_REPLY` — `a0` = call handle, `a1 = *const MsgDesc`. See the
/// number's doc.
pub fn sys_ipc_reply_v2(handle: u64, msg_ptr: u64) -> i64 {
    let Some(d) = read_desc(msg_ptr) else { return efault() };
    let tid = azos_sched::current_task_tid();
    let now = azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ);
    let mut xs = [NO_XFER; V2_CAPS];
    let nx = match xfers(&d, now, tid, &mut xs) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let Some((caller, v2)) = fastcall::warrant_peer(handle, tid) else { return NOT_HOLDER };
    // The ceiling of a call that carried a deadline, read before the reply is
    // published: this reply ends the warrant the server worked under, and one
    // given after the ceiling says so (`MSG_LATE`, one record).
    let ceiling = fastcall::ceiling_of(handle);
    let held_to = ceiling.is_some();
    let late = ceiling.filter(|&c| late_on() && crate::ipc_deadline::is_late(now, c));
    // A v1 caller collects four words and no capability.
    if !v2 && (nx > 0 || d.n_words as usize > WORDS) {
        return einval();
    }
    let mut got = [CapHandle(0); V2_CAPS];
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
    let reply_label = azos_ipc::endpoint::label::outgoing(tid, d.label);
    let mut p = payload_of(&d, got, reply_label);
    if late.is_some() {
        p.flags |= MSG_LATE;
    }
    // What the answer says is part of what the caller works on from the
    // moment it reads it (the label the payload carries, whether or not the
    // caller's call takes a descriptor back), so it goes into the caller's
    // scope before the reply is published. A reply that is then refused
    // leaves the caller holding a label it did not need: the safe side.
    azos_ipc::endpoint::label::absorb(caller, reply_label);
    if v2 && !fastcall::stage_reply(handle, tid, &p) {
        give_back(caller, tid, &xs[..nx], got);
        return NOT_HOLDER;
    }
    match fastcall::reply_warrant(handle, tid, first_words(&p)) {
        azos_ipc::FastIpcReply::Woke { caller_tid, .. } => {
            azos_ipc::endpoint::label::enter(tid, 0);
            if held_to {
                if let Some((idx, _)) = azos_sched::current_task_slot() {
                    fastcall::unhold(idx);
                }
            }
            if let Some(c) = late {
                crate::ipc_deadline::late(now, c, caller_tid, tid);
            }
            azos_sched::wait::wake_fast_ipc_client_tid(caller_tid, handle);
            0
        }
        azos_ipc::FastIpcReply::Stale => {
            // The server keeps its scope: a reply to an exchange that is gone
            // answers nothing, and must not be a way to leave the request it
            // is still working on.
            give_back(caller, tid, &xs[..nx], got);
            OVER
        }
        azos_ipc::FastIpcReply::Refused => {
            give_back(caller, tid, &xs[..nx], got);
            NOT_HOLDER
        }
    }
}

