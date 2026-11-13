// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The deadline a call carries (`MsgDesc::deadline`, `MsgDesc::clock_id`),
//! checked before the call is queued.
//!
//! Pure on purpose: the caller passes the monotonic clock's reading, so the
//! rule runs the same in the kernel (`ipc_v2::sys_ipc_call_v2`) and in the
//! host suite (`tests/host/syscall-tests`). It depends on `azos_abi` and
//! `azos_decision` only.
//!
//! The rule, in the order it is applied:
//!
//! 1. A provenance label with a reserved bit (`MsgDesc::label` outside
//!    `LABEL_KNOWN`), or a `clock_id` other than
//!    [`ClockId::MONO`]: `Invalid`. The kernel serves one clock; a caller
//!    that names another is refused rather than read on the wrong one.
//! 2. A deadline other than 0 that is at or before `now_mono_ns`:
//!    `Deadline`, and one `decision` record
//!    ([`Rule::DeadlineExpired`](azos_decision::Rule), verdict Refuse, subject
//!    the caller's tid, numbers `[deadline, now, clock_id]`). The call has not
//!    been queued and no capability has moved, so there is nothing to undo.
//!
//! 3. A capability entry whose `expiry_ns` is other than 0 and at or before
//!    `now_mono_ns` ([`check_caps`]): the same refusal, with `Rule::DeadlineExpired`
//!    and the numbers `[expiry, now, handle]`. The copy would have been born
//!    expired; nothing has moved. A later expiry is not checked here: the
//!    kernel takes the earlier of it and the sender's own when it derives the
//!    receiver's copy (`azos_ipc::cap::narrow_warrant`).
//!
//! 4. A deadline the server's scheduling context cannot meet ([`admit`]):
//!    `Admission`, with a counter-offer receipt. The call is still not queued.
//!
//! The server reads the same fields in the descriptor it receives (the
//! inheritance hook): a server that calls on with the deadline it was given
//! is admitted by the next server against the time left then, so a chain of
//! calls is refused at the first hop that cannot finish in time.
//!
//! # The ceiling (a chain of calls)
//!
//! A server working on a call that carries a deadline holds a *ceiling*: the
//! deadline the kernel keeps for that call's reply warrant
//! (`azos_ipc::ep_queue`, [`chain`]). A call it makes meanwhile is held to
//! it: with no deadline it takes the ceiling (and so lends the caller's
//! reservation on, `ipc_v2::call_task_served`), with a later one it is refused
//! (`-EADMIT`, [`ALT_CEILING`], the ceiling as the counter-offer), with an
//! earlier one it keeps its own. A ceiling already at or before `now` is
//! `-EDEADLINE`: the chain is over for this hop and no offer could fit.
//! Canary `ipc-chain-canary`: the ceiling is ignored.
//!
//! The only after-the-fact signal is on the answer: a reply given after the
//! ceiling of the call it answers carries `MSG_LATE` and writes one
//! `call-admission` record (verdict Admit, kind [`ALT_LATE`]); see
//! [`is_late`] and [`late`]. A refusal never comes after a hop was admitted.
//! Canary `ipc-late-canary`: no answer is late.
//!
//! A passive server's per-call budget is enforced by the scheduler (Kconfig
//! `IPC_CALL_BUDGET_ENFORCE`, `azos_sched::rt`): when a call uses up the budget
//! its server declared, the donation of the first caller's reservation to it
//! stops, and `ipc_v2::call_budget_spent` tells the server (a notice, code
//! [`azos_abi::syscall_nr::CALL_NOTICE_BUDGET`]) and writes one record (verdict
//! Admit, kind [`ALT_BUDGET`], [`budget_record`]).
//!
//! # Admission against the server's SC (rule 4)
//!
//! What the server's scheduling context promises a call ([`ServerSc`]):
//!
//! * **Reserved** (its own EDF + CBS reservation, an *active* server): its
//!   budget is served within its relative deadline of a release, so the call
//!   is admitted when that relative deadline fits the time left. Refused, the
//!   counter-offer is the earliest deadline it can meet, `now + d`.
//! * **Passive** (no reservation, a per-call budget `c` from its topology
//!   row's `call_budget_us`): it runs on the caller's reservation (seL4 MCS
//!   passive servers; `azos_sched::rt` proxy execution). `c` must fit the
//!   time left (else the offer is `now + c`); a caller that lends a
//!   reservation ([`Lent`]) must have `c` of budget left (else the offer is
//!   the budget, `c`) and a reservation deadline at or before the call's
//!   (else the offer is that deadline: its budget is promised only by then).
//!   A caller with no reservation lends nothing, and only the time is
//!   checked: the call runs best effort, at the caller's priority.
//! * **None**: nothing is promised, nothing is checked (best effort).
//!
//! The rule is [`admit_rule`], pure; [`admit`] adds the receipt: one
//! `call-admission` decision record per refusal (only refusals: an admitted
//! call writes nothing, and a call with no deadline is never asked).
//! Canary `ipc-admit-canary`: every call is admitted.

use azos_abi::error::Status;
use azos_abi::ipc_msg::MsgDesc;
use azos_abi::time::ClockId;
use azos_decision::{rederive, Rule, Slack, Verdict};

/// How long past its deadline a refused call was ([`Rule::DeadlineExpired`]'s
/// margin).
pub fn expired_slack(deadline_ns: u64, now_ns: u64) -> Slack {
    Slack::of(azos_decision::slack::unit::NS, rederive::expired_by_ns(deadline_ns, now_ns))
}

/// `Ok` when the call may proceed, else the negative code to return.
pub fn check(d: &MsgDesc, now_mono_ns: u64, caller_tid: u32) -> Result<(), i64> {
    if d.label & !azos_abi::ipc_msg::LABEL_KNOWN != 0 || !ClockId(d.clock_id).is_mono() {
        return Err(Status::Invalid.to_syscall_ret());
    }
    if rederive::expired(d.deadline, now_mono_ns) {
        azos_decision::record_slack(
            Rule::DeadlineExpired,
            Verdict::Refuse,
            caller_tid,
            crate::handlers::durable_bucket(caller_tid),
            [d.deadline, now_mono_ns, d.clock_id as u64],
            expired_slack(d.deadline, now_mono_ns),
        );
        return Err(Status::Deadline.to_syscall_ret());
    }
    Ok(())
}

/// The `reason` of the `cap-denial` record of a real-time caller on a proxy
/// endpoint (after `CapError::code`'s 1 to 6, which it continues).
pub const DENIAL_REALTIME_ON_PROXY: u64 = 7;

/// `Ok` when a call to an endpoint that is (`is_proxy`) or is not a proxy may
/// proceed for a caller of scheduler class `class_raw()`, else `RtProxy` and
/// one `cap-denial` record. A proxy is a service on another node: the call
/// takes as long as the link does, which a reservation cannot promise, so a
/// real-time caller (a class at or below `RT_CLASS_MAX`) is refused before
/// anything is queued. The topology refuses the same pairing at admission
/// (`neverallow`); this is the task that became real-time after it.
pub fn check_proxy(is_proxy: bool, class_raw: impl FnOnce() -> u8, caller_tid: u32) -> Result<(), i64> {
    // The class is read only for a proxy: an ordinary call pays one flag.
    if is_proxy && class_raw() <= crate::handlers::RT_CLASS_MAX {
        azos_decision::record_keyed(
            Rule::CapDenial,
            Verdict::Deny,
            caller_tid,
            crate::handlers::durable_bucket(caller_tid),
            [azos_abi::cap::CapKind::Endpoint.denial_code() as u64, DENIAL_REALTIME_ON_PROXY, 0],
        );
        return Err(Status::RtProxy.to_syscall_ret());
    }
    Ok(())
}

/// `Ok` when no capability entry of `d` (a message the task sends, call or
/// reply) carries a deadline that has already passed, else `Deadline` and
/// one `decision` record. Only the first `d.n_caps` entries are read.
pub fn check_caps(d: &MsgDesc, now_mono_ns: u64, sender_tid: u32) -> Result<(), i64> {
    for c in d.caps.iter().take(d.n_caps as usize) {
        if rederive::expired(c.expiry_ns, now_mono_ns) {
            azos_decision::record_slack(
                Rule::DeadlineExpired,
                Verdict::Refuse,
                sender_tid,
                crate::handlers::durable_bucket(sender_tid),
                [c.expiry_ns, now_mono_ns, c.handle as u64],
                expired_slack(c.expiry_ns, now_mono_ns),
            );
            return Err(Status::Deadline.to_syscall_ret());
        }
    }
    Ok(())
}

/// What a server's scheduling context promises a call, in nanoseconds (see
/// the module doc).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerSc {
    /// No time parameters: nothing is promised.
    None,
    /// Its own reservation: `budget` of work within `deadline` (relative) of
    /// a release.
    Reserved { budget: u64, deadline: u64 },
    /// No reservation of its own, `call_budget` of work per call, run on
    /// the caller's reservation.
    Passive { call_budget: u64 },
}

/// The reservation a caller lends the call: the budget it has left and the
/// absolute deadline of its current server period, nanoseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lent {
    pub budget: u64,
    pub deadline: u64,
}

/// A counter-offer: the nearest deadline or budget the server would admit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alt {
    /// An absolute deadline, nanoseconds on `MONO`.
    Deadline(u64),
    /// A budget the caller must lend, nanoseconds.
    Budget(u64),
    /// The ceiling of the call the caller works on, nanoseconds on `MONO`:
    /// the latest deadline a call it makes may carry.
    Ceiling(u64),
}

impl Alt {
    /// The kind word of the descriptor and the record: 1 deadline, 2 budget,
    /// 3 ceiling.
    pub const fn kind(self) -> u64 {
        match self {
            Alt::Deadline(_) => ALT_DEADLINE,
            Alt::Budget(_) => ALT_BUDGET,
            Alt::Ceiling(_) => ALT_CEILING,
        }
    }

    /// The offered value: absolute ns for a deadline, us for a budget (the
    /// unit of the row it is compared with, `call_budget_us`).
    pub const fn value(self) -> u64 {
        match self {
            Alt::Deadline(ns) | Alt::Ceiling(ns) => ns,
            Alt::Budget(ns) => ns.div_ceil(1_000),
        }
    }
}

/// [`Alt::kind`] of a deadline offer.
pub const ALT_DEADLINE: u64 = 1;
/// [`Alt::kind`] of a budget offer.
pub const ALT_BUDGET: u64 = 2;
/// [`Alt::kind`] of a refusal for a deadline past the ceiling of the call the
/// caller works on.
pub const ALT_CEILING: u64 = 3;
/// The kind word of the record of an answer that came after its ceiling. Not an
/// offer: the call was admitted and answered; the record says it was late.
pub const ALT_LATE: u64 = 4;

/// A refused call: the receipt (the `call-admission` record's id, 0 when
/// this build stores records nowhere) and the counter-offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    pub receipt: u64,
    pub alt: Alt,
}

/// Where a refusal's counter-offer is in the descriptor `SYS_IPC_CALL`
/// writes back with `Admission`: `words[0]` the receipt, `words[1]` the kind
/// ([`ALT_DEADLINE`], [`ALT_BUDGET`]), `words[2]` the value; `deadline` is
/// the offered deadline (the call's own for a budget offer): a caller that
/// takes the offer copies it into its own request and calls again.
pub const REFUSED_WORDS: u8 = 3;

/// Canary `ipc-admit-canary`: every call is admitted.
const ADMIT_ON: bool = !cfg!(feature = "ipc-admit-canary");

/// Rule 4 alone (module doc): `Ok` when the server's SC can finish a call
/// with absolute `deadline` (0 = none) issued at `now`, else the nearest
/// admissible alternative. `lent` is the caller's reservation, if it has one.
pub const fn admit_rule(now: u64, deadline: u64, server: ServerSc, lent: Option<Lent>) -> Result<(), Alt> {
    if deadline == 0 || !ADMIT_ON {
        return Ok(());
    }
    let left = deadline.saturating_sub(now);
    match server {
        ServerSc::None => Ok(()),
        ServerSc::Reserved { deadline: d, .. } => {
            if d <= left { Ok(()) } else { Err(Alt::Deadline(now.saturating_add(d))) }
        }
        ServerSc::Passive { call_budget: c } => {
            if c > left {
                return Err(Alt::Deadline(now.saturating_add(c)));
            }
            match lent {
                None => Ok(()),
                Some(l) if l.budget < c => Err(Alt::Budget(c)),
                Some(l) if l.deadline > deadline => Err(Alt::Deadline(l.deadline)),
                Some(_) => Ok(()),
            }
        }
    }
}

/// Rule 4 with its receipt: [`admit_rule`], and on a refusal one
/// `call-admission` record (subject the caller, numbers `[deadline, alt
/// value, kind << 32 | server_tid]`) whose id is the receipt.
pub fn admit(
    now: u64, deadline: u64, server: ServerSc, lent: Option<Lent>, caller_tid: u32, server_tid: u32,
) -> Result<(), Refused> {
    match admit_rule(now, deadline, server, lent) {
        Ok(()) => Ok(()),
        Err(alt) => {
            let receipt = azos_decision::record_keyed(
                Rule::CallAdmission,
                Verdict::Refuse,
                caller_tid,
                crate::handlers::durable_bucket(caller_tid),
                [deadline, alt.value(), alt.kind() << 32 | server_tid as u64],
            );
            Err(Refused { receipt, alt })
        }
    }
}

/// The descriptor a refused call reads back: `d` with the counter-offer of
/// `r` in it (see [`REFUSED_WORDS`]). No capability: none moved.
pub fn refused_desc(d: &MsgDesc, r: Refused) -> MsgDesc {
    let mut out = MsgDesc { version: d.version, deadline: d.deadline, clock_id: d.clock_id, ..MsgDesc::default() };
    out.n_words = REFUSED_WORDS;
    out.words[0] = r.receipt;
    out.words[1] = r.alt.kind();
    out.words[2] = r.alt.value();
    if let Alt::Deadline(ns) | Alt::Ceiling(ns) = r.alt {
        out.deadline = ns;
    }
    out
}

/// Canary `ipc-chain-canary`: a call made under a ceiling is not held to it.
const CHAIN_ON: bool = azos_limits::IPC_DEADLINE_CHAIN && !cfg!(feature = "ipc-chain-canary");

/// The deadline a call that asks `asked` (0 = none) carries when its caller
/// works on a call held to `ceiling`: `asked` when it is at or before the
/// ceiling, the ceiling when it asks none, else the ceiling as a counter-offer.
/// A `ceiling` of 0 is no ceiling.
pub const fn effective(asked: u64, ceiling: u64) -> Result<u64, Alt> {
    if ceiling == 0 || !CHAIN_ON {
        return Ok(asked);
    }
    if asked == 0 {
        Ok(ceiling)
    } else if asked <= ceiling {
        Ok(asked)
    } else {
        Err(Alt::Ceiling(ceiling))
    }
}

/// Why a call made under a ceiling went no further.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chain {
    /// The ceiling is at or before `now`: `-EDEADLINE`, one record.
    Expired,
    /// The call asks a deadline past the ceiling: `-EADMIT`, the ceiling as
    /// the counter-offer, one record.
    Over(Refused),
}

/// [`effective`] for the call `caller_tid` makes at `now` to the task
/// `server_tid`, with its records: a ceiling already past is
/// `Rule::DeadlineExpired` (numbers `[ceiling, now, 0]`), a deadline past it
/// `Rule::CallAdmission` (numbers `[asked, ceiling, ALT_CEILING << 32 |
/// server_tid]`). Checked in that order, so no counter-offer points past the
/// ceiling. Nothing moved before either: the caller is the one that answers
/// its own caller with the receipt.
pub fn chain(now: u64, asked: u64, ceiling: u64, caller_tid: u32, server_tid: u32) -> Result<u64, Chain> {
    if CHAIN_ON && ceiling != 0 && ceiling <= now {
        azos_decision::record_keyed(
            Rule::DeadlineExpired,
            Verdict::Refuse,
            caller_tid,
            crate::handlers::durable_bucket(caller_tid),
            [ceiling, now, 0],
        );
        return Err(Chain::Expired);
    }
    effective(asked, ceiling).map_err(|alt| {
        let receipt = azos_decision::record_keyed(
            Rule::CallAdmission,
            Verdict::Refuse,
            caller_tid,
            crate::handlers::durable_bucket(caller_tid),
            [asked, ceiling, alt.kind() << 32 | server_tid as u64],
        );
        Chain::Over(Refused { receipt, alt })
    })
}

/// Canary `ipc-late-canary`: no answer is late.
const LATE_ON: bool = azos_limits::IPC_DEADLINE_CHAIN && !cfg!(feature = "ipc-late-canary");

/// Is an answer given at `now` to a call held to `ceiling` (0 = it carried no
/// deadline) late? One compare; the instant of the ceiling itself is in time.
pub const fn is_late(now: u64, ceiling: u64) -> bool {
    LATE_ON && ceiling != 0 && now > ceiling
}

/// The record of a late answer: `Rule::CallAdmission`, verdict Admit (the call
/// was admitted, and `Verdict` has no late variant), subject the caller that
/// reads the answer, numbers `[ceiling, now, ALT_LATE << 32 | server_tid]`.
/// Charged to the server's token bucket: the one that is late is the one that
/// loses records. Returns the record's id, the receipt `why` resolves.
pub fn late(now: u64, ceiling: u64, caller_tid: u32, server_tid: u32) -> u64 {
    azos_decision::record_keyed(
        Rule::CallAdmission,
        Verdict::Admit,
        caller_tid,
        crate::handlers::durable_bucket(server_tid),
        [ceiling, now, ALT_LATE << 32 | server_tid as u64],
    )
}

/// The record of a call that used up its server's per-call budget: one
/// `call-admission` record, verdict Admit (nothing is refused: the donation
/// stopped and the call goes on), subject the caller of the call, numbers
/// `[budget us, spent us, ALT_BUDGET << 32 | server_tid]`. Charged to the
/// server's token bucket. Returns the record's id, the receipt `why` resolves.
pub fn budget_record(caller_tid: u32, server_tid: u32, limit_us: u64, spent_us: u64) -> u64 {
    azos_decision::record_keyed(
        Rule::CallAdmission,
        Verdict::Admit,
        caller_tid,
        crate::handlers::durable_bucket(server_tid),
        [limit_us, spent_us, ALT_BUDGET << 32 | server_tid as u64],
    )
}

/// Slots of the table below: one per task.
const HOSTED_SLOTS: usize = azos_limits::MAX_TASKS;

/// Per task slot: the deadline of the kernel-hosted call the task is serving
/// (0 = none). A hosted interface runs on its caller's own stack, so the call's
/// deadline reaches the effect it causes (`motor_host`) through this, set by
/// `khost::serve_admitted` and read on the same stack.
static HOSTED: [core::sync::atomic::AtomicU64; HOSTED_SLOTS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; HOSTED_SLOTS];

/// While it lives, the task in slot `slot` serves a hosted call held to
/// `deadline` (absolute ns on `MONO`); the previous value comes back on drop.
pub struct HostedScope {
    slot: usize,
    prev: u64,
}

/// Hold the task in slot `slot` to `deadline` for the length of the returned
/// guard.
pub fn hosted_scope(slot: usize, deadline: u64) -> HostedScope {
    let prev = HOSTED.get(slot).map_or(0, |h| h.swap(deadline, core::sync::atomic::Ordering::Relaxed));
    HostedScope { slot, prev }
}

impl Drop for HostedScope {
    fn drop(&mut self) {
        if let Some(h) = HOSTED.get(self.slot) {
            h.store(self.prev, core::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// The time left at `now` of the deadline of the hosted call the task in slot
/// `slot` is serving; `None` when it serves none or `IPC_DEADLINE_CHAIN` is off.
pub fn hosted_left(slot: usize, now: u64) -> Option<u64> {
    if !azos_limits::IPC_DEADLINE_CHAIN {
        return None;
    }
    let d = HOSTED.get(slot)?.load(core::sync::atomic::Ordering::Relaxed);
    (d != 0).then(|| d.saturating_sub(now))
}

/// Runtime canary `ipc-hosted-chain-canary`: a hosted or kernel-origin call goes back to
/// the refusing chain rule (`ipc_v2`), and an io_ring entry under an expired pass
/// deadline is refused `-EDEADLINE` before the gate (`ioring_ops::idl_call`). Here and
/// not in `ipc_v2` because the syscall host suite compiles this file and `idl_call`.
static CANARY_HOSTED_REFUSE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `ipc-hosted-chain-canary` canary (boot only).
pub fn canary_hosted_refuse() {
    CANARY_HOSTED_REFUSE.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// Is the hosted-refusal canary armed?
#[inline(always)]
pub fn hosted_refuse() -> bool {
    CANARY_HOSTED_REFUSE.load(core::sync::atomic::Ordering::Relaxed)
}

/// The deadline a call to a kernel-hosted interface (`for_hosted`) or the kernel's
/// own call by name (`for_kernel`) carries when its caller works under a ceiling:
/// never refused. A hosted call takes the sooner of its own deadline and the
/// ceiling even when the ceiling has passed, so the effect gate sees "nothing left"
/// and refuses an effect that needs time while a stop lands; a call by name binds
/// to a ceiling that has not passed and to none that has (the kernel's work is not
/// the chain's). Canary `ipc-hosted-chain-canary`: both go through [`chain`], so a
/// stop under an expired ceiling is refused `-EDEADLINE` before the gate.
pub fn for_hosted(now: u64, asked: u64, ceiling: u64, caller_tid: u32, server_tid: u32) -> Result<u64, Chain> {
    if cfg!(feature = "ipc-hosted-chain-canary") {
        return chain(now, asked, ceiling, caller_tid, server_tid);
    }
    Ok(effective(asked, ceiling).unwrap_or(ceiling))
}

/// See [`for_hosted`].
pub fn for_kernel(now: u64, asked: u64, ceiling: u64, caller_tid: u32, server_tid: u32) -> Result<u64, Chain> {
    if cfg!(feature = "ipc-hosted-chain-canary") {
        return chain(now, asked, ceiling, caller_tid, server_tid);
    }
    if ceiling <= now {
        return Ok(asked);
    }
    Ok(effective(asked, ceiling).unwrap_or(ceiling))
}
