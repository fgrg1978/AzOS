// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A register-form call or reply-and-accept whose peer is parked is finished here, after the filter and before the syscall table.
//! `None` sends the call on with nothing done. The handoff goes through `ipc_fast_handoff`, so the switch work is not skipped.
//!
//! The deposit is written under the endpoint lock, and only after the server is claimed. A failed claim leaves nothing written.
//! The fast edge is recorded only while it stays lazy. Any other call takes the ordinary path.
//! Runtime canary `ipc-force-slow` is not armed.
//! Runtime canary `ipc-call-no-edge` leaves the fast call without an edge as it leaves the ordinary one.
//! `pifast-donation-canary`: the donation rule is what condition 8 checks.
//! A side that blocks in the hand-off leaves a resume point. The next claim finishes its syscall under the endpoint lock.
//! Tracing, pending signal work, or an exec slot set are reasons not to finish at the claim. A kill is not checked at this exit.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use azos_abi::syscall_nr::{SYS_IPC_CALL, SYS_IPC_REPLY_ACCEPT};
use azos_arch::Interrupts as _;
use azos_ipc::fastcall::{self, Collected};
pub use azos_sched::scheduler::FastResume;
use azos_sched::scheduler::{
    ipc_fast_claim, ipc_fast_handoff, ipc_fast_parked, ipc_fast_start_at, ipc_fast_take_resume,
};
use azos_sched::WaitReason;

use crate::dispatch::{SyscallOut, NO_CAP_MOVED};

/// The registers of the trapping task, as the fast path reads and writes
/// them. Each ISA's entry implements it over its trap frame.
pub trait IpcRegs {
    /// Argument register `n` (0..=5): riscv64 a0..a5, aarch64 x0..x5,
    /// x86_64 rdi, rsi, rdx, r10, r8, r9.
    fn arg(&self, n: usize) -> u64;
    /// Extra return register `n` (0..=5), the ones [`SyscallOut`] fills:
    /// riscv64 a1..a6, aarch64 x1..x6, x86_64 rdx, rsi, rdi, r8, r9, r10.
    fn set_out(&mut self, n: usize, v: u64);
    /// This call's resume point (see "Resume points"): `pc` is
    /// [`Self::resume_pc`], `sp` what [`Self::finish_at`] writes through.
    /// [`FastResume::NONE`] (the default): the call leaves none.
    #[inline(always)]
    fn resume_point(&self) -> FastResume {
        FastResume::NONE
    }
    /// The `pc` of every resume point registers of this kind leave (0, the
    /// default: none), so a claim finishes only a peer whose frame is of its
    /// own kind.
    #[inline(always)]
    fn resume_pc() -> usize
    where
        Self: Sized,
    {
        0
    }
    /// Finish a peer's syscall at its resume point's `at` (its `sp`): `a0`
    /// its result and, with `out`, its six extra return registers, then the
    /// frame step its syscall exit makes. The default does nothing (no
    /// resume points).
    ///
    /// # Safety
    /// `at` is the `sp` of a resume point with `pc == Self::resume_pc()`,
    /// taken from a task the caller has claimed and not yet dispatched.
    #[inline(always)]
    unsafe fn finish_at(at: usize, a0: i64, out: Option<&[u64; 6]>)
    where
        Self: Sized,
    {
        let _ = (at, a0, out);
    }
}

/// Whether the fast path is compiled in (see the module doc).
pub const ENABLED: bool = fastcall::FAST_PATH
    && azos_sched::scheduler::IPC_FAST
    && !cfg!(feature = "pifast-donation-canary")
    && !cfg!(feature = "kheap-census")
    && !cfg!(feature = "ipc-trace");

/// Cleared by the runtime canary `ipc-force-slow` (boot only).
static ON: AtomicBool = AtomicBool::new(true);

/// A resume stub skips the trap guard that returns an isolated CPU to user quiescence.
pub const RESUME: bool = ENABLED && azos_sched::scheduler::IPC_FAST_RESUME
    && azos_sync::qsbr::NOCBS_CPUS == 0
    && !(azos_sync::qsbr::ON && azos_limits::NOHZ_FULL);

/// The ISA's resume stub ([`set_resume_stub`], at boot): what every resume
/// point of the trap entry's registers starts at. 0 until then, and for the
/// boot with the runtime canary `ipc-resume-off`: no point is left. A load
/// the point needs anyway (the stub's address), so the canary is free.
static STUB: AtomicUsize = AtomicUsize::new(0);

/// Per caller task slot: calls the fast path finished (each one a server
/// claimed and handed the CPU or enqueued). Per slot, not one counter, so a
/// test reads its own task's and not the rest of the machine's. Counted in
/// ktest builds only, the ones whose tests read them ([`hits_of`]).
#[cfg(feature = "ktest")]
static CALL_HITS: [core::sync::atomic::AtomicU32; azos_limits::MAX_TASKS] = [const { core::sync::atomic::AtomicU32::new(0) }; azos_limits::MAX_TASKS];
/// Per replying task slot: replies the fast path finished (ktest builds).
#[cfg(feature = "ktest")]
static REPLY_HITS: [core::sync::atomic::AtomicU32; azos_limits::MAX_TASKS] = [const { core::sync::atomic::AtomicU32::new(0) }; azos_limits::MAX_TASKS];

/// Arm the runtime canary `ipc-force-slow`: every call takes the ordinary
/// path for the rest of the boot.
pub fn force_slow() {
    ON.store(false, Ordering::Relaxed);
}

/// Give the trap entry's resume stub (the kernel, at boot, unless the
/// runtime canary `ipc-resume-off` is armed: then no side leaves a resume
/// point, and every resume returns where it blocked).
pub fn set_resume_stub(pc: usize) {
    if RESUME {
        STUB.store(pc, Ordering::Relaxed);
    }
}

/// The trap entry's resume stub, or 0 (see [`set_resume_stub`]): the ISAs'
/// [`IpcRegs::resume_pc`].
#[inline(always)]
pub fn resume_stub() -> usize {
    STUB.load(Ordering::Relaxed)
}

/// `(calls, replies)` the fast path finished for the task in slot `slot`
/// since boot (the slot's tasks together: read it before and after). ktest
/// builds only.
#[cfg(feature = "ktest")]
pub fn hits_of(slot: usize) -> (u32, u32) {
    match (CALL_HITS.get(slot), REPLY_HITS.get(slot)) {
        (Some(c), Some(r)) => (c.load(Ordering::Relaxed), r.load(Ordering::Relaxed)),
        _ => (0, 0),
    }
}

/// Bump `counter`'s word for task slot `slot` (in range: the scheduler's).
#[cfg(feature = "ktest")]
#[inline(always)]
fn hit(counter: &[core::sync::atomic::AtomicU32; azos_limits::MAX_TASKS], slot: usize) {
    if let Some(c) = counter.get(slot) {
        c.fetch_add(1, Ordering::Relaxed);
    }
}

/// Is `num` one of the two calls the fast path may take, with the fast path
/// on? The entry's test, inline before [`entry`] is called at all, so the
/// canary `ipc-force-slow` costs the ordinary path no call.
#[inline(always)]
pub fn wants(num: u64) -> bool {
    ENABLED
        && (num == SYS_IPC_CALL || num == SYS_IPC_REPLY_ACCEPT)
        && ON.load(Ordering::Relaxed)
}

/// Finish `num` (one [`wants`] accepted) for the current task, whose
/// registers `regs` are: `Some(a0)` with the extra return registers written,
/// or `None` with nothing done, for the ordinary dispatch. The syscall filter
/// has passed the call (or audited and recorded it), and the task is native.
#[inline(never)]
pub fn entry<R: IpcRegs>(num: u64, regs: &mut R) -> Option<i64> {
    if num == SYS_IPC_CALL {
        call(regs)
    } else {
        reply_accept(regs)
    }
}

/// The current task's slot and TID, when nothing keeps it from blocking: no
/// forced stop pending (the ordinary path's retry turns are the killable
/// ones), and preemption enabled (re-checked with interrupts off).
#[inline(always)]
fn current() -> Option<(usize, u32)> {
    if azos_sched::wait::current_task_killed() {
        return None;
    }
    azos_sched::current_task_slot()
}

/// What a claim does to the claimed peer's provenance scope
/// (`azos_ipc::endpoint::label`). A register-only call has no label word, so
/// the label is derived from the tasks, and it has to be in place under the
/// endpoint lock, before the peer can run again: the claim may start it on
/// another hart at once, and a peer that ran first would act on a request
/// without its label (or read an answer without absorbing it).
#[derive(Clone, Copy)]
enum Carry {
    /// A call claims the server: its scope is the caller's, as an accept
    /// would have entered it.
    Enter(u32),
    /// A reply claims the caller: it absorbs the label of the answer.
    Absorb(u32),
}

/// The claim of a peer parked on exactly this reason, made under the
/// endpoint lock (`azos_ipc::fastcall::Claim`).
/// With Kconfig IPC_FASTPATH_RESUME and `HAND` (the peer was seen holding a
/// resume point: [`azos_sched::scheduler::ipc_fast_marked`], read before the
/// lock), the claim also takes the claimed peer's resume point (one left by
/// registers of this same kind `R`, whose syscall may end without its exit
/// work) and, asked under the lock, hands the call or the answer straight
/// into that peer's registers ([`IpcRegs::finish_at`]): its resume's own
/// work, done for it (see "Resume points"). Without `HAND` it is the claim
/// it always was, so a peer without a point costs the fast path one load:
/// the point a hint saw and the claim does not find (the peer resumed and
/// parked again without one) is simply not used, and a point the hint
/// missed is spent by its own task, which resumes where it blocked.
struct Parked<R, const HAND: bool> {
    reason: WaitReason,
    carry: Carry,
    point: FastResume,
    handed: bool,
    regs: core::marker::PhantomData<R>,
}

impl<R: IpcRegs, const HAND: bool> Parked<R, HAND> {
    #[inline(always)]
    fn new(reason: WaitReason, carry: Carry) -> Self {
        Self { reason, carry, point: FastResume::NONE, handed: false, regs: core::marker::PhantomData }
    }

    /// The peer in slot `slot` was handed its call or answer: start it at
    /// its resume point.
    #[inline(always)]
    fn start(&self, slot: usize) {
        if RESUME && HAND && self.handed {
            ipc_fast_start_at(slot, self.point);
        }
    }

    /// Write the peer's result at its point (see [`IpcRegs::finish_at`]).
    #[inline(always)]
    fn hand(&mut self, a0: i64, out: &[u64; 6]) -> bool {
        if !RESUME || !HAND || self.point.pc == 0 {
            return false;
        }
        // SAFETY: `point.pc == R::resume_pc()`, the point of the peer this
        // claim just took; it runs nowhere until it is dispatched.
        unsafe { R::finish_at(self.point.sp, a0, Some(out)) };
        self.handed = true;
        true
    }
}

impl<R: IpcRegs, const HAND: bool> fastcall::Claim for &mut Parked<R, HAND> {
    #[inline(always)]
    fn claim(&mut self, slot: usize) -> bool {
        if !ipc_fast_claim(slot, self.reason) {
            return false;
        }
        if azos_ipc::endpoint::label::ENABLED {
            match self.carry {
                Carry::Enter(l) => azos_ipc::endpoint::label::enter_slot(slot, l),
                Carry::Absorb(l) => azos_ipc::endpoint::label::absorb_slot(slot, l),
            }
        }
        if RESUME && HAND {
            let point = ipc_fast_take_resume(slot);
            if point.pc != 0 && point.pc == R::resume_pc() && exit_is_plain() {
                self.point = point;
            }
        }
        true
    }

    /// The server's accept, resumed: `a0` the handle, then the caller and
    /// the words, as [`reply_accept`] writes what its take of the deposit
    /// finds (the same record: this call's, ACCEPTED in the server's service).
    #[inline(always)]
    fn hand_call(&mut self, handle: u64, caller: u32, words: &[u64; fastcall::WORDS]) -> bool {
        self.hand(handle as i64, &[caller as u64, words[0], words[1], words[2], words[3], NO_CAP_MOVED])
    }

    /// The caller's call, resumed: what [`call_parked`] writes for the
    /// answer its collect finds (a call without a donation).
    #[inline(always)]
    fn hand_reply(&mut self, words: &[u64; fastcall::WORDS]) -> bool {
        self.hand(words[0] as i64, &[words[1], words[2], words[3], 0, 0, NO_CAP_MOVED])
    }
}

#[cfg(feature = "ipc-census")]
#[inline(always)]
fn census_turn() {
    crate::dispatch::fast_call_stats::bump(&crate::dispatch::fast_call_stats::TURNS);
}

#[cfg(not(feature = "ipc-census"))]
#[inline(always)]
fn census_turn() {}

/// `SYS_IPC_CALL` in the register form: `a0` the endpoint capability, `a1 == 0`,
/// `a2..a5` the words (the descriptor form, `a1 != 0`, takes the ordinary
/// path from the start). Once the
/// destination is resolved the call is always finished here: by the fast
/// path, or by the arm's own code from the resolved destination on
/// ([`call_ordinary`]), so a miss does not resolve it (nor record a denial)
/// twice.
#[inline(always)]
fn call<R: IpcRegs>(regs: &mut R) -> Option<i64> {
    if regs.arg(1) != 0 {
        return None;
    }
    let (caller_idx, caller_tid) = current()?;
    // The arm's own refusal, answered here so the denial is recorded once.
    let Some((dest, hint)) = crate::dispatch::resolve_endpoint_dest_slot(caller_idx, caller_tid, regs.arg(0)) else {
        return Some(crate::dispatch::E_PERM);
    };
    let words = [regs.arg(2), regs.arg(3), regs.arg(4), regs.arg(5)];
    // An interface the kernel hosts has no server task to hand off to: it is
    // answered from the registers on this stack (`khost`).
    if let Some(key) = azos_ipc::endpoint::host_key(dest.owner) {
        let who = match u32::try_from(regs.arg(0)).map_err(|_| azos_caps::cap::CapError::Stale).and_then(|h| crate::khost::admit(key, caller_tid, h, words[0])) {
            Ok(who) => who,
            Err(e) => return Some(crate::khost::refusal_code(e, crate::dispatch::E_PERM)),
        };
        let r = crate::khost::serve_regs(key, &who, words);
        regs.set_out(0, r[1]);
        regs.set_out(1, r[2]);
        regs.set_out(2, r[3]);
        regs.set_out(3, 0);
        regs.set_out(4, 0);
        regs.set_out(5, NO_CAP_MOVED);
        return Some(r[0] as i64);
    }
    // A service on another node (the RPC server accepts a v1 call as well as a
    // v2 one): a real-time caller is refused here as it is on the v2 call.
    if let Err(e) = crate::ipc_deadline::check_proxy(
        azos_ipc::endpoint::is_proxy(&dest),
        || azos_sched::current_sched_params().1,
        caller_tid,
    ) {
        return Some(e);
    }
    let ceiling = crate::ipc_deadline::held_ceiling(caller_idx, caller_tid);
    if ceiling != 0 {
        let mut out = SyscallOut::new();
        let rc = crate::ipc_v2::call_regs_timed(caller_idx, caller_tid, dest, words, ceiling, &mut out);
        copy_out(&out, regs);
        return Some(rc);
    }
    match call_parked(caller_idx, caller_tid, dest, hint, words, regs) {
        Some(r) => Some(r),
        None => Some(call_ordinary(caller_idx, caller_tid, dest, words, regs)),
    }
}

/// [`call`] to a server parked in its accept: `None`, with nothing done,
/// when a precondition fails. `hint`: the server's slot as the resolve cache
/// last saw it, used when it still holds the server (else the lookup).
#[inline(always)]
fn call_parked<R: IpcRegs>(
    caller_idx: usize, caller_tid: u32, dest: azos_ipc::endpoint::Dest, hint: usize, words: [u64; 4], regs: &mut R,
) -> Option<i64> {
    let server = dest.owner;
    if server == caller_tid {
        return None;
    }
    let server_idx = if azos_sched::scheduler::slot_holds(hint, server) {
        hint
    } else {
        azos_sched::idx_for_tid(server)?
    };
    let parked = WaitReason::FastIpcServer(server);
    // The donation is the call edge, decided in `fastcall::fast_call` (quiet
    // or the ordinary path).
    if azos_sched::scheduler::slot_is_exiting(server_idx)
        || !ipc_fast_parked(server_idx, server, parked)
    {
        return None;
    }
    // The call's `QUOTA` use, now that its preconditions held; given back if
    // the claim fails (the ordinary arm takes it again).
    if let Err(e) = azos_ipc::endpoint::charge_dest(caller_tid, &dest) {
        return Some(crate::invoke::errno_cap(e));
    }
    // Interrupts off from the claim to the switch, as `ipc_wake_then_block`:
    // a tick in between would run the scheduler with the claimed server in
    // no queue.
    let irq = azos_arch::ARCH.disable_all();
    let cpu = azos_sched::smp::current_cpu_id();
    // The server works in the scope of this request (`Carry`).
    let carry = Carry::Enter(azos_ipc::endpoint::label::outgoing(caller_tid, 0));
    let claimed = if azos_sync::preempt::disabled() {
        None
    } else if RESUME && azos_sched::scheduler::ipc_fast_marked(server_idx) {
        let mut claim = Parked::<R, true>::new(parked, carry);
        let h = fastcall::fast_call(caller_idx, caller_tid, dest, server_idx, words, &mut claim);
        claim.start(server_idx);
        h
    } else {
        fastcall::fast_call(caller_idx, caller_tid, dest, server_idx, words, &mut Parked::<R, false>::new(parked, carry))
    };
    let Some(handle) = claimed else {
        azos_arch::ARCH.restore(irq);
        azos_ipc::endpoint::refund_dest(caller_tid, &dest);
        return None;
    };
    #[cfg(feature = "ktest")]
    hit(&CALL_HITS, caller_idx);
    census_turn();
    park(regs, caller_idx);
    ipc_fast_handoff(cpu, server_idx, WaitReason::FastIpcClient(handle), irq);
    // Running again: the answer is normally in the record.
    match fastcall::collect(handle, caller_tid) {
        Collected::Reply(reply) => {
            regs.set_out(0, reply[1]);
            regs.set_out(1, reply[2]);
            regs.set_out(2, reply[3]);
            regs.set_out(3, 0);
            regs.set_out(4, 0);
            regs.set_out(5, NO_CAP_MOVED);
            Some(reply[0] as i64)
        }
        // Completed without an answer (the server died, the endpoint was
        // destroyed): the code is the call's answer, as in the arm.
        Collected::Done(code) => {
            Some(code)
        }
        // Woken without an answer: the arm's retry loop, from turn 0's
        // collect on.
        Collected::Nothing => Some(call_wait(handle, caller_tid, server, regs)),
    }
}

/// [`call`] that the fast path could not take after resolving its
/// destination: the arm's code from there on (queue, hand-off, wait).
#[inline(never)]
fn call_ordinary<R: IpcRegs>(
    caller_idx: usize, caller_tid: u32, dest: azos_ipc::endpoint::Dest, words: [u64; 4], regs: &mut R,
) -> i64 {
    let mut out = SyscallOut::new();
    let r = crate::dispatch::fast_ipc_call_to(caller_idx, caller_tid, dest, words, &mut out);
    copy_out(&out, regs);
    r
}

/// [`call`] resumed without its answer: the ordinary wait, turn 0's
/// hand-off already made.
#[inline(never)]
fn call_wait<R: IpcRegs>(handle: u64, caller_tid: u32, server: u32, regs: &mut R) -> i64 {
    let mut out = SyscallOut::new();
    let r = crate::dispatch::fast_ipc_call_wait(handle, caller_tid, server, &mut out, true);
    copy_out(&out, regs);
    r
}

/// `SYS_IPC_REPLY_ACCEPT`: `a0` the handle answered, `a2..a5` the
/// answer's words (`a1` unused, as in the arm).
#[inline(always)]
fn reply_accept<R: IpcRegs>(regs: &mut R) -> Option<i64> {
    let (server_idx, server_tid) = current()?;
    let handle = regs.arg(0);
    let words = [regs.arg(2), regs.arg(3), regs.arg(4), regs.arg(5)];
    let parked = WaitReason::FastIpcClient(handle);
    let irq = azos_arch::ARCH.disable_all();
    let cpu = azos_sched::smp::current_cpu_id();
    // The caller absorbs the label of this answer: the server's scope, read
    // now, while it still has the request's (`Carry`).
    let carry = Carry::Absorb(azos_ipc::endpoint::label::outgoing(server_tid, 0));
    let answered = if azos_sync::preempt::disabled() {
        None
    } else if RESUME && fastcall::handle_slot(handle).is_some_and(azos_sched::scheduler::ipc_fast_marked) {
        let mut claim = Parked::<R, true>::new(parked, carry);
        let got = fastcall::fast_reply(handle, server_tid, server_idx, words, &mut claim);
        if let Some((client_idx, _)) = got {
            claim.start(client_idx);
        }
        got
    } else {
        fastcall::fast_reply(handle, server_tid, server_idx, words, &mut Parked::<R, false>::new(parked, carry))
    };
    let Some((client_idx, _)) = answered else {
        azos_arch::ARCH.restore(irq);
        return None;
    };
    // Out of the request it answered; the next one's label is entered by the
    // call that claims this server, before it can run.
    azos_ipc::endpoint::label::enter_slot(server_idx, 0);
    #[cfg(feature = "ktest")]
    hit(&REPLY_HITS, server_idx);
    census_turn();
    park(regs, server_idx);
    ipc_fast_handoff(cpu, client_idx, WaitReason::FastIpcServer(server_tid), irq);
    // Running again: normally a fast call deposited the next request.
    if let Some((rec, h)) = fastcall::take_deposit(server_idx, server_tid) {
        regs.set_out(0, fastcall::deposit_caller(rec) as u64);
        regs.set_out(1, fastcall::deposit_word(rec, 0));
        regs.set_out(2, fastcall::deposit_word(rec, 1));
        regs.set_out(3, fastcall::deposit_word(rec, 2));
        regs.set_out(4, fastcall::deposit_word(rec, 3));
        regs.set_out(5, NO_CAP_MOVED);
        return Some(h as i64);
    }
    Some(accept_wait(server_idx, server_tid, regs))
}

/// The current task, in slot `slot`, leaves its resume point for the
/// hand-off it is about to make (see "Resume points").
#[inline(always)]
fn park<R: IpcRegs>(regs: &R, slot: usize) {
    if RESUME {
        let point = regs.resume_point();
        if point.pc != 0 {
            azos_sched::scheduler::ipc_fast_leave(slot, point);
        }
    }
}

/// May a syscall end at its resume point now, without its exit work: no
/// exit tracepoint to record, no Linux signal work pending anywhere?
#[inline(always)]
fn exit_is_plain() -> bool {
    !azos_trace::syscall_on() && !(azos_limits::PERSONALITY_LINUX && azos_sched::scheduler::return_work::pending())
}

/// [`reply_accept`] resumed without a deposit (woken by an ordinary call, or
/// spuriously): the ordinary accept, polling first.
#[inline(never)]
fn accept_wait<R: IpcRegs>(server_idx: usize, server_tid: u32, regs: &mut R) -> i64 {
    let mut out = SyscallOut::new();
    let r = crate::dispatch::fast_ipc_accept_into_waking(&mut out, server_idx, server_tid, None, None);
    copy_out(&out, regs);
    r
}

/// The ISA entries' copy-back of [`SyscallOut`], for the two resumes that
/// went through the ordinary code.
#[inline(always)]
fn copy_out<R: IpcRegs>(out: &SyscallOut, regs: &mut R) {
    if out.written {
        for (k, &v) in out.regs.iter().enumerate() {
            regs.set_out(k, v);
        }
    }
}
