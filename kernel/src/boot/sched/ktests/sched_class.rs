// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// the dispatch-class model. Early: the precedence walk takes stop > DL >
// RT > fair > idle, a compiled-out class is skipped, preemption across
// classes follows precedence. Late: the running task's SC holds the class its
// priority puts it in (the hooks fired) and this CPU's live walk finds a
// runnable task. Canary `canary=sched-class-invert` (the walk runs
// backwards): `sched_class_precedence` is `not ok`.

use azos_sched::sc::{walk, Class, ClassStep, Step, WalkCtx};

/// The walk over stub classes: each class holds at most one task, and the
/// running task competes in `prev`'s class.
struct Ctx {
    queued: [Option<usize>; Class::COUNT],
    prev: Option<Class>,
}
impl WalkCtx for Ctx {
    fn prev_class(&self) -> Option<Class> { self.prev }
    fn inverted(&self) -> bool { azos_sched::scheduler::classes::precedence_inverted() }
}
struct Stub<const K: u8, const ON: bool>;
impl<const K: u8, const ON: bool> ClassStep<Ctx> for Stub<K, ON> {
    const CLASS: Class = match Class::from_raw(K) { Some(c) => c, None => Class::Idle };
    const ON: bool = ON;
    fn pick_next(ctx: &mut Ctx) -> Step {
        match ctx.queued[K as usize].take() {
            Some(idx) => Step::Run { idx, force: false },
            None if ctx.prev == Some(Self::CLASS) => Step::Keep,
            None => Step::Pass,
        }
    }
}
type All = (Stub<0, true>, (Stub<1, true>, (Stub<2, true>, (Stub<3, true>, (Stub<4, true>, ())))));
type NoDl = (Stub<0, true>, (Stub<1, false>, (Stub<2, true>, (Stub<3, true>, (Stub<4, true>, ())))));

azos_ktest::ktest! {
    fn sched_class_precedence() {
        let q = [None, Some(11), Some(22), Some(33), Some(44)];
        if walk::<Ctx, All>(&mut Ctx { queued: q, prev: None }) != (Step::Run { idx: 11, force: false }) {
            return Err("the class walk did not take DL first (stop empty)");
        }
        if walk::<Ctx, NoDl>(&mut Ctx { queued: q, prev: None }) != (Step::Run { idx: 22, force: false }) {
            return Err("with DL compiled out the walk did not take RT");
        }
        let fair_only = [None, None, None, Some(33), Some(44)];
        if walk::<Ctx, All>(&mut Ctx { queued: fair_only, prev: Some(Class::Rt) }) != Step::Keep
            || walk::<Ctx, All>(&mut Ctx { queued: q, prev: Some(Class::Fair) }) != (Step::Run { idx: 11, force: false })
        {
            return Err("preemption across classes does not follow precedence");
        }
        Ok(())
    }
}

// a reservation at the band's least urgent level ranks before an
// RT task at level 0, in the pick, the tick and the exempt-loop test,
// through the same switch (`dl_above_band`) and rank functions
// `rt::pick` / `rt::tick` read. The exempt band loops are the stop
// class and run before any reservation. Canary
// `canary=sched-dl-in-level`: `not ok`.
azos_ktest::ktest! {
    fn sched_dl_above_rt() {
        use azos_sched::rt_core::{self, dl_rank, edf_before, exempt_first};
        let worst_band = azos_sched::task::RT_PRIORITY_THRESHOLD.saturating_sub(1);
        let on = azos_sched::classes::dl_above_band();
        let r = dl_rank(on, worst_band);
        // Pick: `bp <= l` against band level 0.
        if r > 0 {
            return Err("a reservation at the band's last level does not rank above RT level 0");
        }
        // The exempt band loops (e-stop, watchdog,
        // actuation) are the stop class, above DL, even at the band's
        // last level and while the band is skipped.
        if !exempt_first(on, worst_band, Some(r))
            || rt_core::stop_pick(None, Some(worst_band)) != rt_core::StopPick::Take
            || rt_core::stop_pick(Some(worst_band), None) != rt_core::StopPick::Keep
            || !rt_core::stop_preempts(false, true)
        {
            return Err("an eligible reservation runs before an exempt (stop-class) loop");
        }
        // Between reservations: deadline alone, whatever their levels.
        if !edf_before(dl_rank(on, worst_band), 10, dl_rank(on, 0), 20) {
            return Err("reservations are not ordered by deadline alone");
        }
        Ok(())
    }
}

// `SYS_SCHEDCTL` refuses a self-promotion to RT or DL without a
// time warrant: the late runner is a kernel task whose table holds no
// a `time` endpoint capability, so both calls fail and its class and base
// priority are unchanged. Canary `canary=schedctl-no-warrant`: the RT
// call succeeds (`not ok`; the runner's base priority is put back).
azos_ktest::ktest_late! {
    fn schedctl_self_promotion_refused() {
        use azos_abi::syscall_nr::{SCHEDCTL_CLASS_DL, SCHEDCTL_CLASS_RT};
        let Some(me) = azos_sched::classes::current() else {
            return Err("the late runner is not a task");
        };
        let base = azos_sched::scheduler::current_task_base_priority();
        let class = azos_sched::classes::class_of(me);
        let rt = azos_syscall::schedctl::sys_schedctl(0, SCHEDCTL_CLASS_RT, 1, 0, 0, 0);
        // DL only once RT was refused: a canary boot must not leave the
        // runner holding a reservation.
        let dl = if rt < 0 {
            azos_syscall::schedctl::sys_schedctl(0, SCHEDCTL_CLASS_DL, 1, 1_000_000, 10_000_000, 0)
        } else {
            -1
        };
        let moved = azos_sched::scheduler::current_task_base_priority() != base
            || azos_sched::classes::class_of(me) != class;
        if rt >= 0 {
            azos_sched::rt::set_base_priority(me, base);
        }
        if rt >= 0 || dl >= 0 {
            return Err("SYS_SCHEDCTL bound RT or DL without a time warrant");
        }
        if moved {
            return Err("a refused SYS_SCHEDCTL changed the caller's class or priority");
        }
        Ok(())
    }
}

// QoS timer tolerance: only the fair class has timer slack. Early: the
// policy `timer_slack_us` over every class, mode, hint and row flag with
// every tier non-zero (the table the kernel configured may be all zero,
// which would prove nothing). Late: the same through the real path the
// timer heap takes at each arm (`timer_sleepers::slack_ticks`): the
// runner's own SC, put in the RT band with the most generous hint and its
// row's flag, gets no window; put back in the fair class, it gets the
// tier's window when the build has one (the policy half of it is judged
// in every build; `slack_ticks` itself only where QOS_TIMER_TOLERANCE is
// on). Cargo-feature canary `qos-rt-slack-canary` (a hot path takes no
// runtime canary): both `not ok`.
azos_ktest::ktest! {
    fn qos_timer_slack_never_real_time() {
        use azos_sched::sc::{timer_slack_us, Class, SlackMode, QOS_MAX};
        let tiers = [1_000; azos_sched::sc::QOS_LEVELS];
        for class in [Class::Stop, Class::Dl, Class::Rt, Class::Idle] {
            for mode in [SlackMode::Off, SlackMode::Rows, SlackMode::All] {
                for qos in 0..=QOS_MAX {
                    if timer_slack_us(class, qos, true, mode, &tiers) != 0 {
                        return Err("a stop, deadline, real-time or idle task was given timer slack");
                    }
                }
            }
        }
        if timer_slack_us(Class::Fair, QOS_MAX, true, SlackMode::All, &tiers) != 1_000 {
            return Err("a fair task did not get its tier's slack");
        }
        Ok(())
    }
}

azos_ktest::ktest_late! {
    fn qos_timer_slack_rt_task_gets_zero() {
        use azos_sched::scheduler::timer_sleepers::slack_ticks;
        use azos_sched::sc::{timer_slack_us, SlackMode};
        let Some(me) = azos_sched::classes::current() else {
            return Err("the late runner is not a task");
        };
        let Some(sc) = azos_sched::classes::sc_of(me) else {
            return Err("the late runner has no scheduling context");
        };
        let base = azos_sched::scheduler::current_task_base_priority();
        let (qos, row) = (sc.qos(), sc.timer_slack_row());
        sc.set_qos(azos_sched::sc::QOS_BACKGROUND);
        sc.set_timer_slack_row(true);
        azos_sched::rt::set_base_priority(me, 1);
        let rt_class = azos_sched::classes::class_of(me);
        let rt_slack = slack_ticks(me);
        // The policy over the class the SC really holds, in every mode
        // with every tier non-zero: a kernel without the option (the
        // gate's) still judges the class rule on a live SC.
        let tiers = [1_000; azos_sched::sc::QOS_LEVELS];
        let rt_policy = rt_class.map(|c| timer_slack_us(c, sc.qos(), true, SlackMode::All, &tiers));
        azos_sched::rt::set_base_priority(me, 20);
        let fair_class = azos_sched::classes::class_of(me);
        let fair_slack = slack_ticks(me);
        let fair_policy = fair_class.map(|c| timer_slack_us(c, sc.qos(), true, SlackMode::All, &tiers));
        azos_sched::rt::set_base_priority(me, base);
        sc.set_qos(qos);
        sc.set_timer_slack_row(row);
        if azos_limits::SCHED_CLASS_RT && rt_class != Some(azos_sched::sc::Class::Rt) {
            return Err("priority 1 did not put the runner in the RT class");
        }
        if fair_class != Some(azos_sched::sc::Class::Fair) {
            return Err("priority 20 did not put the runner in the fair class");
        }
        if rt_class == Some(azos_sched::sc::Class::Rt) && (rt_slack != 0 || rt_policy != Some(0)) {
            return Err("a real-time task armed a timer with a slack window");
        }
        if fair_policy != Some(1_000) {
            return Err("a fair task's slack is not its tier's");
        }
        // The control: the same task, fair, background, its row's flag set.
        let want = azos_limits::QOS_TIMER_TOLERANCE && azos_limits::QOS_SLACK_BACKGROUND_US > 0;
        if want != (fair_slack != 0) {
            return Err("a fair background task's window does not follow the configuration");
        }
        Ok(())
    }
}

// QoS timer tolerance, the integrated arm path (`arm` -> `coalesce_target`
// -> the slot's slack -> `fire_of`/`live_on` -> `peek_live` -> the instant
// `block_current` programs), on a heap of its own and two forged sleepers
// (`timer_sleepers::ktest_coalescing`), in every build: a kernel with the
// option off keeps the slack storage under `ktest`. The two halves the
// other tests cover (the class rule, `slack_ticks`) are not repeated.
// Cargo-feature canaries `qos-fire-canary` (the slack is forgotten) and
// `qos-armed-at-canary` (the bare deadline is reported): `not ok`.
azos_ktest::ktest_late! {
    fn qos_timer_coalescing_path() {
        azos_sched::scheduler::timer_sleepers::ktest_coalescing()
    }
}

// Late: the scheduler runs, so the runner is a task created through
// `try_task_create_init` (its SC written there) and this CPU's idle task
// is queued.
azos_ktest::ktest_late! {
    fn sched_class_live() {
        let Some(cur) = azos_sched::classes::current() else {
            return Err("the late runner is not a task");
        };
        let base = azos_sched::scheduler::current_task_base_priority();
        if azos_sched::classes::class_of(cur) != Some(azos_sched::classes::class_for(cur, base)) {
            return Err("the running task's SC is not in its priority's class");
        }
        if !azos_sched::classes::runnable_here() {
            return Err("no task is queued on this CPU (its idle task is)");
        }
        Ok(())
    }
}

// N10, Kconfig FUTEX_PI: the PI word protocol in the kernel's own
// environment (the real slot -> TID map), on a word the test owns. The
// contended half (graph waiters, a LOCK_PI chain through a kernel Mutex,
// the robust handover to a sleeper) needs N7, N8 and N9's table.
azos_ktest::ktest_late! {
    fn futex_pi_word_protocol() {
        use azos_sync::pi_futex::*;
        if !ENABLED {
            return Ok(());
        }
        struct Word(u32, u32);
        impl PiBucket for Word {
            fn pi_slot(&mut self) -> &mut u32 { &mut self.1 }
            fn read_word(&self) -> Result<u32, UserFault> { Ok(self.0) }
            fn cmpxchg_word(&mut self, e: u32, n: u32) -> Result<u32, UserFault> {
                let seen = self.0;
                if seen == e { self.0 = n; }
                Ok(seen)
            }
            fn owner_task(&self, name: PiName) -> Option<u32> {
                azos_sched::scheduler::live_idx_for_tid(name.raw()).map(|i| i as u32)
            }
            fn name_of(&self, t: u32) -> Option<PiName> {
                azos_sched::scheduler::tid_for_idx(t as usize).and_then(PiName::new)
            }
        }
        let tid = azos_sched::scheduler::current_task_tid();
        let Some(me) = azos_sched::scheduler::idx_for_tid(tid).map(|i| i as u32) else {
            return Err("the late runner has no scheduler slot");
        };
        let Some(ops) = ops() else { return Err("FUTEX_PI is y but nothing is registered") };
        let mut w = Word(0, 0);
        if !matches!(ops.lock_pi_prepare(&mut w, me, false), LockPiStep::Acquired) || w.0 != tid {
            return Err("LOCK_PI on a free word did not write the caller's TID");
        }
        if !matches!(ops.lock_pi_prepare(&mut w, me, true), LockPiStep::Err(e) if e == -DEADLOCK) {
            return Err("a second LOCK_PI by the owner was not Deadlock");
        }
        if ops.unlock_pi(&mut w, me) != Ok(None) || w.0 != 0 {
            return Err("UNLOCK_PI with no waiter did not free the word");
        }
        w.0 = tid | FUTEX_WAITERS;
        if ops.owner_died(&mut w, me) != Ok(None) || w.0 != FUTEX_OWNER_DIED | FUTEX_WAITERS {
            return Err("the robust exit did not leave FUTEX_OWNER_DIED");
        }
        if w.1 != 0 {
            return Err("an uncontended word took a pi_state");
        }
        Ok(())
    }
}
