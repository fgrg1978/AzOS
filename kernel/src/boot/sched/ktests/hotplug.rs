// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// A real CPU stop and start (`smp::cpu_offline`, `cpu_online`) with a grace period
// and with wakes in the windows a race would need, reached through
// `smp::ktest_hook` on the stopping CPU. Late; a kernel without CPU_HOTPLUG has no
// saved-context path, so these skip and the `ktest hotplug` rows run them on a
// kernel with it. Canaries `rcu-stop-holds-gp`,
// `rcu-back-unseen`, `hotplug-wake-list-skip`, `hotplug-stale-wake-stays`,
// `hotplug-timers-stay`, `stop-peer-blind`: `not ok`, each in its test.

use azos_sched::smp::ktest_hook::{self, Stage};
use azos_sched::WaitReason;
use azos_sync::qsbr::Gp;
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// More urgent than the runner and the daemons on CPU 0, so the change runs
/// from a CPU it may not take away, whichever the runner is on.
const DRIVER_PRIO: u32 = 3;
const PARKED_PRIO: u32 = 16;
/// A wait no sweep or timer ends: only the wake under test does.
const PARK: WaitReason = WaitReason::Port(0xFFFF_FF0E);

static GP: SpinLock<Option<Gp>> = SpinLock::new(None);
static BACK_WAITED_FOR: AtomicBool = AtomicBool::new(false);
static PARKED: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];
static RAN: [AtomicBool; 3] = [const { AtomicBool::new(false) }; 3];
static DONE: AtomicBool = AtomicBool::new(false);
static VERDICT: SpinLock<Result<(), &'static str>> = SpinLock::new(Ok(()));
static BODY: SpinLock<Option<fn(usize) -> Result<(), &'static str>>> = SpinLock::new(None);

/// Wait on the running clock, not the KTEST_LATE timeout: a canary's wait ends
/// here, and a stop in a healthy kernel takes well under this.
fn settle(mut done: impl FnMut() -> bool) -> bool {
    let end = azos_time::now() + azos_time::TIMER_FREQ * 3;
    while !done() {
        let now = azos_time::now();
        if now >= end {
            return false;
        }
        // Asleep: the driver outranks what it waits for on its own CPU.
        azos_sched::task_block(WaitReason::Timer(now + azos_time::TIMER_FREQ / 500));
    }
    true
}

fn parked_task(n: usize) {
    PARKED[n].store(azos_sched::current_task_tid(), Ordering::Release);
    azos_sched::task_block(PARK);
    RAN[n].store(true, Ordering::Release);
}

/// Start the parked task `n`, and wait until it really sleeps.
fn park(n: usize) -> Result<u32, &'static str> {
    PARKED[n].store(0, Ordering::Release);
    RAN[n].store(false, Ordering::Release);
    azos_sched::task_create_affinity("hotplug-park", parked_task, n, PARKED_PRIO, -1);
    let ok = settle(|| {
        let t = PARKED[n].load(Ordering::Acquire);
        t != 0 && azos_sched::scheduler::ktest_parked(t)
    });
    if ok { Ok(PARKED[n].load(Ordering::Acquire)) } else { Err("the parked task never slept") }
}

/// A band task passing through the CPU, or the last change's thread still on
/// its way out, refuses the request for that moment: asked again.
fn offline(cpu: usize) -> Result<(), &'static str> {
    use azos_sched::smp::hart_set::HotplugReason as Why;
    let mut verdict = Err("the CPU never stopped being refused");
    settle(|| match azos_sched::smp::cpu_offline(cpu) {
        Err(w @ (Why::RealTime | Why::Busy)) => {
            verdict = Err(w.name());
            false
        }
        r => {
            verdict = r.map(|_| ()).map_err(|w| w.name());
            true
        }
    });
    verdict
}

fn driver(cpu: usize) {
    let body = (*BODY.lock()).take();
    let r = body.map_or(Err("no body"), |b| b(cpu));
    ktest_hook::set(None);
    // Whatever the body found, the CPU comes back for the tests after it.
    let back = match azos_sched::smp::cpu_online(cpu) {
        Err(w) if w != azos_sched::smp::hart_set::HotplugReason::NoChange => Err("the CPU did not come back"),
        _ => Ok(()),
    };
    *VERDICT.lock() = r.and(back);
    DONE.store(true, Ordering::Release);
}

fn run(body: fn(usize) -> Result<(), &'static str>) -> Result<(), &'static str> {
    let cpu = azos_percpu::nr_cpu_ids() - 1;
    if !azos_limits::CPU_HOTPLUG {
        return azos_ktest::skip!("needs CPU_HOTPLUG: the `ktest hotplug` rows");
    }
    if cpu == 0 {
        return azos_ktest::skip!("one CPU: none to stop");
    }
    DONE.store(false, Ordering::Release);
    *BODY.lock() = Some(body);
    // Not `cpu`: the lowest CPU online, the one a change never takes.
    let home = (0..cpu).find(|&c| azos_percpu::cpu_online(c)).unwrap_or(0);
    azos_sched::task_create_affinity("hotplug-drv", driver, cpu, DRIVER_PRIO, home as i8);
    crate::ktest::wait("the change never finished", || DONE.load(Ordering::Acquire))?;
    *VERDICT.lock()
}

fn snapshot_in_the_window(stage: Stage, _cpu: usize) {
    if stage == Stage::Stopping {
        *GP.lock() = Some(Gp::start(rcu_ms(), 0));
    }
}

fn rcu_ms() -> u64 {
    azos_time::now() / (azos_time::TIMER_FREQ / 1000)
}

azos_ktest::ktest_late! {
    fn hotplug_stop_ends_a_grace_period() {
        run(|cpu| {
            *GP.lock() = None;
            ktest_hook::set(Some(snapshot_in_the_window));
            offline(cpu)?;
            let mut gp = GP.lock().take().ok_or("the window never ran")?;
            if !gp.waits_for(cpu) {
                return Err("the snapshot did not wait for the stopping CPU");
            }
            if !settle(|| gp.poll_within(rcu_ms(), u64::MAX)) {
                return Err("the grace period still waits for a stopped CPU");
            }
            Ok(())
        })
    }
}

const NOT_YET: u32 = 0;
const WINDOW_OPEN: u32 = 1;
const SENDING: u32 = 2;
const ANSWERED: u32 = 3;
static SHOOT: AtomicU32 = AtomicU32::new(NOT_YET);

/// On a third CPU: a request every online CPU must answer, sent while the stopping one has its interrupts off.
fn shooter(_: usize) {
    if settle(|| SHOOT.load(Ordering::Acquire) == WINDOW_OPEN) {
        SHOOT.store(SENDING, Ordering::Release);
        azos_mm::shoot::code();
        SHOOT.store(ANSWERED, Ordering::Release);
    }
}

/// Hold the window open until the request is posted: it cannot end here, and the CPU stops with it pending.
fn shoot_in_the_window(stage: Stage, _cpu: usize) {
    if stage == Stage::Stopping {
        let ms = azos_time::TIMER_FREQ / 1000;
        SHOOT.store(WINDOW_OPEN, Ordering::Release);
        let end = azos_time::now() + 100 * ms;
        while SHOOT.load(Ordering::Acquire) == WINDOW_OPEN && azos_time::now() < end {
            core::hint::spin_loop();
        }
        let posted = azos_time::now() + 20 * ms;
        while azos_time::now() < posted {
            core::hint::spin_loop();
        }
    }
}

azos_ktest::ktest_late! {
    fn hotplug_stop_ends_shootdown() {
        run(|cpu| {
            // percpu-hint: the driver is pinned
            let home = azos_sched::smp::current_cpu_id();
            let Some(third) = (0..cpu).find(|&c| c != home && azos_percpu::cpu_online(c)) else {
                return azos_ktest::skip!("needs 3 CPUs: the driver's, the shooter's, the one that stops");
            };
            SHOOT.store(NOT_YET, Ordering::Release);
            azos_sched::task_create_affinity("hotplug-shoot", shooter, 0, PARKED_PRIO, third as i8);
            ktest_hook::set(Some(shoot_in_the_window));
            offline(cpu)?;
            if settle(|| SHOOT.load(Ordering::Acquire) == ANSWERED) {
                return Ok(());
            }
            Err(match SHOOT.load(Ordering::Acquire) {
                SENDING => "a shootdown still waits for a stopped CPU",
                _ => "the shooter never saw the window",
            })
        })
    }
}

fn snapshot_on_the_way_back(stage: Stage, _cpu: usize) {
    if stage == Stage::Back {
        let gp = Gp::start(rcu_ms(), 0);
        BACK_WAITED_FOR.store(gp.waits_for(azos_sched::smp::current_cpu_id()), Ordering::Release);
    }
}

azos_ktest::ktest_late! {
    fn hotplug_cpu_coming_back_is_waited_for() {
        run(|cpu| {
            BACK_WAITED_FOR.store(false, Ordering::Release);
            ktest_hook::set(Some(snapshot_on_the_way_back));
            offline(cpu)?;
            azos_sched::smp::cpu_online(cpu).map_err(|w| w.name())?;
            if BACK_WAITED_FOR.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err("a CPU running again before its requester was skipped by a grace period")
            }
        })
    }
}

fn wake_in_the_window(stage: Stage, cpu: usize) {
    if stage == Stage::Stopping {
        azos_sched::scheduler::ktest_wake_placed_on(PARKED[0].load(Ordering::Acquire), cpu, true);
    }
}

azos_ktest::ktest_late! {
    fn hotplug_deferred_wake_in_the_stop_window_runs() {
        run(|cpu| {
            park(0)?;
            ktest_hook::set(Some(wake_in_the_window));
            offline(cpu)?;
            if settle(|| RAN[0].load(Ordering::Acquire)) {
                return Ok(());
            }
            azos_sched::scheduler::ktest_rescue_stopped(cpu);
            settle(|| RAN[0].load(Ordering::Acquire));
            Err("a deferred wake left on the stopping CPU never ran")
        })
    }
}

azos_ktest::ktest_late! {
    fn hotplug_irq_line_moves_off_the_stopped_cpu() {
        run(|cpu| {
            use azos_ipc::irq_bind::{self, Route};
            const LINE: u32 = irq_bind::SPARE_LINE;
            let tid = azos_sched::current_task_tid();
            let Some(port) = azos_ipc::port::port_create_ref(tid as usize) else { return Err("no port") };
            irq_bind::set_test_line(Some(LINE));
            let verdict = (|| {
                irq_bind::irq_bind_port_plain(LINE, tid, port, 1, Route::Cpu(cpu as u32))
                    .map_err(|_| "the bind was refused")?;
                offline(cpu)?;
                let now = irq_bind::irq_binding_cpu(LINE);
                if now.is_none_or(|c| c as usize == cpu) {
                    return Err("the line stayed on the stopped CPU");
                }
                irq_bind::irq_dispatch(LINE);
                let ev = azos_ipc::port::port_poll_ref(port).map_err(|_| "the next interrupt was not delivered")?;
                if Some(ev.cpu as u32) != now {
                    return Err("the delivery named the stopped CPU");
                }
                // The CPU is back: the move to it again, as the topology's `irq_return` asks.
                azos_sched::smp::cpu_online(cpu).map_err(|w| w.name())?;
                irq_bind::irq_move_cpu(&azos_irq::CHIP, cpu as u32, 0, true);
                if irq_bind::irq_binding_cpu(LINE) != now {
                    return Err("the line moved while its interrupt was being served");
                }
                // The acknowledgement ends the service, and the move waited for it.
                let _ = irq_bind::irq_ack_unmask(&azos_irq::CHIP, LINE, tid);
                if irq_bind::irq_binding_cpu(LINE) != Some(cpu as u32) {
                    return Err("the line did not return to its CPU");
                }
                Ok(())
            })();
            irq_bind::irq_unbind_all(&azos_irq::CHIP, tid);
            irq_bind::set_test_line(None);
            let _ = azos_ipc::port::port_destroy_ref(port);
            verdict
        })
    }
}

/// Where the test's queue vector was last pointed, plus one; 0 for nowhere.
static POINTED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn point_vector(_arg: u32, cpu: Option<u32>) -> bool {
    POINTED.store(cpu.map_or(0, |c| c + 1), core::sync::atomic::Ordering::Release);
    true
}

// A queue's vector (`azos_irq::managed`) leaves the CPU that stops for another one of its device and is home when the CPU is back.
azos_ktest::ktest_late! {
    fn hotplug_queue_vector_follows_its_cpu() {
        run(|cpu| {
            use azos_irq::managed::{manage, unmanage, Vector};
            use core::sync::atomic::Ordering::Acquire;
            const DEVICE: u32 = u32::MAX;
            for home in [0, cpu as u32] {
                let vector = Vector { desc: u32::MAX, device: DEVICE, home, arg: 0, point: point_vector };
                if !manage(vector, home) {
                    unmanage(DEVICE);
                    return Err("the managed table is full");
                }
            }
            let verdict = (|| {
                offline(cpu)?;
                if POINTED.load(Acquire) != 1 {
                    return Err("the vector stayed on the stopped CPU");
                }
                azos_sched::smp::cpu_online(cpu).map_err(|w| w.name())?;
                if POINTED.load(Acquire) != cpu as u32 + 1 {
                    return Err("the vector did not come home");
                }
                Ok(())
            })();
            unmanage(DEVICE);
            verdict
        })
    }
}

fn refuse_vector(_arg: u32, _cpu: Option<u32>) -> bool {
    false
}

// A CPU whose device will not move its vector is refused with the reason, and is online after it.
azos_ktest::ktest_late! {
    fn hotplug_stuck_interrupt_keeps_cpu() {
        run(|cpu| {
            use azos_irq::managed::{manage, unmanage, Vector};
            const DEVICE: u32 = u32::MAX - 1;
            let vector = Vector { desc: u32::MAX, device: DEVICE, home: cpu as u32, arg: 0, point: refuse_vector };
            if !manage(vector, cpu as u32) {
                return Err("the managed table is full");
            }
            let refused = offline(cpu);
            unmanage(DEVICE);
            if refused != Err(azos_sched::smp::hart_set::HotplugReason::InterruptStays.name()) {
                return Err("the CPU stopped with a vector on it, or the refusal has another reason");
            }
            if !azos_percpu::cpu_online(cpu) || azos_sched::smp::NUM_ONLINE_CPUS.load(Ordering::Acquire) != cpu + 1 {
                return Err("the CPU that stayed is not online");
            }
            offline(cpu)
        })
    }
}

azos_ktest::ktest_late! {
    fn hotplug_wake_placed_on_the_stopped_cpu_runs() {
        run(|cpu| {
            let (direct, listed, pinned) = (park(0)?, park(1)?, park(2)?);
            offline(cpu)?;
            let cases: [(usize, &'static str); 3] = [
                (0, "a wake placed on the stopped CPU never ran"),
                (1, "a deferred wake pushed on the stopped CPU never ran"),
                (2, "a task pinned to the stopped CPU never ran its wake"),
            ];
            azos_sched::scheduler::ktest_wake_placed_on(direct, cpu, false);
            azos_sched::scheduler::ktest_wake_placed_on(listed, cpu, true);
            // Through the real placement: `wake_target_cpu` answers the pin.
            azos_sched::scheduler::ktest_set_pin(pinned, cpu as i8);
            azos_sched::scheduler::wake_task_by_tid(pinned, &|r| *r == PARK);
            let mut verdict = Ok(());
            for (n, why) in cases {
                if !settle(|| RAN[n].load(Ordering::Acquire)) && verdict.is_ok() {
                    verdict = Err(why);
                }
            }
            if verdict.is_err() {
                azos_sched::scheduler::ktest_rescue_stopped(cpu);
                settle(|| RAN.iter().all(|r| r.load(Ordering::Acquire)));
            }
            verdict
        })
    }
}

/// Longer than a stop takes, shorter than [`settle`] waits.
const TIMED_MS: u64 = 1_500;
static TIMED_TID: AtomicU32 = AtomicU32::new(0);
static TIMED_WOKE: AtomicBool = AtomicBool::new(false);

fn timed_sleeper(_: usize) {
    let due = azos_time::now() + azos_time::TIMER_FREQ / 1000 * TIMED_MS;
    TIMED_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    azos_sched::task_block(WaitReason::Timer(due));
    TIMED_WOKE.store(true, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn hotplug_deadline_outlives_its_cpu() {
        run(|cpu| {
            TIMED_TID.store(0, Ordering::Release);
            TIMED_WOKE.store(false, Ordering::Release);
            azos_sched::task_create_affinity("hotplug-timed", timed_sleeper, 0, PARKED_PRIO, cpu as i8);
            let asleep = settle(|| {
                let t = TIMED_TID.load(Ordering::Acquire);
                t != 0 && azos_sched::scheduler::ktest_parked(t)
            });
            if !asleep {
                return Err("the sleeper never slept on the CPU that stops");
            }
            // Its deadline is on that CPU's heap already; a pin would refuse the stop.
            azos_sched::scheduler::ktest_set_pin(TIMED_TID.load(Ordering::Acquire), -1);
            offline(cpu)?;
            if TIMED_WOKE.load(Ordering::Acquire) {
                return Err("the stop took longer than the deadline: nothing was shown");
            }
            if !settle(|| TIMED_WOKE.load(Ordering::Acquire)) {
                return Err("a deadline set on the stopped CPU never came");
            }
            Ok(())
        })
    }
}

static TICKER_TID: AtomicU32 = AtomicU32::new(0);
static TICKER_END: AtomicBool = AtomicBool::new(false);

/// Wakes every 2 ms where it is pinned: an idle CPU may take no timer interrupt for a long time.
fn ticker(_: usize) {
    TICKER_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    while !TICKER_END.load(Ordering::Acquire) {
        azos_sched::task_block(WaitReason::Timer(azos_time::now() + azos_time::TIMER_FREQ / 500));
    }
}

/// Whether stop watcher `w` takes a tick within [`settle`]'s wait.
fn looks(w: usize) -> bool {
    let at = azos_actuation::watchdog::last_look(w);
    settle(|| azos_actuation::watchdog::last_look(w) != at)
}

/// CPUs `1..=top` back online, lowest first: only the first past the online prefix may come.
fn all_back(top: usize) -> bool {
    use azos_sched::smp::hart_set::HotplugReason as Why;
    (1..=top).all(|cpu| settle(|| matches!(azos_sched::smp::cpu_online(cpu), Ok(_) | Err(Why::NoChange))))
}

/// CPUs `top..=1` go offline, highest first, with CPU 0 watching after each.
fn down_to_one(top: usize) -> Result<(), &'static str> {
    use azos_sched::smp::hart_set::HotplugReason as Why;
    for cpu in (1..=top).rev() {
        match offline(cpu) {
            Err(w) if [Why::RealTime, Why::Pinned, Why::Isolated].iter().any(|r| r.name() == w) => {
                return azos_ktest::skip!("this image keeps CPU 1 online: the second stop watcher stays");
            }
            r => r?,
        }
        if !looks(0) {
            return Err("the first stop watcher stopped looking while another CPU went offline");
        }
    }
    let at = azos_actuation::watchdog::last_look(1);
    if !looks(0) || azos_actuation::watchdog::last_look(1) != at {
        return Err("CPU 1 is offline and still counted as a stop watcher");
    }
    Ok(())
}

/// CPU 0 watches the control loops through every stop, and CPU 1, the second watcher, watches again once it is back.
fn second_watcher(top: usize) -> Result<(), &'static str> {
    let ticker = || TICKER_TID.load(Ordering::Acquire);
    if !settle(|| ticker() != 0) {
        return Err("the ticker never ran on CPU 1");
    }
    if !looks(0) || !looks(1) {
        return Err("a stop watcher took no tick before any CPU stopped");
    }
    // A pin would refuse the stop.
    azos_sched::scheduler::ktest_set_pin(ticker(), -1);
    let down = down_to_one(top);
    if canary!("stop-peer-blind") {
        azos_actuation::watchdog::canary_peer_blind();
    }
    if !all_back(top) {
        return Err("a CPU did not come back");
    }
    azos_sched::scheduler::ktest_set_pin(ticker(), 1);
    if !looks(1) {
        return Err("the second stop watcher took no tick after its CPU came back");
    }
    down
}

azos_ktest::ktest_late! {
    fn hotplug_second_stop_watcher_comes_back() {
        run(|top| {
            TICKER_TID.store(0, Ordering::Release);
            TICKER_END.store(false, Ordering::Release);
            let Some(second) = crate::ktest::online_cpu(1) else { return Err("one CPU online") };
            azos_sched::task_create_affinity("hotplug-tick", ticker, 0, PARKED_PRIO, second);
            let r = second_watcher(top);
            TICKER_END.store(true, Ordering::Release);
            r
        })
    }
}
