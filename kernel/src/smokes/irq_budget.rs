// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Interrupt lines as scheduled objects (Kconfig KTEST).
//! Canary `canary=irq-storm` (the budget rule is off: a throttle leaves an idle line live, an ACK unmasks a spent budget): the device delivers while the handler is throttled, `not ok`.

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("the L5 ktests know riscv64, aarch64 and x86_64: a new ISA answers the MSI test here");

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use azos_ipc::irq_bind::{self, Route};

/// A line number no controller has.
const LINE: u32 = 0x7F0;
const HANDLER_PRIO: u32 = 10;
const DEVICE_PRIO: u32 = 2;
/// The handler's hard reservation: 1 ms of every 10.
const BUDGET_US: u64 = 1_000;
const PERIOD_US: u64 = 10_000;
/// Work after the ACK, longer than the budget plus one-shot lateness (QEMU on a macOS host: a millisecond and a half), so the budget expires in the work with the line unmasked and idle.
/// A shorter work blocks first and is throttled at the next wake, line already masked, which no canary can tell from the rule.
const WORK_US: u64 = 6_000;
/// How long the storm lasts at least: it goes on until a budget has run out.
const RUN_MS: u64 = 120;

static STOP: AtomicBool = AtomicBool::new(false);
static RESERVED: AtomicU32 = AtomicU32::new(0);
static READY: AtomicBool = AtomicBool::new(false);
static HANDLER_DONE: AtomicBool = AtomicBool::new(false);
static DEVICE_DONE: AtomicBool = AtomicBool::new(false);
static HANDLER_IDX: AtomicUsize = AtomicUsize::new(usize::MAX);
static HANDLER_TID: AtomicU32 = AtomicU32::new(0);
/// Device deliveries, deliveries that found the handler throttled, and deliveries the handler took.
static TOP_HALVES: AtomicU32 = AtomicU32::new(0);
static WHILE_THROTTLED: AtomicU32 = AtomicU32::new(0);
static HANDLED: AtomicU32 = AtomicU32::new(0);


fn us_to_ticks(us: u64) -> u64 {
    us * (azos_time::TIMER_FREQ / 1_000_000).max(1)
}

fn burn(us: u64) {
    let until = azos_time::now() + us_to_ticks(us);
    while azos_time::now() < until {
        core::hint::spin_loop();
    }
}

fn sleep_us(us: u64) {
    let until = azos_time::now() + us_to_ticks(us);
    azos_sched::task_block(azos_sched::WaitReason::Timer(until));
}

fn handler(cpu: usize) {
    // The test admits the reservation after it creates this task.
    while RESERVED.load(Ordering::Acquire) == 0 {
        // Asleep, not yielding: this task outranks the test that admits it.
        sleep_us(200);
    }
    let tid = azos_sched::current_task_tid();
    HANDLER_TID.store(tid, Ordering::Release);
    let Some(port) = azos_ipc::port::port_create_ref(tid as usize) else {
        HANDLER_DONE.store(true, Ordering::Release);
        return;
    };
    if irq_bind::irq_bind_port_budgeted(LINE, tid, port, 1, Route::Cpu(cpu as u32)).is_err() {
        HANDLER_DONE.store(true, Ordering::Release);
        return;
    }
    READY.store(true, Ordering::Release);
    while !STOP.load(Ordering::Acquire) {
        let waited = azos_ipc::port::port_wait_until_ref(
            port,
            tid,
            // Wake every few ms to look at STOP.
            azos_abi::time::ticks_to_ns(
                azos_time::now() + us_to_ticks(5_000),
                azos_time::TIMER_FREQ,
            ),
            || azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ),
            |until| {
                let reason = match until {
                    None => azos_sched::WaitReason::Port(port),
                    Some(ns) => azos_sched::WaitReason::Timer(azos_abi::time::ns_to_ticks_ceil(
                        ns,
                        azos_time::TIMER_FREQ,
                    )),
                };
                azos_sched::task_block(reason);
                false
            },
        );
        if let Ok(Some(_)) = waited {
            HANDLED.fetch_add(1, Ordering::Relaxed);
            let _ = irq_bind::irq_ack_unmask(&azos_irq::CHIP, LINE, tid);
            // After the ACK the line is live and idle. The budget expires in this work.
            burn(WORK_US);
        }
    }
    irq_bind::irq_unbind_all(&azos_irq::CHIP, tid);
    HANDLER_DONE.store(true, Ordering::Release);
}

fn device(_: usize) {
    while !STOP.load(Ordering::Acquire) {
        if !irq_bind::test_line_masked() {
            // The top half: mask-until-ACK, then queue.
            irq_bind::test_line_set_masked(true);
            let idx = HANDLER_IDX.load(Ordering::Acquire);
            if azos_sched::rt::task_reservation(idx).is_some_and(|(_, throttled, _)| throttled) {
                WHILE_THROTTLED.fetch_add(1, Ordering::Relaxed);
            }
            azos_ipc::irq_dispatch(LINE);
            TOP_HALVES.fetch_add(1, Ordering::Relaxed);
        }
        sleep_us(100);
    }
    DEVICE_DONE.store(true, Ordering::Release);
}

fn reset() {
    for a in [&STOP, &READY, &HANDLER_DONE, &DEVICE_DONE] {
        a.store(false, Ordering::Release);
    }
    RESERVED.store(0, Ordering::Release);
    HANDLER_IDX.store(usize::MAX, Ordering::Release);
    HANDLER_TID.store(0, Ordering::Release);
    for a in [&TOP_HALVES, &WHILE_THROTTLED, &HANDLED] {
        a.store(0, Ordering::Release);
    }
}

/// Give [`LINE`] back to nobody and disarm the canary, whatever the verdict.
struct Restore;
impl Drop for Restore {
    fn drop(&mut self) {
        irq_bind::set_test_line(None);
        irq_bind::canary_storm(false);
    }
}

azos_ktest::ktest_late! {
    fn irq_storm_is_contained() {
        if azos_sched::smp::NUM_ONLINE_CPUS.load(Ordering::Acquire) == 0 {
            return Err("no CPU online");
        }
        reset();
        let _restore = Restore;
        // Test line: mask and unmask hit the flag the device reads. Every other line keeps the hooks the boot installed.
        irq_bind::set_test_line(Some(LINE));
        irq_bind::canary_storm(canary!("irq-storm"));
        // Same CPU. The device runs only while the deadline-class handler is not running.
        let cpu = azos_sched::smp::current_cpu_id();
        #[cfg(feature = "decisions")]
        let seq0 = azos_decision::total();
        let overruns0 = irq_bind::irq_overruns();

        let h = azos_sched::task_create_affinity("irq-handler", handler, cpu, HANDLER_PRIO, cpu as i8);
        HANDLER_IDX.store(h, Ordering::Release);
        let r = azos_sched::rt::Reservation {
            runtime_us: BUDGET_US, period_us: PERIOD_US, deadline_us: 0,
            cpu_mask: 1 << cpu, band: true, level: HANDLER_PRIO,
        };
        if azos_sched::rt::reserve(h, r).is_err() {
            STOP.store(true, Ordering::Release);
            RESERVED.store(1, Ordering::Release);
            crate::ktest::wait("the handler never ended", || HANDLER_DONE.load(Ordering::Acquire))?;
            return Err("the handler's reservation was refused");
        }
        RESERVED.store(1, Ordering::Release);
        crate::ktest::wait("the handler never bound its line", || {
            READY.load(Ordering::Acquire) || HANDLER_DONE.load(Ordering::Acquire)
        })?;
        if !READY.load(Ordering::Acquire) {
            return Err("a handler on a hard reservation could not bind its line");
        }
        azos_sched::task_create_affinity("irq-device", device, 0, DEVICE_PRIO, cpu as i8);

        let t0 = azos_time::now();
        azos_syscall::sleep::sleep_ms(RUN_MS);
        crate::ktest::until(|| irq_bind::irq_overruns() != overruns0);
        STOP.store(true, Ordering::Release);
        crate::ktest::wait("the storm's tasks never ended", || {
            HANDLER_DONE.load(Ordering::Acquire) && DEVICE_DONE.load(Ordering::Acquire)
        })?;
        let ran_us = azos_time::now().wrapping_sub(t0) / us_to_ticks(1);

        let (top, late, handled) = (
            TOP_HALVES.load(Ordering::Relaxed),
            WHILE_THROTTLED.load(Ordering::Relaxed),
            HANDLED.load(Ordering::Relaxed),
        );
        let overruns = irq_bind::irq_overruns() - overruns0;
        azos_records::kprintln!(
            "# irq_storm_is_contained: {} deliveries, {} to a throttled handler, {} handled, {} overruns",
            top, late, handled, overruns
        );
        if handled == 0 {
            return Err("the handler took no delivery: the storm never ran");
        }
        if overruns == 0 {
            return Err("the handler's budget never ran out: nothing was contained");
        }
        if late != 0 {
            return Err("the device delivered to a handler whose budget was spent: its line was left live");
        }
        // Per period: the jobs the budget covers, plus the one it overruns. Two extra periods for the edges.
        let jobs_per_period = BUDGET_US / WORK_US + 1;
        if u64::from(handled) > (ran_us / PERIOD_US + 2) * jobs_per_period {
            return Err("the handler ran past its reservation");
        }
        #[cfg(feature = "decisions")]
        {
            let tid = HANDLER_TID.load(Ordering::Acquire);
            let mut hit = false;
            azos_decision::for_each(|rec| {
                hit |= rec.seq > seq0
                    && rec.rule == azos_decision::Rule::IrqBudget as u8
                    && rec.subject == tid
                    && rec.n[0] == LINE as u64;
            });
            if !hit {
                return Err("the overrun left no irq-budget decision record");
            }
        }
        Ok(())
    }
}

azos_ktest::ktest_late! {
    fn irq_msi_reaches_a_ring3_binding() {
        // This bind carries no reservation, which `IRQ_THREADED` requires.
        if azos_limits::IRQ_THREADED {
            return azos_ktest::skip!("IRQ_THREADED: a bind needs a reservation, which this test does not make");
        }
        let tid = azos_sched::current_task_tid();
        let Some(port) = azos_ipc::port::port_create_ref(tid as usize) else {
            return Err("no port to bind to");
        };
        let verdict = msi_scenario(tid, port);
        // Whatever the verdict: no binding and no port stays behind.
        irq_bind::irq_unbind_all(&azos_irq::CHIP, tid);
        let _ = azos_ipc::port::port_destroy_ref(port);
        verdict
    }
}

fn msi_scenario(tid: u32, port: u32) -> Result<(), &'static str> {
    use azos_ipc::irq_bind::MSI_LINE;
    const SLOT: u32 = MSI_LINE | 9;
    let cpu = azos_sched::smp::current_cpu_id() as u32;
    let bound = irq_bind::irq_bind_port(SLOT, tid, port, 0x4D53, Route::Cpu(cpu));

    #[cfg(target_arch = "aarch64")]
    {
        // No MSI for ring 3 here (the GICv3 ITS is not exposed). The slot is refused and nothing is bound.
        return match bound {
            Err(irq_bind::BindError::NoMsi) => Ok(()),
            Ok(_) => Err("a platform without MSI for ring 3 bound an MSI slot"),
            Err(_) => Err("an MSI slot was refused with the wrong error"),
        };
    }
    #[cfg(target_arch = "riscv64")]
    {
        // MSI for ring 3 only with AIA (an IMSIC identity). The PLIC refuses the slot.
        return match (&bound, azos_irq::irqchip::is_aia()) {
            (Err(irq_bind::BindError::NoMsi), false) | (Ok(_), true) => Ok(()),
            (Ok(_), false) => Err("a PLIC platform bound an MSI slot"),
            (Err(_), _) => Err("an MSI slot was refused where the platform has MSI, or with the wrong error"),
        };
    }
    #[cfg(target_arch = "x86_64")]
    {
        let b = bound.map_err(|_| "the MSI slot was not bound")?;
        let Some(msi) = b.msi else { return Err("an MSI bind answered no message") };
        if msi.data != msi.id || msi.address == 0 {
            return Err("the MSI message does not name the vector");
        }
        // A self IPI on the vector reaches the LAPIC as a message would.
        let self_ipi = |cpu: usize, vector: u8| azos_arch::irq::apic::send_ipi(cpu, vector);
        if !self_ipi(cpu as usize, msi.id as u8) {
            return Err("the self IPI was not sent");
        }
        crate::ktest::wait("the MSI never reached the port", || {
            azos_ipc::port::port_has_events(azos_caps::cap::objref::PORT.idx(port))
        })?;
        match azos_ipc::port::port_poll_ref(port) {
            Ok(e) if e.key == 0x4D53 && e.source_id == SLOT
                && e.source_type == azos_abi::syscall_nr::PORT_EVENT_IRQ => {}
            _ => return Err("the MSI event does not carry the slot and the key"),
        }
        // Unbound, the vector stays with its slot: a delivery counts as a stray, and the next bind takes it again.
        irq_bind::irq_unbind_all(&azos_irq::CHIP, tid);
        let strays = irq_bind::irq_msi_stray();
        if !self_ipi(cpu as usize, msi.id as u8) {
            return Err("the self IPI was not sent");
        }
        crate::ktest::wait("the delivery of a kept vector was not counted", || irq_bind::irq_msi_stray() != strays)?;
        let again = irq_bind::irq_bind_port(SLOT, tid, port, 1, Route::Cpu(cpu)).map(|b| b.msi.map(|m| m.id));
        if again != Ok(Some(msi.id)) {
            return Err("the slot's vector was not kept when the binding went");
        }
        Ok(())
    }
}
