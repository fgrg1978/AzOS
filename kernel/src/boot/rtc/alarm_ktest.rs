// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicU8, Ordering};

use azos_abi::syscall_nr::PORT_EVENT_IRQ;
use azos_caps::{cap::CapPerms, cap_store};
use azos_drv_bus::hwbus::{self, Handle};
use azos_drv_power::pm;
use azos_ipc::{irq_bind, port};
use azos_rtc::{Alarm, Rtc};
use azos_sched::scheduler::freezer;

use super::{Chip, HOST};

const ALARM_DELAY_S: u64 = 3;
const BACKSTOP_S: u64 = 10;
const MIN_SLEEP_MS: u64 = 500;
const PENDING: u8 = 0;
const FINISHED: u8 = 1;
const TIMED_OUT: u8 = 2;
static ROUND: AtomicU8 = AtomicU8::new(FINISHED);
static BACKSTOP: azos_sync::WaitQueue = azos_sync::WaitQueue::new();

fn backstop(_: usize) {
    let until = azos_time::now() + BACKSTOP_S * azos_time::TIMER_FREQ;
    while ROUND.load(Ordering::Acquire) == PENDING {
        let left = until.saturating_sub(azos_time::now());
        if left == 0 {
            if ROUND.compare_exchange(PENDING, TIMED_OUT, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                freezer::request_full();
            }
            return;
        }
        let ns = azos_abi::time::ticks_to_ns(left, azos_time::TIMER_FREQ);
        BACKSTOP.wait_if_up_to(ns, || ROUND.load(Ordering::Acquire) == PENDING);
    }
}

fn sleep_with_alarm(tid: u32, line: u32, port_ref: u32) -> Result<(), &'static str> {
    let cpu = azos_sched::smp::current_cpu_id() as u32;
    irq_bind::irq_bind_port_plain(line, tid, port_ref, 0, irq_bind::Route::Cpu(cpu))
        .map_err(|_| "could not bind the PL031 interrupt")?;

    let result = suspend(tid, line, port_ref);
    irq_bind::irq_unbind(&azos_irq::CHIP, line, tid);
    result
}

fn suspend(tid: u32, line: u32, port_ref: u32) -> Result<(), &'static str> {
    {
        let mut host = HOST.0.lock_irqsave();
        let Some(Chip::Pl031(chip)) = host.as_mut() else { return Err("PL031 is not the installed RTC") };
        let at = chip.read().map_err(|_| "could not read the PL031")? + ALARM_DELAY_S;
        chip.set_alarm(at).map_err(|_| "could not arm the PL031")?;
    }

    ROUND.store(PENDING, Ordering::Release);
    let worker = azos_sched::task_create_if_room("rtc-wake-limit", backstop, 0, azos_sched::task::DEFAULT_PRIORITY, -1);
    let (mono, awake) = (azos_time::now_ms(), azos_time::awake_now_ms());
    let resumed = worker.is_some() && pm::pm_suspend(tid, 0) == 0;
    let elapsed = azos_time::now_ms().saturating_sub(mono);
    let active = azos_time::awake_now_ms().saturating_sub(awake);
    let timed_out = ROUND.swap(FINISHED, Ordering::AcqRel) == TIMED_OUT;
    BACKSTOP.wake_all();
    let fired = {
        let mut host = HOST.0.lock_irqsave();
        let Some(Chip::Pl031(chip)) = host.as_mut() else { return Err("PL031 disappeared") };
        let fired = chip.alarm_irq();
        chip.clear_alarm().map_err(|_| "could not clear the PL031")?;
        fired == Ok(true)
    };
    if !resumed {
        return Err("suspend with a PL031 alarm was refused");
    }
    if timed_out {
        return Err("PL031 alarm did not wake the machine");
    }
    if !fired || !port::port_poll_ref(port_ref).is_ok_and(|event| {
        event.source_type == PORT_EVENT_IRQ && event.source_id == u64::from(line)
    }) {
        return Err("resumed without a PL031 interrupt");
    }
    if elapsed.saturating_sub(active) < MIN_SLEEP_MS {
        return Err("the awake clock shows no sustained sleep");
    }
    Ok(())
}

azos_ktest::ktest_late! {
    fn pl031_alarm_wakes_machine() {
        if !azos_limits::SUSPEND_TO_IDLE {
            return Err("the row requires suspend to idle");
        }
        let h = hwbus::resolve("dt:arm,pl031").ok_or("no PL031 on this board")?;
        let line = hwbus::with(|bus| bus.get(Handle(h)).map(|slot| slot.dev.irq))
            .filter(|&line| line != 0).ok_or("no PL031 interrupt in the device tree")?;
        let tid = azos_sync::waitqueue::caller_tid();
        let cap = irq_bind::irq_grant_cap(tid, line, CapPerms::READ, &azos_ipc::mmio_cap::mmio_line_free)
            .ok_or("no interrupt capability for the PL031")?;
        let result = match port::port_create_ref(tid as usize) {
            Some(port_ref) => {
                let result = sleep_with_alarm(tid, line, port_ref);
                let _ = port::port_destroy_ref(port_ref);
                result
            }
            None => Err("no port for the PL031"),
        };
        cap_store::revoke(tid, cap);
        result
    }
}
