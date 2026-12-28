// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Always-on tasks: one idle task per hart, and the shell.

use azos_arch::ArchEntry as _;
// Only `idle_task`'s `ipc-census` block names a crate-root item (`kprintln!`).
#[cfg(all(target_arch = "riscv64", feature = "ipc-census"))]
use crate::*;

/// The next armed timer is read only when the governor asks for it.
#[cfg(not(feature = "energy"))]
#[inline(always)]
fn idle_wait() {
    let choice = azos_energy::seams::IDLE_GOVERNOR
        .select_state(azos_sched::smp::current_cpu_id, azos_sched::nearest_timer_deadline);
    azos_sched::scheduler::idle_enter(choice.depth());
}

/// Governor chosen at boot. The measured sleep feeds the next choice.
#[cfg(feature = "energy")]
#[inline(always)]
fn idle_wait() {
    azos_sched::energy::idle_wait(azos_sched::smp::current_cpu_id(), azos_sched::scheduler::idle_enter);
}

/// After an IPI or a device interrupt. Hart 0 has no keepalive unless a watchdog is armed, so the page must not keep the previous timer interrupt.
#[inline(always)]
fn vdso_refresh_on_wake() {
    // `ArchEntry::vdso_clock`. riscv64 reads `rdtime` at the fixed `TIMER_FREQ`
    // and the watchdog tick. aarch64 reads `CNTVCT_EL0` at the live `CNTFRQ_EL0`.
    if let Some((ticks, ms)) = crate::ARCH_ENTRY.vdso_clock() {
        azos_mm::vdso::vdso_update(ticks, ms);
    }
}

/// Idle task, one per CPU, pinned. Runs when nothing else is ready on this CPU.
/// Same body on every ISA. The `ipc-census` wake-latency report is riscv64 only. CLINT counters have no aarch64 equivalent.
pub(crate) fn idle_task(_arg: usize) {
    loop {
        // QSBR (`RCU_QSBR`): an idle CPU is in an extended quiescent state, so a
        // tickless CPU does not hold a grace period open.
        // Gate canary `canary=rcu-idle-qs-skip` never reports that. The stall
        // detector has to catch it (`rcu_idle_cpu_is_quiescent`).
        if !canary!("rcu-idle-qs-skip") {
            azos_sync::qsbr::idle_enter();
        }
        idle_wait();
        azos_sync::qsbr::idle_exit();
        vdso_refresh_on_wake();
        // `wfi` returns for any pending interrupt, including the IPI a remote
        // hart sends after enqueueing a task here. Skip the reschedule and
        // this loop goes straight back to `wfi`. The new task then waits for
        // the next 100 Hz tick. A bare loop made an IPC round trip cost 13 ms,
        // about 8000 times the syscall floor, while the doorbell fired the whole time.
        azos_sched::task_yield();

        // A budget-limited release can leave console bytes with nobody left
        // to drain them. On a quiet system only idle runs, and hart 0's
        // 100 ms keepalive lands here. One relaxed load when nothing is waiting.
        azos_console::uart::console_idle_drain();

        // Reaper safety net: a full walk here, never in the tick, for a stamp
        // whose waker forgot the flag. One load when nothing was stamped since
        // the last walk. A wake it finds runs before the next `wfi`.
        if azos_sched::scheduler::reap_idle_sweep() {
            azos_sched::task_yield();
        }

        // Wake-latency report for vsbench (the 5-15 ms `ipc-rt` max).
        //
        // Printed here because a `bench-minimal` build has no census task
        // (that is the vsbench gate column). Idle always exists, and it is
        // about to `wfi`, so the UART time was not going to run anything else.
        // Print only when the counters change. Every pass would move the latency
        // being measured.
        #[cfg(all(target_arch = "riscv64", feature = "ipc-census"))]
        {
            use core::sync::atomic::{AtomicU32, Ordering};
            static LAST: AtomicU32 = AtomicU32::new(0);
            let (long, long_rang, max_d, measured) = azos_sched::wakelat_read();
            if long != LAST.swap(long, Ordering::Relaxed) {
                // CLINT is 10 MHz on QEMU, so ticks/10 == microseconds.
                let (wtid, wsite, whart, b1, b2, b4, b8) = azos_sched::wakelat_worst();
                kprintln!("[WAKELAT] worst tid={} armed_by={} on_hart={} dispatched_by_hart={} | 1-2ms={} 2-4ms={} 4-8ms={} >8ms={}",
                    wtid, wsite & 0x0F, wsite >> 4, whart, b1, b2, b4, b8);
                let (isent, ierr, irecv) = azos_sched::wakelat_ipi();
                kprintln!("[WAKELAT] ipi sent={} err={} recv={}", isent, ierr, irecv);
                kprintln!("[WAKELAT] canary={:#x} long={} of {} (bell_rung={} not_rung={}) max={} us",
                    azos_sched::wakelat_canary(),
                    long, measured, long_rang, long - long_rang,
                    max_d / 10);
            }
        }
    }
}

/// Kernel console on the UART. Runs once `console_mode` says no user shell
/// holds the console, and owns `uart::CONSOLE_RX` from then on.
pub(crate) fn recovery_task(_arg: usize) {
    crate::boot::seed_hold::wait();
    // An opened start has the console that its person was given, or none.
    if crate::boot::seed_hold::opened() {
        return;
    }
    crate::console_mode::wait_for_recovery();
    azos_recovery::recovery_run()
}

/// `bench-boot` on qemu robot images that keep info lines. One `[BENCH-RES]`
/// sweep, then WCET and jitter every `WCET_REPORT_INTERVAL_S` for the harness.
/// The sweep does not block (about 17 s of virtual time at `-icount shift=3`),
/// so it runs at `BOOT_BENCH_PRIORITY`, under every boot task, and outside any
/// control or safety task.
#[cfg(all(feature = "qemu", feature = "use-robot"))]
pub(crate) fn bench_boot_task(_arg: usize) {
    const WCET_REPORT_INTERVAL_S: u64 = 10;
    azos_robot_bench::run_all(azos_limits::BOOT_BENCH_ITERS as u64);
    loop {
        let dl = azos_time::now() + WCET_REPORT_INTERVAL_S * azos_time::freq();
        azos_sched::task_block(azos_sched::WaitReason::Timer(dl));
        azos_wcet::wcet_report();
        azos_sched::rt::report_stop_times();
        azos_wcet::jitter_report();
    }
}

/// Looks at every counted Domain's CPU pressure once a window and tells the Port it bound when the level changed (`SCHED_PSI`).
pub(crate) fn psi_task(_arg: usize) {
    use azos_caps_ipc_api::{BoundPortEvents, PortEvent};
    use azos_sched::domain;
    use azos_sched::psi::{Marks, Sample, Tracker};

    let marks = Marks {
        warn: azos_limits::SCHED_PSI_WARN_PERMILLE as u16,
        crit: azos_limits::SCHED_PSI_CRIT_PERMILLE as u16,
        hyst: azos_limits::SCHED_PSI_HYST_PERMILLE as u16,
    };
    let window = azos_limits::SCHED_PSI_POLL_MS as u64 * (azos_time::TIMER_FREQ / 1000).max(1);
    let cpus = azos_percpu::nr_cpu_ids().max(1);
    let mut parts = alloc::vec![Sample::default(); cpus];
    let mut seen = alloc::vec![Sample::default(); cpus * domain::DOMAINS_MAX];
    let mut tracks = alloc::vec![Tracker::new(); domain::DOMAINS_MAX];
    loop {
        azos_sched::task_block(azos_sched::WaitReason::Timer(azos_time::now() + window));
        let now = azos_time::now();
        for (slot, (track, seen)) in tracks.iter_mut().zip(seen.chunks_exact_mut(cpus)).enumerate() {
            let Some(key) = azos_sched::scheduler::cpu_pressure_parts(slot, now, &mut parts) else {
                track.forget();
                continue;
            };
            let Some((level, per_mille)) = track.look(key, now, &parts, seen, &marks) else { continue };
            let Some(bind) = domain::pressure_port(key) else { continue };
            let event = PortEvent {
                key: bind.key,
                source_type: azos_abi::syscall_nr::PORT_EVENT_PRESSURE_CPU,
                source_id: u64::from(level),
                code: per_mille,
                cpu: 0,
            };
            if !azos_ipc::port::BoundPort::queue_event_bound(bind.port, bind.epoch, event) {
                domain::clear_pressure_port(key, |now| *now == bind);
            }
        }
    }
}
