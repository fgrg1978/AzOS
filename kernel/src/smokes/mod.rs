// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Feature-gated boot smokes. A module's cfg is the union of its items, so an all-off module is not an empty file with an unused import.
//! Spawn sequences follow `kernel_main`'s order. Each entry point is re-exported for `kernel_main` and the trap handlers.

// Read by the feature-gated spawns below only: unused in a default image.
#[allow(unused_imports, reason = "features such as tlb-smoke and rtwd-window-smoke use the shared boot symbols")]
use crate::*;
#[cfg(feature = "boot-selftests")]
mod selftest;
#[cfg(feature = "boot-selftests")]
pub(crate) use selftest::*;
#[cfg(feature = "boot-selftests")]
pub(crate) mod net_conformance;
#[cfg(feature = "cpuid-probe")]
pub(crate) mod cpuid_probe;
#[cfg(feature = "trace-cost-probe")]
mod trace_cost;
#[cfg(feature = "trace-cost-probe")]
pub(crate) use trace_cost::*;
#[cfg(feature = "nicq-cost-probe")]
mod nicq_cost;
#[cfg(feature = "nicq-cost-probe")]
pub(crate) use nicq_cost::*;
#[cfg(all(target_arch = "aarch64", feature = "boot-selftests"))]
mod aarch64_sched;
#[cfg(all(target_arch = "aarch64", feature = "boot-selftests"))]
pub(crate) use aarch64_sched::*;
#[cfg(feature = "ipc-census")]
mod ipc_census;
#[cfg(feature = "ipc-census")]
pub(crate) use ipc_census::*;
#[cfg(any(feature = "fat-barrier-smoke", feature = "mmc-flush-smoke", feature = "disk-part-row", feature = "blk-discard-smoke"))]
mod storage;
#[cfg(any(feature = "fat-barrier-smoke", feature = "mmc-flush-smoke", feature = "disk-part-row", feature = "blk-discard-smoke"))]
pub(crate) use storage::*;
#[cfg(any(feature = "dhcp-smoke", feature = "net-smoke"))]
mod net;
#[cfg(any(feature = "dhcp-smoke", feature = "net-smoke"))]
pub(crate) use net::*;
#[cfg(any(feature = "orderly-reboot-smoke", feature = "safe-mode-smoke", feature = "power-off-durability-smoke",
          feature = "orderly-drain-smoke"))]
mod ota;
#[cfg(any(feature = "orderly-reboot-smoke", feature = "safe-mode-smoke", feature = "power-off-durability-smoke",
          feature = "orderly-drain-smoke"))]
pub(crate) use ota::*;

/// Without an upstream command, neither rangefinder reading may start motion.
#[cfg(all(feature = "qemu", feature = "use-robot"))]
pub(crate) fn behave_smoke_task(_arg: usize) {
    use azos_drv_sensor::rangefinder;
    use azos_syscall::sleep::sleep_ms;
    use azos_records::kprintln;

    // Give the autorun engine time to read its layer switches.
    sleep_ms(20_000);
    let still = |distance| {
        rangefinder::us_set_distance(0, distance);
        (0..40).all(|_| {
            sleep_ms(250);
            let c = azos_robot::motor_cmd_read();
            (c.speed_l, c.speed_r) == (0, 0)
        })
    };
    let still_at_300 = still(300);
    let still_at_100 = still(100);
    rangefinder::us_set_distance(0, 1500);
    if still_at_300 && still_at_100 {
        kprintln!("[BEHAVESMOKE] PASS: no motion without upstream command");
    } else {
        kprintln!("[BEHAVESMOKE] FAIL: stationary at 300 mm {}, at 100 mm {}", still_at_300, still_at_100);
    }
}

/// Publishes (0, 0) for 12 of every 20 ticks at 10 Hz. The other 8 (~0.8 s) pass the 500 ms watchdog.
#[cfg(feature = "rtwd-window-smoke")]
pub(crate) fn rtwd_flap_task(_arg: usize) {
    let mut tick: u32 = 0;
    loop {
        if tick % 20 < 12 {
            azos_robot::motor_cmd_publish(0, 0);
        }
        tick = tick.wrapping_add(1);
        let dl = azos_time::now() + azos_time::freq() / 10;
        azos_sched::task_block(azos_sched::WaitReason::Timer(dl));
    }
}
#[cfg(any(feature = "reflex-smoke", feature = "envelope-smoke", feature = "geofence-smoke",
          feature = "companion-lies-smoke", feature = "cap-deny-smoke", feature = "disk-part-row",
          feature = "rc-failsafe-smoke", feature = "loop-stall-smoke", feature = "fence-refuse-smoke",
          all(feature = "ktest", feature = "use-robot")))]
mod safety;
#[cfg(any(feature = "reflex-smoke", feature = "envelope-smoke",
          all(feature = "geofence-smoke", not(feature = "ktest")),
          feature = "companion-lies-smoke", feature = "cap-deny-smoke", feature = "disk-part-row",
          feature = "rc-failsafe-smoke", feature = "loop-stall-smoke", feature = "fence-refuse-smoke"))]
pub(crate) use safety::*;
// One property per boot.
#[cfg(any(feature = "rc-failsafe-smoke", feature = "loop-stall-smoke", feature = "rc-stick-smoke", feature = "fence-refuse-smoke"))]
mod rc_fence;
#[cfg(any(feature = "rc-failsafe-smoke", feature = "loop-stall-smoke", feature = "rc-stick-smoke", feature = "fence-refuse-smoke"))]
pub(crate) use rc_fence::*;

#[cfg(all(feature = "use-robot", any(feature = "rt-panic-canary", feature = "rc-failsafe-smoke", feature = "loop-stall-smoke", feature = "fence-refuse-smoke")))]
type WheelsSetup = Result<(), &'static str>;
/// The button of a drone board, released: without it nothing arms. Active low, and a simulated pin reads 0, so it is driven high before the kill-switch task is told of it.
#[cfg(all(feature = "use-robot", any(feature = "rt-panic-canary", feature = "rc-failsafe-smoke", feature = "loop-stall-smoke", feature = "fence-refuse-smoke")))]
pub(crate) fn wire_the_stop_pin() -> WheelsSetup {
    use azos_drv_gpio::gpio::{gpio_inject, gpio_set_direction, GpioDir};
    const PIN: u32 = 30;
    if azos_behavior::landing::is_drone() && azos_behavior::landing::arm_refusal(false) != Some(azos_behavior::landing::ArmRefusal::NoStopPin) {
        return Err("a drone with no stop pin read is not refused for it");
    }
    gpio_set_direction(PIN, GpioDir::Input);
    gpio_inject(PIN, true);
    azos_config::CFG_ESTOP_GPIO_PIN.store(PIN, core::sync::atomic::Ordering::Relaxed);
    let end = azos_time::now() + 3 * azos_time::TIMER_FREQ;
    while !azos_actuation::estop::stop_pin_is_read() || azos_actuation::estop::stop_reader_missing() {
        if azos_time::now() > end {
            return Err("the kill-switch task did not take the stop pin, or the signed stop has no reader");
        }
        azos_sched::task_block(azos_sched::WaitReason::Timer(azos_time::now() + azos_time::TIMER_FREQ / 100));
    }
    Ok(())
}
/// The robot cell drives its wheels on PWM 0 and 1, which a quad's mixer writes as ESC 0 and 1, and the ESC refuses a wheel's channel.
/// A drone board has those channels free: the wheels move to the last two, past the ESCs, the payload gripper (4) and the buzzer (5).
#[cfg(all(feature = "use-robot", any(feature = "rt-panic-canary", feature = "rc-failsafe-smoke", feature = "loop-stall-smoke", feature = "fence-refuse-smoke")))]
pub(crate) fn wheels_off_the_esc_channels() -> WheelsSetup {
    use azos_drv_actuator::pwm::PWM_MAX_CHANNELS;
    /// `(pwm channel, dir_a, dir_b)` by wheel id. The direction pins are `robot_init`'s.
    const WHEELS: [(u32, u32, u32); 2] = [
        (PWM_MAX_CHANNELS as u32 - 2, 0, 1),
        (PWM_MAX_CHANNELS as u32 - 1, 2, 3),
    ];
    let escs = azos_robot_drivers::esc::esc_count() as u32;
    for (id, &(ch, dir_a, dir_b)) in WHEELS.iter().enumerate() {
        if ch < escs {
            return Err("no PWM channel past the ESCs is free for a wheel");
        }
        if azos_drv_actuator::pwm_claim::claimed(ch) {
            return Err("a spare PWM channel for a wheel is claimed");
        }
        if azos_robot::motor::motor_init(id as u32, ch, dir_a, dir_b) != 0 {
            return Err("motor_init refused to move a wheel");
        }
    }
    if (0..escs).any(azos_robot::motor::pwm_channel_is_wheel) {
        return Err("an ESC channel is still a wheel's");
    }
    Ok(())
}
#[cfg(feature = "estop-gpio-smoke")]
mod drivers;
#[cfg(feature = "estop-gpio-smoke")]
pub(crate) use drivers::*;
#[cfg(feature = "console-splice-smoke")]
mod console_splice;
#[cfg(feature = "console-splice-smoke")]
pub(crate) use console_splice::*;

#[cfg(any(feature = "sched-hooks-smoke", feature = "ktest"))]
pub(crate) mod sched_hooks_smoke;
#[cfg(feature = "ring3-drv-smoke")]
pub(crate) mod ring3_drv_smoke;
#[cfg(feature = "qemu")]
#[cfg(any(feature = "tlb-smoke", feature = "ktest"))]
pub(crate) mod tlb_probe;
#[cfg(all(feature = "qemu", feature = "ktest"))]
pub(crate) mod asid_rollover;
// Hart id, then the table, both read under a mask.
#[cfg(feature = "ktest")]
pub(crate) mod percpu_hazard;
#[cfg(all(feature = "qemu", feature = "ktest"))]
pub(crate) mod tlb_space_mask;
#[cfg(all(feature = "qemu", feature = "ktest"))]
pub(crate) mod asid_one_per_space;
// The kernel half every user root shares (Kconfig RV_KERNEL_GLOBAL).
#[cfg(all(feature = "qemu", feature = "ktest"))]
pub(crate) mod kernel_half_shared;
// RAM file systems through the VFS: directories at `/` and `/tmp`, and the bounds.
#[cfg(feature = "ktest")]
pub(crate) mod ram_fs;
#[cfg(feature = "ktest")]
pub(crate) mod mmio_window;
// A user device window used as a copy buffer is Fault.
#[cfg(feature = "ktest")]
pub(crate) mod uaccess_mmio;
// arch-only: x86_64 has no user images yet; riscv64 and aarch64 reach ring 3 through theirs.
#[cfg(all(feature = "ktest", target_arch = "x86_64"))]
pub(crate) mod x86_64_ring3;
#[cfg(feature = "irq-order-probe")]
pub(crate) mod irq_order_probe;
// Grace periods, the idle hook, and the lock-free capability reads (Kconfig RCU_QSBR).
#[cfg(feature = "ktest")]
pub(crate) mod rcu;
#[cfg(feature = "ktest")]
pub(crate) mod hung;
// A full per-CPU flight-recorder queue refuses. The reserve holds.
#[cfg(feature = "ktest")]
mod durable_queue;
// PeerDied and Revoked completion, many callers on one endpoint, and the grace period before a slot is reused.
#[cfg(feature = "ktest")]
pub(crate) mod ipc_endpoint;
// A nested call is held to the ceiling of the call it works on, three hops down.
#[cfg(feature = "ktest")]
pub(crate) mod ipc_chain;
#[cfg(feature = "ktest")]
pub(crate) mod cap_generation;
// An exec's launch check, admitted and refused, each with a record.
#[cfg(feature = "ktest")]
pub(crate) mod exec_grant;
#[cfg(feature = "ktest")]
mod start_seed;
// What an image's zeroed pages cost: at launch, at a touch, at a refusal and at the end.
#[cfg(feature = "ktest")]
mod zero_run;
// A program's stack: left to its touches, or taken whole for a locked or real-time program.
#[cfg(feature = "ktest")]
mod stack_demand;
#[cfg(feature = "canary-runtime")]
mod image_rest;
#[cfg(feature = "canary-runtime")]
mod rest_round;
#[cfg(feature = "ktest")]
pub(crate) mod copyout_kernel_ctx;
// The kernel's call to an endpoint a task serves, and its refusal under a spinlock.
#[cfg(feature = "ktest")]
pub(crate) mod kcall;
// A system suspend asks the ring-3 drivers first.
#[cfg(any(feature = "ktest", all(feature = "canary-runtime", feature = "system-suspend")))]
pub(crate) mod suspend_notice;
// An endpoint changes server under load and no call is lost.
#[cfg(feature = "ktest")]
pub(crate) mod ipc_handover;
#[cfg(feature = "ktest")]
pub(crate) mod ipc_reply_caps;
// A descriptor-form call that carries a deadline waits on the timer.
#[cfg(feature = "ktest")]
pub(crate) mod ipc_user_deadline;
#[cfg(feature = "ktest")]
pub(crate) mod irqoff_bounds;
#[cfg(feature = "ktest")]
mod hand_offs;
#[cfg(feature = "ktest")]
pub(crate) mod ipc_fastpath;
// A descriptor-form call goes to a parked server as a register-form call does, and meets the same checks.
#[cfg(feature = "ktest")]
pub(crate) mod ipc_fastpath_desc;
// A wake of a task on another hart rings that hart.
#[cfg(feature = "ktest")]
pub(crate) mod wake_ipi;
// Requeue wakes one waiter, not the herd.
#[cfg(feature = "ktest")]
pub(crate) mod futex_requeue;
#[cfg(feature = "ktest-bench")]
pub(crate) mod kbench;
// An RT LOCK_PI waiter boosts the fair owner through the futex table. UNLOCK_PI restores it.
#[cfg(feature = "ktest")]
pub(crate) mod futex_pi;
// A process signal pending on a detached thread goes back to the process.
#[cfg(all(feature = "ktest", feature = "personality-linux"))]
pub(crate) mod sig_retarget;
// A virtual IMU loses no sample.
#[cfg(feature = "ktest")]
pub(crate) mod sensor_stream;
#[cfg(any(feature = "sensor-ts-smoke", all(feature = "ktest", feature = "use-robot")))]
pub(crate) mod sensor_ts;
#[cfg(feature = "pifast-smoke")]
pub(crate) mod pifast_smoke;
#[cfg(feature = "rt-panic-canary")]
pub(crate) mod rt_panic_smoke;
#[cfg(feature = "panic-splice-smoke")]
pub(crate) mod panic_splice_smoke;
#[cfg(feature = "drv-contain-smoke")]
pub(crate) mod drv_contain_smoke;
#[cfg(feature = "timer-heap-smoke")]
pub(crate) mod timer_heap_smoke;
#[cfg(any(feature = "preempt-account-smoke", feature = "ktest"))]
pub(crate) mod preempt_account_smoke;
#[cfg(all(feature = "ktest", feature = "use-robot"))]
pub(crate) mod commander_exit;
#[cfg(all(feature = "ktest", feature = "use-robot"))]
pub(crate) mod wheel_guard;
#[cfg(all(feature = "ktest", feature = "use-robot", feature = "effect-gate"))]
mod held_wheel;
// A drive ordered for an agent on a polled ring is refused by the real effect gate, and the stop behind it lands.
#[cfg(all(feature = "ktest", feature = "use-robot", feature = "effect-gate"))]
mod ring_call_label;
#[cfg(feature = "ktest")]
mod label_threads;
#[cfg(feature = "ktest")]
mod memobj_map_flight;
#[cfg(feature = "tail-smoke")]
pub(crate) mod tail_smoke;
#[cfg(feature = "energy-smoke")]
pub(crate) mod energy_smoke;
#[cfg(feature = "thermal-watch-smoke")]
pub(crate) mod thermal_smoke;
#[cfg(feature = "ktest")]
pub(crate) mod rt_console;
// An interrupt storm is contained by its handler's reservation. An MSI slot reaches a ring-3 binding.
#[cfg(feature = "ktest")]
pub(crate) mod irq_budget;
// A task-context kernel line waits for a held, full console and is never dropped.
#[cfg(feature = "ktest")]
pub(crate) mod console_wait;
#[cfg(feature = "ktest")]
mod ring_page;
// An io_ring fsync completes after the flush, posted by the flush path.
#[cfg(feature = "ktest")]
pub(crate) mod ioring_k1;

/// `kernel_main`'s scheduler and real-time smokes, in its order. Inlined, as every boot phase.
#[inline(always)]
#[cfg_attr(not(any(all(feature = "tlb-smoke", not(feature = "ktest")), feature = "lat-smoke")),
           expect(unused_variables, reason = "the scheduler smokes need the CPU count for cross-hart placement"))]
pub(crate) fn spawn_sched_smokes(num_cpus: usize) {
    // Runner on hart 1, toucher on hart 2. Hart 3 is net-poll's. Needs at least 3 harts.
    #[cfg(all(feature = "tlb-smoke", not(feature = "ktest")))]
    {
        if num_cpus >= 3 {
            azos_sched::task_create_affinity("tlb-probe", tlb_probe::runner, 2,
                                                 tlb_probe::PROBE_PRIO, 1);
            kprintln!("[SCHED] Created tlb-probe task (shootdown) [harts 1,2]");
        } else {
            kprintln!("[TLB-SMOKE] SKIP: needs -smp >= 3, have {}", num_cpus);
        }
    }

    #[cfg(feature = "lat-smoke")]
    lat_smoke::spawn(num_cpus);

    #[cfg(feature = "pifast-smoke")]
    smokes::pifast_smoke::spawn();
    #[cfg(feature = "sched-rt-smoke")]
    rt_smoke::spawn();
    #[cfg(feature = "sched-rt-util")]
    rt_util_smoke::spawn();
    #[cfg(feature = "rt-panic-canary")]
    smokes::rt_panic_smoke::spawn();
    #[cfg(feature = "panic-splice-smoke")]
    smokes::panic_splice_smoke::spawn();
    #[cfg(feature = "drv-contain-smoke")]
    smokes::drv_contain_smoke::spawn();
    #[cfg(feature = "timer-heap-smoke")]
    smokes::timer_heap_smoke::spawn();
    #[cfg(all(feature = "preempt-account-smoke", not(feature = "ktest")))]
    smokes::preempt_account_smoke::spawn();
    #[cfg(feature = "tail-smoke")]
    smokes::tail_smoke::spawn();
    #[cfg(feature = "energy-smoke")]
    smokes::energy_smoke::spawn();
    #[cfg(feature = "thermal-watch-smoke")]
    smokes::thermal_smoke::spawn();
}

fn power_off_once_armed_task(_: usize) {
    while azos_wdt::armed_timeout_ms() == 0 {
        azos_syscall::sleep::sleep_ms(100);
    }
    let _ = azos_syscall::handlers::power_off_orderly();
}

fn contained_run_task(_: usize) {
    azos_caps::cap::degraded_set(true);
    crate::kprintln!("[USB] contained, for the gate");
}

/// `kernel_main`'s ring-3 driver, safety and refusal smokes, in its order. Inlined, as every boot phase.
#[inline(always)]
pub(crate) fn spawn_system_smokes() {
    #[cfg(feature = "orderly-reboot-smoke")]
    azos_sched::task_create_affinity("orderly-smoke", orderly_reboot_smoke_task, 0,
                                         azos_sched::DEFAULT_PRIORITY, 1);
    #[cfg(feature = "safe-mode-smoke")]
    azos_sched::task_create_affinity("safe-mode-probe", safe_mode_probe_task, 0,
                                         azos_sched::DEFAULT_PRIORITY, 1);
    #[cfg(feature = "power-off-durability-smoke")]
    azos_sched::task_create_affinity("durable-smoke", power_off_durability_smoke_task, 0,
                                         azos_sched::DEFAULT_PRIORITY, 1);
    if canary!("power-off-once-armed") {
        azos_sched::task_create("wdt-off-smoke", power_off_once_armed_task, 0, azos_sched::DEFAULT_PRIORITY);
    }
    if canary!("usb-contained-run") {
        azos_sched::task_create("contained-run", contained_run_task, 0, azos_sched::DEFAULT_PRIORITY);
    }
    #[cfg(feature = "orderly-drain-smoke")]
    azos_sched::task_create("drain-smoke", orderly_drain_smoke_task, 0, azos_sched::DEFAULT_PRIORITY);

    // Hart 1, default priority: it only waits and reads.
    #[cfg(feature = "ring3-drv-smoke")]
    azos_sched::task_create_affinity(
        "drv-smoke", ring3_drv_smoke::task, 0, azos_sched::DEFAULT_PRIORITY, 1,
    );

    #[cfg(feature = "canary-runtime")]
    if canary!("image-rest-run") {
        azos_sched::task_create("image-rest", image_rest::task, 0, azos_sched::DEFAULT_PRIORITY);
    }

    #[cfg(all(feature = "canary-runtime", feature = "system-suspend"))]
    if canary!("suspend-notice-run") {
        azos_sched::task_create("notice-smoke", suspend_notice::round::task, 0, azos_sched::DEFAULT_PRIORITY);
    }

    #[cfg(feature = "supall-smoke")]
    drv_supervisor::start_supall_smoke();
    #[cfg(feature = "sup-smoke")]
    drv_supervisor::start_smoke();
    #[cfg(feature = "restart-smoke")]
    drv_supervisor::start_restart_smoke();
    #[cfg(all(feature = "canary-runtime", feature = "driver-swap", feature = "board-io"))]
    if canary!("swap-flip-kill") {
        drv_supervisor::start_swap_flip_smoke();
    }
    #[cfg(feature = "hung-smoke")]
    drv_supervisor::start_hung_smoke();

    #[cfg(feature = "estop-gpio-smoke")]
    {
        // Hart 1, not hart 3. That one is autorun's and net-poll's.
        // DEFAULT priority. A yield re-selects the highest ready task, and 13 sat above `sensor-ahrs` (14) and starved it. This only waits.
        azos_sched::task_create_affinity(
            "estop-gpio-smoke", estop_gpio_smoke_task, 0,
            azos_sched::DEFAULT_PRIORITY, 1,
        );
    }

    #[cfg(feature = "console-splice-smoke")]
    {
        // Harts 1 and 2 so `-smp 4` contends across harts. With `-smp 1` both land on hart 0, and contention is preemption plus the timer ISR.
        azos_sched::task_create_affinity(
            "splice-w", console_splice_writer_task, 0,
            azos_sched::DEFAULT_PRIORITY, 1,
        );
        azos_sched::task_create_affinity(
            "splice-k", console_splice_kprint_task, 0,
            azos_sched::DEFAULT_PRIORITY, 2,
        );
    }

    // Its canary `behave-switch` turns L1 off at the kernel's switch, the engine's input.
    #[cfg(all(feature = "qemu", feature = "use-robot"))]
    if canary!("behave-smoke") {
        if canary!("behave-switch") {
            azos_behavior::layer_set_enabled(1, false);
        }
        azos_sched::task_create("behave-smoke", behave_smoke_task, 0, azos_sched::DEFAULT_PRIORITY);
    }

    #[cfg(feature = "rtwd-window-smoke")]
    azos_sched::task_create("rtwd-flap", rtwd_flap_task, 0, azos_sched::DEFAULT_PRIORITY);

    #[cfg(feature = "reflex-smoke")]
    {
        // DEFAULT, not 13. A yield loop there sits above `sensor-ahrs` (14) and starves it.
        const REFLEX_SMOKE_PRIORITY: u32 = azos_sched::DEFAULT_PRIORITY;
        const REFLEX_SMOKE_HART: i8 = 1;   // not hart 3, that is autorun's
        azos_sched::task_create_affinity(
            "reflex-smoke", reflex_smoke_task, 0,
            REFLEX_SMOKE_PRIORITY, REFLEX_SMOKE_HART,
        );
    }

    #[cfg(feature = "envelope-smoke")]
    {
        azos_sched::task_create(
            "envelope-smoke", envelope_smoke_task, 0,
            azos_sched::DEFAULT_PRIORITY,
        );
    }

    #[cfg(all(feature = "geofence-smoke", not(feature = "ktest")))]
    {
        azos_sched::task_create(
            "geofence-smoke", geofence_smoke_task, 0,
            azos_sched::DEFAULT_PRIORITY,
        );
    }

    #[cfg(feature = "rc-failsafe-smoke")]
    azos_sched::task_create("rc-failsafe-smoke", rc_failsafe_smoke_task, 0,
                            azos_sched::DEFAULT_PRIORITY);
    #[cfg(feature = "loop-stall-smoke")]
    azos_sched::task_create("loop-stall-smoke", loop_stall_smoke_task, 0,
                            azos_sched::DEFAULT_PRIORITY);
    #[cfg(feature = "rc-stick-smoke")]
    azos_sched::task_create("rc-stick-smoke", rc_stick_smoke_task, 0,
                            azos_sched::DEFAULT_PRIORITY);
    #[cfg(feature = "fence-refuse-smoke")]
    azos_sched::task_create("fence-refuse-smoke", fence_refuse_smoke_task, 0,
                            azos_sched::DEFAULT_PRIORITY);

    #[cfg(all(feature = "sensor-ts-smoke", not(feature = "ktest")))]
    {
        azos_sched::task_create(
            "sensor-ts-smoke", smokes::sensor_ts::sensor_ts_smoke_task, 0,
            azos_sched::DEFAULT_PRIORITY,
        );
    }

    // SAFETY_UNKNOWN_PKT is the flight-recorder record of the peer's unknown-packet frame.
    // Default priority, not the real-time band: that band on the NIC hart starved `net-poll`, and this smoke needs the link.
    #[cfg(feature = "companion-lies-smoke")]
    {
        azos_sched::task_create(
            "companion-lies-smoke", companion_lies_smoke_task, 0,
            azos_sched::DEFAULT_PRIORITY,
        );
    }

    // Default priority. A real-time task on the NIC hart starves `net-poll`.
    #[cfg(feature = "cap-deny-smoke")]
    {
        azos_sched::task_create(
            "cap-deny-smoke", cap_deny_smoke_task, 0,
            azos_sched::DEFAULT_PRIORITY,
        );
    }

    // Default priority, same constraint: real-time on the NIC hart starves `net-poll`.
    #[cfg(feature = "disk-part-row")]
    {
        azos_sched::task_create(
            "disk-part-row", disk_part_row_task, 0,
            azos_sched::DEFAULT_PRIORITY,
        );
    }

    // Site 1 is `current_user_pt() == 0`, which reads `PER_CPU[current_cpu_id()].current_idx`.
    // Only `do_schedule` writes `current_idx`, and only for its own hart.
    // Before any secondary is woken and before hart 0 schedules, one hart is running and no task has been current.
    // The call allocates nothing and cannot reach the five later refusal sites.
    #[cfg(feature = "fork-refusal-probe")]
    {
        kprintln!("[FORK] refusal probe: calling fork from kernel context (must refuse)");
        let rc = azos_sched::process::sys_fork_impl(
            0, 0, &azos_sched::UserRegs::default());
        kprintln!("[FORK] refusal probe: rc={} (expected -1)", rc);
    }
}
