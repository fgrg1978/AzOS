// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Wheel 0 is the commander-exit ktest's, whose canary (`commander-exit-nostop-canary`) leaves it held.
//! Only wheel 1 is read: a canary turns only its own test red. A free wheel also had duty 0 with 40 % published, so the wheels cannot tell held from free.
//! **Canaries**, by hand, `not ok`: make `control_command` return its arguments; drop the `braked()` line of `rt_motor_task`; take `MOTORS` in `motor_set_reporting_at` with `lock`.

use azos_actuation::effect_gate::{Class, Effect, KIND_MOTOR};
use azos_actuation::safe_state;
use azos_robot::MotorDir;
use azos_sync::lockdep;

const HELD: u32 = 1;

azos_ktest::ktest_late! {
    fn rt_motor_coasts_a_held_wheel() {
        if !safe_state::can_drive(KIND_MOTOR) {
            return Err("no safe-state driver is registered for the motor kind");
        }
        if safe_state::held(KIND_MOTOR, HELD as u16) {
            azos_records::kprintln!("# held wheel: wheel 1 was already held by an earlier miss; only its held write is judged");
        } else if azos_safety_core::rt_motor::control_command(HELD, MotorDir::Forward, 40) != (MotorDir::Forward, 40) {
            return Err("the control loop's write for wheel 1 was changed before it was held");
        }
        let me = azos_sched::current_task_tid();
        let e = Effect { kind: KIND_MOTOR, class: Class::Reversible, subject: HELD as u16, tid: me, a0: 0, a1: 40 };
        if safe_state::arm(&e, 0, azos_syscall::motor_host::OP_COAST).is_none() {
            return Err("the safe-state watch table is full");
        }
        safe_state::sweep(azos_time::now().saturating_add(1));
        crate::ktest::wait("the overdue watch never held wheel 1", || safe_state::held(KIND_MOTOR, HELD as u16))?;

        if azos_safety_core::rt_motor::control_command(HELD, MotorDir::Forward, 40) != (MotorDir::Coast, 0) {
            return Err("the control loop's write for a held wheel is not a coast at duty 0");
        }

        // A row that names the brake: the wheel is held there, the machine is not stopped, and the loop brakes again after a coast.
        let stopped = azos_actuation::estop::estop_is_active();
        if safe_state::arm(&e, 0, azos_syscall::motor_host::OP_BRAKE).is_none() {
            return Err("the safe-state watch table is full");
        }
        safe_state::sweep(azos_time::now().saturating_add(1));
        crate::ktest::wait("the held wheel never took its brake", || azos_robot::motor_state(HELD) == Some((MotorDir::Brake, 0)))?;
        let _ = azos_robot::motor_set(HELD, MotorDir::Coast, 0);
        crate::ktest::wait("the control loop left a braked wheel to roll", || azos_robot::motor_state(HELD) == Some((MotorDir::Brake, 0)))?;
        if !stopped && azos_actuation::estop::estop_is_active() {
            return Err("a brake row stopped the machine at its first miss");
        }

        Ok(())
    }
}

azos_ktest::ktest_late! {
    // An interrupt that waits for the motor table is reported, and the runner fails this test, if any command since the boot held it with interrupts on.
    fn motor_table_masks_interrupts() {
        if !lockdep::ON || !lockdep::IRQ_INFERENCE {
            return Err("LOCKDEP or LOCKDEP_IRQ_INFERENCE is off in this ktest kernel");
        }
        let _ = azos_robot::motor_set(HELD, MotorDir::Coast, 0);
        if crate::ktest::ld_as_irq(|_| azos_robot::motor_state(HELD)).is_none() {
            return Err("wheel 1 is not wired");
        }
        Ok(())
    }
}
