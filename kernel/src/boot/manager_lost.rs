// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The component manager stays down: every ring-3 service is gone with it (Kconfig `MANAGER_LOST_*`).

use core::sync::atomic::{AtomicBool, Ordering};

use azos_actuation::estop;
use azos_actuation::fault_stop::{self, Fault, Outcome};

struct Kernel;

impl azos_actuation::manager_lost::Machine for Kernel {
    fn stop_actuators(&mut self) -> bool {
        // A machine that resets starts with its actuators off; one that stays up keeps the latch across a power cut.
        let outcome = fault_stop::stop(Fault {
            source: estop::ESTOP_ACTION_MANAGER_LOST, detail: 0, durable: !azos_limits::MANAGER_LOST_RESET,
        });
        if outcome == (Outcome::Landing { first: true }) {
            azos_records::kerr!("[SUP] the component manager stays down with the vehicle in the air: landing first");
        }
        !matches!(outcome, Outcome::Landing { .. })
    }

    fn count_failed_boot(&mut self) -> bool {
        #[cfg(feature = "boot-slots")]
        let counted = azos_ota::ota_fail_boot();
        #[cfg(not(feature = "boot-slots"))]
        let counted = false;
        if !counted {
            azos_records::kerr!("[SUP] no boot record counts the failure of this boot: the machine is not reset");
        }
        counted
    }

    fn enter_safe_mode(&mut self) {
        estop::safe_mode_enter();
        azos_records::kerr!("[SAFE-MODE] entered: the component manager stays down; actuators held, no ring-3 program \
                   starts, recovery console alive");
    }

    fn reset(&mut self) {
        azos_records::kerr!("[SUP] the component manager stays down: resetting, this boot counts as failed");
        // Never refused: `stop_actuators` latched.
        let _ = azos_syscall::handlers::reboot_orderly();
    }
}

/// From the launch task when the manager never started, and from the supervisor task once its give-up is on record.
pub(crate) fn manager_lost() {
    let done = azos_actuation::manager_lost::manager_lost(&mut Kernel, estop::safe_mode_active(), azos_limits::MANAGER_LOST_RESET);
    if !LANDING.swap(!done, Ordering::AcqRel) && !done {
        crate::drv_supervisor::poke();
    }
}

/// The manager was lost in the air. The supervisor asks again, and restarts drivers meanwhile: the flight needs its sensors.
static LANDING: AtomicBool = AtomicBool::new(false);
const ASK_AGAIN_MS: u64 = 100;

/// The supervisor task, each turn. When to ask again, `None` when nothing waits for a landing.
pub(crate) fn manager_lost_in_the_air() -> Option<u64> {
    if LANDING.load(Ordering::Acquire) {
        manager_lost();
    }
    LANDING.load(Ordering::Acquire).then(|| azos_time::now() + ASK_AGAIN_MS * azos_time::TIMER_FREQ / 1_000)
}
