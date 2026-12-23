// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kani and `cargo test` share the e-stop latch properties over the real `estop.rs`.

extern crate beh_test_drivers as azos_time;
extern crate beh_test_drivers as azos_console;
extern crate beh_test_drivers as azos_arch;

#[expect(dead_code, reason = "the latch proof links the logger without the production sink")]
#[path = "../../../../crates/core/actuation/src/logger.rs"]
mod logger;
#[expect(dead_code, reason = "the latch proof needs actuator kinds without the full actuation API")]
#[path = "../../../../crates/core/actuation/src/kind.rs"]
mod kind;
#[expect(dead_code, reason = "the latch proof links the gate without the production effect callers")]
#[path = "../../../../crates/core/actuation/src/effect_gate.rs"]
mod effect_gate;
#[expect(dead_code, reason = "the latch proof uses the safe-state table without device dispatch")]
#[path = "../../../../crates/core/actuation/src/safe_state.rs"]
mod safe_state;
#[expect(dead_code, reason = "the latch proof exercises the latch without production ingress")]
#[path = "../../../../crates/core/actuation/src/estop.rs"]
mod estop;
#[expect(dead_code, reason = "the latch proof links providers without enumerating production devices")]
#[path = "../../../../crates/core/actuation/src/providers.rs"]
mod providers;
#[expect(dead_code, reason = "the latch proof reuses effect types without driving actuators")]
#[path = "../../../../crates/core/actuation/src/effect.rs"]
mod effect;
#[expect(dead_code, reason = "the latch proof reuses verdicts without the normal decision callers")]
#[path = "../../../../crates/core/actuation/src/verdict.rs"]
mod verdict;
#[expect(dead_code, reason = "the latch proof links liveness checks without the runtime watchdog")]
#[path = "../../../../crates/core/actuation/src/liveness.rs"]
mod liveness;
#[expect(dead_code, reason = "the latch proof links pin handling without hardware interrupts")]
#[path = "../../../../crates/core/actuation/src/estop_pin.rs"]
mod estop_pin;
#[expect(dead_code, reason = "the latch proof links line handling without hardware interrupts")]
#[path = "../../../../crates/core/actuation/src/estop_line.rs"]
mod estop_line;

/// `safe_state.rs` stops the machine through it. The proofs drive no device, and the real one needs the watchdog.
#[expect(dead_code, reason = "the latch proof never misses a deadline")]
mod fault_stop {
    pub struct Fault {
        pub source: u8,
        pub detail: u32,
        pub durable: bool,
    }

    pub struct Outcome;

    impl Outcome {
        pub fn is_new(&self) -> bool {
            false
        }
    }

    pub fn stop_lock_free(_f: Fault) -> Outcome {
        Outcome
    }
}

#[cfg(any(test, kani))]
mod model;
#[cfg(kani)]
mod proofs;
#[cfg(test)]
mod bounded;
