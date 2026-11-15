// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Bounded proofs of the e-stop latch over the real
//! `crates/core/actuation/src/estop.rs`, pulled in with `#[path]`.
//!
//! The properties live once, in [`model`]; Kani (`cargo kani`, `proofs.rs`)
//! drives them with nondeterministic operations and `cargo test` (`bounded.rs`)
//! drives them over an enumerated state space, so the host suite checks the
//! same statements when Kani is not installed. `docs`: Documentation/design/proofs.md.

extern crate beh_test_drivers as azos_time;
extern crate beh_test_drivers as azos_console;

#[allow(dead_code)]
#[path = "../../../../crates/core/actuation/src/logger.rs"]
mod logger;
#[allow(dead_code)]
#[path = "../../../../crates/core/actuation/src/kind.rs"]
mod kind;
#[allow(dead_code)]
#[path = "../../../../crates/core/actuation/src/effect_gate.rs"]
mod effect_gate;
#[allow(dead_code)]
#[path = "../../../../crates/core/actuation/src/safe_state.rs"]
mod safe_state;
#[allow(dead_code)]
#[path = "../../../../crates/core/actuation/src/estop.rs"]
mod estop;
#[allow(dead_code)]
#[path = "../../../../crates/core/actuation/src/providers.rs"]
mod providers;
#[allow(dead_code)]
#[path = "../../../../crates/core/actuation/src/effect.rs"]
mod effect;
#[allow(dead_code)]
#[path = "../../../../crates/core/actuation/src/verdict.rs"]
mod verdict;
#[allow(dead_code)]
#[path = "../../../../crates/core/actuation/src/liveness.rs"]
mod liveness;
#[allow(dead_code)]
#[path = "../../../../crates/core/actuation/src/estop_pin.rs"]
mod estop_pin;
#[allow(dead_code)]
#[path = "../../../../crates/core/actuation/src/estop_line.rs"]
mod estop_line;

#[cfg(any(test, kani))]
mod model;
#[cfg(kani)]
mod proofs;
#[cfg(test)]
mod bounded;
