// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! Authority over irreversible effects shared by every domain with an actuator.
//!
//! [`estop`] is the latch and signed release. [`gate`] is the one latch-and-stop
//! and the seams the kernel installs. [`effect`] refuses a kind no provider owns.
//! `effect_gate` (Kconfig `EFFECT_WRITE_AHEAD`) commits the flight-recorder
//! record before the device op. `safe_state` watches a deadline and holds the
//! device until `safe_state::release` with the operator's warrant; a stop does
//! not lift the hold. `effect_spec` keeps a bounded chain and commits it through
//! the gate again. `lease` falls a non-Safe effect back to a Safe op when its
//! holder stops renewing. `freshness` checks that cited samples are recent and
//! of the current generation, not that the command was computed from them.
//! `estop_ingress` parses AZES frames and never latches. [`logger`] is the
//! flight recorder. Pin driving is a provider (`crates/drivers/kill-switch`).
//! Robot motion stays in `crates/domains/robot`; its stop work is installed
//! through [`providers`].

pub mod boot_latch;
pub mod effect;
#[cfg(feature = "effect-gate")]
pub mod effect_gate;
#[cfg(feature = "effect-spec")]
pub mod effect_spec;
#[cfg(feature = "effect-gate")]
mod envelope;
#[cfg(feature = "effect-gate")]
pub use envelope::delete_gate;
pub mod enforce;
#[cfg(feature = "effect-freshness")]
pub mod freshness;
pub mod estop;
#[cfg(feature = "estop-ingress")]
pub mod estop_ingress;
pub mod estop_line;
pub mod estop_pin;
pub mod gate;
pub mod kind;
#[cfg(feature = "effect-leases")]
pub mod lease;
pub mod liveness;
pub mod logger;
pub mod providers;
#[cfg(feature = "effect-gate")]
pub mod safe_state;
pub mod sys_wdt;
pub mod verdict;
pub mod watchdog;

/// Is `subject` of kind `kind` held after a missed deadline? Only a warranted
/// `safe_state::release` lifts it, and no writer may move it meanwhile.
/// Always false without Kconfig `EFFECT_WRITE_AHEAD`.
#[inline]
pub fn held(kind: u8, subject: u32) -> bool {
    #[cfg(feature = "effect-gate")]
    {
        u16::try_from(subject).is_ok_and(|s| safe_state::held(kind, s))
    }
    #[cfg(not(feature = "effect-gate"))]
    {
        let _ = (kind, subject);
        false
    }
}
