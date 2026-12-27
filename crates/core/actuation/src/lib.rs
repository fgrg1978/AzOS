// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! Authority over irreversible effects shared by every domain with an actuator.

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
pub mod fault_stop;
pub mod gate;
pub mod kind;
#[cfg(feature = "effect-leases")]
pub mod lease;
pub mod liveness;
pub mod logger;
pub mod operator_key;
pub mod operator_rotation;
#[cfg(feature = "effect-gate")]
pub mod output;
pub mod power_down;
pub mod providers;
#[cfg(feature = "effect-gate")]
pub mod safe_state;
#[cfg(feature = "effect-gate")]
mod standing;
pub mod boot_good_ask;
pub mod manager_lost;
pub mod sys_wdt;
pub mod unfinished;
pub mod verdict;
pub mod watchdog;

/// Held after a missed deadline until a warranted `safe_state::release`, and no writer may move it meanwhile. False without Kconfig `EFFECT_WRITE_AHEAD`.
#[inline]
pub fn held(kind: u8, subject: u32) -> bool {
    held_op(kind, subject).is_some()
}

/// [`held`] by an op whose CPU stood still: `safe_state::held_on_stopped_cpu`.
pub fn held_on_stopped_cpu(kind: u8, subject: u32) -> bool {
    #[cfg(feature = "effect-gate")]
    {
        u16::try_from(subject).is_ok_and(|s| safe_state::held_on_stopped_cpu(kind, s))
    }
    #[cfg(not(feature = "effect-gate"))]
    {
        let _ = (kind, subject);
        false
    }
}

/// [`held`], and the safe-state op that holds it.
#[inline]
pub fn held_op(kind: u8, subject: u32) -> Option<u8> {
    #[cfg(feature = "effect-gate")]
    {
        safe_state::held_op(kind, u16::try_from(subject).ok()?)
    }
    #[cfg(not(feature = "effect-gate"))]
    {
        let _ = (kind, subject);
        None
    }
}
