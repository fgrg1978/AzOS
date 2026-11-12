// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! The authority over irreversible effects that every domain with an
//! actuator shares (safety is cross-cutting).
//!
//! - [`estop`]: the emergency-stop latch, its signed release authority, safe
//!   mode.
//! - [`gate`]: the one latch-and-stop sequence, the stop work a domain
//!   registers into it, the ring-3 e-stop and the capability-denial / audit
//!   recorders the kernel installs at boot.
//! - [`effect`]: the effect interface every profile has; an effect of a kind
//!   no installed provider owns is refused with a receipt.
//! - `effect_gate` (feature `effect-gate`, Kconfig `EFFECT_WRITE_AHEAD`):
//!   write-ahead receipts, the device op is issued only after its record is
//!   committed to the flight recorder's queue (innovation B1); a queue at its
//!   limit refuses the effect with a receipt.
//! - `safe_state` (same feature; innovation B2): the other half of the gate.
//!   An effect with a declared deadline is admitted against the device's
//!   placement latency plus its row's `commit_ns` and watched; the system
//!   watchdog's pass drives a device that missed its deadline to its declared
//!   safe state, and an effect that failed is compensated. One decision
//!   record each (`Rule::EffectDeadline`, `SafeState`, `Compensation`). The
//!   device then stays held (a stop does not lift it) for at least
//!   `B2_HOLD_MIN_MS`, and only `safe_state::release`, with the operator's
//!   signed warrant of the e-stop release, lifts it.
//! - `effect_spec` (feature `effect-spec`, Kconfig `EFFECT_SPECULATION`;
//!   innovation R6): a dry run of the gate's admission, and a bounded chain of
//!   held effects a Domain commits through the gate again or aborts.
//! - `lease` (feature `effect-leases`, Kconfig `EFFECT_LEASES`): the table of
//!   effect leases, a non-Safe effect that falls back to a Safe op when its
//!   holder stops renewing (`Documentation/design/effect-leases.md`).
//! - `freshness` (feature `effect-freshness`, Kconfig `EFFECT_FRESHNESS`): the
//!   check that the samples an effect cites are recent and of the device's
//!   current generation; it checks freshness, not that the command was computed
//!   from them.
//! - `estop_ingress` (feature `estop-ingress`, Kconfig `ESTOP_INGRESS`): the
//!   AZES frame parser of the e-stop ingress that does not go through TCP; it
//!   judges a frame and returns an action, it never latches or releases.
//! - [`logger`]: the flight recorder (per-CPU queues + durable FAT32 log) every safety
//!   record goes to, and the boot replay of the latch.
//! - [`boot_latch`], [`sys_wdt`], [`watchdog`]: the boot latch replay, the
//!   system watchdog task and the timer-ISR tick / heartbeat /
//!   hardware-watchdog feed.
//!
//! What drives a board's pins is a provider, not this crate: the GPIO kill
//! switch (`crates/drivers/kill-switch`, Kconfig `BOARD_IO`) is installed
//! through the same contract as an extension.
//!
//! Robot-specific parts stay in `crates/domains/robot`: the motor gate and its
//! per-robot-type envelope (`azos_safety_core::actuation`,
//! `azos_behavior::safety::motor_envelope`), the control loop, flight.
//! Their stop work is the robot extension's effect provider ([`providers`],
//! the contract in `azos_ext_api`), installed at boot, so this crate depends
//! on no extension crate.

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

/// Does the kernel hold `subject` of effect kind `kind` in its safe state
/// after a missed deadline (innovation B2: `safe_state::held`)? Only a
/// warranted release lifts it, and no writer of the device may move it
/// meanwhile, a provider's own control loop included (the robot's
/// `azos_safety_core::rt_motor` asks for each wheel every tick). Always
/// `false` without Kconfig `EFFECT_WRITE_AHEAD`, which holds nothing.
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
