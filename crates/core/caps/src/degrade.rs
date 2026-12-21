// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Graded degraded mode: capability containment and the speed-ceiling level.
//!
//! An ordered level, higher is more restrictive. This crate holds the level
//! and enforces containment at `CapTable::get`; the level -> speed-ceiling
//! mapping is motor policy in the robot domain's dep-free leaf
//! `azos_degrade_policy`, which declares the same numbers, and
//! `azos_behavior::safety` asserts at compile time that the two agree.
//!
//! The level is sticky: it stays until a `PKT_SEMANTIC_LEVEL` or a
//! `PKT_DEGRADE` changes it. Fail-closed on link loss is the motor watchdog's,
//! not a TTL here.
//!
//! Tightening (a raise, arming containment) is anyone's who holds the
//! authority interface; relaxing takes the operator's signed warrant, which the
//! kernel verifies (`estop::verify_operator_relax`): a compromised companion
//! can at worst over-contain. One global, set at packet ingest and read at each
//! chokepoint.

use core::sync::atomic::{AtomicU16, Ordering};

/// No extra restriction — normal operation.
pub const DEGRADE_LEVEL_FULL: u8 = 0;
/// Cautious operation.
pub const DEGRADE_LEVEL_CAUTIOUS: u8 = 1;
/// Slow operation.
pub const DEGRADE_LEVEL_SLOW: u8 = 2;
/// Full containment: every user-task write/actuation capability is denied at
/// `CapTable::get` (degraded-mode semantics).
pub const DEGRADE_LEVEL_CONTAINED: u8 = 3;
/// Maximum valid level; anything above is clamped to it (fail-closed).
pub const DEGRADE_LEVEL_MAX: u8 = DEGRADE_LEVEL_CONTAINED;

/// The level (low byte) and the level containment was entered from (high
/// byte), in one word so a clear never pairs one level with another's origin.
static DEGRADE: AtomicU16 = AtomicU16::new(DEGRADE_LEVEL_FULL as u16);

const fn degrade_word(level: u8, before: u8) -> u16 {
    (before as u16) << 8 | level as u16
}

/// Called after the level crossed into or out of containment, in the setter's context: it may take no lock a setter can hold.
pub type DegradeEdgeHook = fn();

azos_common::ro_hook! {
    static DEGRADE_EDGE_HOOK: DegradeEdgeHook;
}

/// Register the [`DegradeEdgeHook`]. Boot, once.
pub fn set_degrade_edge_hook(f: DegradeEdgeHook) {
    DEGRADE_EDGE_HOOK.set(f);
}

/// Forget the registered [`DegradeEdgeHook`]: host-test hygiene, the hook is process-wide.
#[cfg(not(target_os = "none"))]
pub fn __clear_degrade_edge_hook_for_tests() {
    DEGRADE_EDGE_HOOK.clear_for_tests();
}

fn degrade_update(f: impl Fn(u8, u8) -> Option<(u8, u8)>) {
    let mut now = DEGRADE_LEVEL_FULL;
    let was = DEGRADE.fetch_update(Ordering::AcqRel, Ordering::Acquire, |w| {
        // Another hart's update lands here, for the unit tests.
        #[cfg(test)]
        super::between_loads::run();
        f(w as u8, (w >> 8) as u8).map(|(level, before)| {
            now = level;
            degrade_word(level, before)
        })
    });
    if was.is_ok_and(|w| (w as u8 == DEGRADE_LEVEL_CONTAINED) != (now == DEGRADE_LEVEL_CONTAINED)) {
        if let Some(edge) = DEGRADE_EDGE_HOOK.get() {
            edge();
        }
    }
}

/// Set the graded degrade level. Any value greater than
/// `DEGRADE_LEVEL_MAX` is clamped to `DEGRADE_LEVEL_CONTAINED` (fail-closed on
/// out-of-range wire input — never panic).
pub fn degrade_level_set(level: u8) {
    let clamped = level.min(DEGRADE_LEVEL_MAX);
    degrade_update(|cur, before| {
        let entering = clamped == DEGRADE_LEVEL_CONTAINED && cur != DEGRADE_LEVEL_CONTAINED;
        Some((clamped, if entering { cur } else { before }))
    });
}

/// Current graded degrade level. `DEGRADE_LEVEL_FULL` (0) means normal
/// operation; higher values impose progressively tighter constraints.
#[inline]
pub fn degrade_level() -> u8 {
    DEGRADE.load(Ordering::Acquire) as u8
}

/// Arm or clear degraded mode. `true` → CONTAINED; `false` leaves CONTAINED
/// for the level it was entered from (never a jump to FULL) and changes no
/// other level. Use `degrade_level_set` for graded control.
pub fn degraded_set(on: bool) {
    if on {
        degrade_level_set(DEGRADE_LEVEL_CONTAINED);
    } else {
        let full = clear_to_full_canary();
        degrade_update(|cur, before| {
            (cur == DEGRADE_LEVEL_CONTAINED).then_some((if full { DEGRADE_LEVEL_FULL } else { before }, before))
        });
    }
}

/// Canary (containment, unit tests only): leaving containment jumps to FULL.
#[cfg(test)]
pub(super) static CANARY_CLEAR_TO_FULL: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
fn clear_to_full_canary() -> bool {
    CANARY_CLEAR_TO_FULL.load(Ordering::Relaxed)
}

#[cfg(not(test))]
const fn clear_to_full_canary() -> bool {
    false
}

// REQ-017
/// Whether full containment is currently active.
/// Returns `true` only at `DEGRADE_LEVEL_CONTAINED`; CAUTIOUS and SLOW do NOT
/// trip cap-denial — they only clamp speed via `motor_envelope`.
#[inline]
pub fn degraded_active() -> bool {
    degrade_level() == DEGRADE_LEVEL_CONTAINED
}
