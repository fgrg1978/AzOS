// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `WFET` is UNDEFINED without `ID_AA64ISAR2_EL1.WFxT` (the `spin-ext-claim` canary).

use azos_arch_api::isa::{aarch64 as policy, ExtPolicy};
use core::sync::atomic::{AtomicBool, Ordering};

/// Probe verdict. `Never` and `Require` ignore it.
static ON: AtomicBool = AtomicBool::new(false);

/// Constant under `Never` and `Require`.
#[inline(always)]
pub fn wfxt_on() -> bool {
    match policy::WFXT {
        ExtPolicy::Never => false,
        ExtPolicy::Require => true,
        ExtPolicy::Probe => ON.load(Ordering::Relaxed),
    }
}

/// `present` is the ID register, or a canary's forced claim. Call before secondaries start.
pub fn select(present: bool) -> bool {
    ON.store(policy::WFXT.gate(present), Ordering::Relaxed);
    wfxt_on()
}

/// Saturates. A deadline past the end of the 64-bit count waits forever, rather than wrapping into an immediate timeout.
pub const fn deadline(now: u64, ticks: u64) -> u64 {
    now.saturating_add(ticks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_deadline_is_ticks_after_now_and_never_wraps() {
        assert_eq!(deadline(1000, 2500), 3500);
        assert_eq!(deadline(0, 2500), 2500);
        assert_eq!(deadline(u64::MAX - 10, 2500), u64::MAX, "a wrap would time out at once");
        assert!(deadline(5, 1) > 5, "a step always sleeps past now");
    }

    #[test]
    fn select_follows_the_probe_under_probe_policy() {
        if !matches!(policy::WFXT, ExtPolicy::Probe) {
            return;
        }
        assert!(select(true) && wfxt_on());
        assert!(!select(false) && !wfxt_on());
    }

    #[test]
    fn the_configured_step_is_not_a_spin() {
        assert!(policy::WFET_TICKS >= 100);
    }
}
