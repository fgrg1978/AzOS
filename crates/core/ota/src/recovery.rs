// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Recovery starts no ring-3 programs and holds actuators safe while console and OTA stay up.
//! A recovery boot is never confirmed.
//! Crash count excludes this boot; rollback resets the count to 1.
//! Any trigger enters recovery. The kernel passes no button input on any current board.

/// Matches OTA `max_attempts` so exhaustion and recovery occur on the same boot.
pub const RECOVERY_BOOT_LOOP_THRESHOLD: u32 = crate::pure::OTA_DEFAULT_MAX_BOOT_ATTEMPTS;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RecoveryInputs {
    /// Unconfirmed boots before this one (`boot_count - 1` after validation).
    pub crash_count:           u32,
    /// Recovery GPIO at boot; `None` disables this trigger.
    pub recovery_button_held:  Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryReason {
    NotArmed,
    BootLoop { crashes: u32 },
    ButtonHeld,
}

impl RecoveryReason {
    pub const fn should_enter(self) -> bool {
        !matches!(self, RecoveryReason::NotArmed)
    }
}

/// An exhausted boot loop takes precedence over the recovery button.
pub const fn recovery_mode_should_enter(inputs: RecoveryInputs) -> RecoveryReason {
    if inputs.crash_count >= RECOVERY_BOOT_LOOP_THRESHOLD {
        return RecoveryReason::BootLoop { crashes: inputs.crash_count };
    }
    if let Some(true) = inputs.recovery_button_held {
        return RecoveryReason::ButtonHeld;
    }
    RecoveryReason::NotArmed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defaults() -> RecoveryInputs {
        RecoveryInputs::default()
    }

    #[test]
    fn no_inputs_does_not_enter() {
        assert_eq!(
            recovery_mode_should_enter(defaults()),
            RecoveryReason::NotArmed,
        );
    }

    #[test]
    fn crash_loop_triggers() {
        let inp = RecoveryInputs {
            crash_count: RECOVERY_BOOT_LOOP_THRESHOLD,
            ..defaults()
        };
        assert!(matches!(
            recovery_mode_should_enter(inp),
            RecoveryReason::BootLoop { .. },
        ));
    }

    #[test]
    fn button_triggers_only_when_held() {
        let mut inp = defaults();
        inp.recovery_button_held = Some(false);
        assert_eq!(
            recovery_mode_should_enter(inp),
            RecoveryReason::NotArmed,
        );
        inp.recovery_button_held = Some(true);
        assert_eq!(
            recovery_mode_should_enter(inp),
            RecoveryReason::ButtonHeld,
        );
    }

    #[test]
    fn no_button_means_trigger_disabled() {
        let inp = RecoveryInputs {
            recovery_button_held: None,
            ..defaults()
        };
        assert_eq!(
            recovery_mode_should_enter(inp),
            RecoveryReason::NotArmed,
        );
    }

    #[test]
    fn boot_loop_takes_precedence_over_the_button() {
        let inputs = RecoveryInputs { crash_count: 99, recovery_button_held: Some(true) };
        assert_eq!(recovery_mode_should_enter(inputs), RecoveryReason::BootLoop { crashes: 99 });
    }
}
