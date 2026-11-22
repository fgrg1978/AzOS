// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Whether this boot enters recovery (safe mode).
//!
//! Any one trigger is enough. The crash count is unconfirmed boots of the
//! running slot before this one: `boot_count` after `ota_boot_validate`,
//! minus this boot. It reaches `max_attempts` only when rollback has nothing
//! left (`Exhausted` or `RollbackRefused` in `pure.rs`). A rollback resets
//! the count to 1, so the boot that returns to `last_good` does not arm.
//! A held recovery GPIO forces it even when the kernel came up. The pin is
//! the caller's. `BootMeta.user_flag` set to [`RECOVERY_FORCE_FLAG`] by
//! `ota recovery` forces it on the next reboot.
//!
//! The kernel calls [`recovery_mode_should_enter`] once, after
//! `ota_boot_validate` (`boot_count_loaded` in `kernel/src/boot/ota.rs`),
//! with the other two inputs `None`. Safe mode holds every actuator, starts
//! no ring-3 program, keeps the console and OTA up, and never confirms the
//! boot. The device waits for a good image.

/// Crash count that arms the boot-loop trigger. Same constant as the OTA
/// `max_attempts`, so exhausted attempts and recovery are the same boot.
pub const RECOVERY_BOOT_LOOP_THRESHOLD: u32 = crate::pure::OTA_DEFAULT_MAX_BOOT_ATTEMPTS;

/// `BootMeta.user_flag` value that forces recovery on the next reboot.
/// Picked so it stands out in a hex dump.
pub const RECOVERY_FORCE_FLAG: u32 = 0xDEF0_DF02;

/// What the kernel has read before [`recovery_mode_should_enter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RecoveryInputs {
    /// Unconfirmed boots of the running slot before this one (`boot_count - 1`
    /// after validation).
    pub crash_count:           u32,
    /// Recovery GPIO asserted at boot. `None` on a board with no button
    /// (QEMU). That trigger stays off. The others still apply.
    pub recovery_button_held:  Option<bool>,
    /// `BootMeta.user_flag`. `None` when BOOTMETA could not be read.
    /// A missing file must not lock the device into recovery.
    pub bootmeta_user_flag:    Option<u32>,
}

/// Which trigger fired, so the boot log can say why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryReason {
    /// No trigger armed; boot normally.
    NotArmed,
    /// Crash counter ≥ [`RECOVERY_BOOT_LOOP_THRESHOLD`].
    BootLoop { crashes: u32 },
    /// Recovery button held at boot.
    ButtonHeld,
    /// User-space requested recovery via [`RECOVERY_FORCE_FLAG`].
    UserRequested,
}

impl RecoveryReason {
    pub const fn should_enter(self) -> bool {
        !matches!(self, RecoveryReason::NotArmed)
    }
}

/// User flag, then boot loop, then button. An operator who set the flag
/// sees that reason even when the count is already over the threshold.
pub const fn recovery_mode_should_enter(inputs: RecoveryInputs) -> RecoveryReason {
    if let Some(flag) = inputs.bootmeta_user_flag {
        if flag == RECOVERY_FORCE_FLAG {
            return RecoveryReason::UserRequested;
        }
    }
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
    fn user_flag_beats_boot_loop() {
        let inp = RecoveryInputs {
            crash_count: 99,
            bootmeta_user_flag: Some(RECOVERY_FORCE_FLAG),
            ..defaults()
        };
        assert_eq!(
            recovery_mode_should_enter(inp),
            RecoveryReason::UserRequested,
        );
    }

    #[test]
    fn wrong_user_flag_value_ignored() {
        let inp = RecoveryInputs {
            bootmeta_user_flag: Some(0xDEAD_BEEF),
            ..defaults()
        };
        assert_eq!(
            recovery_mode_should_enter(inp),
            RecoveryReason::NotArmed,
        );
    }

    #[test]
    fn missing_bootmeta_does_not_lock_us_out_of_recovery() {
        let inp = RecoveryInputs {
            crash_count: RECOVERY_BOOT_LOOP_THRESHOLD + 1,
            bootmeta_user_flag: None,
            ..defaults()
        };
        assert!(recovery_mode_should_enter(inp).should_enter());
    }
}
