// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::logger::{BootLatch, BootReplay};
use azos_records::kprintln;

/// Arm a carried-over e-stop and seed the release floor, key, and serial. Call before `logger_init`.
pub fn apply(replay: BootReplay) {
    match replay.latch {
        BootLatch::NoRecord =>
            kprintln!("[SAFETY] no flight recorder on this disk — booting released"),
        BootLatch::Released =>
            kprintln!("[SAFETY] the last session ended released — booting released"),
        BootLatch::Armed(action) =>
            azos_records::kwarn!("[SAFETY] ESTOP restored: the last session ended latched (action {})", action),
        BootLatch::Unreadable =>
            azos_records::kwarn!("[SAFETY] ESTOP restored: the flight recorder could not be read — failing safe"),
        BootLatch::Unvouched =>
            azos_records::kwarn!("[SAFETY] ESTOP restored: the TPM does not vouch for the stop state on this disk"),
        BootLatch::NoVolume(why) => {
            let [_, what, then, last, holds] = why.screen(false);
            azos_records::kwarn!("[SAFETY] ESTOP restored: no system volume. {} {} {} {}", what, then, last, holds)
        }
    }
    kprintln!(
        "[SAFETY] flight recorder resuming at serial {} (release nonce floor {})",
        replay.next_serial, replay.release_nonce_floor,
    );
    // A carried-over stop only arms the latch: nothing moves yet, and `estop_stop` would record a fresh restop.
    if replay.latch.latches() {
        crate::estop::estop_activate();
    }
    if replay.distrust {
        crate::estop::distrust_recorded_warrants(azos_crypto::rng::fill);
        // With no volume no release can be recorded, so none is taken.
        if !matches!(replay.latch, BootLatch::NoVolume(_)) {
            azos_records::kwarn!("[SAFETY] only a release signed for this start's arming number is taken; the status shows it");
        }
    }
    // Seed before a key can be accepted. The nonce floor is `fetch_max`, so a later seed cannot lower it.
    crate::estop::release_nonce_floor_seed(replay.release_nonce_floor);
    crate::estop::operator_key_pin_seed(replay.operator_key_pin);
    crate::logger::logger_seed_boot_state(&replay);
}

/// Record a restored latch durably. Call after `logger_init`.
pub fn record(boot_latch: BootLatch) {
    if boot_latch.latches() {
        let detail = match boot_latch {
            BootLatch::Armed(action) => action as u32,
            BootLatch::Unvouched => crate::logger::ESTOP_RESTORED_UNVOUCHED,
            _ => crate::logger::ESTOP_RESTORED_UNREADABLE,
        };
        let _ = crate::logger::log_safety_violation_durable(
            crate::logger::SAFETY_ESTOP,
            crate::logger::ESTOP_ACTION_RESTORED, detail);
    }
}
