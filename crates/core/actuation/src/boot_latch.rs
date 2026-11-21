// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The e-stop latch restored at boot. The kernel owns the FAT32 replay and
//! `logger_init`; it calls `apply` before `logger_init` and `record` after.

use crate::logger::{BootLatch, BootReplay};
use azos_records::kprintln;

/// Report the replayed latch, arm a carried-over e-stop, and seed the
/// release-nonce floor, the pinned release key, and the session serial.
/// Call before `logger_init`.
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
    }
    // The boot-2 gate greps this line: serial and nonce floor are otherwise invisible.
    kprintln!(
        "[SAFETY] flight recorder resuming at serial {} (release nonce floor {})",
        replay.next_serial, replay.release_nonce_floor,
    );
    // A carried-over stop only arms the latch: nothing moves yet, and
    // `estop_stop` would record a fresh restop. `record` writes
    // `ESTOP_ACTION_RESTORED`.
    if replay.latch.latches() {
        crate::estop::estop_activate();
    }
    // Before a key can be accepted and before `logger_init` opens a file.
    // The nonce floor is `fetch_max`, so a later seed cannot lower it.
    crate::estop::release_nonce_floor_seed(replay.release_nonce_floor);
    crate::estop::operator_key_pin_seed(replay.operator_key_pin);
    crate::logger::logger_seed_boot_state(&replay);
}

/// Record a restored latch durably. Call after `logger_init`.
pub fn record(boot_latch: BootLatch) {
    // The next boot reads this if nobody clears the latch.
    if boot_latch.latches() {
        let detail = match boot_latch {
            BootLatch::Armed(action) => action as u32,
            _ => crate::logger::ESTOP_RESTORED_UNREADABLE,
        };
        let _ = crate::logger::log_safety_violation_durable(
            crate::logger::SAFETY_ESTOP,
            crate::logger::ESTOP_ACTION_RESTORED, detail);
    }
}
