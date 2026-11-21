// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The bodies of the console's `config get|set` and `ota status|rollback`,
//! shared by the recovery console's commands and by the ring-3 interfaces
//! (`azos_devif::{Config, Ota}`, which reach them through the kernel's
//! `FamilyOps` seam, `kernel/src/boot/seams.rs`).
//!
//! **No authority is checked here.** The console checks its own capability
//! table first (`authority.rs`), the syscalls the calling image's
//! (`crates/core/syscall/src/families.rs`); both then run this one body, so
//! what a command does cannot differ between the two consoles. Each function
//! answers as the syscall does: a value or 0, or a negative `Status` code.

use azos_abi::error::Status;
#[cfg(feature = "boot-slots")]
use azos_abi::families::*;

fn refused(e: Status) -> i64 {
    e.to_syscall_ret()
}

/// `config get <key>`: its value into `out`; the length, `NotFound` for a key
/// not set, `Invalid` when `out` is too short.
pub fn config_get(key: &[u8], out: &mut [u8]) -> i64 {
    match azos_config::cfg_get(key) {
        None => refused(Status::NotFound),
        Some(v) if v.len() > out.len() => refused(Status::Invalid),
        Some(v) => {
            out[..v.len()].copy_from_slice(v);
            v.len() as i64
        }
    }
}

/// `config set <key> <val>`: store it, then apply the whole configuration
/// to the subsystems. `NoSpace` when the key or
/// value is too long or the table is full; `Denied` when the caller's Domain
/// is held by its `config` envelope row from a key like this one (the effect
/// gate wrote the refusal and its receipt; the store is untouched). A caller
/// with no row (the console, the kernel's own tasks) is never held.
pub fn config_set(key: &[u8], val: &[u8]) -> i64 {
    if !azos_common::envelope::config_write_admitted(key) {
        return refused(Status::Denied);
    }
    if azos_config::cfg_set(key, val) {
        azos_config::cfg_apply();
        crate::apply_config_to_subsystems();
        0
    } else {
        refused(Status::NoSpace)
    }
}

/// What `ota rollback` did, for the console's message.
#[cfg(feature = "boot-slots")]
pub enum Rollback {
    /// Rolled back from the first slot to the second (applies at the next boot).
    Done(u8, u8),
    /// Already running from the last good slot: nothing done.
    Already(u8),
    /// The last good slot failed secure-boot verification: refused.
    BadSlot(u8, u8),
    /// The last good slot is below an anti-rollback floor: refused.
    BelowFloor(u8),
}

/// `ota rollback`. Same refusal as the automatic boot-loop rollback in
/// `ota_boot_validate_pure`, and for the same reason: `last_good` is only a
/// pointer, not a guarantee that the bytes still there are signed, and a
/// manual rollback is the other door into the same slot.
#[cfg(feature = "boot-slots")]
pub fn ota_rollback() -> Rollback {
    let mut meta = azos_ota::ota_read_boot_meta();
    if meta.active_slot == meta.last_good {
        return Rollback::Already(meta.active_slot);
    }
    if meta.slot_is_bad(meta.last_good) {
        return Rollback::BadSlot(meta.last_good, meta.bad_slots);
    }
    // The target is asked the floors the boot will ask of it: a slot below them
    // would be refused at the next boot, after the record had moved.
    if azos_ota::ota_boot_floor_pure(
        meta.last_good, meta.slot_auth_version(meta.last_good), meta.slot_sec_epoch(meta.last_good),
        meta.min_fw_version, meta.min_sec_epoch,
    ).is_err() {
        return Rollback::BelowFloor(meta.last_good);
    }
    let old = meta.active_slot;
    meta.active_slot = meta.last_good;
    meta.boot_count = 0;
    azos_ota::ota_write_boot_meta(&meta);
    azos_ota::ota_apply_meta(&meta);
    Rollback::Done(old, meta.active_slot)
}

/// `ota switch`: the whole-system set staged in the inactive slot becomes the
/// one that boots (`azos_ota::ota_update_switch`). The set's `sec_epoch`, or a
/// negative `Status` code; the refusal itself goes to the log, which the code
/// cannot carry.
#[cfg(feature = "boot-slots")]
pub fn ota_switch() -> i64 {
    use azos_ota::UpdateError;
    match azos_ota::ota_update_switch() {
        Ok(v) => i64::from(v.sec_epoch),
        Err(e) => {
            azos_records::kwarn!("[OTA] System update not switched: {:?}", e);
            match e {
                UpdateError::NoKey | UpdateError::Switch(azos_ota::update::SwitchError::Refused(_)) => {
                    refused(Status::Denied)
                }
                UpdateError::Switch(_) | UpdateError::Record => refused(Status::Io),
                UpdateError::Busy => refused(Status::Busy),
                UpdateError::BootUnconfirmed => refused(Status::Again),
            }
        }
    }
}

/// `OTA_OP_STATUS` (the packed word) / `OTA_OP_ROLLBACK` (0 rolled back,
/// 1 already on the last good slot, `Denied` refused) / `OTA_OP_SWITCH`
/// ([`ota_switch`]).
#[cfg(feature = "boot-slots")]
pub fn ota(op: u64) -> i64 {
    match op {
        OTA_OP_STATUS => {
            let m = azos_ota::ota_read_boot_meta();
            ota_status_pack(m.active_slot, m.last_good, m.boot_count, m.bad_slots) as i64
        }
        OTA_OP_ROLLBACK => match ota_rollback() {
            Rollback::Done(old, new) => {
                azos_records::kwarn!("[OTA] Rolled back: {} → {} (reboot to apply)",
                    azos_ota::ota_slot_char(old), azos_ota::ota_slot_char(new));
                0
            }
            Rollback::Already(_) => 1,
            Rollback::BadSlot(_, _) | Rollback::BelowFloor(_) => refused(Status::Denied),
        },
        OTA_OP_SWITCH => ota_switch(),
        _ => refused(Status::Invalid),
    }
}

/// Without the A/B slots (Kconfig `BOOT_SLOTS`) there is no slot to report,
/// roll back or switch.
#[cfg(not(feature = "boot-slots"))]
pub fn ota(_op: u64) -> i64 {
    refused(Status::Unsupported)
}
