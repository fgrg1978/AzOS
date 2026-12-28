// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Shared bodies of `config get|set` and `ota`. Authority is not checked here, so both consoles do the same thing.

use azos_abi::error::Status;
use azos_common::envelope::{self, StopSetting};
#[cfg(feature = "boot-slots")]
use azos_abi::families::*;

fn refused(e: Status) -> i64 {
    e.to_syscall_ret()
}

/// Value into `out`: its length, `NotFound` if unset, `Invalid` if `out` is short.
pub fn config_get(key: &[u8], out: &mut [u8]) -> i64 {
    match azos_config::cfg_get(key) {
        None => refused(Status::NotFound),
        Some(v) if v.len() > out.len() => refused(Status::Invalid),
        Some(v) => {
            out[..v.len()].copy_from_slice(&v);
            v.len() as i64
        }
    }
}

/// Run a write of the config table with preemption off. Its writers spin for each other (`azos_config` has no lock that
/// parks), so one preempted half way through would hold a higher-priority writer on its hart for ever.
pub(crate) fn write_config<R>(f: impl FnOnce() -> R) -> R {
    let _whole = azos_sync::critical_section();
    f()
}

/// Store `key` and `val`, then apply. `NoSpace` when the key, the value, or the table does not fit.
/// `Denied` when the Domain's config envelope holds this key, or the machine is live and a person's stop depends on it: the store is untouched.
/// A caller with no row is never held.
pub fn config_set(key: &[u8], val: &[u8]) -> i64 {
    if !envelope::config_write_admitted(key) {
        return refused(Status::Denied);
    }
    if envelope::is_stop_key(key) && envelope::setting_held(StopSetting::Config { key: envelope::key_word(key) }) {
        azos_records::kwarn!("[CFG] {} refused: the machine is live, and a person's stop depends on it (press the stop first)", core::str::from_utf8(key).unwrap_or("?"));
        return refused(Status::Denied);
    }
    if !azos_config::cfg_value_admitted(key, val) {
        azos_records::kwarn!("[CFG] {} refused: not a value it can take", core::str::from_utf8(key).unwrap_or("?"));
        return refused(Status::Invalid);
    }
    if write_config(|| azos_config::cfg_set(key, val)) {
        azos_config::cfg_apply();
        crate::apply_config_to_subsystems();
        say_unknown_key(key);
        0
    } else {
        refused(Status::NoSpace)
    }
}

/// The key is stored all the same: a kernel or a program newer than this one may read it.
fn say_unknown_key(key: &[u8]) {
    let Some(k) = azos_config::cfg_unknown_key(key) else { return };
    match k.closest {
        Some(known) => azos_records::kwarn!("[CFG] WARNING: set, but nothing reads the key {}; the closest one is {}", k.shown(), known),
        None => azos_records::kwarn!("[CFG] WARNING: set, but nothing reads the key {}", k.shown()),
    }
}

/// What `ota rollback` did, for the console's message.
#[cfg(feature = "boot-slots")]
pub enum Rollback {
    /// Rolled back from the first slot to the second (applies at the next boot).
    Done(u8, u8),
    /// The last good slot is the active one, and from recovery no installed system can be started: nothing done.
    Already(u8),
    /// The last good slot failed secure-boot verification: refused.
    BadSlot(u8, u8),
    /// The last good slot is below an anti-rollback floor: refused.
    BelowFloor(u8),
    /// The caller's row or the data it works on does not let it: refused and recorded.
    Held,
    /// BOOTMETA did not take the slot choice.
    WriteFailed(azos_ota::MetaWriteErr),
}

/// Same refusal as boot-loop rollback: `last_good` is a pointer, not proof the bytes are still signed. From recovery, once it is
/// its own last good slot, back to an installed system ([`azos_ota::ota_way_back_pure`]).
#[cfg(feature = "boot-slots")]
pub fn ota_rollback() -> Rollback {
    use azos_ota::NoWayBack;
    // Read before the record is owned: it takes as long as two images. Each one's own start checks it again.
    let recovery = azos_ota::ota_read_boot_meta().active_slot == azos_ota::SLOT_R;
    let verified = [azos_ota::SLOT_A, azos_ota::SLOT_B]
        .map(|slot| recovery && azos_ota::secure_boot_verify_slot(slot) == azos_ota::BootTrust::Verified);
    // A confirmation or an install in between would be written over.
    let _own = azos_ota::ota_own_boot_meta();
    let mut meta = azos_ota::ota_read_boot_meta();
    // Moving the record first would strand a slot the boot then refuses.
    let back = match azos_ota::ota_way_back_pure(&meta, verified, azos_ota::REQUIRE_SIG) {
        Ok(slot) => slot,
        Err(NoWayBack::Already(slot)) => return Rollback::Already(slot),
        Err(NoWayBack::Bad(slot)) => return Rollback::BadSlot(slot, meta.bad_slots),
        Err(NoWayBack::BelowFloor(slot)) => return Rollback::BelowFloor(slot),
    };
    if !envelope::asked(envelope::Ask::Ota { op: envelope::OtaOp::Rollback, slot: back }) {
        return Rollback::Held;
    }
    let old = meta.active_slot;
    meta.active_slot = back;
    meta.boot_count = 0;
    if let Err(e) = azos_ota::ota_commit_slot_choice(&meta) {
        return Rollback::WriteFailed(e);
    }
    Rollback::Done(old, meta.active_slot)
}

/// UTC seconds, or 0 until a clock source or the RTC has set the offset.
#[cfg(feature = "boot-slots")]
pub fn wall_secs() -> u32 {
    let offsets = azos_mm::vdso::clock_offsets();
    let mono = azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ);
    if offsets.real == 0 { 0 } else { (mono.saturating_add(offsets.real_offset(mono)) / 1_000_000_000).min(u64::from(u32::MAX)) as u32 }
}

/// The staged set becomes the next boot. Returns its `sec_epoch`, or a negative `Status`.
/// The refusal detail is only in the log.
#[cfg(feature = "boot-slots")]
pub fn ota_switch() -> i64 {
    use azos_ota::UpdateError;
    match azos_ota::ota_update_switch(wall_secs()) {
        Ok(v) => i64::from(v.sec_epoch),
        Err(e) => {
            azos_records::kwarn!("[OTA] System update not switched: {:?}", e);
            match e {
                UpdateError::NoKey | UpdateError::FloorUnknown | UpdateError::Switch(azos_ota::update::SwitchError::Refused(_)) => {
                    refused(Status::Denied)
                }
                UpdateError::Switch(_) | UpdateError::Record => refused(Status::Io),
                UpdateError::Busy => refused(Status::Busy),
                UpdateError::BootUnconfirmed => refused(Status::Again),
            }
        }
    }
}

/// Status is the packed word. Rollback: 0 done, 1 already there, `Denied`, or `Io` if BOOTMETA failed.
/// Switch is [`ota_switch`].
#[cfg(feature = "boot-slots")]
pub fn ota(op: u64) -> i64 {
    match op {
        OTA_OP_STATUS => {
            let (m, running) = azos_ota::ota_settled_slots();
            ota_status_with_running(ota_status_pack(m.active_slot, m.last_good, m.boot_count, m.bad_slots), running) as i64
        }
        OTA_OP_ROLLBACK => match ota_rollback() {
            Rollback::Done(old, new) => {
                azos_records::kwarn!("[OTA] Rolled back: {} → {} (reboot to apply)",
                    azos_ota::ota_slot_char(old), azos_ota::ota_slot_char(new));
                0
            }
            Rollback::Already(_) => 1,
            Rollback::BadSlot(_, _) | Rollback::BelowFloor(_) | Rollback::Held => refused(Status::Denied),
            Rollback::WriteFailed(e) => {
                azos_records::kwarn!("[OTA] Rollback failed to commit BOOTMETA: {:?}", e);
                refused(Status::Io)
            }
        },
        OTA_OP_SWITCH => ota_switch(),
        _ => refused(Status::Invalid),
    }
}

/// No A/B slots in this image, so there is nothing to report, roll back, or switch.
#[cfg(not(feature = "boot-slots"))]
pub fn ota(_op: u64) -> i64 {
    refused(Status::Unsupported)
}
