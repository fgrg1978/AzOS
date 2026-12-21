// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Accept only a v2 `CONFIG.SIG` for this device at or above its stored counter floor.
//! No prior signed config (floor 0 or no record) means factory defaults and a fail-closed kill switch.
//! If a previously provisioned device loses signed authority, even by sidecar deletion,
//! use factory defaults, latch e-stop and record durable `SAFETY_ESTOP` (`ESTOP_ACTION_CONFIG_AUTHORITY`).

use azos_config::{ConfigDecision, ConfigSigCheck, DeviceFloor};
use azos_records::kprintln;
use azos_topology::device_record::DeviceRecord;

use super::topology::{read_whole, FileRead};

/// `BOOT_INI_MAX_KB` bounds the whole file; a longer file is `TooLarge` before verification.
const CFG_READ_MAX: usize = azos_limits::BOOT_INI_MAX_KB * 1024;

/// Largest CONFIG.SIG read, including 32 bytes of slack to detect a wrong length.
const SIG_READ_MAX: usize = azos_topology::CONFIG_SIG_LEN + 32;

/// Require a tail free of partitions and FAT32, or a verified GPT records partition.
pub(crate) fn tail_writable() -> bool {
    crate::reserved_tail::verdict() == azos_crypto::entropy::SeedTail::Clear
}

/// The device record, or `None` if unavailable or invalid.
pub(crate) fn read_device_record() -> Option<DeviceRecord> {
    // Cache the boot’s device id; `write_floor` also updates this copy.
    // SAFETY: boot hart only, before any other task exists.
    unsafe {
        if let Some(r) = DEVICE_RECORD {
            return r;
        }
        let r = read_device_record_uncached();
        DEVICE_RECORD = Some(r);
        r
    }
}

/// The whole device sector (the record and the boot counter beside it).
fn read_device_sector() -> Option<[u8; 512]> {
    if !tail_writable() {
        return None;
    }
    let mut sector = [0u8; 512];
    crate::reserved_tail::read(crate::reserved_tail::DEVICE, &mut sector).ok()?;
    Some(sector)
}

/// Persist and flush the incremented boot number on the first request of the boot.
/// Numbers start at 1; 0 means callers have no durable boot ordering.
pub(crate) fn boot_count() -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering};
    static COUNT: AtomicU64 = AtomicU64::new(0);
    static DONE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if DONE.swap(true, Ordering::AcqRel) {
        return COUNT.load(Ordering::Acquire);
    }
    let Some(old) = read_device_sector() else { return 0 };
    let Some(n) = azos_topology::device_record::next_boot_count(&old) else {
        azos_records::kwarn!("[CFG] boot counter in the device sector is torn: this boot keeps no count");
        return 0;
    };
    let sector = azos_topology::device_record::bump_boot_count(&old, n);
    let durable = crate::reserved_tail::write(crate::reserved_tail::DEVICE, &sector).is_ok()
        && azos_drv_api::block::Durability::of(true, azos_drv_block::blkdev::flush())
            == azos_drv_api::block::Durability::Durable;
    if !durable {
        return 0;
    }
    COUNT.store(n, Ordering::Release);
    n
}

/// The device record as read this boot (`None` until the first read).
static mut DEVICE_RECORD: Option<Option<DeviceRecord>> = None;

fn read_device_record_uncached() -> Option<DeviceRecord> {
    if !tail_writable() {
        return None;
    }
    let mut sector = [0u8; 512];
    crate::reserved_tail::read(crate::reserved_tail::DEVICE, &mut sector).ok()?;
    DeviceRecord::decode(&sector)
}

/// `Rule::Durability` subject: the topology counter floor (`topology.rs`).
pub(crate) const FLOOR_RECORD_TOPOLOGY: u32 = 1;
/// `Rule::Durability` subject: the CONFIG.SIG counter floor (the device record).
const FLOOR_RECORD_CONFIG: u32 = 2;

/// An `Unsupported` flush is a `Rule::Durability` refusal; the boot continues with the old floor.
pub(crate) fn floor_unconfirmed(record: u32, what: &str, from: u64, to: u64) {
    azos_records::kwarn!("{} counter floor written ({} -> {}) but NOT claimed raised: the device has no \
               cache control, durability unconfirmed; the floor stays {} for this boot (recorded)",
        what, from, to, from);
    azos_decision::record(azos_decision::Rule::Durability, azos_decision::Verdict::Refuse, record, [from, to, 1]);
}

/// Raise the floor after loading the config. A failed or unconfirmed flush leaves
/// older signed files acceptable until the floor is durably raised.
fn write_floor(rec: DeviceRecord, counter: u64) {
    use azos_drv_api::block::Durability;
    let new = DeviceRecord { floor: counter, ..rec };
    let old = read_device_sector();
    let wrote = azos_topology::device_record::floor_sector(old.as_ref(), &new)
        .is_some_and(|sector| crate::reserved_tail::write(crate::reserved_tail::DEVICE, &sector).is_ok());
    let verdict = if wrote { Durability::of(true, azos_drv_block::blkdev::flush()) } else { Durability::Failed };
    match verdict {
        Durability::Durable => {
            // SAFETY: boot hart only (Phase G2).
            unsafe { DEVICE_RECORD = Some(Some(new)); }
            kprintln!("[CFG] config counter floor raised {} -> {}", rec.floor, counter);
        }
        Durability::Unconfirmed => floor_unconfirmed(FLOOR_RECORD_CONFIG, "[CFG] config", rec.floor, counter),
        Durability::Failed => azos_records::kerr!("[CFG] WARNING: config counter floor NOT raised ({} -> {}): \
                   the device sector could not be read or written; an older signed CONFIG.INI stays acceptable", rec.floor, counter),
    }
}

/// Latch e-stop and record lost config authority; the flight recorder must already be armed.
fn latch_for_lost_authority(reason: azos_config::AuthorityLoss) {
    azos_actuation::estop::estop_activate();
    azos_records::kerr!("[CFG] E-STOP LATCHED: config authority lost ({}) on a device that accepted a \
               signed CONFIG.INI before — estop_is_active={}",
        reason.as_str(), azos_actuation::estop::estop_is_active() as u8);
    match azos_actuation::logger::log_safety_violation_durable(
        azos_actuation::logger::SAFETY_ESTOP,
        azos_actuation::estop::ESTOP_ACTION_CONFIG_AUTHORITY,
        reason.code(),
    ) {
        Ok(n) => azos_records::kwarn!("[CFG] config-authority stop recorded ({} record(s) flushed)", n),
        Err(_) => azos_records::kerr!("[CFG] config-authority stop NOT recorded: the flight recorder \
                             is unavailable — this line is the only record"),
    }
}

/// The policy's view of a sidecar check.
fn check_of(r: Result<u64, azos_topology::ConfigSigError>) -> ConfigSigCheck {
    use azos_topology::ConfigSigError as E;
    match r {
        Ok(c) => ConfigSigCheck::Valid(c),
        Err(E::BareSignature) => ConfigSigCheck::V1,
        Err(E::BadFormat) => ConfigSigCheck::BadFormat,
        Err(E::WrongDevice) => ConfigSigCheck::WrongDevice,
        Err(E::InvalidSignature) => ConfigSigCheck::BadSignature,
    }
}

/// Load verified CONFIG.INI or factory defaults and report the kill switch.
pub(crate) fn load_signed_config() {
    static mut CFG_BUF: [u8; CFG_READ_MAX] = [0u8; CFG_READ_MAX];
    static mut CFG_SIG_BUF: [u8; SIG_READ_MAX] = [0u8; SIG_READ_MAX];
    // SAFETY: Phase G2 runs once, on the boot hart, before any other task.
    let buf = unsafe { &mut *(&raw mut CFG_BUF) };
    let sig_buf = unsafe { &mut *(&raw mut CFG_SIG_BUF) };
    let rec = read_device_record();
    let floor = match rec {
        Some(r) => {
            kprintln!("[CFG] device {:02x}{:02x}{:02x}{:02x}.. config counter floor {}",
                r.device_id[0], r.device_id[1], r.device_id[2], r.device_id[3], r.floor);
            DeviceFloor::Provisioned(r.floor)
        }
        None => {
            kprintln!("[CFG] no device record in the reserved tail — device not provisioned, \
                       no CONFIG.INI can be trusted (tools/sign/device_provision.py)");
            DeviceFloor::Unprovisioned
        }
    };

    // One read may be short; obtain the whole file or report `TooLarge` before checking its signature.
    let ini_read = read_whole(b"/fat/CONFIG.INI", buf);
    let n = if let FileRead::Read(n) = ini_read { n } else { 0 };
    let ini = &buf[..n];

    let check = if ini_read == FileRead::TooLarge {
        azos_records::kwarn!("[CFG] /fat/CONFIG.INI is larger than BOOT_INI_MAX_KB = {} KiB (make config): \
                   refused unread", azos_limits::BOOT_INI_MAX_KB);
        ConfigSigCheck::TooLarge
    } else if n == 0 {
        ConfigSigCheck::NoIni
    } else {
        match read_whole(b"/fat/CONFIG.SIG", sig_buf) {
            FileRead::Absent => ConfigSigCheck::NoSig,
            // Longer than any sidecar: the wrong length.
            FileRead::TooLarge => ConfigSigCheck::BadFormat,
            FileRead::Read(sn) => match rec {
                None => ConfigSigCheck::NoDeviceId,
                Some(r) => check_of(azos_topology::verify_config_sig(
                    ini, &sig_buf[..sn], &r.device_id, &azos_topology::TRUSTED_PUBKEY)),
            },
        }
    };

    // Measure the signed bytes, or `None` for factory defaults.
    let mut measured: Option<&[u8]> = None;
    match azos_config::config_authority_decision(floor, check) {
        ConfigDecision::Load { counter, raise_floor } => {
            match azos_config::cfg_load_verified(ini, true) {
                azos_config::ConfigTrust::Verified => {
                    kprintln!("[CFG] /fat/CONFIG.SIG v2 verified (counter {}) — loaded {} entries",
                        counter, azos_config::cfg_count());
                    if raise_floor {
                        if let Some(r) = rec { write_floor(r, counter); }
                    }
                    measured = Some(ini);
                }
                azos_config::ConfigTrust::Rejected(e) => {
                    azos_records::kwarn!("[CFG] WARNING: /fat/CONFIG.INI repeats the key '{}' — \
                               refused as ambiguous, fell back to factory \
                               defaults (kill switch forced to pin {}, no OTA \
                               listener, no bench_boot, autorun refused)",
                        core::str::from_utf8(e.key()).unwrap_or("?"),
                        azos_config::ESTOP_GPIO_PIN_FAIL_CLOSED);
                    if let Some(loss) = azos_config::config_after_rejected(floor) {
                        latch_for_lost_authority(loss);
                    }
                }
                azos_config::ConfigTrust::FailClosed => {
                    azos_records::kwarn!("[CFG] WARNING: verified CONFIG.INI was empty — factory defaults");
                }
            }
        }
        ConfigDecision::Defaults(azos_config::AuthorityLoss::NoIni) => {
            azos_config::cfg_load_verified(&[], false);
            if ini_read == FileRead::Absent {
                kprintln!("[CFG] /fat/CONFIG.INI not found — first boot, generating defaults");
            } else {
                kprintln!("[CFG] /fat/CONFIG.INI empty — generating defaults");
            }
        }
        ConfigDecision::Defaults(reason) => {
            azos_config::cfg_load_verified(&[], false);
            azos_records::kwarn!("[CFG] WARNING: CONFIG.INI not trusted ({}) — fell back to factory \
                       defaults (kill switch forced to pin {}, no OTA listener, no \
                       bench_boot, autorun refused)",
                reason.as_str(), azos_config::ESTOP_GPIO_PIN_FAIL_CLOSED);
        }
        ConfigDecision::LatchEstop(reason) => {
            azos_config::cfg_load_verified(&[], false);
            azos_records::kwarn!("[CFG] REFUSED: CONFIG.INI not trusted ({}) — fell back to factory \
                       defaults (kill switch forced to pin {}, no OTA listener, no \
                       bench_boot, autorun refused)",
                reason.as_str(), azos_config::ESTOP_GPIO_PIN_FAIL_CLOSED);
            if let ConfigSigCheck::Valid(c) = check {
                if let DeviceFloor::Provisioned(f) = floor {
                    azos_records::kwarn!("[CFG] REPLAY: CONFIG.SIG counter {} is below the floor {}", c, f);
                }
            }
            latch_for_lost_authority(reason);
        }
    }
    super::measure::config(measured);
    azos_actuation::providers::config_loaded();
    // Warn when a configured pin has no kill-switch reader.
    #[cfg(not(feature = "kill-switch"))]
    azos_actuation::estop_pin::report_without_kill_switch(
        azos_config::CFG_ESTOP_GPIO_PIN.load(core::sync::atomic::Ordering::Relaxed));

    if ini_read == FileRead::Absent {
        // Defaults have no signature: the kernel has no signing key.
        // A later boot re-derives defaults or latches if signed authority was accepted.
        let w = azos_config::cfg_serialize(buf);
        if w > 0 {
            let mut fd_table = azos_fs::ScratchFds::new();
            let wfd = azos_fs::vfs_open(&mut fd_table, b"/fat/CONFIG.INI",
                azos_fs::O_WRONLY | azos_fs::O_CREAT | azos_fs::O_TRUNC);
            if wfd >= 0 {
                let written = azos_fs::vfs_write(&mut fd_table, wfd, buf.as_ptr(), w);
                azos_fs::vfs_close(&mut fd_table, wfd);
                kprintln!("[CFG] Wrote {} bytes to /fat/CONFIG.INI (factory defaults)", written);
            }
        }
    }
}
