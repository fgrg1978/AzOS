// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Accept only a v2 `CONFIG.SIG` for this device at or above its stored counter floor.
//! No prior signed config (floor 0 or no record) means factory defaults and a fail-closed kill switch.
//! If a previously provisioned device loses signed authority, even by sidecar deletion,
//! use factory defaults, latch e-stop and record durable `SAFETY_ESTOP` (`ESTOP_ACTION_CONFIG_AUTHORITY`).
//! An accepted file whose value for the stop pin, the watchdog, the tick rate or, with a network stop in the build, the address cannot be taken starts the machine latched too (`ESTOP_ACTION_STOP_SETTING`).

use azos_config::{ConfigDecision, ConfigSigCheck, DeviceFloor};
use azos_fs::vfs_read_owned;
use azos_records::kprintln;
use azos_topology::device_record::DeviceRecord;

use azos_topology::floors::FloorKind;

use super::topology::FileRead;
use super::record_pair::{read_pair, rewrite_pair, Paired};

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
    if let Some(r) = *DEVICE_RECORD.lock() {
        return r;
    }
    let r = read_device_record_uncached();
    *DEVICE_RECORD.lock() = Some(r);
    r
}

/// The next read is from the disk: the machine has just made its record.
pub(super) fn forget_device_record() {
    *DEVICE_RECORD.lock() = None;
}

/// The record with its floor raised, as the device now holds it.
pub(crate) fn note_floor_raised(rec: DeviceRecord) {
    *DEVICE_RECORD.lock() = Some(Some(rec));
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
    let Ok(old) = read_pair(Paired::Device) else { return 0 };
    let Some(n) = azos_topology::device_record::next_boot_count(&old.sector) else {
        azos_records::kwarn!("[CFG] boot counter in the device sector is torn: this boot keeps no count");
        return 0;
    };
    let written = rewrite_pair(Paired::Device, false, |s| *s = azos_topology::device_record::bump_boot_count(s, n));
    if written != azos_drv_api::block::Durability::Durable {
        return 0;
    }
    COUNT.store(n, Ordering::Release);
    n
}

/// Give the launches of this boot their number ([`azos_sched::domain::set_boot`]). Before the first user task.
pub(crate) fn number_launches() {
    let number = match boot_count() {
        0 => {
            let mut drawn = [0u8; 4];
            if !(azos_crypto::entropy::seeded() && azos_crypto::entropy::fill(&mut drawn)) {
                drawn = (azos_time::now() as u32).to_le_bytes();
            }
            u32::from_le_bytes(drawn)
        }
        kept => kept as u32,
    };
    azos_sched::domain::set_boot(number);
}

/// The device record as read this boot (`None` until the first read). The boot-good path of sys-wdt
/// raises its floor, so it is shared.
static DEVICE_RECORD: azos_sync::SpinLock<Option<Option<DeviceRecord>>> = azos_sync::SpinLock::new(None);

fn read_device_record_uncached() -> Option<DeviceRecord> {
    match read_pair(Paired::Device) {
        Ok(cur) => DeviceRecord::decode(&cur.sector),
        Err(why) => {
            if tail_writable() {
                azos_records::kerr!("[CFG] the device record cannot be used: {:?} (both copies looked at)", why);
            }
            None
        }
    }
}

/// Latch e-stop and record lost config authority; the flight recorder must already be armed.
fn latch_for_lost_authority(reason: azos_config::AuthorityLoss) {
    azos_actuation::estop::estop_activate();
    azos_records::kerr!("[CFG] E-STOP LATCHED: config authority lost ({}) on a device that accepted a \
               signed CONFIG.INI before — estop_is_active={}",
        reason.as_str(), azos_actuation::estop::estop_is_active() as u8);
    record_boot_stop("config-authority", azos_actuation::estop::ESTOP_ACTION_CONFIG_AUTHORITY, reason.code());
}

fn record_boot_stop(what: &str, action: u8, detail: u32) {
    match azos_actuation::logger::log_safety_violation_durable(
        azos_actuation::logger::SAFETY_ESTOP, action, detail,
    ) {
        Ok(n) => azos_records::kwarn!("[CFG] {} stop recorded ({} record(s) flushed)", what, n),
        Err(_) => azos_records::kerr!("[CFG] {} stop NOT recorded: the flight recorder \
                             is unavailable — this line is the only record", what),
    }
}

/// The boot goes on latched: a protection somebody set is not in force. `detail` as in `ESTOP_ACTION_STOP_SETTING`.
pub(crate) fn latch_for_lost_protection(detail: u32) {
    azos_actuation::estop::estop_activate();
    azos_records::kerr!("[CFG] E-STOP LATCHED: a protection that was set is not in force ({:#x})", detail);
    record_boot_stop("lost-protection", azos_actuation::estop::ESTOP_ACTION_STOP_SETTING, detail);
}

/// A setting nothing reads does nothing, and a slip of the keyboard is the usual reason. The value is never shown: it may be a secret.
fn say_unknown_keys(ini: &[u8]) {
    azos_config::cfg_unknown_keys(ini, |k| {
        let name = k.shown();
        match k.closest {
            Some(known) => azos_records::kwarn!("[CFG] WARNING: CONFIG.INI line {}: nothing reads the key {}; the closest one is {}", k.line, name, known),
            None => azos_records::kwarn!("[CFG] WARNING: CONFIG.INI line {}: nothing reads the key {}", k.line, name),
        }
    });
}

/// Before anything else reads the settings: a value that is there and cannot be taken is not the same as none.
fn latch_for_refused_settings() {
    let refused = azos_config::cfg_protections_refused();
    if refused == 0 {
        return;
    }
    for key in azos_config::cfg_protection_names(refused) {
        azos_records::kerr!("[CFG] {} REFUSED: it is set and its value cannot be read, or is out of range", key);
    }
    let network_stop = cfg!(any(feature = "estop-ingress-eth", feature = "estop-ingress-udp"));
    let latching = azos_config::cfg_protections_latching(refused, network_stop);
    if latching != 0 {
        latch_for_lost_protection(latching);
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

/// Hand `take` the volume's CONFIG.INI if its signature verifies for the device it names, whichever that is.
pub(super) fn with_medium_config<R>(take: impl FnOnce(Option<&[u8]>) -> R) -> R {
    let ((FileRead::Read(1..), ini), (FileRead::Read(_), sig)) =
        (vfs_read_owned(b"/fat/CONFIG.INI", CFG_READ_MAX), vfs_read_owned(b"/fat/CONFIG.SIG", SIG_READ_MAX)) else {
        return take(None);
    };
    let (ini, sig) = (&ini[..], &sig[..]);
    let good = azos_topology::config_sig_device(sig)
        .is_some_and(|id| azos_topology::verify_config_sig(ini, sig, &id, &azos_topology::TRUSTED_PUBKEY).is_ok());
    take(good.then_some(ini))
}

/// Load verified CONFIG.INI or factory defaults and report the kill switch.
pub(crate) fn load_signed_config() {
    let rec = read_device_record();
    let floor = match rec {
        Some(r) => {
            kprintln!("[CFG] device {:02x}{:02x}{:02x}{:02x}.. config counter floor {}",
                r.device_id[0], r.device_id[1], r.device_id[2], r.device_id[3], r.floor);
            DeviceFloor::Provisioned(if canary!("cfg-floor-skip") { 0 } else { r.floor })
        }
        None => {
            kprintln!("[CFG] no device record in the reserved tail — device not provisioned, \
                       no CONFIG.INI can be trusted (tools/sign/device_provision.py)");
            DeviceFloor::Unprovisioned
        }
    };

    // One read may be short; obtain the whole file or report `TooLarge` before checking its signature.
    let (ini_read, mut buf) = vfs_read_owned(b"/fat/CONFIG.INI", CFG_READ_MAX);
    let n = if let FileRead::Read(n) = ini_read { n } else { 0 };
    let ini = &buf[..n];

    let check = if ini_read == FileRead::TooLarge {
        azos_records::kwarn!("[CFG] /fat/CONFIG.INI is larger than BOOT_INI_MAX_KB = {} KiB (make config): \
                   refused unread", azos_limits::BOOT_INI_MAX_KB);
        ConfigSigCheck::TooLarge
    } else if ini_read == FileRead::Failed {
        ConfigSigCheck::Unreadable
    } else if n == 0 {
        ConfigSigCheck::NoIni
    } else {
        let (sig_read, sig) = vfs_read_owned(b"/fat/CONFIG.SIG", SIG_READ_MAX);
        match sig_read {
            FileRead::Absent => ConfigSigCheck::NoSig,
            FileRead::Failed => ConfigSigCheck::Unreadable,
            // Longer than any sidecar: the wrong length.
            FileRead::TooLarge => ConfigSigCheck::BadFormat,
            FileRead::Read(_) => match rec {
                None => ConfigSigCheck::NoDeviceId,
                Some(r) => {
                    let medium = super::identity::adopted().filter(|a| a.is_config(ini));
                    let id = medium.and_then(|_| azos_topology::config_sig_device(&sig)).unwrap_or(r.device_id);
                    check_of(azos_topology::verify_config_sig(ini, &sig, &id, &azos_topology::TRUSTED_PUBKEY))
                }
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
                    if raise_floor && rec.is_some() {
                        super::floors::admit(FloorKind::Config, counter);
                    }
                    say_unknown_keys(ini);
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
    latch_for_refused_settings();
    super::measure::config(measured);
    azos_actuation::providers::config_loaded();
    // Warn when a configured pin has no kill-switch reader.
    #[cfg(not(feature = "kill-switch"))]
    if azos_actuation::estop_pin::report_without_kill_switch(
        azos_config::CFG_ESTOP_GPIO_PIN.load(core::sync::atomic::Ordering::Relaxed)) {
        latch_for_lost_protection(azos_actuation::estop::STOP_SETTING_PIN_UNREAD);
    }

    if ini_read == FileRead::Absent {
        // Defaults have no signature: the kernel has no signing key.
        // A later boot re-derives defaults or latches if signed authority was accepted.
        // The buffer of the read, which has the room already.
        buf.resize(CFG_READ_MAX, 0);
        let w = azos_config::cfg_serialize(&mut buf);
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
