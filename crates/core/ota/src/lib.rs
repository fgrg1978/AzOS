// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![warn(
    clippy::pedantic,
    clippy::missing_safety_doc,
    clippy::undocumented_unsafe_blocks,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
)]
#![allow(
    clippy::module_name_repetitions, // re-exporting from `pure` is intentional
    clippy::missing_errors_doc,      // most fns return bool/Option, not Result
    clippy::missing_panics_doc,      // panics audited via SC-5
    clippy::cast_possible_truncation, // u32/usize casts audited at call sites
    clippy::cast_sign_loss,           // FS APIs return isize for n bytes
    clippy::similar_names,            // crc_a/crc_b etc. are intentional
    clippy::indexing_slicing,         // FS read/write paths check len() above
    clippy::manual_let_else,          // explicit `if x < 0 { return ... }` is clearer here
    clippy::match_same_arms,          // intentional duplication for readability
    clippy::large_stack_arrays,       // OTA_RECV_BUF_SIZE buffer is by design (no_std, no heap in safety path)
)]
//! A/B updates: the wire header, CRC-32, and the boot record.
//!
//! The 24-byte header travels ahead of the payload and is never stored.
//! Disk holds a raw kernel U-Boot can load, plus an INI boot record.
//!
//! ```text
//! Offset  Size  Field
//! 0x00    4     Magic: "ROTA" (0x524F5441)
//! 0x04    4     Header version (1)
//! 0x08    4     Image size (payload only, excl. header)
//! 0x0C    4     CRC-32 of payload (IEEE 802.3)
//! 0x10    4     Firmware version (major.minor.patch packed u32)
//! 0x14    1     Platform ID (0=qemu, 1=vf2, 2=k1)
//! 0x15    1     Flags (bit0=compressed)
//! 0x16    2     Reserved (zero)
//! 0x18    --    Payload (raw kernel binary)
//! ```
//!
//! `/fat/KERN_A.BIN` and `/fat/KERN_B.BIN` are that payload. `/fat/BOOTMETA`
//! is the INI record. `format` is the layout ([`pure::BOOTMETA_FORMAT`]).
//! An unknown key is skipped, another `format` is not read, and a file
//! without the line is format 1.
//!
//! `sec_epoch_a` and `sec_epoch_b` are the epochs of the signed sets in the
//! slots ([`update`]). `min_sec_epoch` advances only when a boot is confirmed.
//! With `OTA_FLOOR_TPM_NV` the same number also lives in a TPM NV index
//! ([`floor`]). The higher one wins, so rewriting BOOTMETA cannot lower it.
//!
//! `active_slot` and `last_good` are `a`, `b`, or `r`. The `_r` fields let
//! the recovery image be CRC-checked like A and B, but OTA never writes them.
//! R is flashed at the factory, so `image_size_r` stays 0 and
//! `ota_verify_slot(SLOT_R)` stays false until a flashing tool fills them in.
//! A file that omits the keys parses them as 0, which is the same state.
//!
//! [`update`] installs a slot, not a file. One signed manifest covers the
//! kernel, userspace, topology, and configuration. The set is staged into the
//! inactive slot, then [`ota_update_switch`] writes one BOOTMETA record.
//! Confirmation and rollback move all of it together. `pkgd` stages. The
//! switch stays here, next to the boot record, and is reached through the
//! `Ota` interface. [`ota_install_boot_set`], first thing after the volume
//! mounts, makes the set's files the ones the volume root names.
//!
//! Deterministic logic stays in [`pure`], with no filesystem, so the host
//! tests can `#[path]`-include it.

use core::sync::atomic::{AtomicU32, Ordering};

pub mod floor;
pub mod pure;
pub mod trust;
#[cfg(feature = "key-rotation")]
mod keyset_dev;
#[cfg(feature = "key-rotation")]
pub use azos_crypto::keyset::RECORD_MAX_LEN as KEY_RECORD_MAX_LEN;
#[cfg(feature = "key-rotation")]
pub use keyset_dev::{key_set_apply, key_set_load, key_set_status, KeySetStatus, KEY_SET_N};
#[cfg(feature = "key-rotation")]
pub use trust::Judged as KeySetDecision;
#[cfg(feature = "boot-slots")]
pub mod recovery;
pub mod secure_boot;
#[cfg(feature = "boot-slots")]
mod slots;
#[cfg(feature = "boot-slots")]
pub use slots::*;
pub mod update;
#[cfg(feature = "boot-slots")]
pub mod vfs_store;

// Crate-root names. Callers import these without going through `pure`.
pub use pure::{
    BootMeta, BootMetaRecord, BootValidateOutcome, Crc32State, OtaHeader,
    StagedSet, SwitchRefusal, KnownFloors, RepairRefusal, ota_install_refused_pure, ota_kernel_install_pure, ota_switch_pure, ota_update_allowed_pure,
    OTA_FLAG_COMPRESSED, OTA_FLAG_SIGNED, OTA_HEADER_SIZE, OTA_HEADER_VERSION, OTA_MAGIC,
    OTA_PLATFORM_K1, OTA_PLATFORM_QEMU, OTA_PLATFORM_VF2,
    SLOT_A, SLOT_B, SLOT_R,
    OTA_DEFAULT_MAX_BOOT_ATTEMPTS,
    crc32, ota_boot_exhausted, ota_boot_validate_pure, ota_check_rollback_pure,
    ota_void_boot_pure, ota_confirm_boot_pure, ota_recv_allowed_pure, ota_running_slot_pure,
    ota_loader_slot_pure, ota_boot_floor_pure, ConfirmRefusal, RecvRefusal, RunningSlot, BootFloorRefusal,
    ota_encode_header, ota_inactive_slot_pure, ota_sidecar_verdict, ota_split_stream, ota_stream_len, ota_stream_refused_pure, SidecarVerdict,
    ota_mark_boot_good_pure, ota_next_seq, ota_parse_header, ota_slot_char,
    ota_pick_boot_meta_record, ota_pick_meta_write_slot, ota_validate_header,
    boot_meta_format_ok, ota_boot_meta_state, ota_meta_write_target, read_boot_meta_file, MetaFile, MetaState,
    parse_boot_meta, parse_boot_meta_record, serialize_boot_meta,
    serialize_boot_meta_record,
};

/// Largest payload the receiver accepts (Kconfig `OTA_MAX_IMAGE_SIZE_MB`,
/// 1 to 64, default 8 MiB).
///
/// Lives here, not in [`pure`], so that module stays free of `azos_limits`
/// and the host tests can `#[path]`-include it. [`pure::ota_validate_header`]
/// takes the ceiling as a parameter. Signature checks hash the image in
/// chunks, so this is the only size ceiling on the path.
pub const OTA_MAX_IMAGE_SIZE: usize = azos_limits::OTA_MAX_IMAGE_SIZE_BYTES;

/// Bytes of the signature file that follows an image on the wire (header flag
/// [`OTA_FLAG_SIGNED`]).
pub const OTA_SIDECAR_LEN: usize = azos_crypto::sig::RSIG_FILE_MAX;

/// The keys that may sign this device's updates now: the embedded key, or with
/// Kconfig `KEY_ROTATION` the set the record chain leads to.
#[cfg(not(feature = "key-rotation"))]
#[must_use]
pub fn trusted_keys() -> &'static [u8; azos_crypto::sig::KEY_LEN] {
    &SECURE_BOOT_PUBKEY
}
#[cfg(feature = "key-rotation")]
pub use keyset_dev::trusted_keys;

/// The keys that may sign a native driver module (`.az`) now: the embedded
/// module key, or with Kconfig `KEY_ROTATION` the module keys of the set.
#[cfg(not(feature = "key-rotation"))]
#[must_use]
pub fn module_keys() -> &'static [u8; azos_crypto::sig::KEY_LEN] {
    &secure_boot::MODULE_PUBKEY
}
#[cfg(feature = "key-rotation")]
pub use keyset_dev::module_keys;

#[cfg(feature = "boot-slots")]
pub use secure_boot::{secure_boot_steer_to_recovery, RecoverySteer};

pub use secure_boot::{
    BootTrust, BootTrustReason, SecureBootInfo,
    secure_boot_verify_slot, secure_boot_verify_slot_detailed, secure_boot_verify_slot_floored,
    secure_boot_verify_staged_detailed, secure_boot_verify_staged_with_sidecar, secure_boot_verify_image_detailed,
    secure_boot_require_signature, secure_boot_enforced_at_compile_time,
    secure_boot_set_require_signature, secure_boot_info,
    secure_boot_sig_path, secure_boot_tmp_path,
    secure_boot_verify_other_slots, SECURE_BOOT_PUBKEY,
    SECURE_BOOT_PUBKEY_LEN,
    SECURE_BOOT_SIG_PATH_A, SECURE_BOOT_SIG_PATH_B, SECURE_BOOT_SIG_PATH_R,
    SECURE_BOOT_TMP_PATH_A, SECURE_BOOT_TMP_PATH_B,
};

/// TCP port the receiver listens on when nobody sets one.
pub const OTA_DEFAULT_PORT: u16 = 8080;

/// Bytes pulled from the socket per read.
pub const OTA_RECV_BUF_SIZE: usize = 4096;

/// Uptime, in seconds, before a boot counts as good.
pub const OTA_BOOT_GOOD_DELAY_S: u32 = azos_limits::OTA_BOOT_GOOD_DELAY_S as u32;

/// 0 until [`ota_read_boot_meta`] has warned about the legacy file. Once per boot.
static LEGACY_META_WARNED: AtomicU32 = AtomicU32::new(0);
/// 0 until [`ota_read_boot_meta`] has warned that BOOTMETA was refused.
static REFUSED_META_WARNED: AtomicU32 = AtomicU32::new(0);

pub const OTA_SLOT_A_PATH: &[u8] = b"/fat/KERN_A.BIN";
pub const OTA_SLOT_B_PATH: &[u8] = b"/fat/KERN_B.BIN";
/// Recovery image. OTA never writes it. U-Boot tries it when A and B both fail.
pub const OTA_SLOT_R_PATH: &[u8] = b"/fat/KERN_R.BIN";

/// Staging names. The receiver writes here, checks CRC, then renames to `.BIN`.
pub const OTA_SLOT_A_TMP_PATH: &[u8] = b"/fat/KERN_A.TMP";
pub const OTA_SLOT_B_TMP_PATH: &[u8] = b"/fat/KERN_B.TMP";

/// Dual boot records. The reader keeps the higher `seq` whose CRC holds.
/// The writer always targets the older or invalid file, so a torn write
/// drops at most one generation.
pub const OTA_META_PATH_A: &[u8] = b"/fat/BOOTMETA.A";
pub const OTA_META_PATH_B: &[u8] = b"/fat/BOOTMETA.B";

/// Single file U-Boot still imports. New slot state is written to `.A`/`.B`.
/// This path is the projection of that state, plus the fallback when both
/// records are missing.
pub const OTA_META_PATH:   &[u8] = b"/fat/BOOTMETA";

/// Largest BOOTMETA record this build will read. Sized in [`pure`] for the
/// fields plus one line per module floor.
pub const OTA_META_RECORD_MAX_BYTES: usize = pure::META_RECORD_MAX_BYTES;

/// One BOOTMETA file. Missing, empty, or a bad CRC is unusable (a torn write).
fn fs_read_meta_record(path: &[u8]) -> MetaFile {
    let mut fd_table = azos_fs::ScratchFds::new();
    let fd = azos_fs::vfs_open(&mut fd_table, path, azos_fs::O_RDONLY);
    if fd < 0 {
        return MetaFile::Unusable;
    }
    let mut buf = [0u8; OTA_META_RECORD_MAX_BYTES];
    let n = azos_fs::vfs_read(&mut fd_table, fd, buf.as_mut_ptr(), buf.len());
    azos_fs::vfs_close(&mut fd_table, fd);
    if n <= 0 {
        return MetaFile::Unusable;
    }
    read_boot_meta_file(&buf[..n as usize])
}

/// `(BOOTMETA.A, BOOTMETA.B)`, each a record or why it holds none.
#[must_use]
pub fn ota_read_boot_meta_records() -> (MetaFile, MetaFile) {
    (fs_read_meta_record(OTA_META_PATH_A),
     fs_read_meta_record(OTA_META_PATH_B))
}

/// Boot metadata the slots use.
///
/// Higher valid `seq` of `BOOTMETA.A` and `BOOTMETA.B` wins. If neither
/// holds a record, the plain `/fat/BOOTMETA` is parsed with no CRC. If that
/// is missing too, [`BootMeta::default`].
///
/// `min_sec_epoch` is lifted by the hardware floor but not judged trustworthy
/// here. Callers that judge an epoch use [`ota_floor`], which is `None`
/// without `BOOT_SLOTS`.
#[cfg(feature = "boot-slots")]
#[must_use]
pub fn ota_read_boot_meta() -> BootMeta {
    let mut meta = read_boot_meta_stored();
    // Higher of the volume and the TPM. A rolled-back BOOTMETA cannot lower it.
    // Admission and confirmation both read the floor through here.
    meta.min_sec_epoch = floor::lift(meta.min_sec_epoch);
    meta
}

// REQ-014
/// Epoch floor a package or livepatch is judged against.
///
/// `None` when this build has no floor it may trust. The floor rises only at
/// a confirmed boot (`BOOT_SLOTS`), so without the slots there is none, hardware
/// backend included (`floor::trusted`). Zero is not a stand-in for "no floor".
#[must_use]
pub fn ota_floor() -> Option<u32> {
    floor::trusted(read_boot_meta_stored().min_sec_epoch, cfg!(feature = "boot-slots"))
}

/// BOOTMETA as stored, before the hardware floor is applied.
fn read_boot_meta_stored() -> BootMeta {
    let (rec_a, rec_b) = ota_read_boot_meta_records();
    match ota_boot_meta_state(rec_a, rec_b) {
        MetaState::Record(picked) => return picked.meta,
        MetaState::Refused => return refused_boot_meta(),
        MetaState::Nothing => {}
    }

    // Plain `/fat/BOOTMETA` has no `crc=` line, so the parser accepts whatever
    // is on the card. Deleting both dual-file records is enough to land here,
    // and the card is removable. The writer chooses `active_slot`, `last_good`,
    // and `min_fw_version` (zero wipes the anti-rollback floor).
    //
    // Rejecting the file falls through to `BootMeta::default()`, whose floor
    // is also zero, so a hard reject buys nothing and drops the boards that
    // still boot from this file. `parse_slot_char` already clamps an unknown
    // slot to `SLOT_A`.
    //
    // Secure boot is what contains it. The floor is advisory. An image still
    // has to pass `secure_boot_verify_slot_detailed()`. The warning is so the
    // downgrade shows up in the boot log.
    let mut fd_table = azos_fs::ScratchFds::new();
    let fd = azos_fs::vfs_open(&mut fd_table, OTA_META_PATH,
                                    azos_fs::O_RDONLY);
    if fd >= 0 {
        let mut buf = [0u8; OTA_META_RECORD_MAX_BYTES];
        let n = azos_fs::vfs_read(&mut fd_table, fd, buf.as_mut_ptr(), buf.len());
        azos_fs::vfs_close(&mut fd_table, fd);
        if n > 0 && !boot_meta_format_ok(&buf[..n as usize], false) {
            return refused_boot_meta();
        }
        if n > 0 {
            let meta = parse_boot_meta(&buf[..n as usize]);
            // Once per boot. `ota status` and the verify path call this often,
            // and the QEMU image ships a plain BOOTMETA with no `.A`/`.B`.
            // An unlatched print would bury the console the smoke tests read.
            if LEGACY_META_WARNED
                .compare_exchange(0, 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                azos_records::kwarn!(
                "[OTA] WARNING: both BOOTMETA.A/.B are missing or failed CRC — \
                 falling back to the UNAUTHENTICATED legacy /fat/BOOTMETA \
                 (active_slot={}, min_fw_version={}). Anti-rollback floor from \
                 this file is NOT trustworthy; secure boot is the only gate \
                 left. Expected once after upgrade — otherwise investigate.",
                    ota_slot_char(meta.active_slot),
                    meta.min_fw_version);
            }
            return meta;
        }
    }

    BootMeta::default()
}

/// Plain `/fat/BOOTMETA`, the file U-Boot imports, when this build can read it.
#[cfg(feature = "boot-slots")]
pub(crate) fn read_plain_boot_meta() -> Option<BootMeta> {
    let mut fd_table = azos_fs::ScratchFds::new();
    let fd = azos_fs::vfs_open(&mut fd_table, OTA_META_PATH, azos_fs::O_RDONLY);
    if fd < 0 {
        return None;
    }
    let mut buf = [0u8; OTA_META_RECORD_MAX_BYTES];
    let n = azos_fs::vfs_read(&mut fd_table, fd, buf.as_mut_ptr(), buf.len());
    azos_fs::vfs_close(&mut fd_table, fd);
    let text = buf.get(..usize::try_from(n).ok()?)?;
    (!text.is_empty() && boot_meta_format_ok(text, false)).then(|| parse_boot_meta(text))
}

/// [`BootMeta::refused`], and say so once per boot.
fn refused_boot_meta() -> BootMeta {
    if REFUSED_META_WARNED.compare_exchange(0, 1, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        azos_records::kerr!("[OTA] BOOTMETA is of a format this build does not read: every floor is held at its maximum, \
                             nothing is written, no update or key record is applied");
    }
    BootMeta::refused()
}

/// Platform id an update for this kernel must carry (Kconfig `OTA_PLATFORM`).
#[must_use]
pub fn ota_current_platform() -> u8 {
    azos_limits::OTA_PLATFORM as u8
}
