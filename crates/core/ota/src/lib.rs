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
#![allow(clippy::module_name_repetitions, reason = "re-exporting from pure is intentional")]
#![allow(clippy::missing_errors_doc, reason = "most fns return bool/Option, not Result")]
#![allow(clippy::missing_panics_doc, reason = "panics audited via SC-5")]
#![allow(clippy::cast_possible_truncation, reason = "u32/usize casts audited at call sites")]
#![allow(clippy::cast_sign_loss, reason = "FS APIs return isize for n bytes")]
#![allow(clippy::similar_names, reason = "crc_a/crc_b etc. are intentional")]
#![allow(clippy::indexing_slicing, reason = "FS read/write paths check len() above")]
#![allow(clippy::manual_let_else, reason = "explicit if x < 0 { return ... } is clearer here")]
#![allow(clippy::match_same_arms, reason = "intentional duplication for readability")]
#![allow(clippy::large_stack_arrays, reason = "OTA_RECV_BUF_SIZE buffer is by design (no_std, no heap in safety path)")]
//! The receiver strips the [`OtaHeader`] before storing the raw kernel. BOOTMETA records the confirmed security epoch.
//! When the TPM NV backend is active, rewriting BOOTMETA cannot lower the effective floor below the epoch held in NV.
//! Unknown BOOTMETA keys are skipped, another `format` is not read, and a missing `format` line means format 1. An
//! update stages one signed set into the inactive slot, then commits the slot choice to BOOTMETA. OTA never writes recovery
//! (`image_size_r` stays 0 until a flashing tool fills it). [`pure`] has no filesystem, so host tests can
//! `#[path]`-include it.

use core::sync::atomic::{AtomicU32, Ordering};

pub mod floor;
pub mod floor_anchor;
pub mod key_floor;
pub mod pure;
pub mod trust;
#[cfg(feature = "key-rotation")]
mod keyset_dev;
#[cfg(feature = "key-rotation")]
pub use azos_crypto::keyset::RECORD_MAX_LEN as KEY_RECORD_MAX_LEN;
#[cfg(feature = "key-rotation")]
pub use keyset_dev::{
    key_set_apply, key_set_last_is, key_set_load, key_set_may_agree, key_set_retires_running, key_set_status, key_set_without_recovery,
    KeySetStatus, KEY_SET_N,
};
#[cfg(feature = "key-rotation")]
pub use trust::Judged as KeySetDecision;
#[cfg(feature = "boot-slots")]
pub mod recovery;
mod boot_trust;
mod root_file;
pub mod secure_boot;
#[cfg(feature = "boot-slots")]
mod slots;
#[cfg(feature = "boot-slots")]
pub use slots::*;
pub mod update;
#[cfg(feature = "boot-slots")]
pub mod vfs_store;
#[cfg(feature = "pkg-apply")]
extern crate alloc;
#[cfg(feature = "pkg-apply")]
use azos_fs::azvol as engine;
#[cfg(feature = "pkg-apply")]
pub mod pkg_apply;

pub use pure::{
    BootHold, BootMeta, BootMetaRecord, BootValidateOutcome, Crc32State, HoldNote, OtaHeader, PackagesGone, PackagesRun, Leave, NoWayBack, Undone, ota_way_back_pure,
    StagedSet, SwitchRefusal, KnownFloors, RepairRefusal, ota_install_refused_pure, ota_kernel_install_pure, ota_switch_pure, ota_update_allowed_pure,
    OTA_FLAG_COMPRESSED, OTA_FLAG_SIGNED, OTA_HEADER_SIZE, OTA_HEADER_VERSION, OTA_MAGIC,
    OTA_PLATFORM_K1, OTA_PLATFORM_QEMU, OTA_PLATFORM_VF2,
    SLOT_A, SLOT_B, SLOT_R,
    OTA_DEFAULT_MAX_BOOT_ATTEMPTS,
    crc32, ota_packages_gone_pure, ota_boot_exhausted, ota_boot_validate_pure, ota_check_rollback_pure,
    ota_void_boot_pure, ota_confirm_boot_pure, ota_recv_allowed_pure, ota_running_slot_pure,
    ota_loader_slot_pure, ota_boot_floor_pure, ConfirmRefusal, RecvRefusal, RunningSlot, BootFloorRefusal,
    ota_encode_header, ota_image_machine, ota_inactive_slot_pure, ota_sidecar_verdict, ota_split_stream, ota_stream_len, ota_stream_refused_pure, SidecarVerdict,
    ota_mark_boot_good_pure, ota_next_seq, ota_parse_header, ota_slot_char,
    ota_pick_boot_meta_record, ota_pick_meta_write_slot, ota_validate_header,
    boot_meta_file, boot_meta_format_ok, ota_boot_meta_state, ota_meta_write_target, ota_new_volume_pure, ota_stored_meta_pure,
    read_boot_meta_file, FileRead, MetaFile, MetaLoss, MetaState,
    parse_boot_meta, parse_boot_meta_record, serialize_boot_meta,
    serialize_boot_meta_record,
};

/// Largest payload the receiver accepts (`OTA_MAX_IMAGE_SIZE_MB`, 1 to 64, default 8 MiB).
/// It lives here so [`pure`] stays free of `azos_limits`. Signature checks hash in chunks, so this is the only size
/// ceiling.
pub const OTA_MAX_IMAGE_SIZE: usize = azos_limits::OTA_MAX_IMAGE_SIZE_BYTES;

/// Signature file length on the wire when [`OTA_FLAG_SIGNED`] is set.
pub const OTA_SIDECAR_LEN: usize = azos_crypto::sig::RSIG_FILE_MAX;

/// Keys that may sign this device's updates: the embedded key, or with `KEY_ROTATION` the set the record chain leads
/// to.
#[cfg(not(feature = "key-rotation"))]
#[must_use]
pub fn trusted_keys() -> &'static [u8; azos_crypto::sig::KEY_LEN] {
    &SECURE_BOOT_PUBKEY
}
#[cfg(feature = "key-rotation")]
pub use keyset_dev::trusted_keys;

/// Keys that may sign a native driver module (`.az`): the embedded module key, or with `KEY_ROTATION` the set's module
/// keys.
#[cfg(not(feature = "key-rotation"))]
#[must_use]
pub fn module_keys() -> &'static [u8; azos_crypto::sig::KEY_LEN] {
    &secure_boot::MODULE_PUBKEY
}
#[cfg(feature = "key-rotation")]
pub use keyset_dev::module_keys;

#[cfg(feature = "boot-slots")]
pub use secure_boot::{secure_boot_steer_to_recovery, RecoverySteer};

pub use boot_trust::{BootTrust, REQUIRE_SIG};
pub use secure_boot::{
    BootTrustReason, SecureBootInfo,
    secure_boot_verify_slot, secure_boot_verify_slot_detailed, secure_boot_verify_slot_floored,
    secure_boot_verify_staged_detailed, secure_boot_verify_staged_with_sidecar,
    secure_boot_info,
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
/// May a boot whose loader names no slot take the record's word for it? Only in a development build, which QEMU starts
/// with no loader at all.
#[cfg(feature = "boot-slots")]
fn silent_loader_trusted() -> bool {
    azos_limits::BUILD_TYPE_DEV
}

/// Seconds a required component has run since its last start before it counts.
pub const OTA_BOOT_GOOD_STEADY_S: u64 = azos_limits::OTA_BOOT_GOOD_STEADY_S as u64;
/// When a boot whose required components started within [`OTA_BOOT_GOOD_DELAY_S`] is confirmed at the latest.
pub const OTA_BOOT_GOOD_BY_S: u64 = OTA_BOOT_GOOD_DELAY_S as u64 + OTA_BOOT_GOOD_STEADY_S;

/// The first [`MetaLoss`] a read met, 0 until then.
static META_LOSS: AtomicU32 = AtomicU32::new(0);

pub const OTA_SLOT_A_PATH: &[u8] = b"/fat/KERN_A.BIN";
pub const OTA_SLOT_B_PATH: &[u8] = b"/fat/KERN_B.BIN";
/// Recovery image. OTA never writes it. U-Boot tries it when A and B both fail.
pub const OTA_SLOT_R_PATH: &[u8] = b"/fat/KERN_R.BIN";

/// Staging names. The receiver writes here, checks CRC, then renames to `.BIN`.
pub const OTA_SLOT_A_TMP_PATH: &[u8] = b"/fat/KERN_A.TMP";
pub const OTA_SLOT_B_TMP_PATH: &[u8] = b"/fat/KERN_B.TMP";

/// Dual boot records: the reader keeps the newer `seq` whose CRC holds, and the writer targets the older or invalid
/// file so a torn write drops at most one generation.
pub const OTA_META_PATH_A: &[u8] = b"/fat/BOOTMETA.A";
pub const OTA_META_PATH_B: &[u8] = b"/fat/BOOTMETA.B";

/// The file U-Boot imports: a projection of `.A`/`.B`. On a new volume it is the recipe's and says `factory=1`.
pub const OTA_META_PATH:   &[u8] = b"/fat/BOOTMETA";

/// The floors the TPM's anchor vouches for ([`floor_anchor`]), the same in both.
#[cfg(feature = "boot-slots")]
pub const OTA_FLOOR_PATHS: [&[u8]; 2] = [b"/fat/FLOORS.A", b"/fat/FLOORS.B"];

/// Largest BOOTMETA record this build reads. [`pure`] sizes it for the fields plus one line per module floor.
pub const OTA_META_RECORD_MAX_BYTES: usize = pure::META_RECORD_MAX_BYTES;

fn read_boot_file(path: &[u8], buf: &mut [u8]) -> FileRead {
    root_file::read_root_file(on_root(path), buf)
}

fn fs_read_meta_record(path: &[u8]) -> MetaFile {
    let mut buf = [0u8; OTA_META_RECORD_MAX_BYTES];
    boot_meta_file(read_boot_file(path, &mut buf), &buf)
}

/// `path` without the mount point's name.
fn on_root(path: &[u8]) -> &[u8] {
    path.strip_prefix(b"/fat").unwrap_or(path)
}

/// `(BOOTMETA.A, BOOTMETA.B)`, each a record or why it holds none.
#[must_use]
pub fn ota_read_boot_meta_records() -> (MetaFile, MetaFile) {
    (fs_read_meta_record(OTA_META_PATH_A),
     fs_read_meta_record(OTA_META_PATH_B))
}

// REQ-014
/// Epoch floor a package or livepatch is judged against.
/// `None` unless this build has `BOOT_SLOTS` (the hardware backend included). Zero is not a stand-in for no floor.
#[must_use]
pub fn ota_floor() -> Option<u32> {
    floor::trusted(read_boot_meta_stored().min_sec_epoch, cfg!(feature = "boot-slots"))
}

/// BOOTMETA as stored, before the hardware floor is applied. With no record to go by it is [`BootMeta::refused`].
pub(crate) fn read_boot_meta_stored() -> BootMeta {
    let (a, b) = ota_read_boot_meta_records();
    ota_stored_meta_pure(a, b, || {
        let mut buf = [0u8; OTA_META_RECORD_MAX_BYTES];
        let plain = read_boot_file(OTA_META_PATH, &mut buf);
        ota_new_volume_pure(plain, &buf, azos_limits::OTA_BLANK_BOOT_RECORD)
    })
    .unwrap_or_else(refused_boot_meta)
}

/// Plain `/fat/BOOTMETA`, the file U-Boot imports, when this build can read it.
#[cfg(feature = "boot-slots")]
pub(crate) fn read_plain_boot_meta() -> Option<BootMeta> {
    let mut buf = [0u8; OTA_META_RECORD_MAX_BYTES];
    let FileRead::Read(n) = read_boot_file(OTA_META_PATH, &mut buf) else { return None };
    let text = &buf[..n];
    (!text.is_empty() && boot_meta_format_ok(text, false)).then(|| parse_boot_meta(text))
}

/// Why this boot has no record to go by, once a read found it so.
#[must_use]
pub fn ota_meta_loss() -> Option<MetaLoss> {
    [MetaLoss::Format, MetaLoss::Unreadable, MetaLoss::Gone, MetaLoss::Floors]
        .into_iter()
        .find(|&l| l as u32 == META_LOSS.load(Ordering::Relaxed))
}

/// [`BootMeta::refused`], and say so once per boot.
fn refused_boot_meta(why: MetaLoss) -> BootMeta {
    if META_LOSS.compare_exchange(0, why as u32, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        azos_records::kerr!("[OTA] BOOTMETA {}: every floor is held at its maximum, nothing is written, no boot is \
                             confirmed, no update or key record is applied",
            match why {
                MetaLoss::Format => "is of a format this build does not read",
                MetaLoss::Unreadable => "cannot be read",
                MetaLoss::Gone => "holds no record and this is not a new volume",
                MetaLoss::Floors => "stands beside FLOORS.A/.B that are not the ones the TPM's anchor vouches for",
            });
    }
    BootMeta::refused()
}

/// Platform id an update for this kernel must carry (Kconfig `OTA_PLATFORM`).
#[must_use]
pub fn ota_current_platform() -> u8 {
    azos_limits::OTA_PLATFORM as u8
}
