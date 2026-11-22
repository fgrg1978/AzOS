// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Signature check for an OTA slot.
//!
//! The header still carries CRC-32 so an old image boots. The signature is a
//! sidecar at the volume root (`/KERN_A.SIG`, `/KERN_B.SIG`), the same place
//! `tools/image/boot.cmd` loads `KERN_A.BIN`. The file is an `RSIG`
//! (`azos_crypto::sig`). Another algorithm is malformed. The signer id has to
//! match the embedded `SECURE_BOOT_PUBKEY` even when the math checks out.
//! A missing file is `BootTrust::Unverified`, and fatal when
//! `secure_boot_require_signature()` is set (rollback to `last_good`).
//!
//! A dev build embeds an all-zero key, which means no trusted key. Sign
//! images with `tools/sign/sign_ota.py`.

use core::sync::atomic::{AtomicU32, Ordering};
use azos_crypto::sha256::Sha256;
use azos_crypto::sig::{key_array, KEY_LEN, RSIG_FILE_MAX};

/// Public key length in bytes, for the configured algorithm.
pub const SECURE_BOOT_PUBKEY_LEN: usize = KEY_LEN;

/// Signature files beside the slot binaries, at the volume root.
///
/// These go to `fat32_open()`, which does not strip a `/fat` mount prefix.
/// A `/fat/...` path would look for a directory named `fat`. `boot.cmd`
/// loads `KERN_A.BIN` the same way. `OTA_SLOT_A_PATH` stays `/fat`-prefixed
/// because its callers go through the VFS.
pub const SECURE_BOOT_SIG_PATH_A: &[u8] = b"/KERN_A.SIG";
pub const SECURE_BOOT_SIG_PATH_B: &[u8] = b"/KERN_B.SIG";
/// Recovery signature. Written when the image is flashed, never by OTA.
pub const SECURE_BOOT_SIG_PATH_R: &[u8] = b"/KERN_R.SIG";

/// Root-relative image paths for `fat32_open()`. The VFS names stay `/fat`-prefixed.
pub const SECURE_BOOT_BIN_PATH_A: &[u8] = b"/KERN_A.BIN";
pub const SECURE_BOOT_BIN_PATH_B: &[u8] = b"/KERN_B.BIN";
pub const SECURE_BOOT_BIN_PATH_R: &[u8] = b"/KERN_R.BIN";

/// Staging images. Check the signature here, before promotion.
///
/// The inactive slot is usually `last_good`. Promoting a bad image first
/// destroys the rollback target without flipping `active_slot`. On an
/// enforced build the next failure of the active slot is then a brick.
/// Same root-relative spelling as the live images. The VFS staging names
/// (`OTA_SLOT_*_TMP_PATH`) keep the `/fat` prefix.
pub const SECURE_BOOT_TMP_PATH_A: &[u8] = b"/KERN_A.TMP";
pub const SECURE_BOOT_TMP_PATH_B: &[u8] = b"/KERN_B.TMP";

/// Root-relative image path for `slot`. An unknown index is slot A.
#[must_use]
fn secure_boot_bin_path(slot: u8) -> &'static [u8] {
    match slot {
        crate::SLOT_A => SECURE_BOOT_BIN_PATH_A,
        crate::SLOT_B => SECURE_BOOT_BIN_PATH_B,
        crate::SLOT_R => SECURE_BOOT_BIN_PATH_R,
        _             => SECURE_BOOT_BIN_PATH_A,
    }
}

/// Staging path for `slot`. Recovery has none, so anything but B is A's.
/// Callers pass `ota_inactive_slot()`, which is A or B.
#[must_use]
pub fn secure_boot_tmp_path(slot: u8) -> &'static [u8] {
    match slot {
        crate::SLOT_B => SECURE_BOOT_TMP_PATH_B,
        _             => SECURE_BOOT_TMP_PATH_A,
    }
}

/// Largest signature file we will read. The `RSIG` plus a little slack for padding.
pub const SECURE_BOOT_SIG_FILE_MAX: usize = RSIG_FILE_MAX + 16;

/// Stack buffer for hashing a slot image. The manifest signs `sha256(image)`,
/// not the bytes, so the image never has to be resident. Same 4 KiB as the
/// receive path.
pub const SECURE_BOOT_READ_CHUNK_SIZE: usize = 4096;

// Bytes from `build.rs` (`tools/keys/prod_pub.bin` or `PROD_PUBKEY_PATH`).
// All zeros means no trusted key, and every signature stays `Unverified`.

include!(concat!(env!("OUT_DIR"), "/secure_boot_pubkey.rs"));

/// Root of the update key set (Kconfig `KEY_ROTATION`). Only this key may
/// sign a record that changes the set. From `ROOT_PUBKEY_PATH` or
/// `tools/keys/root_pub.bin`. All zeros means no record is accepted.
#[cfg(feature = "key-rotation")]
pub static ROOT_PUBKEY: [u8; SECURE_BOOT_PUBKEY_LEN] = key_array(ROOT_PUBKEY_BYTES);

/// Anchor for native `.az` modules. A different key from the update and
/// topology keys. All zeros (no module verifies) when `build.rs` embeds none.
pub static MODULE_PUBKEY: [u8; SECURE_BOOT_PUBKEY_LEN] = key_array(MODULE_PUBKEY_BYTES);

/// Trusted update key. A production link can override the `.secure_boot_pubkey` section.
#[no_mangle]
#[link_section = ".secure_boot_pubkey"]
pub static SECURE_BOOT_PUBKEY: [u8; SECURE_BOOT_PUBKEY_LEN] =
    key_array(SECURE_BOOT_PUBKEY_BYTES);

/// 0 warns and still boots. 1 refuses an unsigned image.
/// `secure-boot-enforced` starts at 1 so a production binary does not ship
/// with the check off. The setter below can still flip it at runtime.
#[cfg(not(feature = "secure-boot-enforced"))]
pub static CFG_SECURE_BOOT_REQUIRE_SIG: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "secure-boot-enforced")]
pub static CFG_SECURE_BOOT_REQUIRE_SIG: AtomicU32 = AtomicU32::new(1);

#[inline]
pub fn secure_boot_require_signature() -> bool {
    CFG_SECURE_BOOT_REQUIRE_SIG.load(Ordering::Relaxed) != 0
}

#[inline]
pub fn secure_boot_set_require_signature(require: bool) {
    CFG_SECURE_BOOT_REQUIRE_SIG.store(u32::from(require), Ordering::Relaxed);
}

/// `secure-boot-enforced` is compiled in.
///
/// Not [`secure_boot_require_signature`]. That one reads an atomic any caller
/// can flip. Install decisions have to match the boot gate in
/// `kernel/src/boot/ota.rs`, which is fixed at compile time. If install
/// trusted the runtime flag, an enforced build could stage an image it will
/// refuse to boot, and a device whose only recovery is physical access is
/// stuck. The feature lives on this crate, so `azos_recovery` asks here
/// instead of writing its own `cfg`.
#[must_use]
pub const fn secure_boot_enforced_at_compile_time() -> bool {
    cfg!(feature = "secure-boot-enforced")
}

/// What `secure_boot_verify_slot` decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootTrust {
    /// Signature matches the embedded key.
    Verified,
    /// No signature file. A dev build still boots, and warns.
    Unverified,
    /// A signature was present and did not check out.
    Failed,
}

impl BootTrust {
    // REQ-006
    #[must_use] 
    pub fn is_bootable(self) -> bool {
        match self {
            BootTrust::Verified   => true,
            BootTrust::Unverified => !secure_boot_require_signature(),
            BootTrust::Failed     => false,
        }
    }

    #[must_use] 
    pub fn as_str(self) -> &'static str {
        match self {
            BootTrust::Verified   => "verified",
            BootTrust::Unverified => "unverified",
            BootTrust::Failed     => "failed",
        }
    }
}

/// Why a slot was not `Verified`. Console text only. Boot policy reads
/// [`BootTrust`], not this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootTrustReason {
    /// Nothing to report.
    Verified,
    /// Embedded key is all zeros. Dev build, no signing key.
    NoTrustedKey,
    /// No readable `.SIG` for this slot.
    SignatureAbsent,
    /// Not an `RSIG` of the configured algorithm.
    SignatureMalformed,
    /// Signer id is not the trusted key's.
    PubkeyMismatch,
    /// The kernel image could not be read.
    ImageUnreadable,
    /// On-disk length is not the signed `payload_size`. Checked before the
    /// signature so a cut or extended file is not reported as a bad signature.
    PayloadSizeMismatch,
    /// Signature does not hold over the image.
    SignatureInvalid,
    /// Signature holds, but the signed version or the set's epoch is below
    /// a floor. An older image was put back on the volume.
    BelowFloor,
    /// The loader's slot does not match the record, or is missing where this
    /// build requires it. The file that verified may not be the image running.
    LoaderSlot,
}

impl BootTrustReason {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            BootTrustReason::Verified            => "verified",
            BootTrustReason::NoTrustedKey         => "no trusted signing key embedded (dev build)",
            BootTrustReason::SignatureAbsent      => "signature file absent",
            BootTrustReason::SignatureMalformed   => "signature file malformed",
            BootTrustReason::PubkeyMismatch       => "signature key does not match trusted key",
            BootTrustReason::ImageUnreadable      => "kernel image unreadable from disk",
            BootTrustReason::PayloadSizeMismatch  =>
                "image size on disk does not match the signed manifest's payload_size",
            BootTrustReason::SignatureInvalid     => "signature invalid for image contents",
            BootTrustReason::BelowFloor           => "signed version or epoch below the anti-rollback floor",
            BootTrustReason::LoaderSlot           => "the loader's slot does not match the record",
        }
    }
}

/// Signature path for `slot`. An unknown index is slot A.
#[must_use]
pub fn secure_boot_sig_path(slot: u8) -> &'static [u8] {
    match slot {
        crate::SLOT_A => SECURE_BOOT_SIG_PATH_A,
        crate::SLOT_B => SECURE_BOOT_SIG_PATH_B,
        crate::SLOT_R => SECURE_BOOT_SIG_PATH_R,
        _             => SECURE_BOOT_SIG_PATH_A,
    }
}

/// Read a signature file into `out`. Length, or 0 if it could not be opened.
/// One `RSIG`, sometimes followed by padding.
fn read_sig_file(path: &[u8], out: &mut [u8]) -> usize {
    use azos_fs::{
        fat32_mount_volume, fat32_open, fat32_read, fat32_close, open_flags,
    };

    let vol = match fat32_mount_volume() {
        Ok(v)  => v,
        Err(_) => return 0,
    };
    let file = match fat32_open(vol, path, open_flags::READ) {
        Ok(f)  => f,
        Err(_) => return 0,
    };
    let n = fat32_read(file, out).unwrap_or(0);
    let _ = fat32_close(file);
    n
}

/// SHA-256 of the image at `path`, streamed in stack chunks.
///
/// A path, not a slot, because the boot gate hashes the live `KERN_*.BIN`
/// and the receiver hashes the staged `.TMP` before promotion.
/// `(digest, total_len)`, or `None` when the file could not be read.
/// The manifest signs the digest, so the image itself stays on disk.
fn hash_image_file(path: &[u8]) -> Option<(azos_crypto::sha256::Digest, u32)> {
    use azos_fs::{
        fat32_mount_volume, fat32_open, fat32_read, fat32_close, open_flags,
    };

    let vol = fat32_mount_volume().ok()?;
    let file = fat32_open(vol, path, open_flags::READ).ok()?;

    let mut hasher = Sha256::new();
    let mut chunk = [0u8; SECURE_BOOT_READ_CHUNK_SIZE];
    let mut total: u32 = 0;
    loop {
        let n = fat32_read(file, &mut chunk).unwrap_or(0);
        if n == 0 {
            break;
        }
        hasher.update(&chunk[..n]);
        total = total.saturating_add(n as u32);
    }
    let _ = fat32_close(file);

    if total == 0 {
        return None;
    }
    Some((hasher.finalize(), total))
}

/// Signature verdict for `slot`'s kernel image.
#[must_use]
pub fn secure_boot_verify_slot(slot: u8) -> BootTrust {
    secure_boot_verify_slot_detailed(slot).0
}

// REQ-006
/// [`secure_boot_verify_slot`] plus the [`BootTrustReason`] for the console.
/// The checks live in one place, [`secure_boot_verify_image_detailed_ex`].
#[must_use]
pub fn secure_boot_verify_slot_detailed(slot: u8) -> (BootTrust, BootTrustReason) {
    let (t, r, _fw) = secure_boot_verify_image_detailed_ex(
        secure_boot_bin_path(slot),
        secure_boot_sig_path(slot),
    );
    (t, r)
}

/// [`secure_boot_verify_slot_detailed`], then the anti-rollback floors in `meta`.
///
/// Install asks the floors too, but a signed older image copied back onto the
/// volume never goes through install. A floor miss is `Failed` / `BelowFloor`,
/// same as a bad signature.
#[must_use]
pub fn secure_boot_verify_slot_floored(
    slot: u8,
    meta: &crate::BootMeta,
) -> (BootTrust, BootTrustReason, Option<crate::pure::BootFloorRefusal>) {
    let (t, r, fw) = secure_boot_verify_image_detailed_ex(
        secure_boot_bin_path(slot),
        secure_boot_sig_path(slot),
    );
    if t != BootTrust::Verified {
        return (t, r, None);
    }
    match crate::pure::ota_boot_floor_pure(
        slot, fw, meta.slot_sec_epoch(slot), meta.min_fw_version, meta.min_sec_epoch,
    ) {
        Ok(()) => (t, r, None),
        Err(why) => (BootTrust::Failed, BootTrustReason::BelowFloor, Some(why)),
    }
}

/// Staged `KERN_{A,B}.TMP` against the sidecar its promoted form would use.
///
/// Called before promotion, so a refusal leaves the live slot binary alone.
/// The third value is the `fw_version` bound into the manifest, or 0. Use
/// that for the floor. The wire header's version is whatever the sender typed.
#[must_use]
pub fn secure_boot_verify_staged_detailed(slot: u8) -> (BootTrust, BootTrustReason, u32) {
    secure_boot_verify_image_detailed_ex(
        secure_boot_tmp_path(slot),
        secure_boot_sig_path(slot),
    )
}

/// Signature of `bin_path` under `sig_path`, without the authenticated version.
/// The boot gate, and slots other than the one being installed.
#[must_use]
pub fn secure_boot_verify_image_detailed(
    bin_path: &[u8],
    sig_path: &[u8],
) -> (BootTrust, BootTrustReason) {
    let (t, r, _fw) = secure_boot_verify_image_detailed_ex(bin_path, sig_path);
    (t, r)
}

/// Both paths are root-relative (`fat32_open`, see `SECURE_BOOT_SIG_PATH_*`).
/// The third value is the manifest's `fw_version`, or 0 unless `Verified`.
/// Length is measured while hashing and checked against the signed
/// `payload_size`, so the caller does not pass a size from BOOTMETA.
#[must_use]
fn secure_boot_verify_image_detailed_ex(
    bin_path: &[u8],
    sig_path: &[u8],
) -> (BootTrust, BootTrustReason, u32) {
    // All-zero key: nothing to check against.
    if azos_crypto::sig::TrustedKeys::is_empty(&crate::trusted_keys()) {
        return (BootTrust::Unverified, BootTrustReason::NoTrustedKey, 0);
    }

    let mut sig_buf = [0u8; SECURE_BOOT_SIG_FILE_MAX];
    let n = read_sig_file(sig_path, &mut sig_buf);
    if n == 0 {
        return (BootTrust::Unverified, BootTrustReason::SignatureAbsent, 0);
    }

    verify_sidecar(&sig_buf[..n], bin_path)
}

/// `sig` over the image at `bin_path`. Shared by the boot gate and the install.
/// Order is shape, signer, length, then the signature (`pure::ota_sidecar_verdict`).
/// The signer id is compared in constant time (`Rsig::names_key`). A byte-wise
/// `!=` would leak the trusted key's id, one byte per boot.
fn verify_sidecar(sig: &[u8], bin_path: &[u8]) -> (BootTrust, BootTrustReason, u32) {
    use crate::pure::{ota_sidecar_verdict, SidecarVerdict};
    match ota_sidecar_verdict(sig, &crate::trusted_keys(), || hash_image_file(bin_path)) {
        SidecarVerdict::Verified(fw) => (BootTrust::Verified, BootTrustReason::Verified, fw),
        SidecarVerdict::Malformed => (BootTrust::Failed, BootTrustReason::SignatureMalformed, 0),
        SidecarVerdict::KeyMismatch => (BootTrust::Failed, BootTrustReason::PubkeyMismatch, 0),
        SidecarVerdict::ImageUnreadable => (BootTrust::Failed, BootTrustReason::ImageUnreadable, 0),
        SidecarVerdict::SizeMismatch => (BootTrust::Failed, BootTrustReason::PayloadSizeMismatch, 0),
        SidecarVerdict::Invalid => (BootTrust::Failed, BootTrustReason::SignatureInvalid, 0),
    }
}

/// Staged `.TMP` against `sig`, the file that arrived with it.
/// The live sidecar still describes the rollback image until promotion.
/// Same verdict and version as [`secure_boot_verify_staged_detailed`].
#[must_use]
pub fn secure_boot_verify_staged_with_sidecar(slot: u8, sig: &[u8]) -> (BootTrust, BootTrustReason, u32) {
    if azos_crypto::sig::TrustedKeys::is_empty(&crate::trusted_keys()) {
        return (BootTrust::Unverified, BootTrustReason::NoTrustedKey, 0);
    }
    verify_sidecar(sig, secure_boot_tmp_path(slot))
}

/// Verdict for every slot this boot is not running, so a bad one is not selected.
///
/// Indexed by `SLOT_A`, `SLOT_B`, `SLOT_R`. `None` for the active slot (the
/// caller already hashed it) and for every slot when the trusted key is all
/// zeros. A dev build must not record verdicts a signed build never agreed with.
///
/// `ota_boot_validate_pure` uses these to refuse a rollback onto an image
/// written into the inactive slot. U-Boot still picks the slot from a file
/// this kernel does not authenticate. That choice belongs to the loader.
///
/// Two extra image reads on an enforced boot, after the active slot is already
/// accepted. `hash_image_file` uses a stack buffer, so there is no shared
/// scratch before SMP.
#[must_use]
pub fn secure_boot_verify_other_slots(
    active_slot: u8,
) -> [Option<(BootTrust, BootTrustReason)>; 3] {
    let mut out = [None, None, None];
    if azos_crypto::sig::TrustedKeys::is_empty(&crate::trusted_keys()) {
        return out;
    }
    for (i, entry) in out.iter_mut().enumerate() {
        let slot = i as u8;
        if slot == active_slot {
            continue;
        }
        *entry = Some(secure_boot_verify_image_detailed(
            secure_boot_bin_path(slot),
            secure_boot_sig_path(slot),
        ));
    }
    out
}

/// What [`secure_boot_steer_to_recovery`] managed after an enforced boot failed.
///
/// Only `Steered` may reset. Anything else halts. Resetting without a
/// persisted, verified recovery target turns a halt you can read into a reset
/// loop, and the flash takes a write every cycle.
#[cfg(feature = "boot-slots")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoverySteer {
    /// BOOTMETA read back as slot R. Reset. `boot.cmd` loads `KERN_R.BIN`.
    Steered,
    /// This boot is already recovery. Pointing R at itself would reset forever.
    AlreadyRecovery,
    /// Slot R has no signature this build trusts. The next boot would fail
    /// too, and the log would blame the wrong slot.
    RecoveryUnverified(BootTrustReason),
    /// The write did not read back. The writer returns `()` and only prints
    /// the failed step, so the readback is the real answer. Resetting on a
    /// dropped steer boots the same state again.
    SteerDidNotPersist,
}

/// Point the next boot at the recovery slot. Does not reset.
///
/// The caller resets, after the console has drained the explanation. On an
/// enforced build it is not allowed to keep running.
///
/// R is checked by signature, not by `ota_verify_slot`. A CRC says the file
/// is intact, not that it is ours. The check does not consult `image_size_r`,
/// so a forged size in BOOTMETA cannot deny recovery.
///
/// Same single-hart context as the boot gate. One more streaming hash, nothing concurrent.
#[cfg(feature = "boot-slots")]
#[must_use]
pub fn secure_boot_steer_to_recovery(active_slot: u8) -> RecoverySteer {
    if active_slot == crate::SLOT_R {
        return RecoverySteer::AlreadyRecovery;
    }

    let (trust, reason) = secure_boot_verify_image_detailed(
        SECURE_BOOT_BIN_PATH_R,
        SECURE_BOOT_SIG_PATH_R,
    );
    if trust != BootTrust::Verified {
        return RecoverySteer::RecoveryUnverified(reason);
    }

    let mut meta = crate::ota_read_boot_meta();
    if meta.refused {
        return if crate::ota_steer_refused_to_recovery() { RecoverySteer::Steered } else { RecoverySteer::SteerDidNotPersist };
    }
    meta.active_slot = crate::SLOT_R;
    crate::ota_write_boot_meta(&meta);

    // The writes are best-effort. A read-only volume, a full one, or a
    // filesystem that is not up yet all return success and change nothing.
    // Read it back. Nothing else touches the volume yet, and a missed write
    // plus a reset is a loop.
    if crate::ota_read_boot_meta().active_slot != crate::SLOT_R {
        return RecoverySteer::SteerDidNotPersist;
    }

    crate::ota_apply_meta(&meta);
    RecoverySteer::Steered
}

/// Signed `fw_version` of the recovery image, when it verifies.
/// A BOOTMETA repair keeps this as the image's own floor.
#[cfg(feature = "boot-slots")]
#[must_use]
pub fn secure_boot_recovery_fw_version() -> Option<u32> {
    let (trust, _, fw) = secure_boot_verify_image_detailed_ex(SECURE_BOOT_BIN_PATH_R, SECURE_BOOT_SIG_PATH_R);
    (trust == BootTrust::Verified).then_some(fw)
}

/// `"verified"`, `"unverified"`, or `"failed"`, for a boot line.
#[must_use] 
pub fn secure_boot_status_str(slot: u8) -> &'static str {
    secure_boot_verify_slot(slot).as_str()
}

#[derive(Clone, Copy, Debug)]
pub struct SecureBootInfo {
    pub trust:   BootTrust,
    pub require: bool,
    pub pubkey:  [u8; SECURE_BOOT_PUBKEY_LEN],
}

#[must_use] 
pub fn secure_boot_info(slot: u8) -> SecureBootInfo {
    SecureBootInfo {
        trust:   secure_boot_verify_slot(slot),
        require: secure_boot_require_signature(),
        pubkey:  SECURE_BOOT_PUBKEY,
    }
}
