// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Sidecar `RSIG` of a slot image. CRC-32 stays in the header so an old image still boots.
//! An all-zero key is no trusted key. A missing file is `Unverified`, and fatal when `REQUIRE_SIG` is set.

use crate::boot_trust::{BootTrust, REQUIRE_SIG};
use crate::pure::SidecarFile;
use azos_crypto::sha256::Sha256;
use azos_crypto::sig::{key_array, KEY_LEN, RSIG_FILE_MAX};

/// Public key length in bytes, for the configured algorithm.
pub const SECURE_BOOT_PUBKEY_LEN: usize = KEY_LEN;

/// Root-relative. `fat32_open` treats a `/fat` prefix as a directory name.
pub const SECURE_BOOT_SIG_PATH_A: &[u8] = b"/KERN_A.SIG";
pub const SECURE_BOOT_SIG_PATH_B: &[u8] = b"/KERN_B.SIG";
/// Recovery signature. Written at flash time, never by OTA.
pub const SECURE_BOOT_SIG_PATH_R: &[u8] = b"/KERN_R.SIG";

/// Root-relative image path for `fat32_open`. VFS names stay `/fat`-prefixed.
pub const SECURE_BOOT_BIN_PATH_A: &[u8] = b"/KERN_A.BIN";
pub const SECURE_BOOT_BIN_PATH_B: &[u8] = b"/KERN_B.BIN";
pub const SECURE_BOOT_BIN_PATH_R: &[u8] = b"/KERN_R.BIN";

/// Staging image checked before promotion so a failed verification preserves the inactive image.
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

/// Staging path for `slot`. Recovery has none, so anything but B is A.
#[must_use]
pub fn secure_boot_tmp_path(slot: u8) -> &'static [u8] {
    match slot {
        crate::SLOT_B => SECURE_BOOT_TMP_PATH_B,
        _             => SECURE_BOOT_TMP_PATH_A,
    }
}

/// Largest sidecar we will read: one `RSIG`, plus slack for padding.
pub const SECURE_BOOT_SIG_FILE_MAX: usize = RSIG_FILE_MAX + 16;

/// Hash chunk. The manifest signs the digest, so the image stays on disk.
pub const SECURE_BOOT_READ_CHUNK_SIZE: usize = 4096;

// All zeros: no trusted key, so every signature stays `Unverified`.

include!(concat!(env!("OUT_DIR"), "/secure_boot_pubkey.rs"));

/// Only this key may sign a record that changes the update key set. All zeros: no record is accepted.
#[cfg(feature = "key-rotation")]
pub static ROOT_PUBKEY: [u8; SECURE_BOOT_PUBKEY_LEN] = key_array(ROOT_PUBKEY_BYTES);

/// Anchor for native `.az` modules, distinct from the update key. All zeros: no module verifies.
pub static MODULE_PUBKEY: [u8; SECURE_BOOT_PUBKEY_LEN] = key_array(MODULE_PUBKEY_BYTES);

/// Trusted update key. A production link can override the `.secure_boot_pubkey` section.
#[no_mangle]
#[link_section = ".secure_boot_pubkey"]
pub static SECURE_BOOT_PUBKEY: [u8; SECURE_BOOT_PUBKEY_LEN] =
    key_array(SECURE_BOOT_PUBKEY_BYTES);

/// Why a slot was not `Verified`. Boot policy reads [`BootTrust`], not this string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootTrustReason {
    /// Nothing to report.
    Verified,
    /// Embedded key is all zeros. Dev build, no signing key.
    NoTrustedKey,
    /// No readable `.SIG` for this slot.
    SignatureAbsent,
    /// The volume does not say whether the slot is signed. Not the same as unsigned.
    SignatureUnreadable,
    /// Not an `RSIG` of the configured algorithm.
    SignatureMalformed,
    /// Signer id is not the trusted key's.
    PubkeyMismatch,
    /// The kernel image could not be read.
    ImageUnreadable,
    /// On-disk length is not the signed `payload_size`, checked before the signature.
    PayloadSizeMismatch,
    /// Signature does not hold over the image.
    SignatureInvalid,
    /// Signature holds, but the version or epoch is below a floor. An older image was restored.
    BelowFloor,
    /// The loader omitted the required slot, so the boot gate cannot identify the running image.
    LoaderSlot,
}

impl BootTrustReason {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            BootTrustReason::Verified            => "verified",
            BootTrustReason::NoTrustedKey         => "no trusted signing key embedded (dev build)",
            BootTrustReason::SignatureAbsent      => "signature file absent",
            BootTrustReason::SignatureUnreadable  => "signature file unreadable from disk",
            BootTrustReason::SignatureMalformed   => "signature file malformed",
            BootTrustReason::PubkeyMismatch       => "signature key does not match trusted key",
            BootTrustReason::ImageUnreadable      => "kernel image unreadable from disk",
            BootTrustReason::PayloadSizeMismatch  =>
                "image size on disk does not match the signed manifest's payload_size",
            BootTrustReason::SignatureInvalid     => "signature invalid for image contents",
            BootTrustReason::BelowFloor           => "signed version or epoch below the anti-rollback floor",
            BootTrustReason::LoaderSlot           => "the loader did not report the required boot slot",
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

/// Digest and length of the image at `path`, or `None` if it could not be read. The manifest signs the digest.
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
        let Ok(n) = fat32_read(file, &mut chunk) else {
            let _ = fat32_close(file);
            return None;
        };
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

#[cfg(feature = "boot-slots")]
pub(crate) fn hash_slot_image(slot: u8) -> Option<(azos_crypto::sha256::Digest, u32)> {
    hash_image_file(secure_boot_bin_path(slot))
}

/// Signature verdict for `slot`'s kernel image.
#[must_use]
pub fn secure_boot_verify_slot(slot: u8) -> BootTrust {
    secure_boot_verify_slot_detailed(slot).0
}

// REQ-006
/// [`secure_boot_verify_slot`] plus the reason for the console.
#[must_use]
pub fn secure_boot_verify_slot_detailed(slot: u8) -> (BootTrust, BootTrustReason) {
    let (t, r, _fw) = secure_boot_verify_image_detailed_ex(
        secure_boot_bin_path(slot),
        secure_boot_sig_path(slot),
    );
    (t, r)
}

/// [`secure_boot_verify_slot_detailed`], then the floors in `meta`.
/// A signed older image copied onto the volume never goes through install.
#[must_use]
pub fn secure_boot_verify_slot_floored(
    slot: u8,
    meta: &crate::BootMeta,
) -> (BootTrust, BootTrustReason, Option<crate::pure::BootFloorRefusal>) {
    let (t, r, fw) = verify_signed_image(secure_boot_sig_path(slot), || {
        #[cfg(feature = "boot-slots")]
        if let Some(image) = crate::slots::take_boot_set_image(slot) {
            return Some(image);
        }
        hash_image_file(secure_boot_bin_path(slot))
    });
    if t != BootTrust::Verified {
        return (t, r, None);
    }
    match crate::pure::ota_boot_floor_pure(
        slot, fw, meta.slot_sec_epoch(slot), meta.min_fw_version, meta.min_sec_epoch,
    ) {
        Ok(()) => {
            #[cfg(feature = "boot-slots")]
            crate::slots::retain_verified_fw(slot, fw);
            (t, r, None)
        }
        Err(why) => (BootTrust::Failed, BootTrustReason::BelowFloor, Some(why)),
    }
}

/// Staged `.TMP` against the sidecar its promoted form would use, before promotion.
/// The third value is the manifest `fw_version`. The wire header's version is whatever the sender typed.
#[must_use]
pub fn secure_boot_verify_staged_detailed(slot: u8) -> (BootTrust, BootTrustReason, u32) {
    secure_boot_verify_image_detailed_ex(
        secure_boot_tmp_path(slot),
        secure_boot_sig_path(slot),
    )
}

/// Signature of `bin_path` under `sig_path`, without the authenticated version.
#[must_use]
pub fn secure_boot_verify_image_detailed(
    bin_path: &[u8],
    sig_path: &[u8],
) -> (BootTrust, BootTrustReason) {
    let (t, r, _fw) = secure_boot_verify_image_detailed_ex(bin_path, sig_path);
    (t, r)
}

/// Both paths are root-relative. The third value is the manifest `fw_version`, or 0 unless `Verified`.
/// Length is measured while hashing and checked against the signed `payload_size`, not a size from BOOTMETA.
#[must_use]
fn secure_boot_verify_image_detailed_ex(
    bin_path: &[u8],
    sig_path: &[u8],
) -> (BootTrust, BootTrustReason, u32) {
    verify_signed_image(sig_path, || hash_image_file(bin_path))
}

fn verify_signed_image(
    sig_path: &[u8],
    image: impl FnOnce() -> Option<(azos_crypto::sha256::Digest, u32)>,
) -> (BootTrust, BootTrustReason, u32) {
    // All-zero key: nothing to check against.
    if azos_crypto::sig::TrustedKeys::is_empty(&crate::trusted_keys()) {
        return (BootTrust::Unverified, BootTrustReason::NoTrustedKey, 0);
    }

    let mut sig_buf = [0u8; SECURE_BOOT_SIG_FILE_MAX];
    // Padding may follow the `RSIG`.
    match crate::pure::ota_sidecar_read(crate::root_file::read_root_file(sig_path, &mut sig_buf)) {
        SidecarFile::Bytes(n) => verify_sidecar(&sig_buf[..n], image),
        SidecarFile::Absent => (BootTrust::Unverified, BootTrustReason::SignatureAbsent, 0),
        SidecarFile::Unreadable => (BootTrust::Failed, BootTrustReason::SignatureUnreadable, 0),
    }
}

/// Shape, then signer, then length, then the signature. The signer id is compared in constant time.
/// A byte-wise compare would leak the trusted key's id.
fn verify_sidecar(sig: &[u8], image: impl FnOnce() -> Option<(azos_crypto::sha256::Digest, u32)>) -> (BootTrust, BootTrustReason, u32) {
    use crate::pure::{ota_sidecar_verdict, SidecarVerdict};
    match ota_sidecar_verdict(sig, &crate::trusted_keys(), image) {
        SidecarVerdict::Verified(fw) => (BootTrust::Verified, BootTrustReason::Verified, fw),
        SidecarVerdict::Malformed => (BootTrust::Failed, BootTrustReason::SignatureMalformed, 0),
        SidecarVerdict::KeyMismatch => (BootTrust::Failed, BootTrustReason::PubkeyMismatch, 0),
        SidecarVerdict::ImageUnreadable => (BootTrust::Failed, BootTrustReason::ImageUnreadable, 0),
        SidecarVerdict::SizeMismatch => (BootTrust::Failed, BootTrustReason::PayloadSizeMismatch, 0),
        SidecarVerdict::Invalid => (BootTrust::Failed, BootTrustReason::SignatureInvalid, 0),
    }
}

/// Staged `.TMP` against the `sig` that arrived with it. The live sidecar still describes the rollback image.
#[must_use]
pub fn secure_boot_verify_staged_with_sidecar(slot: u8, sig: &[u8]) -> (BootTrust, BootTrustReason, u32) {
    if azos_crypto::sig::TrustedKeys::is_empty(&crate::trusted_keys()) {
        return (BootTrust::Unverified, BootTrustReason::NoTrustedKey, 0);
    }
    verify_sidecar(sig, || hash_image_file(secure_boot_tmp_path(slot)))
}

/// Other slots, so a bad one is not selected. `None` for the active slot and when the key is all zeros.
/// The loader still picks the slot from a file this kernel does not authenticate.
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

/// What a steer to recovery managed. Only `Steered` may reset. Anything else halts, or a reset loops and wears the
/// flash.
#[cfg(feature = "boot-slots")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoverySteer {
    /// BOOTMETA read back as slot R. The loader then loads `KERN_R.BIN`.
    Steered,
    /// This boot is already recovery. Pointing R at itself would reset forever.
    AlreadyRecovery,
    /// Slot R is not trusted. The next boot would fail too, blamed on the wrong slot.
    RecoveryUnverified(BootTrustReason),
    /// The boot selection or its loader projection did not persist.
    SteerDidNotPersist,
}

/// Point the next boot at recovery. Does not reset.
/// R is checked by signature, not CRC or `image_size_r`, so a forged size cannot deny it.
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

    if crate::slots::persist_recovery_steer() {
        RecoverySteer::Steered
    } else {
        RecoverySteer::SteerDidNotPersist
    }
}

/// Signed `fw_version` of recovery when it verifies, so a BOOTMETA repair can keep that floor.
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
        require: REQUIRE_SIG,
        pubkey:  SECURE_BOOT_PUBKEY,
    }
}
