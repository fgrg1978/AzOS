// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Signature file follows the image (`SIGNED`), checked against the staged bytes.
//! Canaries: `update-canary-recv-sidecar` accepts no signature where one is required;
//! `update-canary-split-stream` treats the signature file as image bytes;
//! `update-canary-sidecar-verify` accepts a signature naming the key, unchecked.

use crate::pure::*;
use azos_crypto::sha256::sha256;
use azos_crypto::sig::{key_id, manifest_message, RsigKind, SigAlg, RSIG_FILE_MAX, RSIG_MAGIC};
use ed25519_dalek::{Signer, SigningKey};

fn key() -> SigningKey {
    SigningKey::from_bytes(&[0x42; 32])
}

fn pubkey() -> [u8; 32] {
    key().verifying_key().to_bytes()
}

fn header(flags: u8) -> OtaHeader {
    OtaHeader { header_version: OTA_HEADER_VERSION, image_size: 1000, image_crc32: 0, fw_version: 3, platform_id: OTA_PLATFORM_QEMU, flags }
}

pub(super) fn sidecar(signer: &SigningKey, kind: RsigKind, fw: u32, signed: &[u8], size: usize) -> Vec<u8> {
    let alg = SigAlg::Ed25519;
    let size = u32::try_from(size).expect("image size fits the RSIG field");
    let msg = manifest_message(kind, alg, fw, size, &sha256(signed));
    let mut v = RSIG_MAGIC.to_vec();
    v.extend_from_slice(&alg.id().to_le_bytes());
    v.extend_from_slice(&(alg.sig_len() as u16).to_le_bytes());
    v.extend_from_slice(&key_id(alg.id(), &signer.verifying_key().to_bytes()));
    v.extend_from_slice(&size.to_le_bytes());
    v.extend_from_slice(&fw.to_le_bytes());
    v.extend_from_slice(&signer.sign(&msg).to_bytes());
    v
}

fn image(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + 7) as u8).collect()
}

fn digest_of(img: &[u8]) -> Option<(azos_crypto::sha256::Digest, u32)> {
    Some((sha256(img), img.len() as u32))
}

/// Refuse a required-but-absent signature before image bytes are taken. **Canary:** `update-canary-recv-sidecar`.
#[test]
fn a_stream_without_its_signature_is_refused_where_one_is_required() {
    assert!(ota_stream_refused_pure(&header(0), true), "required, none carried");
    assert!(!ota_stream_refused_pure(&header(OTA_FLAG_SIGNED), true), "required, carried");
    assert!(!ota_stream_refused_pure(&header(0), false), "not required, none carried");
    assert!(!ota_stream_refused_pure(&header(OTA_FLAG_SIGNED), false), "not required, carried");
}

/// The cut is the image length, not the TCP chunk. **Canary:** `update-canary-split-stream`.
#[test]
fn the_signature_file_is_split_from_the_image_however_the_chunks_fall() {
    assert_eq!(ota_stream_len(&header(0), RSIG_FILE_MAX), 1000);
    assert_eq!(ota_stream_len(&header(OTA_FLAG_SIGNED), RSIG_FILE_MAX), 1000 + RSIG_FILE_MAX);

    let img = image(1000);
    let sig = sidecar(&key(), RsigKind::Kernel, 3, &img, img.len());
    let mut wire = img.clone();
    wire.extend_from_slice(&sig);
    for chunk in [1usize, 7, 111, 112, 500, 1000, 1001, 4096] {
        let (mut file, mut tail, mut image_left) = (Vec::new(), Vec::new(), img.len());
        for piece in wire.chunks(chunk) {
            let (to_file, to_sig) = ota_split_stream(image_left, piece.len());
            file.extend_from_slice(&piece[..to_file]);
            tail.extend_from_slice(&piece[to_file..piece.len()]);
            assert_eq!(to_file + to_sig, piece.len());
            image_left -= to_file;
        }
        assert_eq!(file, img, "chunk {chunk}: the file holds the image alone");
        assert_eq!(tail, sig, "chunk {chunk}: the tail is the signature file");
    }
}

/// Hash the staged image only when the file names the trusted key. **Canary:** `update-canary-sidecar-verify`.
#[test]
fn the_staged_image_is_judged_by_the_signature_that_came_with_it() {
    let img = image(2048);
    let good = sidecar(&key(), RsigKind::Kernel, 9, &img, img.len());
    assert_eq!(good.len(), RSIG_FILE_MAX);
    let pk = pubkey();
    let judge = |sig: &[u8], staged: &[u8]| ota_sidecar_verdict(SLOT_B, sig, &pk, || digest_of(staged));

    assert_eq!(judge(&good, &img), SidecarVerdict::Verified(9));

    let other = SigningKey::from_bytes(&[0x43; 32]);
    assert_eq!(judge(&sidecar(&other, RsigKind::Kernel, 9, &img, img.len()), &img), SidecarVerdict::KeyMismatch);
    assert_eq!(judge(&sidecar(&key(), RsigKind::Livepatch, 9, &img, img.len()), &img), SidecarVerdict::Invalid);
    let mut elsewhere = img.clone();
    elsewhere[5] ^= 1;
    assert_eq!(judge(&good, &elsewhere), SidecarVerdict::Invalid, "other bytes of the same size");
    assert_eq!(judge(&good, &img[..2000]), SidecarVerdict::SizeMismatch, "a cut image");
    let mut flipped = good.clone();
    flipped[RSIG_FILE_MAX - 1] ^= 1;
    assert_eq!(judge(&flipped, &img), SidecarVerdict::Invalid, "one bit of the signature");
    assert_eq!(judge(&good[..60], &img), SidecarVerdict::Malformed);
    assert_eq!(judge(&[0u8; RSIG_FILE_MAX], &img), SidecarVerdict::Malformed);

    let mut read = false;
    let v = ota_sidecar_verdict(SLOT_B, &sidecar(&other, RsigKind::Kernel, 9, &img, img.len()), &pk, || {
        read = true;
        digest_of(&img)
    });
    assert_eq!((v, read), (SidecarVerdict::KeyMismatch, false), "a stranger's signature costs no hash of the image");
    assert_eq!(ota_sidecar_verdict(SLOT_B, &good, &pk, || None), SidecarVerdict::ImageUnreadable);
}

/// The signature names the role. The recovery slot takes no ordinary kernel, however old, and an ordinary slot, staged or
/// running, takes no recovery one. **Mutants** `recovery-role-ordinary-taken`, `recovery-role-anywhere`, `recovery-role-unnamed`: red.
#[test]
fn recovery_slot_takes_own_role() {
    let img = image(2048);
    let judge = |slot, kind, fw| ota_sidecar_verdict(slot, &sidecar(&key(), kind, fw, &img, img.len()), &pubkey(), || digest_of(&img));
    for fw in [0, 1, 9] {
        assert_eq!(judge(SLOT_R, RsigKind::Recovery, fw), SidecarVerdict::Verified(fw));
        assert_eq!(judge(SLOT_R, RsigKind::Kernel, fw), SidecarVerdict::OtherRole, "version {fw}");
        for slot in [SLOT_A, SLOT_B] {
            assert_eq!(judge(slot, RsigKind::Kernel, fw), SidecarVerdict::Verified(fw));
            assert_eq!(judge(slot, RsigKind::Recovery, fw), SidecarVerdict::OtherRole, "slot {slot}");
        }
    }
    for slot in [SLOT_A, SLOT_R] {
        assert_eq!(judge(slot, RsigKind::Module, 1), SidecarVerdict::Invalid, "no role at all");
    }
}

/// The role comes from the slot the caller asks about, at the boot gate, for a staged image and for the way to recovery.
/// **Mutants** `recovery-role-slot-dropped`, `recovery-role-gate-as-ordinary`, `recovery-role-staged-as-recovery`,
/// `key-retire-other-slot`: red.
#[test]
fn every_gate_judges_by_slot() {
    let gate = include_str!("../../../../crates/core/ota/src/secure_boot.rs");
    assert_eq!(gate.matches("ota_sidecar_verdict(").count(), 1, "a second verifier");
    for call in [
        "match ota_sidecar_verdict(slot, sig, ",
        "SidecarFile::Bytes(n) => verify_sidecar(slot, &sig_buf[..n], image)",
        "verify_sidecar(slot, sig, || hash_image_file(secure_boot_tmp_path(slot)))",
        "let (t, r, fw) = verify_signed_image(slot, || {",
        "verify_signed_image(slot, || hash_image_file(bin_path))",
        "let (trust, reason) = secure_boot_verify_slot_detailed(crate::SLOT_R);",
    ] {
        assert_eq!(gate.matches(call).count(), 1, "{call}");
    }
    let keys = include_str!("../../../../crates/core/ota/src/keyset_dev.rs");
    assert!(keys.contains("    crate::secure_boot::hash_slot_image(crate::SLOT_R)\n") && keys.matches("image: &hash_recovery }").count() == 2, "a key is retired by another slot's image");
}

/// `sign_ota.py --recovery` signs for the recovery slot, and without it for an ordinary one. Skipped, and says so, where
/// python3 or its `cryptography` package is missing. **Mutant** `recovery-role-unsigned`: red.
#[test]
fn signing_step_names_the_role() {
    let img = image(300);
    let dir = std::env::temp_dir().join(format!("azos-sign-role-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("key.bin"), [0x42; 32]).unwrap();
    std::fs::write(dir.join("kern.bin"), &img).unwrap();
    let tool = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tools/sign/sign_ota.py");
    let runs = std::process::Command::new("python3").args(["-c", "import cryptography"]).output().is_ok_and(|o| o.status.success());
    for (role, slot, other) in [(None, SLOT_A, SLOT_R), (Some("--recovery"), SLOT_R, SLOT_A)] {
        if !runs {
            eprintln!("skipped: python3 + cryptography not available");
            break;
        }
        let out = std::process::Command::new("python3").arg(&tool).args(role)
            .args(["kern.bin", "--fw-version", "4", "--priv", "key.bin", "--out", "kern.sig"]).current_dir(&dir).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let sig = std::fs::read(dir.join("kern.sig")).unwrap();
        let judge = |slot| ota_sidecar_verdict(slot, &sig, &pubkey(), || digest_of(&img));
        assert_eq!((judge(slot), judge(other)), (SidecarVerdict::Verified(4), SidecarVerdict::OtherRole), "{role:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A slot whose sidecar cannot be read is not an unsigned slot: its verdict is a failure, not `Unverified`.
/// Canary `update-canary-sidecar-unread`.
#[test]
fn unread_sidecar_is_not_unsigned() {
    assert_eq!(ota_sidecar_read(FileRead::Unreadable), SidecarFile::Unreadable);
    assert_eq!(ota_sidecar_read(FileRead::Absent), SidecarFile::Absent);
    assert_eq!(ota_sidecar_read(FileRead::Read(0)), SidecarFile::Absent);
    assert_eq!(ota_sidecar_read(FileRead::Read(80)), SidecarFile::Bytes(80));
}
