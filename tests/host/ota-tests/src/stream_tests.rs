// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel-only receive's stream (`pure::ota_stream_refused_pure`,
//! `ota_stream_len`, `ota_split_stream`, `ota_sidecar_verdict`): the image's
//! signature file travels after the image (header flag SIGNED), is verified
//! against the staged image, and is not confused with the image's bytes.
//!
//! Canaries (cargo features of this crate): `update-canary-recv-sidecar` takes a
//! stream with no signature where one is required, `update-canary-split-stream`
//! treats the signature file as image bytes, `update-canary-sidecar-verify` accepts a
//! signature that names the key without checking it.

use crate::pure::*;
use azos_crypto::sha256::sha256;
use azos_crypto::sig::{key_id, manifest_message, RsigKind, SigAlg, RSIG_FILE_MAX};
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

fn sidecar(signer: &SigningKey, kind: RsigKind, fw: u32, signed: &[u8], size: usize) -> Vec<u8> {
    let msg = manifest_message(kind, SigAlg::Ed25519, fw, size as u32, &sha256(signed));
    let mut v = b"RSIG".to_vec();
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&64u16.to_le_bytes());
    v.extend_from_slice(&key_id(1, &signer.verifying_key().to_bytes()));
    v.extend_from_slice(&(size as u32).to_le_bytes());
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

/// Where a signature is required the stream has to carry it, before any byte of
/// the image is taken; where it is not, either form is taken. **Canary:**
/// `update-canary-recv-sidecar`.
#[test]
fn a_stream_without_its_signature_is_refused_where_one_is_required() {
    assert!(ota_stream_refused_pure(&header(0), true), "required, none carried");
    assert!(!ota_stream_refused_pure(&header(OTA_FLAG_SIGNED), true), "required, carried");
    assert!(!ota_stream_refused_pure(&header(0), false), "not required, none carried");
    assert!(!ota_stream_refused_pure(&header(OTA_FLAG_SIGNED), false), "not required, carried");
}

/// The stream is the image and, with the flag, exactly one signature file; the
/// receiver cuts it at the image's end however the TCP segments fall. **Canary:**
/// `update-canary-split-stream`.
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

/// The signature that arrived is checked against the image that was staged, by
/// the trusted key, for a kernel: another key, other bytes, another payload kind,
/// a cut image, and a file that is no signature each get their own verdict, and
/// the image is read only when the file has the right shape and names the key.
/// **Canary:** `update-canary-sidecar-verify`.
#[test]
fn the_staged_image_is_judged_by_the_signature_that_came_with_it() {
    let img = image(2048);
    let good = sidecar(&key(), RsigKind::Kernel, 9, &img, img.len());
    assert_eq!(good.len(), RSIG_FILE_MAX);
    let pk = pubkey();
    let judge = |sig: &[u8], staged: &[u8]| ota_sidecar_verdict(sig, &pk, || digest_of(staged));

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
    let v = ota_sidecar_verdict(&sidecar(&other, RsigKind::Kernel, 9, &img, img.len()), &pk, || {
        read = true;
        digest_of(&img)
    });
    assert_eq!((v, read), (SidecarVerdict::KeyMismatch, false), "a stranger's signature costs no hash of the image");
    assert_eq!(ota_sidecar_verdict(&good, &pk, || None), SidecarVerdict::ImageUnreadable);
}
