// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Signed system sets, built byte by byte without the module under test and signed with a key of the suite's own.

use crate::pure::OTA_PLATFORM_QEMU;
use azos_crypto::sha256::sha256;
use azos_crypto::sig::{key_id, manifest_message, RsigKind, SigAlg, RSIG_MAGIC};
use ed25519_dalek::{Signer, SigningKey};

pub fn sidecar(signer: &SigningKey, kind: RsigKind, fw: u32, signed: &[u8], size: usize) -> Vec<u8> {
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

pub fn signer() -> SigningKey {
    SigningKey::from_bytes(&[0x42; 32])
}

pub fn pubkey() -> [u8; 32] {
    signer().verifying_key().to_bytes()
}

pub fn data(seed: u32, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i as u32).wrapping_mul(2654435761).wrapping_add(seed) as u8).collect()
}

#[derive(Clone)]
pub struct PartSpec {
    pub kind: u8,
    pub name: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone)]
pub struct Spec {
    pub epoch: u32,
    pub fw: u32,
    pub platform: u8,
    pub issued: u32,
    pub expires: u32,
    /// The algorithm id the head names, and the signature length it declares.
    pub alg: u16,
    pub sig_len: u16,
    pub parts: Vec<PartSpec>,
}

pub const ISSUED: u32 = 1_800_000_000;
pub const DAY: u32 = 86_400;
pub const MONTH: u32 = 30 * DAY;

pub fn part(kind: u8, name: &str, bytes: Vec<u8>) -> PartSpec {
    PartSpec { kind, name: name.to_string(), bytes }
}

pub fn kernel_sig(fw: u32, kernel: &[u8]) -> Vec<u8> {
    sidecar(&signer(), RsigKind::Kernel, fw, kernel, kernel.len())
}

/// A complete, valid set. Its bytes depend on the epoch, so two epochs differ in
/// every part.
pub fn spec(epoch: u32, fw: u32) -> Spec {
    let k = data(epoch, 9000);
    Spec {
        epoch,
        fw,
        platform: OTA_PLATFORM_QEMU,
        issued: ISSUED,
        expires: ISSUED + MONTH,
        alg: 1,
        sig_len: 64,
        parts: vec![
            part(1, "KERN.BIN", k.clone()),
            part(2, "KERN.SIG", kernel_sig(fw, &k)),
            part(3, "CAPS.TOM", data(epoch + 1, 3000)),
            part(3, "CAPS.SIG", data(epoch + 2, 64)),
            part(3, "SCHED.TOM", data(epoch + 3, 700)),
            part(4, "CONFIG.INI", data(epoch + 4, 300)),
            part(4, "CONFIG.SIG", data(epoch + 5, 64)),
            part(5, "COMPCLI.ELF", data(epoch + 6, 20000)),
            part(5, "GPIO.ELF", data(epoch + 7, 5000)),
        ],
    }
}

pub fn body(s: &Spec) -> Vec<u8> {
    let mut b = b"AZUM".to_vec();
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&s.alg.to_le_bytes());
    b.extend_from_slice(&s.epoch.to_le_bytes());
    b.extend_from_slice(&s.fw.to_le_bytes());
    b.push(s.platform);
    b.extend_from_slice(&[0, 0, 0]);
    b.extend_from_slice(&(s.parts.len() as u16).to_le_bytes());
    b.extend_from_slice(&s.sig_len.to_le_bytes());
    b.extend_from_slice(&s.issued.to_le_bytes());
    b.extend_from_slice(&s.expires.to_le_bytes());
    for p in &s.parts {
        b.push(p.kind);
        b.extend_from_slice(&[0, 0, 0]);
        b.extend_from_slice(&(p.bytes.len() as u32).to_le_bytes());
        let mut name = [0u8; 12];
        name[..p.name.len()].copy_from_slice(p.name.as_bytes());
        b.extend_from_slice(&name);
        b.extend_from_slice(&sha256(&p.bytes));
    }
    b
}

pub fn manifest_with(s: &Spec, key: &SigningKey) -> Vec<u8> {
    let mut b = body(s);
    let mut msg = b"AZOS-SYSUPDATE-V1\0".to_vec();
    msg.extend_from_slice(&b);
    b.extend_from_slice(&key.sign(&msg).to_bytes());
    b
}

pub fn bundle_with(s: &Spec, key: &SigningKey) -> Vec<u8> {
    let mut b = manifest_with(s, key);
    for p in &s.parts {
        b.extend_from_slice(&p.bytes);
    }
    b
}

pub fn bundle(s: &Spec) -> Vec<u8> {
    bundle_with(s, &signer())
}
