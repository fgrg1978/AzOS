// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::topo_rows::dsig;
use azos_topology::{verify_signature, VerifyError, SIDECAR_MAX};

#[test]
fn zero_signature_rejected() {
    let toml = b"[task.a]\ncaps = []\n";
    let key = [0u8; 32];
    let r = verify_signature(toml, &dsig([0u8; 64]), &key);
    assert_eq!(r, Err(VerifyError::InvalidSignature));
}

/// A sidecar is a `DSIG` of the device's algorithm, whole: the magic, the
/// algorithm id, the signature length, the signature, and nothing else.
#[test]
fn a_sidecar_that_is_not_a_dsig_of_the_device_is_caught() {
    let toml = b"[task.a]\n";
    let key = [0u8; 32];
    let good = dsig([0u8; 64]);
    assert_eq!(good.len(), SIDECAR_MAX);
    // The bare signature of the format before the algorithm id.
    assert_eq!(verify_signature(toml, &[0u8; 64], &key), Err(VerifyError::BadSidecar));
    assert_eq!(verify_signature(toml, &[0u8; 30], &key), Err(VerifyError::BadSidecar));
    assert_eq!(verify_signature(toml, &[], &key), Err(VerifyError::BadSidecar));
    // Cut, and extended.
    assert_eq!(verify_signature(toml, &good[..good.len() - 1], &key), Err(VerifyError::BadSidecar));
    let mut longer = good.clone();
    longer.push(0);
    assert_eq!(verify_signature(toml, &longer, &key), Err(VerifyError::BadSidecar));
    // Another algorithm's id (ML-DSA-65, SLH-DSA, reserved, unknown), or a length it has not.
    for alg in [0u16, 2, 3, 4, 0xFFFF] {
        let mut f = good.clone();
        f[4..6].copy_from_slice(&alg.to_le_bytes());
        assert_eq!(verify_signature(toml, &f, &key), Err(VerifyError::BadSidecar), "algorithm {alg}");
    }
    for len in [0u16, 63, 65, 3309] {
        let mut f = good.clone();
        f[6..8].copy_from_slice(&len.to_le_bytes());
        assert_eq!(verify_signature(toml, &f, &key), Err(VerifyError::BadSidecar), "sig_len {len}");
    }
    // Another algorithm's whole shape: ML-DSA-65's id, signature length and bytes.
    let mut ml = good.clone();
    ml[4..6].copy_from_slice(&2u16.to_le_bytes());
    ml[6..8].copy_from_slice(&3309u16.to_le_bytes());
    ml.resize(8 + 3309, 0);
    assert_eq!(verify_signature(toml, &ml, &key), Err(VerifyError::BadSidecar), "ML-DSA-65 on an Ed25519 device");
    let mut f = good;
    f[0] = b'X';
    assert_eq!(verify_signature(toml, &f, &key), Err(VerifyError::BadSidecar), "magic");
}

#[test]
fn wrong_key_size_caught() {
    let toml = b"[task.a]\n";
    let r = verify_signature(toml, &dsig([0u8; 64]), &[0u8; 16]);
    assert_eq!(r, Err(VerifyError::BadKeyLen));
}
