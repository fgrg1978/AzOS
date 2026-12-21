// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The policy file is parsed only after its `.SIG` sidecar verified. A missing, malformed, overlong or wrongly signed sidecar refuses, with the real Ed25519 verifier.

use azos_crypto::ed25519::{public_from_seed, sign_message};
use azos_crypto::sig::{dsig_signature, SigAlg, DSIG_FILE_MAX, DSIG_MAGIC};
use infsrv::policy::{check, Signature};

const SEED: [u8; 32] = [7; 32];
const POLICY: &[u8] = b"GGUF policy bytes";

fn sidecar(seed: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let sig = sign_message(seed, data);
    let mut f = DSIG_MAGIC.to_vec();
    f.extend_from_slice(&SigAlg::CONFIGURED.id().to_le_bytes());
    f.extend_from_slice(&(sig.len() as u16).to_le_bytes());
    f.extend_from_slice(&sig);
    f
}

fn verdict(data: &[u8], sc: Option<&[u8]>) -> Signature {
    let key = public_from_seed(&SEED);
    check(sc, DSIG_FILE_MAX, |s| dsig_signature(s).is_some_and(|sig| SigAlg::CONFIGURED.verify(&key, data, sig)))
}

#[test]
fn signed_policy_verifies() {
    assert_eq!(verdict(POLICY, Some(&sidecar(&SEED, POLICY))), Signature::Verified);
}

/// **Canary.** `policy-unsigned-accepted-canary`: an absent sidecar counts as verified, red.
#[test]
fn absent_sidecar_refuses_policy() {
    assert_eq!(verdict(POLICY, None), Signature::Absent);
}

/// **Canary.** Treat any sidecar `verify` rejects as verified (drop the `verify(s)` guard in `check`): the flipped-file, wrong-key, malformed and truncated rows go red.
#[test]
fn unverified_sidecar_refuses_policy() {
    let good = sidecar(&SEED, POLICY);
    let mut flipped = POLICY.to_vec();
    flipped[3] ^= 1;
    assert_eq!(verdict(&flipped, Some(&good)), Signature::Bad, "the file changed after signing");
    assert_eq!(verdict(POLICY, Some(&sidecar(&[8; 32], POLICY))), Signature::Bad, "another key signed it");
    let mut bad_magic = good.clone();
    bad_magic[0] = b'X';
    assert_eq!(verdict(POLICY, Some(&bad_magic)), Signature::Bad);
    assert_eq!(verdict(POLICY, Some(&good[..good.len() - 1])), Signature::Bad);
    assert_eq!(verdict(POLICY, Some(&[])), Signature::Bad);
}

/// **Canary.** Drop the length bound in `check`: the verifier is asked about the overlong file, which `verify` accepts here, and the row goes red.
#[test]
fn overlong_sidecar_skips_verifier() {
    let long = vec![0u8; DSIG_FILE_MAX + 1];
    assert_eq!(check(Some(&long), DSIG_FILE_MAX, |_| true), Signature::Bad);
    assert_eq!(check(Some(&long[..DSIG_FILE_MAX]), DSIG_FILE_MAX, |_| true), Signature::Verified);
}
