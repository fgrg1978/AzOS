// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Whether the policy file's `.SIG` sidecar lets the start-up self-test parse it. Anything short of a verified signature refuses.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signature {
    Verified,
    Absent,
    Bad,
}

/// `sidecar` is the whole `.SIG` file (`None`: it could not be read); a file longer than `sidecar_max` is `Bad`, as is a sidecar `verify` does not accept.
///
/// **Canary.** `policy-unsigned-accepted-canary`: an absent sidecar counts as verified, and `absent_sidecar_refuses_policy` goes red.
pub fn check(sidecar: Option<&[u8]>, sidecar_max: usize, verify: impl FnOnce(&[u8]) -> bool) -> Signature {
    match sidecar {
        None if cfg!(feature = "policy-unsigned-accepted-canary") => Signature::Verified,
        None => Signature::Absent,
        Some(s) if s.len() <= sidecar_max && verify(s) => Signature::Verified,
        Some(_) => Signature::Bad,
    }
}
