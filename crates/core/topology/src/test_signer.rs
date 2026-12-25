// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The TEST key (`tools/keys/test_pub.bin`) as a package signer. A development build (`dev-key`, not
//! `BUILD_TYPE_RELEASE` or `BUILD_TYPE_CERTIFIABLE`) whose topology key is the TEST key too names it in the built-in
//! topology; every other build refuses a topology that names it, by its key id, whatever the signer is called.

use azos_crypto::sig::{key_id, SigAlg, KEY_LEN};

use crate::types::{SignerSpec, Topology};

#[allow(missing_docs, reason = "the generated file has no doc comments, which `#![deny(missing_docs)]` requires")]
mod generated {
    include!(concat!(env!("OUT_DIR"), "/test_signer.rs"));
}

/// Does this build trust the TEST key as a package signer?
pub const TRUSTED: bool = generated::TEST_SIGNER_TRUSTED;

/// The name the built-in topology gives the TEST signer.
pub const NAME: &[u8] = b"test";

/// The TEST key's id as a `[signer.NAME]` `key_id`; `None` when the clone has no TEST key.
pub fn key_id_of_test() -> Option<[u8; 32]> {
    let key = generated::TEST_SIGNER_PUBKEY_BYTES;
    (key.len() == KEY_LEN).then(|| key_id(SigAlg::CONFIGURED.id(), key))
}

/// May a topology name `id` as a package signer? Any key but the TEST one; that one only where it is `trusted`. A build that does
/// not know the TEST key (`test` is `None`) cannot tell it from another, so it admits none.
pub fn allowed(id: &[u8; 32], test: Option<[u8; 32]>, trusted: bool) -> bool {
    trusted || cfg!(feature = "test-signer-anyone-canary") || test.is_some_and(|t| t != *id)
}

/// Who the packages of a device are admitted against, as the boot says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Voice {
    /// The topology declares no package volume.
    NoVolume,
    /// The kernel and the installer admit packages against a signed topology only, and this one is built in.
    BuiltIn,
    /// The signed topology names no signer: no package installs.
    NoSigner,
    /// It names this many signers, the TEST key among them.
    WithTest(usize),
    /// It names this many signers, none of them the TEST key.
    Named(usize),
}

/// [`Voice`] of `topo`, installed from signed files when `signed`, with the TEST key's id `test`.
pub fn voice(topo: &Topology<'_>, signed: bool, test: Option<[u8; 32]>) -> Voice {
    if !topo.volumes().iter().any(|v| v.mount.as_bytes() == crate::builder::PKG_MOUNT) {
        return Voice::NoVolume;
    }
    if !signed {
        return Voice::BuiltIn;
    }
    let signers: &[SignerSpec<'_>] = topo.signers();
    match signers.len() {
        0 => Voice::NoSigner,
        n if signers.iter().any(|s| test.as_ref() == Some(&s.key_id)) => Voice::WithTest(n),
        n => Voice::Named(n),
    }
}
