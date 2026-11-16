// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Which public keys a release or certifiable image may embed: the policy the
// build scripts of `azos_ota` and `azos_topology` share (`include!`d by both)
// and `tests/host/ota-tests` runs.

use std::path::Path;

/// Why `key` may not be the trust anchor of a release image, `None` when it may.
///
/// * no key, or the all-zero one (the file is missing or empty): the image
///   would trust nothing and boot anything unverified, or refuse every update,
///   without a word. Asked only when `require_key`.
/// * a key whose bytes equal any `*_pub.bin` of `keys_dir` other than the fleet's
///   `prod_pub.bin`: the test key, the development key, a copy under another
///   name. `sign_ota.py` signs with `dev_priv.bin` by default, so an image that
///   trusted `dev_pub.bin` would take anything signed by a default invocation.
pub fn release_key_refusal(key: &[u8], keys_dir: &Path, require_key: bool) -> Option<String> {
    release_key_refusal_as(key, keys_dir, require_key, "prod_pub.bin")
}

/// [`release_key_refusal`] for the anchor whose fleet file is `own` (`prod_pub.bin` for the update
/// key, `module_pub.bin` for the module key): any other `*_pub.bin` with its bytes refuses it, the
/// other role's fleet key too.
pub fn release_key_refusal_as(key: &[u8], keys_dir: &Path, require_key: bool, own: &str) -> Option<String> {
    if cfg!(feature = "update-canary-release-key") {
        return None;
    }
    if key.is_empty() || key.iter().all(|&b| b == 0) {
        return require_key.then(|| {
            "a release image needs the fleet's public key: set PROD_PUBKEY_PATH or install \
             tools/keys/prod_pub.bin (non-zero; tools/sign/check_prod_key.sh checks it)"
                .to_string()
        });
    }
    let mut names: Vec<String> = std::fs::read_dir(keys_dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with("_pub.bin") && n != own)
        .collect();
    names.sort();
    names.into_iter().find_map(|n| {
        std::fs::read(keys_dir.join(&n)).is_ok_and(|k| k == key).then(|| {
            format!("the key's bytes equal tools/keys/{n}, a test or development key or another role's; \
                     a fleet key belongs in tools/keys/{own} or outside tools/keys")
        })
    })
}
