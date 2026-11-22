// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Which public keys a release or certifiable image may embed: the policy the
// build scripts of `azos_ota` and `azos_topology` share (`include!`d by both)
// and `tests/host/ota-tests` runs.

use std::path::Path;

/// Why `key` may not anchor a release image. `None` when it may.
///
/// An empty or all-zero key is refused only when `require_key` is set. The
/// image would trust nothing and say nothing about it. A key that matches any
/// other `*_pub.bin` in `keys_dir` is refused too, including the test key and
/// a development key copied under another name. `sign_ota.py` signs with
/// `dev_priv.bin` by default, so trusting that key would accept a default run.
pub fn release_key_refusal(key: &[u8], keys_dir: &Path, require_key: bool) -> Option<String> {
    release_key_refusal_as(key, keys_dir, require_key, "prod_pub.bin")
}

/// [`release_key_refusal`] for the anchor whose fleet file is `own`.
/// Any other `*_pub.bin` with the same bytes is refused, including the other role's fleet key.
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
