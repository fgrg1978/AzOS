// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Shared policy, `include!`d by the `azos_ota` and `azos_topology` build scripts.

use std::path::Path;

/// Returns a reason to reject an empty or all-zero key when `require_key` is set, or a nonzero key whose bytes
/// match another `*_pub.bin` in `keys_dir`. The fleet's own file is `prod_pub.bin`.
pub fn release_key_refusal(key: &[u8], keys_dir: &Path, require_key: bool) -> Option<String> {
    release_key_refusal_as(key, keys_dir, require_key, "prod_pub.bin")
}

/// [`release_key_refusal`] for fleet file `own`. Any other `*_pub.bin` with the same bytes is refused, including the
/// other role's key.
pub fn release_key_refusal_as(key: &[u8], keys_dir: &Path, require_key: bool, own: &str) -> Option<String> {
    if cfg!(feature = "update-canary-release-key") {
        return None;
    }
    if key.is_empty() || key.iter().all(|&b| b == 0) {
        return require_key.then(|| {
            let (what, var) = if own == "root_pub.bin" {
                ("a release image with key rotation needs the rotation root key", "ROOT_PUBKEY_PATH")
            } else {
                ("a release image needs the fleet's public key", "PROD_PUBKEY_PATH")
            };
            format!("{what}: set {var} or install tools/keys/{own} (non-zero; tools/sign/check_prod_key.sh checks it)")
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
