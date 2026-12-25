// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `include!`d by the build script and, by path, by the topology tests.

/// Does the build trust the TEST key as a package signer? Only a development build (`dev_key`, not `release`) whose topology key is
/// the TEST key too, by its bytes: the key may come from a path that names the same file. `Err`: a release build that has no TEST key
/// to refuse.
pub fn trusts_test_signer(dev_key: bool, release: bool, topology_key: &[u8], test_key: &[u8]) -> Result<bool, &'static str> {
    if release {
        return if test_key.is_empty() {
            Err("a release build refuses the TEST key as a package signer by its bytes, and tools/keys/test_pub.bin is absent or empty")
        } else {
            Ok(false)
        };
    }
    Ok(dev_key && !test_key.is_empty() && topology_key == test_key)
}
