// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Standard-library randomness requires an `Entropy` grant on the program's topology row.

pub fn fill_bytes(bytes: &mut [u8]) {
    azos_stdrt::entropy::fill_bytes(bytes).expect("strong entropy unavailable for std::random");
}

pub fn hashmap_random_keys() -> (u64, u64) {
    azos_stdrt::entropy::hashmap_random_keys().expect("strong entropy unavailable for HashMap keys")
}
