// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! libFuzzer target: the `.azpkg` container and manifest parsers. The harness is
//! the host suite's (`tests/host/pkg-tests/src/fuzz_entry.rs`, which replays the
//! corpus there).
#![no_main]

#[allow(dead_code)]
#[path = "../../../host/pkg-tests/src/fuzz_entry.rs"]
mod fuzz_entry;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    fuzz_entry::azpkg(data);
});
