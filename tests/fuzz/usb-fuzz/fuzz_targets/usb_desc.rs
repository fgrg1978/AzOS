// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! libFuzzer target: the USB descriptor parsers (device, configuration with its
//! interface, endpoint and SuperSpeed companion descriptors, BOS, hub, string).
//! See `tests/host/usb-tests/src/fuzz_entry.rs`.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    azos_usb_tests::fuzz_entry::usb_desc(data);
});
