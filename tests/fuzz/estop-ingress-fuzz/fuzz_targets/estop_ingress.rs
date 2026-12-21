// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! No stop, heartbeat or release without a valid tag. The sequence floor moves only on a verified frame, and a release leaves only when it is due.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    azos_estop_ingress_tests::fuzz_entry::estop_ingress(data);
});
