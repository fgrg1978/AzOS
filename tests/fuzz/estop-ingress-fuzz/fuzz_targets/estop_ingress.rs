// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! libFuzzer target: a stream of frames into the e-stop ingress's `step` and
//! the pass's `Judge` under a fixed key. No panic, a bounded loop, no stop,
//! heartbeat or release candidate without a valid tag, the sequence floor
//! moves only on a verified frame, and a release goes out of the pass only
//! when it is due. See `tests/host/estop-ingress-tests/src/fuzz_entry.rs`.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    azos_estop_ingress_tests::fuzz_entry::estop_ingress(data);
});
