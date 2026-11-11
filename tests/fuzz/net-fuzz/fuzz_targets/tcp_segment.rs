// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! libFuzzer target: TCP segments into the state machine of one prepared
//! connection (listener, ESTABLISHED, data in flight, FIN-WAIT, CLOSE-WAIT),
//! below IP. See `tests/host/net-tests/src/lib.rs::fuzz_entry::tcp_segments`.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    azos_net_tests::fuzz_entry::tcp_segments(data);
});
