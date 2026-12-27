// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A register call that was not made says why in the `ipc-trace` line: no record, a deadlock and a badged capability are three
//! words, so a trace never shows a refused deadlock as a full table.

use sync_test_ipc::fastcall::NoCall;

/// Mutant: every reason prints the no-record word. Canary `ipc-trace-one-word-canary`.
#[test]
fn each_reason_has_its_own_word() {
    let words = [NoCall::Refused, NoCall::Deadlock, NoCall::Badged].map(NoCall::told);
    assert_eq!(words[0], "NO SLOT (or bad tid)", "the no-record word changed");
    assert!(words.iter().all(|w| !w.is_empty()));
    assert_ne!(words[1], words[0], "a deadlock reads as a full table");
    assert_ne!(words[2], words[0], "a badged capability reads as a full table");
    assert_ne!(words[1], words[2]);
    assert!(words[1].starts_with("DEADLOCK") && words[2].starts_with("BADGED"));
}
