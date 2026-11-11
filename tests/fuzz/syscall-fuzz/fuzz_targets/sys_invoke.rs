// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! libFuzzer target: `SYS_INVOKE` on a ring-3 task. The handle, the op word, the
//! register words and the descriptor in the task's memory come from the input.
//! See `tests/host/syscall-tests/src/fuzz_invoke.rs`.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    azos_syscall_tests::fuzz_invoke::sys_invoke(data);
});
