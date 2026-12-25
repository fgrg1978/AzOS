// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the ring-3 probes take for a pass (`verdict.rs` of `abitest` and `captest`, `sysret.rs` of `abitest`): each judgement refuses
//! the answers of a kernel that is wrong.

use crate::abitest_sysret::sysret_pair;
use crate::abitest_verdict::refused_call;
use crate::captest_verdict::{sampled, NO_SAMPLE};
use azos_abi::exit_note::{code, BreachKind, ExitNote};
use azos_abi::syscall_nr::{SYS_IPC_CALL, SYS_SPAWN_EX};

/// Mutant `uhello-any-breach`.
#[test]
fn breach_names_its_call() {
    let breach = |kind, what: u64| ExitNote::Breach { kind, what: what as u16 }.code();
    assert!(refused_call(breach(BreachKind::Syscall, SYS_IPC_CALL), SYS_IPC_CALL));
    assert!(!refused_call(breach(BreachKind::Syscall, SYS_SPAWN_EX), SYS_IPC_CALL), "killed for another call");
    assert!(!refused_call(breach(BreachKind::Op, SYS_IPC_CALL), SYS_IPC_CALL), "an op of the same number");
    for other in [0, 1, code::FAULT_ACCESS] {
        assert!(!refused_call(other, SYS_IPC_CALL), "{other:#x}");
    }
}

/// Mutants `sysret-rcx-unread` and `sysret-r11-unread`.
#[test]
fn sysret_registers_hold_nothing_else() {
    const ENTRY: u64 = 0x7f_0000_1160;
    const FLAGS: u64 = 0x202;
    assert!(sysret_pair(ENTRY + 2, FLAGS, ENTRY));
    assert!(sysret_pair(ENTRY + 2, FLAGS | 0x8d5 | 1 << 18 | 1 << 21, ENTRY), "what the program computed");
    for rcx in [0, ENTRY, ENTRY + 0x20 + 2, 0xffff_ffff_8000_0000] {
        assert!(!sysret_pair(rcx, FLAGS, ENTRY), "rcx {rcx:#x}");
    }
    for r11 in [0, 0x002, FLAGS | 1 << 8, FLAGS | 3 << 12, 0xffff_ffff_8000_0202] {
        assert!(!sysret_pair(ENTRY + 2, r11, ENTRY), "r11 {r11:#x}");
    }
}

/// Mutant `captest-no-sample-passes`.
#[test]
fn sample_is_whole_or_absent() {
    assert!(sampled(24, 24, false));
    assert!(sampled(NO_SAMPLE, 16, true));
    assert!(!sampled(NO_SAMPLE, 24, false), "a stream that always has one");
    for rc in [0, 23, 25, -2, -18, -1000] {
        assert!(!sampled(rc, 24, true), "{rc}");
    }
}
