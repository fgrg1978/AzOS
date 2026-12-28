// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::exit_note::{
    code, fault_class, BreachKind, ExitNote, FaultClass, FaultKind, LimitKind,
    FAULT_KIND_ARITHMETIC, FAULT_KIND_HARDWARE_ERROR, FAULT_KIND_LANDING_PAD,
    FAULT_KIND_POINTER_AUTH, FAULT_KIND_SHADOW_STACK, FAULT_KIND_TAG_CHECK,
};
use azos_abi::ushell::StopReason;

/// **Every note round trips through its word, and the kinds sit where the
/// ABI says:** kind in bits 28..32, forced in 27, detail in 16..27, code
/// in 0..16. `Exited(0)` is 0, and an exit code is 16 bits.
#[test]
fn every_note_round_trips_and_sits_where_the_abi_says() {
    let all = [
        ExitNote::Exited(0),
        ExitNote::Exited(5),
        ExitNote::Exited(0xffff),
        ExitNote::Stopped { forced: true, reason: StopReason::SUPERVISOR },
        ExitNote::Stopped { forced: false, reason: StopReason::OPERATOR.with_tag(15) },
        ExitNote::Faulted(FaultKind::Access),
        ExitNote::Faulted(FaultKind::Instruction),
        ExitNote::Faulted(FaultKind::Debug),
        ExitNote::Faulted(FaultKind::Alignment),
        ExitNote::Faulted(FaultKind::Kernel),
        ExitNote::Faulted(FaultKind::Arithmetic),
        ExitNote::Faulted(FaultKind::LandingPad),
        ExitNote::Faulted(FaultKind::ShadowStack),
        ExitNote::Faulted(FaultKind::PointerAuth),
        ExitNote::Faulted(FaultKind::TagCheck),
        ExitNote::Faulted(FaultKind::HardwareError),
        ExitNote::Breach { kind: BreachKind::Syscall, what: 582 },
        ExitNote::Breach { kind: BreachKind::Iface, what: 7 },
        ExitNote::Breach { kind: BreachKind::Op, what: 0x2a05 },
        ExitNote::Limit(LimitKind::Pages),
    ];
    for n in all {
        assert_eq!(ExitNote::from_word(n.word()), n, "{n:?}");
        assert_eq!(ExitNote::from_code(n.code()), n, "{n:?}");
    }
    assert_eq!(ExitNote::Exited(0).word(), 0);
    assert!(ExitNote::Exited(0).is_success() && !ExitNote::Exited(1).is_success());
    assert_eq!(ExitNote::exited(0x1_0005), ExitNote::Exited(5), "SYS_EXIT keeps 16 bits");
    assert_eq!(ExitNote::Stopped { forced: true, reason: StopReason::TEST }.word(), 1 << 28 | 1 << 27 | 7);
    assert_eq!(ExitNote::Stopped { forced: false, reason: StopReason::OPERATOR.with_tag(2) }.word(), 1 << 28 | 2 << 16 | 1);
    assert_eq!(ExitNote::Breach { kind: BreachKind::Op, what: 9 }.word(), 3 << 28 | 3 << 16 | 9);
    assert_eq!(ExitNote::Limit(LimitKind::Pages).word(), 4 << 28 | 1 << 16);
    assert_eq!(code::LIMIT_PAGES, ExitNote::Limit(LimitKind::Pages).code());
}

/// **A fault never reads as an exit:** the fault codes the trap paths end
/// a task with decode as `Faulted`, with their kind, and as no success.
///
/// **Canary.** `faulted-reads-as-exited-canary` encodes a fault as an
/// exit: red.
#[test]
fn a_fault_never_reads_as_an_exit() {
    for (c, k) in [
        (code::FAULT_ACCESS, FaultKind::Access),
        (code::FAULT_INSTRUCTION, FaultKind::Instruction),
        (code::FAULT_DEBUG, FaultKind::Debug),
        (code::FAULT_ALIGNMENT, FaultKind::Alignment),
        (code::FAULT_KERNEL, FaultKind::Kernel),
    ] {
        assert_eq!(ExitNote::from_code(c), ExitNote::Faulted(k), "{k:?}");
        assert_eq!(c as u32 >> 28, 2, "{k:?}: kind Faulted");
    }
}

#[test]
fn fault_kind_keeps_its_number() {
    for (kind, detail) in [
        (FaultKind::Access, 1),
        (FaultKind::Instruction, 2),
        (FaultKind::Debug, 3),
        (FaultKind::Alignment, 4),
        (FaultKind::Kernel, 5),
        (FaultKind::Arithmetic, 6),
        (FaultKind::LandingPad, 64),
        (FaultKind::ShadowStack, 65),
        (FaultKind::PointerAuth, 66),
        (FaultKind::TagCheck, 67),
        (FaultKind::HardwareError, 128),
    ] {
        assert_eq!(kind as u8, detail);
        assert_eq!(ExitNote::Faulted(kind).word(), 2 << 28 | (detail as u32) << 16);
    }
}

#[test]
fn fault_class_reads_unnamed_range() {
    assert_eq!(FAULT_KIND_ARITHMETIC, 6);
    assert_eq!(FAULT_KIND_LANDING_PAD, 64);
    assert_eq!(FAULT_KIND_SHADOW_STACK, 65);
    assert_eq!(FAULT_KIND_POINTER_AUTH, 66);
    assert_eq!(FAULT_KIND_TAG_CHECK, 67);
    assert_eq!(FAULT_KIND_HARDWARE_ERROR, 128);
    for (detail, class) in [
        (0, FaultClass::Reserved),
        (1, FaultClass::Program),
        (6, FaultClass::Program),
        (63, FaultClass::Program),
        (64, FaultClass::Integrity),
        (127, FaultClass::Integrity),
        (128, FaultClass::Hardware),
        (191, FaultClass::Hardware),
        (192, FaultClass::Reserved),
        (200, FaultClass::Reserved),
        (255, FaultClass::Reserved),
    ] {
        assert_eq!(fault_class(detail), class, "detail {detail}");
    }
}

#[test]
fn unnamed_fault_kind_decodes_other() {
    for detail in [0u32, 7, 63, 68, 127, 129, 192, 200, 255, 256] {
        let w = 2 << 28 | detail << 16;
        assert_eq!(ExitNote::from_word(w), ExitNote::Other(w));
        assert_eq!(ExitNote::from_word(w).word(), w);
    }
}

/// **A word this ABI does not name is kept whole,** not read as something
/// else nor lost: an unknown kind, fault, breach, limit or stop reason
/// decodes as `Other` with the word, and encodes back to it.
///
/// **Canary.** `exit-note-unknown-none-canary` reads such a word as an
/// exit: red.
#[test]
fn a_word_this_abi_does_not_name_is_kept_whole() {
    for w in [1 << 16, 0x7000_0000, 2 << 28 | 1 << 27 | 1 << 16, 2 << 28 | 9 << 16, 1 << 28, 1 << 28 | 8, 3 << 28 | 4 << 16, 4 << 28 | 2 << 16, 0xffff_ffff] {
        assert_eq!(ExitNote::from_word(w), ExitNote::Other(w), "{w:#x}");
        assert_eq!(ExitNote::from_word(w).word(), w, "{w:#x}");
        assert!(!ExitNote::from_word(w).is_success(), "{w:#x}");
    }
}
