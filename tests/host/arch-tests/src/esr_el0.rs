// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! EL0 aborts and SErrors: which the page-fault path may see and which end the task. Canary: let every abort FSC count as paged and `unpageable_abort_never_paged` fails. Treat an SError from EL0 as the task's with no IESB and `serror_without_iesb_fatal` fails.

use crate::a64_trap::{abort_error, fault_kind_of, serror_error, ESR_ISS_FNV};
use crate::sysregs::{el0_abort, serror_verdict, El0Abort, SerrorVerdict, ESR_EC_SERROR};
use azos_arch_api::ras::{Action, BadAddr, Context, HwError, Severity};
use azos_arch_api::FaultKind;

const fn esr(ec: u64, iss: u64) -> u64 {
    (ec << 26) | (1 << 25) | iss
}

const fn serror(aet: u64, dfsc: u64) -> u64 {
    esr(ESR_EC_SERROR, aet << 10 | dfsc)
}

const ASYNC: u64 = 0b01_0001;
const UC: u64 = 0b000;
const UEU: u64 = 0b001;
const UEO: u64 = 0b010;
const UER: u64 = 0b011;
const CE: u64 = 0b110;

#[test]
fn translation_access_permission_paged() {
    for fsc in [0x04, 0x05, 0x06, 0x07, 0x09, 0x0A, 0x0B, 0x0D, 0x0E, 0x0F, 0x08, 0x0C, 0x2B] {
        for ec in [0x20, 0x24] {
            assert_eq!(el0_abort(esr(ec, fsc)), El0Abort::Paged, "FSC {fsc:#x}");
            assert_eq!(el0_abort(esr(ec, fsc | 1 << 6)), El0Abort::Paged, "FSC {fsc:#x} (write)");
        }
    }
}

#[test]
fn unpageable_abort_never_paged() {
    for fsc in [0x00, 0x01, 0x02, 0x03, 0x30, 0x31, 0x33, 0x34, 0x35, 0x3D, 0x3F] {
        assert_eq!(el0_abort(esr(0x24, fsc)), El0Abort::Other, "FSC {fsc:#x}");
    }
}

#[test]
fn an_alignment_fault_is_named() {
    assert_eq!(el0_abort(esr(0x24, 0x21)), El0Abort::Alignment);
    assert_eq!(el0_abort(esr(0x24, 0x21 | 1 << 6 | 1 << 24)), El0Abort::Alignment);
    assert_eq!(el0_abort(esr(0x24, 0x22)), El0Abort::Other);
}

#[test]
fn attributable_error_ends_task() {
    assert_eq!(serror_verdict(serror(UER, ASYNC), true, true, true), SerrorVerdict::KillTask);
}

#[test]
fn serror_without_iesb_fatal() {
    assert_eq!(serror_verdict(serror(UER, ASYNC), true, false, true), SerrorVerdict::Fatal);
}

#[test]
fn el1_serror_never_the_tasks() {
    assert_eq!(serror_verdict(serror(UER, ASYNC), true, true, false), SerrorVerdict::Fatal);
}

#[test]
fn uncontainable_error_state_fatal() {
    for aet in [UC, UEU, 0b100, 0b101, 0b111] {
        for from_el0 in [true, false] {
            assert_eq!(serror_verdict(serror(aet, ASYNC), true, true, from_el0), SerrorVerdict::Fatal, "AET {aet:#b}");
        }
    }
}

#[test]
fn corrected_unconsumed_error_resumes() {
    for aet in [CE, UEO] {
        for (iesb, from_el0) in [(true, true), (false, true), (true, false), (false, false)] {
            assert_eq!(serror_verdict(serror(aet, ASYNC), true, iesb, from_el0), SerrorVerdict::Log, "AET {aet:#b}");
        }
    }
}

#[test]
fn unreadable_serror_is_fatal() {
    let ok = serror(UER, ASYNC);
    assert_eq!(serror_verdict(ok, true, true, true), SerrorVerdict::KillTask);
    assert_eq!(serror_verdict(ok, false, true, true), SerrorVerdict::Fatal, "no FEAT_RAS: AET is RES0");
    assert_eq!(serror_verdict(ok | 1 << 24, true, true, true), SerrorVerdict::Fatal, "IDS: implementation defined");
    assert_eq!(serror_verdict(serror(UER, 0), true, true, true), SerrorVerdict::Fatal, "uncategorized");
    assert_eq!(serror_verdict(esr(0x24, UER << 10 | ASYNC), true, true, true), SerrorVerdict::Fatal, "not EC 0x2F");
    assert_eq!(serror_verdict(0, true, true, true), SerrorVerdict::Fatal);
}

/// Every fault status code. Mutation: read 0x14 (an abort on a table walk) as the task's own memory.
#[test]
fn hardware_abort_named() {
    for fsc in 0..64 {
        let want = match fsc {
            0x10 | 0x18 => Some(El0Abort::Hardware { walk: false }),
            0x12..=0x17 | 0x1B..=0x1F => Some(El0Abort::Hardware { walk: true }),
            _ => None,
        };
        let got = el0_abort(esr(0x24, fsc));
        assert_eq!(matches!(got, El0Abort::Hardware { .. }).then_some(got), want, "FSC {fsc:#x}");
        assert_eq!(got == El0Abort::TagCheck, fsc == 0x11);
    }
}

/// Every exception class, whatever ISS2 holds above it. Mutation: let 0x0D fall to `Instruction`, and a control-flow violation
/// reads as a bad opcode.
#[test]
fn fault_kind_by_class() {
    for ec in 0..64 {
        let want = match ec {
            0x0D => FaultKind::LandingPad,
            0x1C => FaultKind::PointerAuth,
            0x2D => FaultKind::ShadowStack,
            0x22 | 0x26 => FaultKind::Alignment,
            0x20 | 0x24 => continue,
            0x3C => FaultKind::Debug,
            _ => FaultKind::Instruction,
        };
        assert_eq!(fault_kind_of(esr(ec, 0) | 1 << 32), want, "EC {ec:#x}");
    }
    for ec in [0x20, 0x24] {
        for (fsc, want) in [(0x07, FaultKind::Access), (0x21, FaultKind::Alignment), (0x11, FaultKind::TagCheck),
                            (0x10, FaultKind::HardwareError), (0x14, FaultKind::HardwareError), (0x30, FaultKind::Access)] {
            assert_eq!(fault_kind_of(esr(ec, fsc)), want, "EC {ec:#x} FSC {fsc:#x}");
        }
    }
}

/// The address is given only when the abort is on the task's own memory and `FAR_EL1` holds it. Mutation: give it for an abort
/// on a table walk, and a good frame is retired.
#[test]
fn abort_error_names_bad_memory() {
    for fsc in 0..64 {
        let named = match fsc {
            0x10 | 0x18 => Some(BadAddr::User(0x7000)),
            0x12..=0x17 | 0x1B..=0x1F => Some(BadAddr::Unknown),
            _ => None,
        };
        for ec in [0x20, 0x24] {
            let e = abort_error(esr(ec, fsc), 0x5A << 56 | 0x7000);
            assert_eq!(e.map(|e| e.addr), named, "EC {ec:#x} FSC {fsc:#x}");
            assert!(e.is_none_or(|e| e.action() == Action::EndTask));
        }
        assert!(abort_error(esr(0x24, fsc | ESR_ISS_FNV), 0x7000).is_none_or(|e| e.addr == BadAddr::Unknown), "no address: FSC {fsc:#x}");
        let el1 = abort_error(esr(0x25, fsc), 0x7000);
        assert_eq!(el1.is_some(), named.is_some());
        assert!(el1.is_none_or(|e| e.action() == Action::Halt && e.addr != BadAddr::User(0x7000)), "an EL1 abort is not the task's");
        assert!(abort_error(esr(0x21, fsc), 0x7000).is_none(), "the kernel's own instructions: the fatal path as it is");
        let uncontainable = abort_error(esr(0x24, fsc | 0b10 << 11), 0x7000);
        assert!(uncontainable.is_none_or(|e| e.action() == Action::Halt), "ISS.SET: not in the task's access alone");
    }
}

/// What an SError does, over every severity it can carry.
#[test]
fn serror_action_by_severity() {
    let action = |aet, el0| {
        let e = serror(aet, ASYNC);
        serror_error(e, serror_verdict(e, true, true, el0), el0).action()
    };
    assert_eq!([UC, UEU, UEO, UER, CE].map(|a| action(a, true)), [Action::Halt, Action::Halt, Action::Resume, Action::EndTask, Action::Resume]);
    assert_eq!([UC, UEU, UEO, UER, CE].map(|a| action(a, false)), [Action::Halt, Action::Halt, Action::Resume, Action::Halt, Action::Resume]);
}

/// Mutation: let a recoverable error of the kernel resume, and it goes on with bad data.
#[test]
fn only_harmless_errors_resume() {
    for severity in [Severity::Corrected, Severity::Deferred, Severity::Recoverable, Severity::Fatal] {
        for context in [Context::User, Context::Kernel, Context::UserCopy] {
            for addr in [BadAddr::Unknown, BadAddr::User(0x7000), BadAddr::Kernel(0x7000), BadAddr::Phys(0x7000)] {
                let got = HwError { severity, context, addr, syndrome: 0 }.action();
                let want = match (severity, context) {
                    (Severity::Corrected | Severity::Deferred, _) => Action::Resume,
                    (Severity::Recoverable, Context::User) => Action::EndTask,
                    (Severity::Recoverable, Context::UserCopy) => Action::Resume,
                    _ => Action::Halt,
                };
                assert_eq!(got, want, "{severity:?} {context:?}");
                let given_up = HwError { severity, context, addr, syndrome: 0 }.give_up_copy();
                let can = severity == Severity::Recoverable && context == Context::Kernel && addr == BadAddr::Kernel(0x7000);
                assert_eq!(given_up.map(|e| e.action()), can.then_some(Action::Resume), "{severity:?} {context:?} {addr:?}");
            }
        }
    }
}
