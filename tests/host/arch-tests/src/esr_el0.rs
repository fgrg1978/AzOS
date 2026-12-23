// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! EL0 aborts and SErrors: which the page-fault path may see and which end the task. Canary: let every abort FSC count as paged and `unpageable_abort_never_paged` fails. Treat an SError from EL0 as the task's with no IESB and `serror_without_iesb_fatal` fails.

use crate::sysregs::{el0_abort, serror_verdict, El0Abort, SerrorVerdict, ESR_EC_SERROR};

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
    for fsc in [0x00, 0x01, 0x02, 0x03, 0x10, 0x11, 0x14, 0x17, 0x18, 0x1B, 0x30, 0x31, 0x33, 0x34, 0x35, 0x3D, 0x3F] {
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
