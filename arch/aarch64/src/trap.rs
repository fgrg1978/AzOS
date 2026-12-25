// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a synchronous exception from EL0 is called when it ends the task.

use azos_arch_api::ras::{BadAddr, Context, HwError, Severity};
use azos_arch_api::FaultKind;

use crate::sysregs::{el0_abort, El0Abort, SerrorVerdict};

/// The kind of an exception from EL0 that no page-table update resolves, from its `ESR_EL1`.
///
/// Without FEAT_FPAC a failed authentication is not an exception: the pointer goes bad and its use is an access fault.
pub const fn fault_kind_of(esr: u64) -> FaultKind {
    match (esr >> 26) & 0x3F {
        0x0D => FaultKind::LandingPad,
        0x1C => FaultKind::PointerAuth,
        0x2D => FaultKind::ShadowStack,
        // PC and SP alignment.
        0x22 | 0x26 => FaultKind::Alignment,
        // Instruction and data abort.
        0x20 | 0x24 => match el0_abort(esr) {
            El0Abort::Alignment => FaultKind::Alignment,
            El0Abort::TagCheck => FaultKind::TagCheck,
            El0Abort::Hardware { .. } => FaultKind::HardwareError,
            El0Abort::Paged | El0Abort::Other => FaultKind::Access,
        },
        // `brk`.
        0x3C => FaultKind::Debug,
        // An undefined instruction, a trapped system register and the rest.
        _ => FaultKind::Instruction,
    }
}

/// A tag of the pointer (TBI): no part of the address.
const TOP_BYTE: u64 = 0xFF << 56;

/// ISS.FnV of an abort: `FAR_ELx` holds no address.
pub const ESR_ISS_FNV: u64 = 1 << 10;

/// ISS.SET of an external abort, with FEAT_RAS (0 without): the error is in no one's access and can be anywhere.
const ESR_ISS_SET: u64 = 0b11 << 11;
const SET_UNCONTAINABLE: u64 = 0b10 << 11;

/// The hardware error a data or instruction abort from EL0, or a data abort from EL1, reports. An error on a table walk names no
/// memory of the access.
pub const fn abort_error(esr: u64, far: u64) -> Option<HwError> {
    let context = match (esr >> 26) & 0x3F {
        0x20 | 0x24 => Context::User,
        0x25 => Context::Kernel,
        _ => return None,
    };
    let El0Abort::Hardware { walk } = el0_abort(esr) else { return None };
    let addr = match context {
        _ if walk || esr & ESR_ISS_FNV != 0 => BadAddr::Unknown,
        Context::User => BadAddr::User(far & !TOP_BYTE),
        _ => BadAddr::Kernel(far),
    };
    let severity = if esr & ESR_ISS_SET == SET_UNCONTAINABLE { Severity::Fatal } else { Severity::Recoverable };
    Some(HwError { severity, context, addr, syndrome: esr })
}

/// An SError names no address; `verdict` is `sysregs::serror_verdict`'s.
pub const fn serror_error(esr: u64, verdict: SerrorVerdict, from_el0: bool) -> HwError {
    HwError {
        severity: match verdict {
            SerrorVerdict::Log => Severity::Deferred,
            SerrorVerdict::KillTask => Severity::Recoverable,
            SerrorVerdict::Fatal => Severity::Fatal,
        },
        context: if from_el0 { Context::User } else { Context::Kernel },
        addr: BadAddr::Unknown,
        syndrome: esr,
    }
}
