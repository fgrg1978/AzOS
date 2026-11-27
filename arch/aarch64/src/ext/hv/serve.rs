// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Guest `HVC`/`SMC`. An `SMC` leaves `ELR_EL2` on the instruction; an `HVC` already returns after it.
//! A standby `CPU_SUSPEND` returns at once: the architecture allows a `wfi` that woke early. `AFFINITY_INFO` never answers `ON_PENDING`.

use azos_arch_api::{HypercallHost, HypercallOutcome, VcpuStartError};

use super::psci::{self, Effect, CpuSet};
use super::world::is_smc;

const EC_HVC64: u64 = 0x16;

/// SMC32 returns `int32` in `w0`; SMC64 returns `int64` in `x0`.
const fn code(c: i32, wide: bool) -> u64 {
    if wide { c as i64 as u64 } else { c as u32 as u64 }
}

pub fn hypercall(
    gpr: &mut [u64; 32],
    pc: &mut u64,
    esr: u64,
    vcpu: usize,
    host: &mut dyn HypercallHost,
) -> HypercallOutcome {
    let smc = is_smc(esr);
    if !smc && (esr >> 26) & 0x3F != EC_HVC64 {
        return HypercallOutcome::Unserved;
    }
    if smc {
        *pc = pc.wrapping_add(4);
    }
    let mut set = CpuSet::new(host.vcpus());
    for i in 0..set.count() {
        if i == vcpu || host.vcpu_running(i) {
            set.boot(i);
        }
    }
    let fid = gpr[0] as u32;
    let wide = fid & (1 << 30) != 0;
    let reply = psci::call(&mut set, vcpu, fid, [gpr[1], gpr[2], gpr[3]]);
    match reply.effect {
        Effect::None | Effect::Standby => gpr[0] = reply.x0,
        Effect::Start { index, entry, context } => {
            gpr[0] = match host.start_vcpu(index as usize, entry, context) {
                Ok(()) => reply.x0,
                Err(VcpuStartError::BadAddress) => code(psci::ret::INVALID_ADDRESS, wide),
                Err(VcpuStartError::AlreadyRunning) => code(psci::ret::ALREADY_ON, wide),
                Err(VcpuStartError::Failed) => code(psci::ret::INTERNAL_FAILURE, wide),
            };
        }
        Effect::CpuOff => return HypercallOutcome::StopVcpu,
        Effect::SystemOff => return HypercallOutcome::EndGuest { kind: 0, reason: 0 },
        Effect::SystemReset => return HypercallOutcome::EndGuest { kind: 1, reason: 0 },
    }
    HypercallOutcome::Served
}
