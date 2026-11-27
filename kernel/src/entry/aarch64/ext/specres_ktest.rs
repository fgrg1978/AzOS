// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_arch::{Cpu as _, ARCH};
use azos_arch_api::qos::mech;

azos_ktest::ktest! {
    fn a64_specres_branch_flush_runs() {
        let present = azos_arch::ext::qos::specres(azos_arch::cpu::features::read_id_regs().isar1) >= 1;
        let want = azos_arch_api::isa::aarch64::SPECRES.gate(present);
        if (ARCH.time_protect_caps() & mech::BRANCH != 0) != want {
            return Err("the branch flush does not follow ID_AA64ISAR1_EL1.SPECRES and A64_SPECRES");
        }
        if want && ARCH.time_protect(mech::BRANCH) != mech::BRANCH {
            return Err("the branch flush did not run on a CPU that has it");
        }
        Ok(())
    }
}
