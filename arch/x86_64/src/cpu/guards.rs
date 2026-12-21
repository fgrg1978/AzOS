// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SMEP, SMAP and UMIP as boot-report rows: the one decision behind the boot CPU's refusal and an application processor's commitment.

use azos_arch_api::isa::{Ext, ExtPolicy};

use crate::cpu::features::X86Features;

pub fn user_guards(f: &X86Features, smep: ExtPolicy, smap: ExtPolicy, umip: ExtPolicy) -> [Ext; 3] {
    [
        Ext { name: "smep", symbol: "X86_SMEP", policy: smep, present: f.smep },
        Ext { name: "smap", symbol: "X86_SMAP", policy: smap, present: f.smap },
        Ext { name: "umip", symbol: "X86_UMIP", policy: umip, present: f.umip },
    ]
}

/// Bit `i` is set for a row that is `require`d and present: the guards a CPU must have to join the boot CPU.
pub fn required_present(guards: &[Ext]) -> u64 {
    guards.iter().enumerate().fold(0, |w, (i, g)| w | ((g.policy == ExtPolicy::Require && g.present) as u64) << i)
}
