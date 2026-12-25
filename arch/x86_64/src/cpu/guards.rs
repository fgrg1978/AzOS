// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SMEP, SMAP and UMIP as boot-report rows: the one decision behind the boot CPU's refusal and an application processor's commitment.
//! Then what an application processor's registers must read back to join it.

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

/// The protections a CPU reads back once they are set, one bit each.
pub mod prot {
    pub const NXE: u32 = 1 << 0;
    pub const WP: u32 = 1 << 1;
    pub const PGE: u32 = 1 << 2;
    pub const PCIDE: u32 = 1 << 3;
    pub const SMEP: u32 = 1 << 4;
    pub const SMAP: u32 = 1 << 5;
    pub const UMIP: u32 = 1 << 6;
    pub const IBT: u32 = 1 << 7;
    pub const SPLIT_LOCK: u32 = 1 << 8;
    pub const PKS: u32 = 1 << 9;
}

/// An NX leaf, a PCID in CR3 and `clac` on trap entry fault on a CPU without the bit, whatever the posture.
const MUST_MATCH: u32 = prot::NXE | prot::PCIDE | prot::SMAP;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Join {
    Same,
    /// It runs with a protection the boot CPU has and it lacks, or the reverse.
    Differs,
    Refused,
}

/// `required` is Kconfig `X86_AP_PROTECTION_REQUIRED`.
pub const fn join(mine: u32, boot: u32, required: bool) -> Join {
    let differs = mine ^ boot;
    if differs == 0 {
        Join::Same
    } else if required || differs & MUST_MATCH != 0 {
        Join::Refused
    } else {
        Join::Differs
    }
}
