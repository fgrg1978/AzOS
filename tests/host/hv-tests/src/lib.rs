// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A wrong stage-2 bit faults the guest on its first instruction, with no message.

#![cfg(test)]
#![expect(clippy::needless_range_loop, reason = "indexed loops preserve the hardware slot numbers in the harness")]

mod admission;
mod arm_enter;
mod exits;
mod fakes;
mod glue;
mod hyp_api;
mod hyp_bootmap;
mod hyp_kdf;
mod hyp_pin;
mod hyp_pt;
mod hyp_state;
mod iface;
mod monitor;
mod pause;
mod psci;
mod s2_split;
mod rv_enter;
mod rv_plic;
mod sbi;
mod stage2;
mod vcpu;
mod vlapic;
mod vplic;
mod x86_enter;
mod x86_guest;
