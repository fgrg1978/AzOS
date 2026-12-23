// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The resident monitor (crates/core/hyp-mon) built for the host: its modules as they are, over an `ops` that plays the machine.
//! The monitor locks once and keeps its state in statics, so each `tests/monitor_*.rs` is a process of its own that walks one boot.
//! A suite has `use monitor::{record, state, PES_UP};` at its root, where the monitor's `main.rs` has them.

#![allow(dead_code, reason = "each suite walks one part of the monitor")]

#[path = "../../../../../crates/core/hyp-mon/src/state.rs"]
pub mod state;

#[path = "../../../../../crates/core/hyp-mon/src/arch/its.rs"]
pub mod its;
#[path = "../../../../../crates/core/hyp-mon/src/arch/kdf.rs"]
pub mod kdf;
#[path = "../../../../../crates/core/hyp-mon/src/arch/keys.rs"]
pub mod keys;
#[path = "../../../../../crates/core/hyp-mon/src/arch/mmu.rs"]
pub mod mmu;
#[path = "../../../../../crates/core/hyp-mon/src/arch/pin.rs"]
pub mod pin;
#[path = "../../../../../crates/core/hyp-mon/src/arch/psci.rs"]
pub mod psci;
#[path = "../../../../../crates/core/hyp-mon/src/arch/pt.rs"]
pub mod pt;
#[path = "../../../../../crates/core/hyp-mon/src/arch/ptcheck.rs"]
pub mod ptcheck;
#[path = "../../../../../crates/core/hyp-mon/src/arch/s2.rs"]
pub mod s2;
#[path = "../../../../../crates/core/hyp-mon/src/arch/smmu.rs"]
pub mod smmu;
#[path = "../../../../../crates/core/hyp-mon/src/arch/sync.rs"]
pub mod sync;
#[path = "../../../../../crates/core/hyp-mon/src/arch/sysreg.rs"]
pub mod sysreg;

pub mod boot;
pub mod ops;

pub const MAX_PES: usize = 8;
pub const STACK_SIZE: usize = 64 * 1024;
/// The first gigabyte is Device.
pub const DEVICE_GIBS: u64 = 1;

pub fn s2_hole() -> (u64, u64, u64) {
    (boot::HOLE[0], boot::HOLE[1] - boot::HOLE[0], 1 << 40)
}

pub static PES_UP: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

pub fn record(kind: azos_hyp_api::Kind, pe: u32, syndrome: u64, addr: u64, aux: u64) {
    state::HYP.ring_push(azos_hyp_api::Violation { kind: kind as u32, pe, syndrome, addr, aux });
}
