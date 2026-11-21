// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

//! Hypervisor core shared across the ISAs: admission, VM objects, guest
//! memory, and the vCPU loop. Entry is [`azos_arch_api::Hypervisor`]; callers
//! own the MemObjs, the event port, and the vCPU thread.
//!
//! A vCPU runs only on harts with no deadline reservation ([`vcpu::allowed`]).
//! The guest holds no warrant: effects through its backends stop at the VM
//! envelope ([`backend::allows`]). Exits this core does not serve fault the
//! vCPU ([`run::fault_code`]).

pub mod admit;
pub mod backend;
pub mod ring;
pub mod run;
pub mod stage2;
pub mod trapwire;
pub mod vcpu;
pub mod vioapic;
pub mod vlapic;
pub mod vplic;
pub mod vm;

pub use admit::{Admitted, HostFacts, Refusal, VirtRole};
pub use vcpu::Vcpu;
pub use vm::{Vm, VmState, VmTable};
