// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The trap policy, generic over an ISA's frame and the kernel's services; `kernel/src/trap` supplies both.

pub mod fault;
pub mod irq;
pub mod syscall;

pub(crate) use azos_arch_api::Frame;
