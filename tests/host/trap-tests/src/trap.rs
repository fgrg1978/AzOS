// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
pub(crate) use azos_arch_api::Frame;
#[cfg(feature = "personality-foreign")]
#[path = "../../../../kernel/src/trap/foreign.rs"]
pub mod foreign;
#[path = "../../../../crates/core/syscall/src/trap/fault.rs"]
pub mod fault;
#[path = "../../../../crates/core/syscall/src/trap/irq.rs"]
pub mod irq;
#[path = "../../../../crates/core/syscall/src/trap/syscall.rs"]
pub mod syscall;
