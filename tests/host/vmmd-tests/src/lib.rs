// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests for the virtual-machine monitor's device models. The sources are pulled in by path, so this is the code `VMMD.ELF` is built from.

#![allow(dead_code, reason = "The partial hypervisor and boot-info fixtures are included only under cfg(test)")]

#[path = "../../../../userspace/services/vmmd/src/blk.rs"]
pub mod blk;
#[path = "../../../../userspace/services/vmmd/src/console.rs"]
pub mod console;
#[path = "../../../../userspace/services/vmmd/src/ctl.rs"]
pub mod ctl;
#[path = "../../../../userspace/services/vmmd/src/dtb.rs"]
pub mod dtb;
#[path = "../../../../userspace/services/vmmd/src/guest.rs"]
pub mod guest;
#[path = "../../../../userspace/services/vmmd/src/life.rs"]
pub mod life;
#[path = "../../../../userspace/services/vmmd/src/loader.rs"]
pub mod loader;
#[path = "../../../../userspace/services/vmmd/src/mmio.rs"]
pub mod mmio;
#[path = "../../../../userspace/services/vmmd/src/model.rs"]
pub mod model;
#[path = "../../../../userspace/services/vmmd/src/net.rs"]
pub mod net;
#[path = "../../../../userspace/services/vmmd/src/pvh.rs"]
pub mod pvh;
#[path = "../../../../userspace/services/vmmd/src/ringlink.rs"]
pub mod ringlink;
#[path = "../../../../userspace/services/vmmd/src/store.rs"]
pub mod store;
#[path = "../../../../userspace/services/vmmd/src/trap.rs"]
pub mod trap;
#[path = "../../../../userspace/services/vmmd/src/virtq.rs"]
pub mod virtq;
#[path = "../../../../crates/core/hv/src/trapwire.rs"]
pub mod wire;

#[cfg(test)]
#[path = "../../hv-tests/src/fakes.rs"]
mod fakes;
#[cfg(test)]
mod guest_boot;
#[cfg(test)]
mod harness;
#[cfg(test)]
mod blk_tests;
#[cfg(test)]
mod budget_tests;
#[cfg(test)]
mod console_tests;
#[cfg(test)]
mod ctl_tests;
#[cfg(test)]
mod life_tests;
#[cfg(test)]
mod machine_tests;
#[cfg(test)]
mod monitor_tests;
#[cfg(test)]
mod net_tests;
#[cfg(test)]
mod proto_tests;
#[cfg(test)]
mod queue_tests;
#[cfg(test)]
mod segram_tests;
#[cfg(test)]
mod transport_tests;
