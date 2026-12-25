// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `azos_ipc` does not build on the host. These files are pulled in with `#[path]`. Under `cfg(test)` they use the substitutes they carry.

// Per-endpoint call queues. Their own host substitutes.
#[cfg(test)]
#[path = "../../../../crates/core/ipc/src/ep_queue.rs"]
pub mod ep_queue;

// The queue's link to its port (`PORT_SRC_CALLS`).
#[path = "../../../../crates/core/ipc/src/port_link.rs"]
pub mod port_link;


#[path = "../../../../crates/core/abi/src/ipc_msg.rs"]
pub mod ipc_msg;


#[path = "../../../../crates/core/abi/src/version.rs"]
pub mod version;

// The rights word `ipc_msg` names (Rights S3: `rights.rs` pins its width).
#[path = "../../../../crates/core/abi/src/cap.rs"]
pub mod cap;
#[path = "../../../../crates/core/abi/src/registry.rs"]
pub mod registry;
// The class words `registry` names.
pub use azos_abi::invoke;
#[cfg(test)]
mod b4;
#[cfg(test)]
mod rights;
