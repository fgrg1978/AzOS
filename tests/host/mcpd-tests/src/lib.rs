// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `#[path]` pulls in the mcpd sources `MCPD.ELF` is built from.

extern crate alloc;

#[path = "../../../../userspace/services/mcpd/src/bridge.rs"]
pub mod bridge;
#[path = "../../../../userspace/services/mcpd/src/catalog.rs"]
pub mod catalog;
#[path = "../../../../userspace/services/mcpd/src/receipt.rs"]
pub mod receipt;
#[path = "../../../../userspace/services/mcpd/src/turns.rs"]
pub mod turns;
#[path = "../../../../userspace/services/mcpd/src/warrant.rs"]
pub mod warrant;

/// The host peer of the gate, `src/bin/service_peer.rs`.
pub mod service_peer;
#[cfg(test)]
mod service_peer_tests;

#[cfg(test)]
mod world;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod boot_root;
#[cfg(test)]
mod digest;
#[cfg(test)]
mod endpoint;

#[cfg(test)]
const SERVICE: &[u8] = azos_rpc::stream::MCP;
#[cfg(test)]
mod peer;
