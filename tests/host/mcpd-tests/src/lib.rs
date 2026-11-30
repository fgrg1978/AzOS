// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `#[path]` pulls in the mcpd sources `MCPD.ELF` is built from.

extern crate alloc;

#[allow(dead_code)]
#[path = "../../../../userspace/services/mcpd/src/bridge.rs"]
pub mod bridge;
#[allow(dead_code)]
#[path = "../../../../userspace/services/mcpd/src/catalog.rs"]
pub mod catalog;
#[allow(dead_code)]
#[path = "../../../../userspace/services/mcpd/src/receipt.rs"]
pub mod receipt;
#[allow(dead_code)]
#[path = "../../../../userspace/services/mcpd/src/warrant.rs"]
pub mod warrant;

#[cfg(test)]
mod world;

#[cfg(test)]
mod tests;
