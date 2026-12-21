// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

extern crate alloc;

#[path = "../../../../userspace/services/zenohd/src/gw.rs"]
pub mod gw;
#[path = "../../../../userspace/services/zenohd/src/route.rs"]
pub mod route;

#[cfg(test)]
mod world;

#[cfg(test)]
mod tests;

#[cfg(test)]
const SERVICE: &[u8] = azos_rpc::stream::ZENOH;
#[cfg(test)]
#[path = "../../mcpd-tests/src/peer.rs"]
mod peer;
