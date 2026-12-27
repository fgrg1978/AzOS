// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests for the SSH server. `#[path]` compiles the `SSHD.ELF` sources, and the session line discipline comes from the terminal server.
//! Ed25519 against RFC 8032 section 7.1, X25519 against RFC 7748 section 6.1. RFC 8731 carries no vectors of its own; RFC 5656 is not implemented.

extern crate alloc;

/// The test client's own wire types and packets: nothing of the server's.
pub mod packet;
pub mod wire;

#[path = "../../../../userspace/services/sshd/src/auth.rs"]
pub mod auth;
#[path = "../../../../userspace/services/sshd/src/policy.rs"]
pub mod policy;
#[path = "../../../../userspace/services/sshd/src/server.rs"]
pub mod server;
#[path = "../../../../userspace/services/sshd/src/session.rs"]
pub mod session;
#[path = "../../../../userspace/services/termd/src/disc.rs"]
pub mod disc;
#[path = "../../../../userspace/services/termd/src/edit.rs"]
pub mod edit;
pub mod fuzz_entry;


#[cfg(test)]
#[macro_use]
#[path = "../../host_tool.rs"]
mod host_tool;
#[cfg(test)]
mod harness;
#[cfg(test)]
mod interop;
#[cfg(test)]
mod t_auth;
#[cfg(test)]
mod t_conn;
#[cfg(test)]
mod t_door;
#[cfg(test)]
mod t_faults;
#[cfg(test)]
mod t_kex;
#[cfg(test)]
mod t_packet;
#[cfg(test)]
mod t_policy;
#[cfg(test)]
mod t_session;
#[cfg(test)]
mod t_wiped;
#[cfg(test)]
mod t_wire;
