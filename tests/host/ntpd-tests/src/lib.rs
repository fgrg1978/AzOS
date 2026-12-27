// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The daemon's codec, selection and server table run against replies built here, byte by byte.

#[path = "../../../../userspace/services/ntpd/src/wire.rs"]
pub mod wire;
#[path = "../../../../userspace/services/ntpd/src/select.rs"]
pub mod select;
#[path = "../../../../userspace/services/ntpd/src/servers.rs"]
pub mod servers;
#[path = "../../../../userspace/services/ntpd/src/pace.rs"]
pub mod pace;
pub mod fuzz_entry;


#[cfg(test)]
#[macro_use]
#[path = "../../host_skip.rs"]
mod host_skip;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod row;
