// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

extern crate alloc;

#[allow(dead_code)]
#[path = "../../../../userspace/services/zenohd/src/gw.rs"]
pub mod gw;
#[allow(dead_code)]
#[path = "../../../../userspace/services/zenohd/src/route.rs"]
pub mod route;

#[cfg(test)]
mod world;

#[cfg(test)]
mod tests;
