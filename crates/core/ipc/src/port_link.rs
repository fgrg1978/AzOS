// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The port binding a source object stores. `port_signal` checks port, epoch and slot under the port lock, so a stale link signals nothing.

/// Where a source object's events go: a port's packed `(index, generation)`
/// reference, the epoch of that port's slot (`port::Port::epoch`) and the
/// source-table slot the object occupies in it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PortLink {
    /// The port's packed reference; 0 (generation 0 names no port) for none.
    pub port: u32,
    /// The port slot's wrap epoch at bind time.
    pub epoch: u32,
    /// The index in the port's source table.
    pub slot: u8,
}

impl PortLink {
    /// No port: the object signals nothing.
    pub const NONE: PortLink = PortLink { port: 0, epoch: 0, slot: 0 };

    /// Is this the empty link?
    #[inline(always)]
    pub const fn is_none(&self) -> bool {
        self.port == 0
    }
}

/// What a source object answered to a request to store a link.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LinkSet {
    /// Stored. `ready`: something was already pending under the same hold, so the binder signals once.
    Stored { ready: bool },
    /// Linked elsewhere. The binder retries with this link as `replace` when that port is dead.
    Busy(PortLink),
}
