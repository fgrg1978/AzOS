// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Capability-backed IPC port events.

#![no_std]
#![forbid(unsafe_code)]

/// An event delivered from a port.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PortEvent {
    /// Opaque key from the event source.
    pub key: u64,
    /// A `PORT_EVENT_*` value.
    pub source_type: u8,
    /// The source's own name: the handle word it was bound with, a line, a row, a call's handle. Wire bytes 16..24.
    pub source_id: u64,
    /// A positive errno for a notice (`NoSenders`, `Revoked`,
    /// `PeerDied`), 0 for an ordinary event. Wire bytes 10..12.
    pub code: u16,
    /// For a `PORT_EVENT_IRQ` event, the CPU the line is routed to: where the
    /// interrupt was taken and, for a handler pinned there (`IRQ_THREADED`,
    /// the reservation's CPU), where it is woken. 0 for every other event.
    /// Wire byte 9.
    pub cpu: u8,
}

/// Kernel producers delivering events to a live, generation-checked port binding.
pub trait BoundPortEvents {
    /// Deliver to this incarnation of the port and wake its waiters.
    /// Returns whether the binding is live. A full queue may drop the event.
    fn queue_event_bound(port: u32, epoch: u32, event: PortEvent) -> bool;
}
