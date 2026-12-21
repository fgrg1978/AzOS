// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Typed event ports. One `Cap<Port>` gathers sources and one wait takes the next event. A trap borrows a `CapRef` and never closes the handle. Closing the cap destroys the port.

use azos_abi::call_error::PortError;
use azos_abi::cap::targets::{Domain, Endpoint, IoRing, Port, Shm};
use azos_abi::cap::{Cap, CapRef};
use azos_abi::invoke::{DOMAIN_CREATE_PORT, DOMAIN_SELF, PORT_BIND, PORT_DESTROY, PORT_POLL};
use azos_abi::syscall_nr::{
    port_event_decode, PortEventInfo, PORT_BIND_F_REMOVE, PORT_EVENT_PRESSURE, PORT_SRC_CALLS, PORT_SRC_DOMAIN,
    PORT_EVENT_LAZY, PORT_SRC_DOORBELL, PORT_SRC_LAZY, PORT_SRC_PRESSURE, PORT_SRC_RING, PORT_SRC_TIMER, SYS_PORT_WAIT,
};

use super::{invoke, syscall3};

pub type Event = PortEventInfo;

const EVENT_BYTES: usize = 16;

#[derive(Clone, Copy, Debug)]
pub enum Source<'a> {
    Calls(CapRef<'a, Endpoint>),
    Ring(CapRef<'a, IoRing>),
    /// One-shot `PORT_EVENT_TIMER` at absolute `deadline_ns`. Binding the key again re-arms it.
    Timer { deadline_ns: u64 },
    /// `PORT_EVENT_DOORBELL` for each futex wake of the word at byte `offset`.
    Doorbell { region: CapRef<'a, Shm>, offset: u32 },
    /// One `PORT_EVENT_SOURCE_GONE` when the child Domain's last member ends: `PeerDied`, exit code as the source.
    Domain(CapRef<'a, Domain>),
    /// `PORT_EVENT_PRESSURE` when this Domain's frame budget changes level ([`pressure_level`]). A second binding replaces the first.
    Pressure,
    /// `PORT_EVENT_LAZY` when a call or a lend hits a dormant lazy row. Only the component manager may bind it.
    Lazy,
}

/// Source types [`unbind`] removes by key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u64)]
pub enum Kind {
    Ring = PORT_SRC_RING,
    Timer = PORT_SRC_TIMER,
}

#[inline(always)]
pub fn create() -> Result<Cap<Port>, PortError> {
    let r = invoke(DOMAIN_SELF.as_raw(), DOMAIN_CREATE_PORT, [0; 4]).0;
    if r > 0 {
        Ok(unsafe { Cap::from_raw_unchecked(r as u32) })
    } else {
        Err(port_error(r))
    }
}

/// Report `source` on `port` under `key` (`WRITE` on the port, `READ` on the source). `NotServer` if this task does not serve the endpoint, `Busy` if it reports elsewhere, `Cap(NoSpace)` if the source table is full.
#[inline(always)]
pub fn bind(port: CapRef<'_, Port>, source: Source<'_>, key: u64) -> Result<(), PortError> {
    let w = match source {
        Source::Calls(ep) => [PORT_SRC_CALLS, ep.raw() as u64, key, 0],
        Source::Ring(ring) => [PORT_SRC_RING, ring.raw() as u64, key, 0],
        Source::Timer { deadline_ns } => [PORT_SRC_TIMER, deadline_ns, key, 0],
        Source::Doorbell { region, offset } => [PORT_SRC_DOORBELL, region.raw() as u64, key, offset as u64],
        Source::Domain(d) => [PORT_SRC_DOMAIN, d.raw() as u64, key, 0],
        Source::Pressure => [PORT_SRC_PRESSURE, DOMAIN_SELF.as_raw() as u64, key, 0],
        Source::Lazy => [PORT_SRC_LAZY, 0, key, 0],
    };
    done(invoke(port.raw(), PORT_BIND, w).0)
}

/// Drop sources of `kind` bound under `key`. `NoSource` when there were none.
#[inline(always)]
pub fn unbind(port: CapRef<'_, Port>, kind: Kind, key: u64) -> Result<(), PortError> {
    done(invoke(port.raw(), PORT_BIND, [kind as u64 | PORT_BIND_F_REMOVE, 0, key, 0]).0)
}

/// Next event, or `None` if none is pending. Does not block.
#[inline(always)]
pub fn poll(port: CapRef<'_, Port>) -> Result<Option<Event>, PortError> {
    let mut b = [0u8; EVENT_BYTES];
    match invoke(port.raw(), PORT_POLL, [b.as_mut_ptr() as u64, 0, 0, 0]).0 {
        r if r > 0 => Ok(Some(port_event_decode(&b))),
        r if r == -(azos_abi::error::Status::Again as isize) => Ok(None),
        r => Err(port_error(r)),
    }
}

/// Next event, or `None` if absolute `deadline_ns` passes first (`u64::MAX` waits, a past instant polls). `Cap(Stale)` if destroyed while waiting, `Cap(NoSpace)` at the waiter cap, `Busy` if the scheduler will not block.
#[inline(always)]
pub fn wait(port: CapRef<'_, Port>, deadline_ns: u64) -> Result<Option<Event>, PortError> {
    let mut b = [0u8; EVENT_BYTES];
    match unsafe { syscall3(SYS_PORT_WAIT, port.raw() as u64, b.as_mut_ptr() as u64, deadline_ns) } {
        0 => Ok(None),
        r if r > 0 => Ok(Some(port_event_decode(&b))),
        r => Err(port_error(r)),
    }
}

/// Destroy the port. The `Cap` word stays and a later use is `Cap(Stale)`. Drop destroys it too.
#[inline(always)]
pub fn destroy(port: CapRef<'_, Port>) -> Result<(), PortError> {
    done(invoke(port.raw(), PORT_DESTROY, [0; 4]).0)
}

/// Pressure level: 0 normal, 1 warning (reclaim is due), 2 critical (the limit is reached). `None` for any other event.
#[inline(always)]
pub fn pressure_level(ev: &Event) -> Option<u8> {
    (ev.source_type == PORT_EVENT_PRESSURE).then_some(ev.source_id as u8)
}

/// Topology row a `PORT_EVENT_LAZY` event names. `None` for any other event.
#[inline(always)]
pub fn lazy_row(ev: &Event) -> Option<u32> {
    (ev.source_type == PORT_EVENT_LAZY).then_some(ev.source_id)
}

#[inline(always)]
fn done(r: isize) -> Result<(), PortError> {
    if r == 0 {
        Ok(())
    } else {
        Err(port_error(r))
    }
}

#[cold]
#[inline(never)]
fn port_error(w: isize) -> PortError {
    PortError::from_word(w)
}
