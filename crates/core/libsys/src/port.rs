// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Event ports, typed: one port gathers the readiness of many sources (calls
//! queued on an endpoint, a ring, a timer, a doorbell word, a child Domain's
//! end, memory pressure), and one wait takes the next event. A port is a
//! `Cap<Port>`; closing it (a drop) destroys it. Every trap on a port takes
//! a `CapRef`: the handle is borrowed, never closed by the call.

use azos_abi::call_error::PortError;
use azos_abi::cap::targets::{Domain, Endpoint, IoRing, Port, Shm};
use azos_abi::cap::{Cap, CapRef};
use azos_abi::invoke::{DOMAIN_CREATE_PORT, DOMAIN_SELF, PORT_BIND, PORT_DESTROY, PORT_POLL};
use azos_abi::syscall_nr::{
    port_event_decode, PortEventInfo, PORT_BIND_F_REMOVE, PORT_EVENT_PRESSURE, PORT_SRC_CALLS, PORT_SRC_DOMAIN,
    PORT_EVENT_LAZY, PORT_SRC_DOORBELL, PORT_SRC_LAZY, PORT_SRC_PRESSURE, PORT_SRC_RING, PORT_SRC_TIMER, SYS_PORT_WAIT,
};

use super::{invoke, syscall3};

/// One event: its key, `PORT_EVENT_*` type, notice code and source.
pub type Event = PortEventInfo;

/// Bytes the kernel writes for one event.
const EVENT_BYTES: usize = 16;

/// What a binding reports.
#[derive(Clone, Copy, Debug)]
pub enum Source<'a> {
    /// A `PORT_EVENT_CALLS` event when a call is queued on an empty queue of
    /// the endpoint, which this task serves.
    Calls(CapRef<'a, Endpoint>),
    /// A `PORT_EVENT_RING` event when the ring has completions.
    Ring(CapRef<'a, IoRing>),
    /// A one-shot `PORT_EVENT_TIMER` event at `deadline_ns` (absolute, on the
    /// time counter); binding the key again re-arms it.
    Timer { deadline_ns: u64 },
    /// A `PORT_EVENT_DOORBELL` event for each futex wake of the word at byte
    /// `offset` of the region.
    Doorbell { region: CapRef<'a, Shm>, offset: u32 },
    /// One `PORT_EVENT_SOURCE_GONE` event when the child Domain's last member
    /// ends: code `PeerDied`, the Domain's exit code as the source.
    Domain(CapRef<'a, Domain>),
    /// A `PORT_EVENT_PRESSURE` event whenever this Domain's frame budget
    /// changes level ([`pressure_level`]). One port per Domain: a second
    /// binding replaces the first.
    Pressure,
    /// A `PORT_EVENT_LAZY` event when a call or a lend reaches a dormant lazy
    /// row's endpoint; only the component manager may bind it.
    Lazy,
}

/// The source types [`unbind`] removes by key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u64)]
pub enum Kind {
    Ring = PORT_SRC_RING,
    Timer = PORT_SRC_TIMER,
}

/// A new port of this task's.
#[inline(always)]
pub fn create() -> Result<Cap<Port>, PortError> {
    let r = invoke(DOMAIN_SELF.as_raw(), DOMAIN_CREATE_PORT, [0; 4]).0;
    if r > 0 {
        Ok(unsafe { Cap::from_raw_unchecked(r as u32) })
    } else {
        Err(port_error(r))
    }
}

/// Have `port` report `source`'s events with `key` (needs `WRITE` on the port
/// and `READ` on the source's handle). `NotServer` for the calls of an
/// endpoint this task does not serve, `Busy` for a source that reports to
/// another port, `Cap(NoSpace)` for a port whose source table is full.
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

/// Remove the sources of type `kind` bound to `port` with `key`. `NoSource`
/// when there was none.
#[inline(always)]
pub fn unbind(port: CapRef<'_, Port>, kind: Kind, key: u64) -> Result<(), PortError> {
    done(invoke(port.raw(), PORT_BIND, [kind as u64 | PORT_BIND_F_REMOVE, 0, key, 0]).0)
}

/// Take the next event of `port` without blocking: `None` when none is
/// pending.
#[inline(always)]
pub fn poll(port: CapRef<'_, Port>) -> Result<Option<Event>, PortError> {
    let mut b = [0u8; EVENT_BYTES];
    match invoke(port.raw(), PORT_POLL, [b.as_mut_ptr() as u64, 0, 0, 0]).0 {
        r if r > 0 => Ok(Some(port_event_decode(&b))),
        r if r == -(azos_abi::error::Status::Again as isize) => Ok(None),
        r => Err(port_error(r)),
    }
}

/// Wait until `port` has an event or `deadline_ns` passes (absolute, on the
/// time counter; `u64::MAX` none, an instant already past polls): `None` when
/// the deadline passed with nothing ready. `Cap(Stale)` when the port is
/// destroyed during the wait, `Cap(NoSpace)` when it has its maximum number of
/// waiters, `Busy` when the scheduler refused to block.
#[inline(always)]
pub fn wait(port: CapRef<'_, Port>, deadline_ns: u64) -> Result<Option<Event>, PortError> {
    let mut b = [0u8; EVENT_BYTES];
    match unsafe { syscall3(SYS_PORT_WAIT, port.raw() as u64, b.as_mut_ptr() as u64, deadline_ns) } {
        0 => Ok(None),
        r if r > 0 => Ok(Some(port_event_decode(&b))),
        r => Err(port_error(r)),
    }
}

/// Destroy the port behind `port`; the `Cap` that holds it keeps the word,
/// and a later use of it answers `Cap(Stale)`. Dropping the `Cap` destroys
/// it too.
#[inline(always)]
pub fn destroy(port: CapRef<'_, Port>) -> Result<(), PortError> {
    done(invoke(port.raw(), PORT_DESTROY, [0; 4]).0)
}

/// The level a pressure event reports: 0 normal, 1 warning (reclaim is due),
/// 2 critical (the limit is reached); `None` for any other event.
#[inline(always)]
pub fn pressure_level(ev: &Event) -> Option<u8> {
    (ev.source_type == PORT_EVENT_PRESSURE).then_some(ev.source_id as u8)
}

/// The topology row a `PORT_EVENT_LAZY` event names; `None` for any other event.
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
