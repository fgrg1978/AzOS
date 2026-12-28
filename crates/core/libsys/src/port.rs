// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Typed event ports. One `Cap<Port>` gathers sources and one wait takes the next event. A trap borrows a `CapRef` and never closes the handle. Closing the cap destroys the port.

use azos_abi::call_error::PortError;
use azos_abi::cap::targets::{Domain, Endpoint, IoRing, Port, Shm};
use azos_abi::cap::{Cap, CapRef};
use azos_abi::invoke::{DOMAIN_CREATE_PORT, DOMAIN_SELF, PORT_BIND, PORT_DESTROY, PORT_POLL};
use azos_abi::reserved::PORT_KEY_LIBRARY;
use azos_abi::syscall_nr::{
    port_event_decode, PortEventInfo, PORT_BIND_F_REMOVE, PORT_WAIT_EVENT_BYTES, PORT_EVENT_OVERFLOW, PORT_EVENT_PRESSURE, PORT_EVENT_TRIM, PORT_SRC_CALLS, PORT_SRC_DOMAIN,
    PORT_EVENT_LAZY, PORT_SRC_DOORBELL, PORT_SRC_ENDPOINT, PORT_SRC_LAZY, PORT_SRC_OBJECT, PORT_SRC_PRESSURE, PORT_SRC_RING, PORT_SRC_TIMER, PORT_TIMER_CLOCK_SHIFT,
    PORT_TIMER_F_CANCEL_ON_STEP, SYS_PORT_WAIT,
};
use azos_abi::time::ClockId;

use super::{invoke_args, invoke_values, syscall4};

pub type Event = PortEventInfo;

#[derive(Clone, Copy, Debug)]
pub enum Source<'a> {
    Calls(CapRef<'a, Endpoint>),
    /// `PORT_EVENT_NO_SENDERS` when nobody is left who holds `WRITE` without `READ` on the endpoint this task serves; at once when nobody is.
    Senders(CapRef<'a, Endpoint>),
    Ring(CapRef<'a, IoRing>),
    /// One-shot `PORT_EVENT_TIMER` at absolute `deadline_ns`. Binding the key again re-arms it.
    Timer { deadline_ns: u64 },
    /// A timer on `clock` (`ClockId::MONO`, `REAL` or `BOOT`): the first `PORT_EVENT_TIMER` at absolute `deadline_ns` on it, then one every `interval_ns` at `deadline_ns + k * interval_ns` (0: once). Its code counts the periods since the last event taken. With `cancel_on_step` a step of the wall clock ends a `REAL` timer with one `PORT_EVENT_TIMER_CANCELLED`. Binding the key again re-arms it.
    TimerOn { deadline_ns: u64, interval_ns: u64, clock: ClockId, cancel_on_step: bool },
    /// `PORT_EVENT_DOORBELL` for each futex wake of the word at byte `offset`.
    Doorbell { region: CapRef<'a, Shm>, offset: u32 },
    /// `PORT_EVENT_OBJECT` when a hardware error takes a page of the memory object.
    Object(CapRef<'a, Shm>),
    /// One `PORT_EVENT_SOURCE_GONE` when the child Domain's last member ends: `PeerDied`, exit code as the source.
    Domain(CapRef<'a, Domain>),
    /// `PORT_EVENT_PRESSURE` when this Domain's frame budget changes level ([`pressure_level`]). A second binding replaces the first.
    Pressure,
    /// `PORT_EVENT_PRESSURE` of the Domain a capability with `READ` names, told to this port beside the one that Domain binds for itself. One live observer per Domain: another port is `Busy`.
    Observe(CapRef<'a, Domain>),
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
    create_with(0)
}

/// A port whose waits acknowledge the interrupt lines they delivered to the waiting thread: no `DEVICE_IRQ_ACK` between the handler and its next wait (`PORT_CREATE_F_ACK_ON_WAIT`).
#[inline(always)]
pub fn create_acking() -> Result<Cap<Port>, PortError> {
    create_with(azos_abi::syscall_nr::PORT_CREATE_F_ACK_ON_WAIT)
}

#[inline(always)]
fn create_with(flags: u64) -> Result<Cap<Port>, PortError> {
    let r = invoke_values::<DOMAIN_CREATE_PORT>(DOMAIN_SELF.to_word(), [0, flags, 0, 0]).0;
    if r > 0 {
        Ok(unsafe { Cap::from_raw_unchecked(r as azos_abi::cap::HandleWord) })
    } else {
        Err(port_error(r))
    }
}

/// Report `source` on `port` under `key` (`WRITE` on the port, `READ` on the source). `NotServer` if this task does not serve the endpoint, `Busy` if it reports elsewhere, `Cap(NoSpace)` if the source table is full.
/// `Denied`, with no call, for a key of the runtime library's ([`PORT_KEY_LIBRARY`]).
#[inline(always)]
pub fn bind(port: CapRef<'_, Port>, source: Source<'_>, key: u64) -> Result<(), PortError> {
    own_key(key)?;
    let w = match source {
        Source::Calls(ep) => [PORT_SRC_CALLS, ep.raw() as u64, key, 0],
        Source::Senders(ep) => [PORT_SRC_ENDPOINT, ep.raw() as u64, key, 0],
        Source::Ring(ring) => [PORT_SRC_RING, ring.raw() as u64, key, 0],
        Source::Timer { deadline_ns } => [PORT_SRC_TIMER, deadline_ns, key, 0],
        Source::TimerOn { deadline_ns, interval_ns, clock, cancel_on_step } => {
            let kind = u64::from(clock.0 >> ClockId::INDEX_BITS) << PORT_TIMER_CLOCK_SHIFT;
            let cancel = if cancel_on_step { PORT_TIMER_F_CANCEL_ON_STEP } else { 0 };
            [PORT_SRC_TIMER | kind | cancel, deadline_ns, key, interval_ns]
        }
        Source::Doorbell { region, offset } => [PORT_SRC_DOORBELL, region.raw() as u64, key, offset as u64],
        Source::Object(o) => [PORT_SRC_OBJECT, o.raw() as u64, key, 0],
        Source::Domain(d) => [PORT_SRC_DOMAIN, d.raw() as u64, key, 0],
        Source::Pressure => [PORT_SRC_PRESSURE, DOMAIN_SELF.to_wire(), key, 0],
        Source::Observe(d) => [PORT_SRC_PRESSURE, d.raw() as u64, key, 0],
        Source::Lazy => [PORT_SRC_LAZY, 0, key, 0],
    };
    done(invoke_values::<PORT_BIND>(port.raw(), w).0)
}

/// Drop sources of `kind` bound under `key`. `NoSource` when there were none.
#[inline(always)]
pub fn unbind(port: CapRef<'_, Port>, kind: Kind, key: u64) -> Result<(), PortError> {
    own_key(key)?;
    done(invoke_values::<PORT_BIND>(port.raw(), [kind as u64 | PORT_BIND_F_REMOVE, 0, key, 0]).0)
}

/// Stop observing the pressure of the Domain `domain` names, bound under `key`. `NoSource` when this port was not its observer.
#[inline(always)]
pub fn unobserve(port: CapRef<'_, Port>, domain: CapRef<'_, Domain>, key: u64) -> Result<(), PortError> {
    own_key(key)?;
    done(invoke_values::<PORT_BIND>(port.raw(), [PORT_SRC_PRESSURE | PORT_BIND_F_REMOVE, domain.raw() as u64, key, 0]).0)
}

/// A program's keys leave the runtime library's ([`PORT_KEY_LIBRARY`]) alone.
#[inline(always)]
fn own_key(key: u64) -> Result<(), PortError> {
    if key & PORT_KEY_LIBRARY != 0 { Err(PortError::Denied) } else { Ok(()) }
}

/// Next event, or `None` if none is pending. Does not block.
#[inline(always)]
pub fn poll(port: CapRef<'_, Port>) -> Result<Option<Event>, PortError> {
    let mut b = [0u8; PORT_WAIT_EVENT_BYTES];
    match invoke_args::<PORT_POLL, _>(port.raw(), (&mut b,)).0 {
        r if r > 0 => Ok(Some(port_event_decode(&b))),
        r if r == -(azos_abi::error::Status::Again as isize) => Ok(None),
        r => Err(port_error(r)),
    }
}

/// Next event, or `None` if absolute `deadline_ns` passes first (`u64::MAX` waits, a past instant polls). `Cap(Stale)` if destroyed while waiting, `Cap(NoSpace)` at the waiter cap, `Busy` if the scheduler will not block.
#[inline(always)]
pub fn wait(port: CapRef<'_, Port>, deadline_ns: u64) -> Result<Option<Event>, PortError> {
    let mut buf = [[0; PORT_WAIT_EVENT_BYTES]; 1];
    let n = wait_batch(port, deadline_ns, &mut buf)?;
    Ok((n != 0).then(|| port_event_decode(&buf[0])))
}

/// Wait once and fill a prefix of `out` with wire events in delivery order.
/// The return value counts records suitable for `port_event_decode`.
pub fn wait_batch(port: CapRef<'_, Port>, deadline_ns: u64, out: &mut [[u8; PORT_WAIT_EVENT_BYTES]]) -> Result<usize, PortError> {
    if out.is_empty() {
        return Ok(0);
    }
    // Zero in a3 is the original single-event form.
    let count = if out.len() == 1 { 0 } else { out.len() as u64 };
    let r = unsafe { syscall4(SYS_PORT_WAIT, port.raw() as u64, out.as_mut_ptr() as u64, deadline_ns, count) };
    if r < 0 { Err(port_error(r)) } else { Ok(r as usize / PORT_WAIT_EVENT_BYTES) }
}

/// Destroy the port. The `Cap` word stays and a later use is `Cap(Stale)`. Drop destroys it too.
#[inline(always)]
pub fn destroy(port: CapRef<'_, Port>) -> Result<(), PortError> {
    done(invoke_values::<PORT_DESTROY>(port.raw(), [0; 4]).0)
}

/// Pressure level: 0 normal, 1 warning (reclaim is due), 2 critical (the limit is reached). `None` for any other event.
#[inline(always)]
pub fn pressure_level(ev: &Event) -> Option<u8> {
    (ev.source_type == PORT_EVENT_PRESSURE).then_some(ev.source_id as u8)
}

/// What a `PORT_EVENT_TRIM` asks of this Domain: give back about `pages`, and stop being asked for `wait_ms` milliseconds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Trim {
    pub pages: u32,
    pub wait_ms: u16,
}

/// The request a `PORT_EVENT_TRIM` event carries. `None` for any other event.
#[inline(always)]
pub fn trim_request(ev: &Event) -> Option<Trim> {
    (ev.source_type == PORT_EVENT_TRIM).then_some(Trim { pages: u32::try_from(ev.source_id).unwrap_or(u32::MAX), wait_ms: ev.code })
}

/// How many events the port's full queue dropped, for a `PORT_EVENT_OVERFLOW` event. `None` for any other event.
#[inline(always)]
pub fn events_lost(ev: &Event) -> Option<u16> {
    (ev.source_type == PORT_EVENT_OVERFLOW).then_some(ev.code)
}

/// Topology row a `PORT_EVENT_LAZY` event names. `None` for any other event.
#[inline(always)]
pub fn lazy_row(ev: &Event) -> Option<u32> {
    (ev.source_type == PORT_EVENT_LAZY).then_some(ev.source_id as u32)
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
