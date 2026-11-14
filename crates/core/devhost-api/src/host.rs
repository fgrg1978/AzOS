// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the host of a device interface provides, in the kernel or in ring 3
//! (`Documentation/contracts/devhost.md`).
//!
//! A driver whose chip logic is one source runs under one of two hosts, which
//! its topology row's placement picks: the kernel, which serves a call on the
//! caller's own stack from any CPU and never blocks, or a ring-3 program, which
//! serves its endpoint from one port. One implementation of this trait is
//! compiled for both, so a `stateless` row moves between them with nothing
//! carried across: the old host quiesces, resets and unbinds, the new one
//! binds. A row that is not stateless never moves; a later hand-over of state
//! between the two would be a pair of methods this trait does not have yet.
//!
//! Every method takes `&self`: a kernel host is reached through one function
//! pointer from any CPU at once, so the host keeps its own exclusion (the lock
//! a call already takes around its handful of register writes) and is `Sync`.
//! It is called through a generic or that pointer, never through `dyn`.

use azos_abi::ipc_msg::MsgDesc;
use azos_hwbus::Device;
use azos_topology::placement::PlaceSpec;

/// What a host is told of the caller of one request. The kernel's caller
/// (`azos_devhost::caller::Caller`) carries its task and rights too; a ring-3
/// host has the badge its message came with.
pub trait Who {
    /// The badge of the capability the call came through.
    fn badge(&self) -> u32;
}

/// The exclusion a host keeps around its state: the kernel's spin lock, or a
/// ring-3 program's. Held across a handful of register writes, never across
/// a wait.
pub trait HostLock<T>: Sync {
    /// Run `f` on the state, holding the lock.
    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R;
}

/// Why a lifecycle step did not complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostError {
    /// The host is not bound to its device, or the row it was asked to bind
    /// for is not one it can serve (its `stateless` disagrees).
    NotBound,
    /// Ops are still in flight.
    Busy,
    /// The device refused a write the step needed.
    Device,
    /// The device did not answer in time.
    Timeout,
}

/// The host side of a device interface's driver. Order: `bind`, any number of
/// `serve`, then `quiesce`, `reset`, `unbind`.
pub trait DeviceHost: Sync {
    /// The host key of the interface it serves (`azos_devif::key`); 0 for a
    /// task-hosted interface, which has no row in the kernel's endpoint table.
    const KEY: u16;
    /// Whether a restart on the other host needs nothing but the row and the
    /// device; it must equal the row's `stateless`.
    const STATELESS: bool;
    /// The driver's `DRV_<NAME>` name (`azos_topology::placement`).
    const DRIVER: &'static str;
    /// Is it a driver a safety decision reads? Such a driver has a kernel host
    /// only: every ring-3 host's entry refuses it at compile time.
    const SAFETY_READ: bool = azos_topology::placement::safety_read(Self::DRIVER);
    /// Take the device, which a previous host may have left in any state, to
    /// the state it serves from, for the row `place`. `dev` is `None` for a
    /// device that is a channel of another driver's (the buzzer on its PWM
    /// line).
    fn bind(&self, dev: Option<&Device>, place: &PlaceSpec) -> Result<(), HostError>;
    /// No new op starts; in-flight ops complete or fail, and work an earlier op
    /// left pending (a timed step) is dropped.
    fn quiesce(&self) -> Result<(), HostError>;
    /// The device at its power-on state: no DMA bound, no interrupt line held.
    fn reset(&self) -> Result<(), HostError>;
    /// Give the device up; nothing of the host's state survives it.
    fn unbind(&self);
    /// Serve one request for `who`: decode `req`, run the op, write the reply
    /// (always a valid reply, as `<Name>Idl::dispatch` writes it).
    fn serve<W: Who>(&self, who: &W, req: &MsgDesc, rep: &mut MsgDesc);
}
