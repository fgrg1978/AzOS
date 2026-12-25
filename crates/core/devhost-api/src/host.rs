// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One implementation, two hosts: the kernel (any CPU, the caller's stack, never blocks) or ring 3 (one port). A `stateless` row moves with nothing carried (quiesce, reset, unbind, then bind). Any other row never moves. This trait has no hand-over of state.
//! Every method takes `&self`. One function pointer, any CPU, so the host keeps its own exclusion and is `Sync`. Never `dyn`.

use azos_abi::ipc_msg::MsgDesc;
use azos_hwbus::Device;
use azos_safety_list::PlaceSpec;

/// The kernel's caller carries its task and rights. A ring-3 host has the badge its message came with.
pub trait Who {
    fn badge(&self) -> u32;
}

/// The host's own exclusion. Held across a handful of register writes, never across a wait.
pub trait HostLock<T>: Sync {
    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostError {
    /// Not bound to its device, or the row's `stateless` is not one this host serves.
    NotBound,
    Busy,
    /// The device refused a write the step needed.
    Device,
    Timeout,
}

/// Order is `bind`, any number of `serve`, then `quiesce`, `reset`, `unbind`.
pub trait DeviceHost: Sync {
    /// Host key (`azos_devif::key`). 0 is a task-hosted interface, with no row in the kernel's endpoint table.
    const KEY: u16;
    /// A restart on the other host needs only the row and the device. Must equal the row's `stateless`.
    const STATELESS: bool;
    /// The driver's `DRV_<NAME>` (`azos_safety_list`).
    const DRIVER: &'static str;
    /// A driver a safety decision reads. Kernel host only: every ring-3 entry refuses it at compile time.
    const SAFETY_READ: bool = azos_safety_list::safety_read(Self::DRIVER);
    /// Bring the device to the state this host serves from, for `place`. A previous host may have left any state. `dev` is `None` for a channel of another driver (the buzzer on its PWM line).
    fn bind(&self, dev: Option<&Device>, place: &PlaceSpec) -> Result<(), HostError>;
    /// No new op starts. In-flight ops complete or fail, and work an earlier op left pending (a timed step) is dropped.
    fn quiesce(&self) -> Result<(), HostError>;
    /// Reserved, between `quiesce` and `reset`: serve again over the device as it was left. No host has it.
    fn resume(&self) -> Result<(), HostError> {
        Err(HostError::NotBound)
    }
    /// Power-on state: no DMA bound, no interrupt line held.
    fn reset(&self) -> Result<(), HostError>;
    /// Give the device up. Nothing of the host's state survives.
    fn unbind(&self);
    /// Decode `req`, run the op, and write a reply. The reply is always valid.
    fn serve<W: Who>(&self, who: &W, req: &MsgDesc, rep: &mut MsgDesc);
}
