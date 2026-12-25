// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A foreign table refuses an id the native table holds. A topology row overrides native, then foreign. Kconfig `HWBUS_AUTOBIND` is `Auto` or `TopologyOnly` (otherwise "detected, not admitted").
//! Ids with no ops do not compile. A driver whose ids matched nothing starts nothing. A foreign class server starts only once an id matched. No arch code, no locks, no I/O.

#![no_std]
#![forbid(unsafe_code)]

pub const API_LEVEL: u16 = 16;

pub mod bus;
pub mod device;
pub mod masters;
pub mod policy;
pub mod record;
pub mod tables;

pub use bus::{
    Access, AddError, Binding, Bus, Drivers, Event, Handle, Part, PartRefusal, ProbeError, Rules, Sink, Slot, State, UnbindError, WindowRefusal,
    MAX_DEVICES, PROTECTED_RANGES,
};
pub use bus::PeerRefusal;
pub use bus::{BLOCK_FRAMES, HOLDERS, LINKS};
pub use record::{Env, Held, Host, Op, Ops, Power, Record, Records, Unbind};
pub use masters::{dt_role, DtRole};
pub use device::{BusKind, Device, Name, PciId, COMPAT_LEN, IO_BARS, MESSAGE_RANGES, NAME_LEN, WINDOWS};
pub use azos_hwbus_match::pattern;
pub use pattern::{Pattern, ANY};
pub use policy::{decide, natural, Choice, Policy, Refusal, Row, Verdict};
pub use tables::{DriverIds, NativeEntry, DRIVERS, NATIVE};
#[cfg(feature = "foreign")]
pub use tables::{first_conflict, ForeignEntry};
