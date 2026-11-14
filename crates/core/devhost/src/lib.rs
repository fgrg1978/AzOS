// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel side that hosts drivers (`Documentation/contracts/devhost.md`).
//!
//! A device interface (`azos_devif`) is served either by the kernel, on the
//! caller's own stack, or by a ring-3 driver from its endpoint. This crate is
//! the kernel's half: what an op knows of its caller ([`caller::Caller`]), the
//! row a hosted interface takes in the kernel's endpoint table
//! ([`row::Hosted`]), the servers of the interfaces it hosts, and
//! [`DeviceHost`], the lifecycle a driver's host gives the placement. The table
//! itself and the call path into it stay with the dispatcher
//! (`azos_syscall::khost`), which names the non-device interfaces too.
#![no_std]
extern crate alloc;

pub mod caller;
pub mod denial;
pub mod row;

/// `DeviceHost`: what the host of a device interface provides, in the kernel
/// or in ring 3, and the buzzer's host over it (`azos_devhost_api`, which a
/// ring-3 driver links too).
pub use azos_devhost_api::{buzzer, host, DeviceHost, HostError, HostLock, Who};
/// The buzzer's kernel host (Kconfig BOARD_IO: the PWM driver it plays through).
#[cfg(feature = "board-io")]
pub mod buzzer_host;

/// The `Block` interface the kernel hosts: a partition, by sector, inline or
/// queued from an io_ring.
pub mod block_host;
/// The `Authority` interface the kernel hosts: a ring-3 engine's protocol frame, answered by its extension's handler.
pub mod authority_host;
/// The `Net` interface the kernel hosts: the resolver and the SNTP client's state.
pub mod net_host;
/// The check of a mounted volume, run by hand: the `Volume` interface the kernel hosts.
pub mod volume_host;
