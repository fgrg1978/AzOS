// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel half of a device interface, served on the caller's stack. The endpoint table and the call path stay in `azos_syscall::khost`.
#![no_std]
extern crate alloc;

pub mod bus_actuator;
pub mod bus_stale;
pub mod caller;
pub mod denial;
pub mod hosted_deadline;
pub mod output_gate;
pub mod row;

pub use azos_devhost_api::{buzzer, host, DeviceHost, HostError, HostLock, Who};
#[cfg(feature = "board-io")]
pub mod buzzer_host;

pub mod block_host;
pub mod authority_host;
pub mod net_host;
pub mod volume_host;

pub mod devices;
#[cfg(feature = "board-io")]
pub mod adc_host;
#[cfg(feature = "virtio-snd")]
pub mod sound_host;
#[cfg(feature = "camera")]
pub mod frame_host;
pub mod display;
pub mod effect;
pub mod sensor_host;
pub mod motor_host;
pub mod motor_commander;
#[cfg(not(feature = "use-robot"))]
pub mod no_robot;

/// Features this crate was built with. The dispatcher's `cfg` must match, or it serves a different machine.
pub const USE_ROBOT: bool = cfg!(feature = "use-robot");
pub const CAMERA: bool = cfg!(feature = "camera");
pub const BOARD_IO: bool = cfg!(feature = "board-io");
pub const VIRTIO_SND: bool = cfg!(feature = "virtio-snd");
