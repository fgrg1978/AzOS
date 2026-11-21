// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel side that hosts drivers (`Documentation/contracts/devhost.md`).
//!
//! A device interface is served by the kernel, on the caller's stack, or by a
//! ring-3 driver. This crate is the kernel's half: [`caller::Caller`], the
//! [`row::Hosted`] row, the servers, and [`DeviceHost`]. The endpoint table
//! and the call path stay in `azos_syscall::khost`.
#![no_std]
extern crate alloc;

pub mod caller;
pub mod denial;
pub mod hosted_deadline;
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

/// `Gpio`, `I2c`, `Pwm`, `Spi`, `Can` and `Uart`, the queues, the pump, and the lines no capability reaches.
pub mod devices;
/// The `Adc` interface the kernel hosts: the board's converter channels.
#[cfg(feature = "board-io")]
pub mod adc_host;
/// The `Sound` interface the kernel hosts: the virtio-sound device's PCM
/// streams over memory-object periods.
#[cfg(feature = "virtio-snd")]
pub mod sound_host;
/// The frame class's pool and the `Frame` interface the kernel hosts: the
/// camera's frames, copied to a task's buffer.
#[cfg(feature = "use-robot")]
pub mod frame_host;
/// The `Display` interface the kernel hosts: the framebuffer's connector, its
/// modes and the path from a display server's surface to the screen.
pub mod display;
/// The envelope rule of the effects a task asks for (`mic`, `cam`).
pub mod effect;
/// The `Sensor` interface the kernel hosts, and its vDSO bind.
pub mod sensor_host;
/// The `Motor` interface the kernel hosts: one wheel and the drivetrain's PID
/// loop, through the effect gate; and the e-stop handler it runs.
pub mod motor_host;
/// Which ring-3 task commands each wheel; its exit stops them.
pub mod motor_commander;
/// Without the Robot domain: what the device hosts see in place of the robot
/// crates.
#[cfg(not(feature = "use-robot"))]
pub mod no_robot;

/// Features this crate was built with. The dispatcher's `cfg` must match, or it serves a different machine.
pub const USE_ROBOT: bool = cfg!(feature = "use-robot");
pub const BOARD_IO: bool = cfg!(feature = "board-io");
pub const VIRTIO_SND: bool = cfg!(feature = "virtio-snd");
