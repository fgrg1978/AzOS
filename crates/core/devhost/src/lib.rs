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

/// D6 part A: the `Gpio`, `I2c`, `Pwm`, `Spi`, `Can` and `Uart` interfaces
/// the kernel hosts, the client queues, the device pump, and the lines no
/// device capability reaches (a motor's, the safety core's).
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

/// The features this crate was built with, which the dispatcher's must equal
/// (asserted there): a host compiled against the other half of a `cfg`
/// would serve a different machine.
pub const USE_ROBOT: bool = cfg!(feature = "use-robot");
pub const BOARD_IO: bool = cfg!(feature = "board-io");
pub const VIRTIO_SND: bool = cfg!(feature = "virtio-snd");
