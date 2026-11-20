// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
extern crate alloc;

// A build that skips tools/build/kconfig_to_cargo.py (a bare `cargo build
// --features personality-linux`) could compile the Linux translation into a kernel
// whose constants refuse Linux tasks, or leave it out of one that admits them.
const _: () = assert!(
    cfg!(feature = "personality-linux") == azos_limits::PERSONALITY_LINUX,
    "cargo feature `personality-linux` and Kconfig PERSONALITY_LINUX disagree: build through tools/build/kconfig_to_cargo.py"
);
const _: () = assert!(
    cfg!(feature = "personality-foreign") == azos_limits::PERSONALITY_FOREIGN,
    "cargo feature `personality-foreign` and Kconfig PERSONALITY_FOREIGN disagree: build through tools/build/kconfig_to_cargo.py"
);

// The device hosts are compiled with the dispatcher's own domain and board
// features; a mismatch would host another machine's devices.
const _: () = assert!(
    cfg!(feature = "use-robot") == azos_devhost::USE_ROBOT
        && cfg!(feature = "board-io") == azos_devhost::BOARD_IO
        && cfg!(feature = "virtio-snd") == azos_devhost::VIRTIO_SND,
    "azos_syscall and azos_devhost were built with different use-robot, board-io or virtio-snd"
);

pub mod file_ops;
pub mod file_map;
pub mod numbers;
pub mod handlers;
pub mod ipc_handlers;
pub mod ioring_ops;
pub mod ioring_sqpoll;
pub mod syscall_table;
pub mod syscall_out;
pub mod dispatch;
// Kconfig IPC_FASTPATH (Chain E stage a): the fast call and reply from the
// trap entry.
pub mod fastpath;
#[cfg(feature = "kheap-census")]
pub mod kheap_census;
pub mod mmio;
pub(crate) mod phys_map;
pub mod ioport;
pub mod sleep;
pub mod spawn;
pub mod spawn_handoff;
pub mod named_cap;
/// The verified-image digest cache.
pub mod image_cache;
/// The topology row each task was seeded from.
pub mod seed_row;
/// What the child of a `SYS_FOREIGN_FORK` holds (descriptors, its row's capabilities).
#[cfg(feature = "personality-foreign")]
pub mod foreign_fork;
/// The native thread calls (620..=623).
pub mod threads;
pub mod topo_sched;
pub use azos_devhost::motor_host;
pub use azos_devhost::authority_host;
pub use azos_devhost::sensor_host;
pub use azos_devhost::block_host;
pub mod link_key;
pub mod entropy;
/// The kernel's clock discipline and the `Clock` interface it hosts.
pub mod clock;
/// The `Net` interface the kernel hosts: the resolver and the SNTP client's state.
pub use azos_devhost::net_host;
/// The `Display` interface the kernel hosts: the framebuffer's connector, its modes
/// and the path from a display server's surface to the screen.
pub use azos_devhost::display;
/// The `Sound` interface the kernel hosts: the virtio-sound device's PCM streams over
/// memory-object periods.
#[cfg(feature = "virtio-snd")]
pub use azos_devhost::sound_host;
/// The `Adc` interface the kernel hosts: the board's converter channels.
#[cfg(feature = "board-io")]
pub use azos_devhost::adc_host;
/// Volatile memory objects: the `MemCtl` interface the kernel hosts.
pub mod memctl;
/// Keys held for their users, used by handle: the `Keys` interface the kernel hosts.
pub mod keys;
/// The envelope rule of the effects a task asks for (`mic`, `cam`).
pub use azos_devhost::effect;
/// The check of a mounted volume, run by hand: the `Volume` interface the kernel hosts.
pub use azos_devhost::volume_host;
/// The frame class's pool and the `Frame` interface the kernel hosts: the camera's
/// frames, copied to a task's buffer.
#[cfg(feature = "use-robot")]
pub use azos_devhost::frame_host;
/// D6 part A: the interfaces the kernel hosts, served from endpoints.
pub mod khost;
pub mod vdso_notify;
pub mod ushell;
pub mod exec_grant;
// The Linux personality's translation (Kconfig `PERSONALITY_LINUX`).
#[cfg(feature = "personality-linux")]
pub mod linux;
#[cfg(feature = "personality-linux")]
mod linux_native;
#[cfg(feature = "personality-foreign")]
pub mod foreign;
// The personalities this build enables and the calls routed through them.
pub mod personality;
/// D6: `SYS_INVOKE`, the operations on a handle.
pub mod invoke;
pub mod memory;
/// D6: the handle family: `SYS_CAP_INFO`, `_CLOSE`, `_DERIVE`, `_REVOKE`.
pub mod caps;
// The power family's typed call (614).
pub mod power;
/// System power assertions (the `powerassert` endpoint).
pub mod power_assert;
/// D6 part A: the `Gpio`, `I2c` and `Pwm` interfaces the kernel hosts.
pub use azos_devhost::devices;
// The `QUEUE_NICQ_*` ops: a NIC queue run from ring 3 on a pair of rings.
pub mod nicq;
/// `Cap<Domain>`: the handle a spawn gives for the child's Domain, and its ops.
pub mod domain_cap;
/// `Cap<Thread>`: the handle a thread create gives, and the delegate that takes it.
pub mod thread_cap;
/// Hypervisor step H1 (Kconfig HV): the `Vm` and `Vcpu` interfaces the kernel hosts.
#[cfg(feature = "hv")]
pub mod vm;
/// The flight, behavior, config and OTA typed calls (615..=618).
pub mod families;
/// The kernel tracer's control call (632).
pub mod trace_ctl;
/// ABI v2 of the call (633..=637).
pub mod ipc_v2;
/// The call side of lazy start: the wake and the bounded wait (Kconfig `LAZY_START`).
pub mod lazy_call;
/// The deadline a v2 call carries, checked before it is queued.
pub mod ipc_deadline;
/// The kernel's own calls to an endpoint a task serves (Phase 4 elasticity).
pub mod kcall;
pub mod schedctl;
/// Which ring-3 task commands each wheel; its exit stops them.
pub use azos_devhost::motor_commander;
#[cfg(any(feature = "lx-loader", feature = "az-modules"))]
pub mod module_ops;
/// The module window: exact placement for a Linux driver server's modules.
pub mod module_window;
/// The pure token table `module_ops` keeps (host-tested).
#[cfg(any(feature = "lx-loader", feature = "az-modules"))]
pub mod module_tokens;
/// The build-time digest of a module's relocated text (host-tested).
#[cfg(any(feature = "lx-loader", feature = "az-modules"))]
pub mod module_postreloc;
/// Which modules an admitted device justifies (host-tested).
#[cfg(any(feature = "lx-loader", feature = "az-modules"))]
pub mod module_map;
// Without the Robot domain: what the motor and robot-sensor syscalls see in
// place of the robot crates (see the module doc).
#[cfg(not(feature = "use-robot"))]
pub use azos_devhost::no_robot;

pub use dispatch::{
    syscall_dispatch, syscall_dispatch_out, syscall_entry_fast, syscall_register_only, syscall_verdict,
    syscall_dispatch_checked,
    SyscallEntry, SyscallOut, SYSCALL_OUT_REGS,
};
pub use numbers::*;
