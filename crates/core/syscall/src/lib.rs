// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
extern crate alloc;

// A bare cargo feature can disagree with Kconfig. The image is built through tools/build/kconfig_to_cargo.py.
const _: () = assert!(
    cfg!(feature = "personality-linux") == azos_limits::PERSONALITY_LINUX,
    "cargo feature `personality-linux` and Kconfig PERSONALITY_LINUX disagree: build through tools/build/kconfig_to_cargo.py"
);
const _: () = assert!(
    cfg!(feature = "personality-foreign") == azos_limits::PERSONALITY_FOREIGN,
    "cargo feature `personality-foreign` and Kconfig PERSONALITY_FOREIGN disagree: build through tools/build/kconfig_to_cargo.py"
);

// A mismatch hosts another machine's devices.
const _: () = assert!(
    cfg!(feature = "use-robot") == azos_devhost::USE_ROBOT
        && cfg!(feature = "board-io") == azos_devhost::BOARD_IO
        && cfg!(feature = "virtio-snd") == azos_devhost::VIRTIO_SND
        && cfg!(feature = "camera") == azos_devhost::CAMERA,
    "azos_syscall and azos_devhost were built with different use-robot, board-io, virtio-snd or camera"
);

pub mod file_ops;
pub mod file_map;
pub mod file_lease;
pub mod name_lease;
mod dir_gate;
mod folder_ops;
pub mod ending;
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
mod fork_regions;
pub mod numbers;
pub mod handlers;
pub mod exec_bounce;
pub mod ipc_handlers;
pub mod ioring_ops;
pub mod rt_socket;
pub mod denial_record;
mod sealed_range;
pub mod ioring_sqpoll;
pub mod syscall_table;
pub mod syscall_out;
pub mod dispatch;
pub mod trap;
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
pub(crate) mod net_cap;
pub mod victim_cap;
pub mod image_cache;
pub mod image_by_name;
pub mod seed_row;
pub mod row_seed;
/// What the child of a `SYS_FOREIGN_FORK` holds (descriptors, its row's capabilities).
#[cfg(feature = "personality-foreign")]
pub mod foreign_fork;
pub mod threads;
pub mod topo_sched;
pub use azos_devhost::motor_host;
pub use azos_devhost::authority_host;
pub use azos_devhost::sensor_host;
pub use azos_devhost::block_host;
pub mod link_key;
pub mod entropy;
pub mod clock;
pub use azos_devhost::net_host;
pub use azos_devhost::display;
#[cfg(feature = "virtio-snd")]
pub use azos_devhost::sound_host;
#[cfg(feature = "board-io")]
pub use azos_devhost::adc_host;
pub mod memctl;
pub mod keys;
pub mod first_user;
mod login_proof;
/// The envelope rule of the effects a task asks for (`mic`, `cam`).
pub use azos_devhost::effect;
pub use azos_devhost::volume_host;
#[cfg(feature = "camera")]
pub use azos_devhost::frame_host;
pub mod khost;
pub mod vdso_notify;
pub mod ushell;
pub mod exec_grant;
#[cfg(feature = "personality-linux")]
pub mod linux;
#[cfg(feature = "personality-linux")]
mod linux_native;
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
mod linux_place;
#[cfg(feature = "personality-foreign")]
pub mod foreign;
pub mod personality;
pub mod invoke;
pub mod memory;
/// `SYS_CAP_INFO`, `_CLOSE`, `_DERIVE`, `_REVOKE`.
pub mod caps;
// The power family's typed call (614).
pub mod power;
pub mod suspend_notice;
pub mod power_assert;
pub use azos_devhost::devices;
// The `QUEUE_NICQ_*` ops: a NIC queue run from ring 3 on a pair of rings.
pub mod nicq;
pub mod domain_cap;
pub mod thread_cap;
/// `NODE_SWAP_ON` and `NODE_SWAP_OFF` on a `Cap<Swap>`.
pub mod swap_ctl;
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
mod acting_for;
/// Which descriptor-form calls go straight to a parked server.
pub mod ipc_fast_gate;
/// How many calls took the fast path and how many the ordinary one.
pub mod ipc_path_count;
pub mod kcall;
pub mod schedctl;
/// Which ring-3 task commands each wheel; its exit stops them.
pub use azos_devhost::motor_commander;
#[cfg(feature = "module-loader")]
pub mod module_ops;
/// The module window: exact placement for a module host's modules.
pub mod module_window;
#[cfg(feature = "module-loader")]
pub mod module_tokens;
/// The build-time digest of a module's relocated text (host-tested).
#[cfg(feature = "module-loader")]
pub mod module_postreloc;
/// Which modules an admitted device justifies (host-tested).
#[cfg(feature = "module-loader")]
pub mod module_map;
// What the motor and robot-sensor syscalls see without the Robot domain.
#[cfg(not(feature = "use-robot"))]
pub use azos_devhost::no_robot;

pub use dispatch::{
    syscall_dispatch, syscall_dispatch_out, syscall_entry_fast, syscall_register_only, syscall_verdict,
    syscall_dispatch_checked,
    SyscallEntry, SyscallOut, SYSCALL_OUT_REGS,
};
pub use numbers::*;
