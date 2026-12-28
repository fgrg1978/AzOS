// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The built-in topology the kernel installs, and the shapes tests build without parsing TOML.

#![cfg_attr(not(feature = "builtin-images"), allow(dead_code, unused_imports, reason = "the rows of the built-in images are the users"))]

use azos_abi::cap::{CapKind, CapPerms, DirRights};

use crate::placement::{Host, PlaceSpec};
use crate::AdmissionError;
use crate::types::{
    CapSpec, ClassSpec, MaybeStr, PolicyKind, PolicyScope, PolicySpec, Preemption, SchedConfig, Topology, VolumeFormat,
    SwapSpec, UsbAuthorize, UsbSpec, VolumeSpec,
};

#[cfg(feature = "builtin-images")]
mod bench;
#[cfg(feature = "builtin-images")]
mod image_budgets;
#[cfg(feature = "builtin-images")]
pub use image_budgets::{
    built_layout, image_or_stand_in, BuiltImage, PKGD_MEM_PAGES, PKG_MEM_PAGES, STAND_IN_IMAGES, TYPE_CHECK,
    VMMD_MEM_PAGES,
};
#[cfg(feature = "builtin-images")]
pub use image_budgets::PKGD_REQUEST_PAGES;
#[cfg(feature = "builtin-images")]
use image_budgets::*;
mod commands;
mod hmi;
mod net_services;
mod pkg_ports;
mod records;
mod rpc;
mod sensors;
pub use sensors::INA219_DECLARED;
mod shell;
mod term_login;
#[cfg(feature = "builtin-images")]
pub mod test_rows;
mod tools;
mod view_caps;
mod vmm;

pub use commands::{CommandRow, COMMANDS};
pub use net_services::AUTORUN_NET;
pub use pkg_ports::PKG_MOUNT;

use self::{
    commands::*, hmi::*, net_services::*, pkg_ports::*, records::*, rpc::*, shell::*, term_login::*, tools::*, view_caps::*, vmm::*,
};

pub use tools::SWAP_MAIN;
pub use view_caps::{LOCKED_POWER_LAUNCH, NET_RESOLVE_OPS};

/// SMSC USB Ethernet on the Raspberry Pi 3 B hub.
const USB_VID_SMSC: u16 = 0x0424;

const NAME_SAFETY: &[u8] = b"safety_critical";
const NAME_HARD_RT: &[u8] = b"hard_rt";
const NAME_SOFT_RT: &[u8] = b"soft_rt";
const NAME_BEST_EFFORT: &[u8] = crate::types::DEFAULT_CLASS;
const NAME_IDLE: &[u8] = b"idle";
/// The class of an interactive shell session: the interactive class
/// (`SchedClass::from_name`: fair-share at the latency QoS tier, reported as
/// `interactive`), and the one class whose tasks act as a human
/// user (`principal = "user"`), so the kernel labels them so and only they may
/// mint a declassification warrant (`endpoint::mint_badged_issued`).
const NAME_SESSION: &[u8] = b"session";

/// Classes the built-in topology declares: the five budget classes and
/// `session`. The Kconfig range of `TOPOLOGY_MAX_CLASSES` starts here, and this
/// asserts it again so a build whose limit is lower fails to compile instead of
/// panicking while the topology is filled at boot.
const BUILTIN_CLASSES: usize = 6;
const _: () = assert!(
    crate::types::MAX_CLASSES >= BUILTIN_CLASSES,
    "TOPOLOGY_MAX_CLASSES is below the classes of the built-in topology"
);

const TASK_SUPERVISOR: &[u8] = b"supervisor";
const TASK_COMPANION_LINK: &[u8] = b"companion_link";
// Migration phase P1: the autorun ELF (`kernel/src/tasks/loader.rs`'s
// `autorun_task`) is not spawned from a topology `TaskSpec` today — no
// name→spawn wiring exists yet, that's a separate piece of work — but its
// cap grants ARE looked up by this name (`find_task(b"autorun")`) so the
// P1 topology→cap_store bridge has something declarative to seed instead
// of the kernel hard-coding motor ids a second time.
const TASK_AUTORUN: &[u8] = b"autorun";
// Spawned processes look their row up by the IMAGE name
// (`spawn_policy`'s `topology_key = profile.image`, pinned by
// `tests/host/seccomp-tests`). No row was ever named after an image, so every
// `SYS_SPAWN_EX` since native spawn from a path landed seeded exactly nothing — the
// mechanism was wired
// and had no data, which printed as `caps minted=0 (skipped 0)` and read like
// "this image declares none". This is the first such row.
#[cfg(feature = "ipc-endpoint-canary")]
const TASK_EPSRV_IMAGE: &[u8] = b"EPSRV.ELF";
/// The benchmark's server image. Same reasoning as `TASK_EPSRV_IMAGE`: the
/// role is the permission, the permission comes from the row, so the server
/// is its own image.
#[cfg(feature = "ipc-endpoint-canary")]
const TASK_VSSRV_IMAGE: &[u8] = b"VSSRV.ELF";
/// Does this build declare the benchmark server's row? A kernel that runs the benchmark does, whatever its volume lists:
/// without the row every IPC lane loses its peer.
pub const VSSRV_ROW: bool = azos_limits::USERSPACE_VSSRV || cfg!(feature = "vsbench-row");
/// The image `abitest` starts to watch processes live and die (`abichild`:
/// the behaviour is `argv[1]`). Test scaffolding like the two above: a row of
/// its own because a spawned image must have one.
#[cfg(feature = "ipc-endpoint-canary")]
const TASK_ABICHILD_IMAGE: &[u8] = b"ABICHILD.ELF";
/// The probe image `abitest` and `vsbench` spawn for their conformance and
/// benchmark lanes.
#[cfg(feature = "ipc-endpoint-canary")]
const TASK_UHELLO_IMAGE: &[u8] = b"UHELLO.ELF";
/// The native system test: the autorun image, and the copies of itself it starts as the other side of a check.
#[cfg(feature = "ipc-endpoint-canary")]
const TASK_NTEST_IMAGE: &[u8] = b"NTEST.ELF";
/// The ring-3 IPC probe, which starts itself again as its peers.
#[cfg(feature = "ipc-endpoint-canary")]
const TASK_IPCTEST_IMAGE: &[u8] = b"IPCTEST.ELF";
/// The children of its file and stream checks: an image of its own, so a row of its own holds what they need.
#[cfg(feature = "ipc-endpoint-canary")]
const TASK_NTFILES_IMAGE: &[u8] = b"NTFILES.ELF";

//
// `Makefile`'s disk-image ELF list used to be hand-maintained and drifted
// from what the project actually is (robot-shaped, decided before the
// generic-hybrid pivot). The rule now: an ELF ships on a BOARD's FAT32
// volume iff the topology declares a service that ELF provides.
// `tools/gen_board_elfs.rs` (via `tests/host/topology-tests`'s `board_elfs`
// binary) reads this by taking every `TaskSpec` name in `default_minimal()`
// that ends in `.ELF`, built with every topology feature OFF — no board
// Cargo feature turns `cap-refusal-canary`/`ipc-endpoint-canary`/
// `profile-actuation` on (see `Cargo.toml`), so a board build is exactly
// this crate's own default. `EPSRV.ELF`/`VSSRV.ELF` above are correctly
// absent from that list: their own doc comments already say "nothing a
// robot runs".
//
// These three ARE unconditional, unlike EPSRV/VSSRV, because all three are
// real board programs — `CONFIG.INI`'s `autorun=` key picks exactly ONE of
// them to actually run at flash/boot time, so a fielded device can be
// reassigned a role by editing that key alone, without rebuilding or
// reflashing any binary. All three therefore belong on the volume
// regardless of which one is currently configured.
//
// **These rows carry no capabilities of their own, on purpose.** The kernel
// does not resolve the autorun task's capabilities by image name — it looks
// up the single generic `TASK_AUTORUN` row above (`find_task(b"autorun")`,
// `kernel/src/tasks/loader.rs`), which is capability-migration debt (phase P1) this crate
// cannot close alone (that lookup is kernel code, out of this task's file
// ownership). So the actual grant a running `GPIODRV.ELF`/`REFLEX.ELF`/
// `COMPCLI.ELF` gets still comes from `autorun`'s cap list above, no matter
// which of the three is configured. Putting a copy of those same grants here
// too would be the exact "a copied list drifts" failure this registry exists
// to end — two places asserting the same authority, one of them unread by
// anything.
//
// **Their class and priority ARE applied.** The autorun loader and
// `SYS_SPAWN_EX` look a program's scheduling row up by its IMAGE name first and
// fall back to `autorun` only when the image has no row, so each of these
// three runs as `best_effort` at [`SERVICE_PRIORITY`], the number its row
// declares. Capabilities still come from `autorun` alone, as above.
const TASK_GPIODRV_IMAGE: &[u8] = b"GPIODRV.ELF";
const TASK_REFLEX_IMAGE: &[u8] = b"REFLEX.ELF";
const TASK_COMPCLI_IMAGE: &[u8] = b"COMPCLI.ELF";

/// The ring-3 inference service. Unlike the three rows above it is NOT an
/// `autorun` choice: the supervisor starts it on every boot of a build that
/// has it (`USERSPACE_MLSRV`), through the same path as `SYS_SPAWN_EX`, so its
/// capabilities come from THIS row, by image name. The behaviour engine
/// (COMPCLI.ELF, the autorun row) is its client: it calls the `Infer`
/// interface on `endpoint.infer` with the badged calling grant of the autorun
/// row ([`INFER_CALL_CAP`]).
const TASK_MLSRV_IMAGE: &[u8] = b"MLSRV.ELF";

// The ring-3 buzzer and INA219 drivers.
// Unlike the three rows above, these rows DO carry capabilities, and they are
// read: every row with `start = true` is started with `SYS_SPAWN_EX`'s
// machinery by the component manager (`manager_starts`: not a fixed driver
// placed in the kernel), which seeds a child from the row named after its
// IMAGE. `start` is set only under `ring3-driver-start`
// (QEMU; see `crates/core/topology/Cargo.toml`). Each holds exactly what its
// device needs: the one PWM channel or I2C slave behind it.
/// Does the topology declare the companion link's row? Only the robot extension has the link.
pub const COMPANION_LINK_ROW: bool = azos_limits::USE_ROBOT;
/// Does the topology declare the companion client's row? Whenever the volume carries
/// `COMPCLI.ELF` (Kconfig `USERSPACE_COMPCLI`, on with the robot extension).
pub const COMPCLI_ROW: bool = azos_limits::USERSPACE_COMPCLI;
/// Does the topology declare the reflex program's row? Whenever the volume carries
/// `REFLEX.ELF` (Kconfig `USERSPACE_REFLEX`, which exists only with the robot extension).
pub const REFLEX_ROW: bool = azos_limits::USERSPACE_REFLEX;
/// Does the topology declare the flight tool's row? Whenever the volume carries
/// `FLIGHT.ELF` (Kconfig `USERSPACE_FLIGHT`, which exists only with the robot extension).
pub const FLIGHT_ROW: bool = azos_limits::USERSPACE_FLIGHT;
/// Does the topology declare the behavior tool's row? Whenever the volume carries
/// `BEHAVIOR.ELF` (Kconfig `USERSPACE_BEHAVIOR`, which exists only with the robot extension).
pub const BEHAVIOR_ROW: bool = azos_limits::USERSPACE_BEHAVIOR;
/// The buzzer ring-3 host's image, the name of its row.
pub const TASK_BUZZDRV_IMAGE: &[u8] = azos_safety_list::BUZZER.row;
/// Does this topology declare the buzzer's ring-3 host? Whenever the volume
/// carries `BUZZDRV.ELF` (Kconfig `USERSPACE_BUZZDRV`, which needs `BOARD_IO`).
pub const BUZZDRV_ROW: bool = azos_limits::USERSPACE_BUZZDRV;
/// The host the buzzer starts in: Kconfig `DRV_BUZZER_PLACEMENT`, which the
/// kernel feature `buzzer-kernel` forwards (the kernel host). The row of
/// `BUZZDRV.ELF` (with board I/O) exists for either host, and so does its `start = true`: the
/// component manager keeps the ring-3 host up whichever host the driver
/// starts in, so a driver that is moved (or demoted after a fault of the
/// kernel host) finds a ring-3 host already serving; the placement controller
/// only routes the kernel's calls (`kernel/src/buzzer.rs`).
pub const BUZZER_START_HOST: Host =
    if cfg!(feature = "buzzer-kernel") { Host::Kernel } else { Host::Ring3 };
/// The endpoint `BUZZDRV.ELF` serves the `Buzzer` interface on, and the
/// kernel calls it through (`azos_devif::buzzer::ENDPOINT`).
const RESOURCE_ENDPOINT_BUZZER: &[u8] = b"endpoint.buzzer";
/// The endpoints the ring-3 drivers serve `DevicePower` on, and the power
/// service calls: `endpoint.pm-<class>-<device>`
/// (`azos_devif::power::runtime::endpoint_device`; this crate does not depend
/// on `azos_devif`, `tests/host/topology-tests` asserts the spellings agree).
/// The driver's row holds `READ` (it serves); the power row holds `EXEC`, which
/// the kernel turns into the badge that carries the device's class and the op
/// classes of the grant (`cap_seed`), and by which the power service knows its
/// devices.
const RESOURCE_ENDPOINT_PM_GPIO: &[u8] = b"endpoint.pm-io-gpio";
const RESOURCE_ENDPOINT_PM_INA: &[u8] = b"endpoint.pm-monitor-ina";
const RESOURCE_ENDPOINT_PM_RNG: &[u8] = b"endpoint.pm-io-rng";
/// The INA219 ring-3 host's image, the name of its row.
pub const TASK_INADRV_IMAGE: &[u8] = b"INADRV.ELF";
/// The endpoint `INADRV.ELF` serves the `PowerMon` interface on, and the
/// kernel calls it through (`azos_devif::powermon::ENDPOINT`).
const RESOURCE_ENDPOINT_POWERMON: &[u8] = b"endpoint.powermon";
/// Does this topology declare the INA219's ring-3 host (`INADRV.ELF`)? Only
/// when the driver is placed in ring 3, Kconfig `DRV_INA219_PLACEMENT`'s
/// default; feature `ina219-kernel` (the kernel placement) drops the row, and
/// the kernel, finding none, places the driver in the kernel
/// (`kernel/src/powermon.rs`). A signed topology that keeps the row says its
/// own `place`. No row either when the volume does not carry the image
/// (Kconfig `USERSPACE_INADRV`, which needs `BOARD_IO`).
pub const INADRV_ROW: bool = !cfg!(feature = "ina219-kernel") && azos_limits::USERSPACE_INADRV;
/// `INADRV.ELF`'s priority: `hard_rt`'s least urgent number, outside the band.
pub const INADRV_PRIORITY: u8 = 15;
/// The ring-3 virtio-rng driver's image, the name of its row.
pub const TASK_RNGDRV_IMAGE: &[u8] = b"RNGDRV.ELF";
/// Does this topology declare the ring-3 virtio-rng driver? Only when the
/// device is placed in ring 3 (Kconfig `DRV_VIRTIO_RNG_PLACEMENT`, the
/// kernel's `virtio-rng-ring3`) and the volume carries the image (Kconfig
/// `USERSPACE_RNGDRV`).
pub const RNGDRV_ROW: bool = cfg!(feature = "virtio-rng-ring3") && azos_limits::USERSPACE_RNGDRV;
/// `RNGDRV.ELF`'s reservation: it binds its device's line, and with Kconfig
/// `IRQ_THREADED` a line's handler runs on a hard reservation. 1 ms of every
/// second is far above one read of 64 bytes and one feed.
pub const RNGDRV_RT: crate::deadline::SchedProfile =
    crate::deadline::SchedProfile { period_us: 1_000_000, runtime_us: 1_000, deadline_us: 0, cpu_mask: 0, core_class: None };
/// The device `RNGDRV.ELF` drives: its registers and its line, by what it is.
const RESOURCE_MMIO_RNG: &[u8] = b"mmio.virtio:4";
const RESOURCE_IRQ_RNG: &[u8] = b"irq.virtio:4";
/// The same device as a PCI function (Kconfig `RNGDRV_PCI`): no line of one is ring 3's, so the row grants none.
const RESOURCE_PCI_RNG: &[u8] = b"mmio.pci:1af4:1044";
/// The registers and the line of the device `RNGDRV.ELF` drives. `pci`: Kconfig `RNGDRV_PCI`.
pub const fn rng_device(pci: bool) -> (&'static [u8], Option<&'static [u8]>) {
    if pci { (RESOURCE_PCI_RNG, None) } else { (RESOURCE_MMIO_RNG, Some(RESOURCE_IRQ_RNG)) }
}
/// The ring-3 RTC driver's image, the name of its row.
pub const TASK_RTCDRV_IMAGE: &[u8] = azos_safety_list::RTC.row;
/// Does this topology declare the ring-3 RTC driver? Only when the chip is
/// placed in ring 3 (Kconfig `DRV_RTC_PLACEMENT`, the kernel's `rtc-ring3`) and
/// the volume carries the image (Kconfig `USERSPACE_RTCDRV`).
pub const RTCDRV_ROW: bool = cfg!(feature = "rtc-ring3") && azos_limits::USERSPACE_RTCDRV;
/// The endpoint `RTCDRV.ELF` serves the `RtcChip` interface on, and the
/// kernel's RTC host calls it through (`azos_devif::rtc::ENDPOINT`).
const RESOURCE_ENDPOINT_RTC: &[u8] = b"endpoint.rtc";

pub(crate) fn serves_kernel_proxy(cap: &CapSpec<'_>) -> bool {
    cap.kind == CapKind::Endpoint && cap.perms.contains(CapPerms::READ)
        && matches!(cap.target.as_bytes(), RESOURCE_ENDPOINT_POWERMON | RESOURCE_ENDPOINT_RTC)
}

/// The chip `RTCDRV.ELF` drives, by what the bus says it is: the PL031 on
/// aarch64 `virt`, the goldfish RTC elsewhere (riscv64 `virt`).
#[cfg(topo_arch_aarch64)]
const RESOURCE_MMIO_RTC_CHIP: &[u8] = b"mmio.dt:arm,pl031";
#[cfg(not(topo_arch_aarch64))]
const RESOURCE_MMIO_RTC_CHIP: &[u8] = b"mmio.dt:google,goldfish-rtc";
/// `INADRV.ELF`'s EDF + CBS reservation. The period is the chip's sample
/// period, `1 / azos_ina219::INA219_POLL_HZ` (this crate does not depend on
/// the chip crate; `tests/host/topology-tests` asserts the two agree). The
/// budget, 5 ms of every 100 ms, is far above one sample (a few register-form
/// `i2c` calls) and leaves room for the proxied reads a period serves. The
/// kernel's power read waits `PROXY_REPLY_TIMEOUT_MS` for it, so the deadline
/// is [`proxy_server_deadline_us`] of that wait.
pub const INADRV_RT: crate::deadline::SchedProfile = crate::deadline::SchedProfile {
    period_us: INADRV_PERIOD_US,
    runtime_us: 5_000,
    deadline_us: proxy_server_deadline_us(INADRV_PERIOD_US, azos_limits::PROXY_REPLY_TIMEOUT_MS),
    cpu_mask: 0,
    core_class: None,
};
const INADRV_PERIOD_US: u32 = 100_000;

/// Deadline of a reservation an in-kernel caller waits `reply_ms` for: half the wait (IPC rule 4
/// admits only d <= time left; the caller's dispatch lag eats the rest), at most the period.
pub const fn proxy_server_deadline_us(period_us: u32, reply_ms: u64) -> u32 {
    let half_wait_us = reply_ms.saturating_mul(500);
    if half_wait_us < period_us as u64 { half_wait_us as u32 } else { period_us }
}
/// Room for the autorun row's grants: its fixed list, which depends on the
/// features. A build whose grants do not fit fails its const assertion
/// (`fill_default_minimal`), so the index never runs past the end at boot.
const AUTORUN_CAPS_MAX: usize = 52;
/// The buzzer's PWM channel: free of both motors (channels 0 and 1) and of
/// `autorun`'s `pwm.6`.
const RESOURCE_PWM_BUZZER: &[u8] = b"pwm.5";
/// The PC speaker's ports, the buzzer's channel on a PC (`azos_pcspk`):
/// PIT channel 2 and the mode register (0x42, 0x43), and port 0x61, its gate.
/// `ioport.<first>.<count>`, READ|WRITE. Granted where the build's port
/// space holds them (Kconfig `X86_IOPORT_BITMAP_PORTS`, 0 off x86_64), so the
/// rows of the ISAs without ports carry no grant they could not mint.
const RESOURCE_SPEAKER_PORTS: [&[u8]; 2] = [b"ioport.66.2", b"ioport.97.1"];
const SPEAKER_PORTS_GRANTED: bool = azos_limits::X86_IOPORT_BITMAP_PORTS > 0x61;

/// The demo endpoint: `epsrv` serves it, the autorun program calls it.
///
/// One name, two roles, decided by the PERMISSION — `READ` serves, `WRITE`
/// calls — which is why no "server" field is needed here. Declaring `READ` on
/// two rows would be declaring two servers for one service and is refused by
/// `endpoint_named_cap`, reported as `SeedOutcome::Refused`.
#[cfg(feature = "ipc-endpoint-canary")]
const RESOURCE_ENDPOINT_DEMO: &[u8] = b"endpoint.demo";

/// The benchmark endpoint: `vssrv` serves it, `vsbench` calls it.
///
/// **Declared AFTER `endpoint.demo`, and that ordering is load-bearing.**
/// `cap_lookup` matches on the object's POOL INDEX, ring 3 has no by-name
/// lookup, and the boot creates every named endpoint in row order before
/// anything is spawned (`kernel/src/boot/topology.rs` `declare_endpoints`) —
/// so `endpoint.demo` is index 0 because it is the first endpoint grant of the
/// rows. `tests/host/topology-tests` asserts that, so reordering these rows
/// fails a topology test instead of making `abitest` call the wrong service.
#[cfg(feature = "ipc-endpoint-canary")]
const RESOURCE_ENDPOINT_BENCH: &[u8] = b"endpoint.bench";

/// The meeting point of the native system test, the IPC probe and the ABI probe: the `autorun` row serves it and mints each
/// child it starts a badged call right, lent at the start to the row of `NTEST.ELF`, `IPCTEST.ELF` or `ABICHILD.ELF`, which
/// `receives` it and holds no grant of its own on it.
#[cfg(feature = "ipc-endpoint-canary")]
const RESOURCE_ENDPOINT_NTEST: &[u8] = b"endpoint.ntest";

/// The terminal endpoint: `TERMD.ELF` serves the `Terminal` object on it
/// (`READ`), `NAMESD.ELF` holds the call right to lend (`WRITE`, `transfer`). Unlike the demo and bench endpoints
/// it is not a gate canary: the native shell session is the console program.
///
/// `SH.ELF` holds no grant on it: its row imports `term` and the name server
/// (`NAMESD.ELF`, which holds the lendable half) hands it a derived,
/// call-only capability. A name is never authority; the handle is.
const RESOURCE_ENDPOINT_TERM: &[u8] = b"endpoint.term";

/// The virtual-machine monitor's control endpoint: `VMMD.ELF` serves the `VmCtl`
/// object on it (`READ`), `NAMESD.ELF` holds the call right to lend (`WRITE`,
/// `transfer`) and the tool image whose row imports `vmctl` (`TOOLBOX.ELF`,
/// the `vm` command) is lent a derived, call-only capability. Present with
/// the monitor's row ([`VMMD_ROW`]).
const RESOURCE_ENDPOINT_VMCTL: &[u8] = b"endpoint.vmctl";

/// The input endpoint: `INPUTD.ELF` serves the `Input` object on it (`READ`),
/// holds the call right with `transfer` on it (the capability its warrants are
/// derived from), and `TOOLBOX.ELF` calls it (`WRITE`: `input watch`). See
/// `azos_devif::input`.
const RESOURCE_ENDPOINT_INPUT: &[u8] = b"endpoint.input";
/// The compositor's endpoint: `COMPSRV.ELF` serves the `Compositor` object on it
/// (`READ`), and `TOOLBOX.ELF` calls it (`WRITE`: `window`). See
/// `azos_compositor`.
const RESOURCE_ENDPOINT_COMPOSITOR: &[u8] = b"endpoint.compositor";

/// The decisions endpoint: `DECISD.ELF` serves the `Decisions` object on it
/// (`READ`), `WHY.ELF` calls it (`WRITE`). Like `endpoint.term`, ring 3 finds
/// it by scanning the one endpoint capability its row holds.
const RESOURCE_ENDPOINT_DECISIONS: &[u8] = b"endpoint.decisions";

/// The `memctl` endpoint (`azos_devif::memctl`): the owner of a volatile
/// memory object says when reclaim may take it. `WRITE` is the right to change
/// that (`MLSRV.ELF` holds it, for its blob arena).
const RESOURCE_MEMCTL: &[u8] = b"memctl";

/// The inference endpoint: `MLSRV.ELF` (the inference broker) serves the
/// `Infer`, `Decisions` and `InferLog` interfaces on it (`READ`). The clients
/// are the rows of a deployment that call a model (`WRITE`, added by its
/// signed topology): a call carries the badge of the row that made it, and
/// that badge is the context the broker admits, accounts and answers.
pub(crate) const RESOURCE_ENDPOINT_INFER: &[u8] = b"endpoint.infer";

// Matches the legacy `HandleKind::Motor(0)`/`Motor(1)` RW grant the autorun
// seed already makes (`kernel/src/tasks/loader.rs`) — dual-mode migration, both
// paths grant identical authority. `motor.N` is the topology's target
// convention.
//
// Behind `profile-actuation`: a drivetrain is what a
// deployment has, not what a kernel has. See that feature in `Cargo.toml`.
const RESOURCE_MOTOR_0: &[u8] = b"motor.0";
const RESOURCE_MOTOR_1: &[u8] = b"motor.1";
/// Does this topology declare the drivetrain: the build is a deployment that
/// actuates (`profile-actuation`) and Kconfig `TOPOLOGY_DRIVETRAIN` allows it
/// (it is n outside `USE_ROBOT`: physical actuation is the robot domain's).
pub const DRIVETRAIN: bool = cfg!(feature = "profile-actuation") && azos_limits::TOPOLOGY_DRIVETRAIN;
/// The two grants of the drivetrain, in slot order.
const DRIVETRAIN_CAPS: [CapSpec<'static>; 2] = [
    CapSpec {
        kind: CapKind::Endpoint,
        perms: CapPerms::RW,
        target: MaybeStr::from_bytes(RESOURCE_MOTOR_0), transfer: false, actuator: false, ops: 0,
    },
    CapSpec {
        kind: CapKind::Endpoint,
        perms: CapPerms::RW,
        target: MaybeStr::from_bytes(RESOURCE_MOTOR_1), transfer: false, actuator: false, ops: 0,
    },
];
/// The behaviour layers' switches, read by the engine that obeys them.
const BEHAVIOR_SWITCHES_CAP: CapSpec<'static> = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(b"behavior"), transfer: false, actuator: false, ops: 0,
};
/// The `Authority` interface's calling grant: the behaviour engine submits
/// the companion frames that ask for the kernel's authority there.
const AUTHORITY_CAP: CapSpec<'static> = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(b"authority"), transfer: false, actuator: false, ops: 0,
};
/// The calling grant of the inference service's endpoint, badged with the
/// row (`azos_ipc::cap_seed::seed_row_cap_ops`): the behaviour engine asks the model for
/// L1's verdict there. Granted only where the service starts, and only to the
/// image whose profile lists `azos_devif::key::INFER`.
const INFER_CALL_CAP: CapSpec<'static> = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_INFER), transfer: false, actuator: false, ops: 0,
};
//
// No ring-3 task used to be granted a gpio, i2c or pwm endpoint at
// all, so the interfaces behind them had no possible caller and the guards
// that protect the drivetrain from them had no exercise on a booted machine. Named
// resources, never a family in bulk: a grant is authority over one pin, one
// channel, one slave.
//
// `pwm.6` and `gpio.22` are free: motor 0 drives PWM channel 0 with direction
// pins 0 and 1, motor 1 channel 1 with pins 2 and 3 (`robot::robot_init`),
// pins 13-15 carry the sensor-bus flags, and the payload's pump and shutter
// pins (20, 21) and gripper channel (4) are claimed, as are the ESC channels:
// a generic endpoint never reaches an output that acts on the world.
const RESOURCE_PWM_FREE:   &[u8] = b"pwm.6";
const RESOURCE_GPIO_FREE:  &[u8] = b"gpio.22";
// The simulated MPU-6050 (`i2c.rs` registers it at bus 0, address 0x68).
// Granted READ only — see the CapSpec below for why write access to this one
// address is a safety matter and not a convenience.
const RESOURCE_I2C_IMU:    &[u8] = b"i2c.0.0x68";
// the board's link keys, one per board, behind the kernel-hosted
// `linkkey` interface (`azos_devif`): the bare interface name, no resource --
// `"linkkey.0"` names nothing and is refused rather than minting the
// singleton under a name that looks like it selected something.
const RESOURCE_LINK_KEY:   &[u8] = b"linkkey";
/// The ops of `linkkey` a task that needs only its own node identity may call:
/// `LinkKey::node_dh`, the fifth op of the interface (bit n = op n, counted
/// from 1). Restated here because this crate does not depend on `azos_devif`;
/// `tests/host/topology-tests` holds it to `azos_devif::linkkey::NODE_DH_OPS`.
pub const LINK_KEY_NODE_DH_OPS: u64 = 1 << 5;
/// The ops of `linkkey` the companion link calls: `companion_pk` and `link_dh`,
/// the third and sixth ops (bit n = op n, counted from 1).
/// Restated here because this crate does not depend on `azos_devif`;
/// `tests/host/topology-tests` holds it to the op table.
const LINK_KEY_LINK_OPS: u64 = 1 << 3 | 1 << 6;
/// A service stream (the MCP bridge, the Zenoh gateway): its own service's key and the
/// signed pin of its peer (`peer_pk`, op 7), never `link_dh`.
const PEER_IDENTITY: CapSpec = CapSpec { ops: LINK_KEY_NODE_DH_OPS | 1 << 7, ..LINK_KEY_IDENTITY };
/// The grant of a task that needs only its own node identity (`LinkKey::node_dh`): `READ` on `linkkey` with an op mask
/// that lists `node_dh` and nothing else; the link's own ops are
/// [`LINK_KEY_LINK_OPS`], held by `companion_client` alone.
/// No op returns a private key or the reserved-sector key, which is the device
/// seed every node key derives from. A compromised network-facing task with this grant can ask for its own
/// service's key and nothing of the link's: the kernel holds every call through
/// the capability to the mask before the interface runs.
const LINK_KEY_IDENTITY: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(RESOURCE_LINK_KEY), transfer: false, actuator: false, ops: LINK_KEY_NODE_DH_OPS,
};
// The kernel-hosted `keys` interface (`azos_devif::keys`): the bare interface
// name, no resource (the keystore is per owner, and the owner is the caller's).
const RESOURCE_KEYS:       &[u8] = b"keys";
/// The SSH server's ops on `keys` (`azos_abi::keys_ops`, which `azos_devif` shares), with the answer about a USB device where
/// it asks an administrator for one ([`SSH_ASKS_USB`]).
pub const KEYS_SSH_OPS: u64 = azos_abi::keys_ops::SSH_OPS | (SSH_ASKS_USB as u64) << azos_abi::keys_ops::op::DEVICE_ANSWER;
/// The grant of a task that signs with a key the kernel keeps (`SSHD.ELF`: its
/// host key): `READ` (the public part, the signature) and `WRITE` (to open the
/// key) on `keys`, with the signing, key exchange and login operations in
/// [`KEYS_SSH_OPS`]. The task cannot bring
/// a key of its own in, derive from one, wrap one so that it leaves, or
/// destroy one: the kernel holds every call through the capability to the mask
/// before the interface runs. `EXEC` is granted only with the answer about a USB
/// device, which needs it; the mask keeps the wrapping ops out. A
/// signed topology's grant of `keys` with `WRITE` and no mask (every op) can
/// write login records too, naming its holder.
const KEYS_SIGNER: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: if SSH_ASKS_USB { CapPerms::RW.union(CapPerms::EXEC) } else { CapPerms::RW },
    target: MaybeStr::from_bytes(RESOURCE_KEYS), transfer: false, actuator: false, ops: KEYS_SSH_OPS,
};
/// The login service's ops on `keys` (`azos_abi::keys_ops`).
pub const KEYS_LOGIN_OPS: u64 = azos_abi::keys_ops::LOGIN_OPS;
/// The grant of the login service on `keys`: `EXEC` (the right `login` needs)
/// with an op mask that lists `login` and nothing else. The task cannot make,
/// use, wrap or destroy a key: the kernel holds every call through the
/// capability to the mask before the interface runs.
const KEYS_LOGIN: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::EXEC,
    target: MaybeStr::from_bytes(RESOURCE_KEYS), transfer: false, actuator: false, ops: KEYS_LOGIN_OPS,
};
// Read access to the kernel entropy pool, the kernel-hosted
// `entropy` interface (`azos_devif`): the bare interface name, no resource.
const RESOURCE_ENTROPY:    &[u8] = b"entropy";
const ENTROPY_READ: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(RESOURCE_ENTROPY), transfer: false, actuator: false, ops: 0,
};

// AND THE TWO THAT MUST BE REFUSED AT USE — `cap-refusal-canary` ONLY.
//
// `pwm.0` is motor 0's duty channel and `gpio.0` is one of its direction pins.
// The kernel refuses both regardless of the capability —
// `pwm_channel_is_motor_bound` and `gpio_pin_is_motor_bound` in
// `crates/core/syscall/src/handlers.rs` — because reaching the H-bridge below
// `motor_set` bypasses the e-stop latch and the motor envelope together.
//
// That refusal was unreachable while nothing granted these, and the guard's
// own comment said so: "no caller today is the property that changes the first
// time someone declares a PWM cap". This is that declaration. Holding the
// capability and still being refused is the assertion; without the grant, a
// deleted guard would look exactly like a missing capability.
//
// **BEHIND A FEATURE, and the feature is the point.** These
// two exist to make a REFUSAL observable, which is a property of the test
// suite, not of a robot. Left unconditional they were production topology: on
// a board, `autorun` held a capability naming motor 0's duty channel and one
// of its direction pins, and the only thing between that capability and the
// H-bridge was an `if` in a syscall handler. Defence in depth means the
// capability does not exist outside the build that asserts its refusal — the
// guard stays exactly as it is and keeps being the tested layer, and the grant
// stops being a standing authority nobody needs.
//
// `qemu` turns the feature on (`kernel/Cargo.toml`), so `userspace: capabilities`
// still mints them and still watches them be refused. `vf2`, `k1` and the
// default build do not.
#[cfg(feature = "cap-refusal-canary")]
const RESOURCE_PWM_MOTOR:  &[u8] = b"pwm.0";
#[cfg(feature = "cap-refusal-canary")]
const RESOURCE_GPIO_MOTOR: &[u8] = b"gpio.0";
// `mmio.<selector>`, READ: a QEMU `virt` device nothing drives, named by what
// it is (the hardware bus resolves the selector to the device the
// machine enumerated): riscv64 the `sifive,test1` finisher, aarch64 the
// fw_cfg (`ramfb` drives it on riscv64 only). `userspace/tests/captest` maps it, reads it, and is refused
// WRITE on it (the capability carries READ only). Behind the same feature as
// the two above: a selector names hardware of one machine, and a board
// topology has nothing to grant.
#[cfg(all(feature = "cap-refusal-canary", topo_arch_aarch64))]
const RESOURCE_MMIO_RO: &[u8] = b"mmio.dt:qemu,fw-cfg-mmio";
#[cfg(all(feature = "cap-refusal-canary", any(not(topo_bare), topo_arch_riscv64)))]
const RESOURCE_MMIO_RO: &[u8] = b"mmio.dt:sifive,test1";
// QEMU `virt` kernels only: the board RTC ([`RESOURCE_MMIO_RTC_CHIP`]),
// writable, and its interrupt line, so `userspace/tests/captest` can raise an
// interrupt from ring 3, bind it, and prove it is delivered and re-armed only
// by its ACK. aarch64: `irq.34` (SPI 2). riscv64: `irq.11` (PLIC/APLIC
// source 11). x86_64 has neither: its CMOS RTC is port I/O. `topo_bare` /
// `topo_arch_*` (set by `build.rs`: a kernel target, or the emitter's
// `emit-target-*` feature): the host suite keeps the host-shaped topology.
#[cfg(all(feature = "cap-refusal-canary", topo_arch_aarch64))]
const RESOURCE_IRQ_RTC: &[u8] = b"irq.34";
// READ|WRITE on the 64-sector raw partition of the gate's partitioned image
// (`make_parted_disk.py --gpt --id disk-part --raw 64`), so
// `userspace/tests/captest` can write inside it and be refused one sector past it
// (`disk: partition cap refused from ring 3`). No other image has the GUID.
#[cfg(feature = "disk-part-row")]
const RESOURCE_DISK_RAW: &[u8] = b"block.gpt.ffb505c5-ca1f-5662-a0fa-fbcc58c6ba3b";
// READ only: the FAT32 volume of the same image. With
// it the row's task holds TWO readable partitions, so each block entry names
// its partition by the endpoint's badge, end to end.
#[cfg(feature = "disk-part-row")]
const RESOURCE_DISK_FAT: &[u8] = b"block.gpt.6abc99bf-8a62-5a9b-a710-e54f0d0aa79f";
// The FAT32 partition of the gate's data disk, READ|WRITE, by its GUID: what
// `tools/image/make_parted_disk.py --gpt --id gate-data` gives partition 0.
#[cfg(feature = "disk-data-row")]
const RESOURCE_DISK_DATA: &[u8] = b"block.gpt.40976651-e7d1-5ab9-9827-7e3553ae6679";
// Directory trees ring 3 may change (mkdir, unlink, rmdir, rename and
// truncate need a `Cap<File>` WRITE tree covering the path). QEMU only, for
// `userspace/tests/captest`: `/fat`, the FAT32 volume, and its scratch
// ([`AUTORUN_SCRATCH`]), where its positive mkdir/rmdir run. A board topology grants no tree:
// nothing in ring 3 there changes the tree, and a grant is authority. (This
// row holds the read-only root directory, `ROOT_LENT`, for the programs it
// hosts: it names, it changes nothing.)
#[cfg(feature = "cap-refusal-canary")]
const RESOURCE_TREE_FAT: &[u8] = b"/fat";
/// The canary autorun row's private scratch.
#[cfg(feature = "cap-refusal-canary")]
const AUTORUN_SCRATCH: &[u8] = b"/tmp/captest.d";

#[cfg(all(feature = "cap-refusal-canary", topo_arch_riscv64))]
const RESOURCE_IRQ_RTC: &[u8] = b"irq.11";
// A line the capability range admits and QEMU `virt`'s interrupt controller
// does not implement, so `userspace/tests/captest` can see a bind of it refused with
// `NoDevice` and nothing left bound. riscv64: source 100 — the
// PLIC has 1..=95 (`riscv,ndev = <0x5f>`), the APLIC 1..=96
// (`riscv,num-sources = <0x60>`), the capability range is 1..128. aarch64:
// SPI 1000 — the capability range is 32..=1019, the GICv3 distributor's
// `ITLinesNumber` stops far below it. x86_64: GSI 1000, past the I/O APIC's 24 inputs.
#[cfg(all(feature = "cap-refusal-canary", topo_arch_riscv64))]
const RESOURCE_IRQ_ABSENT: &[u8] = b"irq.100";
#[cfg(all(feature = "cap-refusal-canary", topo_bare, not(topo_arch_riscv64)))]
const RESOURCE_IRQ_ABSENT: &[u8] = b"irq.1000";
// The ten sensor types, as `sensor.<type>` endpoints of the `Sensor`
// interface (`azos_devif::sensor`), READ only. The autorun row declares all ten:
// which of them an image actually receives is narrowed at seeding to the
// images whose seccomp row lists the `sensor` interface, and a sensor the
// image's driver does not serve answers `NOT_READY`. (`userspace/` reads types
// 0, 1, 2, 3, 4 and 7, and 9 through the power-monitor proxy.)
const RESOURCE_SENSORS: [&[u8]; 10] = [
    b"sensor.0", b"sensor.1", b"sensor.2", b"sensor.3", b"sensor.4",
    b"sensor.5", b"sensor.6", b"sensor.7", b"sensor.8", b"sensor.9",
];

/// The camera's `frame.0` endpoint of the `Frame` interface
/// (`azos_devif::frame`), READ only: a camera frame is what the camera saw.
/// Narrowed at seeding like the sensors: only an image whose seccomp row lists
/// the `frame` interface receives it (CAPTEST.ELF).
const RESOURCE_FRAME: &[u8] = b"frame.0";

/// The energy model the `energy-smoke` QEMU row boots with (`-smp 2`): a
/// "little" CPU 0 and a "big" CPU 1. Invented numbers; they only have to be a
/// model `EnergyModel::validate` accepts on two CPUs. The row checks that the
/// kernel reports exactly this (2 domains, 3 + 4 OPPs, 2 + 1 idle states).
#[cfg(all(feature = "energy-fake-model", not(feature = "energy-fake-balanced")))]
pub const FAKE_ENERGY_MODEL: &[u8] = br#"
[energy]
mode = "performance"

[energy.domain.little]
cpus = 1
opps = [
  { freq_khz = 400000, capacity = 160, power_mw = 30 },
  { freq_khz = 800000, capacity = 320, power_mw = 90 },
  { freq_khz = 1200000, capacity = 480, power_mw = 190 },
]
idle = [
  { name = "wfi", exit_latency_us = 1, target_residency_us = 1, power_mw = 8 },
  { name = "retention", exit_latency_us = 120, target_residency_us = 500, power_mw = 2 },
]

[energy.domain.big]
cpus = 2
opps = [ { freq_khz = 500000, capacity = 256, power_mw = 120 }, { freq_khz = 1000000, capacity = 512, power_mw = 300 },
  { freq_khz = 1500000, capacity = 768, power_mw = 600 },
  { freq_khz = 2000000, capacity = 1024, power_mw = 1100 } ]
idle = [ { name = "wfi", exit_latency_us = 1, target_residency_us = 1 } ]
"#;

/// The `energy-gov-smoke` row's model: the same domains
/// in `balanced` mode, so `Seams::select` takes the `DeadlineFloor` governor
/// and the TEO-like idle governor, with a WCET reference clock per domain
/// (invariant I6: OPP 1 of each is the floor) and a `retention` state on the
/// big domain too (the E4 checks run on CPU 1).
#[cfg(feature = "energy-fake-balanced")]
pub const FAKE_ENERGY_MODEL: &[u8] = br#"
[energy]
mode = "balanced"

[energy.domain.little]
cpus = 1
wcet_ref_khz = 800000
opps = [
  { freq_khz = 400000, capacity = 160, power_mw = 30 },
  { freq_khz = 800000, capacity = 320, power_mw = 90 },
  { freq_khz = 1200000, capacity = 480, power_mw = 190 },
]
idle = [
  { name = "wfi", exit_latency_us = 1, target_residency_us = 1, power_mw = 8 },
  { name = "retention", exit_latency_us = 120, target_residency_us = 500, power_mw = 2 },
]

[energy.domain.big]
cpus = 2
wcet_ref_khz = 1000000
opps = [ { freq_khz = 500000, capacity = 256, power_mw = 120 }, { freq_khz = 1000000, capacity = 512, power_mw = 300 },
  { freq_khz = 1500000, capacity = 768, power_mw = 600 },
  { freq_khz = 2000000, capacity = 1024, power_mw = 1100 } ]
idle = [ { name = "wfi", exit_latency_us = 1, target_residency_us = 1 },
  { name = "retention", exit_latency_us = 120, target_residency_us = 500 } ]
"#;

/// Build the default minimal topology.
///
/// Five budget classes + two seed tasks (`supervisor`,
/// `companion_link`). Budgets sum to **100 %** so admission_check passes.
///
/// All borrowed strings are `'static` literals declared above; the
/// returned `Topology<'static>` can be parked in a static slot.
#[cfg(feature = "builtin-images")]
pub fn default_minimal() -> Topology<'static> {
    let mut topo = Topology::empty();
    fill_default_minimal(&mut topo);
    topo
}

/// Write the default minimal topology into `topo`, which must be empty.
///
/// The kernel installs it with `state::init_with(fill_default_minimal)`,
/// straight into the static slot: a `Topology` is sized by the limits and is
/// megabytes on the fleet profile, more than the boot stack holds.
#[cfg(feature = "builtin-images")]
pub fn fill_default_minimal(topo: &mut Topology<'static>) {
    // Five budget classes with default budgets summing to exactly 100 %, and
    // the `session` class (no reserved share).
    let classes: [(&[u8], ClassSpec); BUILTIN_CLASSES] = [
        (
            NAME_SAFETY,
            ClassSpec {
                name: MaybeStr::from_bytes(NAME_SAFETY),
                cpu_budget_min_pct: 20,
                cpu_budget_max_pct: 100,
                policy: PolicyKind::Edf,
                priority_range: (0, 7),
                preemption: Preemption::Always,
                time_slice_ms: 0,
                admission_control: true,
                envelope: crate::types::Envelope::Full,
                principal: crate::types::PrincipalKind::System,
            },
        ),
        (
            NAME_HARD_RT,
            ClassSpec {
                name: MaybeStr::from_bytes(NAME_HARD_RT),
                cpu_budget_min_pct: 30,
                cpu_budget_max_pct: 60,
                policy: PolicyKind::Edf,
                priority_range: (8, 15),
                preemption: Preemption::Always,
                time_slice_ms: 0,
                admission_control: true,
                envelope: crate::types::Envelope::Full,
                principal: crate::types::PrincipalKind::System,
            },
        ),
        (
            NAME_SOFT_RT,
            ClassSpec {
                name: MaybeStr::from_bytes(NAME_SOFT_RT),
                cpu_budget_min_pct: 25,
                cpu_budget_max_pct: 60,
                policy: PolicyKind::Fair,
                priority_range: (16, 23),
                preemption: Preemption::TimerOnly,
                time_slice_ms: 10,
                admission_control: false,
                envelope: crate::types::Envelope::Full,
                principal: crate::types::PrincipalKind::System,
            },
        ),
        (
            NAME_BEST_EFFORT,
            ClassSpec {
                name: MaybeStr::from_bytes(NAME_BEST_EFFORT),
                cpu_budget_min_pct: 20,
                cpu_budget_max_pct: 100,
                policy: PolicyKind::Fair,
                priority_range: (24, 30),
                preemption: Preemption::TimerOnly,
                time_slice_ms: 0,
                admission_control: false,
                envelope: crate::types::Envelope::Full,
                principal: crate::types::PrincipalKind::System,
            },
        ),
        (
            NAME_IDLE,
            ClassSpec {
                name: MaybeStr::from_bytes(NAME_IDLE),
                cpu_budget_min_pct: 5,
                cpu_budget_max_pct: 5,
                policy: PolicyKind::Idle,
                priority_range: (31, 31),
                preemption: Preemption::Never,
                time_slice_ms: 0,
                admission_control: false,
                envelope: crate::types::Envelope::Full,
                principal: crate::types::PrincipalKind::System,
            },
        ),
        // Last, so no class index another test pins moves. No reserved
        // share (the five above already sum to 100 %): it draws on what
        // `best_effort` may, over the same priority range.
        (
            NAME_SESSION,
            ClassSpec {
                name: MaybeStr::from_bytes(NAME_SESSION),
                cpu_budget_min_pct: 0,
                cpu_budget_max_pct: 100,
                policy: PolicyKind::Fair,
                priority_range: (24, 30),
                preemption: Preemption::TimerOnly,
                time_slice_ms: 0,
                admission_control: false,
                envelope: crate::types::Envelope::Full,
                principal: crate::types::PrincipalKind::User,
            },
        ),
    ];

    for (_, c) in classes.iter() {
        topo.push_class(*c)
            .expect("default_minimal_topology: too many classes");
    }

    // Kconfig BUILTIN_EFFECTS_FULL, development builds only: the classes the built-in
    // tasks run in may do every gated effect (`full`). A release built-in
    // topology carries none of these rows, so its `cam` and `mic` stay
    // default-deny and the other kinds are `full` by `effect_ceiling`'s default.
    // `cam` is the autorun class's, `mic` the best-effort class's.
    if azos_limits::BUILTIN_EFFECTS_FULL {
        use crate::types::{EffectKind, Envelope, EnvelopeSpec};
        let held = [EffectKind::Delete, EffectKind::Egress, EffectKind::Config, EffectKind::Ota, EffectKind::RtTime];
        let rows = [
            (NAME_SOFT_RT, [b"dev_del_soft_rt" as &[u8], b"dev_out_soft_rt", b"dev_cfg_soft_rt", b"dev_ota_soft_rt", b"dev_rt_soft_rt"]),
            (NAME_BEST_EFFORT, [b"dev_del_best_effort" as &[u8], b"dev_out_best_effort", b"dev_cfg_best_effort", b"dev_ota_best_effort", b"dev_rt_best_effort"]),
            (NAME_SESSION, [b"dev_del_session" as &[u8], b"dev_out_session", b"dev_cfg_session", b"dev_ota_session", b"dev_rt_session"]),
        ]
        .into_iter()
        .flat_map(|(class, names)| names.into_iter().zip(held).map(move |(name, kind)| (name, kind, class)))
        .chain([(&b"dev_cam_soft_rt"[..], EffectKind::Cam, NAME_SOFT_RT), (&b"dev_mic_best_effort"[..], EffectKind::Mic, NAME_BEST_EFFORT)]);
        for (name, kind, class) in rows {
            topo.push_envelope(EnvelopeSpec { name: MaybeStr::from_bytes(name), kind, class: MaybeStr::from_bytes(class), level: Envelope::Full })
                .expect("default_minimal_topology: envelope push failed");
        }
    }

    // Two rows no created task takes. `best_effort`: a reservation for either
    // would book a CPU for nobody. Their number is one the class has, so no
    // row of this topology relies on the clamp. Only the robot extension has
    // the companion link.
    topo.push_task(
        MaybeStr::from_bytes(TASK_SUPERVISOR),
        MaybeStr::from_bytes(NAME_BEST_EFFORT),
        SERVICE_PRIORITY,
        &[],
    )
    .expect("default_minimal_topology: supervisor push failed");

    if COMPANION_LINK_ROW {
        topo.push_task(
            MaybeStr::from_bytes(TASK_COMPANION_LINK),
            MaybeStr::from_bytes(NAME_BEST_EFFORT),
            SERVICE_PRIORITY,
            &[],
        )
        .expect("default_minimal_topology: companion_link push failed");
    }

    // P1 migration seed for the autorun task: Motor(0)/Motor(1) RW, the free
    // PWM channel and GPIO pin, the IMU READ,
    // the ten `sensor.0`..`sensor.9` READ endpoints and the camera's
    // `frame.0` READ endpoint. Every kind
    // declared here has a typed minter in `crates/core/ipc/src/cap_seed.rs`
    // (`seed_one_cap`); a kind without one would document a capability the
    // bridge can never mint — see that file's gap list.
    //
    // **`soft_rt` at [`AUTORUN_PRIORITY`], not `hard_rt` at 0.** This row's class was
    // never applied before, so `hard_rt`/0 described nothing that ran.
    // Applied literally it clamps to 8: inside the band the tick never
    // preempts (`RT_PRIORITY_THRESHOLD` = 12) and above `net-poll` (12) and
    // `sys-wdt` (11). That is the configuration `kernel/src/main.rs` records
    // (above `TASK_AUTORUN_PRIORITY`) as having starved `net-poll` off hart 3 and
    // killed the companion link — the `userspace: the companion lies` row fails if it
    // comes back. Every image without a row of its own (ABITEST,
    // CAPTEST, UHELLO…) runs under this one, so it states what they
    // run at: one below the servers they call.
    const AUTORUN_BASE: &[CapSpec<'static>] = &[
            // READ only: `CAPTEST.ELF` shows that no setter of the energy policy runs on it.
            #[cfg(feature = "captest-row")]
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(b"energypolicy"), transfer: false, actuator: false, ops: 0,
        },
            // The three hardware families — see the resource constants above
            // for why each target was chosen, and why the two motor-bound ones
            // are declared only under `cap-refusal-canary`.
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::RW,
                target: MaybeStr::from_bytes(RESOURCE_PWM_FREE), transfer: false, actuator: false, ops: 0,
        },
            #[cfg(feature = "cap-refusal-canary")]
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::RW,
                target: MaybeStr::from_bytes(RESOURCE_PWM_MOTOR), transfer: false, actuator: false, ops: 0,
        },
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::RW,
                target: MaybeStr::from_bytes(RESOURCE_GPIO_FREE), transfer: false, actuator: false, ops: 0,
        },
            #[cfg(feature = "cap-refusal-canary")]
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::RW,
                target: MaybeStr::from_bytes(RESOURCE_GPIO_MOTOR), transfer: false, actuator: false, ops: 0,
        },
            // x86_64 grants no device of the hardware bus.
            #[cfg(all(feature = "cap-refusal-canary", any(not(topo_bare), topo_arch_riscv64, topo_arch_aarch64)))]
            CapSpec {
                kind: CapKind::Device,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_MMIO_RO), transfer: false, actuator: false, ops: 0,
        },
            #[cfg(all(feature = "cap-refusal-canary", any(topo_arch_riscv64, topo_arch_aarch64)))]
            CapSpec {
                kind: CapKind::Device,
                perms: CapPerms::RW,
                target: MaybeStr::from_bytes(RESOURCE_MMIO_RTC_CHIP), transfer: false, actuator: false, ops: 0,
        },
            #[cfg(feature = "disk-part-row")]
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::RW,
                target: MaybeStr::from_bytes(RESOURCE_DISK_RAW), transfer: false, actuator: false, ops: 0,
        },
            #[cfg(feature = "disk-part-row")]
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_DISK_FAT), transfer: false, actuator: false, ops: 0,
        },
            #[cfg(feature = "disk-install-row")]
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::RW,
                target: MaybeStr::from_bytes(b"block.install_target"), transfer: false, actuator: false, ops: 0,
        },
            #[cfg(feature = "disk-data-row")]
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::RW,
                target: MaybeStr::from_bytes(RESOURCE_DISK_DATA), transfer: false, actuator: false, ops: 0,
        },
            #[cfg(feature = "cap-refusal-canary")]
            CapSpec::folder(RESOURCE_TREE_FAT, DirRights::ALL),
            // Private, the kernel's loader makes the directory before the image runs.
            #[cfg(feature = "cap-refusal-canary")]
            scratch_lent(AUTORUN_SCRATCH),
            #[cfg(all(feature = "cap-refusal-canary", any(topo_arch_riscv64, topo_arch_aarch64)))]
            CapSpec {
                kind: CapKind::Device,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_IRQ_RTC), transfer: false, actuator: false, ops: 0,
        },
            // READ, not RW. The same argument the sensor grants
            // below already make, applied to the one device where getting it
            // wrong is a safety property rather than a privacy one.
            //
            // `i2c.0.0x68` is the MPU-6050, and it is what feeds
            // `behavior::safety::check_common`'s Falling, Spinning and tilt
            // checks — the L0 reflexes. A WRITE authority over it is the
            // authority to put the IMU to sleep (`PWR_MGMT_1`) or reset it,
            // which does not trip any alarm: the safety layer keeps reading,
            // gets a quiet device, and stops seeing the robot fall over.
            // Blinding the reflex layer is a strictly better attack than
            // commanding the motors, which the actuation gate refuses.
            //
            // Nothing loses anything: the `I2c` interface's `read` and
            // `detect` both need `READ`, and `read` carries the register
            // number as an argument — the register-pointer write happens
            // inside the driver, below the capability check. `userspace/tests/captest`
            // only detects and reads. This is the whole of ring 3's I2C
            // authority and narrowing it is not theatre.
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_I2C_IMU), transfer: false, actuator: false, ops: 0,
        },
            // READ only: the legacy seed grants these `HandlePerms::RO` and a
            // sensor read is a read. Granting WRITE would make the typed path
            // carry authority the untyped one never had.
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_SENSORS[0]), transfer: false, actuator: false, ops: 0,
        },
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_SENSORS[1]), transfer: false, actuator: false, ops: 0,
        },
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_SENSORS[2]), transfer: false, actuator: false, ops: 0,
        },
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_SENSORS[3]), transfer: false, actuator: false, ops: 0,
        },
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_SENSORS[4]), transfer: false, actuator: false, ops: 0,
        },
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_SENSORS[5]), transfer: false, actuator: false, ops: 0,
        },
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_SENSORS[6]), transfer: false, actuator: false, ops: 0,
        },
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_SENSORS[7]), transfer: false, actuator: false, ops: 0,
        },
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_SENSORS[8]), transfer: false, actuator: false, ops: 0,
        },
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_SENSORS[9]), transfer: false, actuator: false, ops: 0,
        },
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_FRAME), transfer: false, actuator: false, ops: 0,
        },
            // the ring-3 door onto the reserved-sector
            // link keys (the kernel-hosted `linkkey` endpoint). `companion_client` is
            // the one holder that reads it; every other autorun program
            // (`GPIODRV.ELF`/`REFLEX.ELF`) simply never calls the syscall
            // this grants no more authority to use than
            // the read-only root directory every row holds already gives them
            // over the rest of `/fat`. READ only — there is no write path, the key is
            // provisioned at image-build time, never by a running task.
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_LINK_KEY), transfer: false, actuator: false, ops: LINK_KEY_LINK_OPS,
        },
            // An endpoint op: the kernel-hosted
            // `entropy` interface (`azos_devif::Entropy`), the source of
            // `companion_client`'s ephemeral handshake keys. READ only (the op
            // class that draws), never transferable.
            ENTROPY_READ,
            // The CALLER half of the demo endpoint. `WRITE` is
            // "may send a request", and nothing more — it claims no service
            // and cannot destroy one.
            #[cfg(feature = "ipc-endpoint-canary")]
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::WRITE,
                target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_DEMO), transfer: false, actuator: false, ops: 0,
        },
            // AFTER the demo endpoint, never before — see
            // `RESOURCE_ENDPOINT_BENCH` for what depends on that.
            #[cfg(feature = "ipc-endpoint-canary")]
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::WRITE,
                target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_BENCH), transfer: false, actuator: false, ops: 0,
        },
            // After the bench endpoint. `READ` serves it, `WRITE` and `transfer` let the server mint the badged
            // call right it lends a child: a copy is never wider than its source.
            #[cfg(feature = "ipc-endpoint-canary")]
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::RW,
                target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_NTEST), transfer: true, actuator: false, ops: 0,
        },
            // Last, so no earlier grant changes slot.
            #[cfg(all(feature = "cap-refusal-canary", topo_bare))]
            CapSpec {
                kind: CapKind::Device,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_IRQ_ABSENT), transfer: false, actuator: false, ops: 0,
        },
            // The root directory, read-only ([`ROOT_LENT`]): the programs this
            // row hosts (the conformance and benchmark images)
            // open the files they always read beneath it. The write
            // trees above (`cap-refusal-canary`) are what lets one change any.
            ROOT_LENT,
    ];
    // Every grant the row can get, counted where the build decides them: the
    // drivetrain, this list, the launch grants, the inspect regions and the
    // behaviour engine's two. A config that overflows does not build.
    #[cfg(feature = "ipc-endpoint-canary")]
    const LAUNCH_IMAGES: [(&[u8], bool); 9] = [
        (TASK_TOOLBOX_IMAGE, azos_limits::USERSPACE_TOOLBOX),
        (TASK_ABICHILD_IMAGE, azos_limits::USERSPACE_ABICHILD),
        (TASK_UHELLO_IMAGE, azos_limits::USERSPACE_UHELLO),
        (TASK_EPSRV_IMAGE, azos_limits::USERSPACE_EPSRV),
        (TASK_VSSRV_IMAGE, VSSRV_ROW),
        (TASK_NTEST_IMAGE, azos_limits::USERSPACE_NTEST),
        (b"SDKDIR.ELF", azos_limits::USERSPACE_SDKTEST && azos_limits::FS_SUBDIR_CAPS),
        (TASK_IPCTEST_IMAGE, azos_limits::USERSPACE_IPCTEST && !cfg!(feature = "vsbench-row")),
        (TASK_NTFILES_IMAGE, azos_limits::USERSPACE_NTFILES),
    ];
    #[cfg(feature = "ipc-endpoint-canary")]
    const LAUNCH: usize = {
        let mut count = 0;
        let mut i = 0;
        while i < LAUNCH_IMAGES.len() {
            count += LAUNCH_IMAGES[i].1 as usize;
            i += 1;
        }
        count
    };
    #[cfg(not(feature = "ipc-endpoint-canary"))]
    const LAUNCH: usize = 0;
    const INSPECT: usize = if azos_limits::INSPECT { 2 + (azos_limits::INSPECT_ADMIN_PAGES != 0) as usize } else { 0 };
    const ENGINE: usize = 2 + azos_limits::USERSPACE_MLSRV as usize;
    const _: () = assert!(DRIVETRAIN_CAPS.len() + AUTORUN_BASE.len() + LAUNCH + INSPECT + ENGINE + bench::NIC_QUEUE as usize + AUTORUN_NET.is_some() as usize <= AUTORUN_CAPS_MAX,
        "the autorun row's grants do not fit AUTORUN_CAPS_MAX");
    let autorun_base = AUTORUN_BASE;
    let mut autorun_caps = [CapSpec::empty(); AUTORUN_CAPS_MAX];
    // The drivetrain, first, and ONLY when `DRIVETRAIN`. Without it this row
    // grants no way to move anything — the point of the generic-microkernel
    // pivot. `require_pair_write` still demands WRITE on both, so a
    // half-declared drivetrain is refused rather than half-actuated. Under
    // `flight-tool-drivetrain` (a gate feature) the drivetrain is
    // `FLIGHT.ELF`'s instead: one writer per motor (`motor_write_conflict`).
    let mut n = 0;
    if DRIVETRAIN && !cfg!(feature = "flight-tool-drivetrain") {
        autorun_caps[..DRIVETRAIN_CAPS.len()].copy_from_slice(&DRIVETRAIN_CAPS);
        n = DRIVETRAIN_CAPS.len();
    }
    autorun_caps[n..n + autorun_base.len()].copy_from_slice(autorun_base);
    n += autorun_base.len();
    // The programs a conformance or benchmark image starts through
    // `SYS_SPAWN_EX`, which needs a launch grant on the image it starts:
    // `vsbench`'s `spawn+wait` lane starts `TOOLBOX.ELF` (as `--exit`) and its
    // `ipc-roundtrip` lane `VSSRV.ELF`; `abitest` starts `ABICHILD.ELF` (the
    // processes it watches), `UHELLO.ELF` (a program whose profile refuses
    // its probe) and `EPSRV.ELF` (the server of `endpoint.demo`). QEMU
    // gate/bench topologies only (`ipc-endpoint-canary`, the feature that
    // already declares the benchmark's server row); after every other grant,
    // so no earlier slot moves. A child runs under its image's own row and
    // profile, which grant it nothing of this row's.
    #[cfg(feature = "ipc-endpoint-canary")]
    for (image, enabled) in LAUNCH_IMAGES {
        if !enabled { continue; }
        autorun_caps[n] = CapSpec {
            kind: CapKind::Node,
            perms: CapPerms::EXEC,
            // `abitest` tries what a lent copy of its child's Domain can do.
            target: MaybeStr::from_bytes(image), transfer: image == TASK_ABICHILD_IMAGE, actuator: false, ops: 0,
        };
        n += 1;
    }
    // With Kconfig INSPECT, the introspection regions, last: the conformance
    // images read the kernel's devices there (`captest` finds a device's
    // handle in `devices/`) and watch the process trees they start in the
    // admin task list (`abitest`), granted against the task view listed
    // first; and `abitest` checks that a row which declares no view region is
    // granted none.
    if azos_limits::INSPECT {
        autorun_caps[n] = TASK_VIEW_CAP;
        autorun_caps[n + 1] = INSPECT_PUBLIC_CAP;
        n += 2;
        if azos_limits::INSPECT_ADMIN_PAGES != 0 {
            autorun_caps[n] = INSPECT_ADMIN_CAP;
            n += 1;
        }
    }
    // The drivetrain's commander is the behaviour engine: it hands the companion's
    // authority frames to the kernel (`endpoint.authority`, `WRITE`), reads
    // the layer switches (`endpoint.behavior`, `READ`) and asks the inference
    // service for L1's verdict (`endpoint.infer`, `WRITE`). Last, so no earlier
    // slot moves.
    if DRIVETRAIN && !cfg!(feature = "flight-tool-drivetrain") {
        autorun_caps[n] = AUTHORITY_CAP;
        autorun_caps[n + 1] = BEHAVIOR_SWITCHES_CAP;
        n += 2;
        if azos_limits::USERSPACE_MLSRV {
            autorun_caps[n] = INFER_CALL_CAP;
            n += 1;
        }
    }
    if bench::NIC_QUEUE {
        autorun_caps[n] = bench::NIC_QUEUE_CAP;
        n += 1;
    }
    if let Some(net) = AUTORUN_NET {
        autorun_caps[n] = net;
        n += 1;
    }
    topo.push_task(
        MaybeStr::from_bytes(TASK_AUTORUN),
        MaybeStr::from_bytes(NAME_SOFT_RT),
        AUTORUN_PRIORITY,
        &autorun_caps[..n],
    )
    .expect("default_minimal_topology: autorun push failed");
    // OWNER DECISION 102 — the autorun task's frame budget.
    //
    // At 2048 topology pages the fallback row gives an autorun image 8 MiB
    // total, including the image, stack and page tables.
    //
    // In the original heap measurement `vsbench` peaked at **512 pages**
    // (2 MiB); `abitest` and `gpio_drv` reach **0** — they never grow the heap
    // at all. So 2048 is four times the observed maximum.
    //
    // The zeros are data rather than a broken instrument, and the reason is
    // the 512 beside them: the first version of that measurement reported 0
    // for all three, because the peak lived on `Task` and every one of these
    // programs exits before anything reads it. Three unlike programs agreeing
    // exactly is the instrument. `mm_peak_global` outlives the task.
    //
    // It is still a real ceiling, and that is the point. The problem
    // was that ONE ring-3 task could walk `brk` until the allocator was empty:
    // the QEMU linker window is 32 MiB total, so a runaway loop took the kernel
    // heap, the copy-on-write break and every allocating safety path with it.
    // 8 MiB stops that while leaving four times the whole arena's worth of
    // headroom over anything observed.
    //
    // **What proves it is not binding anything today:** the gate asserts
    // on the counter — `mm_quota_refusals` must stay 0 across
    // every normal row. The day a program legitimately needs more, that row
    // goes red with the reason on the console instead of the program quietly
    // failing to allocate.
    //
    // The quota probe reserves ABITEST's image and room for its small shared mappings.
    // Its large brk request must still be refused.
    topo.set_last_task_mem_pages(AUTORUN_PAGES);
    // The io_ring SQ poller is off unless a deployment declares it. Under
    // `sqpoll-bench` the autorun row may start one that parks after 20 ms of
    // an empty queue — what the vsbench SQPOLL lane measures, and nothing a
    // robot boots with.
    #[cfg(feature = "sqpoll-bench")]
    topo.set_last_task_sqpoll_idle_ms(20);
    // Under `tp-bench` the autorun row is a time-protected boundary, so the
    // vsbench `tp-pingpong` lane switches between two protected Domains (its
    // fork child is one of its own) on a kernel built with TIME_PROTECTION.
    #[cfg(feature = "tp-bench")]
    {
        let ok = topo.set_last_task_boundary(true, 0) && topo.set_last_task_time_protection(true);
        debug_assert!(ok);
    }

    // The infeasible pair `deadline-refusal-canary` exists to declare. Pushed
    // WITHOUT `.expect`-ing admission: `push_task` only checks structure, and
    // the feasibility refusal is `admission_check`'s, which `init_with` runs.
    #[cfg(feature = "deadline-refusal-canary")]
    for name in [&b"rt_canary_a"[..], &b"rt_canary_b"[..]] {
        topo.push_task_profiled(
            MaybeStr::from_bytes(name),
            MaybeStr::from_bytes(NAME_HARD_RT),
            8,
            &[],
            crate::deadline::SchedProfile { period_us: 10_000, runtime_us: 6_000, deadline_us: 0, cpu_mask: 1, core_class: None },
        )
        .expect("default_minimal_topology: deadline canary push failed");
        // A band row with a profile must be `mem = "locked"`, or the
        // refusal would be that one instead of the infeasibility tested here.
        topo.set_last_task_mem_pages(16);
        topo.set_last_task_mem_locked(true);
    }

    #[cfg(feature = "deadline-hart-canary")]
    topo.push_task_profiled(
        MaybeStr::from_bytes(b"rt_canary_far"),
        MaybeStr::from_bytes(NAME_HARD_RT),
        8,
        &[],
        crate::deadline::SchedProfile { period_us: 10_000, runtime_us: 1_000, deadline_us: 0, cpu_mask: 1 << 3, core_class: None },
    )
    .expect("default_minimal_topology: hart canary push failed");
    // Locked, as every profiled band row must be: see above.
    #[cfg(feature = "deadline-hart-canary")]
    {
        topo.set_last_task_mem_pages(16);
        topo.set_last_task_mem_locked(true);
    }

    // Rows: the two reservations the `edf` check of
    // `kernel/src/rt_smoke.rs` runs on, declared here so boot admission places
    // them (CPU 0, band, 75 % of it) and the kernel tasks named after them
    // attach to the placement (`topo_sched::row_reservation`).
    #[cfg(feature = "sched-rt-smoke")]
    for (name, profile) in [
        (&b"rt-edf-a"[..], crate::deadline::SchedProfile { period_us: 10_000, runtime_us: 1_500, deadline_us: 3_000, cpu_mask: 1, core_class: None }),
        (&b"rt-edf-b"[..], crate::deadline::SchedProfile { period_us: 20_000, runtime_us: 5_000, deadline_us: 0, cpu_mask: 1, core_class: None }),
    ] {
        topo.push_task_profiled(MaybeStr::from_bytes(name), MaybeStr::from_bytes(NAME_SAFETY), 4, &[], profile)
            .expect("default_minimal_topology: SCHED-RT row push failed");
        // A profiled band row must be `mem = "locked"`.
        topo.set_last_task_mem_pages(16);
        topo.set_last_task_mem_locked(true);
    }

    // `CAPTEST.ELF`'s own row (feature `captest-row`): the shape of a ring-3
    // driver row that binds an interrupt line. With Kconfig `IRQ_THREADED` the
    // bind (`PORT_SRC_IRQ`) is refused for a task without a hard
    // reservation, and the generic `autorun` row declares none, so captest's
    // IRQ section ran against a rule its row could never satisfy. This row
    // declares one, and the budget rule is exercised as in production: the bind
    // is admitted on the reservation, the line is routed to its CPU, and the
    // whole program (it is the handler) runs inside the budget.
    //
    // * `hard_rt`, priority 12: the ring-3 floor, outside the band
    //   (`RT_BAND_THRESHOLD`), so the reservation needs no `mem = "locked"`.
    //   Locked is not available to this image anyway: its seccomp row is in
    //   audit mode (the raw probe of the retired `SYS_CAP_GRANT`, and the
    //   gate's `[AUTORUN] seccomp: ... (audit mode)` check), and
    //   `locked_compatible` refuses an audit-mode image a locked row.
    // * 5 ms of every 10 ms (50 % of one CPU, inside `hard_rt`'s 60 %): captest
    //   is the handler, so a smaller share would only slow the whole program
    //   down by its inverse; it is large enough that the 100 ms windows of the
    //   IRQ section (line held masked, second delivery) are not cut by a
    //   throttle.
    // * `cpu_mask` = CPU 3, the CPU the autorun loader is pinned to
    //   (`AUTORUN_HART`): `rt::reserve` places a pinned task on its pin only.
    //   A mask names real CPUs, and the install-time and boot admissions
    //   refuse a topology whose mask names none the board has (rows
    //   `topology: deadlines need real harts`), so the row exists only in the
    //   gate builds that boot captest on four CPUs.
    #[cfg(feature = "captest-row")]
    {
        topo.push_task_profiled(
            MaybeStr::from_bytes(b"CAPTEST.ELF"),
            MaybeStr::from_bytes(NAME_HARD_RT),
            12,
            &[],
            crate::deadline::SchedProfile { period_us: 10_000, runtime_us: 5_000, deadline_us: 0, cpu_mask: 1 << 3, core_class: None },
        )
        .expect("default_minimal_topology: CAPTEST.ELF push failed");
        topo.set_last_task_mem_pages(CAPTEST_MEM_PAGES);
    }

    topo.set_sched_config(SchedConfig {
        partition_window_us: 10_000,
        isolcpus: 0,
        irq_return: false,
    });

    // The hardware bus rows of this image (`BUILTIN_DEVICE_ROWS`).
    for (name, select) in BUILTIN_DEVICE_ROWS {
        topo.push_device(crate::types::DeviceSpec {
            name: MaybeStr::from_bytes(name),
            select: MaybeStr::from_bytes(select),
            admit: true,
            driver: MaybeStr::from_bytes(&[]),
            ..crate::types::DeviceSpec::empty()
        })
        .expect("default_minimal_topology: device row push failed");
    }

    // The mode is the preset's (Kconfig `ENERGY_MODE`). No model: a board's own
    // topology declares one.
    #[cfg(all(feature = "energy", not(feature = "energy-fake-model")))]
    topo.set_energy(azos_energy::EnergySpec::DEFAULT);
    // The QEMU row's model, through the parser a signed SCHED.TOML takes.
    #[cfg(feature = "energy-fake-model")]
    topo.set_energy(
        crate::parser::parse_energy(FAKE_ENERGY_MODEL)
            .expect("default_minimal_topology: fake energy model does not parse"),
    );

    // The first rows named after an IMAGE rather than a role: `SYS_SPAWN_EX` looks a child's row up
    // by `profile.image`, so these are the rows a spawned server gets.
    test_rows::push(topo, test_rows::Slot::Servers);

    // Board service registry rows — see the block comment above
    // `TASK_GPIODRV_IMAGE`. Pushed LAST, after the (feature-gated) IPC
    // canary rows. Nothing looks a row up by its index: tests and the kernel
    // find rows by name.
    //
    // Each program row below exists when the volume carries its image
    // (Kconfig `USERSPACE_<IMAGE>`): always outside a small board, where
    // these images are not a choice; on one (HWCLASS_EMBEDDED) only what the
    // topology starts and what the config names. A row for an image the build
    // does not carry would hold authority nothing can use and be charged
    // memory admission for a program that cannot run (robot-embedded: 1344 of
    // its 1680 ceiling pages, and a 16 MiB board refused at boot).
    if azos_limits::USERSPACE_GPIODRV {
        topo.push_task(
            MaybeStr::from_bytes(TASK_GPIODRV_IMAGE),
            MaybeStr::from_bytes(NAME_BEST_EFFORT),
            SERVICE_PRIORITY,
            // It serves `DevicePower` for the power service (runtime PM).
            &[CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_PM_GPIO), transfer: false, actuator: false, ops: 0,
            }],
        )
            .expect("default_minimal_topology: GPIODRV.ELF push failed");
        topo.set_last_task_mem_pages(GPIODRV_MEM_PAGES);
        // A server: the component manager starts and restarts it, on a
        // volume that carries both (the autorun loader refuses it).
        #[cfg(feature = "ring3-driver-start")]
        topo.set_last_task_start(true);
    }
    if REFLEX_ROW {
        topo.push_task(MaybeStr::from_bytes(TASK_REFLEX_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), SERVICE_PRIORITY, &[])
            .expect("default_minimal_topology: REFLEX.ELF push failed");
        topo.set_last_task_mem_pages(REFLEX_MEM_PAGES);
    }
    if COMPCLI_ROW {
        topo.push_task(MaybeStr::from_bytes(TASK_COMPCLI_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), SERVICE_PRIORITY, &[FAT_RO])
            .expect("default_minimal_topology: COMPCLI.ELF push failed");
        topo.set_last_task_mem_pages(COMPCLI_MEM_PAGES);
    }

    // The ML service (see `TASK_MLSRV_IMAGE`). Pushed after the board rows so
    // no index another test pins moves.
    //
    // `soft_rt` at [`AUTORUN_SERVER_PRIORITY`]: the autorun row can be its client.
    // Not `hard_rt`: a call costs what the loaded model costs, the start-up
    // reads files, and the engine takes a late verdict as a missing one, which
    // never lets the robot drive. A deployment that needs a bounded verdict
    // declares `hard_rt` and a profile for its model in its signed files.
    //
    // Its capabilities: serve `endpoint.infer` (the broker), mark its blob
    // arena droppable (`memctl`), and read the model files.
    //
    // The linked image already includes its policy buffer and stack request.
    // The only working allocation is the volatile blob arena.
    if azos_limits::USERSPACE_MLSRV {
        topo.push_task(
            MaybeStr::from_bytes(TASK_MLSRV_IMAGE),
            MaybeStr::from_bytes(NAME_SOFT_RT),
            AUTORUN_SERVER_PRIORITY,
            &[
                CapSpec {
                    kind: CapKind::Endpoint,
                    perms: CapPerms::READ,
                    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_INFER), transfer: false, actuator: false, ops: 0,
                },
                // Marks its blob arena droppable between calls.
                CapSpec {
                    kind: CapKind::Endpoint,
                    perms: CapPerms::WRITE,
                    target: MaybeStr::from_bytes(RESOURCE_MEMCTL), transfer: false, actuator: false, ops: 0,
                },
                // Reads the policy and the bundles on the volume.
                FAT_LISTED,
            ],
        )
        .expect("default_minimal_topology: MLSRV.ELF push failed");
        topo.set_last_task_mem_pages(MLSRV_MEM_PAGES);
        // Started by its own row, whoever calls it (the component manager or,
        // without one, the kernel's supervisor).
        topo.set_last_task_start(true);
    }

    // The ring-3 drivers; see `TASK_BUZZDRV_IMAGE`. After the
    // board rows, so no index-pinned row above moves.
    //
    // **The buzzer: `best_effort` at [`SERVICE_PRIORITY`] (24), like
    // GPIODRV.ELF** (the drivers were at
    // `soft_rt` 16; the INA219's row below has a reservation instead): above the
    // interactive session ([`SH_PRIORITY`], 26), never equal to it. A client
    // more urgent than the driver donates its priority for the span of each
    // call (the endpoint call lends it), so a request is served at the client's
    // priority (down to the ring-3 floor, 12): that donation, not the row, is
    // what keeps `autorun` from waiting on a driver below it. What 24
    // gives up is the driver's own timing outside a request: a CPU-bound task
    // above 24 on its hart delays the end of a buzzer tone (measured once on
    // aarch64 QEMU at boot: a 50 ms tone switched off after 1578 ms), and
    // delayed INA219 samples when that driver was here too. The mAh sum does
    // not depend on that cadence: each sample is weighted by the time the
    // driver measured since the previous one.
    // The buzzer's ring-3 host. Its row exists whichever host the driver
    // starts in (`BUZZER_START_HOST`): the row is what the ring-3 host runs
    // with when the driver is, or is moved, there. `stateless`: the driver
    // keeps nothing a restart cannot rebuild, so it may move between its two
    // hosts at run time (`placement`); `call_budget_us` is the deadline a
    // call to it is held to.
    if BUZZDRV_ROW {
        topo.push_task(
            MaybeStr::from_bytes(TASK_BUZZDRV_IMAGE),
            MaybeStr::from_bytes(NAME_BEST_EFFORT),
            SERVICE_PRIORITY,
            &[
                CapSpec {
                    kind: CapKind::Endpoint,
                    perms: CapPerms::READ,
                    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_BUZZER), transfer: false, actuator: false, ops: 0,
                },
                CapSpec {
                    kind: CapKind::Endpoint,
                    perms: CapPerms::RW,
                    target: MaybeStr::from_bytes(RESOURCE_PWM_BUZZER), transfer: false, actuator: false, ops: 0,
                },
            ],
        )
        .expect("default_minimal_topology: BUZZDRV.ELF push failed");
        if SPEAKER_PORTS_GRANTED {
            let ports = RESOURCE_SPEAKER_PORTS.map(|t| CapSpec {
                kind: CapKind::Device,
                perms: CapPerms::RW,
                target: MaybeStr::from_bytes(t), transfer: false, actuator: false, ops: 0,
            });
            assert!(
                topo.extend_task_caps(&MaybeStr::from_bytes(TASK_BUZZDRV_IMAGE), &ports),
                "default_minimal_topology: BUZZDRV.ELF speaker ports"
            );
        }
        topo.set_last_task_mem_pages(BUZZDRV_MEM_PAGES);
        topo.set_last_task_place(PlaceSpec {
            host: BUZZER_START_HOST,
            stateless: true,
            call_budget_us: azos_limits::DRV_BUZZER_CALL_BUDGET_US as u32,
        });
        // Started at boot by the component manager whichever host the driver
        // starts in (see [`BUZZER_START_HOST`]): the ring-3 host is the
        // standby of a driver placed in the kernel.
        #[cfg(all(feature = "ring3-driver-start", not(feature = "ring3-driver-start-canary")))]
        topo.set_last_task_start(true);
        // Gate only (`restart-smoke`): `restart = no`, so not even a kill of
        // the buzzer driver is restarted.
        #[cfg(feature = "restart-smoke")]
        topo.set_last_task_restart(crate::types::RestartPolicy::No);
    }
    // The INA219's ring-3 host has a row only when the driver is placed in
    // ring 3 ([`INADRV_ROW`]). Placed in the kernel, the row would be a
    // dormant grant of the `i2c` endpoint on its chip to an image the kernel
    // does not run.
    //
    // **The one ring-3 row with a real-time reservation** ([`INADRV_RT`]): the
    // driver samples the chip periodically on a thread of its own (one sample
    // per `1 / INA219_POLL_HZ`, parked between samples), the workload EDF + CBS
    // is for, and `best_effort` let any CPU-bound task above it delay its samples
    // (see the drivers' comment above). `hard_rt` at 15, its least urgent
    // number: outside the band (`RT_BAND_THRESHOLD`), so the reservation
    // needs no `mem = "locked"`, and its unreserved `DevicePower` thread is the
    // least urgent a `hard_rt` task can be. Boot admission places the
    // reservation on a CPU (`cpu_mask` 0: any) and the task is pinned there
    // (`topo_sched::row_reservation`); the hard CBS caps what a runaway or a
    // flood of calls can take to the reservation's share.
    if INADRV_ROW {
        topo.push_task_profiled(
            MaybeStr::from_bytes(TASK_INADRV_IMAGE),
            MaybeStr::from_bytes(NAME_HARD_RT),
            INADRV_PRIORITY,
            &[
                CapSpec {
                    kind: CapKind::Endpoint,
                    perms: CapPerms::RW,
                    target: MaybeStr::from_bytes(sensors::RESOURCE_I2C_INA219), transfer: false, actuator: false, ops: 0,
                },
                CapSpec {
                    kind: CapKind::Endpoint,
                    perms: CapPerms::READ,
                    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_POWERMON), transfer: false, actuator: false, ops: 0,
                },
                // It serves `DevicePower` for the power service (runtime PM).
                CapSpec {
                    kind: CapKind::Endpoint,
                    perms: CapPerms::READ,
                    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_PM_INA), transfer: false, actuator: false, ops: 0,
                },
            ],
            INADRV_RT,
        )
        .expect("default_minimal_topology: INADRV.ELF push failed");
        topo.set_last_task_mem_pages(INADRV_MEM_PAGES);
        #[cfg(feature = "ring3-driver-start")]
        topo.set_last_task_start(true);
    }

    // The ring-3 virtio-rng driver ([`RNGDRV_ROW`]): the device's registers
    // and line by what the device is, the `entropy` endpoint to feed (`WRITE`),
    // the public introspection region it finds the device's handle and line in,
    // and the endpoint it serves `DevicePower` on. Started at boot, restarted by the component manager.
    if RNGDRV_ROW {
        let (registers, line) = rng_device(azos_limits::RNGDRV_PCI);
        let caps = [
            CapSpec {
                kind: CapKind::Device,
                perms: CapPerms::RW,
                target: MaybeStr::from_bytes(registers), transfer: false, actuator: false, ops: 0,
            },
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::WRITE,
                target: MaybeStr::from_bytes(RESOURCE_ENTROPY), transfer: false, actuator: false, ops: 0,
            },
            INSPECT_PUBLIC_CAP,
            CapSpec {
                kind: CapKind::Endpoint,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_PM_RNG), transfer: false, actuator: false, ops: 0,
            },
            CapSpec {
                kind: CapKind::Device,
                perms: CapPerms::READ,
                target: MaybeStr::from_bytes(line.unwrap_or(RESOURCE_IRQ_RNG)), transfer: false, actuator: false, ops: 0,
            },
        ];
        topo.push_task_profiled(
            MaybeStr::from_bytes(TASK_RNGDRV_IMAGE),
            MaybeStr::from_bytes(NAME_HARD_RT),
            INADRV_PRIORITY,
            &caps[..caps.len() - line.is_none() as usize],
            RNGDRV_RT,
        )
        .expect("default_minimal_topology: RNGDRV.ELF push failed");
        topo.set_last_task_mem_pages(RNGDRV_MEM_PAGES);
        #[cfg(feature = "ring3-driver-start")]
        topo.set_last_task_start(true);
    }

    // The ring-3 RTC driver ([`RTCDRV_ROW`]): the chip's registers by what the
    // chip is, the `rtc` endpoint it serves (`READ`: serving; the kernel's RTC
    // host holds the `WRITE` side) and the public introspection region it finds
    // the chip's handle in. `best_effort` at [`SERVICE_PRIORITY`], like the
    // buzzer: a call donates its caller's priority, and the clock is read once
    // at boot and written back after a reference's step. Started at boot,
    // restarted by the component manager.
    if RTCDRV_ROW {
        topo.push_task(
            MaybeStr::from_bytes(TASK_RTCDRV_IMAGE),
            MaybeStr::from_bytes(NAME_BEST_EFFORT),
            SERVICE_PRIORITY,
            &[
                CapSpec {
                    kind: CapKind::Device,
                    perms: CapPerms::RW,
                    target: MaybeStr::from_bytes(RESOURCE_MMIO_RTC_CHIP), transfer: false, actuator: false, ops: 0,
                },
                CapSpec {
                    kind: CapKind::Endpoint,
                    perms: CapPerms::READ,
                    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_RTC), transfer: false, actuator: false, ops: 0,
                },
                INSPECT_PUBLIC_CAP,
            ],
        )
        .expect("default_minimal_topology: RTCDRV.ELF push failed");
        topo.set_last_task_mem_pages(RTCDRV_MEM_PAGES);
        #[cfg(feature = "ring3-driver-start")]
        topo.set_last_task_start(true);
    }

    // Gate row: `UHELLO.ELF` as a `mem = "locked"` row. Its
    // image is small, forks nothing and asks for no demand pages, which is
    // what a locked row may run; the row proves the task finishes with zero
    // page faults. Same class and priority as `autorun`, which it ran under
    // before it had a row, so only the memory policy changes.
    #[cfg(feature = "mem-locked-smoke")]
    {
        topo.push_task(MaybeStr::from_bytes(b"UHELLO.ELF"), MaybeStr::from_bytes(NAME_SOFT_RT), AUTORUN_PRIORITY, &[])
            .expect("default_minimal_topology: UHELLO.ELF push failed");
        topo.set_last_task_mem_pages(UHELLO_MEM_PAGES);
        topo.set_last_task_mem_locked(true);
        // Kconfig LOCKED_HUGE_LEAVES gate row: the same locked row with a
        // 4 MiB region mapped by two 2 MiB leaves at exec.
        #[cfg(feature = "huge-leaves-smoke")]
        topo.set_last_task_mem_huge_mib(4);
    }

    // A locked row on an image whose seccomp profile may fork
    // (`ABITEST.ELF`, audit mode). The loader must refuse to run it under a
    // locked row.
    #[cfg(feature = "mem-locked-refusal-canary")]
    {
        topo.push_task(MaybeStr::from_bytes(b"ABITEST.ELF"), MaybeStr::from_bytes(NAME_SOFT_RT), AUTORUN_PRIORITY, &[])
            .expect("default_minimal_topology: ABITEST.ELF push failed");
        topo.set_last_task_mem_pages(ABITEST_MEM_PAGES);
        topo.set_last_task_mem_locked(true);
    }

    // Canary: one ring-3 row whose ceiling alone is 4 GiB, more
    // than any board this builds for. Memory admission must refuse the
    // topology and the kernel must halt before the first ring-3 task.
    #[cfg(feature = "mem-admission-canary")]
    {
        topo.push_task(MaybeStr::from_bytes(b"HOG.ELF"), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, &[])
            .expect("default_minimal_topology: HOG.ELF push failed");
        topo.set_last_task_mem_pages(1 << 20);
    }

    // `SYS_SPAWN_EX` refuses an image the topology has no row for: `abitest` spawns `UHELLO.ELF`.
    test_rows::push(topo, test_rows::Slot::Probe);

    // The user shell and its multicall tool image, pushed
    // after every other row (feature-gated ones included) so no index another
    // test pins moves. Both are real board programs, so the board volume
    // ships them (`board_elfs`), and both have their row when it does.
    //
    // `SH.ELF` holds no hardware authority: a command's authority is the row
    // of the image that runs it. What it holds is what the shell itself does:
    // the right to start `TOOLBOX.ELF` (`Cap<Launch>`, `SYS_SPAWN_EX` checks
    // it against the image the file's digest resolves to), and the directory
    // trees its redirections and `mkdir`/`rm` change (`/fat` and `/tmp`; only
    // `/tmp` under `CONSOLE_LOCKDOWN`). `start` follows Kconfig `CONSOLE_PROGRAM`;
    // the kernel launches this row after every other `start = true` row.
    //
    // The shell is the interactive session, so its class is `session`: the
    // kernel gives the task the user principal (`apply_principal`), the only
    // way a task acts as one. A tool it starts runs under its own row.
    //
    // Priorities (lower = more urgent): the shell (26) below every server of
    // the session (the terminal server it calls, 25, and the login and name
    // servers, 24) and above every tool it starts (27). ^C does not depend on them:
    // the console's RX interrupt delivers it to the foreground job itself
    // (`console_signal`). The order keeps a tool from out-ranking its
    // spawner (`fork_child_entry` also yields until the spawner publishes its
    // hand-off). Gate row `sh: ctrl-c on one hart`.
    if azos_limits::USERSPACE_SH {
        topo.push_task(
            MaybeStr::from_bytes(TASK_SH_IMAGE),
            MaybeStr::from_bytes(NAME_SESSION),
            SH_PRIORITY,
            if azos_limits::CONSOLE_LOCKDOWN { SH_CAPS_LOCKDOWN } else { SH_CAPS_ROWS },
        )
        .expect("default_minimal_topology: SH.ELF push failed");
        topo.set_last_task_mem_pages(SH_MEM_PAGES);
        topo.set_last_task_imports(SH_IMPORTS)
            .expect("default_minimal_topology: SH.ELF imports");
        // `restart` stays `on-failure`: `exit` ends the shell with
        // code 0 and gives the console back to the kernel shell. `always` would
        // restart it instead (owner note, DRVPLACE).
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
        // SUBTREE-POLICY: the shell's jobs are clients. A job is a Domain beneath
        // the shell's, so this `subtree` row binds every program the shell starts
        // (and the shell) and creates no endpoint and no port, whatever its row
        // grants: a program typed at a prompt joins services other rows start, it
        // does not become one. What the shell can launch is its `Cap<Launch>`
        // list (`SH_CAPS_*`): the tool images, `AZPKG.ELF` and the Linux rows, none
        // of which creates either object. MemObjs are not limited (`AZPKG.ELF` sizes
        // one by the package). The kernel binds the row when it spawns the shell
        // (`families::install_policy`); a signed CAPS.TOM replaces it with its own.
        topo.push_policy(PolicySpec {
            name: MaybeStr::from_bytes(b"shjobs"),
            domain: MaybeStr::from_bytes(TASK_SH_IMAGE),
            scope: PolicyScope::Subtree,
            create_endpoints: false,
            create_ports: false,
            memobj_max_pages: 0,
        })
        .expect("default_minimal_topology: SH.ELF policy push failed");
    }
    // The tool image. It reads and writes the descriptors and pipe ends the
    // shell MOVES to it, and opens files beneath the read-only root directory. Its
    // capabilities are the full task view, for `ps`, and with
    // Kconfig INSPECT the introspection regions, for `inspect`: none of them
    // under `CONSOLE_LOCKDOWN`.
    if azos_limits::USERSPACE_TOOLBOX {
        topo.push_task(
            MaybeStr::from_bytes(TASK_TOOLBOX_IMAGE),
            MaybeStr::from_bytes(NAME_BEST_EFFORT),
            TOOL_PRIORITY,
            if azos_limits::CONSOLE_LOCKDOWN { TOOLBOX_CAPS_LOCKDOWN } else { TOOLBOX_CAPS },
        )
            .expect("default_minimal_topology: TOOLBOX.ELF push failed");
        topo.set_last_task_mem_pages(TOOLBOX_MEM_PAGES);
        // The shell's `jail` lends it a directory to work beneath.
        topo.set_last_task_receives_dir(azos_limits::FS_SUBDIR_CAPS);
        // The `vm` command (Kconfig HV) launches a guest through the monitor's
        // `VmCtl`: the row imports `vmctl`, and the name server lends the call
        // right on `endpoint.vmctl`. Not under `CONSOLE_LOCKDOWN`, which withholds
        // every grant beyond the shell's own work from the console path.
        if VMMD_ROW && !azos_limits::CONSOLE_LOCKDOWN {
            topo.set_last_task_imports(TOOLBOX_IMPORTS)
                .expect("default_minimal_topology: TOOLBOX.ELF imports");
        }
        // A pipeline runs one instance per stage, and background jobs add more.
        topo.set_last_task_instances(TOOLBOX_INSTANCES);
    }
    // The basic utilities (`cp`, `grep`, `sort`, ...): their own image, so
    // the authority to change files is not the authority to look at the system.
    if azos_limits::USERSPACE_COREUTIL {
        topo.push_task(
            MaybeStr::from_bytes(TASK_COREUTIL_IMAGE),
            MaybeStr::from_bytes(NAME_BEST_EFFORT),
            TOOL_PRIORITY,
            if azos_limits::CONSOLE_LOCKDOWN { COREUTIL_CAPS_LOCKDOWN } else { COREUTIL_CAPS },
        )
            .expect("default_minimal_topology: COREUTIL.ELF push failed");
        topo.set_last_task_mem_pages(COREUTIL_MEM_PAGES);
        // The shell's `jail` lends it a directory to work beneath.
        topo.set_last_task_receives_dir(azos_limits::FS_SUBDIR_CAPS);
        topo.set_last_task_instances(COREUTIL_INSTANCES);
    }
    // The first privileged family: `POWER.ELF` (`power suspend`,
    // `reboot`, `shutdown`, `sched_hz`). Its row is the whole of its
    // authority: the `power` endpoint (WRITE, and READ for the rate read), whose
    // ops check their class on every call. The shell holds only the right to start it; under
    // `CONSOLE_LOCKDOWN` only behind a login (`LOCKED_POWER_LAUNCH`), and the tool then
    // takes `shutdown` and `reboot` alone.
    if azos_limits::USERSPACE_POWER {
        topo.push_task(MaybeStr::from_bytes(TASK_POWER_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, POWER_CAPS)
            .expect("default_minimal_topology: POWER.ELF push failed");
        topo.set_last_task_mem_pages(POWER_MEM_PAGES);
        // `power serve` is a housekeeping loop: it re-checks the policy once a
        // period, and nobody waits on that wake-up. It declares itself
        // `QOS_BACKGROUND` and its row lets that tier's timer slack apply
        // (QOS_TIMER_TOLERANCE_ROWS_ONLY: the robot, industrial and automotive
        // presets give slack only to rows that say so).
        topo.set_last_task_timer_slack(true);
        if azos_limits::POWER_SERVICE_START {
            topo.set_last_task_start(true);
            topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
            topo.set_last_task_instances(POWER_INSTANCES);
        }
    }
    // The other privileged families, one tool each, the POWER.ELF
    // pattern: each row is the whole of its tool's authority, checked by its
    // family's typed call on every call, and the shell holds only the right
    // to start them, not under `CONSOLE_LOCKDOWN`.
    for (image, caps, pages) in [
        (TASK_FLIGHT_IMAGE, FLIGHT_CAPS, FLIGHT_MEM_PAGES),
        (TASK_BEHAVIOR_IMAGE, BEHAVIOR_CAPS, BEHAVIOR_MEM_PAGES),
        (TASK_CONFIG_IMAGE, CONFIG_CAPS, CONFIG_MEM_PAGES),
        (TASK_OTA_IMAGE, OTA_CAPS, OTA_MEM_PAGES),
    ] {
        if pages == 0 {
            continue;
        }
        topo.push_task(MaybeStr::from_bytes(image), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, caps)
            .expect("default_minimal_topology: family tool push failed");
        topo.set_last_task_mem_pages(pages);
    }
    // The tracer's reader, the POWER.ELF pattern. Its row is
    // the whole of its authority: `Cap<Trace>` (READ maps the rings, WRITE
    // sets the class mask), checked by the tracer's ops on every call,
    // and `/fat` read-write for `tracectl stream -o FILE`. The shell holds
    // only the right to start it, not under `CONSOLE_LOCKDOWN`. Pushed after
    // every earlier row, so no index another test pins moves.
    if azos_limits::USERSPACE_TRACECTL {
        topo.push_task(MaybeStr::from_bytes(TASK_TRACECTL_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, TRACECTL_CAPS)
            .expect("default_minimal_topology: TRACECTL.ELF push failed");
        topo.set_last_task_mem_pages(TRACECTL_MEM_PAGES);
        topo.set_last_task_instances(TRACECTL_INSTANCES);
    }
    // The terminal server (`userspace/services/termd`, the Terminal object):
    // the console program of the native shell session. Its row is its whole
    // authority, `READ` on `endpoint.term` (it serves it); console input it
    // claims by `LOG_CONSOLE_WAIT`, as the shell did. The shell's row holds
    // `WRITE` on the same name. At [`CLIENT_SERVICE_PRIORITY`]: above the
    // shell it serves, so the interrupt key is read more promptly than the
    // shell runs, and below the login server it calls. `start` follows the console program
    // (below); `on-failure` like the shell: `hangup` ends it with code 0 and
    // gives the console back to the kernel shell.
    if azos_limits::USERSPACE_TERMD {
        topo.push_task(MaybeStr::from_bytes(TASK_TERMD_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), CLIENT_SERVICE_PRIORITY, TERMD_CAPS)
            .expect("default_minimal_topology: TERMD.ELF push failed");
        topo.set_last_task_mem_pages(TERMD_MEM_PAGES);
        // Every program that draws or reads here is one request, and the shell's calls follow it: what one of them had read
        // must not stay with the server and reach the person's shell in its next answer.
        topo.set_last_task_requests_apart(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
    }
    // The name server: the signed rows' `imports` are answered here. Its row
    // is its whole authority (serve `names`, lend `term`); it starts with the
    // native shell session, before the terminal server and the shell.
    if azos_limits::USERSPACE_NAMESD {
        topo.push_task(MaybeStr::from_bytes(TASK_NAMESD_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), SERVICE_PRIORITY, NAMESD_CAPS)
            .expect("default_minimal_topology: NAMESD.ELF push failed");
        topo.set_last_task_mem_pages(NAMESD_MEM_PAGES);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
        mark_safe_row(topo);
        // Where the session starts it, every program that imports a name needs it.
        topo.set_last_task_required(COMPMGR_ROW && console_image() == Some(TASK_TERMD_IMAGE));
    }
    // The decision server (`userspace/services/decisd`, the Decisions
    // object) and its client tool (`WHY.ELF`). The server's row is its whole
    // authority, `READ` on `endpoint.decisions`, and the admin introspection
    // region it reads the records from (`DECISD_CAPS`). `start` follows
    // Kconfig `DECISION_REFUSALS_DURABLE` / `DECISION_RECORDS_DEV`: without
    // either the kernel keeps no decisions and there is nothing to serve.
    // `why` holds `WRITE` on the same name and nothing else; the shell holds
    // the right to start it (`SH_CAPS`, not under `CONSOLE_LOCKDOWN`).
    if azos_limits::USERSPACE_DECISD {
        topo.push_task(MaybeStr::from_bytes(TASK_DECISD_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), SERVICE_PRIORITY, DECISD_CAPS)
            .expect("default_minimal_topology: DECISD.ELF push failed");
        topo.set_last_task_mem_pages(DECISD_MEM_PAGES);
        topo.set_last_task_start(DECISD_RUNS);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
    }
    // The reclaim rows' memory pressure driver (`userspace/tests/mempress`).
    // The gate's scenario kernels ask for every image; only an image with
    // reclaim has the pressure it is there to make, and only there does the
    // row exist.
    if azos_limits::USERSPACE_MEMPRESS && azos_limits::MM_RECLAIM_COMPRESS {
        topo.push_task(
            MaybeStr::from_bytes(TASK_MEMPRESS_IMAGE),
            MaybeStr::from_bytes(NAME_BEST_EFFORT),
            TOOL_PRIORITY,
            &[
                CapSpec {
                    kind: CapKind::Endpoint,
                    perms: CapPerms::WRITE,
                    target: MaybeStr::from_bytes(RESOURCE_MEMCTL), transfer: false, actuator: false, ops: 0,
                },
                INSPECT_PUBLIC_CAP,
            ][..if azos_limits::INSPECT { 2 } else { 1 }],
        )
        .expect("default_minimal_topology: MEMPRESS.ELF push failed");
        topo.set_last_task_mem_pages(MEMPRESS_MEM_PAGES);
        topo.set_last_task_kmem_kib(mempress_kmem_kib(azos_limits::RAM_SIZE as u32, azos_limits::MM_PRESSURE_TEST_PAGES as u32));
        topo.set_last_task_start(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::No);
    }
    // The stress program (`userspace/tests/stress`): it starts itself again for each child of a race, and
    // counts pages and exits in the introspection regions. It maps a file of its own at the root of the volume.
    if STRESS_ROW {
        topo.push_task(
            MaybeStr::from_bytes(TASK_STRESS_IMAGE),
            MaybeStr::from_bytes(NAME_BEST_EFFORT),
            TOOL_PRIORITY,
            &[launch(TASK_STRESS_IMAGE), TASK_VIEW_CAP, INSPECT_PUBLIC_CAP, INSPECT_ADMIN_CAP, FAT_RW],
        )
        .expect("default_minimal_topology: STRESS.ELF push failed");
        topo.set_last_task_mem_pages(STRESS_MEM_PAGES);
        topo.set_last_task_instances(STRESS_INSTANCES);
        topo.set_last_task_start(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::No);
    }
    // The accelerator example (`userspace/tests/accel`): it holds no
    // capability, its rings and arena are its own memory.
    if azos_limits::USERSPACE_ACCEL {
        topo.push_task(MaybeStr::from_bytes(TASK_ACCEL_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, &[])
            .expect("default_minimal_topology: ACCEL.ELF push failed");
        topo.set_last_task_mem_pages(ACCEL_MEM_PAGES);
        topo.set_last_task_start(azos_limits::ACCEL_EXAMPLE);
        topo.set_last_task_restart(crate::types::RestartPolicy::No);
    }
    if azos_limits::USERSPACE_WHY {
        topo.push_task(MaybeStr::from_bytes(TASK_WHY_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, WHY_CAPS)
            .expect("default_minimal_topology: WHY.ELF push failed");
        topo.set_last_task_mem_pages(WHY_MEM_PAGES);
    }
    // The ported search and find tools (`third_party/ports`, Kconfig USERSPACE_RG
    // and USERSPACE_FD): std programs that read the volume beneath the read-only
    // root directory and print.
    if azos_limits::USERSPACE_RG {
        topo.push_task(MaybeStr::from_bytes(TASK_RG_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, PORT_TOOL_CAPS)
            .expect("default_minimal_topology: RG.ELF push failed");
        topo.set_last_task_mem_pages(RG_MEM_PAGES);
    }
    if azos_limits::USERSPACE_FD {
        topo.push_task(MaybeStr::from_bytes(TASK_FD_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, PORT_TOOL_CAPS)
            .expect("default_minimal_topology: FD.ELF push failed");
        topo.set_last_task_mem_pages(FD_MEM_PAGES);
    }
    // The ported editor (Kconfig USERSPACE_KIBI): it writes the shell's trees,
    // and receives the terminal the shell lends its job (`receives`); its row
    // holds no right on the terminal itself.
    if azos_limits::USERSPACE_KIBI {
        topo.push_task(MaybeStr::from_bytes(TASK_KIBI_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, KIBI_CAPS)
            .expect("default_minimal_topology: KIBI.ELF push failed");
        topo.set_last_task_mem_pages(KIBI_MEM_PAGES);
        topo.set_last_task_receives(KIBI_RECEIVES).expect("default_minimal_topology: KIBI.ELF receives");
    }
    push_commands(topo);
    // The installer of the system (Kconfig USERSPACE_INSTALL), for the medium it is started from: its row is the right to ask the
    // person for a disk, the system's image to read and names to draw. No file and no network.
    if azos_limits::USERSPACE_INSTALL {
        topo.push_task(MaybeStr::from_bytes(TASK_INSTALL_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, INSTALL_CAPS)
            .expect("default_minimal_topology: INSTALL.ELF push failed");
        topo.set_last_task_mem_pages(INSTALL_MEM_PAGES);
    }
    // The package installer (`userspace/services/pkgd`, the Packages object)
    // and its client tool (`AZPKG.ELF`). The installer serves `endpoint.packages`
    // and holds a read-write tree on `/fat/PKG`, where it stages packages and
    // journals its decisions; the volume's other files it reads without a
    // grant (CAPS.TOM, CAPS.SIG, SCHED.TOM, to judge a package against the
    // signed topology). Neither row exists on a small board ([`PKGD_ROW`]),
    // where no package is expected and the buffers (Kconfig `PKG_MAX_KB`) and
    // two images are a cost. `AZPKG.ELF` holds `WRITE` on the same name and
    // reads `/fat`; the shell lends it the package file and holds the right to start it (not under
    // `CONSOLE_LOCKDOWN`). With Kconfig `PKG_VOLUME` the volume packages are
    // installed on is declared beside them, and the installer alone writes it.
    if PKGD_ROW {
        if azos_limits::PKG_VOLUME {
            topo.push_volume(PKG_VOLUME).expect("default_minimal_topology: [volume.pkg] push failed");
            push_test_signer(topo);
        }
        topo.push_task(MaybeStr::from_bytes(TASK_PKGD_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), SERVICE_PRIORITY, PKGD_CAPS)
            .expect("default_minimal_topology: PKGD.ELF push failed");
        topo.set_last_task_mem_pages(PKGD_MEM_PAGES);
        topo.set_last_task_start(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
        topo.push_task(MaybeStr::from_bytes(TASK_PKG_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, PKG_CAPS)
            .expect("default_minimal_topology: AZPKG.ELF push failed");
        topo.set_last_task_mem_pages(PKG_MEM_PAGES);
    }
    // The RPC server (`userspace/services/rpcsrv`, Phase 9 step 1). With a peer
    // configured (Kconfig `RPC_PEER_NODE`) the built-in topology declares the
    // class `fleet` for it, exports `decisions` to the class and starts the
    // server; without one the row exists and exports nothing, so the proxy has
    // no one behind it. `why --remote` is the caller.
    if azos_limits::USERSPACE_RPCSRV {
        topo.push_task(MaybeStr::from_bytes(TASK_RPCSRV_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), CLIENT_SERVICE_PRIORITY, RPCSRV_CAPS)
            .expect("default_minimal_topology: RPCSRV.ELF push failed");
        topo.set_last_task_mem_pages(RPCSRV_MEM_PAGES);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
        if azos_limits::RPC_PEER_NODE != 0 {
            // Pinned to the key of Kconfig `RPC_PEER_NOISE_PK`; empty pins none, and
            // the server has no session to open with a node it cannot tell apart.
            let pk = rpc_peer_noise_pk();
            let keys: &[[u8; 32]] = pk.as_slice();
            topo.push_peer(MaybeStr::from_bytes(b"fleet"), &[azos_limits::RPC_PEER_NODE as u32], keys)
                .expect("default_minimal_topology: peer class push failed");
            topo.set_last_task_exports(&[crate::types::ExportSpec {
                endpoint: MaybeStr::from_bytes(b"decisions"),
                peer: MaybeStr::from_bytes(b"fleet"),
            }])
            .expect("default_minimal_topology: RPCSRV.ELF exports");
            topo.set_last_task_start(true);
        }
    }
    // Hypervisor H1 (Kconfig HV, `userspace/services/vmmd`): the ring-3 device
    // models of a guest. The guest holds no warrant; this row does, so the
    // guest's effects (its disk file, its console bytes, its frames) pass the
    // same envelope and leave the same record as a native task's. With no
    // `[guest.NAME]` row the boot leaves it out of the manager's plan. The built-in topology declares no
    // guest, so the row carries only `VMMD.ELF`'s own frames
    // (`VMMD_MEM_PAGES`); a signed `CAPS.TOML` that declares one writes this
    // row with `mem_pages` of at least `vmmd_pages(guests)` (the guest's RAM is
    // made by `VMMD.ELF` and charged to it), and the boot refuses the guest
    // when the row is short.
    if VMMD_ROW {
        // Kconfig `HV_EXAMPLE_GUEST` (AzOS inside AzOS, `make azos-guest`): one
        // guest, and the row budgets its frames.
        if EXAMPLE_GUEST_ROW {
            topo.push_guest(example_guest()).expect("default_minimal_topology: example guest push failed");
        }
        topo.push_task(MaybeStr::from_bytes(TASK_VMMD_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), SERVICE_PRIORITY, &VMMD_CAPS)
            .expect("default_minimal_topology: VMMD.ELF push failed");
        topo.set_last_task_mem_pages(VMMD_BUILTIN_PAGES);
        topo.set_last_task_start(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
    }

    // The programs the shell starts under a gate feature (`LXHELLO.ELF`, `LXTHR.ELF`):
    // pushed last so no index another test pins moves.
    test_rows::push(topo, test_rows::Slot::Programs);
    // `abitest`'s children (`TASK_ABICHILD_IMAGE`) and the IPC probe, after every other row so no
    // index another test pins moves.
    test_rows::push(topo, test_rows::Slot::Children);
    // The console program (Kconfig CONSOLE_PROGRAM, "Userspace programs"):
    // its row says `start = true`. The native shell's row is pushed above;
    // any other image the topology has a row for keeps that row; one it has none for gets a row
    // with no capability, `best_effort` at the shell's priority, last, so
    // no index another test pins moves. The kernel starts it after every
    // other `start = true` row (`kernel/src/tasks/loader.rs`).
    if let Some(name) = console_image() {
        let name = MaybeStr::from_bytes(name);
        if !topo.set_task_start(&name, true) {
            topo.push_task(name, MaybeStr::from_bytes(NAME_BEST_EFFORT), SH_PRIORITY, &[])
                .expect("default_minimal_topology: console program row push failed");
            topo.set_last_task_mem_pages(CONSOLE_MEM_PAGES);
            topo.set_last_task_start(true);
        }
        // The native shell session is two images: the console program is the
        // terminal server, and the shell it serves starts with it.
        if name.as_bytes() == TASK_TERMD_IMAGE {
            let _ = topo.set_task_start(&MaybeStr::from_bytes(TASK_SH_IMAGE), true);
            // ... and so is the name server it reaches the terminal through;
            // it starts before the console program (every other `start` row does).
            let _ = topo.set_task_start(&MaybeStr::from_bytes(TASK_NAMESD_IMAGE), true);
        }
    }
    // The Zenoh gateway (`userspace/services/zenohd`, Kconfig ZENOH_GW): a
    // client of one Zenoh router that publishes the kernel's decision records
    // as topics and, with Kconfig ZENOH_DECISIONS_KEY, serves the Decisions
    // ops as queryables. Its row is its whole authority: the call right
    // (`WRITE` + `transfer`) on `endpoint.decisions`, for the receipts, the
    // topics and the per-query warrants, and `READ` on `entropy`. No directory:
    // it opens no file (its configuration is Kconfig). Pushed after the
    // console program's row, so no index another test pins moves.
    if ZENOH_GW_ROW {
        topo.push_task(MaybeStr::from_bytes(TASK_ZENOHD_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, ZENOHD_CAPS)
            .expect("default_minimal_topology: ZENOHD.ELF push failed");
        topo.set_last_task_mem_pages(ZENOHD_MEM_PAGES);
        // Its receipts are its own decisions (the derive of each warrant it
        // hands out), which its export-only right reads only if they export.
        topo.set_last_task_export_decisions(true);
        topo.set_last_task_start(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
    }
    // The PTP daemon (`userspace/services/ptpd`, Kconfig PTPD): a slave that
    // measures the wall clock against the best master it hears and offers each
    // measurement to the kernel's `Clock` interface. Its row is its whole
    // authority: `WRITE` on the kernel's `clock` endpoint (the right to move
    // time) and the kernel's view of the node's `[clock]` row, which names
    // the domain. A node whose `[clock]` row
    // declares no `ptp_domain` has the daemon end at once, so the built-in
    // topology declares one (Kconfig `PTPD_DOMAIN`) with the row. Pushed after
    // the Zenoh gateway, so no index another test pins moves.
    if PTPD_ROW {
        topo.set_clock(Some(azos_limits::PTPD_DOMAIN as u8), &[])
            .expect("default_minimal_topology: [clock] row failed");
        topo.push_task(MaybeStr::from_bytes(TASK_PTPD_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, PTPD_CAPS)
            .expect("default_minimal_topology: PTPD.ELF push failed");
        topo.set_last_task_mem_pages(PTPD_MEM_PAGES);
        topo.set_last_task_start(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
    }
    // The NTP daemon (`userspace/services/ntpd`, Kconfig NTPD): asks the servers Kconfig names and offers the
    // measurement of those that agree to the kernel's `Clock` interface as the NTP source. Its row is `WRITE` on
    // `clock.ntp` and one UDP port grant.
    if NTPD_ROW {
        topo.push_task(MaybeStr::from_bytes(TASK_NTPD_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, NTPD_CAPS)
            .expect("default_minimal_topology: NTPD.ELF push failed");
        topo.set_last_task_mem_pages(NTPD_MEM_PAGES);
        topo.set_last_task_start(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
    }
    // The audio server (`userspace/services/audiod`, Kconfig AUDIOD): serves the
    // `Sound` interface on `endpoint.audio` and mixes its clients' streams into
    // the one playback stream it holds on the kernel's `sound.0`. A best-effort
    // service row with no profile: the task it spawns is the thread that
    // accepts calls, which needs no budget. The real-time work is the mixer's,
    // and the mixer thread asks for its own deadline reservation at start
    // (`SYS_SCHEDCTL` with the `time` warrant this row grants; Kconfig
    // `AUDIOD_PUMP_*`), which admission places like any runtime reservation.
    // At [`SERVICE_PRIORITY`], above its clients (`beep`, the shell), as every
    // server outranks the tasks that call it.
    // Pushed after the PTP daemon, so no index another test pins moves.
    if AUDIOD_ROW {
        topo.push_task(MaybeStr::from_bytes(TASK_AUDIOD_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), SERVICE_PRIORITY, AUDIOD_CAPS)
            .expect("default_minimal_topology: AUDIOD.ELF push failed");
        topo.set_last_task_mem_pages(AUDIOD_MEM_PAGES);
        topo.set_last_task_start(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
    }
    // The relay of the QUIC link (`userspace/services/rpcquic`, Kconfig RPC_QUIC): the std
    // program that holds the QUIC stack and its TLS so `RPCSRV.ELF` does not. Its row
    // is its whole authority: `READ` on `entropy` (the handshake's keys and the
    // allocator's seed) and the UDP ports of the link, and it holds no
    // lend right, no endpoint and no file. Started at boot with the server it
    // serves, and again when it fails (the server's probes bridge the gap).
    // Pushed after the gateway, so no index another test pins moves.
    if RPCQUIC_ROW {
        topo.push_task(MaybeStr::from_bytes(TASK_RPCQUIC_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, RPCQUIC_CAPS)
            .expect("default_minimal_topology: RPCQUIC.ELF push failed");
        topo.set_last_task_mem_pages(RPCQUIC_MEM_PAGES);
        topo.set_last_task_start(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
    }
    // The MCP bridge (`userspace/services/mcpd`, Kconfig MCP_BRIDGE): the
    // endpoints its row can call, as Model Context Protocol tools for one agent
    // host it dials. Its row is its whole authority: the call right
    // (`WRITE` + `transfer`) on `endpoint.decisions`, for the receipts and the
    // one interface the built-in catalog fronts, `READ` on `entropy`, `READ` on
    // `linkkey` masked to `node_dh` (the input of the warrant root and its stream key) and `peer_pk`, and the
    // read-only root directory. A signed topology adds the call rights on the
    // endpoints it lets an agent reach (irreversible ones included: the bridge
    // only proposes those, a human confirms). Pushed after the Zenoh gateway,
    // so no index another test pins moves.
    if MCP_BRIDGE_ROW {
        topo.push_task(MaybeStr::from_bytes(TASK_MCPD_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, MCPD_CAPS)
            .expect("default_minimal_topology: MCPD.ELF push failed");
        topo.set_last_task_mem_pages(MCPD_MEM_PAGES);
        // Its receipts are its own decisions (the derive of each warrant it
        // hands out), which its export-only right reads only if they export.
        topo.set_last_task_export_decisions(true);
        topo.set_last_task_start(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
    }
    // The SSH server (`userspace/services/sshd`, Kconfig SSHD: on in the
    // server preset, elsewhere by choice): the node's remote door. Its row
    // is its whole authority: `READ` on `entropy` (the ephemeral keys),
    // `READ` and `WRITE` on `keys` masked to open a key, read its public part and
    // sign (the host key lives in the kernel's keystore and never reaches the
    // task), `/fat` read-write (it keeps its logs there; see `SSHD_CAPS` for
    // why not narrower), the right to
    // start `TOOLBOX.ELF` and, with Kconfig SSHD_ADMIN_TOOLS, the tools the
    // kernel starts for an administrator alone (`SSH_ADMIN_IMAGES`), and the
    // kernel's view of the signed topology's logins.
    // Its network is one listening port. Pushed after the MCP bridge, so no
    // index another test pins moves.
    if SSHD_ROW {
        topo.push_task(MaybeStr::from_bytes(TASK_SSHD_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, sshd_caps(azos_limits::SSHD_COREUTIL_EXEC, azos_limits::SSHD_ADMIN_TOOLS))
            .expect("default_minimal_topology: SSHD.ELF push failed");
        topo.set_last_task_mem_pages(SSHD_MEM_PAGES);
        // A login is a human's session: the server and, by inheritance at the
        // spawn, the images it starts act as a `User`, not as `System`.
        topo.set_last_task_principal(Some(crate::types::PrincipalKind::User));
        topo.set_last_task_start(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
    }
    // The login service (`userspace/services/logind`, Kconfig CONSOLE_LOGIN):
    // the console's way in. Its row is its whole authority (see `LOGIND_CAPS`):
    // serve `endpoint.login` to the terminal server, call the `login` op of
    // `keys`, start the shell as the user's session. It starts at boot with the
    // row, before the terminal server that calls it (the manager orders a row
    // after the rows that serve the endpoints it calls). Pushed after the SSH
    // server, so no index another test pins moves.
    if LOGIND_ROW {
        topo.push_task(MaybeStr::from_bytes(TASK_LOGIND_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), SERVICE_PRIORITY, LOGIND_CAPS)
            .expect("default_minimal_topology: LOGIND.ELF push failed");
        topo.set_last_task_mem_pages(LOGIND_MEM_PAGES);
        topo.set_last_task_start(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
    }
    // The structured kernel log's sink (`userspace/services/logd`, Kconfig
    // KLOG): drains `MemObj klog.ring` (`READ|MAP`: the kernel is the only
    // writer) into `KLOGn.TXT` in the `/fat/LOG` tree and nothing else; it serves
    // and calls no endpoint. `start` follows KLOG: without the log there is no
    // ring to drain. Pushed before the component manager's row, as every row
    // that starts is, so its launch grant exists.
    if azos_limits::USERSPACE_LOGD {
        topo.push_task(MaybeStr::from_bytes(TASK_LOGD_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, LOGD_CAPS)
            .expect("default_minimal_topology: LOGD.ELF push failed");
        topo.set_last_task_mem_pages(LOGD_MEM_PAGES);
        topo.set_last_task_start(azos_limits::KLOG);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
        mark_safe_row(topo);
    }
    // The ACPI service (`userspace/services/acpid`, Kconfig X86_ACPI_SERVICE):
    // firmware code in ring 3, so its row is all it may touch. No port region
    // but the events': what the AML of one machine declares goes in the row of
    // that machine's topology.
    if ACPID_ROW {
        topo.push_task(MaybeStr::from_bytes(TASK_ACPID_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), SERVICE_PRIORITY, ACPID_CAPS)
            .expect("default_minimal_topology: ACPID.ELF push failed");
        topo.set_last_task_mem_pages(ACPID_MEM_PAGES);
        topo.set_last_task_start(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
    }
    // The input server (`userspace/services/inputd`, Kconfig INPUTD): delivers
    // the input drivers' stream to the task that holds the focus. Its row is
    // its whole authority: `READ` on `endpoint.input` (it serves it) with the
    // call right and `transfer` in the same grant (the source its warrants are
    // derived from) and the focus page `MemObj input.focus`, its alone: the
    // word and the stream the drivers write. It maps no region of the terminal
    // server's. It reads no console byte. At
    // [`SERVICE_PRIORITY`]: above the session whose input it delivers and above
    // every caller (the compositor, the tools). Pushed before the component
    // manager's row, as every row that starts is.
    if INPUTD_ROW {
        topo.push_task(MaybeStr::from_bytes(TASK_INPUTD_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), SERVICE_PRIORITY, INPUTD_CAPS)
            .expect("default_minimal_topology: INPUTD.ELF push failed");
        topo.set_last_task_mem_pages(INPUTD_MEM_PAGES);
        topo.set_last_task_start(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
    }
    // The compositor (`userspace/services/compositor`, Kconfig COMPOSITOR): the
    // sole holder of the kernel's `Display` interface and the trusted surface of
    // the Secure Attention Key. Its row is its whole authority: `READ` on
    // `endpoint.compositor` (it serves its clients), the three classes of
    // `display.0` (observe, draw, claim the screen), the call right on
    // `endpoint.input` with `EXEC` beside it, which the kernel badges as the
    // trusted surface's (`azos_devif::input::TRUSTED_BADGE`; the input server
    // grants the focus after a chord to this caller alone), and, where the
    // decision server runs, the call right on `endpoint.decisions` for the
    // "why was this refused" panel. At [`CLIENT_SERVICE_PRIORITY`]: below the
    // input and decision servers it calls, above the tools it serves. Pushed
    // after the input server's row, whose endpoint it needs, and before the
    // component manager's.
    if COMPOSITOR_ROW {
        topo.push_task(MaybeStr::from_bytes(TASK_COMPOSITOR_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), CLIENT_SERVICE_PRIORITY, COMPOSITOR_CAPS)
            .expect("default_minimal_topology: COMPSRV.ELF push failed");
        topo.set_last_task_mem_pages(COMPOSITOR_MEM_PAGES);
        topo.set_last_task_start(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
    }
    // An ext4 volume, parsed in ring 3 (Kconfig FS_EXT4_RING3): the
    // `[volume.ext4]` row the kernel mounts through the server, and the
    // server's row, whose whole authority is its partition (READ), its
    // endpoint and the region it shares with the kernel. Started at boot;
    // pushed before the component manager, which starts it.
    if EXT4D_ROW {
        topo.push_volume(EXT4_VOLUME).expect("default_minimal_topology: [volume.ext4] push failed");
        topo.push_task(MaybeStr::from_bytes(TASK_EXT4D_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), SERVICE_PRIORITY, EXT4D_CAPS)
            .expect("default_minimal_topology: EXT4D.ELF push failed");
        topo.set_last_task_mem_pages(EXT4D_MEM_PAGES);
        topo.set_last_task_start(true);
    }
    if azos_limits::MM_SWAP_BACKEND_PARTITION {
        topo.push_swap(SWAP_MAIN).expect("default_minimal_topology: [swap.main] push failed");
    }
    // The ring-3 USB HID driver ([`HIDDRV_ROW`], Kconfig
    // DRV_USB_HID_PLACEMENT = ring3): its whole authority is the region the
    // kernel shares with it (`MemObj usb.hid`). The controller, the core and
    // the decision of which device binds stay in the kernel. Started at boot,
    // restarted by the component manager; a restart says hello and finds its
    // interfaces offered again.
    if HIDDRV_ROW {
        topo.push_task(MaybeStr::from_bytes(TASK_HIDDRV_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), SERVICE_PRIORITY, HIDDRV_CAPS)
            .expect("default_minimal_topology: HIDDRV.ELF push failed");
        topo.set_last_task_mem_pages(HIDDRV_MEM_PAGES);
        topo.set_last_task_start(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
    }
    // The reference auditor (`userspace/services/audref`, Kconfig USERSPACE_AUDREF):
    // the auditor role and the grant a certified vendor's row would ask for,
    // the sealed log's ring alone (`MemObj klog.sec`, `READ|MAP`), and its own
    // tree for its files; no endpoint, no network, no action. At the tools'
    // priority, far from the real-time band. Pushed last of the rows that
    // start, before the component manager, so no other row's index moves.
    if AUDREF_ROW {
        topo.push_task(MaybeStr::from_bytes(TASK_AUDREF_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), TOOL_PRIORITY, AUDREF_CAPS)
            .expect("default_minimal_topology: AUDREF.ELF push failed");
        topo.set_last_task_mem_pages(AUDREF_MEM_PAGES);
        topo.set_last_task_auditor(true);
        topo.set_last_task_start(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
    }
    // The component manager (`userspace/services/compmgr`): the one row the
    // kernel starts at boot; it starts the others from this signed topology
    // (its `inspect.components` view) and supervises them. Only a build whose volume
    // carries its image (Kconfig USERSPACE_COMPMGR) has the row: a row for an
    // image that is not there would be started and refused at every boot.
    // Pushed after every row that
    // starts (a `start = true` row declared later would be missing from its
    // launch grants below) and before the gate-only rows. Its authority is the
    // view of the plan ([`INSPECT_COMPONENTS_CAP`]) and the
    // right to start each image the topology starts: `SYS_SPAWN_EX` checks a
    // `Cap<Launch>` on the image whoever the caller is, so the row grants
    // `EXEC` on every other `start = true` row, one by one. The child holds
    // what its own row grants, never the manager's. Without Kconfig
    // `SHARED_TMP` it also holds `/tmp` read-write, where it makes each row's
    // private scratch ([`scratch_of`]) and empties it.
    if COMPMGR_ROW {
        let (caps, n) = manager_caps(topo).expect("default_minimal_topology: the rows the component manager starts outgrow its table");
        topo.push_task(MaybeStr::from_bytes(TASK_COMPMGR_IMAGE), MaybeStr::from_bytes(NAME_BEST_EFFORT), SERVICE_PRIORITY, &caps[..n])
            .expect("default_minimal_topology: COMPMGR.ELF push failed");
        topo.set_last_task_mem_pages(if cfg!(feature = "compmgr-budget-canary") { 1 } else { COMPMGR_MEM_PAGES });
        topo.set_last_task_start(true);
        topo.set_last_task_restart(crate::types::RestartPolicy::OnFailure);
    }
    // After the component manager's: it starts nothing, and no index another test pins moves.
    bench::push_vsbench_row(topo);
    sensors::push_sensor_rows(topo);
    // On-board USB devices are admitted by physical port and id; a device the
    // user plugs in needs a row of its own. A build that binds USB class drivers
    // without any row (development) ends the list with an allow-all row.
    if !cfg!(feature = "usb-default-rows-canary") {
        if azos_limits::USB_SMSC95XX {
            topo.push_usb(UsbSpec {
                name: MaybeStr::from_bytes(b"onboard-lan95xx"),
                vid: Some(USB_VID_SMSC),
                port: Some(1),
                ..UsbSpec::empty()
            })
            .expect("default_minimal_topology: usb row push failed");
        }
        if azos_limits::USB_ADMIT_WITHOUT_ROWS {
            // The gate's listed-device row: one device class is named before the end.
            if cfg!(feature = "usb-listed-test") {
                topo.push_usb(UsbSpec { name: MaybeStr::from_bytes(b"dev-storage"), class: Some(8), authorize: UsbAuthorize::Allow, ..UsbSpec::empty() })
                    .expect("default_minimal_topology: usb row push failed");
            }
            // The gate's refusal row: the list ends with a deny-all instead.
            let authorize = if cfg!(feature = "usb-deny-test") { UsbAuthorize::Deny } else { UsbAuthorize::Allow };
            topo.push_usb(UsbSpec { name: MaybeStr::from_bytes(b"dev-open"), authorize, ..UsbSpec::empty() })
                .expect("default_minimal_topology: usb row push failed");
        }
    }
    // The row `neverallow-row-canary` exists to declare: a ring-3 image that
    // is not an actuation row holding a PWM channel with write access, which
    // `neverallow::RULES[0]` (`actuation-outside-actuation-row`) forbids:
    // structure only, the refusal is `admission_check`'s.
    #[cfg(feature = "neverallow-row-canary")]
    topo.push_task(
        MaybeStr::from_bytes(b"NEVERALLOW.ELF"),
        MaybeStr::from_bytes(NAME_BEST_EFFORT),
        TOOL_PRIORITY,
        &[CapSpec {
            kind: CapKind::Endpoint,
            perms: CapPerms::RW,
            target: MaybeStr::from_bytes(b"pwm.6"),
            transfer: false, actuator: false, ops: 0,
        }],
    )
    .expect("default_minimal_topology: neverallow canary push failed");
}

/// The `[device.NAME]` rows of the built-in topology: `(name, selector)`, each
/// admitting what it selects (`azos_hwbus_match::Pattern::parse` reads the selector).
///
/// They are what lets an image whose Kconfig `HWBUS_AUTOBIND` is
/// topology-only boot at all: the boot disk the signed topology is read from
/// and the network interface are bound by the hardware bus BEFORE any
/// topology file can be read, so the rows that admit them are compiled in
/// (`kernel/src/boot/hwbus.rs` binds with these first and reconciles with the
/// signed file's rows once it is installed). Hardware the kernel booted on
/// (the console, the interrupt controller) needs no row: its table entries
/// are `boot`.
///
/// QEMU machines (`qemu-devices`, turned on by the kernel's `qemu`): the
/// virtio-mmio disk, NIC, keyboard, display, sound and entropy device, the
/// virtio-pci disk, NIC, display and sound device, an NVMe controller, an AHCI SATA host, QEMU's e1000e (82574L) and igb (82576), an xHCI host controller (`-device qemu-xhci`), and
/// `-M raspi3b`'s DWC2 USB host (the Raspberry Pi 3's). A board image lists the hardware its drivers bind.
#[cfg(feature = "qemu-devices")]
pub const BUILTIN_DEVICE_ROWS: &[(&[u8], &[u8])] = &[
    (b"virtio-blk", b"virtio:2"),
    (b"virtio-blk-pci", b"pci:1af4:1042"),
    (b"virtio-net", b"virtio:1"),
    (b"virtio-rng", b"virtio:4"),
    (b"virtio-input", b"virtio:18"),
    (b"virtio-gpu", b"virtio:16"),
    (b"virtio-net-pci", b"pci:1af4:1041"),
    (b"virtio-gpu-pci", b"pci:1af4:1050"),
    (b"virtio-snd", b"virtio:25"),
    (b"virtio-snd-pci", b"pci:1af4:1059"),
    (b"nvme", b"pciclass:010802:ffffff"),
    (b"ahci", b"pciclass:010601:ffffff"),
    (b"e1000e", b"pci:8086:10d3"),
    (b"igc", b"pci:8086:10c9"),
    (b"xhci", b"pciclass:0c0330:ffffff"),
    (b"dwc2", b"dt:brcm,bcm2835-usb"),
];
/// See the QEMU build's.
#[cfg(not(feature = "qemu-devices"))]
pub const BUILTIN_DEVICE_ROWS: &[(&[u8], &[u8])] = &[];

/// The console program's image name (Kconfig `CONSOLE_PATH` without its
/// `/fat/`), `None` without one (`CONSOLE_PROGRAM_NONE`). `azos_limits`'
/// build script refuses a path that is not `/fat/NAME.ELF`.
pub const fn console_image() -> Option<&'static [u8]> {
    let p = azos_limits::CONSOLE_PATH.as_bytes();
    if p.len() <= 5 {
        return None;
    }
    let (_, name) = p.split_at(5);
    Some(name)
}

/// Does the built-in topology carry the `LXTHR.ELF` row? Gate builds
/// (`linux-threads-test`) with the Linux personality.
pub const LXTHR_ROW: bool = cfg!(feature = "linux-threads-test") && azos_limits::PERSONALITY_LINUX;
/// The image name of the threads test (`make lxthreads`).
pub const TASK_LXTHR_IMAGE: &[u8] = b"LXTHR.ELF";
/// Live `LXTHR.ELF` processes: the parent and one forked child.
#[cfg(feature = "linux-threads-test")]
const LXTHR_INSTANCES: u16 = 2;

/// The flight tool's image (`flight arm | disarm`).
pub const TASK_FLIGHT_IMAGE: &[u8] = b"FLIGHT.ELF";
/// The behavior tool's image (`behavior status | enable | disable`).
pub const TASK_BEHAVIOR_IMAGE: &[u8] = b"BEHAVIOR.ELF";
/// The config tool's image (`config get | set`).
pub const TASK_CONFIG_IMAGE: &[u8] = b"CONFIG.ELF";
/// The OTA tool's image (`ota status | rollback | switch`).
pub const TASK_OTA_IMAGE: &[u8] = b"OTA.ELF";

/// The rights of the family tools' endpoints (`FLIGHT.ELF`, `BEHAVIOR.ELF`,
/// `CONFIG.ELF`, `OTA.ELF`): `READ` observes and `WRITE` changes. Under
/// `family-cap-canary` they hold `READ` only, so every operation that changes
/// something is refused by the right, recorded and printed
/// (`[AUTHORITY] <cmd> REFUSED`; gate row `sh: family tools refused without
/// their capability`).
const FAMILY_PERMS: CapPerms = if cfg!(feature = "family-cap-canary") { CapPerms::READ } else { CapPerms::RW };

/// `FLIGHT.ELF`'s authority: `WRITE` on the `flight` endpoint, which the
/// topology admits only for a row that also holds `WRITE` on both wheels
/// (`flight_without_drivetrain`: arming is authority over the whole
/// drivetrain), and a motor has ONE writer (`motor_write_conflict`). In this
/// default topology that writer is the `autorun` row (under
/// `profile-actuation`), so the flight tool holds nothing and its calls are
/// refused, recorded. A deployment that flies from the operator shell grants
/// the drivetrain and the endpoint to `FLIGHT.ELF` in its signed topology
/// instead of to its autorun program; the gate does exactly that with
/// `flight-tool-drivetrain`. Under `family-cap-canary` it holds the endpoint
/// with `READ` only.
const FLIGHT_CAPS: &[CapSpec] = if cfg!(feature = "family-cap-canary") {
    &[CapSpec {
        kind: CapKind::Endpoint,
        perms: CapPerms::READ,
        target: MaybeStr::from_bytes(b"flight"), transfer: false, actuator: false, ops: 0,
    }]
} else if DRIVETRAIN && cfg!(feature = "flight-tool-drivetrain") {
    &[
        DRIVETRAIN_CAPS[0],
        DRIVETRAIN_CAPS[1],
        CapSpec {
            kind: CapKind::Endpoint,
            perms: CapPerms::RW,
            target: MaybeStr::from_bytes(b"flight"), transfer: false, actuator: false, ops: 0,
        },
    ]
} else {
    &[]
};

/// `BEHAVIOR.ELF`'s, `CONFIG.ELF`'s and `OTA.ELF`'s authority: the endpoint of
/// their interface, with [`FAMILY_PERMS`], as `POWER.ELF`'s.
const BEHAVIOR_CAPS: &[CapSpec] = &[CapSpec {
    kind: CapKind::Endpoint,
    perms: FAMILY_PERMS,
    target: MaybeStr::from_bytes(b"behavior"), transfer: false, actuator: false, ops: 0,
}];
const CONFIG_CAPS: &[CapSpec] = &[CapSpec {
    kind: CapKind::Endpoint,
    perms: FAMILY_PERMS,
    target: MaybeStr::from_bytes(b"config"), transfer: false, actuator: false, ops: 0,
}];
const OTA_CAPS: &[CapSpec] = &[CapSpec {
    kind: CapKind::Endpoint,
    perms: FAMILY_PERMS,
    target: MaybeStr::from_bytes(b"ota"), transfer: false, actuator: false, ops: 0,
}];

/// Does the built-in topology carry the `VMMD.ELF` row? Wherever the
/// hypervisor core is built (Kconfig `HV`, derived from `VIRT`).
pub const VMMD_ROW: bool = azos_limits::HV;
/// The virtual-machine monitor's image (hypervisor plan H1).
pub const TASK_VMMD_IMAGE: &[u8] = b"VMMD.ELF";
/// Does the built-in topology declare the example guest (Kconfig
/// `HV_EXAMPLE_GUEST`)? Only where the monitor's row exists.
pub const EXAMPLE_GUEST_ROW: bool = VMMD_ROW && azos_limits::HV_EXAMPLE_GUEST;
/// Frames the row of `VMMD.ELF` has to budget to serve `guests`: its own
/// ([`VMMD_MEM_PAGES`]) and each guest's RAM (4 KiB pages, as every row's
/// `mem_pages`). The boot checks the row against it before admitting a guest
/// (`kernel/src/boot/hv.rs`).
#[cfg(feature = "builtin-images")]
pub fn vmmd_pages(guests: &[crate::types::GuestSpec<'_>]) -> u64 {
    VMMD_MEM_PAGES as u64 + guests.iter().map(|g| g.mem_mib as u64 * (1024 * 1024 / crate::memory::TOPOLOGY_PAGE)).sum::<u64>()
}
/// The vCPUs of one guest `VMMD.ELF` serves: a trap names its vCPU in a byte
/// and the monitor's kick mask has a bit for each (`vmmd`'s `life::VCPUS`,
/// which the monitor's host tests hold equal to this).
pub const VMMD_VCPUS_MAX: usize = 16;
/// Where the guest's disk image lives: the one tree it may change.
pub const VMMD_TREE: &[u8] = b"/fat/VM";
/// Does the built-in topology carry the `LXHELLO.ELF` row? Gate builds
/// (`linux-abi-test`) of a kernel with the Linux personality (`PERSONALITY_LINUX`).
pub const LXHELLO_ROW: bool = cfg!(feature = "linux-abi-test") && azos_limits::PERSONALITY_LINUX;

/// The Linux personality's test image, gate only.
pub const TASK_LXHELLO_IMAGE: &[u8] = b"LXHELLO.ELF";
/// Live `LXHELLO.ELF` processes: its deepest chain (a child that forks a
/// grandchild that forks another) beside the parent.
#[cfg(feature = "linux-abi-test")]
const LINUX_FORK_INSTANCES_TEST: u16 = 4;
/// Its scratch read-write (its fork test writes one inherited file from
/// parent and child), the root its POSIX paths are resolved beneath; nothing
/// under `/fat`.
#[cfg(all(feature = "linux-abi-test", not(feature = "linux-abi-caps-canary")))]
const LXHELLO_CAPS: &[CapSpec] = &[LXHELLO_SCRATCH, ROOT_LENT, LXHELLO_LAUNCH];
#[cfg(feature = "linux-abi-caps-canary")]
const LXHELLO_CAPS: &[CapSpec] = &[LXHELLO_SCRATCH, ROOT_LENT, LXHELLO_LAUNCH, FAT_RW];
/// The tmpfs the scratch directories are in.
pub const SCRATCH_ROOT: &[u8] = b"/tmp";
/// Does each row that needs scratch get a directory of its own beneath
/// [`SCRATCH_ROOT`], granted to it alone (Kconfig `SHARED_TMP` off)? Canary
/// `shared-scratch-canary`: every such row shares `/tmp`.
pub const PRIVATE_SCRATCH: bool = !azos_limits::SHARED_TMP && !cfg!(feature = "shared-scratch-canary");

/// The private scratch directory of `row`: the target of its read-write tree
/// strictly beneath [`SCRATCH_ROOT`], which the component manager makes
/// empty at boot and before each start of the row (`inspect.components`,
/// `scratch/`). `None` for a row with no scratch, or with `/tmp` shared.
pub fn scratch_of<'a>(topo: &crate::types::Topology<'a>, row: &crate::types::TaskSpec<'a>) -> Option<&'a [u8]> {
    topo.caps_of(row)
        .iter()
        .map(|c| (c, c.target.as_str().as_bytes()))
        .find(|(c, t)| {
            c.dir_rights().is_some_and(DirRights::changes)
                && t.len() > SCRATCH_ROOT.len() + 1
                && t.starts_with(SCRATCH_ROOT)
                && t[SCRATCH_ROOT.len()] == b'/'
        })
        .map(|(_, t)| t)
}

/// The private scratches that must exist before a program runs under `row` on a volume that may carry no component manager: its
/// own, and those of the rows it may start.
pub fn scratches_for<'t, 'a>(
    topo: &'t crate::types::Topology<'a>, row: &'t crate::types::TaskSpec<'a>,
) -> impl Iterator<Item = &'a [u8]> + 't {
    let starts = move |r: &&'t crate::types::TaskSpec<'a>| {
        topo.caps_of(row).iter().any(|c| c.kind == CapKind::Node && c.perms == CapPerms::EXEC && c.target.as_bytes() == r.name.as_bytes())
    };
    scratch_of(topo, row).into_iter().chain(topo.tasks().iter().filter(starts).filter_map(move |r| scratch_of(topo, r)))
}

const fn launch(image: &'static [u8]) -> CapSpec<'static> {
    CapSpec { kind: CapKind::Node, perms: CapPerms::EXEC, target: MaybeStr::from_bytes(image), transfer: false, actuator: false, ops: 0 }
}
/// The shell's right to start the package tool, where the topology has it.
const PKG_LAUNCH: CapSpec = launch(TASK_PKG_IMAGE);
#[cfg(feature = "linux-abi-test")]
const LX_LAUNCHES: &[CapSpec] = if azos_limits::PERSONALITY_LINUX {
    &[
        LXHELLO_LAUNCH,
        PKG_LAUNCH,
        #[cfg(feature = "linux-threads-test")]
        CapSpec {
            kind: CapKind::Node,
            perms: CapPerms::EXEC,
            target: MaybeStr::from_bytes(TASK_LXTHR_IMAGE), transfer: false, actuator: false, ops: 0,
        },
    ]
} else {
    &[PKG_LAUNCH]
};
#[cfg(feature = "linux-abi-test")]
const SH_CAPS_UNLOCKED_LX: [CapSpec<'static>; SH_CAPS.len() + LX_LAUNCHES.len()] = sh_caps_plus(LX_LAUNCHES);
/// The power tool's image.
pub const TASK_POWER_IMAGE: &[u8] = b"POWER.ELF";

/// The tracer's reader (TRACE).
pub const TASK_TRACECTL_IMAGE: &[u8] = b"TRACECTL.ELF";
/// The boot volume's tree.
pub const FAT_TREE: &[u8] = b"/fat";

// The ring-3 priorities (lower = more urgent; the fair class weighs a task by
// its number, `azos_sched::eevdf_core::weight_of_prio`). Every server strictly
// outranks every client it serves (`Topology::server_not_above_client`):
// the order is the rows' service graph, from the leaves
// up, and no server shares a bucket with a client.

/// The `autorun` row and the rows of images that run as it does: `soft_rt`.
const AUTORUN_PRIORITY: u8 = 17;
/// The servers of the `autorun` row, `EPSRV.ELF`, `VSSRV.ELF` and
/// `MLSRV.ELF`: `soft_rt`, one above their client. They hold no reservation, so
/// they are not `hard_rt`.
pub const AUTORUN_SERVER_PRIORITY: u8 = AUTORUN_PRIORITY - 1;
/// The most urgent `best_effort` number: a service that calls no service
/// below it — the session's leaf servers (`NAMESD.ELF`, `LOGIND.ELF`,
/// `INPUTD.ELF`), the decision and package servers, the ring-3 device drivers
/// and the board programs. Above the shell, never equal to it.
pub const SERVICE_PRIORITY: u8 = 24;
/// A service that is itself a client of a [`SERVICE_PRIORITY`] row
/// (`TERMD.ELF` calls the login server, `COMPSRV.ELF` the input and decision
/// servers, `RPCSRV.ELF` the decision server): below the services it calls,
/// above its own clients.
pub const CLIENT_SERVICE_PRIORITY: u8 = 25;
/// `SH.ELF`'s priority: below every server of the session, above every tool
/// it starts.
pub const SH_PRIORITY: u8 = 26;
/// The priority of every tool image the shell starts (`TOOLBOX.ELF`,
/// `POWER.ELF`): below the shell, inside `best_effort`.
pub const TOOL_PRIORITY: u8 = 27;

/// Live `TOOLBOX.ELF` instances: Kconfig `TOOLBOX_INSTANCES` (a four-stage
/// pipeline and four background jobs; fewer on the embedded profile).
const TOOLBOX_INSTANCES: u16 = azos_limits::TOOLBOX_INSTANCES as u16;

/// The user shell's image.
pub const TASK_SH_IMAGE: &[u8] = b"SH.ELF";
/// The multicall tool image the shell's applets run in.
pub const TASK_TOOLBOX_IMAGE: &[u8] = b"TOOLBOX.ELF";
/// Does the topology declare the ring-3 ext4 server's row (and its
/// `[volume.ext4]`)? Kconfig `FS_EXT4_RING3`, which puts the image on the
/// volume (`USERSPACE_EXT4D`'s default).
pub const EXT4D_ROW: bool = azos_limits::FS_EXT4_RING3;
/// The ring-3 ext4 server's image (`userspace/services/ext4d`).
pub const TASK_EXT4D_IMAGE: &[u8] = b"EXT4D.ELF";
/// `EXT4D.ELF`'s authority: `READ` on its partition and nothing else of the
/// medium; its endpoint, `READ` to serve and `WRITE` with `transfer` to
/// derive and lend each open file's right; the region it shares with the
/// kernel, where names and data cross (`READ|WRITE|MAP`). No file tree, no
/// other endpoint: the parser reads untrusted bytes and holds nothing else.
pub const EXT4D_CAPS: &[CapSpec] = &[
    CapSpec {
        kind: CapKind::Endpoint,
        perms: CapPerms::READ,
        target: MaybeStr::from_bytes(EXT4_TARGET), transfer: false, actuator: false, ops: 0,
    },
    // Canary: one more partition.
    #[cfg(feature = "ext4d-grant-canary")]
    CapSpec {
        kind: CapKind::Endpoint,
        perms: CapPerms::READ,
        target: MaybeStr::from_bytes(b"block.gpt.00000000-0000-0000-0000-000000000001"), transfer: false, actuator: false, ops: 0,
    },
    CapSpec {
        kind: CapKind::Endpoint,
        perms: CapPerms::READ.union(CapPerms::WRITE),
        target: MaybeStr::from_bytes(b"endpoint.ext4"), transfer: true, actuator: false, ops: 0,
    },
    CapSpec {
        kind: CapKind::MemObj,
        perms: CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::MAP),
        target: MaybeStr::from_bytes(b"fs.share"), transfer: false, actuator: false, ops: 0,
    },
];
/// The ring-3 USB HID driver's image, the name of its row.
pub const TASK_HIDDRV_IMAGE: &[u8] = b"HIDDRV.ELF";
/// Does this topology declare the ring-3 USB HID driver? Only when the class
/// driver is placed in ring 3 (Kconfig `DRV_USB_HID_PLACEMENT`, the kernel's
/// `usb-hid-ring3`) and the volume carries the image (Kconfig
/// `USERSPACE_HIDDRV`).
pub const HIDDRV_ROW: bool = cfg!(feature = "usb-hid-ring3") && azos_limits::USERSPACE_HIDDRV;
/// `HIDDRV.ELF`'s one grant: the region it shares with the kernel.
pub const HIDDRV_CAPS: &[CapSpec] = &[CapSpec {
    kind: CapKind::MemObj,
    perms: CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::MAP),
    target: MaybeStr::from_bytes(b"usb.hid"), transfer: false, actuator: false, ops: 0,
}];
/// The basic utilities' image (`userspace/lib/coreutils`): the file and text
/// tools, with the write trees and nothing else.
pub const TASK_COREUTIL_IMAGE: &[u8] = b"COREUTIL.ELF";

/// The images the shell may start outside `CONSOLE_LOCKDOWN` (before the
/// optional rows' launches), each with whether this build's volume carries
/// it: its `USERSPACE_*` option, which also declares its row. The shell
/// holds a grant to start exactly the carried ones ([`sh_launch_kept`]).
///
/// **Canary.** `sh-optin-launch-canary` says the volume carries the images
/// that are opt-in on every domain (the tracer's reader, the decision query
/// tool and the ported tools) whatever their options say.
pub const SH_LAUNCHES: &[(&[u8], bool)] = &[
    (TASK_TOOLBOX_IMAGE, azos_limits::USERSPACE_TOOLBOX),
    (TASK_COREUTIL_IMAGE, azos_limits::USERSPACE_COREUTIL),
    (TASK_POWER_IMAGE, azos_limits::USERSPACE_POWER),
    (TASK_FLIGHT_IMAGE, FLIGHT_ROW),
    (TASK_BEHAVIOR_IMAGE, BEHAVIOR_ROW),
    (TASK_CONFIG_IMAGE, azos_limits::USERSPACE_CONFIG),
    (TASK_OTA_IMAGE, azos_limits::USERSPACE_OTA),
    (TASK_TRACECTL_IMAGE, azos_limits::USERSPACE_TRACECTL || SH_OPTIN_CANARY),
    (TASK_WHY_IMAGE, azos_limits::USERSPACE_WHY || SH_OPTIN_CANARY),
    (TASK_RG_IMAGE, azos_limits::USERSPACE_RG || SH_OPTIN_CANARY),
    (TASK_FD_IMAGE, azos_limits::USERSPACE_FD || SH_OPTIN_CANARY),
    (TASK_KIBI_IMAGE, azos_limits::USERSPACE_KIBI || SH_OPTIN_CANARY),
    (TASK_CAT_IMAGE, azos_limits::USERSPACE_CAT),
    (TASK_TRUE_IMAGE, azos_limits::USERSPACE_TRUE),
    (TASK_FALSE_IMAGE, azos_limits::USERSPACE_FALSE),
    (TASK_PWD_IMAGE, azos_limits::USERSPACE_PWD),
    (TASK_BASENAME_IMAGE, azos_limits::USERSPACE_BASENAME),
    (TASK_DIRNAME_IMAGE, azos_limits::USERSPACE_DIRNAME),
    (TASK_UUTILS_IMAGE, azos_limits::USERSPACE_UUTILS),
    (TASK_INSTALL_IMAGE, azos_limits::USERSPACE_INSTALL),
];

/// Does the shell keep a grant to start `image`, given which images the
/// volume carries (`carried`, as [`SH_LAUNCHES`])? Only when `carried` lists
/// it as carried: no grant names an image the volume does not carry.
///
/// **Canary.** `sh-unshipped-launch-canary` keeps every grant.
pub const fn sh_launch_kept(image: &[u8], carried: &[(&[u8], bool)]) -> bool {
    if cfg!(feature = "sh-unshipped-launch-canary") {
        return true;
    }
    let mut i = 0;
    while i < carried.len() {
        if bytes_eq(image, carried[i].0) {
            return carried[i].1;
        }
        i += 1;
    }
    false
}

/// How many of [`SH_LAUNCHES`] this build's shell holds no grant for.
pub const SH_LAUNCHES_DROPPED: usize = SH_LAUNCHES.len() - SH_LAUNCHES_KEPT;
/// The terminal server's image: the console program of the native shell
/// session (it owns console input; the shell is its client).
pub const TASK_TERMD_IMAGE: &[u8] = b"TERMD.ELF";
/// Does the kernel have an input event ring for the terminal server to drain?
/// It does when a keyboard/mouse driver is configured: virtio-input, PS/2 or
/// the USB HID class driver, the three that publish into it
/// (`kernel/src/boot/term_regions.rs` makes the ring on this constant).
pub const TERM_INPUT_RING: bool = term_input_ring(azos_limits::DRV_VIRTIO_INPUT, azos_limits::DRV_PS2, azos_limits::USB_HID);

/// [`TERM_INPUT_RING`] for a driver set: any driver that publishes events
/// needs the ring.
pub const fn term_input_ring(virtio_input: bool, ps2: bool, usb_hid: bool) -> bool {
    virtio_input || ps2 || usb_hid
}
/// Does the kernel have a console screen region (the framebuffer console's
/// text, scrollback and overlay) for the terminal server to map?
pub const TERM_SCREEN_REGION: bool = azos_limits::FB_CONSOLE;

/// The login endpoint: `LOGIND.ELF` serves the `Login` object on it (`READ`),
/// `TERMD.ELF` calls it (`WRITE`). Like `endpoint.term`, ring 3 finds it by
/// scanning the endpoint capabilities its row holds (the rights are in the
/// handle).
pub(crate) const RESOURCE_ENDPOINT_LOGIN: &[u8] = b"endpoint.login";

/// The login service's image (`userspace/services/logind`).
pub const TASK_LOGIND_IMAGE: &[u8] = b"LOGIND.ELF";
/// Does the built-in topology carry the login service's row? Only for a build
/// with a console login (Kconfig `CONSOLE_LOGIN`) whose volume carries the image
/// (`USERSPACE_LOGIND`): without the image a `start = true` row would be launched
/// at every boot to fail. The row starts with it.
pub const LOGIND_ROW: bool = azos_limits::CONSOLE_LOGIN && azos_limits::USERSPACE_LOGIND;
/// Does the terminal server's prompt ask about a USB device that waits for an administrator?
pub const TERM_ASKS_USB: bool = LOGIND_ROW && azos_limits::USB_APPROVE && azos_limits::INSPECT;
/// Does the console wait for a login? The build has the login service and the
/// signed topology enrols at least one user (`logins`, the `[login.NAME]` rows), or the
/// build takes nobody but a first user (Kconfig `CONSOLE_FIRST_USER`): then it waits with
/// no login service too, and nobody is let in.
/// Then the shell is the login service's to start, not the component manager's.
pub fn console_gated(logins: usize) -> bool {
    console_gated_under(azos_limits::CONSOLE_FIRST_USER, LOGIND_ROW, logins)
}
/// [`console_gated`] with an explicit Kconfig `CONSOLE_FIRST_USER` and login service.
pub const fn console_gated_under(first_user: bool, service: bool, logins: usize) -> bool {
    first_user || (service && logins != 0)
}
/// Is `spec` the terminal server's call right on the login service ([`LOGIN_CALL`])
/// on a console that is not gated? Then the spawn does not mint it: a terminal
/// server with no such right never asks, so a login service that is down cannot
/// lock a console nobody can log in to (the shell was started by the component
/// manager). With it, an unreachable service keeps the console locked. The gate is
/// the topology's, read once: `logins` is the number of its `[login.NAME]` rows.
pub fn login_call_withheld(spec: &CapSpec<'_>, logins: usize) -> bool {
    spec.kind == CapKind::Endpoint
        && spec.target.as_bytes() == RESOURCE_ENDPOINT_LOGIN
        && !spec.perms.contains(CapPerms::READ)
        && !console_gated(logins)
}
/// Is `spec`, a grant of the row `row`, the shell tools' sound? On a locked console it is minted only for a
/// program started in the session of a person who logged in.
pub fn session_sound(row: &crate::types::TaskSpec<'_>, spec: &CapSpec<'_>) -> bool {
    row.name.as_bytes() == TASK_TOOLBOX_IMAGE
        && spec.kind == CapKind::Endpoint
        && [RESOURCE_ENDPOINT_AUDIO, RESOURCE_SOUND].contains(&spec.target.as_bytes())
}
/// The component manager's image (`userspace/services/compmgr`).
pub const TASK_COMPMGR_IMAGE: &[u8] = b"COMPMGR.ELF";
/// Does the built-in topology carry the component manager's row? Only when
/// the board volume carries its image (Kconfig `USERSPACE_COMPMGR`, on by
/// default on every preset): without the image nothing could start it, and a
/// `start = true` row would be launched on every boot to fail.
pub const COMPMGR_ROW: bool = azos_limits::USERSPACE_COMPMGR;
/// The drivers the kernel moves between hosts while the system runs: those
/// with a placement controller (`kernel/src/buzzer.rs`). A row's `stateless`
/// means something only for one of these; any other driver runs where its
/// `place` says, `stateless` or not (the INA219 integrates charge and has no
/// controller: `kernel/src/powermon.rs` reads only `place`).
pub const MOVABLE_DRIVERS: &[&[u8]] = &[TASK_BUZZDRV_IMAGE];

/// Does the kernel move the driver of row `r` between its hosts? Its row is
/// `stateless` and the driver is one of [`MOVABLE_DRIVERS`].
pub fn moves_at_run_time(r: &crate::types::TaskSpec<'_>) -> bool {
    r.place.elastic() && MOVABLE_DRIVERS.contains(&r.name.as_bytes())
}

/// Does a `start = true` row belong to the component manager? Every one but
/// the manager itself, the one image the kernel starts and supervises
/// (nothing in ring 3 could restart the manager), and but a driver placed in
/// the kernel that does not move. A driver that moves between hosts at run
/// time ([`moves_at_run_time`]) is the manager's whichever host it starts in:
/// its ring-3 host is always up (the standby of a kernel placement), and the
/// placement controller in the kernel moves only the kernel's calls between
/// the hosts, so no move ends or starts a task. A driver that does not move
/// and is placed in the kernel (`place = "kernel"`, the INA219, `stateless`
/// or not) has one host, the kernel's task: a ring-3 one started beside it
/// would drive the same device with nobody calling it.
pub fn manager_starts(r: &crate::types::TaskSpec<'_>) -> bool {
    r.start && r.name.as_bytes() != TASK_COMPMGR_IMAGE && !(r.place.host == Host::Kernel && !moves_at_run_time(r))
}

/// What the kernel saw of a row since boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RowFacts {
    /// The boot found an image to start and the means to run it.
    pub startable: bool,
    /// An instance was spawned at least once.
    pub started: bool,
    /// Seconds since an instance was last started, while one runs.
    pub up_s: Option<u64>,
    /// The row once ran to its end with success.
    pub done: bool,
}

/// [`RowFacts::up_s`] of a row whose instances last had one started at `since`: `None` when none runs, 0 for one claimed and not yet
/// running. `now` and `since` count `hz` a second.
pub fn up_seconds(since: Option<u64>, now: u64, hz: u64) -> Option<u64> {
    since.map(|t| if t == 0 { 0 } else { now.saturating_sub(t) / hz })
}

/// How a row a confirmed boot needs stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootRow {
    /// Running, or a one-shot program that ended with success.
    Up,
    /// No instance was ever spawned.
    NotStarted,
    /// The boot has no image for it, or nothing to run it on.
    Unstartable,
    /// Started, no instance is running, and it did not end as it should.
    Exited,
    /// Running, but started again too recently to tell it from a crash loop.
    Settling,
}

impl BootRow {
    const fn is_gap(self) -> bool {
        !matches!(self, BootRow::Up)
    }

    /// The console words for the row's state, after its name.
    pub const fn why(self) -> &'static str {
        match self {
            BootRow::Up => "is up",
            BootRow::NotStarted => "did not start",
            BootRow::Unstartable => "cannot be started",
            BootRow::Exited => "is not running",
            BootRow::Settling => "started too recently",
        }
    }
}

/// A required boot component that is not up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootGap<'a> {
    /// The row's image name.
    pub name: &'a str,
    /// What is wrong with it.
    pub row: BootRow,
}

/// May `row` end with success and leave nothing missing? Not the manager, not a row the supervisor always
/// starts again, and not a server: its callers would find nobody.
fn may_finish<'a>(topo: &Topology<'a>, row: &crate::types::TaskSpec<'a>) -> bool {
    row.name.as_bytes() != TASK_COMPMGR_IMAGE
        && row.restart != crate::types::RestartPolicy::Always
        && !topo.serves_endpoint(row)
}

fn boot_row<'a>(topo: &Topology<'a>, row: &crate::types::TaskSpec<'a>, f: RowFacts, steady_s: u64) -> BootRow {
    if !f.startable {
        BootRow::Unstartable
    } else if f.done && may_finish(topo, row) {
        BootRow::Up
    } else if let Some(up_s) = f.up_s {
        if up_s >= steady_s || cfg!(feature = "boot-steady-canary") { BootRow::Up } else { BootRow::Settling }
    } else if f.started {
        BootRow::Exited
    } else {
        BootRow::NotStarted
    }
}

/// The first component a confirmed boot needs that is not up: the component manager, where the build ships its
/// image (`shipped`), then every row that says `required = true`. One that runs counts once it has run `steady_s`
/// seconds since its last start. No other row is asked about, whatever it does.
pub fn missing_boot_start<'a>(
    topo: &Topology<'a>,
    shipped: impl Fn(&str) -> bool,
    steady_s: u64,
    facts: impl Fn(usize) -> RowFacts,
) -> Option<BootGap<'a>> {
    let manager = core::str::from_utf8(TASK_COMPMGR_IMAGE).unwrap_or_default();
    let rows = topo.tasks();
    let gap = |i: usize| {
        Some(BootGap { name: rows[i].name.as_str(), row: boot_row(topo, &rows[i], facts(i), steady_s) }).filter(|g| g.row.is_gap())
    };
    if shipped(manager) {
        let Some(i) = rows.iter().position(|r| r.start && r.name.as_bytes() == TASK_COMPMGR_IMAGE) else {
            return Some(BootGap { name: manager, row: BootRow::NotStarted });
        };
        if let Some(g) = gap(i) {
            return Some(g);
        }
    }
    let required = |r: &crate::types::TaskSpec<'_>| {
        r.required || (cfg!(feature = "boot-required-any-row-canary") && manager_starts(r) && !r.lazy)
    };
    (0..rows.len()).filter(|&i| required(&rows[i])).find_map(gap)
}

/// The two endpoint columns of a row's line in the manager's view
/// (`inspect.components`, `kernel/src/boot/inspect_views.rs`): the endpoints the row
/// *serves*, then the ones it *needs*, each a comma list or `-`, in the form
/// `userspace/services/compmgr/src/tree.rs` matches them in: **every item is
/// the full endpoint name** (`endpoint.term`), so a need is a dependency on
/// whoever serves exactly that string.
///
/// *Served* are the task-hosted endpoints the row holds `READ` on. *Needed*
/// are the task-hosted endpoints it holds the calling half of (`WRITE`
/// without `READ`, not lent on: `transfer` marks the name server's lending
/// right, which is not a call) and, for a row that imports names, the
/// endpoints those names stand for: the import `term` is `endpoint.term`, and
/// every importing row holds the call right on `endpoint.names`
/// (`azos_ipc::cap_seed::seed_names_import`), so the name server is a need
/// too. A name is never authority, but it is a dependency: the shell cannot
/// ask for a terminal before the terminal server serves it.
pub fn manager_view_endpoints(
    topo: &Topology<'_>,
    row: &crate::types::TaskSpec<'_>,
    w: &mut impl core::fmt::Write,
) -> core::fmt::Result {
    use crate::types::endpoint_target;
    let task_hosted = |c: &&CapSpec<'_>| endpoint_target(c).is_some();
    let mut any = false;
    for c in topo
        .caps_of(row)
        .iter()
        .filter(task_hosted)
        .filter(|c| c.kind == CapKind::Endpoint && c.perms.contains(CapPerms::READ))
    {
        write!(w, "{}{}", if any { "," } else { "" }, c.target.as_str())?;
        any = true;
    }
    write!(w, "{} ", if any { "" } else { "-" })?;
    any = false;
    let calls = topo.caps_of(row).iter().filter(task_hosted).filter(|c| {
        c.kind == CapKind::Endpoint
            && c.perms.contains(CapPerms::WRITE)
            && !c.perms.contains(CapPerms::READ)
            && !c.transfer
    });
    for c in calls {
        write!(w, "{}{}", if any { "," } else { "" }, c.target.as_str())?;
        any = true;
    }
    let imports = topo.imports_of(row);
    if !imports.is_empty() {
        write!(w, "{}endpoint.names", if any { "," } else { "" })?;
        any = true;
    }
    for name in imports {
        write!(w, "{}endpoint.{}", if any { "," } else { "" }, name.as_str())?;
        any = true;
    }
    write!(w, "{}", if any { "" } else { "-" })
}
/// The manager's row grants: its view, `/tmp` without Kconfig `SHARED_TMP`,
/// and `EXEC` on every row it starts. `TooManyComponents` past its table.
pub fn manager_caps<'a>(topo: &Topology<'a>) -> Result<([CapSpec<'a>; MANAGER_CAPS_MAX + 1], usize), AdmissionError> {
    let mut caps = [CapSpec::empty(); MANAGER_CAPS_MAX + 1];
    caps[0] = INSPECT_COMPONENTS_CAP;
    let mut n = 1;
    if PRIVATE_SCRATCH {
        caps[n] = TMP_MANAGED;
        n += 1;
    }
    for (i, r) in topo.tasks().iter().filter(|r| manager_starts(r)).enumerate() {
        if i == MANAGER_CAPS_MAX - 1 {
            return Err(AdmissionError::TooManyComponents);
        }
        caps[n] = CapSpec { kind: CapKind::Node, perms: CapPerms::EXEC, target: r.name, transfer: false, actuator: false, ops: 0 };
        n += 1;
    }
    Ok((caps, n))
}

/// Capability slots of the manager's row: the root directory and one launch
/// grant per component. `userspace/services/compmgr` keeps at most
/// `tree::MAX_COMPONENTS` components (`tests/host/topology-tests` fails when
/// the two differ).
pub const MANAGER_CAPS_MAX: usize = 1 + azos_limits::COMPMGR_MAX_COMPONENTS;
const _: () = assert!(MANAGER_CAPS_MAX <= azos_limits::MAX_CAPS_PER_TASK, "COMPMGR_MAX_COMPONENTS exceeds MAX_CAPS_PER_TASK");
/// Pages the kernel may give one introspection view region, at most (the
/// components view is the manager's plan; it grows with the keys a row carries).
pub const INSPECT_VIEW_PAGES_MAX: usize = 16;

/// The Zenoh gateway's image (`userspace/services/zenohd`).
pub const TASK_ZENOHD_IMAGE: &[u8] = b"ZENOHD.ELF";
/// Does the built-in topology carry the gateway's row (Kconfig `ZENOH_GW`)?
/// It starts at boot with the row.
pub const ZENOH_GW_ROW: bool = azos_limits::ZENOH_GW;

/// The PTP daemon's image (`userspace/services/ptpd`).
pub const TASK_PTPD_IMAGE: &[u8] = b"PTPD.ELF";
/// Does the built-in topology carry the daemon's row (Kconfig `PTPD`)? It
/// starts at boot with the row.
pub const PTPD_ROW: bool = azos_limits::PTPD;

/// The NTP daemon's image (`userspace/services/ntpd`).
pub const TASK_NTPD_IMAGE: &[u8] = b"NTPD.ELF";
/// Does the built-in topology carry the NTP daemon's row (Kconfig `NTPD`)? It starts at boot with the row.
pub const NTPD_ROW: bool = azos_limits::NTPD;

/// The audio server's image (`userspace/services/audiod`).
pub const TASK_AUDIOD_IMAGE: &[u8] = b"AUDIOD.ELF";
/// Does the built-in topology carry the audio server's row (Kconfig `AUDIOD`)?
/// It starts at boot with the row.
pub const AUDIOD_ROW: bool = azos_limits::AUDIOD;

/// The MCP bridge's image (`userspace/services/mcpd`).
pub const TASK_MCPD_IMAGE: &[u8] = b"MCPD.ELF";
/// Does the built-in topology carry the bridge's row (Kconfig `MCP_BRIDGE`)?
/// It starts at boot with the row.
pub const MCP_BRIDGE_ROW: bool = azos_limits::MCP_BRIDGE;

/// The SSH server's image (`userspace/services/sshd`).
pub const TASK_SSHD_IMAGE: &[u8] = b"SSHD.ELF";
/// Does the built-in topology carry the SSH server's row (Kconfig `SSHD`: on
/// in the server preset)? It starts at boot with the row.
pub const SSHD_ROW: bool = azos_limits::SSHD;
/// Does the SSH server take an administrator's answer about a USB device that waits (Kconfig `SSHD_USB_APPROVE`)?
pub const SSH_ASKS_USB: bool = SSHD_ROW && azos_limits::SSHD_USB_APPROVE;

/// What the SSH server starts for an administrator alone (Kconfig `SSHD_ADMIN_TOOLS`), each with whether the volume carries it:
/// power, the system's update, packages. Nothing here makes a user or gives a permission: that is for the console.
pub const SSH_ADMIN_IMAGES: &[(&[u8], bool)] = &[
    (TASK_POWER_IMAGE, azos_limits::USERSPACE_POWER),
    (TASK_OTA_IMAGE, azos_limits::USERSPACE_OTA),
    (TASK_PKG_IMAGE, PKGD_ROW),
];

/// The row of `SSHD.ELF`, with or without the right to start `COREUTIL.ELF` and [`SSH_ADMIN_IMAGES`].
pub const fn sshd_caps(coreutil_exec: bool, admin_tools: bool) -> &'static [CapSpec<'static>] {
    let all = if coreutil_exec || cfg!(feature = "sshd-coreutil-canary") { SSHD_CAPS_COREUTIL } else { SSHD_CAPS };
    if admin_tools { all } else { all.split_at(all.len() - SSH_ADMIN_COUNT).0 }
}

/// A development build trusts the TEST key as a package signer (`crate::test_signer`): with no warrant, the frames of a
/// built-in program row, no real time.
#[cfg(feature = "builtin-images")]
fn push_test_signer(topo: &mut Topology<'static>) {
    let Some(id) = crate::test_signer::key_id_of_test().filter(|_| crate::test_signer::TRUSTED) else { return };
    let pages = crate::memory::program_ceiling(azos_limits::RAM_SIZE as u64 * 256, azos_limits::PROGRAM_MEM_PAGES_MAX as u64);
    topo.push_signer(MaybeStr::from_bytes(crate::test_signer::NAME), id, false, u32::try_from(pages).unwrap_or(u32::MAX), &[])
        .expect("default_minimal_topology: [signer.test] push failed");
}

/// The row just pushed runs in safe mode when the set is `SAFE_MODE_SET_SIGNED_MINIMAL`.
fn mark_safe_row(topo: &mut Topology<'_>) {
    if azos_limits::SAFE_MODE_SET_SIGNED_MINIMAL {
        topo.set_last_task_safe().expect("default_minimal_topology: a safe row outside SAFE_MODE_ROWS");
    }
}

/// The name server's image (`userspace/services/namesd`): the Names object.
pub const TASK_NAMESD_IMAGE: &[u8] = b"NAMESD.ELF";

/// The decision server's image (`userspace/services/decisd`).
pub const TASK_DECISD_IMAGE: &[u8] = b"DECISD.ELF";
/// The reclaim rows' memory pressure driver (`userspace/tests/mempress`).
pub const TASK_MEMPRESS_IMAGE: &[u8] = b"MEMPRESS.ELF";
/// Runs `MEMPRESS.ELF` maps (1.5 x the free frames in runs of a 64th of them).
const MEMPRESS_RUNS: u32 = 96;
/// Kernel memory (KiB) `MEMPRESS.ELF` needs on a machine of `ram_mib` MiB with a
/// frame budget of `base_pages`: what a row without a declaration gets, plus a
/// slot word and a page-table word (8 B each, counted for 4 KiB pages, so a larger
/// granule has room to spare) for every page of the 1.5 x the free frames it maps
/// past its budget, plus a part-used slot chunk (4 KiB) held by each run, plus a slot chunk and a page table (4 KiB each)
/// for every 2 MiB of RAM it scatters.
pub const fn mempress_kmem_kib(ram_mib: u32, base_pages: u32) -> u32 {
    const PAGES_PER_MIB: u32 = 256;
    azos_limits::KMEM_DEFAULT_KIB as u32
        + base_pages / azos_limits::KMEM_DEFAULT_PAGES_DIV as u32
        + ram_mib * PAGES_PER_MIB * 3 / 2 * 16 / 1024
        + MEMPRESS_RUNS * 4
        + ram_mib / 2 * 8
}
/// The stress program's image (`userspace/tests/stress`).
pub const TASK_STRESS_IMAGE: &[u8] = b"STRESS.ELF";
/// Whether the built-in topology starts the stress program.
pub const STRESS_ROW: bool = azos_limits::USERSPACE_STRESS && azos_limits::STRESS_RUN;
/// Its processes at once: the run, three parents of a phase with three children each, and three whose teardown is not over.
const STRESS_INSTANCES: u16 = 16;
/// The accelerator example (`userspace/tests/accel`).
pub const TASK_ACCEL_IMAGE: &[u8] = b"ACCEL.ELF";

/// `DECISD.ELF`'s row: with the admin region (`admin`), and with the
/// security ring for the seal mark (`seal`), which marks only the records the
/// admin region gives.
pub const fn decisd_caps(admin: bool, seal: bool) -> &'static [CapSpec<'static>] {
    match (admin, seal) {
        (true, true) => &[DECISIONS_SERVE, TASK_VIEW_CAP, INSPECT_PUBLIC_CAP, INSPECT_ADMIN_CAP, DECISD_KLOG_SEC],
        (true, false) => &[DECISIONS_SERVE, TASK_VIEW_CAP, INSPECT_PUBLIC_CAP, INSPECT_ADMIN_CAP],
        (false, _) => &[DECISIONS_SERVE],
    }
}

/// Does the built-in topology carry the ACPI service's row?
pub const ACPID_ROW: bool = azos_limits::X86_ACPI_SERVICE && azos_limits::USERSPACE_ACPID;
/// The ACPI service's image (`userspace/services/acpid`).
pub const TASK_ACPID_IMAGE: &[u8] = b"ACPID.ELF";
/// `ACPID.ELF`'s authority: the endpoint it serves `Acpi` on, the tables, the
/// firmware's memory, and the event registers with the line that says one fired.
/// The kernel names the last three on the bus (`acpi:nvs`, `acpi:gpe0`) and
/// refuses them where the firmware has none.
pub const ACPID_CAPS: &[CapSpec] = &[
    CapSpec { kind: CapKind::Endpoint, perms: CapPerms::READ, target: MaybeStr::from_bytes(b"endpoint.acpi"), transfer: false, actuator: false, ops: 0 },
    CapSpec { kind: CapKind::MemObj, perms: CapPerms::READ.union(CapPerms::MAP), target: MaybeStr::from_bytes(b"acpi.tables"), transfer: false, actuator: false, ops: 0 },
    CapSpec { kind: CapKind::Device, perms: CapPerms::RW, target: MaybeStr::from_bytes(b"mmio.acpi:nvs"), transfer: false, actuator: false, ops: 0 },
    CapSpec { kind: CapKind::Device, perms: CapPerms::RW, target: MaybeStr::from_bytes(b"ioport.acpi:gpe0"), transfer: false, actuator: false, ops: 0 },
    CapSpec { kind: CapKind::Device, perms: CapPerms::READ, target: MaybeStr::from_bytes(b"irq.acpi:gpe0"), transfer: false, actuator: false, ops: 0 },
    CapSpec { kind: CapKind::MemObj, perms: CapPerms::RW.union(CapPerms::MAP), target: MaybeStr::from_bytes(b"acpi.answers"), transfer: false, actuator: false, ops: 0 },
    // The ISA bridge, where Intel and where AMD put it.
    CapSpec { kind: CapKind::Device, perms: CapPerms::READ, target: MaybeStr::from_bytes(b"mmio.acpi:pci1f0"), transfer: false, actuator: false, ops: 0 },
    CapSpec { kind: CapKind::Device, perms: CapPerms::READ, target: MaybeStr::from_bytes(b"mmio.acpi:pci143"), transfer: false, actuator: false, ops: 0 },
    // The key of its heap (`azos_ualloc`): the tables it interprets are the firmware's.
    ENTROPY_READ,
];

/// Does the built-in topology carry the input server's row? It does when the
/// drivers write its stream (Kconfig `INPUTD`) into a region that exists
/// ([`TERM_INPUT_RING`]).
pub const INPUTD_ROW: bool = azos_limits::INPUTD && TERM_INPUT_RING;
/// The input server's image (`userspace/services/inputd`).
pub const TASK_INPUTD_IMAGE: &[u8] = b"INPUTD.ELF";

/// Does the built-in topology carry the compositor's row? It does when the
/// build has one (Kconfig `COMPOSITOR`, which needs a framebuffer and the input
/// server) and the input server's row exists for its trusted call right to be
/// served.
pub const COMPOSITOR_ROW: bool = azos_limits::COMPOSITOR && INPUTD_ROW;
/// The compositor's image (`userspace/services/compositor`).
pub const TASK_COMPOSITOR_IMAGE: &[u8] = b"COMPSRV.ELF";
/// The caller half for a safety display (a product topology's row, on the
/// compositor's endpoint beside [`COMPOSITOR_CALL`]'s plain one): `EXEC` beside
/// the call right, which the seeder (`azos_ipc::cap_seed`) stamps with
/// [`azos_devif::compositor::SAFETY_BADGE`]. The compositor keeps the windows
/// attached through it above every plain client's and keeps slots for them.
pub const COMPOSITOR_SAFETY_CALL: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE.union(CapPerms::EXEC),
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_COMPOSITOR), transfer: false, actuator: false, ops: 0,
};
/// The kernel log's sink (`userspace/services/logd`).
pub const TASK_LOGD_IMAGE: &[u8] = b"LOGD.ELF";

/// The reference auditor (`userspace/services/audref`).
pub const TASK_AUDREF_IMAGE: &[u8] = b"AUDREF.ELF";
/// Does the built-in topology carry its row? Exactly with its image (Kconfig
/// `USERSPACE_AUDREF`).
pub const AUDREF_ROW: bool = azos_limits::USERSPACE_AUDREF;
pub use records::LOGD_TREE;
/// The tree its files are written in: the one it may change.
pub const AUDREF_TREE: &[u8] = b"/fat/AUDIT";
/// `AUDREF.ELF`'s authority, what a certified vendor's auditor row asks for
/// too: the sealed log's ring alone, read-only, and its tree, its own
/// directory.
pub const AUDREF_CAPS: &[CapSpec] = &[
    CapSpec {
        kind: CapKind::MemObj,
        perms: CapPerms::READ.union(CapPerms::MAP),
        target: MaybeStr::from_bytes(b"klog.sec"), transfer: false, actuator: false, ops: 0,
    },
    CapSpec::folder(AUDREF_TREE, KEEP),
];

/// The decision query tool's image (`userspace/services/why`).
pub const TASK_WHY_IMAGE: &[u8] = b"WHY.ELF";
/// The ported search tool's image (`third_party/ports/ripgrep`).
pub const TASK_RG_IMAGE: &[u8] = b"RG.ELF";
/// The ported finder's image (`third_party/ports/fd-find`).
pub const TASK_FD_IMAGE: &[u8] = b"FD.ELF";
/// What the ported tools hold: the read-only root directory they read beneath,
/// and the `entropy` interface that keys and randomizes the allocator `std` brings.
pub const PORT_TOOL_CAPS: &[CapSpec] = &[ROOT_RO, WHY_ENTROPY];

/// The images of the commands built from uutils (`third_party/ports/uutils`).
pub const TASK_CAT_IMAGE: &[u8] = b"CAT.ELF";
/// uutils `true`, a program of its own (`UUTILS_EACH`).
pub const TASK_TRUE_IMAGE: &[u8] = b"TRUE.ELF";
/// uutils `false`, a program of its own (`UUTILS_EACH`).
pub const TASK_FALSE_IMAGE: &[u8] = b"FALSE.ELF";
/// uutils `pwd`, a program of its own (`UUTILS_EACH`).
pub const TASK_PWD_IMAGE: &[u8] = b"PWD.ELF";
/// uutils `basename`, a program of its own (`UUTILS_EACH`).
pub const TASK_BASENAME_IMAGE: &[u8] = b"BASENAME.ELF";
/// uutils `dirname`, a program of its own (`UUTILS_EACH`).
pub const TASK_DIRNAME_IMAGE: &[u8] = b"DIRNAME.ELF";
/// Every uutils command in one program (`UUTILS_ONE`).
pub const TASK_UUTILS_IMAGE: &[u8] = b"UUTILS.ELF";

/// The system's installer (`userspace/services/install`).
pub const TASK_INSTALL_IMAGE: &[u8] = b"INSTALL.ELF";
/// The ported editor's image (`third_party/ports/kibi`).
pub const TASK_KIBI_IMAGE: &[u8] = b"KIBI.ELF";
/// What the editor holds: `/fat` to open, make and rewrite files in, and its scratch (only the scratch
/// under `CONSOLE_LOCKDOWN`, as `COREUTIL.ELF`), the root directory they are
/// opened beneath (it edits the file the user names), and the `entropy`
/// interface `std`'s allocator is keyed from.
pub const KIBI_CAPS: &[CapSpec] =
    if azos_limits::CONSOLE_LOCKDOWN { &[KIBI_SCRATCH, ROOT_RO, WHY_ENTROPY] } else { &[FAT_KEPT, KIBI_SCRATCH, ROOT_RO, WHY_ENTROPY] };
/// What the editor may be handed at spawn: the terminal its shell lends the job
/// (`endpoint.term`, badged with the job), never a grant of its own.
pub const KIBI_RECEIVES: &[MaybeStr<'static>] = &[MaybeStr::from_bytes(b"term")];

/// Does the built-in topology carry the package installer's two rows (and the
/// shell its right to start the tool)? Every class but a small board
/// (`HWCLASS_EMBEDDED`), like the Linux personality's, where the A/B slots
/// (`BOOT_SLOTS`) are built: what the installer stages is applied or switched
/// only through them.
pub const PKGD_ROW: bool = !azos_limits::HWCLASS_EMBEDDED && azos_limits::BOOT_SLOTS;

/// The package installer's image (`userspace/services/pkgd`).
pub const TASK_PKGD_IMAGE: &[u8] = b"PKGD.ELF";
/// The package tool's image (`userspace/services/azpkg`).
pub const TASK_PKG_IMAGE: &[u8] = b"AZPKG.ELF";

/// The RPC server's image (`userspace/services/rpcsrv`): transparent RPC.
pub const TASK_RPCSRV_IMAGE: &[u8] = crate::types::RPC_IMAGE;

/// The relay's image (`userspace/services/rpcquic`): the QUIC leg of the RPC link.
pub const TASK_RPCQUIC_IMAGE: &[u8] = b"RPCQUIC.ELF";
/// Does the built-in topology carry the relay's row? With Kconfig `RPC_QUIC` (which
/// needs a peer, `azos_limits` refuses the build otherwise); the image is built and
/// shipped either way.
pub const RPCQUIC_ROW: bool = azos_limits::RPC_QUIC;
/// The full task view (owner round 48): `Cap<Task>` `READ` on
/// `"tasks"`, the warrant the admin introspection region is granted against
/// (its task list, the wake log, the decisions): without it a row that asks
/// for `inspect.admin` is refused it. `SH.ELF`, `DECISD.ELF` and
/// `TOOLBOX.ELF` (`ps`) hold it, and neither under `CONSOLE_LOCKDOWN`, which
/// withholds every grant beyond the shell's own work from the console path
/// (the recovery console's seed is empty there too).
pub const TASK_VIEW_CAP: CapSpec = CapSpec {
    kind: CapKind::Domain,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(b"tasks"), transfer: false, actuator: false, ops: 0,
};
