// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host-side parser tests for `azos_topology`, plus the P1
//! topology→cap_store cap-seed bridge suite (the migration to boot-seeded typed capabilities).
//!
//! The kernel-side crate is `no_std` and bound to RISC-V; running its
//! parser tests on the host requires this excluded crate (matching the
//! `ota-tests` pattern). Build / run:
//!
//! ```bash
//! cd tests/host/topology-tests
//! cargo test
//! ```
//!
//! # The cap-seed bridge modules
//!
//! `azos_topology` itself has no RV64-only dependencies (see its
//! `Cargo.toml`: `azos_abi` + `azos_crypto` + `azos_limits`,
//! all host-friendly), so it is a plain crate dependency above. The bridge
//! it feeds (`crates/core/ipc/src/cap_seed.rs`) lives in `azos_ipc`, which
//! IS RV64-only as a whole crate — so, same trick as `tests/host/cap-tests`,
//! the handful of `ipc` source files the bridge actually needs are pulled
//! in directly via `#[path]` instead, with host stand-ins swapped in via
//! Cargo dependency renames for the two RV64-only things they call into
//! (`azos_sync`, `azos_sched`) plus a third for this suite
//! specifically (`azos_drv_*`: the hardware bus and the partition table). See `shims/*/src/lib.rs` for what each
//! stand-in actually provides.

#[cfg(test)]
#[macro_use]
#[path = "../../host_tool.rs"]
mod host_tool;

#[cfg(test)]
#[macro_use]
#[path = "../../host_skip.rs"]
mod host_skip;

// The driver class crates the compiled sources name, all served by the
// one host stand-in `topology_seed_test_drivers`.
extern crate topology_seed_test_drivers as azos_drv_base;
extern crate topology_seed_test_drivers as azos_drv_bus;
extern crate topology_seed_test_drivers as azos_drv_block;
extern crate topology_seed_test_drivers as azos_drv_irqchip;
// `row_seed.rs` names the crates whose files are mounted here.
extern crate self as azos_caps;
extern crate self as azos_ipc;

/// Does the `autorun` row of the built-in topology hold the drivetrain: the
/// build declares one (`azos_topology::builder::DRIVETRAIN`) and the gate's
/// `flight-tool-drivetrain` row has not moved it to `FLIGHT.ELF`.
#[cfg(test)]
const AUTORUN_DRIVETRAIN: bool =
    azos_topology::builder::DRIVETRAIN && !cfg!(feature = "flight-tool-drivetrain");

/// The drivetrain's commander also calls `authority`, reads `behavior` and,
/// with the inference service, calls `endpoint.infer`.
#[cfg(test)]
const AUTORUN_COMMANDER: &[&str] = match (AUTORUN_DRIVETRAIN, azos_limits::USERSPACE_MLSRV) {
    (true, true) => &["authority", "behavior", "endpoint.infer"],
    (true, false) => &["authority", "behavior"],
    (false, _) => &[],
};

// Two peer endpoints, the native tests' meeting point, and launch grants for TOOLBOX, ABICHILD, UHELLO, EPSRV, VSSRV,
// NTEST, NTFILES, SDKDIR and IPCTEST.
#[cfg(test)]
const AUTORUN_IPC_GRANTS: usize = if cfg!(feature = "ipc-endpoint-canary") {
    3 + azos_limits::USERSPACE_TOOLBOX as usize + azos_limits::USERSPACE_ABICHILD as usize
        + azos_limits::USERSPACE_UHELLO as usize + azos_limits::USERSPACE_EPSRV as usize + azos_topology::builder::VSSRV_ROW as usize
        + azos_limits::USERSPACE_NTEST as usize + azos_limits::USERSPACE_NTFILES as usize
        + (azos_limits::USERSPACE_SDKTEST && azos_limits::FS_SUBDIR_CAPS) as usize
        + (azos_limits::USERSPACE_IPCTEST && !cfg!(feature = "vsbench-row")) as usize
} else { 0 };

/// The rows the built-in topology declares, in its order, each present when
/// the fact the builder reads for it holds (a Kconfig image or option, or a
/// test feature). The standalone hello console follows the canary images.
#[cfg(test)]
fn default_rows() -> Vec<&'static [u8]> {
    use azos_limits as k;
    use azos_topology::builder as b;
    let ipc = cfg!(feature = "ipc-endpoint-canary");
    let rows: &[(&'static [u8], bool)] = &[
        (b"supervisor", true),
        (b"companion_link", b::COMPANION_LINK_ROW),
        (b"autorun", true),
        (b"EPSRV.ELF", ipc && k::USERSPACE_EPSRV),
        (b"VSSRV.ELF", ipc && b::VSSRV_ROW),
        (b"GPIODRV.ELF", k::USERSPACE_GPIODRV),
        (b"REFLEX.ELF", b::REFLEX_ROW),
        (b"COMPCLI.ELF", b::COMPCLI_ROW),
        (b"MLSRV.ELF", k::USERSPACE_MLSRV),
        (b::TASK_BUZZDRV_IMAGE, b::BUZZDRV_ROW),
        (b::TASK_INADRV_IMAGE, b::INADRV_ROW),
        (b::TASK_RNGDRV_IMAGE, b::RNGDRV_ROW),
        (b::TASK_RTCDRV_IMAGE, b::RTCDRV_ROW),
        (b"UHELLO.ELF", ipc && k::USERSPACE_UHELLO),
        (b::TASK_SH_IMAGE, k::USERSPACE_SH),
        (b::TASK_TOOLBOX_IMAGE, k::USERSPACE_TOOLBOX),
        (b::TASK_COREUTIL_IMAGE, k::USERSPACE_COREUTIL),
        (b::TASK_POWER_IMAGE, k::USERSPACE_POWER),
        (b::TASK_FLIGHT_IMAGE, b::FLIGHT_ROW),
        (b::TASK_BEHAVIOR_IMAGE, b::BEHAVIOR_ROW),
        (b::TASK_CONFIG_IMAGE, k::USERSPACE_CONFIG),
        (b::TASK_OTA_IMAGE, k::USERSPACE_OTA),
        (b::TASK_TRACECTL_IMAGE, k::USERSPACE_TRACECTL),
        (b::TASK_TERMD_IMAGE, k::USERSPACE_TERMD),
        (b::TASK_NAMESD_IMAGE, k::USERSPACE_NAMESD),
        (b::TASK_DECISD_IMAGE, k::USERSPACE_DECISD),
        (b::TASK_MEMPRESS_IMAGE, k::USERSPACE_MEMPRESS && k::MM_RECLAIM_COMPRESS),
        (b::TASK_STRESS_IMAGE, b::STRESS_ROW),
        (b::TASK_ACCEL_IMAGE, k::USERSPACE_ACCEL),
        (b::TASK_WHY_IMAGE, k::USERSPACE_WHY),
        (b::TASK_RG_IMAGE, k::USERSPACE_RG),
        (b::TASK_FD_IMAGE, k::USERSPACE_FD),
        (b::TASK_KIBI_IMAGE, k::USERSPACE_KIBI),
        (b::TASK_CAT_IMAGE, k::USERSPACE_CAT),
        (b::TASK_TRUE_IMAGE, k::USERSPACE_TRUE),
        (b::TASK_FALSE_IMAGE, k::USERSPACE_FALSE),
        (b::TASK_PWD_IMAGE, k::USERSPACE_PWD),
        (b::TASK_BASENAME_IMAGE, k::USERSPACE_BASENAME),
        (b::TASK_DIRNAME_IMAGE, k::USERSPACE_DIRNAME),
        (b::TASK_UUTILS_IMAGE, k::USERSPACE_UUTILS),
        (b::TASK_INSTALL_IMAGE, k::USERSPACE_INSTALL),
        (b::TASK_PKGD_IMAGE, b::PKGD_ROW),
        (b::TASK_PKG_IMAGE, b::PKGD_ROW),
        (b::TASK_RPCSRV_IMAGE, k::USERSPACE_RPCSRV),
        (b::TASK_VMMD_IMAGE, b::VMMD_ROW),
        (b"LXHELLO.ELF", b::LXHELLO_ROW),
        (b"LXTHR.ELF", b::LXTHR_ROW),
        (b"ABICHILD.ELF", ipc && k::USERSPACE_ABICHILD),
        (b"IPCTEST.ELF", ipc && k::USERSPACE_IPCTEST),
        (b"NTEST.ELF", ipc && k::USERSPACE_NTEST),
        (b"SDKDIR.ELF", ipc && k::USERSPACE_SDKTEST && k::FS_SUBDIR_CAPS),
        (b"NTFILES.ELF", ipc && k::USERSPACE_NTFILES),
        (b"HELLO.ELF", b::console_image() == Some(b"HELLO.ELF")),
        (b::TASK_ZENOHD_IMAGE, b::ZENOH_GW_ROW),
        (b::TASK_PTPD_IMAGE, b::PTPD_ROW),
        (b::TASK_NTPD_IMAGE, b::NTPD_ROW),
        (b::TASK_AUDIOD_IMAGE, b::AUDIOD_ROW),
        (b::TASK_RPCQUIC_IMAGE, b::RPCQUIC_ROW),
        (b::TASK_MCPD_IMAGE, b::MCP_BRIDGE_ROW),
        (b::TASK_SSHD_IMAGE, b::SSHD_ROW),
        (b::TASK_LOGIND_IMAGE, b::LOGIND_ROW),
        (b::TASK_LOGD_IMAGE, k::USERSPACE_LOGD),
        (b::TASK_ACPID_IMAGE, b::ACPID_ROW),
        (b::TASK_INPUTD_IMAGE, b::INPUTD_ROW),
        (b::TASK_COMPOSITOR_IMAGE, b::COMPOSITOR_ROW),
        (b::TASK_EXT4D_IMAGE, b::EXT4D_ROW),
        (b::TASK_HIDDRV_IMAGE, b::HIDDRV_ROW),
        (b::TASK_AUDREF_IMAGE, b::AUDREF_ROW),
        (b::TASK_COMPMGR_IMAGE, b::COMPMGR_ROW),
        (b"NEVERALLOW.ELF", cfg!(feature = "neverallow-row-canary")),
        (b"VSBENCH.ELF", cfg!(feature = "vsbench-row")),
    ];
    rows.iter().filter(|r| r.1).map(|r| r.0).collect()
}

/// How many rows the built-in topology declares ([`default_rows`]).
#[cfg(test)]
fn default_tasks_len() -> usize {
    default_rows().len()
}

/// The row of `image` in `topo` when `ships` (the fact that puts it there)
/// holds; otherwise the row must be absent and the caller's checks do not
/// apply to this configuration.
#[cfg(test)]
pub(crate) fn optional_row<'t, 'a>(
    topo: &'t azos_topology::Topology<'a>,
    image: &[u8],
    ships: bool,
) -> Option<&'t azos_topology::TaskSpec<'a>> {
    let row = topo.tasks().iter().find(|t| t.name.as_bytes() == image);
    let name = String::from_utf8_lossy(image);
    assert_eq!(row.is_some(), ships, "{name}: the row is there exactly when this configuration ships it");
    if !ships {
        eprintln!("skip: {name} is not in this configuration");
    }
    row
}

/// The row of `image` in `topo`, for a test that said with `host_needs!` the option that ships it.
#[cfg(test)]
pub(crate) fn shipped_row<'t, 'a>(topo: &'t azos_topology::Topology<'a>, image: &[u8]) -> &'t azos_topology::TaskSpec<'a> {
    let row = topo.tasks().iter().find(|t| t.name.as_bytes() == image);
    row.unwrap_or_else(|| panic!("{}: no row", String::from_utf8_lossy(image)))
}

/// `got` of the decision ring is `want` where the configuration has the ring
/// (Kconfig `DECISION_RECORDS_DEV`). Without it no record is asked for: this
/// suite builds the ring anyway, at that configuration's size, and the other
/// tests' records evict these.
#[track_caller]
#[cfg(test)]
pub(crate) fn assert_recorded<T: PartialEq + core::fmt::Debug>(got: T, want: T, what: &str) {
    if azos_limits::DECISION_RECORDS_DEV {
        assert_eq!(got, want, "{what}");
    }
}

/// The canary autorun row's MMIO and IRQ grants on the emitter's target, in
/// row order: the host-shaped topology names the `sifive,test1` finisher;
/// riscv64 and aarch64 add the board RTC, its line and a line the machine
/// lacks; x86_64 has only the line it lacks (its RTC is port I/O).
#[cfg(test)]
pub(crate) fn canary_device_grants() -> Vec<(&'static str, azos_abi::cap::CapPerms)> {
    use azos_abi::cap::CapPerms;
    let (r, rw) = (CapPerms::READ, CapPerms::RW);
    if !cfg!(feature = "cap-refusal-canary") {
        vec![]
    } else if cfg!(feature = "emit-target-riscv64") {
        vec![("mmio.dt:sifive,test1", r), ("mmio.dt:google,goldfish-rtc", rw), ("irq.11", r), ("irq.100", r)]
    } else if cfg!(feature = "emit-target-aarch64") {
        vec![("mmio.dt:qemu,fw-cfg-mmio", r), ("mmio.dt:arm,pl031", rw), ("irq.34", r), ("irq.1000", r)]
    } else if cfg!(feature = "emit-target-x86_64") {
        vec![("irq.1000", r)]
    } else {
        vec![("mmio.dt:sifive,test1", r)]
    }
}

// The component manager's tree and failure-contract table
// (`userspace/services/compmgr`), pulled in to check the table against the
// endpoints this topology serves.
#[path = "../../../../userspace/services/compmgr/src/tree.rs"]
pub mod tree;

#[path = "../../../../userspace/services/compmgr/src/contracts.rs"]
pub mod contracts;

#[path = "../../../../crates/core/caps/src/cap.rs"]
pub mod cap;

#[path = "../../../../crates/core/caps/src/cap_store.rs"]
pub mod cap_store;



// A channel bound to an event port stores this link (PORTWAIT).
#[path = "../../../../crates/core/ipc/src/port_link.rs"]
pub mod port_link;

/// Host stand-ins for the `crates/core/ipc/src/port.rs` entries the pulled-in
/// modules call. No test here binds a source to a port, so no link is ever
/// stored and none is reached; they answer "the port is gone".
mod port {
    /// The kinds the pulled-in modules name.
    #[expect(dead_code, reason = "The topology harness models only the port source kinds used by its IPC fixtures")]
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum PortSourceKind {
        Ring(u32),
        Irq(u32),
        Endpoint(u32),
        Calls(u32),
    }

    /// A gone source: nothing is bound in this harness.
    pub fn port_source_gone(_link: crate::port_link::PortLink, _kind: PortSourceKind, _code: u16) -> bool {
        false
    }

    /// An endpoint's notice: nothing is bound in this harness.
    pub fn port_signal(_link: crate::port_link::PortLink, _kind: PortSourceKind) -> bool {
        false
    }

    /// A call notice (ipc-deadline-budget's cancel and timeout notices):
    /// nothing is bound in this harness.
    pub fn port_post_notice(
        _link: crate::port_link::PortLink, _kind: PortSourceKind, _ty: u8, _code: u16, _id: u64, _hand: crate::lend::Hand,
    ) -> bool {
        false
    }
}

/// Host stand-in for `crates/core/ipc/src/irq_shared.rs` (its binding table and port belong to the ipc suite): no sharer slot exists
/// here, so an `irqs.<selector>` grant is refused, which is all the declaration tests look at.
mod irq_shared {
    pub(crate) fn slot_for(_line: u32, _function: u32) -> Option<u32> {
        None
    }

    pub(crate) fn stands_for(_irq: u32, _function: u32) -> bool {
        false
    }
}

// `mmio_cap.rs` touches `cap_store` and the hardware bus, which
// the drivers shim pulls in real (`azos_drv_bus::hwbus`). `cap_seed`'s
// `Device` arm calls it.
#[path = "../../../../crates/core/ipc/src/mmio_cap.rs"]
pub mod mmio_cap;

// `cap_seed`'s `Device` arm mints a range of I/O ports through this.
#[path = "../../../../crates/core/ipc/src/ioport_cap.rs"]
pub mod ioport_cap;

// `cap_seed`'s `File` arm mints a directory-tree capability through
// this.
#[path = "../../../../crates/core/caps/src/file_cap.rs"]
pub mod file_cap;

// `cap_seed`'s `swap.NAME` arm mints a swap grant through this.
#[path = "../../../../crates/core/caps/src/swap_cap.rs"]
pub mod swap_cap;

// `cap_seed`'s `Launch` arm mints a launch grant through
// this.
#[path = "../../../../crates/core/ipc/src/launch_cap.rs"]
pub mod launch_cap;

// A call notice names the urgency it hands over (`endpoint::post_call_notice`).
#[path = "../../../../crates/core/ipc/src/lend.rs"]
pub mod lend;

// `seed_one_cap` mints an endpoint, so the module it mints
// through has to be under this harness too — the seed arm is what makes
// `"endpoint"` in `CAPS.TOML` grant something rather than silently nothing.
#[path = "../../../../crates/core/ipc/src/endpoint.rs"]
pub mod endpoint;

/// `endpoint::label` tells the rings of a task what its scope sheds, and asks what they hold. No ring here.
pub mod io_ring {
    pub(crate) fn shed(_slot: usize, _labels: u32) {}
    pub(crate) fn let_go(_slot: usize) {}
    pub(crate) fn unread(_slot: usize) -> u32 {
        0
    }
}

/// The serial lock `endpoint.rs`'s embedded suite takes.
///
/// Thinner than `tests/host/ipc-tests`'s namesake on purpose: that one also
/// resets the `azos_sched` and `azos_mm` shims, which this crate does
/// not carry. What the endpoint suite needs here is only that its tests do not
/// run at the same time as each other — each begins by wiping the endpoint
/// pool, and `cargo test` runs test functions on several threads, so without
/// this one test's reset lands inside another's assertions.
/// `#[cfg(test)]`, and that is not cosmetic: only the embedded `mod tests`
/// uses it, so in the plain library build both items are dead code — and this
/// gate counts a warning as a failure. `tests/host/ipc-tests`'s namesake is
/// unconditional because its own suites reference it from non-test paths.
#[cfg(test)]
pub(crate) mod harness {
    use std::sync::{Mutex, MutexGuard};

    pub static SERIAL: Mutex<()> = Mutex::new(());

    pub fn serial() -> MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Host stand-in for `crates/core/ipc/src/irq_bind.rs` (which pulls `port`, the
/// PLIC bound and the scheduler): the seed bridge's `irq` arm resolves here
/// to "no minter on the host", which is what every test in this crate
/// expects — the declaration path is what these tests pin, not the grant.
mod irq_bind {
    /// Same bound and same grant as the real minter (`irq_bind.rs`), minus
    /// the binding table nothing here exercises.
    pub fn irq_grant_cap_classes(
        tid: u32,
        irq: u32,
        perms: crate::cap::CapPerms,
        classes: u64,
        free: &dyn Fn(u32) -> bool,
    ) -> Option<crate::cap::Cap<crate::cap::targets::Irq>> {
        if irq == 0 || irq >= azos_drv_irqchip::plic::MAX_IRQS {
            line_refused(tid, irq, azos_decision::numbers::LineWhy::PastController);
            return None;
        }
        crate::cap_store::grant_classes_live::<crate::cap::targets::Irq>(tid, perms, irq, classes, &|_| free(irq))
    }

    /// A message-signalled slot is minted only where the platform has MSI for
    /// ring 3; the host has none. (The real minter and its ops are covered by
    /// `tests/host/ipc-tests`.)
    pub fn irq_grant_msi_cap_classes(
        tid: u32,
        k: u32,
        _perms: crate::cap::CapPerms,
        _classes: u64,
    ) -> Option<crate::cap::Cap<crate::cap::targets::Irq>> {
        line_refused(tid, k, azos_decision::numbers::LineWhy::NoMsi);
        None
    }

    /// The real `line_refused`'s record.
    pub(crate) fn line_refused(tid: u32, line: u32, why: azos_decision::numbers::LineWhy) {
        if !cfg!(feature = "line-grant-silent-canary") {
            azos_decision::record(azos_decision::Rule::LineGrant, azos_decision::Verdict::Refuse, tid, [u64::from(line), 0, why.code()]);
        }
    }
}
#[path = "../../../../crates/core/ipc/src/cap_seed.rs"]
pub mod cap_seed;
mod ioring_sqpoll {
    std::thread_local!(pub(super) static PERMIT: std::cell::Cell<Option<(u32, u32)>> = const { std::cell::Cell::new(None) });

    pub(crate) fn apply_permit(tid: u32, idle_ms: u32) {
        PERMIT.with(|p| p.set(Some((tid, idle_ms))));
    }
}
#[path = "../../../../crates/core/syscall/src/row_seed.rs"]
pub mod row_seed;
#[cfg(test)]
mod row_seed_tests;
#[path = "../../../../crates/core/syscall/src/row_start.rs"]
pub mod row_start;
#[cfg(test)]
mod row_start_tests;

#[cfg(test)]
mod sched_tests;
#[cfg(test)]
mod slot_write_tests;

#[cfg(test)]
mod caps_tests;

#[cfg(test)]
mod verify_tests;

/// The component manager picks a restart strategy from the IDL failure
/// contract of what a row serves (`userspace/services/compmgr/src/contracts.rs`
/// `SERVED`, endpoint name -> interface). A served endpoint missing from that
/// table silently gets no contract, and the manager restarts its callers behind
/// it. This is the other half of the table: every endpoint a row of the built-in
/// topology serves is either in `SERVED` or named below as one with no IDL
/// interface, so a new served endpoint fails here until it is classified.
#[cfg(test)]
mod compmgr_contracts;

/// The dependencies the component manager derives from the view of the
/// built-in topology. A need is matched against what a row serves **as the
/// same string**, so the view must spell a name a row imports (`term`) as the
/// endpoint it stands for (`endpoint.term`): spelled raw, the shell had no
/// dependency on the terminal server it asks the name server for, and was
/// started again ahead of it (`[namesd] REFUSED lookup ... (not-held)`).
#[cfg(test)]
mod compmgr_view;

/// The component manager starts every `start = true` row with `SYS_SPAWN_EX`,
/// which checks a `Cap<Launch>` on the image whoever the caller is
/// (`crates/core/syscall/src/ushell.rs`): its row must hold `EXEC` on each
/// image it starts, and on no other. A row with a grant missing is a row the
/// manager records as refused on every boot.
#[cfg(test)]
mod manager_authority;

#[cfg(test)]
mod image_table_tests;

#[cfg(test)]
mod stand_in;

#[cfg(test)]
mod start_flag_tests;

#[cfg(test)]
mod restart_tests;

#[cfg(test)]
mod abi_tests;

#[cfg(test)]
mod sqpoll_tests;

#[cfg(test)]
mod builder_tests;

#[cfg(test)]
mod state_tests;

// ──────────────────────────────────────────────────────────────────────────
// P1 cap-seed bridge — migration to boot-seeded typed capabilities
// ──────────────────────────────────────────────────────────────────────────
//
// `crates/core/ipc/src/cap_seed.rs` decodes a `CapSpec { kind, perms, target, transfer: false, actuator: false, ops: 0 }` (the
// exact triple `azos_topology::CapSpec` carries) and mints the
// corresponding typed cap. These tests build declarations the same way
// `default_minimal()` does (`Topology::push_task`), run them through the
// bridge, and verify the result the same way the typed syscall handlers
// consume it: decode the returned raw handle back into a `Cap<T>` and
// dereference it through `cap_store::get`.
#[cfg(test)]
mod cap_seed_bridge_tests;

// ── The `sensor` endpoints: the largest untyped family, now an interface ──

#[cfg(test)]
mod pm_endpoint_tests;

// ── The boot admission's pure half, which the host dry boot replays ──

#[cfg(test)]
mod boot_admission_tests;
#[cfg(test)]
mod crate_cases;
#[cfg(test)]
mod loader_cases;
#[cfg(test)]
mod lazy_rows;
#[cfg(test)]
mod fork_rows;

#[cfg(test)]
mod input_trusted_tests;
#[cfg(test)]
mod ipctest_row;
/// The fork gate the `IPCTEST.ELF` row is sized for.
#[cfg(all(test, feature = "ipc-endpoint-canary"))]
#[path = "../../../../crates/core/sched/src/row_gate.rs"]
pub mod row_gate;
/// The region `IPCTEST.ELF` maps in phase C, which its row's budget must hold.
#[cfg(all(test, feature = "ipc-endpoint-canary", not(feature = "vsbench-row")))]
#[path = "../../../../userspace/tests/ipctest/src/window.rs"]
mod ipctest_window;
/// The shipped seccomp profiles, which decide the rows boot admission counts as forking.
#[cfg(all(test, feature = "ipc-endpoint-canary"))]
#[expect(dead_code, reason = "the whole filter source is compiled in; admission tests use only the shipped profiles")]
#[path = "../../../../crates/core/sched/src/filter.rs"]
mod filter;
#[cfg(all(test, feature = "ipc-endpoint-canary"))]
mod task {
    pub use crate::filter::SyscallFilter;
}
/// `seccomp.rs`'s two TCB accessors; the admission tests activate no profile.
#[cfg(all(test, feature = "ipc-endpoint-canary"))]
mod scheduler {
    use crate::filter::SyscallFilter;
    pub fn current_syscall_filter() -> SyscallFilter {
        SyscallFilter::disabled()
    }
    pub fn set_current_syscall_filter(_: SyscallFilter) {}
}
#[cfg(all(test, feature = "ipc-endpoint-canary"))]
#[expect(dead_code, reason = "the whole seccomp source is compiled in; admission tests use only the profile tables")]
#[path = "../../../../crates/core/caps/src/seccomp.rs"]
mod seccomp;

#[cfg(test)]
mod sensor_endpoint_tests;

// ── The machine the host suites run on ───────────────────────────────────
//
// The hardware bus is process-wide, so the machine is built once, by whichever
// test needs a device first: a goldfish RTC and a `sifive,test1` finisher
// nothing drives (what the built-in topology's `mmio.<selector>` grants name),
// a UART the kernel drives (bound to its boot driver), two twin devices to
// tell `#N` apart, a node with no window, and a virtio disk the kernel's
// driver owns.

#[cfg(test)]
pub(crate) mod host_machine {
    use azos_drv_bus::hwbus::{self, Access as _};
    use std::sync::Once;

    pub(crate) struct Quiet;
    impl hwbus::Sink for Quiet {
        fn event(&mut self, _: &hwbus::Event<'_>) {}
    }

    /// Binds every native choice and releases nothing.
    pub(crate) struct Accepting;
    impl hwbus::Drivers for Accepting {
        fn probe(&mut self, _: &str, _: hwbus::Handle, _: &hwbus::Device) -> Result<(), hwbus::ProbeError> {
            Ok(())
        }
        fn remove(&mut self, _: &str, _: hwbus::Handle, _: &hwbus::Device) -> Result<(), hwbus::ProbeError> {
            Err(hwbus::ProbeError::Busy)
        }
    }

    pub(crate) fn machine() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            hwbus::with(|b| {
                let mut q = Quiet;
                b.set_memory_check(|_, _, _| None);
                b.add(hwbus::Device::dt("rtc@101000", b"google,goldfish-rtc\0", 0x10_1000, 0x1000, 11), &mut q).unwrap();
                b.add(hwbus::Device::dt("test@100000", b"sifive,test1\0sifive,test0\0syscon\0", 0x10_0000, 0x1000, 0), &mut q).unwrap();
                b.add(hwbus::Device::dt("gpio@9030000", b"arm,pl061\0arm,primecell\0", 0x903_0000, 0x1000, 39), &mut q).unwrap();
                b.add(hwbus::Device::dt("fw-cfg@9020000", b"qemu,fw-cfg-mmio\0", 0x902_0000, 0x18, 0), &mut q).unwrap();
                b.add(hwbus::Device::dt("pl031@9010000", b"arm,pl031\0arm,primecell\0", 0x901_0000, 0x1000, 34), &mut q).unwrap();
                b.add(hwbus::Device::dt("uart@10000000", b"ns16550a\0", 0x1000_0000, 0x100, 10), &mut q).unwrap();
                b.add(hwbus::Device::dt("twin@a", b"spacemit,k1-gpio\0", 0x2000_0000, 0x1000, 0), &mut q).unwrap();
                b.add(hwbus::Device::dt("twin@b", b"spacemit,k1-gpio\0", 0x2000_1000, 0x1000, 0), &mut q).unwrap();
                b.add(hwbus::Device::dt("nowindow@0", b"vendor,nowindow\0", 0x3000_0000, 0, 0), &mut q).unwrap();
                b.add(hwbus::Device::virtio_mmio(0x1000_2000, 0x1000, 2, 2), &mut q).unwrap();
                b.add(hwbus::Device::acpi_config("pci1f0", (0xe00f_8000, 0x1000)), &mut q).unwrap();
                b.add(hwbus::Device::dt("dma@4000000", b"vendor,dmamaster\0", 0x400_0000, 0x1000, 0).with_dma_coherent(true), &mut q).unwrap();
                b.add(
                    hwbus::Device::pci(hwbus::PciId { bus: 0, device: 3, function: 0, vendor: 0x1af4, device_id: 0x1000, class: 0x02_0000 })
                        .with_io_bar(0x300, 0x20),
                    &mut q,
                )
                .unwrap();
                b.add(
                    hwbus::Device::pci(hwbus::PciId { bus: 0, device: 5, function: 0, vendor: 0x1af4, device_id: 0x1001, class: 0x02_0000 })
                        .with_io_bar(0x340, 0x20),
                    &mut q,
                )
                .unwrap();
                b.add(
                    hwbus::Device::pci(hwbus::PciId { bus: 0, device: 4, function: 0, vendor: 0x8086, device_id: 0x100e, class: 0x02_0000 })
                        .with_io_bar(0x200, 0x20),
                    &mut q,
                )
                .unwrap();
                b.add(hwbus::Device::dt("usb@6000000", b"spacemit,k1-dwc3\0", 0x600_0000, 0x1000, 0), &mut q).unwrap();
                b.add(hwbus::Device::dt("dma@6001000", b"snps,axi-dma-1.01a\0", 0x600_1000, 0x1000, 0), &mut q).unwrap();
                b.add(hwbus::Device::dt("misc@6002000", b"vendor,unlisted\0", 0x600_2000, 0x1000, 0), &mut q).unwrap();
                b.add(hwbus::Device::dt("sharer@5000000", b"vendor,sharer\0", 0x500_0000, 0x1000, 10), &mut q).unwrap();
                b.add(
                    hwbus::Device::pci(hwbus::PciId { bus: 0, device: 6, function: 0, vendor: 0x1b36, device_id: 0x0010, class: 0x01_0802 })
                        .with_messages([(0x700_0000, 0x100)].into_iter())
                        .with_window(0x700_0000, 0x4000),
                    &mut q,
                )
                .unwrap();
                b.add(hwbus::Device::acpi("gpe0", &[], 90).with_io_bar(0x380, 0x10), &mut q).unwrap();
                // What the kernel drives is bound to its driver.
                const NATIVE: &[hwbus::NativeEntry] = &[
                    hwbus::NativeEntry { pattern: hwbus::Pattern::Dt("ns16550a"), driver: "uart", boot: true },
                    hwbus::NativeEntry { pattern: hwbus::Pattern::Virtio(2), driver: "virtio-blk", boot: false },
                    hwbus::NativeEntry {
                        pattern: hwbus::Pattern::Pci { vendor: 0x8086, device: 0x100e, class: 0, class_mask: 0 },
                        driver: "nic",
                        boot: true,
                    },
                ];
                let rules = hwbus::Rules::new(NATIVE, &[], hwbus::Policy::Auto);
                b.bind_all(&rules, &mut Accepting, &mut q);
            });
        });
    }
}

// ── Cap<Device>: a device of the hardware bus and its window ─────
//
// The bus is the real `azos_hwbus` (and the real `azos_drv_bus::hwbus` static,
// over the host `SpinLock`), filled once with a small machine: a goldfish RTC
// nothing drives, a UART the kernel drives (bound to its boot driver), two
// twin devices to tell `#N` apart, a PCI function with no BAR, and a virtio
// disk the kernel's driver owns.

#[cfg(test)]
mod ioport_cap_tests;

#[cfg(test)]
mod mmio_cap_tests;

/// Deadline admission (`azos_topology::deadline`, `Topology::deadline_admission`).
///
/// **What it enforces.** `ClassSpec::admission_control` was parsed, declared
/// `true` for the safety classes, and read by nothing. These tests drive the real
/// parser with real TOML and require an infeasible real-time set to be refused by
/// `admission_check`, which is what makes the kernel halt at boot instead of
/// running with deadline misses.
///
/// The canary of the deadline-admission design is `two_60_percent_tasks_pinned_to_one_cpu_are_refused`.
#[cfg(test)]
mod deadline_admission_tests;

/// The class and priority each default-topology row asks for, which
/// the autorun loader and `SYS_SPAWN_EX` now apply. Pinned by value, so a row
/// edit that moves a ring-3 program's priority fails here, by name.
#[cfg(test)]
mod row_sched_tests;

/// The ring-3 priority bounds: nothing in ring 3
/// may sit below `RT_PRIORITY_THRESHOLD` (12), where the tick never preempts.
#[cfg(test)]
mod ring3_priority_floor;

/// Memory admission: the `mem` / `mem_pages` / `[pipeline.*]`
/// fields and boot-time memory admission.
///
/// **Canaries, run by hand before landing** (the tests each broke):
/// - count a ceiling row once, not twice (`r.cow_pages += pages` removed):
///   `ceiling_rows_pay_for_one_cow_copy`, `the_boundary_is_inclusive`,
///   `a_row_without_pages_takes_the_profile_default`,
///   `kernel_rows_are_not_counted` fail;
/// - a locked row without pages resolved to the default instead of refused:
///   `a_locked_row_must_declare_its_pages` fails;
/// - `is_ring3` answering `true` for every row:
///   `kernel_rows_are_not_counted`, `ring3_rows_are_images_and_autorun` fail.
#[cfg(test)]
mod memory_admission_tests;

// Partition-scoped block endpoints: `endpoint = "block.gpt.<GUID>"`, minted against the registry of the
// disks' partitions. The tests take the harness lock: the registry is a process-wide static.
#[cfg(test)]
mod block_endpoint_tests;

// `kind = "file"`, target the absolute root of a directory tree,
// minted as a tree `Cap<File>` (`crates/core/caps/src/file_cap.rs`) — the authority
// for mkdir/unlink/rmdir/rename/truncate. The tree table is a process-wide
// static, so one test.
#[cfg(test)]
mod file_tree_cap_tests;

// ── CONFIG.SIG v2 and the device record (hardware root of trust) ──────
//
// Fixtures produced by the host tools, so the tests prove the WIRE FORMAT the
// tools and the kernel agree on. They are signed with a fixed fixture seed (32
// bytes of 0x42, public half FIXTURE_PUBKEY), not with `tools/keys/test_priv.bin`,
// which is generated per clone and so cannot be a constant:
//   printf 'sched_hz=42\nlink_encrypt=1\n' > fx.ini
//   python3 -c "open('fx_priv.bin','wb').write(bytes([0x42])*32)"
//   python3 tools/sign/gen_config_sig.py fx.ini --priv fx_priv.bin --config-sidecar \
//       --counter 3 --device-id 00112233445566778899aabbccddeeff --out fx.sig
//   python3 -c "import device_provision as d; \
//       print(d.record(bytes.fromhex('00112233445566778899aabbccddeeff'), 7).hex())"
#[cfg(test)]
mod config_sig_tests;
#[cfg(test)]
mod adopted_tests;
#[cfg(test)]
mod ssh_key_tests;
#[cfg(test)]
mod floors_tests;

// `kind = "launch"`, target an image name, perm `x` —
// the right to start that image with `SYS_SPAWN_EX`
// (`crates/core/ipc/src/launch_cap.rs`). There is no `"pipe"` word: a pipe end
// is never granted by a row. The name table is a process-wide static, so one
// test.
#[cfg(test)]
mod launch_cap_tests;

// ── TOPOSIGN: the built-in topology as signed files ─────────────────
//
// The emitter (`azos_topology::emit`) writes the topology `builder.rs` builds
// for THIS crate's feature set; the parser must read back the same topology,
// field by field. The gate runs this crate with the board feature set (none)
// and the QEMU one (`cap-refusal-canary,profile-actuation,...`), so both
// shapes round-trip. `topo_emit` runs the same check on every file it writes.
//
// One signature (CAPS.SIG) covers both files: CAPS.TOM binds the
// SHA-256 of SCHED.TOM, the device id and a counter (`check_binding`).
//
// Canaries (host bucket), each must fail the named test:
//   --features azos_topology/topo-verify-skip-canary  tampered_caps_is_refused_by_its_signature
//   --features azos_topology/topo-sched-hash-canary   a_swapped_sched_tom_is_refused
//   --features azos_topology/topo-device-canary       another_devices_file_is_refused
//   --features azos_topology/topo-replay-canary       an_older_counter_is_a_replay
//   --features azos_topology/topo-floor-early-canary  floor_holds_until_boot_good
#[cfg(test)]
mod signed_topology_tests;

// The account record. Canaries: `account-id-reuse-canary` (known_id_needs_same_name), `account-erase-skip-canary`
// (erased_account_leaves_no_secret), `account-floor-wipe-canary` (floor_raise_keeps_the_accounts).
#[cfg(test)]
mod accounts_tests;

// The records kept twice. Canaries: `records-bank-inplace-canary` (cut_leaves_before_or_after), `floor-write-blind-canary`
// (unread_copy_refuses_a_write), `account-erase-one-bank-canary` (erased_secret_in_no_copy).
#[cfg(test)]
mod paired_tests;

#[cfg(test)]
mod operator_rotation_tests;

#[cfg(test)]
mod strict_numbers;

#[cfg(test)]
mod imports_tests;

#[cfg(test)]
mod login_call_tests;

#[cfg(test)]
mod receives_tests;

/// The kernel half of the Names object, with the real capability tables: what
/// the name server's lookup reply does to the warrant tree. (The server's own
/// decision and refusal record are `tests/host/names-tests`.)
#[cfg(test)]
mod names_tests;

#[cfg(test)]
mod infer_badge_tests;

/// The `neverallow` rules (`azos_topology::neverallow`): what each forbids,
/// that the exceptions stay as narrow as the table says, that the built-in
/// topology of every feature set the host rows build passes, and that
/// `admission_check` is where a violation is refused.
///
/// **Canary** (`--features neverallow-canary`, `neverallow::check` finds
/// nothing): for each rule a test that expects its refusal, naming its id,
/// goes red, here or in another module, and no test on another matter does
/// (`tools/gate/neverallow_pins.py`).
#[cfg(test)]
mod neverallow_tests;

#[cfg(test)]
mod bus_actuator_tests;

#[cfg(test)]
mod device_allow_tests;
#[cfg(test)]
mod early_floor_tests;

#[cfg(test)]
mod net_grant_tests;

#[cfg(test)]
mod ops_class_tests;

#[cfg(test)]
mod device_rows_tests;


/// Format 6: `[signer.NAME]`, the package signers a device admits (the policy
/// of `azos_pkg`).
#[cfg(test)]
mod signer_tests;

/// The TEST key as a package signer: trusted by a development build only.
#[cfg(test)]
mod test_signer_tests;
#[cfg(test)]
#[path = "../../../../crates/core/topology/test_signer_rule.rs"]
mod test_signer_rule;

/// `export` and `[peer.NAME]`: the only way an endpoint
/// leaves the node, and the rules that bound it.
#[cfg(test)]
mod exports_tests;

/// `safety-read-device-not-ring3`: the closed rule on the signed topology.
#[cfg(test)]
mod safety_read_window_tests;

/// `msi-slot-one-device`: a vector given back is kept for its slot, so the
/// rows holding one `msi.<k>` slot must drive the same devices.
///
/// **Canary.** `msi-slot-shared-canary`: the rule finds nothing.
#[cfg(test)]
mod msi_slot_tests;

/// The kernel half of the proxy endpoint, with the real endpoint table.
#[cfg(test)]
mod proxy_endpoint_tests;

#[cfg(test)]
mod placement_tests;

// TOPO-ROWS-A and TOPO-ROWS-B: the rows and fields.
#[cfg(test)]
mod topo_rows;

// TOPO-ROWS-C: the rows and fields.
#[cfg(test)]
mod topo_rows_c;

// The interrupt threads of the kernel's own lines.
#[cfg(test)]
mod irq_thread_tests;

// The pressure service: its topology row and the policy of userspace/services/pressd.
#[cfg(test)]
mod pressure_service;
#[cfg(test)]
mod pressd_svc;
#[cfg(test)]
mod pressure_policy;
#[cfg(test)]
mod sensor_rows_tests;
#[cfg(test)]
mod pressure_loop;

// The CAPS.TOML version: major refused by name, minor read tolerantly.
#[cfg(test)]
mod format_version;

// The reserved CAPS.TOML keys and the effect-raise rule.
#[cfg(test)]
mod reserved_keys;
#[cfg(test)]
mod wake_sets;

// SUBTREE-POLICY: the shell's `[policy.shjobs]` row in the built-in topology.
#[cfg(test)]
mod subtree_policy;

// The shell row's `session` class, the one shipped class with `principal = "user"`.
#[cfg(test)]
mod principal_session;

// The built-in rows' priorities: stated, unclamped, in service-graph order.
#[cfg(test)]
mod ring3_priority_order;
#[cfg(test)]
mod edge_deadline;
// Who may write the USB stick's volume (`/usb`, Kconfig `USB_STORAGE_VOLUME`).
#[cfg(test)]
mod usb_volume_grant;
// A `node` row that names an image or a package: the spellings the parser admits.
#[cfg(test)]
mod launch_grants;
// A `node` row `swap.NAME`: the spelling, the rights and the row it needs.
#[cfg(test)]
mod swap_grants;
// The images the gate starts from the shell (tools/lint/test_images.tsv): row and grant per feature.
#[cfg(test)]
mod test_images;
// The table of the rows only test and bench kernels carry (builder/test_rows.rs): well formed, and what a build's topology holds.
#[cfg(test)]
mod test_row_table;

/// A grant's `ops` becomes the op mask of the capability the task holds.
#[cfg(test)]
mod linkkey_mask_seed_tests;

/// The RPC server's row in the built-in topology.
#[cfg(test)]
mod rpc_row_tests;

/// The kernel log sink's row in the built-in topology (Kconfig `KLOG`).
#[cfg(test)]
mod logd_row_tests;

/// The row key `safe` (rows that may start in safe mode).
#[cfg(test)]
mod safe_row_tests;

/// The row key `image` (where a row's image file is read).
#[cfg(test)]
mod image_path_tests;

/// The reserved section name `[[issuer]]`.
#[cfg(test)]
mod issuer_section_tests;

/// The row keys `install` and `filled_by`.
#[cfg(test)]
mod install_row_tests;

/// A package row takes the place of a deferred row.
#[cfg(test)]
mod fill_tests;
/// The capDL-shaped view of the admitted topology, its generation and the grant schema.
#[cfg(test)]
mod capdl_view;

/// The row key `required` and what a boot confirmation waits for.
#[cfg(test)]
mod required_row_tests;

/// The registry of format minors.
#[cfg(test)]
mod minors_tests;

/// The Zenoh gateway's row in the built-in topology.
#[cfg(test)]
mod zenoh_row_tests;

#[cfg(test)]
mod mcp_row_tests;

#[cfg(test)]
mod contract_doc_tests;

/// The decision server's grant for the seal mark (Kconfig `DECISD_SEAL_MARK`).
#[cfg(test)]
mod decisd_seal_mark_tests;

/// **`export_decisions` is a Domain's own opt-in.** Absent, a row exports
/// nothing; `true` survives the emitter; a value that is not a bool, or a row
/// that says it twice, is refused. The gateways' rows of the built-in topology
/// opt in (their receipts are their own decisions) and no other row does.
#[cfg(test)]
mod export_decisions_tests;
#[cfg(test)]
mod sees_origin_tests;

/// **`nodump` is a row's opt-in, from minor 18.** It reads back through the
/// emitter, and an installed fill cannot drop it from its slot.
#[cfg(test)]
mod nodump_tests;

/// The auditor role (Kconfig `AUDIT`) and the reference auditor's row
/// (Kconfig `USERSPACE_AUDREF`). Run with the option on and off (gate row
/// `auditor(role)`).
#[cfg(test)]
mod auditor_tests;

#[cfg(test)]
mod rest_round;

// The contract levels this suite was reviewed against (tools/lint/api_surface.py).
const _: () = assert!(azos_arch_api::API_LEVEL == 24);
const _: () = assert!(azos_drv_api::API_LEVEL == 13);
const _: () = assert!(azos_devif::API_LEVEL == 36);
const _: () = assert!(azos_hwbus::API_LEVEL == 19);
const _: () = assert!(azos_idl::API_LEVEL == 3);
const _: () = assert!(azos_topology::API_LEVEL == 56);
