// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! AZOS static topology.
//!
//! At boot, the kernel loads two signed TOML files (`CAPS.TOML` and
//! `SCHED.TOML`) and parses them into a fixed-pool, alloc-free
//! `Topology` structure. Every user-space task spawned thereafter
//! takes its capability table and scheduler class from this structure;
//! no runtime discovery is permitted in safety mode.
//!
//! # Crate layout
//!
//! - [`types`] — `Topology`, `ClassSpec`, `TaskSpec`, `CapSpec`, fixed
//!   pool sizes, lookup helpers.
//! - [`parser`] — alloc-free TOML subset parser.
//! - [`neverallow`] — the assertions no topology may break, checked by
//!   `admission_check` and `make check-neverallow`.
//! - [`boot_admission`] — the pure half of the kernel's boot admission and
//!   the records it writes, shared with the host dry boot (`tools/gate/azos_sim`).
//! - [`placement`] — where a driver row runs, and whether it may move.
//! - [`verify`] — Ed25519 signature verification of the TOML bytes
//!   against the trusted topology key.
//! - [`paths`] — the FAT 8.3 file names a loader opens (`CAPS.TOM`,
//!   `CAPS.SIG`, `SCHED.TOM`; `SCHED.SIG` is retired), and why they are not
//!   `CAPS.TOML`/`CAPS.TOML.SIG`.
//!
//! # Lifecycle
//!
//! ```text
//!   ┌─────────────────────────────────────────────────────────────┐
//!   │ Boot (kernel/src/boot/topology.rs, install_topology)        │
//!   │                                                             │
//!   │  Kconfig TOPOLOGY_SOURCE (signed::decide):                  │
//!   │  1. read CAPS.TOM, CAPS.SIG and SCHED.TOM off /fat          │
//!   │  2. verify CAPS.SIG, check the binding (SCHED.TOM's hash,   │
//!   │     device, counter floor), THEN parse (signed::fill_signed)│
//!   │  3. admission_check + the boot admission (deadlines on the  │
//!   │     real harts, RT band, memory) on the candidate           │
//!   │  4. publish it (try_init_with) — or, if refused or absent,  │
//!   │     record SAFETY_TOPO_SOURCE and install                   │
//!   │     fill_default_minimal (builder.rs), or halt              │
//!   │  5. STATIC_TOPOLOGY is immutable thereafter                 │
//!   └─────────────────────────────────────────────────────────────┘
//! ```
//!
//! [`emit`] writes a topology back out as the two files; the host emitter
//! (`tests/host/topology-tests/src/bin/topo_emit.rs`, `make topology-files`)
//! ships the built-in topology as a signed pair that way.
//!
//! # Memory budget
//!
//! The slot is sized by Kconfig (`TOPOLOGY_MAX_CLASSES`, `MAX_TASKS`,
//! `MAX_CAPS_TOTAL`, `TOPOLOGY_MAX_PIPELINES`); the kernel keeps the file
//! buffers (`TOPOLOGY_CAPS_MAX_KB` + `TOPOLOGY_SCHED_MAX_KB`) for its life,
//! since a signed topology's strings borrow from them.

#![no_std]
#![deny(missing_docs)]

/// The contract's API level: bumped with a removed or changed public item (tools/lint/api_surface.py).
pub const API_LEVEL: u16 = 57;

pub mod accounts;
pub mod adopted;
pub mod apply;
pub mod boot_admission;
pub mod builder;
pub mod deadline;
pub mod device_record;
pub mod emit;
pub mod first_user;
pub mod floors;
pub mod install;
pub mod loader_admit;
pub mod memory;
pub mod minors;
pub mod neverallow;
pub mod operator_record;
pub mod parser;
pub mod paired;
pub mod paths;
pub mod placement;
pub mod signed;
pub mod ssh_key;
pub mod state;
mod swap_grants;
pub mod test_signer;
pub mod types;
pub mod verify;

pub use apply::{ring3_priority, RowSched, ServiceEdge};
pub use memory::{frames_for, units_for, MemReport, MemoryRefusal, RowMem, AUTORUN_ROW, RING3_DEFAULT_PAGES, TOPOLOGY_PAGE};
pub use azos_abi::guid::from_text as guid_from_text;
#[cfg(feature = "builtin-images")]
pub use builder::{default_minimal, fill_default_minimal};
pub use parser::{parse_binding, parse_caps, parse_caps_at, parse_caps_filling, parse_sched, parse_sched_at, Binding, ParseError, Place};
pub use state::{early_read, get, init, init_with, installed, is_ready, peek, try_init_with, EarlyRead, InitError, Installed, TryInitError};
pub use types::{
    CapSpec, Checkpoint, ClassSpec, DeviceSpec, Envelope, MaybeStr, PolicyKind, Preemption, PrincipalKind, RestartPolicy, SchedConfig, SignerSpec, PersonalityId, foreign_row_may_hold,
    PipelineSpec, PeriodicSpec, TaskSpec, Topology, MAX_CAPS_TOTAL, MAX_CLASSES, MAX_DEVICE_ROWS, MAX_PIPELINES, MAX_SIGNERS,
    DEFAULT_CLASS, PackageKey, PACKAGE_CPU_WEIGHT_MAX, SIGNER_WARRANTS_TOTAL,
    MAX_TASKS, MAX_TASK_NAME_LEN, MAX_IMPORTS, IMPORTS_TOTAL, NAMES_ENDPOINT, ExportSpec, PeerSpec,
    EXPORTS_TOTAL, MAX_PEERS, PEER_NODES, PROXY_PREFIX, RPC_IMAGE, MAX_POLICIES, PolicyScope, PolicySpec, BuildId, LivepatchSpec, PatchIsa, MAX_LIVEPATCHES, DegradeSpec, MAX_DEGRADE_ROWS, ClockSpec, LeapEntry, LEAP_ENTRIES, PTP_DOMAIN_MAX, SwapSpec, VolumeFormat, VolumeSpec, LoginSpec, ErasedLogin, LOGIN_ID_MAX, LOGIN_NAME_MAX, MAX_LOGINS, LOGIN_KEYS, MAX_SWAPS, MAX_VOLUMES, GuestSpec, MAX_GUESTS, GUEST_DEVICES, FirewallSpec, FwAction, FwDir, FwProto, IpAddr, IpPrefix, RouteSpec, MAX_FIREWALL_ROWS, MAX_ROUTES, ClockIdentity, CLOCK_IDENTITIES,
};
/// Where the kernel has the partition of another disk while it repairs the system on it (Kconfig `BLK_REPAIR_TARGET`).
pub const REPAIR_PATH: &[u8] = b"/repair";

pub use types::{
    dev_name_ok, usb_controller_ok, USB_CONTROLLER_MAX, ActivitySpec, ActivityTrigger, AudioDir, AudioSpec, BootChainSpec, DisplaySpec, EffectKind, EnvelopeSpec, LeaseFallback, LeaseRefusal, Axis, lease_fallback_ok,
    FieldbusKind, FieldbusSpec, GeofenceSpec, IslandSpec, KeyPurpose, KeySource, KeySpec, MissionSpec, ModelSpec, DeviceAllowSpec, DEVICE_ALLOW_REASON_MAX, DEVICE_ALLOW_ROUTE_MAX, IrqLineClass, IrqThreadSpec, IRQ_THREAD_PERIOD_RANGE_US, MAX_IRQ_THREADS, PressureSpec, PRESSURE_TERMINATES_MAX, VICTIM_PREFIX, NicSpec, NumaSpec,
    GEOFENCE_SOURCE_NAMES,
    RtcSpec, TsnSpec, UsbAuthorize, UsbSpec, UserSpec, USB_VOLUME_PATH, AUDIO_CHANNELS_MAX, AUDIO_RATE_HZ, GUEST_PASSTHROUGH,
    GUEST_STATIC_ALIGN, ISLAND_WAKE, MAX_ACTIVITIES, MAX_AUDIO, MAX_DEVICE_ALLOW, MAX_BOOT_STAGES, MAX_DISPLAYS, MAX_ENVELOPES,
    MAX_FIELDBUS, MAX_ISLANDS, MAX_KEYS, MAX_MODELS, MAX_NICS, MAX_NUMA, MAX_TSN, MAX_USB_RULES, MAX_USERS,
    NIC_MTU_DEFAULT, NIC_MTU_RANGE, NUMA_NODE_MAX, TSN_LINK_BUDGET_MAX, TSN_WINDOW_US_MAX,
};
pub use types::BusDevice;
pub use types::{SensorChip, SensorPlace, SensorSpec, Shunt, GNSS_BAUD, I2C_DEVICE_ADDR, MAX_SENSORS, SHUNT_DROP_UV};
pub use types::{ClosureSpec, WakeKind, WakeSet, WakeSpec, MAX_WAKE_SOURCES, WAKE_CLOSURE_MAX, WAKE_SET_WORDS};
pub use deadline::{band_entry, BandEntry, DeadlineRefusal, ProfileFault, SchedProfile, RT_BAND_THRESHOLD};
pub use paths::{CAPS_SIG_PATH, CAPS_TOML_PATH, SCHED_SIG_PATH, SCHED_TOML_PATH};
pub use verify::{config_sig_device, verify_config_sig, verify_signature, ConfigSigError, VerifyError, CONFIG_SIG_LEN, SIDECAR_MAX, TRUSTED_PUBKEY};

/// Top-level errors a boot loader is expected to discriminate.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TopologyError {
    /// CAPS.TOML or SCHED.TOML signature verification failed.
    Signature(VerifyError),
    /// Parser error (syntax, oversized, unknown field).
    Parse(ParseError),
    /// Admission-control failure (e.g., class budgets sum > 100 %, task
    /// references a non-existent class, duplicate task name).
    Admission(AdmissionError),
}

/// Admission-control errors detected after parsing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AdmissionError {
    /// Class budgets sum to more than 100 %.
    BudgetOverflow,
    /// A task references a scheduler class not declared.
    UnknownClass,
    /// Two tasks share the same name.
    DuplicateTask,
    /// Two classes share the same name.
    DuplicateClass,
    /// A class's `priority_range` is empty or inverted.
    InvalidPriorityRange,
    /// CapSpec references an unknown kind tag.
    UnknownCapKind,
    /// Two tasks declare WRITE on the same motor
    /// (`parser::motor_write_conflict`).
    MotorWriteConflict,
    /// A row holds `WRITE` on the `flight` endpoint without `WRITE` on both
    /// wheels of the drivetrain (`parser::flight_without_drivetrain`).
    FlightWithoutDrivetrain,
    /// The declared real-time tasks cannot all meet their deadlines on the CPUs
    /// they may run on, or a profile is malformed (`deadline::admit`).
    Deadline(DeadlineRefusal),
    /// A service edge cannot meet the caller's reply wait.
    EdgeDeadline {
        /// Server row index.
        server: usize,
        /// Caller row index, or `None` for a kernel proxy.
        caller: Option<usize>,
        /// Effective relative deadline in microseconds.
        deadline: u32,
        /// Reply wait in milliseconds (zero means undeclared).
        wait: u64,
    },
    /// The ring-3 rows' frame budgets do not fit the RAM left after the
    /// kernel, or a locked row declares none (`Topology::memory_admission`).
    Memory(MemoryRefusal),
    /// Two `[pipeline.NAME]` sections share a name, or there are more than
    /// `MAX_PIPELINES`.
    DuplicatePipeline,
    /// Two `[device.NAME]` rows share a name, or there are more than
    /// `MAX_DEVICE_ROWS`.
    DuplicateDevice,
    /// A `[device.NAME]` row whose `match` is not a hardware bus selector,
    /// whose `driver` is too long, or that both refuses the device and names
    /// a driver for it.
    BadDevice,
    /// A `[device.NAME]` row's effect lease is refused: coast on a gravity
    /// axis, a lease missing its fallback or axis, or a fallback or axis with
    /// no period (`LeaseRefusal`).
    Lease(LeaseRefusal),
    /// A row of a non-native personality (`abi = "linux"`) declares a
    /// capability other than a file, socket, pipe or launch grant.
    ForeignRowHoldsHardware,
    /// An `imports` name is empty, too long, outside `[A-Za-z0-9_-]`, or listed
    /// twice in one row.
    BadImport,
    /// A row lists more than `MAX_IMPORTS` names, or the imports pool
    /// (`IMPORTS_TOTAL`) is full.
    TooManyImports,
    /// A row imports a name the name server's row does not hold, or imports
    /// at all when no row serves `endpoint.names`.
    UnknownImport,
    /// A row receives a name no row serves (`READ` on `endpoint.<name>`), or
    /// a name it also imports or holds an endpoint grant on.
    UnknownReceive,
    /// A row holds the call right on `endpoint.login` with `transfer`.
    LentLoginCall,
    /// A `[signer.NAME]` repeats a name or a key id, has no frame ceiling or
    /// a warrant ceiling that is not `kind:prefix`.
    BadSigner,
    /// More `[signer.NAME]` sections than `MAX_SIGNERS`, or more warrant
    /// ceilings than `SIGNER_WARRANTS_TOTAL`.
    TooManySigners,
    /// An `export` entry is not `NAME@CLASS` over the endpoint alphabet, is
    /// listed twice, or belongs to a row other than the RPC server's.
    BadExport,
    /// The `export` pool (`EXPORTS_TOTAL`) is full.
    TooManyExports,
    /// An `export` names an endpoint its row does not hold the lend right on
    /// (`WRITE` with `transfer = true`, no `READ`), or a peer class that no
    /// `[peer.NAME]` section declares.
    UnknownExport,
    /// A `[peer.NAME]` has a name outside the endpoint alphabet, no node, too
    /// many, a node 0, or a node that is listed twice or in another class.
    BadPeer,
    /// Two `[peer.NAME]` sections share a name, or there are more than
    /// `MAX_PEERS`.
    DuplicatePeer,
    /// A row of a later kind (see [`RowKind`]) holds a
    /// value that cannot be admitted: out of range, malformed, naming
    /// something that does not exist, or contradicting another row.
    BadRow(RowKind),
    /// Two rows of a kind share a name (or the one thing that identifies them,
    /// as `RowKind` says), or there are more than the kind's Kconfig limit.
    DuplicateRow(RowKind),
    /// A row holds a grant a `neverallow` rule forbids
    /// (`neverallow::check`).
    Neverallow(neverallow::NeverallowRefusal),
    /// The rows name more `msi.<k>` slots than admission permits (zero,
    /// since the slot resource encoding is retired).
    TooManyMsiSlots,
    /// A `wake_closure` lists a row that calls a row outside it: a partial
    /// wake of its root would wait on a frozen server.
    WakeSetOpen,
    /// The class table (`MAX_CLASSES`) is full.
    TooManyClasses,
    /// The task table (`MAX_TASKS`) is full.
    TooManyTasks,
    /// The grant pool (`MAX_CAPS_TOTAL`) cannot hold the row's grants.
    TooManyCaps,
    /// The component manager starts more rows than its table holds
    /// (`builder::MANAGER_CAPS_MAX`).
    TooManyComponents,
    /// More calling rows than the inference service has client contexts.
    TooManyInferClients {
        /// Rows that may ask the inference server.
        clients: usize,
        /// Places of its client table.
        limit: usize,
    },
}

impl AdmissionError {
    /// Low byte of a package admission refusal. Zero is the older, unspecified reason.
    pub const fn code(self) -> u8 {
        match self {
            Self::BudgetOverflow => 1,
            Self::UnknownClass => 2,
            Self::DuplicateTask => 3,
            Self::DuplicateClass => 4,
            Self::InvalidPriorityRange => 5,
            Self::UnknownCapKind => 6,
            Self::MotorWriteConflict => 7,
            Self::FlightWithoutDrivetrain => 8,
            Self::Deadline(_) => 9,
            Self::EdgeDeadline { .. } => 10,
            Self::Memory(_) => 11,
            Self::DuplicatePipeline => 12,
            Self::DuplicateDevice => 13,
            Self::BadDevice => 14,
            Self::Lease(_) => 15,
            Self::ForeignRowHoldsHardware => 16,
            Self::BadImport => 18,
            Self::TooManyImports => 19,
            Self::UnknownImport => 20,
            Self::UnknownReceive => 21,
            Self::LentLoginCall => 22,
            Self::BadSigner => 23,
            Self::TooManySigners => 24,
            Self::BadExport => 25,
            Self::TooManyExports => 26,
            Self::UnknownExport => 27,
            Self::BadPeer => 28,
            Self::DuplicatePeer => 29,
            Self::BadRow(_) => 30,
            Self::DuplicateRow(_) => 31,
            Self::Neverallow(_) => 32,
            Self::TooManyMsiSlots => 33,
            Self::WakeSetOpen => 34,
            Self::TooManyClasses => 35,
            Self::TooManyTasks => 36,
            Self::TooManyCaps => 37,
            Self::TooManyComponents => 38,
            Self::TooManyInferClients { .. } => 39,
        }
    }
}

/// The kinds of row [`AdmissionError::BadRow`] and
/// [`AdmissionError::DuplicateRow`] name: the ones CAPS.TOML formats 7 and 8 and
/// the newest SCHED.TOML keys added.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RowKind {
    /// A key of `[sched]`: `isolcpus`.
    Sched,
    /// A key of a `[task.NAME]` row: `shadow`, `isolated`, `kmem_kib`, `principal`,
    /// `security_boundary`, `partition_id`, `mem_pages_max`.
    Task,
    /// A `[policy.NAME]` row: name unique per topology, and one row per
    /// Domain and scope.
    Policy,
    /// A `[livepatch.NAME]` row: name unique per topology, one row per blob
    /// and ISA.
    Livepatch,
    /// A `[degrade.NAME]` row: name and level unique per topology, thresholds
    /// that agree with the order of the levels.
    Degrade,
    /// The `[clock]` row: at most one, its TAI-UTC table consistent.
    Clock,
    /// A `[swap.NAME]` row: name unique, and either a partition used by no
    /// other swap or volume row or a plain read-write azvol volume row no
    /// other swap row names.
    Swap,
    /// A `[login.NAME]` row: name unique, at least one key and at most
    /// `LOGIN_KEYS`, no key listed twice in the topology.
    Login,
    /// A `[volume.NAME]` row: name, mount point unique, its partition used by
    /// no other swap or volume row.
    Volume,
    /// A `[guest.NAME]` row: name unique, CPUs and memory present, device
    /// backends named once.
    Guest,
    /// A `[route.NAME]` row: name unique, a destination once per metric, a
    /// gateway of the destination's family.
    Route,
    /// A `[firewall.NAME]` row: name unique, no rule that an earlier one makes
    /// unreachable, ports only with tcp and udp.
    Firewall,
    /// A `[tsn.NAME]` row: name and device unique, window and budget in range.
    Tsn,
    /// A `[fieldbus.NAME]` row: name and device unique, a cycle for EtherCAT
    /// only.
    Fieldbus,
    /// An `[audio.NAME]` row: name and device unique, rate and channels in
    /// range.
    Audio,
    /// A `[device_allow.NAME]` row: name and function unique, a route of
    /// at most `DEVICE_ALLOW_ROUTE_MAX` hops, a reason.
    DeviceAllow,
    /// A `[display.NAME]` row: name and device unique, one primary at most,
    /// a size and a right-angle rotation.
    Display,
    /// A `[user.NAME]` row: name and root unique, root and keystore are
    /// distinct paths.
    User,
    /// A `[key.NAME]` row: name unique, a user exactly when the key is in a
    /// keystore, and that user exists.
    Key,
    /// The `[mission]` row: at most one, a reserve, a task that exists.
    Mission,
    /// The `[pressure_service]` row: at most one, a task that exists, a wait, and rows to end that
    /// exist, are ring 3, not real time, not the service and not the component manager.
    PressureService,
    /// A `[boot_chain.NAME]` row: name and stage unique, stages consecutive
    /// from 0, a digest.
    BootChain,
    /// An `[island.NAME]` row: name, image and mailbox unique, a digest, wake
    /// events named once.
    Island,
    /// An `[activity.NAME]` row: name and task unique, the task exists, a
    /// period exactly for a timer.
    Activity,
    /// A `[numa.NAME]` row: name and node unique, CPUs in one node only.
    Numa,
    /// An `[envelope.NAME]` row: name unique, one row per class and kind, the
    /// class exists.
    Envelope,
    /// The `[rtc]` row: at most one, a device.
    Rtc,
    /// A `[nic.NAME]` row: name, device and address unique, an MTU in range
    /// and a unicast address.
    Nic,
    /// A `[model.NAME]` row: name and bundle hash unique, a hash.
    Model,
    /// A `[usb.NAME]` row: name unique, no row after a catch-all or with the
    /// selector of an earlier one, a `pid` only with a `vid`.
    Usb,
    /// An `[irq_thread.CLASS]` row: a class once, a real-time level, a period in range and a runtime within it, a CPU the machine has,
    /// and a kernel that threads its lines (Kconfig `IRQ_THREADED`).
    IrqThread,
    /// The `[geofence]` row: at most one, naming at least one known position
    /// source.
    Geofence,
    /// A wake source (`thaws`, `wakes`) or a `wake_closure`: rows that exist,
    /// at most `SUSPEND_WAKE_SOURCES`, a closure holding its root.
    Wake,
    /// A `[sensor.NAME]` row: name, part and place unique, a place of the part's kind, a usable address, and a power
    /// monitor's shunt in range.
    Sensor,
}

impl From<VerifyError> for TopologyError {
    fn from(e: VerifyError) -> Self {
        Self::Signature(e)
    }
}

impl From<ParseError> for TopologyError {
    fn from(e: ParseError) -> Self {
        Self::Parse(e)
    }
}

impl From<AdmissionError> for TopologyError {
    fn from(e: AdmissionError) -> Self {
        Self::Admission(e)
    }
}
