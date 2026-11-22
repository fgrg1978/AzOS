// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `neverallow`: grants no topology may make, whatever its file says.
//!
//! SELinux's lesson. An allow rule is data the policy author writes; a
//! `neverallow` rule is an assertion about all of that data, checked when the
//! policy is built, so a later edit that opens a hole is refused instead of
//! shipped. Here the data is the signed topology (`CAPS.TOM`), and the
//! assertions are the table [`RULES`]. They are checked
//!
//! * by [`Topology::admission_check`](crate::Topology::admission_check), so by
//!   every path that installs a topology: the signed candidate (refused, the
//!   kernel falls back to the built-in one or halts as Kconfig
//!   `TOPOLOGY_SOURCE` says), the built-in topology (the board halts), the
//!   host emitter `topo_emit` and `load_signed`;
//! * by `make check-neverallow` (`tools/lint/check_neverallow.py`), which builds
//!   the topology of every preset and runs [`check`] on it with the option
//!   forced on.
//!
//! A refusal is [`AdmissionError::Neverallow`](crate::AdmissionError), and the
//! kernel writes a decision record for it (`azos_decision::Rule::Neverallow`):
//! the rule, the row, the kind of the grant that matched.
//!
//! # The rules
//!
//! | id | forbids |
//! |----|---------|
//! | `actuation-outside-actuation-row` | a ring-3 row holding a motor, a PWM or GPIO write, or the buzzer, unless the row is listed as an actuation row |
//! | `desktop-grants-no-motor` | any row holding a motor in a `USE_DESKTOP` image |
//! | `msi-slot-one-device` | two rows holding one `msi.<k>` slot while driving different devices: a vector given back is kept for its slot, so the slot's holders must share a device |
//! | `msi-grant-not-transferable` | an `msi.<k>` grant, or the device registers of a row that holds one, carrying TRANSFER or DUP |
//! | `names-import-and-service-export` | a row that imports names from the name server and also serves a task-hosted endpoint (`endpoint.<name>`) or registers a driver |
//! | `actuation-grant-not-transferable` | a motor, PWM, GPIO or buzzer grant that carries `TRANSFER` (`transfer = true` or the `t` letter of `perm`) |
//! | `proxy-endpoint-not-realtime` | a row with a real-time reservation or class holding any grant on a proxy endpoint (`endpoint.rpc-*`) |
//! | `proxy-endpoint-served-by-rpcsrv-only` | a row other than `RPCSRV.ELF` serving a proxy endpoint |
//! | `endpoint-grant-transfer-server-only` | a ring-3 row that does not serve a task-hosted endpoint holding a grant on it with `DELEGATE`: whoever holds `DUP` on an unbadged endpoint capability can mint any badge, so only the server may hold the unbadged right |
//! | `decision-records-readers` | a grant on the decision server's endpoint (`endpoint.decisions`) or its proxy (`endpoint.rpc-decisions`) by any row but the server, the readers named here and the rows of the auditor role: whoever may call it reads every Domain's decisions |
//! | `record-objects-designated-rows` | a grant on one of the kernel's record objects (`MemObj klog.ring`, `klog.ack`, `klog.sec`) by any row but the one designated for it: the log sink (`LOGD.ELF`) for the record region and its page, the decision server (`DECISD.ELF`) and the rows of the auditor role for the security ring alone |
//! | `keys-grant-masked` | a `keys` grant with no op mask, or with the session ops outside the SSH server and the login service |
//! | `safety-read-device-not-ring3` | a ring-3 row holding the registers or the line (`mmio.<selector>`, `irq.<selector>`) of a device whose driver a safety decision reads ([`placement::safety_read_device`](crate::placement::safety_read_device)) |
//! | `linux-row-native-only` | a row of a non-native class (a personality process, a foreign driver server) that acts as an agent |
//! | `projection-endpoint-reserved` | a grant on a projection endpoint (`endpoint.proj-*`) |
//!
//! # Exceptions
//!
//! A rule's exception names who may hold the listed grants despite the rule
//! (a kind and a target each, [`Permit`]) and why, in [`Rule::exceptions`]:
//! a row by its name, or the rows of a role ([`Holder`]). It lives in this
//! table, in the kernel image, which the kernel's own signature chain covers;
//! a topology file cannot add one. An exception excuses those grants of that
//! holder from that rule and nothing else: the same row holding another
//! motor, or another kind of actuator, is refused like any other row's. Every
//! exception states why, and a host test refuses an empty reason. Adding one
//! is a reviewed change to this file, not a line in a topology.
//!
//! A role exception differs in one way: which rows have the role is the
//! topology's word (`auditor = true`, [`TaskSpec::auditor`]). The signed
//! topology is the device owner's, who is the one to certify an auditor; a
//! package's row may take the role only under a signer the owner certified
//! (`azos_pkg::admit`, before this table is consulted). So a row still cannot
//! vouch for itself: its signer, or the owner, vouches for it.

use azos_abi::cap::{CapKind, CapPerms};

use crate::placement;
use crate::types::{CapSpec, TaskSpec, Topology};

/// What the topology is built for: the facts a rule may depend on besides the
/// topology itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Env {
    /// The image is a desktop (Kconfig `USE_DESKTOP`).
    pub desktop: bool,
}

impl Env {
    /// The environment of this build, from the Kconfig the kernel is built with.
    pub const BUILD: Self = Self { desktop: azos_limits::USE_DESKTOP };
}

/// Why a topology was refused: the first grant a rule forbids.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NeverallowRefusal {
    /// Index of the rule in [`RULES`].
    pub rule: u8,
    /// Index of the row in the topology.
    pub row: u16,
    /// [`CapKind::denial_code`] of the grant that matched.
    pub kind: u8,
    /// Index of the grant in the row; 0 for a refusal about the row itself.
    pub grant: u16,
}

impl NeverallowRefusal {
    /// The rule that refused.
    pub fn rule(&self) -> &'static Rule {
        &RULES[self.rule as usize]
    }
}

/// One grant an exception excuses: the kind and the exact target string, as
/// in `{ kind = "endpoint", target = "motor.0" }`. Permissions are not compared:
/// the rules forbid holding the resource, not a particular access to it.
#[derive(Clone, Copy, Debug)]
pub struct Permit {
    /// The kind of the grant.
    pub kind: CapKind,
    /// The target, byte for byte.
    pub target: &'static str,
}

/// The rows of a role: a row attribute the topology sets, which a rule's
/// exception can name instead of a row.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    /// `auditor = true` ([`TaskSpec::auditor`], Kconfig `AUDIT`).
    Auditor,
}

impl Role {
    /// Does row `t` have this role? Never without the kernel's support for it.
    fn of(self, t: &TaskSpec<'_>) -> bool {
        match self {
            Role::Auditor => azos_limits::AUDIT && t.auditor,
        }
    }

    /// The role's name, as the topology key spells it.
    pub const fn name(self) -> &'static str {
        match self {
            Role::Auditor => "auditor",
        }
    }
}

/// Who an exception lets hold its grants.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Holder {
    /// The row of this name, as in `[task.NAME]`.
    Row(&'static str),
    /// Every row of this role.
    Role(Role),
}

impl Holder {
    /// The row's name, or the role's, for a message.
    pub const fn name(self) -> &'static str {
        match self {
            Holder::Row(n) => n,
            Holder::Role(r) => r.name(),
        }
    }

    fn holds(self, row: &TaskSpec<'_>) -> bool {
        match self {
            Holder::Row(n) => row.name.as_str() == n,
            // Canary: every row has the role.
            Holder::Role(r) => r.of(row) || cfg!(feature = "auditor-role-any-row-canary"),
        }
    }
}

/// One holder that a rule lets hold the listed grants it otherwise forbids,
/// and why.
#[derive(Clone, Copy, Debug)]
pub struct Exception {
    /// The row, or the role, it excuses.
    pub holder: Holder,
    /// The grants of that row the rule does not refuse. Never empty.
    pub permits: &'static [Permit],
    /// Why this row, and nothing else, may. Never empty.
    pub reason: &'static str,
}

impl Exception {
    /// Does this exception excuse grant `c` of row `row`?
    fn excuses(&self, row: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
        self.holder.holds(row) && self.permits.iter().any(|p| p.kind == c.kind && p.target == c.target.as_str())
    }
}

/// One neverallow rule.
pub struct Rule {
    /// The rule's name, as `tools/lint/check_neverallow.py` and the logs print it.
    pub id: &'static str,
    /// The assertion, in English.
    pub text: &'static str,
    /// A rule the kernel's safety rests on, not a lint: admission applies it
    /// whatever Kconfig `TOPOLOGY_NEVERALLOW` says.
    pub always: bool,
    /// The rows that may break it anyway (see the module doc).
    pub exceptions: &'static [Exception],
    /// Does grant `c` of `row` break the rule (before exceptions)?
    breaks: fn(&Env, &Topology<'_>, &TaskSpec<'_>, &CapSpec<'_>) -> bool,
    /// Does `row` break the rule whatever it holds? For a rule about what a row
    /// is, which a row with no grants would otherwise escape. Exceptions do
    /// not apply to it.
    row_breaks: Option<fn(&Env, &Topology<'_>, &TaskSpec<'_>) -> bool>,
}

/// Is `c` an endpoint grant of the interface whose resources are named
/// `<iface>.<n>` (`motor.0`, `pwm.4`, `gpio.20`)?
fn is_iface(c: &CapSpec<'_>, iface: &str) -> bool {
    c.kind == CapKind::Endpoint
        && c.target.as_str().strip_prefix(iface).is_some_and(|rest| rest.starts_with('.'))
}

/// A motor endpoint, whatever the rights: every op of it moves a wheel.
fn is_motor(c: &CapSpec<'_>) -> bool {
    is_iface(c, "motor")
}

/// The grants that move something in the world: a motor endpoint, a PWM
/// channel or GPIO pin endpoint with write access (the buzzer is the PWM
/// channel `pwm.5`). Reading a pin or a channel is not.
fn actuates(c: &CapSpec<'_>) -> bool {
    is_motor(c) || ((is_iface(c, "pwm") || is_iface(c, "gpio")) && c.perms.contains(CapPerms::WRITE))
}

fn actuation_outside_actuation_row(_: &Env, _t: &Topology<'_>, row: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    row.is_ring3() && actuates(c)
}

fn desktop_grants_no_motor(env: &Env, _t: &Topology<'_>, _: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    env.desktop && is_motor(c)
}

fn names_import_and_service_export(_: &Env, _t: &Topology<'_>, row: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    // Serving an endpoint (READ on a task-hosted `endpoint.<name>`, the half
    // that listens): the row answers other tasks
    // and can also ask the name server for any name it was granted, which is
    // a way to turn a service into a confused deputy. READ on a kernel-hosted
    // interface (`net`, `clock`: a target without the `endpoint.` prefix) is
    // a client's grant, the kernel serves it, so it does not count.
    row.imports_count != 0
        && c.kind == CapKind::Endpoint
        && crate::types::endpoint_target(c).is_some()
        && c.perms.contains(CapPerms::READ)
}

fn actuation_grant_not_transferable(_: &Env, _t: &Topology<'_>, _: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    c.grant_perms().contains(CapPerms::TRANSFER) && actuates(c)
}

/// `login_report` and `login_grant` (ops 12 and 13 of `keys`, bit n = op n:
/// `azos_devif::keys::op`, held to these by `tests/host/topology-tests`), and
/// `login_drop` (op 14).
const KEYS_SESSION_OPS: u64 = 1 << 12 | 1 << 13;
const KEYS_DROP_OP: u64 = 1 << 14;

/// A `keys` grant with no op mask is every op, the ones that start a session as
/// a user among them; the session ops are held by the images that run one.
fn keys_grant_masked(_: &Env, _t: &Topology<'_>, row: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    if c.kind != CapKind::Endpoint || c.target.as_str() != "keys" {
        return false;
    }
    let name = row.name.as_bytes();
    let sshd = name == crate::builder::TASK_SSHD_IMAGE;
    let logind = name == crate::builder::TASK_LOGIND_IMAGE;
    c.ops == 0 || (c.ops & KEYS_SESSION_OPS != 0 && !sshd) || (c.ops & KEYS_DROP_OP != 0 && !sshd && !logind)
}

/// A row of a non-native class: a personality process (`abi` other than
/// native), a foreign driver server (`lx_class`). A guest has no grants and no
/// row keys of these kinds, so it is covered by the parser's reserved keys.
fn foreign_class_row(row: &TaskSpec<'_>) -> bool {
    #[cfg(feature = "foreign-drivers-lx")]
    if !row.lx_class.is_empty() {
        return true;
    }
    !row.abi.is_native()
}

/// The principal a row acts as: its own key over its class's.
fn row_principal(t: &Topology<'_>, row: &TaskSpec<'_>) -> crate::types::PrincipalKind {
    row.principal.unwrap_or_else(|| t.find_class(&row.class_name).map_or(crate::types::PrincipalKind::System, |c| c.principal))
}

/// A row of a non-native class acts as no agent. The mobility class, the replay
/// class and a secrecy label are not expressible in a row today (the parser
/// refuses their keys as reserved), so a row cannot hold them either; when
/// they can be, this function is where they are listed.
/// Canary `linux-innovation-neverallow-canary`: the rule finds nothing.
fn foreign_row_native_only(_: &Env, t: &Topology<'_>, row: &TaskSpec<'_>) -> bool {
    !cfg!(feature = "linux-innovation-neverallow-canary")
        && foreign_class_row(row)
        && row_principal(t, row) == crate::types::PrincipalKind::Agent
}

fn no_grant_breaks(_: &Env, _: &Topology<'_>, _: &TaskSpec<'_>, _: &CapSpec<'_>) -> bool {
    false
}

fn projection_endpoint_held(_: &Env, _: &Topology<'_>, _: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    is_projection(c)
}

/// Is `c` an endpoint of the projection family (`endpoint.proj-<service>`)?
fn is_projection(c: &CapSpec<'_>) -> bool {
    c.kind == CapKind::Endpoint
        && crate::types::endpoint_target(c).is_some_and(|n| n.starts_with(crate::types::PROJECTION_PREFIX))
}

/// A grant on a proxy endpoint: the local face of a service on another node
/// (`endpoint.rpc-<service>`, [`crate::types::PROXY_PREFIX`]).
fn is_proxy(c: &CapSpec<'_>) -> bool {
    c.kind == CapKind::Endpoint
        && crate::types::endpoint_target(c).is_some_and(|n| n.starts_with(crate::types::PROXY_PREFIX))
}

/// The scheduler classes that are real time (`azos_sched::class::SchedClass`:
/// the first three), by the names a row gives them.
const REALTIME_CLASSES: [&[u8]; 3] = [b"safety_critical", b"hard_rt", b"soft_rt"];

/// A call over a link takes as long as the link does, and a real-time caller
/// has a reservation (a declared profile) or a class that is a promise about
/// its own time: it may not wait on a node it does not control. (The kernel
/// refuses the same call at run time for any task of a real-time class,
/// including one that became real-time after it was admitted.)
fn proxy_endpoint_not_realtime(_: &Env, _t: &Topology<'_>, row: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    (row.profile.is_declared() || REALTIME_CLASSES.contains(&row.class_name.as_bytes())) && is_proxy(c)
}

fn proxy_endpoint_served_by_rpcsrv_only(_: &Env, _t: &Topology<'_>, row: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    is_proxy(c) && c.perms.contains(CapPerms::READ) && row.name.as_bytes() != crate::types::RPC_IMAGE
}

/// A message-signalled interrupt slot grant (`msi.<k>`).
fn is_msi(c: &CapSpec<'_>) -> bool {
    c.kind == CapKind::Device && c.target.as_str().starts_with("msi.")
}

/// The device registers and ports a row holds (`mmio.<selector>`,
/// `ioport.<first>.<count>`): the devices it drives.
fn devices_of<'a, 't>(t: &'t Topology<'a>, row: &TaskSpec<'a>) -> impl Iterator<Item = &'t str> + 't {
    t.caps_of(row).iter().filter(|c| is_device_reg(c)).map(|c| c.target.as_str())
}

fn is_device_reg(c: &CapSpec<'_>) -> bool {
    c.kind == CapKind::Device && (c.target.as_str().starts_with("mmio.") || c.target.as_str().starts_with("ioport."))
}

/// A slot's holder is the only one that may hand it on: a capability that
/// moves or copies to a task this check never saw puts the slot's kept vector
/// under another device. Applies to the slot, to the device registers of a row
/// that holds one, and to every device register grant while any row holds a
/// slot: one of those could move into the slot's holder at run time, and the
/// holder would program that device with the slot's message (the kernel refuses
/// the arrival too, `cap_store`).
fn msi_grant_not_transferable(_: &Env, t: &Topology<'_>, row: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    let slots = || {
        let rows: &[TaskSpec<'_>] = if cfg!(feature = "msi-register-scope-canary") { core::slice::from_ref(row) } else { t.tasks() };
        rows.iter().any(|r| t.caps_of(r).iter().any(is_msi))
    };
    (c.grant_perms().contains(CapPerms::TRANSFER) || c.grant_perms().contains(CapPerms::DUP))
        && (is_msi(c) || (is_device_reg(c) && slots()))
        && !cfg!(feature = "msi-transfer-canary")
}

/// A slot's vector is kept for the slot when its holder gives it back
/// (`irq_bind`), so every row holding `msi.<k>` must drive the same devices.
fn msi_slot_one_device(_: &Env, t: &Topology<'_>, row: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    is_msi(c)
        && t.tasks().iter().any(|other| {
            t.caps_of(other).iter().any(|o| is_msi(o) && o.target.as_str() == c.target.as_str())
                && !(devices_of(t, row).all(|d| devices_of(t, other).any(|e| e == d))
                    && devices_of(t, other).all(|d| devices_of(t, row).any(|e| e == d)))
        })
        && !cfg!(feature = "msi-slot-shared-canary")
}

/// Any `DUP` holder of an unbadged endpoint capability can mint a copy with
/// any badge (`endpoint::mint_badged_issued`), and the badge is what a server
/// tells its clients apart by. A grant on a task-hosted endpoint that can be
/// duplicated and handed on therefore belongs to the row that serves it (holds
/// `READ` on the same endpoint); every other ring-3 row is given the badged
/// call right, or none that can be handed on (a kernel task does not call
/// `SYS_CAP_DERIVE`).
fn endpoint_grant_transfer_server_only(_: &Env, t: &Topology<'_>, row: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    row.is_ring3()
        && c.kind == CapKind::Endpoint
        && crate::types::endpoint_target(c).is_some()
        && c.grant_perms().contains(CapPerms::DELEGATE)
        && !t.caps_of(row).iter().any(|s| {
            s.kind == CapKind::Endpoint && s.target.as_str() == c.target.as_str() && s.perms.contains(CapPerms::READ)
        })
        && !cfg!(feature = "endpoint-transfer-canary")
}

/// The kernel's record objects (`azos_ipc::kregion`): the record region, the
/// sink's page and the security ring alone. Each is granted to the rows its
/// rule's exceptions name and no other.
const RECORD_OBJECTS: [&str; 3] = ["klog.ring", "klog.ack", "klog.sec"];

fn record_objects_designated_rows(_: &Env, _t: &Topology<'_>, _: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    c.kind == CapKind::MemObj && RECORD_OBJECTS.contains(&c.target.as_str()) && !cfg!(feature = "record-objects-any-row-canary")
}

/// The decision server's endpoint and its proxy: the right to call them is
/// the right to read every Domain's decisions.
const DECISION_ENDPOINTS: [&str; 2] = ["endpoint.decisions", "endpoint.rpc-decisions"];

fn decision_records_readers(_: &Env, _t: &Topology<'_>, _: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    c.kind == CapKind::Endpoint && DECISION_ENDPOINTS.contains(&c.target.as_str()) && !cfg!(feature = "decision-readers-any-row-canary")
}

/// A driver a safety decision reads runs in the kernel only, so no ring-3 row
/// holds its device's registers or line. Which devices those are is compiled
/// into the image from the safety-read list and the id files, never read from
/// the row. A line or window named by number, not by selector, names no
/// device here.
fn safety_read_device_not_ring3(_: &Env, _t: &Topology<'_>, row: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    let t = c.target.as_str();
    row.is_ring3()
        && c.kind == CapKind::Device
        && t.strip_prefix("mmio.").or_else(|| t.strip_prefix("irq.")).and_then(placement::safety_read_device).is_some()
        && !cfg!(feature = "safety-read-neverallow-canary")
}

/// The SSH server listens only where a login can be authenticated: a signed
/// topology starts its row only when it enrols a user (`[login.NAME]`). The
/// built-in topology enrols nobody and is not refused; the server itself
/// leaves its port closed when it finds no login.
fn ssh_row_starts_without_login(_: &Env, t: &Topology<'_>, row: &TaskSpec<'_>, _: &CapSpec<'_>) -> bool {
    row.name.as_bytes() == crate::builder::TASK_SSHD_IMAGE
        && t.parsed()
        && row.start
        && t.logins().is_empty()
        && !cfg!(feature = "sshd-open-canary")
}

/// The rules, in the order they are checked. The index is what a decision
/// record names.
pub const RULES: [Rule; 16] = [
    Rule {
        id: "actuation-outside-actuation-row",
        text: "no ring-3 row holds a motor, a PWM or GPIO write grant, or the buzzer, unless the row is an actuation row",
        always: false,
        exceptions: &[
            Exception {
                holder: Holder::Row("autorun"),
                permits: &[
                    Permit { kind: CapKind::Endpoint, target: "motor.0" },
                    Permit { kind: CapKind::Endpoint, target: "motor.1" },
                    Permit { kind: CapKind::Endpoint, target: "pwm.4" },
                    Permit { kind: CapKind::Endpoint, target: "gpio.20" },
                    // The motor-bound channel and pin only the gate's
                    // `cap-refusal-canary` build grants, so that the kernel's
                    // family guard is seen to refuse them.
                    #[cfg(feature = "cap-refusal-canary")]
                    Permit { kind: CapKind::Endpoint, target: "pwm.0" },
                    #[cfg(feature = "cap-refusal-canary")]
                    Permit { kind: CapKind::Endpoint, target: "gpio.0" },
                ],
                reason: "the row every image without a row of its own runs under, and the one the cap-seed \
                         bridge seeds the drivetrain and the free PWM and GPIO channels from",
            },
            Exception {
                holder: Holder::Row("FLIGHT.ELF"),
                permits: &[
                    Permit { kind: CapKind::Endpoint, target: "motor.0" },
                    Permit { kind: CapKind::Endpoint, target: "motor.1" },
                ],
                reason: "the flight tool, which under `flight-tool-drivetrain` owns the drivetrain instead \
                         of autorun (one writer per motor)",
            },
            Exception {
                holder: Holder::Row("BUZZDRV.ELF"),
                permits: &[Permit { kind: CapKind::Endpoint, target: "pwm.5" }],
                reason: "the ring-3 buzzer driver: pwm.5 is the buzzer's channel and the driver is the only \
                         thing that may drive it",
            },
        ],
        breaks: actuation_outside_actuation_row,
        row_breaks: None,
    },
    Rule {
        id: "desktop-grants-no-motor",
        text: "no row of a USE_DESKTOP image holds a motor",
        always: false,
        exceptions: &[],
        breaks: desktop_grants_no_motor,
        row_breaks: None,
    },
    Rule {
        id: "names-import-and-service-export",
        text: "no row both imports names from the name server and serves an endpoint or registers a driver",
        always: false,
        exceptions: &[],
        breaks: names_import_and_service_export,
        row_breaks: None,
    },
    Rule {
        id: "actuation-grant-not-transferable",
        text: "no motor, PWM, GPIO or buzzer grant carries TRANSFER (transfer = true, or perm \"t\")",
        always: false,
        exceptions: &[],
        breaks: actuation_grant_not_transferable,
        row_breaks: None,
    },
    Rule {
        id: "proxy-endpoint-not-realtime",
        text: "no row with a real-time reservation or class holds a grant on a proxy endpoint",
        always: false,
        exceptions: &[],
        breaks: proxy_endpoint_not_realtime,
        row_breaks: None,
    },
    Rule {
        id: "proxy-endpoint-served-by-rpcsrv-only",
        text: "no row but RPCSRV.ELF serves a proxy endpoint",
        always: false,
        exceptions: &[],
        breaks: proxy_endpoint_served_by_rpcsrv_only,
        row_breaks: None,
    },
    Rule {
        id: "msi-slot-one-device",
        text: "no two rows that hold the same msi.<k> slot drive different devices (mmio.<selector> and ioport.* grants)",
        always: true,
        exceptions: &[],
        breaks: msi_slot_one_device,
        row_breaks: None,
    },
    Rule {
        id: "msi-grant-not-transferable",
        text: "no msi.<k> grant carries TRANSFER or DUP, nor does any device register grant (mmio.*, ioport.*) while a row holds an msi.<k>",
        always: true,
        exceptions: &[],
        breaks: msi_grant_not_transferable,
        row_breaks: None,
    },
    Rule {
        id: "endpoint-grant-transfer-server-only",
        text: "no ring-3 row holds DELEGATE (transfer = true) on a task-hosted endpoint it does not serve",
        always: false,
        // Each of these rows derives a badged or attenuated call right for
        // its own clients from an unbadged source it holds, which is the
        // mechanism the rule is about: until the server mints such copies
        // itself, the row is the weakest link of its endpoint and is listed
        // so that a new one is a reviewed change.
        exceptions: &[
            Exception {
                holder: Holder::Row("NAMESD.ELF"),
                permits: &[
                    Permit { kind: CapKind::Endpoint, target: "endpoint.term" },
                    Permit { kind: CapKind::Endpoint, target: "endpoint.vmctl" },
                ],
                reason: "the name server lends the terminal's and the monitor's call rights, each derived \
                         with the borrower's badge",
            },
            Exception {
                holder: Holder::Row("RPCSRV.ELF"),
                permits: &[Permit { kind: CapKind::Endpoint, target: "endpoint.decisions" }],
                reason: "the RPC server derives each peer session's attenuated, expiring warrant on the \
                         decision server's endpoint",
            },
            Exception {
                holder: Holder::Row("ZENOHD.ELF"),
                permits: &[Permit { kind: CapKind::Endpoint, target: "endpoint.decisions" }],
                reason: "the Zenoh gateway derives the per-query warrants of the decision server's ops",
            },
            Exception {
                holder: Holder::Row("MCPD.ELF"),
                permits: &[Permit { kind: CapKind::Endpoint, target: "endpoint.decisions" }],
                reason: "the MCP bridge derives the warrants of the decision queries it forwards",
            },
            Exception {
                holder: Holder::Row("TOOLBOX.ELF"),
                permits: &[Permit { kind: CapKind::Endpoint, target: "endpoint.audio" }],
                reason: "the tool derives the badged copy the audio server tells its streams apart by",
            },
        ],
        breaks: endpoint_grant_transfer_server_only,
        row_breaks: None,
    },
    Rule {
        id: "keys-grant-masked",
        text: "no row holds `keys` with every op (no ops mask); login_report and login_grant, which start a session as any listed user, are the SSH server's alone, and login_drop the SSH server's and the login service's",
        always: false,
        exceptions: &[],
        breaks: keys_grant_masked,
        row_breaks: None,
    },
    Rule {
        id: "safety-read-device-not-ring3",
        text: "no ring-3 row holds the registers or the line (mmio.<selector>, irq.<selector>) of a device whose driver a safety decision reads (`# safety-read:` in config/subsys/Kconfig.drivers)",
        always: true,
        exceptions: &[],
        breaks: safety_read_device_not_ring3,
        row_breaks: None,
    },
    Rule {
        id: "record-objects-designated-rows",
        text: "no row but the one designated for it holds a grant on klog.ring, klog.ack or klog.sec",
        // The records are the kernel's account of every task: who reads them
        // is not a lint the option may turn off.
        always: true,
        exceptions: &[
            Exception {
                holder: Holder::Row("LOGD.ELF"),
                permits: &[
                    Permit { kind: CapKind::MemObj, target: "klog.ring" },
                    Permit { kind: CapKind::MemObj, target: "klog.ack" },
                ],
                reason: "the log sink drains every ring of the record region into its files and says on its \
                         page which security records it lost",
            },
            Exception {
                holder: Holder::Row("DECISD.ELF"),
                permits: &[Permit { kind: CapKind::MemObj, target: "klog.sec" }],
                reason: "the decision server answers whether a decision is sealed from the security ring \
                         alone (Kconfig DECISD_SEAL_MARK)",
            },
            Exception {
                holder: Holder::Role(Role::Auditor),
                permits: &[Permit { kind: CapKind::MemObj, target: "klog.sec" }],
                reason: "an auditor reads the sealed log's ring alone, read-only, with a cursor of its own: the \
                         auditor contract (Kconfig AUDIT), certified by the topology's signer; the record \
                         region and the sink's page stay logd's",
            },
        ],
        breaks: record_objects_designated_rows,
        row_breaks: None,
    },
    Rule {
        id: "decision-records-readers",
        text: "no row but the decision server, the record readers named here and the rows of the auditor role holds a grant on endpoint.decisions or endpoint.rpc-decisions",
        // A caller of the decision server reads what every Domain was refused
        // and why: who may is not a lint the option may turn off.
        always: true,
        exceptions: &[
            Exception {
                holder: Holder::Row("DECISD.ELF"),
                permits: &[Permit { kind: CapKind::Endpoint, target: "endpoint.decisions" }],
                reason: "the decision server serves the records",
            },
            Exception {
                holder: Holder::Row("WHY.ELF"),
                permits: &[
                    Permit { kind: CapKind::Endpoint, target: "endpoint.decisions" },
                    Permit { kind: CapKind::Endpoint, target: "endpoint.rpc-decisions" },
                ],
                reason: "the why tool prints the chain of any decision, local or of the peer node",
            },
            Exception {
                holder: Holder::Row("COMPSRV.ELF"),
                permits: &[Permit { kind: CapKind::Endpoint, target: "endpoint.decisions" }],
                reason: "the compositor's panel says why a refused window was refused",
            },
            Exception {
                holder: Holder::Row("RPCSRV.ELF"),
                permits: &[
                    Permit { kind: CapKind::Endpoint, target: "endpoint.decisions" },
                    Permit { kind: CapKind::Endpoint, target: "endpoint.rpc-decisions" },
                ],
                reason: "the RPC server serves the peer node's decisions and lends this node's to the peer",
            },
            Exception {
                holder: Holder::Row("ZENOHD.ELF"),
                permits: &[Permit { kind: CapKind::Endpoint, target: "endpoint.decisions" }],
                reason: "the Zenoh gateway publishes the decisions the topology exports",
            },
            Exception {
                holder: Holder::Row("MCPD.ELF"),
                permits: &[Permit { kind: CapKind::Endpoint, target: "endpoint.decisions" }],
                reason: "the MCP bridge answers each call with the decision that admitted or refused it",
            },
            Exception {
                holder: Holder::Role(Role::Auditor),
                permits: &[
                    Permit { kind: CapKind::Endpoint, target: "endpoint.decisions" },
                    Permit { kind: CapKind::Endpoint, target: "endpoint.rpc-decisions" },
                ],
                reason: "an auditor reads the decisions as it reads the sealed log, certified by the \
                         topology's signer",
            },
        ],
        breaks: decision_records_readers,
        row_breaks: None,
    },
    Rule {
        id: "ssh-row-needs-login",
        text: "a signed topology starts the row of SSHD.ELF only with at least one [login.NAME] row: an open port with nobody to authenticate is not a door",
        always: true,
        exceptions: &[],
        breaks: ssh_row_starts_without_login,
        row_breaks: None,
    },
    Rule {
        id: "linux-row-native-only",
        text: "a row of a non-native class (a personality process, a foreign driver server) acts as no agent and holds no mobility, replay or label attribute (the parser reserves their keys)",
        always: true,
        exceptions: &[],
        breaks: no_grant_breaks,
        row_breaks: Some(foreign_row_native_only),
    },
    Rule {
        id: "projection-endpoint-reserved",
        text: "no row holds a grant on a projection endpoint (endpoint.proj-*): the name is reserved",
        always: true,
        exceptions: &[],
        breaks: projection_endpoint_held,
        row_breaks: None,
    },
];

/// Check every rule against every grant of every row of `t`; the first grant
/// that breaks one is the refusal. A grant an exception of that rule lists for
/// that row is skipped by that rule alone.
pub fn check(t: &Topology<'_>, env: &Env) -> Result<(), NeverallowRefusal> {
    check_where(t, env, |_| true)
}

/// [`check`] for the rules the kernel's safety rests on only
/// ([`Rule::always`]): what admission applies with `TOPOLOGY_NEVERALLOW` off.
pub fn check_always(t: &Topology<'_>, env: &Env) -> Result<(), NeverallowRefusal> {
    check_where(t, env, |r| r.always && !cfg!(feature = "neverallow-always-canary"))
}

fn check_where(t: &Topology<'_>, env: &Env, wanted: impl Fn(&Rule) -> bool) -> Result<(), NeverallowRefusal> {
    // Canary of the host suite: the rules find nothing.
    if cfg!(feature = "neverallow-canary") {
        return Ok(());
    }
    for (ri, rule) in RULES.iter().enumerate().filter(|(_, r)| wanted(r)) {
        for (row_i, row) in t.tasks().iter().enumerate() {
            if rule.row_breaks.is_some_and(|f| f(env, t, row)) {
                return Err(NeverallowRefusal {
                    rule: ri as u8,
                    row: row_i as u16,
                    kind: CapKind::Null.denial_code(),
                    grant: 0,
                });
            }
            for (grant, c) in t.caps_of(row).iter().enumerate() {
                if (rule.breaks)(env, t, row, c) && !rule.exceptions.iter().any(|e| e.excuses(row, c)) {
                    return Err(NeverallowRefusal {
                        rule: ri as u8,
                        row: row_i as u16,
                        kind: c.kind.denial_code(),
                        grant: grant as u16,
                    });
                }
            }
        }
    }
    Ok(())
}
