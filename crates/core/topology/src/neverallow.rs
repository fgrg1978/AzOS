// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Grants no topology may make, whatever its file says. [`Topology::admission_check`](crate::Topology::admission_check) refuses a hit. The decision record is the rule, the row, and the kind.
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
//! | `endpoint-grant-transfer-server-only` | a ring-3 row that does not serve a task-hosted endpoint holding a grant on it with `DUP` or `TRANSFER`: whoever holds `DUP` on an unbadged endpoint capability can mint any badge, so only the server may hold the unbadged right |
//! | `decision-records-readers` | a grant on the decision server's endpoint (`endpoint.decisions`) or its proxy (`endpoint.rpc-decisions`) by any row but the server, the readers named here and the rows of the auditor role: whoever may call it reads every Domain's decisions |
//! | `record-objects-designated-rows` | a grant on one of the kernel's record objects (`MemObj klog.ring`, `klog.ack`, `klog.sec`) by any row but the one designated for it: the log sink (`LOGD.ELF`) for the record region and its page, the decision server (`DECISD.ELF`) and the rows of the auditor role for the security ring alone |
//! | `keys-grant-masked` | a `keys` grant with no op mask, or with the session and console login ops outside the SSH server and the login service |
//! | `safety-read-device-not-ring3` | a ring-3 row holding the registers or the line (`mmio.<selector>`, `irq.<selector>`, `irqs.<selector>`) of a device whose driver a safety decision reads ([`placement::safety_read_device`](crate::placement::safety_read_device)) |
//! | `linux-row-native-only` | a row of a non-native class (a personality process) that acts as an agent |
//! | `projection-endpoint-reserved` | a grant on a projection endpoint (`endpoint.proj-*`) |
//! | `input-regions-designated-rows` | a grant on the input regions (`MemObj input.events`, `input.focus`) by any row but the one designated for it: the terminal server for the console's ring, the input server for the focus page, where the drivers write the stream the server trusts as theirs |
//! | `install-target-installer-only` | a grant on `block.install_target` by any row but the installer's (`INSTALL.ELF`): its holder may have the kernel ask the person for a whole disk |
//! | `agent-row-needs-egress-limit` | a row that acts as an agent whose class has no `[envelope.NAME]` row of kind `egress` below `full`: with none, the effect gate lets the agent's first packet out |
//! | `required-row-system` | a `required = true` row that is not platform code the component manager starts at boot: lazy or not started, kernel-hosted, of a foreign personality, or acting as a service, a user or an agent, or `install = "deferred"` |
//! | `safe-row-minimal-authority` | a `safe = true` row that is not `NAMESD.ELF` or `LOGD.ELF`, or that holds a grant beyond the ones its own row needs |
//! | `pressure-service-holds-only-its-list` | a grant of a row's Domain (`kind = "domain"`, `victim.<ROW>`) held by any row but the `[pressure_service]` task, or by it for a row it does not end, or with rights other than `READ` and `WRITE`; and any other Domain grant of that task |
//! | `pressure-service-needs-reserve` | the row of the `[pressure_service]` task without its own reserve: frames declared `mem = "locked"` and a declared CPU profile, so the policy that frees memory is not stalled by the pressure it resolves |
//! | `bus-actuator-outside-actuation-row` | a ring-3 row that is not an actuation row holding `WRITE` on an I2C or SPI device (`i2c.<bus>.<address>`, `spi.<bus>.<chip select>`) the topology marks `class = "actuator"` on any grant: the mark belongs to the device, so a row that lists it without the mark is refused too |
//! | `device-allow-not-on-certifiable` | a `[device_allow.NAME]` row in a build without Kconfig `TOPOLOGY_DEVICE_ALLOW` (certifiable, separation static, confidential): no function there may master the bus unconfined |
//! | `net-grant-stays` | a network grant (`kind = "net"`) carrying `DUP` or `TRANSFER`: the authority stays in the row it was given to |
//! | `trace-readers` | a trace grant (`kind = "log"`) that reads past the holder's own Domain, the whole machine's (`trace`) or another row's (`trace.<ROW>`), by any row but the tracing tool: a reader of a trace sees each task's syscalls with their arguments |
//! | `ssh-row-starts-no-shell` | a grant on `SH.ELF` or `LOGIND.ELF` in the row of `SSHD.ELF`: those images hold rights the server's users do not have, and the kernel asks who came in only of what the server starts itself |
//! | `root-directory-named-rows` | a grant on `/` by any row but the ones named here, each with its reason: every other program reads its own directories and what it is lent |
//! | `usb-names-named-rows` | a grant on the view that names the USB devices (`MemObj inspect.usb`) by any row but the terminal server, the login service and the SSH server, which ask an administrator about a device: the maker, the product and the numbers of what a person plugs in say who that person is |
//!
//! An exception lives in this table, in the kernel image. A topology file cannot add one. It excuses those grants of that holder from that rule only.
//! A role (`auditor = true`) is the topology's word. A package row takes it only under a signer the owner certified, before this table. A row cannot vouch for itself.

use azos_abi::cap::{CapKind, CapPerms};

use crate::placement;
use crate::types::{CapSpec, TaskSpec, Topology};

/// What the topology is built for: the facts a rule may depend on besides the
/// topology itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Env {
    /// The image is a desktop (Kconfig `USE_DESKTOP`).
    pub desktop: bool,
    /// The build takes no `[device_allow.NAME]` row (Kconfig `TOPOLOGY_DEVICE_ALLOW` off, as in a certifiable build).
    pub certifiable: bool,
}

impl Env {
    /// The environment of this build, from the Kconfig the kernel is built with.
    pub const BUILD: Self = Self {
        desktop: azos_limits::USE_DESKTOP,
        certifiable: !azos_limits::TOPOLOGY_DEVICE_ALLOW,
    };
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
    /// A rule the kernel's safety rests on, not a lint: what
    /// [`check_always`] applies.
    pub always: bool,
    /// The rows that may break it anyway (see the module doc).
    pub exceptions: &'static [Exception],
    /// Does grant `c` of `row` break the rule (before exceptions)?
    breaks: fn(&Env, &Topology<'_>, &TaskSpec<'_>, &CapSpec<'_>) -> bool,
    /// Does `row` break the rule whatever it holds? For a rule about what a row
    /// is, which a row with no grants would otherwise escape. Exceptions do
    /// not apply to it.
    row_breaks: Option<fn(&Env, &Topology<'_>, &TaskSpec<'_>) -> bool>,
    /// Does the topology break the rule through a table that is no row's grant (the `[device_allow.NAME]` rows)?
    /// Exceptions do not apply to it; the refusal names row 0.
    table_breaks: Option<fn(&Env, &Topology<'_>) -> bool>,
}

/// Is `c` an endpoint grant of the interface whose resources are named
/// `<iface>.<n>` (`motor.0`, `pwm.6`, `gpio.22`)?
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

fn actuation_grant_not_transferable(_: &Env, t: &Topology<'_>, _: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    hands_on(c) && (actuates(c) || is_actuator_device(t, c))
}

/// A grant of an I2C or SPI device the topology marks as an actuator (`class = "actuator"` on any grant of it).
fn is_actuator_device(t: &Topology<'_>, c: &CapSpec<'_>) -> bool {
    c.is_bus_device() && t.bus_device_is_actuator(c.target.as_bytes())
}

/// Is `row` one of the rows that actuate (the holders [`RULES`] excuses the actuation grants of)?
pub fn is_actuation_row(row: &TaskSpec<'_>) -> bool {
    ACTUATION_ROWS.iter().any(|e| e.holder.holds(row))
}

fn bus_actuator_outside_actuation_row(_: &Env, t: &Topology<'_>, row: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    if cfg!(feature = "bus-actuator-ignored-canary") {
        return false;
    }
    row.is_ring3() && c.perms.contains(CapPerms::WRITE) && is_actuator_device(t, c) && !is_actuation_row(row)
}

/// `login_report` and `login_grant` (ops 12 and 13 of `keys`, bit n = op n:
/// `azos_devif::keys::op`, held to these by `tests/host/topology-tests`), and
/// `login_drop` (op 14). `login_confirm` (op 24) is the SSH server's too. `login`, `first_user`, `ssh_key` and `device_answer` (ops 11 and 18 to 20) are the login service's alone, but
/// for `device_answer` in a build whose SSH server takes it (Kconfig `SSHD_USB_APPROVE`).
const KEYS_SESSION_OPS: u64 = 1 << 12 | 1 << 13 | 1 << 24;
const KEYS_DROP_OP: u64 = 1 << 14;
const KEYS_CONSOLE_OPS: u64 = 1 << 11 | 1 << 18 | 1 << 19 | 1 << 20;
const KEYS_DEVICE_OP: u64 = 1 << 20;

/// A `keys` grant with no op mask is every op, the ones that start a session as
/// a user among them; the session ops are held by the images that run one.
fn keys_grant_masked(_: &Env, _t: &Topology<'_>, row: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    if c.kind != CapKind::Endpoint || c.target.as_str() != "keys" {
        return false;
    }
    !keys_ops_fit(row.name.as_bytes(), c.ops, azos_limits::SSHD_USB_APPROVE)
}

/// May the row of `image` hold `keys` with these ops? `ssh_answers`: the SSH server takes an administrator's answer about a USB device.
pub fn keys_ops_fit(image: &[u8], ops: u64, ssh_answers: bool) -> bool {
    let sshd = image == crate::builder::TASK_SSHD_IMAGE;
    let logind = image == crate::builder::TASK_LOGIND_IMAGE;
    let console = ops & KEYS_CONSOLE_OPS;
    ops != 0
        && (ops & KEYS_SESSION_OPS == 0 || sshd)
        && (ops & KEYS_DROP_OP == 0 || sshd || logind)
        && (console == 0 || logind || sshd && ssh_answers && console == KEYS_DEVICE_OP)
}

/// A row of a non-native class: a personality process (`abi` other than
/// native). A guest has no grants and no
/// row keys of these kinds, so it is covered by the parser's reserved keys.
fn non_native_row(row: &TaskSpec<'_>) -> bool {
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
        && non_native_row(row)
        && row_principal(t, row) == crate::types::PrincipalKind::Agent
}

fn no_grant_breaks(_: &Env, _: &Topology<'_>, _: &TaskSpec<'_>, _: &CapSpec<'_>) -> bool {
    false
}

fn safe_row_holds_grant(_: &Env, _: &Topology<'_>, row: &TaskSpec<'_>, _: &CapSpec<'_>) -> bool {
    row.safe
}

fn safe_row_not_listed(_: &Env, _: &Topology<'_>, row: &TaskSpec<'_>) -> bool {
    row.safe && !crate::types::SAFE_MODE_ROWS.contains(&row.name.as_bytes())
}

/// The task a `[pressure_service]` row names holds a memory reservation and a CPU one in its own
/// row. Canary `pressure-reserve-skipped-canary`: the rule finds nothing.
fn pressure_service_without_reserve(_: &Env, t: &Topology<'_>, row: &TaskSpec<'_>) -> bool {
    !cfg!(feature = "pressure-reserve-skipped-canary")
        && t.pressure_service().is_some_and(|p| p.task == row.name)
        && !(row.mem_locked && row.mem_pages != 0 && row.profile.is_declared())
}

/// A boot waits for a required row, so no code but the platform's may be one, and none a package fills later: until it is filled
/// the boot is never confirmed, and the package's row then replaces this one without the requirement.
fn required_row_not_system(_: &Env, t: &Topology<'_>, row: &TaskSpec<'_>) -> bool {
    row.required
        && (row.lazy
            || (row.install == crate::install::InstallMode::Deferred && !cfg!(feature = "required-deferred-admitted-canary"))
            || !crate::builder::manager_starts(row)
            || non_native_row(row)
            || row_principal(t, row) != crate::types::PrincipalKind::System)
}

/// The authority to end a Domain is a `Cap<Domain>` with `READ|WRITE` on `victim.<ROW>`, and only the `[pressure_service]`
/// task holds one, for the rows its `terminates` list names. Canary `pressure-grant-any-domain-canary`: the rule finds nothing.
fn pressure_service_grant_off_list(_: &Env, t: &Topology<'_>, row: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    if c.kind != CapKind::Domain || cfg!(feature = "pressure-grant-any-domain-canary") {
        return false;
    }
    let service = t.pressure_service().filter(|p| p.task == row.name);
    let Some(target) = c.target.as_str().strip_prefix(crate::types::VICTIM_PREFIX) else {
        return service.is_some();
    };
    let on_list = service.is_some_and(|p| p.terminates().iter().any(|n| n.as_bytes() == target.as_bytes()));
    !(on_list && c.perms == CapPerms::RW && !c.transfer)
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
pub(crate) const REALTIME_CLASSES: [&[u8]; 3] = [b"safety_critical", b"hard_rt", b"soft_rt"];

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
    hands_on(c)
        && (is_msi(c) || (is_device_reg(c) && slots()))
        && !cfg!(feature = "msi-transfer-canary")
}

/// The network authority opens a port or dials in its row's name: a copy in another Domain would do it unseen by the row that
/// was reviewed. What it makes (a connection, a port) may be handed on.
fn net_grant_leaves(_: &Env, _t: &Topology<'_>, _row: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    c.kind == CapKind::Net && hands_on(c)
}

/// The one trace a row may hold with no exception: that of its own Domain. A row's own name is not it, since another user may
/// run the same row.
const OWN_TRACE: &str = "trace.self";

fn trace_past_own_domain(_: &Env, _t: &Topology<'_>, _row: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    c.kind == CapKind::Log && c.target.as_str() != OWN_TRACE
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

/// The grant can be duplicated or moved: either half of `DELEGATE` is enough.
fn hands_on(c: &CapSpec<'_>) -> bool {
    c.grant_perms().intersection(CapPerms::DELEGATE) != CapPerms::NONE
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
        && hands_on(c)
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

/// The input regions (`azos_ipc::kregion`): the console's event ring and the focus page that holds the stream the input server takes for the drivers'. A row that maps the page can forge any key and the Secure Attention chord.
const INPUT_REGIONS: [&str; 2] = ["input.events", "input.focus"];

/// The right to ask a person for a whole disk.
const INSTALL_TARGET: &str = "block.install_target";

fn install_target_installer_only(_: &Env, _t: &Topology<'_>, _: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    c.kind == CapKind::Endpoint && c.target.as_str() == INSTALL_TARGET && !cfg!(feature = "install-target-any-row-canary")
}

fn input_regions_designated_rows(_: &Env, _t: &Topology<'_>, _: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    c.kind == CapKind::MemObj && INPUT_REGIONS.contains(&c.target.as_str()) && !cfg!(feature = "input-regions-any-row-canary")
}

fn agent_row_without_egress_limit(_: &Env, t: &Topology<'_>, row: &TaskSpec<'_>) -> bool {
    row_principal(t, row) == crate::types::PrincipalKind::Agent
        && t.effect_ceiling(row.class_name.as_bytes(), crate::types::EffectKind::Egress) == crate::types::Envelope::Full
        && !cfg!(feature = "agent-envelope-canary")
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
        && t.strip_prefix("mmio.").or_else(|| t.strip_prefix("irq.")).or_else(|| t.strip_prefix("irqs.")).and_then(placement::safety_read_device).is_some()
        && !cfg!(feature = "safety-read-neverallow-canary")
}

/// The SSH server may ship with no key only where its port stays closed until an
/// administrator adds one: at the console (`CONSOLE_FIRST_USER`). In any other
/// build a signed topology that starts its row enrols a user (`[login.NAME]`).
/// The built-in topology enrols nobody and is not refused; the server itself
/// leaves its port closed while nobody has a key.
fn ssh_row_starts_without_login(_: &Env, t: &Topology<'_>, row: &TaskSpec<'_>, _: &CapSpec<'_>) -> bool {
    row.name.as_bytes() == crate::builder::TASK_SSHD_IMAGE
        && t.parsed()
        && row.start
        && t.logins().is_empty()
        && !azos_limits::CONSOLE_FIRST_USER
        && !cfg!(feature = "sshd-open-canary")
}

/// What the SSH server never starts: the shell's own grants start the power tool, and the login service's open a session at the
/// console, so a user let in by key would reach either past [`builder::SSH_ADMIN_IMAGES`](crate::builder::SSH_ADMIN_IMAGES).
const NOT_OVER_SSH: [&[u8]; 2] = [crate::builder::TASK_SH_IMAGE, crate::builder::TASK_LOGIND_IMAGE];

fn ssh_row_starts_a_shell(_: &Env, _t: &Topology<'_>, row: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    row.name.as_bytes() == crate::builder::TASK_SSHD_IMAGE && c.kind == CapKind::Node && NOT_OVER_SSH.contains(&c.target.as_bytes())
}

/// The view that names the USB devices.
fn usb_names_held(_: &Env, _t: &Topology<'_>, _row: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    c.kind == CapKind::MemObj && c.target.as_str() == "inspect.usb" && !cfg!(feature = "usb-names-any-row-canary")
}

const fn asks_about_usb(row: &'static str, reason: &'static str) -> Exception {
    Exception { holder: Holder::Row(row), permits: &[Permit { kind: CapKind::MemObj, target: "inspect.usb" }], reason }
}

/// The root directory, however many slashes spell it.
fn root_directory_held(_: &Env, _t: &Topology<'_>, _row: &TaskSpec<'_>, c: &CapSpec<'_>) -> bool {
    let path = c.target.as_bytes();
    c.kind == CapKind::Node && !path.is_empty() && path.iter().all(|&b| b == b'/')
}

const fn holds_the_root(row: &'static str, reason: &'static str) -> Exception {
    Exception { holder: Holder::Row(row), permits: &[Permit { kind: CapKind::Node, target: "/" }], reason }
}

/// The rows that read from `/` down. A row leaves this list when its program gets the files and folders a person names from
/// whoever starts it.
const ROOT_ROWS: &[Exception] = &[
    holds_the_root("SH.ELF", "the shell opens every path a person types, and lends from it"),
    holds_the_root("COREUTIL.ELF", "its commands take folders of two volumes, and / itself, by name"),
    holds_the_root("TOOLBOX.ELF", "ls lists any folder a person names, / among them"),
    #[cfg(feature = "uutils-root-canary")]
    holds_the_root("CAT.ELF", "the canary that gives it back the root it was lent"),
    #[cfg(feature = "uutils-root-canary")]
    holds_the_root("UUTILS.ELF", "the canary that gives it back the root it was lent"),
    holds_the_root("RG.ELF", "it searches beneath any folder a person names"),
    holds_the_root("FD.ELF", "it searches beneath any folder a person names"),
    holds_the_root("KIBI.ELF", "the editor opens the file its argument names"),
    holds_the_root("autorun", "it hosts the program CONFIG.INI names, whose files are not known here"),
    #[cfg(feature = "ipc-endpoint-canary")]
    holds_the_root("ABICHILD.ELF", "a child of the conformance tests opens the files they made"),
    #[cfg(feature = "linux-abi-test")]
    holds_the_root("LXHELLO.ELF", "a POSIX test program resolves its paths from /"),
    #[cfg(feature = "linux-threads-test")]
    holds_the_root("LXTHR.ELF", "a POSIX test program resolves its paths from /"),
];

/// The rows that actuate: the holders the rule on actuation grants excuses. What an "actuation row" is, for every rule that
/// says so.
const ACTUATION_ROWS: &[Exception] = &[
    Exception {
        holder: Holder::Row("autorun"),
        permits: &[
            Permit { kind: CapKind::Endpoint, target: "motor.0" },
            Permit { kind: CapKind::Endpoint, target: "motor.1" },
            Permit { kind: CapKind::Endpoint, target: "pwm.6" },
            Permit { kind: CapKind::Endpoint, target: "gpio.22" },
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
];

/// The rules, in the order they are checked. The index is what a decision
/// record names.
pub const RULES: [Rule; 30] = [
    Rule {
        id: "actuation-outside-actuation-row",
        text: "no ring-3 row holds a motor, a PWM or GPIO write grant, or the buzzer, unless the row is an actuation row",
        always: false,
        exceptions: ACTUATION_ROWS,
        breaks: actuation_outside_actuation_row,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "desktop-grants-no-motor",
        text: "no row of a USE_DESKTOP image holds a motor",
        always: false,
        exceptions: &[],
        breaks: desktop_grants_no_motor,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "names-import-and-service-export",
        text: "no row both imports names from the name server and serves an endpoint or registers a driver",
        always: false,
        exceptions: &[],
        breaks: names_import_and_service_export,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "actuation-grant-not-transferable",
        text: "no motor, PWM, GPIO or buzzer grant carries DUP or TRANSFER (transfer = true, or perm \"d\" or \"t\")",
        always: false,
        exceptions: &[],
        breaks: actuation_grant_not_transferable,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "proxy-endpoint-not-realtime",
        text: "no row with a real-time reservation or class holds a grant on a proxy endpoint",
        always: false,
        exceptions: &[],
        breaks: proxy_endpoint_not_realtime,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "proxy-endpoint-served-by-rpcsrv-only",
        text: "no row but RPCSRV.ELF serves a proxy endpoint",
        always: false,
        exceptions: &[],
        breaks: proxy_endpoint_served_by_rpcsrv_only,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "msi-slot-one-device",
        text: "no two rows that hold the same msi.<k> slot drive different devices (mmio.<selector> and ioport.* grants)",
        always: true,
        exceptions: &[],
        breaks: msi_slot_one_device,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "msi-grant-not-transferable",
        text: "no msi.<k> grant carries TRANSFER or DUP, nor does any device register grant (mmio.*, ioport.*) while a row holds an msi.<k>",
        always: true,
        exceptions: &[],
        breaks: msi_grant_not_transferable,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "endpoint-grant-transfer-server-only",
        text: "no ring-3 row holds DUP or TRANSFER (transfer = true, or perm \"d\" or \"t\") on a task-hosted endpoint it does not serve",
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
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "keys-grant-masked",
        text: "no row holds `keys` with every op (no ops mask); login_report and login_grant, which start a session as any listed user, are the SSH server's alone, login_drop the SSH server's and the login service's, and login, first_user, ssh_key and device_answer the login service's alone, but for device_answer of the SSH server with SSHD_USB_APPROVE",
        always: false,
        exceptions: &[],
        breaks: keys_grant_masked,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "safety-read-device-not-ring3",
        text: "no ring-3 row holds the registers or the line (mmio.<selector>, irq.<selector>, irqs.<selector>) of a device whose driver a safety decision reads (`# safety-read:` in config/subsys/Kconfig.drivers)",
        always: true,
        exceptions: &[],
        breaks: safety_read_device_not_ring3,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "record-objects-designated-rows",
        text: "no row but the one designated for it holds a grant on klog.ring, klog.ack or klog.sec",
        // The records are the kernel's account of every task: who reads them
        // is a safety rule, not a lint.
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
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "decision-records-readers",
        text: "no row but the decision server, the record readers named here and the rows of the auditor role holds a grant on endpoint.decisions or endpoint.rpc-decisions",
        // A caller of the decision server reads what every Domain was refused
        // and why: who may is a safety rule, not a lint.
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
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "ssh-row-needs-login",
        text: "a signed topology starts the row of SSHD.ELF with no key (no [login.NAME] row) only in a build whose SSH port stays closed until an administrator adds a public key at the console (CONSOLE_FIRST_USER)",
        always: true,
        exceptions: &[],
        breaks: ssh_row_starts_without_login,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "linux-row-native-only",
        text: "a row of a non-native class (a personality process) acts as no agent and holds no mobility, replay or label attribute (the parser reserves their keys)",
        always: true,
        exceptions: &[],
        breaks: no_grant_breaks,
        table_breaks: None,
        row_breaks: Some(foreign_row_native_only),
    },
    Rule {
        id: "projection-endpoint-reserved",
        text: "no row holds a grant on a projection endpoint (endpoint.proj-*): the name is reserved",
        always: true,
        exceptions: &[],
        breaks: projection_endpoint_held,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "input-regions-designated-rows",
        text: "no row but the one designated for it holds a grant on input.events (the terminal server) or input.focus (the input server)",
        always: true,
        exceptions: &[
            Exception {
                holder: Holder::Row("TERMD.ELF"),
                permits: &[Permit { kind: CapKind::MemObj, target: "input.events" }],
                reason: "the terminal server drains the console's event ring and moves its tail",
            },
            Exception {
                holder: Holder::Row("INPUTD.ELF"),
                permits: &[Permit { kind: CapKind::MemObj, target: "input.focus" }],
                reason: "the input server writes the focus word and consumes the stream the drivers write on the same page",
            },
        ],
        breaks: input_regions_designated_rows,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "agent-row-needs-egress-limit",
        text: "a row that acts as an agent has an [envelope.NAME] row of kind egress below full for its class",
        always: true,
        exceptions: &[],
        breaks: no_grant_breaks,
        table_breaks: None,
        row_breaks: Some(agent_row_without_egress_limit),
    },
    Rule {
        id: "safe-row-minimal-authority",
        text: "a row with `safe = true` is the name server or the log sink and holds only the grants those rows need to run: nothing that actuates, releases the e-stop, changes power, writes the configuration or writes an image",
        always: true,
        exceptions: &[
            Exception {
                holder: Holder::Row("NAMESD.ELF"),
                permits: &[
                    Permit { kind: CapKind::Endpoint, target: "endpoint.names" },
                    Permit { kind: CapKind::Endpoint, target: "endpoint.term" },
                    Permit { kind: CapKind::Endpoint, target: "endpoint.vmctl" },
                    Permit { kind: CapKind::MemObj, target: "inspect.names" },
                ],
                reason: "the name server serves the names and lends the call right on the endpoints it brokers",
            },
            Exception {
                holder: Holder::Row("LOGD.ELF"),
                permits: &[
                    Permit { kind: CapKind::MemObj, target: "klog.ring" },
                    Permit { kind: CapKind::MemObj, target: "klog.ack" },
                    Permit { kind: CapKind::Node, target: "/fat/LOG" },
                ],
                reason: "the log sink drains the record region into its files in its own directory of the volume",
            },
        ],
        breaks: safe_row_holds_grant,
        table_breaks: None,
        row_breaks: Some(safe_row_not_listed),
    },
    Rule {
        id: "pressure-service-needs-reserve",
        text: "the task a `[pressure_service]` row names has its own reserve in its row: locked frames (`mem = \"locked\"` with `mem_pages`) and a CPU profile, so the service that frees memory or CPU is not stalled by the pressure it resolves",
        always: false,
        exceptions: &[],
        breaks: no_grant_breaks,
        table_breaks: None,
        row_breaks: Some(pressure_service_without_reserve),
    },
    Rule {
        id: "required-row-system",
        text: "a row with `required = true`, which can hold back the confirmation of a boot, is platform code the component manager starts at boot",
        always: true,
        exceptions: &[],
        breaks: no_grant_breaks,
        table_breaks: None,
        row_breaks: Some(required_row_not_system),
    },
    Rule {
        id: "install-target-installer-only",
        text: "no row but the installer's holds block.install_target",
        always: true,
        exceptions: &[
            Exception {
                holder: Holder::Row("INSTALL.ELF"),
                permits: &[Permit { kind: CapKind::Endpoint, target: INSTALL_TARGET }],
                reason: "the installer writes the system on a disk the person at the machine names (Kconfig BLK_INSTALL_TARGET)",
            },
            #[cfg(feature = "disk-install-row")]
            Exception {
                holder: Holder::Row("autorun"),
                permits: &[Permit { kind: CapKind::Endpoint, target: INSTALL_TARGET }],
                reason: "the gate's row that stands in for the installer",
            },
        ],
        breaks: install_target_installer_only,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "bus-actuator-outside-actuation-row",
        text: "no ring-3 row that is not an actuation row holds a write grant on an I2C or SPI device the topology marks as an actuator",
        always: true,
        exceptions: &[],
        breaks: bus_actuator_outside_actuation_row,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "device-allow-not-on-certifiable",
        text: "a build without TOPOLOGY_DEVICE_ALLOW lists no PCI function that may master the bus unconfined",
        always: true,
        exceptions: &[],
        breaks: |_, _, _, _| false,
        table_breaks: Some(device_allow_on_certifiable),
        row_breaks: None,
    },
    Rule {
        id: "pressure-service-holds-only-its-list",
        text: "the only Domain grants of a row are the `victim.<ROW>` ones of the `[pressure_service]` task, `READ|WRITE` and not to be handed on, one for each row its `terminates` list names: the right to end a Domain is not held by any other row, and the service holds no other Domain",
        always: false,
        exceptions: &[],
        breaks: pressure_service_grant_off_list,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "net-grant-stays",
        text: "no network grant (kind net) carries DUP or TRANSFER",
        always: true,
        exceptions: &[],
        breaks: net_grant_leaves,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "trace-readers",
        text: "no row but the tracing tool holds a trace grant (kind log) past its own Domain's (trace.self)",
        always: true,
        exceptions: &[Exception {
            holder: Holder::Row("TRACECTL.ELF"),
            permits: &[Permit { kind: CapKind::Log, target: "trace" }],
            reason: "the tracing tool is the one reader of the machine's rings and sets what they record",
        }],
        breaks: trace_past_own_domain,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "ssh-row-starts-no-shell",
        text: "the row of SSHD.ELF holds no grant on SH.ELF or LOGIND.ELF: what the shell and the login service may start or open is not for whoever comes in by key",
        always: true,
        exceptions: &[],
        breaks: ssh_row_starts_a_shell,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "root-directory-named-rows",
        text: "no row but the ones this table names holds the root directory: a program reads its own directories and what it is lent",
        always: true,
        exceptions: ROOT_ROWS,
        breaks: root_directory_held,
        table_breaks: None,
        row_breaks: None,
    },
    Rule {
        id: "usb-names-named-rows",
        text: "no row but the terminal server, the login service and the SSH server holds inspect.usb, which says the maker, the product and the numbers of every USB device",
        always: true,
        exceptions: &[
            asks_about_usb("TERMD.ELF", "its prompt asks an administrator about a device that waits"),
            asks_about_usb("LOGIND.ELF", "it takes the administrator's answer about that device"),
            asks_about_usb("SSHD.ELF", "an administrator may answer over SSH (Kconfig SSHD_USB_APPROVE)"),
        ],
        breaks: usb_names_held,
        table_breaks: None,
        row_breaks: None,
    },
];

fn device_allow_on_certifiable(env: &Env, t: &Topology<'_>) -> bool {
    env.certifiable && !t.device_allows().is_empty()
}

/// Check every rule against every grant of every row of `t`; the first grant
/// that breaks one is the refusal. A grant an exception of that rule lists for
/// that row is skipped by that rule alone.
pub fn check(t: &Topology<'_>, env: &Env) -> Result<(), NeverallowRefusal> {
    check_where(t, env, |_| true)
}

/// [`check`] for the rules the kernel's safety rests on only
/// ([`Rule::always`]).
pub fn check_always(t: &Topology<'_>, env: &Env) -> Result<(), NeverallowRefusal> {
    check_where(t, env, |r| r.always && !cfg!(feature = "neverallow-always-canary"))
}

fn check_where(t: &Topology<'_>, env: &Env, wanted: impl Fn(&Rule) -> bool) -> Result<(), NeverallowRefusal> {
    // Canary of the host suite: the rules find nothing.
    if cfg!(feature = "neverallow-canary") {
        return Ok(());
    }
    for (ri, rule) in RULES.iter().enumerate().filter(|(_, r)| wanted(r)) {
        if rule.table_breaks.is_some_and(|f| f(env, t)) {
            return Err(NeverallowRefusal { rule: ri as u8, row: 0, kind: CapKind::Null.denial_code(), grant: 0 });
        }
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
