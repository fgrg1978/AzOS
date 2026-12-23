// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Name, decision and log server rows, the audit reference and the why tool.

use super::*;

/// The server half of `endpoint.names`: `READ` claims it for `NAMESD.ELF`.
pub(super) const NAMES_SERVE: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(b"endpoint.names"), transfer: false, actuator: false, ops: 0,
};

/// What `NAMESD.ELF` may lend: the call right on `endpoint.term`, with `DUP`
/// and `TRANSFER` (`transfer = true`) so the kernel can derive an attenuated copy for a
/// borrower. `WRITE` claims no service: `TERMD.ELF` stays the server.
pub(super) const TERM_LEND: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_TERM), transfer: true, actuator: false, ops: 0,
};

/// What `NAMESD.ELF` may lend of the monitor: the call right on
/// `endpoint.vmctl`, as [`TERM_LEND`] is for the terminal.
#[cfg(not(feature = "device-view-canary"))]
const VMCTL_LEND: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_VMCTL), transfer: true, actuator: false, ops: 0,
};

/// `NAMESD.ELF`'s authority: to serve `endpoint.names`, and to lend the
/// endpoints listed here (`vmctl` only where the monitor's row exists). Its
/// row is the whole name space: there is no other. Plus its view of the
/// topology ([`INSPECT_NAMES_CAP`]: the rows' imports, the pool index of each
/// endpoint it holds).
#[cfg(feature = "device-view-canary")]
pub(super) const NAMESD_CAPS: &[CapSpec] = &[NAMES_SERVE, TERM_LEND, INSPECT_NAMES_CAP, INSPECT_DEVICE_CAP];

#[cfg(not(feature = "device-view-canary"))]
pub(super) const NAMESD_CAPS: &[CapSpec] = if VMMD_ROW {
    &[NAMES_SERVE, TERM_LEND, VMCTL_LEND, INSPECT_NAMES_CAP]
} else {
    &[NAMES_SERVE, TERM_LEND, INSPECT_NAMES_CAP]
};

/// The caller half of `endpoint.decisions`: the right to ask the decision
/// server, and nothing more (`WRITE` claims no service).
pub(super) const DECISIONS_CALL: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_DECISIONS), transfer: false, actuator: false, ops: 0,
};

/// The server half: `READ` claims the endpoint for `DECISD.ELF`.
pub(super) const DECISIONS_SERVE: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_DECISIONS), transfer: false, actuator: false, ops: 0,
};

/// The compositor can query decisions when the built-in topology starts the server.
pub(super) const DECISD_RUNS: bool = azos_limits::USERSPACE_DECISD
    && (azos_limits::DECISION_REFUSALS_DURABLE || azos_limits::DECISION_RECORDS_DEV);

/// `DECISD.ELF`'s authority: the right to serve `endpoint.decisions`, and the
/// records it serves: the introspection tree's admin region (a record's
/// subject may be a task), granted against the task view, which the row lists
/// first; the public region for the refresh period.
/// Without an admin region (Kconfig INSPECT off, or INSPECT_ADMIN_PAGES 0)
/// there are no records to read, and the row asks for none.
pub(super) const DECISD_CAPS: &[CapSpec] =
    decisd_caps(azos_limits::INSPECT && azos_limits::INSPECT_ADMIN_PAGES != 0, azos_limits::DECISD_SEAL_MARK);

/// The kernel log's security ring alone, `READ|MAP` (Kconfig
/// `DECISD_SEAL_MARK`): the decision's event and the seal that covers it are
/// what `sealed` answers from. Not `klog.ring`: the kernel log and telemetry
/// records beside the ring are no business of the server's.
pub(super) const DECISD_KLOG_SEC: CapSpec = CapSpec {
    kind: CapKind::MemObj,
    perms: CapPerms::READ.union(CapPerms::MAP),
    target: MaybeStr::from_bytes(if cfg!(feature = "decisd-whole-record-region-canary") { b"klog.ring" } else { b"klog.sec" }),
    transfer: false,
    actuator: false, ops: 0,
};

/// The kernel log's ring, `READ|MAP`: the sink maps it and reads; the kernel
/// is the only writer (`azos_ipc::kregion`).
pub(super) const LOGD_KLOG_RING: CapSpec = CapSpec {
    kind: CapKind::MemObj,
    perms: CapPerms::READ.union(CapPerms::MAP),
    target: MaybeStr::from_bytes(b"klog.ring"), transfer: false, actuator: false, ops: 0,
};

/// The sink's page, `READ|WRITE|MAP` (Kconfig `SEC_LOG`): where the sink says
/// which security records it lost; the kernel's sealer reads it
/// (`azos_seclog::ack`). This row is the only one granted it.
pub(super) const LOGD_KLOG_ACK: CapSpec = CapSpec {
    kind: CapKind::MemObj,
    perms: CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::MAP),
    target: MaybeStr::from_bytes(b"klog.ack"), transfer: false, actuator: false, ops: 0,
};

/// The log sink's tree on the volume: its files sit here, apart from the
/// configuration at the `/fat` root.
/// The log sink's own tree on the volume: the only directory its safe row holds.
pub const LOGD_TREE: &[u8] = b"/fat/LOG";

pub(super) const LOGD_TREE_RW: CapSpec = CapSpec {
    kind: CapKind::Node,
    perms: CapPerms::RW,
    target: MaybeStr::from_bytes(LOGD_TREE), transfer: false, actuator: false, ops: 0,
};

/// `LOGD.ELF`'s authority: the ring, its page with the security log, and the
/// [`LOGD_TREE`] its files are written in, its own directory.
pub(super) const LOGD_CAPS: &[CapSpec] = if azos_limits::SEC_LOG {
    &[LOGD_KLOG_RING, LOGD_KLOG_ACK, LOGD_TREE_RW]
} else {
    &[LOGD_KLOG_RING, LOGD_TREE_RW]
};

/// `WHY.ELF`'s authority: the right to ask `endpoint.decisions`, (`why
/// --remote`) the decision server of the peer node through its proxy, and READ
/// on the kernel-hosted `entropy` endpoint, which keys and randomizes the
/// allocator `std` brings (`azos_stdrt`; the row of its seccomp profile lists
/// the interface, so the grant is not withheld). The local endpoint is listed
/// first: the pool numbers endpoints in the order the topology first names
/// them, and the tool takes the second as the remote one. `why crash` reads the
/// crash dumps (`CRASHn.DMP`) the kernel leaves in the Domains' write trees on
/// the volume, beneath `/fat` read-only ([`FAT_RO`], its own directory); it
/// writes nothing, so it holds no write tree. A dump in a row's private
/// scratch is not its to read.
/// `why woke` reads the wake log of the public introspection region
/// ([`INSPECT_PUBLIC_CAP`], Kconfig INSPECT, and not under the console
/// lockdown): metrics, no task names (the admin region and the task view are
/// not its).
pub(super) const WHY_CAPS: &[CapSpec] = if azos_limits::INSPECT && !azos_limits::CONSOLE_LOCKDOWN {
    &[DECISIONS_CALL, RPC_DECISIONS_CALL, ENTROPY_READ, FAT_RO, INSPECT_PUBLIC_CAP]
} else {
    &[DECISIONS_CALL, RPC_DECISIONS_CALL, ENTROPY_READ, FAT_RO]
};
// The name the public tool rows were recorded with (tools/lint/areas/topology).
pub(super) const WHY_ENTROPY: CapSpec = ENTROPY_READ;
