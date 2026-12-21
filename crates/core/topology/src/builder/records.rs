// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Name, decision and log server rows, the audit reference and the why tool.

use super::*;

/// Frame budget of `NAMESD.ELF`: image, stack, page tables and its static
/// state; it has no heap.
pub(super) const NAMESD_MEM_PAGES: u32 = 32;

/// The server half of `endpoint.names`: `READ` claims it for `NAMESD.ELF`.
pub(super) const NAMES_SERVE: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(b"endpoint.names"), transfer: false, ops: 0,
};

/// What `NAMESD.ELF` may lend: the call right on `endpoint.term`, with `DUP`
/// and `TRANSFER` (`transfer = true`) so the kernel can derive an attenuated copy for a
/// borrower. `WRITE` claims no service: `TERMD.ELF` stays the server.
pub(super) const TERM_LEND: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_TERM), transfer: true, ops: 0,
};

/// What `NAMESD.ELF` may lend of the monitor: the call right on
/// `endpoint.vmctl`, as [`TERM_LEND`] is for the terminal.
#[cfg(not(feature = "device-view-canary"))]
const VMCTL_LEND: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_VMCTL), transfer: true, ops: 0,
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
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_DECISIONS), transfer: false, ops: 0,
};

/// The server half: `READ` claims the endpoint for `DECISD.ELF`.
pub(super) const DECISIONS_SERVE: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_DECISIONS), transfer: false, ops: 0,
};

/// Budget of the `ACCEL.ELF` row: a small row's, plus its rings, arena and the
/// driver thread's stack.
pub(super) const ACCEL_MEM_PAGES: u32 = RING3_SMALL_ROW_PAGES + 16;

/// Frame budget of `DECISD.ELF`: image, stack and page tables (46 pages), and
/// its static table of decoded records and the copy it reads them into
/// (each Kconfig `DECISION_VIEW_ROWS` records), and the same of the receipts
/// handed to ring 3; no heap.
pub(super) const DECISD_MEM_PAGES: u32 = 46
    + 2 * (azos_decision::VIEW_ROWS * azos_decision::PROVENANCE_SIZE).div_ceil(crate::memory::TOPOLOGY_PAGE as usize) as u32
    + 2 * (azos_decision::OWNED_ROWS * azos_decision::OWNED_SIZE).div_ceil(crate::memory::TOPOLOGY_PAGE as usize) as u32;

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
    ops: 0,
};

/// Frame budget of `LOGD.ELF`: image, stack, page tables, its 4 KiB batch and
/// line buffers; no heap. The ring's mapping is booked to the region, not
/// here. 64 pages: the aarch64 image (hard-float userspace, a page-aligned
/// segment per permission) needs more than the 48 of the smaller services.
pub(super) const LOGD_MEM_PAGES: u32 = 64;

/// The kernel log's ring, `READ|MAP`: the sink maps it and reads; the kernel
/// is the only writer (`azos_ipc::kregion`).
pub(super) const LOGD_KLOG_RING: CapSpec = CapSpec {
    kind: CapKind::MemObj,
    perms: CapPerms::READ.union(CapPerms::MAP),
    target: MaybeStr::from_bytes(b"klog.ring"), transfer: false, ops: 0,
};

/// The sink's page, `READ|WRITE|MAP` (Kconfig `SEC_LOG`): where the sink says
/// which security records it lost; the kernel's sealer reads it
/// (`azos_seclog::ack`). This row is the only one granted it.
pub(super) const LOGD_KLOG_ACK: CapSpec = CapSpec {
    kind: CapKind::MemObj,
    perms: CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::MAP),
    target: MaybeStr::from_bytes(b"klog.ack"), transfer: false, ops: 0,
};

/// `LOGD.ELF`'s authority: the ring, its page with the security log, and the
/// `/fat` tree its files are written in, its own directory.
pub(super) const LOGD_CAPS: &[CapSpec] = if azos_limits::SEC_LOG {
    &[LOGD_KLOG_RING, LOGD_KLOG_ACK, FAT_RW]
} else {
    &[LOGD_KLOG_RING, FAT_RW]
};

/// Frame budget of `AUDREF.ELF`: image, stack, page tables, its batch and
/// line buffers, as `LOGD.ELF`'s; the ring's mapping is booked to the region.
pub(super) const AUDREF_MEM_PAGES: u32 = 64;

/// Frame budget of `WHY.ELF`: a `std` image (about 14 pages), the stack, and
/// the hardened allocator's blocks, which the kernel charges whole when they
/// are mapped (`USER_ALLOC_BLOCK_KB` per size class a run touches, the guard
/// pages holding no frame).
pub(super) const WHY_MEM_PAGES: u32 = 64;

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
