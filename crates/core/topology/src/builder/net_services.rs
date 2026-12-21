// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Network service rows: Zenoh gateway, PTP, audio, MCP bridge, SSH.

use super::*;

/// Frame budget of `ZENOHD.ELF`: image, stack, page tables, the hardened
/// allocator's size-class blocks (the codec allocates), the key table and two
/// batches of link buffers.
pub(super) const ZENOHD_MEM_PAGES: u32 = 160;

/// `ZENOHD.ELF`'s authority: the call right on `endpoint.decisions` (the
/// receipts and the topics; `transfer` so the gateway derives the per-query
/// warrants from it), `READ` on the kernel's `entropy` (its ZenohID and the
/// allocator's seed) and [`PEER_IDENTITY`] (its stream key, the router's pin).
/// The one lendable endpoint it holds; the gateway refuses to run with a second,
/// and has no directory.
pub(super) const ZENOHD_CAPS: &[CapSpec] = &[
    PEER_IDENTITY,
    DECISIONS_LEND,
    ENTROPY_READ,
];

/// Frame budget of `PTPD.ELF`: image, stack (20 KiB, its build.rs), page
/// tables and the receive buffers on its stack (it has no heap), and the two
/// rings of its NIC queue when the row grants one ([`PTPD_RING_UNITS`]).
pub(super) const PTPD_MEM_PAGES: u32 = 33 + if PTPD_NIC_QUEUE == 0 { 0 } else { PTPD_RING_UNITS };

/// The interface whose queue 0 the row grants (Kconfig `PTPD_NIC_QUEUE`, `ethN`;
/// 0: none, the daemon runs over UDP).
pub(super) const PTPD_NIC_QUEUE: u8 = azos_limits::PTPD_NIC_QUEUE as u8;

/// Topology pages of the daemon's two rings (Kconfig `PTPD_RING_SLOTS` frames
/// each), whole base pages each.
pub(super) const PTPD_RING_UNITS: u32 = {
    let page = 1u64 << azos_limits::PAGE_SHIFT;
    let frames = (azos_abi::nic_queue::ring_bytes(azos_limits::PTPD_RING_SLOTS as u32) as u64).div_ceil(page);
    crate::memory::units_for(2 * frames, page) as u32
};

/// The row's NIC queue target, `nicq.eth<PTPD_NIC_QUEUE>.0`.
pub(super) const PTPD_NICQ_TARGET: [u8; 11] = {
    let mut t = *b"nicq.eth0.0";
    t[8] = b'0' + PTPD_NIC_QUEUE;
    t
};

/// The kernel's clock interface (`azos_devif::clock`): the bare interface
/// name, no resource.
pub(super) const RESOURCE_CLOCK: &[u8] = b"clock";

/// The `net` endpoint (`azos_devif::net`): the stack's resolver and SNTP state.
pub(super) const RESOURCE_NET: &[u8] = b"net";

/// The boot volume's `volume` endpoint (`azos_devif::volume`): the check of
/// the mounted volume, run by hand.
pub(super) const RESOURCE_VOLUME_BOOT: &[u8] = b"volume.0";

pub(super) const RESOURCE_SOUND: &[u8] = b"sound.0";

/// `PTPD.ELF`'s authority: `WRITE` on `clock` (`Clock::sample` moves the wall
/// clock) and the kernel's view of the `[clock]` row ([`INSPECT_CLOCK_CAP`]:
/// the domain), and with Kconfig `PTPD_NIC_QUEUE` the NIC queue it runs IEEE
/// 1588 over Ethernet on (`READ|WRITE`, the attach's rights). The sockets of
/// its UDP transport are not capabilities of the row.
pub(super) const PTPD_CAPS: &[CapSpec] = if PTPD_NIC_QUEUE == 0 {
    &[PTPD_CLOCK_CAP, INSPECT_CLOCK_CAP]
} else {
    &[
        PTPD_CLOCK_CAP,
        INSPECT_CLOCK_CAP,
        CapSpec { kind: CapKind::Device, perms: CapPerms::RW, target: MaybeStr::from_bytes(&PTPD_NICQ_TARGET), transfer: false, ops: 0 },
    ]
};

pub(super) const PTPD_CLOCK_CAP: CapSpec =
    CapSpec { kind: CapKind::Endpoint, perms: CapPerms::WRITE, target: MaybeStr::from_bytes(RESOURCE_CLOCK), transfer: false, ops: 0 };

/// Frame budget of `AUDIOD.ELF`: image, stack, page tables, 48 KiB of static
/// state (the mix pass and the stream table), the pump thread's 16 KiB stack,
/// the device stream's two queues and 16 KiB arena, and the clients' objects it
/// maps (a queue pair and an arena per stream).
pub(super) const AUDIOD_MEM_PAGES: u32 = 192;

/// The `Sound` endpoint the audio server serves (`azos_devif::sound::ENDPOINT`).
pub(super) const RESOURCE_ENDPOINT_AUDIO: &[u8] = b"endpoint.audio";

/// The kernel's time authority (`azos_devif::time`): `WRITE` on it is the
/// warrant `SYS_SCHEDCTL` asks before it binds a task to the band or a
/// deadline reservation.
pub(super) const RESOURCE_TIME: &[u8] = b"time";

/// `AUDIOD.ELF`'s authority: to serve `endpoint.audio` (`READ`), the kernel's
/// `sound.0`, the one device stream it holds (`RW`), and the time warrant its
/// mixer thread presents for its deadline reservation (`WRITE` on `time`).
/// Nothing else.
pub(super) const AUDIOD_CAPS: &[CapSpec] = &[
    CapSpec { kind: CapKind::Endpoint, perms: CapPerms::READ, target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_AUDIO), transfer: false, ops: 0 },
    CapSpec { kind: CapKind::Endpoint, perms: CapPerms::RW, target: MaybeStr::from_bytes(RESOURCE_SOUND), transfer: false, ops: 0 },
    CapSpec { kind: CapKind::Endpoint, perms: CapPerms::WRITE, target: MaybeStr::from_bytes(RESOURCE_TIME), transfer: false, ops: 0 },
];

/// Frame budget of `MCPD.ELF`: image, stack, page tables, the hardened
/// allocator's size-class blocks (the codec allocates), the line buffer, the
/// proposals and the warrant ledger.
pub(super) const MCPD_MEM_PAGES: u32 = 160;

/// `MCPD.ELF`'s authority: the call right on `endpoint.decisions` with
/// `transfer` (the receipts, and the per-call warrants it derives from the
/// endpoints it fronts), `READ` on `entropy` (its boot epoch and the
/// allocator's seed), [`PEER_IDENTITY`] (`node_dh` also feeds the warrant root),
/// and its view of the topology ([`INSPECT_MCP_CAP`]: the endpoints it fronts).
pub(super) const MCPD_CAPS: &[CapSpec] = &[
    DECISIONS_LEND,
    ENTROPY_READ,
    PEER_IDENTITY,
    INSPECT_MCP_CAP,
];

/// Frame budget of `SSHD.ELF`: image, stack, page tables, the hardened
/// allocator's blocks (packets, events, a session's buffers) and the mappings
/// of the four pipes a command takes.
pub(super) const SSHD_MEM_PAGES: u32 = 192;

/// `SSHD.ELF`'s authority: `READ` on `entropy` (the DRBG: the ephemeral keys)
/// and `READ` and `WRITE` on `keys` masked to open a key, read its public part
/// and sign ([`KEYS_SIGNER`]: the host key, derived by the kernel for this image
/// on this board, which the task never holds; it has no `linkkey` grant, so
/// neither the raw board seed nor the node key reaches the one task that faces
/// the network), the `/fat` tree read-write ([`FAT_RW`]),
/// the right to start the tool image a command runs as (`TOOLBOX.ELF`; with
/// Kconfig `SSHD_COREUTIL_EXEC` also `COREUTIL.ELF`, see [`sshd_caps`]) and
/// the kernel's view of the signed topology's logins ([`INSPECT_LOGINS_CAP`]).
/// `/fat` is its own directory: its log and the images it checks before a
/// start are files there.
///
/// **A login does not start `COREUTIL.ELF`**, because that image's row is the
/// shell's write authority (`FAT_RW`, reaching every directory of the volume
/// through `open_at` and `unlink_at`) and a launch grant is the right to run an
/// image, not the part of it a login needs: `rm`, `cp` and `mv` over SSH would
/// reach the log the server keeps of its own refusals and the installer's
/// state. The tools a remote session runs are the read-only applets.
///
/// **The write tree is wider than the server needs, and that is the file
/// layer's limit, not a choice.** The server writes one file, the log of its
/// decisions. A tree covers a path only strictly
/// beneath it, so a tree of one file covers nothing, and the file layer opens
/// only files at the root of the volume (a file inside a directory cannot be
/// opened yet), so there is no directory to give it. When it can, the grant
/// becomes `/fat/SSH`. Until then the server can rewrite what the volume
/// holds; the logins are not on the volume, so they are out of its reach, and
/// the host key is not on it either. An image it
/// rewrites still has to match the table of digests the kernel spawns by. A
/// signed topology adds the launch grants of the images a login may run.
pub(super) const SSHD_CAPS: &[CapSpec] = &[
    ENTROPY_READ,
    KEYS_SIGNER,
    FAT_RW,
    CapSpec { kind: CapKind::Node, perms: CapPerms::EXEC, target: MaybeStr::from_bytes(TASK_TOOLBOX_IMAGE), transfer: false, ops: 0 },
    INSPECT_LOGINS_CAP,
];

/// [`SSHD_CAPS`] with the right to start `COREUTIL.ELF` (Kconfig `SSHD_COREUTIL_EXEC`).
pub(super) const SSHD_CAPS_COREUTIL: &[CapSpec] = &[
    ENTROPY_READ,
    KEYS_SIGNER,
    FAT_RW,
    CapSpec { kind: CapKind::Node, perms: CapPerms::EXEC, target: MaybeStr::from_bytes(TASK_TOOLBOX_IMAGE), transfer: false, ops: 0 },
    CapSpec { kind: CapKind::Node, perms: CapPerms::EXEC, target: MaybeStr::from_bytes(TASK_COREUTIL_IMAGE), transfer: false, ops: 0 },
    INSPECT_LOGINS_CAP,
];
