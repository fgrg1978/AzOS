// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Network service rows: Zenoh gateway, PTP, audio, MCP bridge, SSH.

use super::*;

/// A network grant that opens the constructors `makes` names.
pub(super) const fn net_grant(makes: &'static [u8]) -> CapSpec<'static> {
    CapSpec { kind: CapKind::Net, perms: CapPerms::RW, target: MaybeStr::from_bytes(makes), transfer: false, actuator: false, ops: 0 }
}

/// `word:PORT` (`listen:22`): the target of a grant limited to one local port, and its length.
const fn at_port(word: &[u8], port: u16) -> ([u8; 16], usize) {
    let mut out = [0; 16];
    let mut n = 0;
    while n < word.len() {
        out[n] = word[n];
        n += 1;
    }
    out[n] = b':';
    n += 1;
    let mut unit = 10_000;
    let mut started = false;
    while unit != 0 {
        if started || port >= unit || unit == 1 {
            started = true;
            out[n] = b'0' + (port / unit % 10) as u8;
            n += 1;
        }
        unit /= 10;
    }
    (out, n)
}

const SSHD_LISTEN: ([u8; 16], usize) = at_port(b"listen", azos_limits::SSHD_PORT as u16);
const RPC_LINK: ([u8; 16], usize) = at_port(b"dgram", azos_limits::RPC_UDP_PORT as u16);

/// The network of a client that dials one TCP service and serves nothing.
pub(super) const NET_DIAL: CapSpec = net_grant(b"connect");
/// The network of the login server: its one port (Kconfig `SSHD_PORT`), and it dials nobody.
pub(super) const NET_SERVE: CapSpec = net_grant(SSHD_LISTEN.0.split_at(SSHD_LISTEN.1).0);
/// The network of a program that speaks UDP alone.
pub(super) const NET_PORT: CapSpec = net_grant(b"dgram");
/// The link of the RPC server: its one UDP port (Kconfig `RPC_UDP_PORT`).
pub(super) const NET_RPC_LINK: CapSpec = net_grant(RPC_LINK.0.split_at(RPC_LINK.1).0);
/// The two ports of IEEE 1588 over UDP, and its group as the only peer sent to.
pub(super) const NET_PTP: CapSpec = net_grant(b"dgram:319-320>224.0.1.129:319-320");

/// The network of the programs the `autorun` row hosts: the conformance and benchmark images make every object, the companion's
/// client dials the companion, and any other image has none. CAPTEST.ELF checks that a row without the grant has no network.
pub const AUTORUN_NET: Option<CapSpec> = if cfg!(feature = "captest-row") {
    None
} else if cfg!(any(feature = "cap-refusal-canary", feature = "ipc-endpoint-canary", feature = "vsbench-row")) {
    Some(net_grant(b"connect+listen+dgram"))
} else if COMPCLI_ROW {
    Some(NET_DIAL)
} else {
    None
};

/// `ZENOHD.ELF`'s authority: the call right on `endpoint.decisions` (the
/// receipts and the topics; `transfer` so the gateway derives the per-query
/// warrants from it), `READ` on the kernel's `entropy` (its ZenohID and the
/// allocator's seed), [`PEER_IDENTITY`] (its stream key, the router's pin) and
/// [`NET_DIAL`] (the router).
/// The one lendable endpoint it holds; the gateway refuses to run with a second,
/// and has no directory.
pub(super) const ZENOHD_CAPS: &[CapSpec] = &[
    PEER_IDENTITY,
    DECISIONS_LEND,
    ENTROPY_READ,
    NET_DIAL,
];

/// The interface whose queue 0 the row grants (Kconfig `PTPD_NIC_QUEUE`, `ethN`;
/// 0: none). `PTPD_NIC_PATH` names the NIC instead.
pub(super) const PTPD_NIC_QUEUE: u8 = azos_limits::PTPD_NIC_QUEUE as u8;

/// Topology pages of the daemon's two rings (Kconfig `PTPD_RING_SLOTS` frames
/// each), whole base pages each.
pub(super) const PTPD_RING_UNITS: u32 = {
    let page = 1u64 << azos_limits::PAGE_SHIFT;
    let frames = (azos_abi::nic_queue::ring_bytes(azos_limits::PTPD_RING_SLOTS as u32) as u64).div_ceil(page);
    crate::memory::units_for(2 * frames, page) as u32
};

/// Whether the row grants a NIC queue: Kconfig names its NIC by place or by interface.
pub(super) const PTPD_NICQ: bool = PTPD_NIC_QUEUE != 0 || !azos_limits::PTPD_NIC_PATH.is_empty();
const _: () = assert!(
    PTPD_NIC_QUEUE == 0 || !azos_limits::PTPD_NIC_PATH.is_empty() || azos_limits::NET_NICQ_ETH_NAMES,
    "PTPD_NIC_QUEUE names a NIC by the order it came up in, which NET_NICQ_ETH_NAMES=n refuses: set PTPD_NIC_PATH"
);

const PTPD_ETH: [u8; 1] = [b'0' + PTPD_NIC_QUEUE];
/// How the target spells the NIC: before it, and the NIC.
const PTPD_NIC: (&[u8], &[u8]) = if azos_limits::PTPD_NIC_PATH.is_empty() {
    (b"nicq.eth", &PTPD_ETH)
} else {
    (b"nicq.pci@", azos_limits::PTPD_NIC_PATH.as_bytes())
};

/// The row's NIC queue target: queue 0 of `eth<PTPD_NIC_QUEUE>`, or of the NIC at `PTPD_NIC_PATH`.
pub(super) const PTPD_NICQ_TARGET: [u8; PTPD_NIC.0.len() + PTPD_NIC.1.len() + 2] = {
    let (kind, nic) = PTPD_NIC;
    let mut t = [b'0'; PTPD_NIC.0.len() + PTPD_NIC.1.len() + 2];
    let mut i = 0;
    while i < kind.len() + nic.len() {
        t[i] = if i < kind.len() { kind[i] } else { nic[i - kind.len()] };
        i += 1;
    }
    t[i] = b'.';
    t
};

/// What the daemon does with its queue: attach, kick, and join the PTP group.
const PTPD_NICQ_OPS: u64 = {
    use azos_abi::{invoke, registry::op_class::queue};
    1 << invoke::CLASS_DRIVER | 1 << invoke::CLASS_NET | 1 << queue::FILTER_STEER
};

/// The kernel's clock interface (`azos_devif::clock`): the bare name is the
/// operator's endpoint (badge 0).
pub(super) const RESOURCE_CLOCK: &[u8] = b"clock";

/// The operator's step of the wall clock (`clock step`, badge `ROLE_STEP`).
pub(super) const RESOURCE_CLOCK_STEP: &[u8] = b"clock.step";

/// The clock endpoint of the PTP source: the badge is the source its samples carry.
pub(super) const RESOURCE_CLOCK_PTP: &[u8] = b"clock.ptp";

/// The clock endpoint of the NTP source: the badge is the source its samples carry.
pub(super) const RESOURCE_CLOCK_NTP: &[u8] = b"clock.ntp";

/// The clock endpoint of PTP from a pinned master: the badge is the pinned label. The kernel trusts the label only when the `[clock]` row pins a master (`trusted`).
pub(super) const RESOURCE_CLOCK_PTP_PINNED: &[u8] = b"clock.ptp.pinned";

/// The `net` endpoint (`azos_devif::net`): the stack's resolver and SNTP state.
pub(super) const RESOURCE_NET: &[u8] = b"net";

/// The boot volume's `volume` endpoint (`azos_devif::volume`): the check of
/// the mounted volume, run by hand.
pub(super) const RESOURCE_VOLUME_BOOT: &[u8] = b"volume.0";

pub(super) const RESOURCE_SOUND: &[u8] = b"sound.0";

/// `PTPD.ELF`'s authority: `WRITE` on `clock.ptp` (`Clock::sample` moves the wall
/// clock, as the PTP source and nothing else), `WRITE` on `clock.ptp.pinned` (the
/// same for a master the `[clock]` row pins: the kernel trusts that label only
/// while the row pins one) and the kernel's view of the `[clock]` row ([`INSPECT_CLOCK_CAP`]:
/// the domain and the master lists), and with Kconfig `PTPD_NIC_PATH` or `PTPD_NIC_QUEUE` the NIC queue it runs IEEE
/// 1588 over Ethernet on (`READ|WRITE`, the attach's rights), without it the UDP ports of the other transport
/// ([`NET_PTP`]).
pub(super) const PTPD_CAPS: &[CapSpec] = if !PTPD_NICQ {
    &[PTPD_CLOCK_CAP, PTPD_CLOCK_PINNED_CAP, INSPECT_CLOCK_CAP, NET_PTP]
} else {
    &[
        PTPD_CLOCK_CAP,
        PTPD_CLOCK_PINNED_CAP,
        INSPECT_CLOCK_CAP,
        CapSpec { kind: CapKind::Device, perms: CapPerms::RW, target: MaybeStr::from_bytes(&PTPD_NICQ_TARGET), transfer: false, actuator: false, ops: PTPD_NICQ_OPS },
    ]
};

pub(super) const PTPD_CLOCK_CAP: CapSpec =
    CapSpec { kind: CapKind::Endpoint, perms: CapPerms::WRITE, target: MaybeStr::from_bytes(RESOURCE_CLOCK_PTP), transfer: false, actuator: false, ops: 0 };

pub(super) const PTPD_CLOCK_PINNED_CAP: CapSpec =
    CapSpec { kind: CapKind::Endpoint, perms: CapPerms::WRITE, target: MaybeStr::from_bytes(RESOURCE_CLOCK_PTP_PINNED), transfer: false, actuator: false, ops: 0 };

/// `NTPD.ELF`'s authority: `WRITE` on `clock.ntp` (`Clock::sample` as the NTP source and nothing else: the kernel bounds what a
/// sample moves) and the UDP ports ([`NET_PORT`]). No view of the `[clock]` row, no entropy endpoint (its random numbers are the
/// process's own), no file.
pub(super) const NTPD_CAPS: &[CapSpec] = &[NTPD_CLOCK_CAP, NET_PORT];

pub(super) const NTPD_CLOCK_CAP: CapSpec =
    CapSpec { kind: CapKind::Endpoint, perms: CapPerms::WRITE, target: MaybeStr::from_bytes(RESOURCE_CLOCK_NTP), transfer: false, actuator: false, ops: 0 };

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
    CapSpec { kind: CapKind::Endpoint, perms: CapPerms::READ, target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_AUDIO), transfer: false, actuator: false, ops: 0 },
    CapSpec { kind: CapKind::Endpoint, perms: CapPerms::RW, target: MaybeStr::from_bytes(RESOURCE_SOUND), transfer: false, actuator: false, ops: 0 },
    CapSpec { kind: CapKind::Endpoint, perms: CapPerms::WRITE, target: MaybeStr::from_bytes(RESOURCE_TIME), transfer: false, actuator: false, ops: 0 },
];

/// `MCPD.ELF`'s authority: the call right on `endpoint.decisions` with
/// `transfer` (the receipts, and the per-call warrants it derives from the
/// endpoints it fronts), `READ` on `entropy` (its boot epoch and the
/// allocator's seed), [`PEER_IDENTITY`] (`node_dh` also feeds the warrant root),
/// its view of the topology ([`INSPECT_MCP_CAP`]: the endpoints it fronts) and
/// [`NET_DIAL`] (the client it serves over the link).
pub(super) const MCPD_CAPS: &[CapSpec] = &[
    DECISIONS_LEND,
    ENTROPY_READ,
    PEER_IDENTITY,
    INSPECT_MCP_CAP,
    NET_DIAL,
];

/// `SSHD.ELF`'s authority: `READ` on `entropy` (the DRBG: the ephemeral keys)
/// and `READ` and `WRITE` on `keys` masked to open a key, read its public part
/// and sign ([`KEYS_SIGNER`]: the host key, derived by the kernel for this image
/// on this board, which the task never holds; it has no `linkkey` grant, so
/// neither the raw board seed nor the node key reaches the one task that faces
/// the network), the `/fat` tree to read and to keep its log in ([`FAT_KEPT`]: it lists nothing there and removes nothing),
/// the right to start the tool image a command runs as (`TOOLBOX.ELF`; with
/// Kconfig `SSHD_COREUTIL_EXEC` also `COREUTIL.ELF`, and with `SSHD_ADMIN_TOOLS`
/// [`SSH_ADMIN_IMAGES`], see [`sshd_caps`]) and
/// the kernel's view of the signed topology's logins ([`INSPECT_LOGINS_CAP`]) and
/// the right to listen ([`NET_SERVE`]): it dials nobody. Where an administrator
/// may answer for a USB device over SSH ([`SSH_ASKS_USB`]) it also reads the public
/// introspection region, which lists the devices that wait.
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
///
/// The launches of [`SSH_ADMIN_IMAGES`] come last: [`sshd_caps`] leaves them out.
pub(super) const SSHD_CAPS: &[CapSpec] = &sshd_row::<{ SSHD_FIXED + SSHD_STARTS.len() }>(&SSHD_STARTS);

/// [`SSHD_CAPS`] with the right to start `COREUTIL.ELF` and the commands no login gets without it (Kconfig `SSHD_COREUTIL_EXEC`).
pub(super) const SSHD_CAPS_COREUTIL: &[CapSpec] =
    &sshd_row::<{ SSHD_FIXED + SSHD_STARTS_COREUTIL.len() }>(&SSHD_STARTS_COREUTIL);

const SSHD_FIRST: [CapSpec; 3] = [ENTROPY_READ, KEYS_SIGNER, FAT_KEPT];
const SSHD_LAST: [CapSpec; 2 + SSH_ASKS_USB as usize] = {
    let mut last = [INSPECT_PUBLIC_CAP; 2 + SSH_ASKS_USB as usize];
    last[0] = INSPECT_LOGINS_CAP;
    last[1] = NET_SERVE;
    last
};
const SSHD_FIXED: usize = SSHD_FIRST.len() + SSHD_LAST.len() + SSH_ADMIN_COUNT;
/// How many of [`SSH_ADMIN_IMAGES`] the volume carries.
pub(super) const SSH_ADMIN_COUNT: usize = {
    let (mut i, mut n) = (0, 0);
    while i < SSH_ADMIN_IMAGES.len() {
        n += SSH_ADMIN_IMAGES[i].1 as usize;
        i += 1;
    }
    n
};
const SSH_ADMIN_LAUNCHES: [CapSpec; SSH_ADMIN_COUNT] = {
    let mut out = [ENTROPY_READ; SSH_ADMIN_COUNT];
    let (mut i, mut n) = (0, 0);
    while i < SSH_ADMIN_IMAGES.len() {
        if SSH_ADMIN_IMAGES[i].1 {
            out[n] = launch(SSH_ADMIN_IMAGES[i].0);
            n += 1;
        }
        i += 1;
    }
    out
};
const SSHD_STARTS: [CapSpec; 1 + command_count(true)] =
    caps_concat(&[launch(TASK_TOOLBOX_IMAGE)], &command_launches::<{ command_count(true) }>(true));
const SSHD_STARTS_COREUTIL: [CapSpec; 2 + command_count(false)] = caps_concat(
    &[launch(TASK_TOOLBOX_IMAGE), launch(TASK_COREUTIL_IMAGE)],
    &command_launches::<{ command_count(false) }>(false),
);

const fn sshd_row<const N: usize>(starts: &[CapSpec<'static>]) -> [CapSpec<'static>; N] {
    let lists: [&[CapSpec]; 4] = [&SSHD_FIRST, starts, &SSHD_LAST, &SSH_ADMIN_LAUNCHES];
    let mut out = [ENTROPY_READ; N];
    let (mut l, mut n) = (0, 0);
    while l < lists.len() {
        let mut i = 0;
        while i < lists[l].len() {
            out[n] = lists[l][i];
            n += 1;
            i += 1;
        }
        l += 1;
    }
    assert!(n == N, "sshd_row: N is every grant");
    out
}
