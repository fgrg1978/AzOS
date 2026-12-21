// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Power, trace, storage and coreutil rows, and the shell's launch list.

use super::*;

/// Frame budget of `POWER.ELF`: a small image with no buffers to speak of.
pub(super) const POWER_MEM_PAGES: u32 = 32;

/// `POWER.ELF`'s authority: the `power` endpoint, `WRITE` for every operation
/// and `READ` for `power sched_hz` with no argument, and `READ` of the power
/// monitor (`sensor.9`) whose samples the battery model is made from, and the
/// call right (`EXEC`) on the `DevicePower` endpoint of each device it manages
/// (`endpoint.pm-gpio`, and `endpoint.pm-ina` where the monitor has a ring-3
/// row). Under
/// `power-cap-canary` the `power` endpoint is `READ` only, so every operation
/// that changes something is refused by the right, recorded and printed (gate
/// row `sh: power refused without the power right`).
pub(super) const POWER_CAPS: &[CapSpec] = if INADRV_ROW { &POWER_CAPS_ALL } else { &POWER_CAPS_ALL_BUT_INA };

pub(super) const POWER_CAPS_ALL: [CapSpec; 4] = [
    POWER_CAPS_ALL_BUT_INA[0],
    POWER_CAPS_ALL_BUT_INA[1],
    POWER_CAPS_ALL_BUT_INA[2],
    POWER_PM_INA,
];

pub(super) const POWER_CAPS_ALL_BUT_INA: [CapSpec; 3] = [
    CapSpec {
        kind: CapKind::Endpoint,
        perms: if cfg!(feature = "power-cap-canary") { CapPerms::READ } else { CapPerms::RW },
        target: MaybeStr::from_bytes(b"power"), transfer: false, ops: 0,
    },
    CapSpec {
        kind: CapKind::Endpoint,
        perms: CapPerms::READ,
        target: MaybeStr::from_bytes(b"sensor.9"), transfer: false, ops: 0,
    },
    // The `DevicePower` endpoints of the devices it manages: the calling
    // grant, `EXEC` (control: `set_idle_timeout`, `suspend`, `resume`), which
    // the kernel badges with the device's key and the classes read + exec.
    // The ina grant exists only where the driver has a ring-3 row
    // ([`INADRV_ROW`]): a grant on an endpoint nobody serves is dormant.
    CapSpec {
        kind: CapKind::Endpoint,
        perms: CapPerms::EXEC,
        target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_PM_GPIO), transfer: false, ops: 0,
    },
];

pub(super) const POWER_PM_INA: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::EXEC,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_PM_INA), transfer: false, ops: 0,
};

/// Frame budget of `TRACECTL.ELF`: image, stack, its record batch and the
/// trace region's mapping (at most `MAX_MEMOBJ_PAGES`, 64 pages, booked to the
/// region, not here); 64 pages: the aarch64 image (hard-float userspace, a
/// page-aligned segment per permission) needs 55 at its spawn, and 48, the
/// `TOOLBOX.ELF` budget it was copied from, refused it.
pub(super) const TRACECTL_MEM_PAGES: u32 = 64;

/// Live `TRACECTL.ELF` instances: the one reader (`stream`, the rings' only
/// consumer) and one controller (`start`/`stop`/`info`, which consume
/// nothing) beside it. Structural, not a tuning knob: a second reader would
/// race the first on every tail.
pub(super) const TRACECTL_INSTANCES: u16 = 2;

/// `TRACECTL.ELF`'s authority: `Cap<Trace>` read-write, and `/fat`
/// read-write, its own directory, for a trace file and the images it reads
/// symbols from. Under `trace-cap-canary` the tracer grant is
/// withheld: every control call is refused by the capability and recorded
/// (gate row `trace: refused without Cap<Trace>`).
#[cfg(not(feature = "trace-cap-canary"))]
pub(super) const TRACECTL_CAPS: &[CapSpec] = &[
    CapSpec {
        kind: CapKind::Log,
        perms: CapPerms::RW,
        target: MaybeStr::from_bytes(b"trace"), transfer: false, ops: 0,
    },
    FAT_RW,
];

#[cfg(feature = "trace-cap-canary")]
pub(super) const TRACECTL_CAPS: &[CapSpec] = &[FAT_RW];

/// The `/fat` tree, read-write.
pub(super) const FAT_RW: CapSpec = CapSpec {
    kind: CapKind::Node,
    perms: CapPerms::RW,
    target: MaybeStr::from_bytes(FAT_TREE), transfer: false, ops: 0,
};

/// The `/fat` tree, read-only: the own directory of a service that reads
/// files at the volume's root and changes none. Canary
/// `narrowed-root-canary`: the root directory instead.
pub(super) const FAT_RO: CapSpec = CapSpec {
    kind: CapKind::Node,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(if cfg!(feature = "narrowed-root-canary") { b"/" } else { FAT_TREE }),
    transfer: false,
    ops: 0,
};

/// Frame budget of `SH.ELF`: image, stack, page tables and its static
/// buffers (history, line, environment); it has no heap.
pub(super) const SH_MEM_PAGES: u32 = 64;

/// Frame budget of `TOOLBOX.ELF`: the image, its stack, its page tables and
/// the frames `beep` makes for its stream: two queue pages and a 16 KiB arena,
/// six pages on a 4 KiB granule (the budget grew from 48 by 16: the six and
/// headroom for a longer period).
pub(super) const TOOLBOX_MEM_PAGES: u32 = 64;

/// Frame budget of `EXT4D.ELF`: Kconfig `FS_EXT4_RING3_MEM_PAGES`.
pub(super) const EXT4D_MEM_PAGES: u32 = azos_limits::FS_EXT4_RING3_MEM_PAGES as u32;

/// The ext4 volume's partition (1-based, as a `[volume.NAME]` row spells
/// it): Kconfig `FS_EXT4_RING3_PARTITION`.
pub(super) const EXT4_PARTITION: u8 = azos_limits::FS_EXT4_RING3_PARTITION as u8;

/// The built-in `[volume.ext4]` row: read-only, served from ring 3.
pub(super) const EXT4_VOLUME: VolumeSpec<'static> = VolumeSpec {
    name: MaybeStr::from_bytes(b"ext4"),
    partition: EXT4_PARTITION,
    mount: MaybeStr::from_bytes(azos_limits::FS_EXT4_RING3_MOUNT.as_bytes()),
    read_only: true,
    aead: false,
    verity_root: None,
    format: VolumeFormat::Ext4,
};

/// `block.part.<n>` of a 1-based partition (`n = partition - 1`).
pub(super) const fn block_part_target(partition: u8) -> &'static [u8] {
    const T: [&[u8]; 16] = [
        b"block.part.0", b"block.part.1", b"block.part.2", b"block.part.3", b"block.part.4", b"block.part.5",
        b"block.part.6", b"block.part.7", b"block.part.8", b"block.part.9", b"block.part.10", b"block.part.11",
        b"block.part.12", b"block.part.13", b"block.part.14", b"block.part.15",
    ];
    T[(partition as usize).saturating_sub(1) % 16]
}

/// Frame budget of `COREUTIL.ELF`: the image (about 14 pages), its stack (4),
/// its page tables (about 4) and the 16 KiB memory object `sort` and `tail`
/// work in (4): about 26, so 48 leaves room for a longer image.
pub(super) const COREUTIL_MEM_PAGES: u32 = 48;

/// Live `COREUTIL.ELF` instances: Kconfig `COREUTIL_INSTANCES`.
pub(super) const COREUTIL_INSTANCES: u16 = azos_limits::COREUTIL_INSTANCES as u16;

/// `COREUTIL.ELF`'s authority outside `CONSOLE_LOCKDOWN`: `/fat` and its own
/// scratch read-write (not the USB stick, which only the shell writes) and
/// the read-only root directory they are opened beneath: the tools open the
/// paths the user types, anywhere (the shell's `jail` narrows a run). No endpoint, no
/// region, no task view. The canaries put one thing too many in the row
/// (`coreutil-grant-canary`) or take the trees out (`coreutil-write-canary`).
#[cfg(not(any(feature = "coreutil-write-canary", feature = "coreutil-grant-canary")))]
pub(super) const COREUTIL_CAPS: &[CapSpec] = &[FAT_RW, COREUTIL_SCRATCH, ROOT_RO];

#[cfg(feature = "coreutil-write-canary")]
pub(super) const COREUTIL_CAPS: &[CapSpec] = &[ROOT_RO];

#[cfg(feature = "coreutil-grant-canary")]
pub(super) const COREUTIL_CAPS: &[CapSpec] = &[FAT_RW, COREUTIL_SCRATCH, TOOLBOX_NET_CAP, ROOT_RO];

/// Under `CONSOLE_LOCKDOWN` only its scratch, as the shell.
pub(super) const COREUTIL_CAPS_LOCKDOWN: &[CapSpec] = &[COREUTIL_SCRATCH, ROOT_RO];

/// What the shell holds outside `CONSOLE_LOCKDOWN`, before the launch grants
/// of the optional rows ([`SH_CAPS_UNLOCKED`]): [`SH_CAPS_BASE`], and with
/// Kconfig `USB_STORAGE_VOLUME` the stick's volume read-write ([`USB_RW`]),
/// so a redirection writes the crash log out to it (`cat /fat/CRASH.LOG >
/// /usb/CRASH.LOG`). No other row may change the stick; every row reads it
/// through [`ROOT_RO`] (the package tool opens a package there).
pub(super) const SH_CAPS: &[CapSpec] = if azos_limits::USB_STORAGE_VOLUME { &SH_CAPS_WITH_USB } else { SH_CAPS_BASE };

pub(super) const SH_CAPS_WITH_USB: [CapSpec<'static>; SH_CAPS_BASE.len() + 1] = caps_concat(SH_CAPS_BASE, &[USB_RW]);

/// The USB stick's volume, read-write.
pub(super) const USB_RW: CapSpec = CapSpec {
    kind: CapKind::Node,
    perms: CapPerms::RW,
    target: MaybeStr::from_bytes(crate::types::USB_VOLUME_PATH), transfer: false, ops: 0,
};

/// `a` followed by `b`, as one array of exactly that length.
pub(super) const fn caps_concat<const N: usize>(a: &[CapSpec<'static>], b: &[CapSpec<'static>]) -> [CapSpec<'static>; N] {
    assert!(N == a.len() + b.len(), "caps_concat: N is both lists");
    let mut out = [a[0]; N];
    let mut i = 0;
    while i < a.len() {
        out[i] = a[i];
        i += 1;
    }
    let mut j = 0;
    while j < b.len() {
        out[a.len() + j] = b[j];
        j += 1;
    }
    out
}

pub(super) const SH_OPTIN_CANARY: bool = cfg!(feature = "sh-optin-launch-canary");

pub(super) const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

pub(super) const SH_LAUNCHES_KEPT: usize = {
    let mut n = 0;
    let mut i = 0;
    while i < SH_LAUNCHES.len() {
        n += sh_launch_kept(SH_LAUNCHES[i].0, SH_LAUNCHES) as usize;
        i += 1;
    }
    n
};

/// The shell's trees after its launches. The root directory ([`ROOT_RO`]) is
/// what it opens its paths beneath: it resolves every path the user types.
/// A redirection or `mkdir` changes only where `/fat` or its scratch covers it.
pub(super) const SH_TREES: &[CapSpec] = &[FAT_RW, SH_SCRATCH, TASK_VIEW_CAP, ROOT_RO];

pub(super) const SH_CAPS_BASE_KEPT: [CapSpec<'static>; SH_LAUNCHES_KEPT + SH_TREES.len()] = {
    let mut out = [ROOT_RO; SH_LAUNCHES_KEPT + SH_TREES.len()];
    let (mut i, mut n) = (0, 0);
    while i < SH_LAUNCHES.len() {
        if sh_launch_kept(SH_LAUNCHES[i].0, SH_LAUNCHES) {
            out[n] = launch(SH_LAUNCHES[i].0);
            n += 1;
        }
        i += 1;
    }
    let mut j = 0;
    while j < SH_TREES.len() {
        out[n + j] = SH_TREES[j];
        j += 1;
    }
    out
};

/// Every grant the shell holds outside `CONSOLE_LOCKDOWN` before the optional
/// rows' launches: the carried [`SH_LAUNCHES`], then [`SH_TREES`].
pub(super) const SH_CAPS_BASE: &[CapSpec] = &SH_CAPS_BASE_KEPT;

/// The shell's way to the terminal: it holds NO grant on `endpoint.term`. Its
/// row says `imports = ["term"]` (`set_last_task_imports`), the kernel gives
/// it the call right on `endpoint.names` badged with its row, and the name
/// server lends it a derived, call-only capability on `endpoint.term` when it
/// asks. A name is never authority: the row lists what it may ask for.
pub(super) const SH_IMPORTS: &[MaybeStr<'static>] = &[MaybeStr::from_bytes(b"term")];

/// The tool image's way to the monitor: it holds NO grant on `endpoint.vmctl`;
/// its row imports `vmctl` (with the monitor's row present) and the name
/// server lends the call right.
pub(super) const TOOLBOX_IMPORTS: &[MaybeStr<'static>] = &[MaybeStr::from_bytes(b"vmctl")];

/// The server half: `READ` claims the endpoint for `TERMD.ELF`. Not
/// transferable: the serving right never leaves its server.
pub(super) const TERM_SERVE: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_TERM), transfer: false, ops: 0,
};

/// The source of the call right badged with a job's id that `TERMD.ELF` lends
/// the shell for that job (`Terminal::lend_job`): `WRITE` with `transfer`, and
/// no `READ`, so a slip in what it lends could hand on a call right, never
/// the serving one. It calls nothing through it.
pub(super) const TERM_JOB_SOURCE: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_TERM), transfer: true, ops: 0,
};
