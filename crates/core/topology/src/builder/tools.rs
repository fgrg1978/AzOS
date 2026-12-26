// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Power, trace, storage and coreutil rows, and the shell's launch list.

use super::*;

/// `POWER.ELF`'s authority: the `power` endpoint (the machine off, asleep, its
/// CPUs) and the `energypolicy` one (the clocks), each `WRITE` to change and
/// `READ` to read, `READ` of the power
/// monitor (`sensor.9`) whose samples the battery model is made from, and the
/// call right (`EXEC`) on the `DevicePower` endpoint of each device it manages
/// ([`pm_call`]). Under `power-cap-canary` both are `READ` only, so every operation
/// that changes something is refused by the right, recorded and printed (gate
/// row `sh: power refused without the power right`).
pub(super) const POWER_CAPS: &[CapSpec] = match (INADRV_ROW, RNGDRV_ROW) {
    (false, false) => &[POWER_CALL, POLICY_CALL, POWER_MONITOR, PM_GPIO],
    (true, false) => &[POWER_CALL, POLICY_CALL, POWER_MONITOR, PM_GPIO, PM_INA],
    (false, true) => &[POWER_CALL, POLICY_CALL, POWER_MONITOR, PM_GPIO, PM_RNG],
    (true, true) => &[POWER_CALL, POLICY_CALL, POWER_MONITOR, PM_GPIO, PM_INA, PM_RNG],
};

const POWER_CALL: CapSpec = power_family(b"power");
const POLICY_CALL: CapSpec = power_family(b"energypolicy");

const fn power_family(endpoint: &'static [u8]) -> CapSpec<'static> {
    CapSpec {
        kind: CapKind::Endpoint,
        perms: if cfg!(feature = "power-cap-canary") { CapPerms::READ } else { CapPerms::RW },
        target: MaybeStr::from_bytes(endpoint), transfer: false, actuator: false, ops: 0,
    }
}
const POWER_MONITOR: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(b"sensor.9"), transfer: false, actuator: false, ops: 0,
};
const PM_GPIO: CapSpec = pm_call(RESOURCE_ENDPOINT_PM_GPIO);
const PM_INA: CapSpec = pm_call(RESOURCE_ENDPOINT_PM_INA);
const PM_RNG: CapSpec = pm_call(RESOURCE_ENDPOINT_PM_RNG);

/// The calling grant of a device's `DevicePower` endpoint: `EXEC` is control
/// (`set_idle_timeout`, `suspend`, `resume`), which the kernel badges with the
/// device's class and the classes read + exec. On an endpoint nobody serves it
/// is dormant.
const fn pm_call(endpoint: &'static [u8]) -> CapSpec<'static> {
    CapSpec {
        kind: CapKind::Endpoint,
        perms: CapPerms::EXEC,
        target: MaybeStr::from_bytes(endpoint), transfer: false, actuator: false, ops: 0,
    }
}

/// Live `POWER.ELF` instances where it starts at boot: the resident service and the shell's tool beside it.
pub(super) const POWER_INSTANCES: u16 = 2;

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
        target: MaybeStr::from_bytes(b"trace"), transfer: false, actuator: false, ops: 0,
    },
    FAT_KEPT,
];

#[cfg(feature = "trace-cap-canary")]
pub(super) const TRACECTL_CAPS: &[CapSpec] = &[FAT_KEPT];

/// The `/fat` tree for a tool that changes the files a person names.
pub(super) const FAT_RW: CapSpec = CapSpec::folder(FAT_TREE, DirRights::WORK);

/// The `/fat` tree for a row that lends it, or a directory in it, to the programs it starts.
pub(super) const FAT_LENT: CapSpec = CapSpec::folder(FAT_TREE, DirRights::ALL);

/// The `/fat` tree for a program that opens files there by name and writes its own beside them.
pub(super) const FAT_KEPT: CapSpec = CapSpec::folder(FAT_TREE, KEEP);

/// Where a service that reads files at the volume's root has its own directory. Canary `narrowed-root-canary`: the root
/// directory instead.
const FAT_READ_TREE: &[u8] = if cfg!(feature = "narrowed-root-canary") { b"/" } else { FAT_TREE };

/// The `/fat` tree, to read: the own directory of a service that opens files whose names it knows at the volume's root
/// and changes none.
pub(super) const FAT_RO: CapSpec = CapSpec::folder(FAT_READ_TREE, DirRights::READ);

/// [`FAT_RO`] for a service that also asks which names are there.
pub(super) const FAT_LISTED: CapSpec = CapSpec::folder(FAT_READ_TREE, DirRights::VIEW);

/// The ext4 volume's partition: Kconfig `FS_EXT4_RING3_PARTITION`, a GPT GUID.
const EXT4_PARTITION: [u8; 16] = match crate::guid_from_text(azos_limits::FS_EXT4_RING3_PARTITION.as_bytes()) {
    Some(guid) => guid,
    None => panic!("FS_EXT4_RING3_PARTITION is not a GPT GUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)"),
};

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

/// The built-in `[swap.main]` row, of a kernel that swaps to a partition: Kconfig `MM_SWAP_PARTITION`, a GPT GUID.
pub const SWAP_MAIN: SwapSpec<'static> = SwapSpec {
    name: MaybeStr::from_bytes(b"main"),
    partition: match crate::guid_from_text(azos_limits::MM_SWAP_PARTITION.as_bytes()) {
        Some(guid) => guid,
        None => panic!("MM_SWAP_PARTITION is not a GPT GUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)"),
    },
    volume: MaybeStr::from_bytes(b""),
};

const PARTITION_TARGET_LEN: usize = b"block.gpt.".len() + 36;

/// `block.gpt.<GUID>`.
const fn partition_target(guid: &str) -> [u8; PARTITION_TARGET_LEN] {
    const HEAD: &[u8] = b"block.gpt.";
    let guid = guid.as_bytes();
    let mut t = [0u8; PARTITION_TARGET_LEN];
    let mut i = 0;
    while i < t.len() {
        t[i] = if i < HEAD.len() { HEAD[i] } else { guid[i - HEAD.len()] };
        i += 1;
    }
    t
}

/// The partition of [`EXT4_PARTITION`].
pub(super) const EXT4_TARGET: &[u8] = &partition_target(azos_limits::FS_EXT4_RING3_PARTITION);

/// The system's image on the installation medium: Kconfig `INSTALL_IMAGE_PARTITION`, a GPT GUID.
const INSTALL_IMAGE_TARGET: &[u8] = {
    assert!(
        crate::guid_from_text(azos_limits::INSTALL_IMAGE_PARTITION.as_bytes()).is_some(),
        "INSTALL_IMAGE_PARTITION is not a GPT GUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)"
    );
    &partition_target(azos_limits::INSTALL_IMAGE_PARTITION)
};

/// `INSTALL.ELF`'s authority. It reaches a sector of a disk only once a person said so.
pub(super) const INSTALL_CAPS: &[CapSpec] = &[
    CapSpec {
        kind: CapKind::Endpoint,
        perms: CapPerms::RW,
        target: MaybeStr::from_bytes(b"block.install_target"), transfer: false, actuator: false, ops: 0,
    },
    CapSpec {
        kind: CapKind::Endpoint,
        perms: CapPerms::READ,
        target: MaybeStr::from_bytes(INSTALL_IMAGE_TARGET), transfer: false, actuator: false, ops: 0,
    },
    ENTROPY_READ,
];

/// Live `COREUTIL.ELF` instances: Kconfig `COREUTIL_INSTANCES`.
pub(super) const COREUTIL_INSTANCES: u16 = azos_limits::COREUTIL_INSTANCES as u16;

/// `COREUTIL.ELF`'s authority outside `CONSOLE_LOCKDOWN`: `/fat` and its own
/// scratch read-write (not the USB stick, which only the shell writes, and which
/// it lends to no tool for writing) and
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
/// of the optional rows ([`SH_CAPS_ROWS`]): [`SH_CAPS_BASE`], and with
/// Kconfig `USB_STORAGE_VOLUME` the stick's volume read-write ([`USB_RW`]),
/// so a redirection writes the crash log out to it (`cat /fat/CRASH.LOG >
/// /usb/CRASH.LOG`). No other row may change the stick; a row with [`ROOT_RO`]
/// reads it, and the package tool gets a package there from the shell.
pub(super) const SH_CAPS: &[CapSpec] = if azos_limits::USB_STORAGE_VOLUME { &SH_CAPS_WITH_USB } else { SH_CAPS_BASE };

pub(super) const SH_CAPS_WITH_USB: [CapSpec<'static>; SH_CAPS_BASE.len() + 1] = caps_concat(SH_CAPS_BASE, &[USB_RW]);

/// The USB stick's volume. The shell lends the file of a redirection to the program that fills it; no program is lent the stick
/// to change it.
pub(super) const USB_RW: CapSpec = CapSpec::folder(crate::types::USB_VOLUME_PATH, DirRights::ALL);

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

/// The shell's trees after its launches. The root directory ([`ROOT_LENT`]) is
/// what it opens its paths beneath: it resolves every path the user types.
/// A redirection or `mkdir` changes only where `/fat` or its scratch covers it.
pub(super) const SH_TREES: &[CapSpec] = &[FAT_LENT, SH_SCRATCH, TASK_VIEW_CAP, ROOT_LENT];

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
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_TERM), transfer: false, actuator: false, ops: 0,
};

/// The source of the call right badged with a job's id that `TERMD.ELF` lends
/// the shell for that job (`Terminal::lend_job`): `WRITE` with `transfer`, and
/// no `READ`, so a slip in what it lends could hand on a call right, never
/// the serving one. It calls nothing through it.
pub(super) const TERM_JOB_SOURCE: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_TERM), transfer: true, actuator: false, ops: 0,
};
