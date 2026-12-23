// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Introspection and toolbox capability tables and the lockdown lists.

use super::*;

/// `READ` on the kernel's `net` endpoint: `host` asks its resolver, `ntp` reads
/// the SNTP client's state. Observation only (`Net` needs `READ` for both ops).
pub(super) const TOOLBOX_NET_CAP: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(RESOURCE_NET), transfer: false, actuator: false, ops: 0,
};

/// `READ` on the kernel's `clock` endpoint: `ntp` shows how the discipline
/// stands (`Clock::status`). Not the right to move time, which only the PTP
/// daemon holds.
pub(super) const TOOLBOX_CLOCK_CAP: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(RESOURCE_CLOCK), transfer: false, actuator: false, ops: 0,
};

/// `WRITE` on the kernel's `clock.step` endpoint: `clock step` moves the wall
/// clock as the operator, past the budget and the floor an unauthenticated
/// source meets (`Clock::operator_step`). The one way to set a clock whose
/// posture admits no unauthenticated step. Not transferable.
pub(super) const TOOLBOX_CLOCK_STEP_CAP: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_CLOCK_STEP), transfer: false, actuator: false, ops: 0,
};

/// `WRITE` on the boot volume's `volume.0` endpoint: `fsck` runs the check
/// of the mounted volume. It counts and repairs nothing; the right is the
/// right to hold the volume for the walk. A `[volume.NAME]` row's check
/// (`volume.<partition>`) is the signed topology's to grant.
pub(super) const TOOLBOX_VOLUME_CAP: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_VOLUME_BOOT), transfer: false, actuator: false, ops: 0,
};

/// `READ|WRITE` on the kernel's `sound.0` endpoint (Kconfig DRV_VIRTIO_SND):
/// `beep` opens a playback stream, posts periods and drains it. `WRITE` runs a
/// stream; capture is a different stream whose `open` also needs the `mic`
/// effect of the row's class, which no tool of this image asks for.
pub(super) const TOOLBOX_SOUND_CAP: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::RW,
    target: MaybeStr::from_bytes(RESOURCE_SOUND), transfer: false, actuator: false, ops: 0,
};

/// The call right on the audio server's endpoint (Kconfig AUDIOD), lent
/// (`transfer = true`, which is what gives a row `DUP`: never its letters) so
/// the tool can derive the badged copy the server tells its streams apart by
/// (`cap_derive`): `beep` plays through the server when the row holds this,
/// and the row then holds no `sound.0` (the device has one holder). `WRITE`
/// only: `READ` is the grant that serves the endpoint.
pub(super) const TOOLBOX_AUDIO_CAP: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_AUDIO), transfer: true, actuator: false, ops: 0,
};

/// `TOOLBOX.ELF`'s authority outside `CONSOLE_LOCKDOWN`, in order: the full
/// task view, for `ps`; the introspection regions (Kconfig INSPECT), the admin
/// one after the task view, whose grant asks the table for it (the admin
/// warrant); `READ` on the `net` and `clock` endpoints (`host`, `ntp`),
/// `WRITE` on `clock.step` (`clock step`) and
/// `WRITE` on `volume.0` (`fsck`); the
/// audio server's endpoint when the build has it (Kconfig AUDIOD), else the
/// sound endpoint when the build has the device (`beep`); the read-only root
/// directory ([`ROOT_RO`]); and the call rights on the input server's and the
/// compositor's endpoints with their rows.
pub(super) const TOOLBOX_CAPS_BUILT: ([CapSpec<'static>; 12], usize) = {
    let mut caps = [ROOT_RO; 12];
    let mut n = 0;
    caps[n] = TASK_VIEW_CAP;
    n += 1;
    if azos_limits::INSPECT {
        caps[n] = INSPECT_PUBLIC_CAP;
        n += 1;
        if azos_limits::INSPECT_ADMIN_PAGES != 0 {
            caps[n] = INSPECT_ADMIN_CAP;
            n += 1;
        }
    }
    caps[n] = TOOLBOX_NET_CAP;
    caps[n + 1] = TOOLBOX_CLOCK_CAP;
    caps[n + 2] = TOOLBOX_CLOCK_STEP_CAP;
    caps[n + 3] = TOOLBOX_VOLUME_CAP;
    n += 4;
    if AUDIOD_ROW {
        caps[n] = TOOLBOX_AUDIO_CAP;
        n += 1;
    } else if azos_limits::DRV_VIRTIO_SND {
        caps[n] = TOOLBOX_SOUND_CAP;
        n += 1;
    }
    // No write tree: the tools that change files are `COREUTIL.ELF`'s.
    #[cfg(feature = "toolbox-write-canary")]
    {
        caps[n] = FAT_RW;
        n += 1;
    }
    caps[n] = ROOT_RO;
    n += 1;
    // With the input server's row, the call right on `endpoint.input` (`input
    // watch` asks it for the focus), after the root.
    if INPUTD_ROW {
        caps[n] = INPUT_CALL;
        n += 1;
    }
    // With the compositor's row, the call right on its endpoint (`window` attaches
    // a window of its own), after the input server's.
    if COMPOSITOR_ROW {
        caps[n] = COMPOSITOR_CALL;
        n += 1;
    }
    (caps, n)
};

pub(super) const TOOLBOX_CAPS: &[CapSpec] = TOOLBOX_CAPS_BUILT.0.split_at(TOOLBOX_CAPS_BUILT.1).0;

/// The public introspection region (Kconfig INSPECT), `READ|MAP`: `inspect`
/// maps it and walks the kernel's tree with loads (`azos_ipc::inspect_region`).
pub(super) const INSPECT_PUBLIC_CAP: CapSpec = CapSpec {
    kind: CapKind::MemObj,
    perms: CapPerms::READ.union(CapPerms::MAP),
    target: MaybeStr::from_bytes(b"inspect.public"), transfer: false, actuator: false, ops: 0,
};

/// The admin introspection region, `READ|MAP`: the tasks' names and states.
/// Granted only to a row that also lists [`TASK_VIEW_CAP`] before it.
pub(super) const INSPECT_ADMIN_CAP: CapSpec = CapSpec {
    kind: CapKind::MemObj,
    perms: CapPerms::READ.union(CapPerms::MAP),
    target: MaybeStr::from_bytes(b"inspect.admin"), transfer: false, actuator: false, ops: 0,
};

/// A view region of the introspection tree (`azos_ipc::inspect_region`):
/// `READ|MAP` on `inspect.<view>`, the signed topology's wiring one service
/// needs, granted only to the rows that declare it.
pub(super) const fn inspect_view(target: &'static [u8]) -> CapSpec<'static> {
    CapSpec { kind: CapKind::MemObj, perms: CapPerms::READ.union(CapPerms::MAP), target: MaybeStr::from_bytes(target), transfer: false, actuator: false, ops: 0 }
}

/// The name server's view: the rows' imports, the endpoints it holds.
pub(super) const INSPECT_NAMES_CAP: CapSpec = inspect_view(b"inspect.names");

/// The RPC server's view: the peers, the exports of the endpoints it holds.
pub(super) const INSPECT_RPC_CAP: CapSpec = inspect_view(b"inspect.rpc");

/// The MCP bridge's view: the endpoints it holds with the call and lend right.
pub(super) const INSPECT_MCP_CAP: CapSpec = inspect_view(b"inspect.mcp");

/// The component manager's view: the plan it starts.
pub(super) const INSPECT_COMPONENTS_CAP: CapSpec = inspect_view(b"inspect.components");

/// The logins of the signed topology (`[login.NAME]` rows).
pub(super) const INSPECT_LOGINS_CAP: CapSpec = inspect_view(b"inspect.logins");

/// The topology's `[clock]` row.
pub(super) const INSPECT_CLOCK_CAP: CapSpec = inspect_view(b"inspect.clock");

/// The device id, the topology counter floor and the boot count (`inspect.device`).
pub(super) const INSPECT_DEVICE_CAP: CapSpec = inspect_view(b"inspect.device");

/// Under `CONSOLE_LOCKDOWN`: no task view and no introspection region, as
/// before; the tools still read files, beneath the read-only root.
pub(super) const TOOLBOX_CAPS_LOCKDOWN: &[CapSpec] = &[ROOT_RO];

/// Under `CONSOLE_LOCKDOWN`: the volume is not the shell's to change, and it
/// may not start a privileged tool (no launch grant on `POWER.ELF`). It still
/// reads (the root directory, read-only) and writes its scratch.
pub(super) const SH_CAPS_LOCKDOWN: &[CapSpec] = {
    const TOOLBOX: CapSpec = launch(TASK_TOOLBOX_IMAGE);
    const COREUTIL: CapSpec = launch(TASK_COREUTIL_IMAGE);
    match (azos_limits::USERSPACE_TOOLBOX, azos_limits::USERSPACE_COREUTIL) {
        (true, true) => &[TOOLBOX, COREUTIL, SH_SCRATCH, ROOT_RO],
        (true, false) => &[TOOLBOX, SH_SCRATCH, ROOT_RO],
        (false, true) => &[COREUTIL, SH_SCRATCH, ROOT_RO],
        (false, false) => &[SH_SCRATCH, ROOT_RO],
    }
};
