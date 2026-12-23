// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The shell's capability tables: scratch trees, launch grants and the optional rows they add.

use super::*;

/// The tree on `/`, read-only: the task's root `Cap<Dir>`
/// (`azos_abi::invoke::ROOT_DIR_RESOURCE`). Every open of a ring-3 task is made
/// beneath a directory it holds. It NAMES, it does not write: an open or a
/// call that changes the tree needs a write tree (`FAT_RW`, a scratch, ...)
/// covering the file. Only a row that opens the paths a user types or a POSIX
/// program names holds it, and its row says so; every other row holds the one
/// directory it reads (its own, `libsys::fs::own_dir`) and nothing above it.
/// It does not reach another row's scratch beneath [`SCRATCH_ROOT`]: the
/// kernel opens a path there only for a task holding a tree that covers it
/// at or beneath [`SCRATCH_ROOT`] (`azos_caps::file_cap::scratch_guarded`).
pub(super) const ROOT_RO: CapSpec = CapSpec {
    kind: CapKind::Node,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(b"/"), transfer: false, actuator: false, ops: 0,
};

/// The `/tmp` tree, read-write: with Kconfig `SHARED_TMP` the scratch the rows
/// that need one share; without it the component manager's alone, which makes
/// each row's private directory beneath it ([`scratch`]).
pub(super) const TMP_RW: CapSpec = CapSpec {
    kind: CapKind::Node,
    perms: CapPerms::RW,
    target: MaybeStr::from_bytes(SCRATCH_ROOT), transfer: false, actuator: false, ops: 0,
};

/// A row's scratch, read-write: `own`, its directory beneath [`SCRATCH_ROOT`]
/// that no other row is granted and the component manager makes empty
/// (`scratch_of`), or `/tmp` itself where it is shared.
pub(super) const fn scratch(own: &'static [u8]) -> CapSpec<'static> {
    CapSpec {
        kind: CapKind::Node,
        perms: CapPerms::RW,
        target: MaybeStr::from_bytes(if PRIVATE_SCRATCH { own } else { SCRATCH_ROOT }),
        transfer: false,
        actuator: false, ops: 0,
    }
}

/// The scratch of `SH.ELF`, `COREUTIL.ELF`, `KIBI.ELF` and the Linux rows.
pub(super) const SH_SCRATCH: CapSpec = scratch(b"/tmp/SH");

pub(super) const COREUTIL_SCRATCH: CapSpec = scratch(b"/tmp/COREUTIL");

pub(super) const KIBI_SCRATCH: CapSpec = scratch(b"/tmp/KIBI");

#[cfg(feature = "linux-abi-test")]
pub(super) const LXHELLO_SCRATCH: CapSpec = scratch(b"/tmp/LXHELLO");

#[cfg(feature = "linux-threads-test")]
pub(super) const LXTHR_SCRATCH: CapSpec = scratch(b"/tmp/LXTHR");

/// `SH.ELF`'s authority outside `CONSOLE_LOCKDOWN`: [`SH_CAPS_ROWS`], plus
/// (gate only, `relibc-hello-test`) the right to start `HELLOC.ELF`.
#[cfg(not(feature = "relibc-hello-test"))]
pub(super) const SH_CAPS_UNLOCKED: &[CapSpec] = SH_CAPS_ROWS;

#[cfg(feature = "relibc-hello-test")]
pub(super) const SH_CAPS_UNLOCKED: &[CapSpec] = &SH_CAPS_WITH_HELLOC;

#[cfg(feature = "relibc-hello-test")]
pub(super) const SH_CAPS_WITH_HELLOC: [CapSpec<'static>; SH_CAPS_ROWS.len() + 1] = caps_concat(SH_CAPS_ROWS, &[CapSpec {
    kind: CapKind::Node,
    perms: CapPerms::EXEC,
    target: MaybeStr::from_bytes(TASK_HELLOC_IMAGE), transfer: false, actuator: false, ops: 0,
}]);

/// [`SH_CAPS`], plus the right to start `PKG.ELF` when the topology carries
/// its row, plus (gate only, `linux-abi-test`) the right to start
/// `LXHELLO.ELF`.
#[cfg(not(feature = "linux-abi-test"))]
pub(super) const SH_CAPS_ROWS: &[CapSpec] = if PKGD_ROW { &SH_CAPS_WITH_PKG } else { SH_CAPS };

#[cfg(not(feature = "linux-abi-test"))]
pub(super) const SH_CAPS_WITH_PKG: [CapSpec<'static>; SH_CAPS.len() + 1] = sh_caps_plus(&[PKG_LAUNCH]);

#[cfg(feature = "linux-abi-test")]
pub(super) const LXHELLO_LAUNCH: CapSpec = CapSpec {
    kind: CapKind::Node,
    perms: CapPerms::EXEC,
    target: MaybeStr::from_bytes(TASK_LXHELLO_IMAGE), transfer: false, actuator: false, ops: 0,
};

/// Gate builds: the launch grants of the Linux test rows this build carries,
/// and the package tool's (the gate's classes all carry the installer's rows).
#[cfg(feature = "linux-abi-test")]
const _: () = assert!(PKGD_ROW, "linux-abi-test: the shell's launch list below includes PKG.ELF");

#[cfg(feature = "linux-abi-test")]
pub(super) const SH_CAPS_ROWS: &[CapSpec] = &SH_CAPS_UNLOCKED_LX;

/// [`SH_CAPS`] followed by `extra`, as one array of exactly that length. It
/// replaced a list that copied `SH_CAPS[0]`, `SH_CAPS[1]`, ... by index,
/// which went stale each time a grant was added to `SH_CAPS`.
///
pub(super) const fn sh_caps_plus<const N: usize>(extra: &[CapSpec<'static>]) -> [CapSpec<'static>; N] {
    assert!(N == SH_CAPS.len() + extra.len(), "sh_caps_plus: N is SH_CAPS plus extra");
    let mut out = [SH_CAPS[0]; N];
    let mut i = 0;
    while i < SH_CAPS.len() {
        out[i] = SH_CAPS[i];
        i += 1;
    }
    let mut j = 0;
    while j < extra.len() {
        out[SH_CAPS.len() + j] = extra[j];
        j += 1;
    }
    out
}
