// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Input and compositor rows.

use super::*;

/// `INPUTD.ELF`'s one grant of its endpoint: `READ` claims it for the server,
/// `WRITE` with `transfer` is the call right it derives its warrants from (each
/// with a badge only the server names, `azos_devif::input::warrant_badge`) and
/// lends. One grant, not two: `SYS_CAP_INFO` finds a capability by endpoint, and
/// of two on the same endpoint it answers the first, so the server could not
/// tell which one it holds.
pub(super) const INPUT_SERVE: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ.union(CapPerms::WRITE),
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_INPUT), transfer: true, actuator: false, ops: 0,
};

/// The caller half: the right to ask for the focus, and nothing more (`WRITE`
/// claims no service). It is unbadged and held by every program started through
/// `TOOLBOX.ELF`, so it is also the right to take the focus from the holder; after
/// the Secure Attention Key, with a compositor in the build, the input server
/// refuses it until the trusted surface ([`INPUT_TRUSTED`]) has taken the focus.
pub(super) const INPUT_CALL: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_INPUT), transfer: false, actuator: false, ops: 0,
};

/// The focus page, `READ|WRITE|MAP`: the server writes who holds the keyboard
/// and consumes the stream the drivers write; the drivers read the word. This
/// row is the only one granted it (the terminal server's grant of the events
/// region is read-write, so the page is its own: `azos_ipc::kregion`).
pub(super) const INPUTD_FOCUS: CapSpec = CapSpec {
    kind: CapKind::MemObj,
    perms: CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::MAP),
    target: MaybeStr::from_bytes(b"input.focus"), transfer: false, actuator: false, ops: 0,
};

/// `INPUTD.ELF`'s authority.
pub(super) const INPUTD_CAPS: &[CapSpec] = &[INPUT_SERVE, INPUTD_FOCUS];

/// `COMPSRV.ELF`'s one grant of its endpoint: `READ` claims it for the server,
/// `WRITE` with `transfer` is the call right it derives each window's right from
/// (with a badge only the server names, `azos_compositor::window_badge`) and lends.
/// One grant, not two, for the reason [`INPUT_SERVE`] gives.
pub(super) const COMPOSITOR_SERVE: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ.union(CapPerms::WRITE),
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_COMPOSITOR), transfer: true, actuator: false, ops: 0,
};

/// The caller half: the right to attach a window and post its damage, and
/// nothing more (`WRITE` claims no service).
pub(super) const COMPOSITOR_CALL: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_COMPOSITOR), transfer: false, actuator: false, ops: 0,
};

/// Connector 0 of the kernel's `Display` interface with all three classes:
/// `READ` observes it, `WRITE` makes surfaces and presents, `EXEC` claims the
/// screen. The one row that holds `WRITE` or `EXEC` on it.
pub(super) const COMPOSITOR_DISPLAY: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::EXEC),
    target: MaybeStr::from_bytes(b"display.0"), transfer: false, actuator: false, ops: 0,
};

/// The trusted surface's call right on `endpoint.input`: `EXEC` beside the call
/// right, which the seeder (`azos_ipc::cap_seed`) stamps with
/// [`azos_devif::input::TRUSTED_BADGE`]. After the Secure Attention Key the input
/// server grants the focus to this caller alone (`userspace/services/inputd/src/
/// focus.rs`). Only this row holds it; [`INPUT_CALL`] is the plain one.
pub(super) const INPUT_TRUSTED: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE.union(CapPerms::EXEC),
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_INPUT), transfer: false, actuator: false, ops: 0,
};

/// `COMPSRV.ELF`'s authority.
pub(super) const COMPOSITOR_CAPS: &[CapSpec] = if DECISD_RUNS {
    &[COMPOSITOR_SERVE, COMPOSITOR_DISPLAY, INPUT_TRUSTED, DECISIONS_CALL]
} else {
    &[COMPOSITOR_SERVE, COMPOSITOR_DISPLAY, INPUT_TRUSTED]
};
