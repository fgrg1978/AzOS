// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The terminal server and the login server rows.

use super::*;

/// The input event ring, `READ|WRITE|MAP`: the server reads the events and
/// moves the ring's tail (`azos_ipc::kregion`).
pub(super) const TERM_INPUT_EVENTS: CapSpec = CapSpec {
    kind: CapKind::MemObj,
    perms: CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::MAP),
    target: MaybeStr::from_bytes(b"input.events"), transfer: false, actuator: false, ops: 0,
};

/// The console screen region, `READ|WRITE|MAP`: the server reads the text and
/// the scrollback and writes the overlay it wants drawn.
pub(super) const TERM_CONSOLE_SCREEN: CapSpec = CapSpec {
    kind: CapKind::MemObj,
    perms: CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::MAP),
    target: MaybeStr::from_bytes(b"console.screen"), transfer: false, actuator: false, ops: 0,
};

/// `TERMD.ELF`'s authority: the right to serve `endpoint.term`, and the two
/// kernel-owned regions it turns into keys and a mouse (`input.events` where
/// there is an input driver, `console.screen` where there is a framebuffer
/// console). Console input is claimed with `LOG_CONSOLE_WAIT`, which its
/// seccomp profile lists; it holds no other capability.
///
/// Behind a console login ([`LOGIND_ROW`]) it also holds the call right on
/// `endpoint.login` ([`LOGIN_CALL`]), listed after the endpoint it serves: the
/// credential its secure-attention prompt makes goes to the login service, and
/// the end of the session is asked of it. Last, the source of the terminals it
/// lends jobs ([`TERM_JOB_SOURCE`]). It finds each by the endpoint it names
/// (`CAP_INFO_ENDPOINT`), so neither the order nor the rights tell them apart.
///
/// Where a USB device may wait for an administrator ([`TERM_ASKS_USB`]) it also
/// reads the public introspection region: what the device says it is, which the
/// secure-attention prompt shows. The answer is the login service's to give.
const TERMD_CAPS_BUILT: ([CapSpec<'static>; 6], usize) = {
    let mut caps = [TERM_SERVE; 6];
    let mut n = 1;
    if LOGIND_ROW {
        caps[n] = LOGIN_CALL;
        n += 1;
    }
    if TERM_INPUT_RING {
        caps[n] = TERM_INPUT_EVENTS;
        n += 1;
        if TERM_SCREEN_REGION {
            caps[n] = TERM_CONSOLE_SCREEN;
            n += 1;
        }
    }
    if TERM_ASKS_USB {
        caps[n] = INSPECT_PUBLIC_CAP;
        n += 1;
    }
    caps[n] = TERM_JOB_SOURCE;
    (caps, n + 1)
};

pub(super) const TERMD_CAPS: &[CapSpec] = TERMD_CAPS_BUILT.0.split_at(TERMD_CAPS_BUILT.1).0;


/// The server half of `endpoint.login`: `READ` claims it for `LOGIND.ELF`.
pub(super) const LOGIN_SERVE: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_LOGIN), transfer: false, actuator: false, ops: 0,
};

/// The caller half: the right to ask the login service, and nothing more
/// (`WRITE` claims no service).
pub(super) const LOGIN_CALL: CapSpec = CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_LOGIN), transfer: false, actuator: false, ops: 0,
};

/// The right to start the shell, the session of a user: `Cap<Launch>` on
/// `SH.ELF`, `SYS_SPAWN_EX` checks it against the image the file's digest
/// resolves to. The manager holds the same grant for the shell it starts when
/// nobody is enrolled.
pub(super) const SH_LAUNCH: CapSpec = CapSpec {
    kind: CapKind::Node,
    perms: CapPerms::EXEC,
    target: MaybeStr::from_bytes(TASK_SH_IMAGE), transfer: false, actuator: false, ops: 0,
};

/// `LOGIND.ELF`'s authority: `READ` on `endpoint.login` (it serves it), `EXEC`
/// on `keys` masked to the `login` op ([`KEYS_LOGIN`]: it verifies a credential
/// and makes or uses no key), the right to start the shell ([`SH_LAUNCH`]), and
/// the kernel's view of the signed topology's logins ([`INSPECT_LOGINS_CAP`]:
/// whether anybody is enrolled). No file tree, no device, no socket, no entropy.
pub(super) const LOGIND_CAPS: &[CapSpec] = &[LOGIN_SERVE, KEYS_LOGIN, SH_LAUNCH, INSPECT_LOGINS_CAP];
