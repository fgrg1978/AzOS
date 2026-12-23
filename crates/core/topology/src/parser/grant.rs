// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The tables one grant of a `caps` list is read by: the perm letters, the
//! grants a `thaws` key may sit on, which grants `ops` may narrow, and the
//! keys an inline grant may spell. `crate::emit::emit_grant_schema` writes the
//! grant schema from these and from [`super::cap_kind_word`].

use azos_abi::cap::{CapKind, CapPerms};

use crate::types::WakeKind;

const PERM_LETTERS: [(u8, CapPerms); 6] = [
    (b'r', CapPerms::READ),
    (b'w', CapPerms::WRITE),
    (b'x', CapPerms::EXEC),
    (b'd', CapPerms::DUP),
    (b't', CapPerms::TRANSFER),
    (b'm', CapPerms::MAP),
];

const WAKE_GRANTS: [(CapKind, &str, WakeKind); 3] = [
    (CapKind::Device, "irq.", WakeKind::Irq),
    (CapKind::Device, "msi.", WakeKind::Irq),
    (CapKind::MemObj, "input.events", WakeKind::Input),
];

const KEYS: [&str; 6] = ["kind", "target", "perm", "transfer", "ops", "thaws"];

const RESERVED_KEYS: [&str; 4] = ["tripwire", "label", "ttl", super::EFFECT_RAISE_KEY];

const TASK_ENDPOINT_PREFIX: &str = "endpoint.";

/// The letters `perm` spells, lower case, each with the right it reads as.
/// Either case reads.
pub fn perm_letters() -> &'static [(u8, CapPerms)] {
    &PERM_LETTERS
}

/// The kind and target a `thaws` key may sit on, and the wake source it
/// makes. A target ending in `.` names a family (`irq.<N>`); any other names
/// one target.
pub fn wake_grants() -> &'static [(CapKind, &'static str, WakeKind)] {
    &WAKE_GRANTS
}

/// The wake source a grant of `kind` on `target` is, or `None` when `thaws`
/// may not sit on it.
pub fn wake_source(kind: CapKind, target: &[u8]) -> Option<WakeKind> {
    WAKE_GRANTS
        .iter()
        .find(|(k, t, _)| {
            *k == kind && if t.ends_with('.') { target.starts_with(t.as_bytes()) } else { target == t.as_bytes() }
        })
        .map(|w| w.2)
}

/// Whether `ops` may narrow a grant of `kind` on `target`: only an interface
/// the kernel hosts. A task's endpoint (`endpoint.<name>`) has no op table the
/// kernel could hold a call to, and another kind's `OP_MASK` is a mask of op
/// classes, not of ops.
pub fn grant_takes_ops(kind: CapKind, target: &[u8]) -> bool {
    kind == CapKind::Endpoint && !target.starts_with(TASK_ENDPOINT_PREFIX.as_bytes())
}

/// The target prefix of a task's endpoint, on which `ops` is refused.
pub fn task_endpoint_prefix() -> &'static str {
    TASK_ENDPOINT_PREFIX
}

/// The keys a grant may carry (`perms` and `resource` read as `perm` and
/// `target`).
pub fn grant_keys() -> &'static [&'static str] {
    &KEYS
}

/// The keys a grant may spell that this format refuses as
/// [`super::ParseError::Reserved`].
pub fn grant_reserved_keys() -> &'static [&'static str] {
    &RESERVED_KEYS
}
