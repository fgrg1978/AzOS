// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The tables one grant of a `caps` list is read by: the perm letters, the
//! grants a `thaws` key may sit on, which grants `ops` may narrow, and the
//! keys an inline grant may spell. `crate::emit::emit_grant_schema` writes the
//! grant schema from these and from [`super::cap_kind_word`].

use azos_abi::cap::{CapKind, CapPerms, DirRights};

use super::ParseError;
use crate::types::{BusDevice, CapSpec, MaybeStr, WakeKind};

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

const RESERVED_KEYS: [&str; 5] = ["tripwire", "label", "ttl", "place", super::EFFECT_RAISE_KEY];

const TASK_ENDPOINT_PREFIX: &str = "endpoint.";

/// The letters `perm` spells, lower case, each with the right it reads as.
/// Either case reads.
pub fn perm_letters() -> &'static [(u8, CapPerms)] {
    &PERM_LETTERS
}

/// The letters `perm` spells on a directory, each with the class it reads as. `d` and `w` are not the letters of the same
/// name in [`perm_letters`].
pub fn dir_letters() -> &'static [(u8, DirRights)] {
    &azos_abi::cap::DIR_LETTERS
}

/// The rights `perm` spells on any grant but a directory's.
pub(super) fn cap_perms(s: &[u8]) -> Result<CapPerms, ParseError> {
    let mut p = CapPerms::NONE;
    for &b in s {
        let lower = b.to_ascii_lowercase();
        let &(_, right) = perm_letters().iter().find(|(l, _)| *l == lower).ok_or(ParseError::UnknownEnumValue)?;
        p = p.union(right);
    }
    Ok(p)
}

/// The grant of the directory `target` with the classes `letters` spell, and [`DirRights::LEND`] when the row says `transfer`.
/// `narrowed`: it has an `ops`, `class` or `thaws` key, which say nothing about a directory.
pub(super) fn folder<'a>(target: MaybeStr<'a>, letters: &[u8], lend: bool, narrowed: bool) -> Result<CapSpec<'a>, ParseError> {
    if narrowed {
        return Err(ParseError::BadValue);
    }
    let rights = parse_dir_rights(letters)?;
    Ok(CapSpec::folder(target.as_bytes(), if lend { rights.union(DirRights::LEND) } else { rights }))
}

/// The classes `perm` spells on a directory. One that gives nothing to do there is refused: a row that lends a directory
/// names what may be done in it.
fn parse_dir_rights(s: &[u8]) -> Result<DirRights, ParseError> {
    let mut rights = DirRights::NONE;
    for &b in s {
        let lower = b.to_ascii_lowercase();
        let &(_, class) = dir_letters().iter().find(|(l, _)| *l == lower).ok_or(ParseError::UnknownEnumValue)?;
        rights = rights.union(class);
    }
    if rights.without(DirRights::LEND) == DirRights::NONE {
        return Err(ParseError::BadValue);
    }
    Ok(rights)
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

/// Whether an integer `ops` may narrow a grant of `kind` on `target`: only an interface
/// the kernel hosts. A task's endpoint (`endpoint.<name>`) has no op table the
/// kernel could hold a call to. A device grant names op classes in a list instead
/// ([`grant_class_kind`](super::grant_class_kind)).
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

/// A bus grant names its device in the one spelling it has. The class `actuator` marks a device the bus proxy can tell
/// apart: a grant of anything else has none to mark.
pub(super) fn one_bus_device(spec: &CapSpec<'_>) -> Result<(), ParseError> {
    if !spec.is_bus_device() {
        return if spec.actuator { Err(ParseError::BadValue) } else { Ok(()) };
    }
    let target = spec.target.as_str();
    let device = BusDevice::read(target).ok_or(ParseError::BadValue)?;
    if !device.is_spelled(target) {
        return Err(ParseError::BusSpelling(device));
    }
    Ok(())
}
