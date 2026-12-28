// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::neverallow::{self, Env, NeverallowRefusal, RULES};
use azos_topology::{default_minimal, parse_caps, CapSpec, MaybeStr, ParseError, Topology};

const SERVER: Env = Env { desktop: false, certifiable: false };
const VIEW: CapPerms = CapPerms::READ.union(CapPerms::MAP);

fn cap(target: &'static [u8]) -> CapSpec<'static> {
    CapSpec { kind: CapKind::MemObj, perms: VIEW, target: MaybeStr::from_bytes(target), transfer: false, actuator: false, ops: 0 }
}

fn row(auditor: bool, caps: &[CapSpec<'static>]) -> Box<Topology<'static>> {
    let mut t = Box::new(Topology::empty());
    t.push_task(MaybeStr::from_bytes(b"VENDOR.ELF"), MaybeStr::from_bytes(b"best_effort"), 0, caps).unwrap();
    t.set_last_task_auditor(auditor);
    t
}

fn refused(t: &Topology<'_>) -> Option<u8> {
    neverallow::check(t, &SERVER).err().map(|r: NeverallowRefusal| r.rule)
}

fn record_rule() -> u8 {
    RULES.iter().position(|r| r.id == "record-objects-designated-rows").unwrap() as u8
}

/// **On, a row of the auditor role may hold the security ring alone and
/// nothing else of the record region; a row without the role may not hold
/// it. Off, the role excuses nothing.**
///
/// **Canary** `auditor-role-any-row-canary`: every row has the role, and
/// the row without it is accepted.
#[test]
fn the_auditor_role_holds_the_security_ring_alone() {
    let r = Some(record_rule());
    assert_eq!(refused(&row(false, &[cap(b"klog.sec")])), r, "a row without the role");
    let on = if azos_limits::AUDIT { None } else { r };
    assert_eq!(refused(&row(true, &[cap(b"klog.sec")])), on, "a row of the role, AUDIT {}", azos_limits::AUDIT);
    assert_eq!(refused(&row(true, &[cap(b"klog.ring")])), r, "the role is not the sink");
    assert_eq!(refused(&row(true, &[cap(b"klog.ack")])), r, "nor the sink's page");
}

/// **The key is the parser's only with the kernel's support**: refused as
/// unsupported when AUDIT is off; on, it survives the emitter and the
/// parser, for a row and for a signer.
#[test]
fn auditor_keys_need_the_option() {
    let row = b"format = 1\n[task.VENDOR.ELF]\nclass = \"best_effort\"\npriority = 20\nauditor = true\ncaps = []\n";
    let mut t = Box::new(Topology::empty());
    let r = parse_caps(row, &mut t);
    let signer = b"format = 1\n[signer.acme]\nkey_id = \"0101010101010101010101010101010101010101010101010101010101010101\"\nmem_pages_max = 64\nauditor = true\n";
    let mut u = Box::new(Topology::empty());
    let q = parse_caps(signer, &mut u);
    if !azos_limits::AUDIT {
        assert_eq!((r.err(), q.err()), (Some(ParseError::Unsupported), Some(ParseError::Unsupported)), "off: refused");
        return;
    }
    assert!(r.is_ok() && q.is_ok(), "{r:?} {q:?}");
    assert!(t.tasks()[0].auditor && u.signers()[0].auditor);
    let mut text = String::new();
    azos_topology::emit::emit_caps(&t, &azos_topology::parser::Binding::default(), &mut text).unwrap();
    assert!(text.contains("auditor = true"), "{text}");
    let mut back = Box::new(Topology::empty());
    parse_caps(text.as_bytes(), &mut back).unwrap();
    assert!(back.tasks()[0].auditor, "it survives the emitter");
}

/// **The reference auditor's row** (Kconfig `USERSPACE_AUDREF`): the auditor
/// role, the security ring alone read-only, its own tree and the
/// read-only root, started at boot; nothing of the record region else,
/// no endpoint. Off: no row.
#[test]
fn reference_auditor_row_and_grant() {
    let t = default_minimal();
    let r = t.tasks().iter().find(|r| r.name.as_bytes() == azos_topology::builder::TASK_AUDREF_IMAGE);
    assert_eq!(r.is_some(), azos_limits::USERSPACE_AUDREF, "the row exists exactly with its image");
    host_needs!(azos_limits::USERSPACE_AUDREF, "CONFIG_USERSPACE_AUDREF=y");
    let r = r.expect("the row of an image this configuration ships");
    assert!(r.auditor && r.start, "the role, started at boot");
    let caps = t.caps_of(r);
    let named = |c: &[CapSpec]| c.iter().map(|c| (c.kind, c.perms, c.target.as_bytes().to_vec(), c.transfer)).collect::<Vec<_>>();
    assert_eq!(named(caps), named(azos_topology::builder::AUDREF_CAPS));
    assert!(caps.iter().any(|c| c.kind == CapKind::MemObj && c.target.as_bytes() == b"klog.sec" && c.perms == VIEW && !c.transfer));
    assert!(caps.iter().all(|c| c.kind != CapKind::Endpoint && !c.target.as_bytes().starts_with(b"klog.r") && !c.target.as_bytes().starts_with(b"klog.a")));
    assert!(neverallow::check(&t, &SERVER).is_ok());
}
