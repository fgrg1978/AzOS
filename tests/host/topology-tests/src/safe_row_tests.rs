// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The task key `safe`: which rows may carry it, what they may hold, and that
//! only the signed topology admits them to safe mode.

use azos_abi::cap::{CapKind, CapPerms};
use azos_topology::builder::{default_minimal, manager_caps, TASK_COMPMGR_IMAGE, TASK_LOGD_IMAGE};
use azos_topology::neverallow::{self, Env, RULES};
use azos_topology::parser::{CAPS_FORMAT_MAX, CAPS_FORMAT_MINOR, SAFE_ROW_MINOR};
use azos_topology::signed::{
    decide, fill_signed, launch_grant_withheld, launch_set, safe_mode_admits, safe_set_admits, set_launch_set, Candidate,
    DeviceContext, LaunchSet, SignedFile, SignedFiles, SignedRefusal, SourceAction, SourcePolicy,
};
use azos_topology::{AdmissionError, CapSpec, MaybeStr, ParseError, RowKind, Topology};
use ed25519_dalek::Signer;

use crate::topo_rows::{dsig, key, parse_with, round_trip, DEV, SCHED};

const SERVER: Env = Env { desktop: false, certifiable: false };

fn parse(caps: String) -> (Box<Topology<'static>>, Result<(), ParseError>) {
    let caps: &'static str = Box::leak(caps.into_boxed_str());
    parse_with(SCHED, caps)
}

fn row(image: &str, minor: u16, safe_line: &str) -> String {
    format!("format = \"{CAPS_FORMAT_MAX}.{minor}\"\n[task.{image}]\n{safe_line}caps = []\n")
}

fn cap(kind: CapKind, perms: CapPerms, target: &'static [u8]) -> CapSpec<'static> {
    CapSpec { kind, perms, target: MaybeStr::from_bytes(target), transfer: false, actuator: false, ops: 0 }
}

fn built(name: &'static [u8], caps: &[CapSpec<'static>], safe: bool) -> Box<Topology<'static>> {
    let mut t = Box::new(Topology::empty());
    t.push_task(MaybeStr::from_bytes(name), MaybeStr::from_bytes(b"best_effort"), 0, caps).unwrap();
    if safe {
        assert!(matches!(t.set_last_task_safe(), Ok(true)), "{name:?}");
    }
    t
}

fn safe_rule() -> u8 {
    RULES.iter().position(|r| r.id == "safe-row-minimal-authority").expect("the safe-row rule") as u8
}

fn refused_by_safe_rule(t: &Topology<'_>) -> bool {
    neverallow::check(t, &SERVER).err().is_some_and(|r| r.rule == safe_rule())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn safe_key_listed_rows_only() {
    for image in ["NAMESD.ELF", "LOGD.ELF"] {
        let (t, r) = parse(row(image, CAPS_FORMAT_MINOR, "safe = true\n"));
        assert_eq!(r, Ok(()), "{image}");
        assert!(t.tasks()[0].safe, "{image}");
    }
    for image in ["SSHD.ELF", "SH.ELF", "MOTORD.ELF"] {
        let (_, r) = parse(row(image, CAPS_FORMAT_MINOR, "safe = true\n"));
        assert!(matches!(r, Err(ParseError::Admission(AdmissionError::BadRow(RowKind::Task)))), "{image}: {r:?}");
    }
}

#[test]
fn safe_defaults_to_false() {
    for line in ["", "safe = false\n"] {
        let (t, r) = parse(row("LOGD.ELF", CAPS_FORMAT_MINOR, line));
        assert_eq!(r, Ok(()));
        assert!(!t.tasks()[0].safe, "{line:?}");
    }
    let (_, r) = parse(row("SSHD.ELF", CAPS_FORMAT_MINOR, "safe = false\n"));
    assert_eq!(r, Ok(()), "false names no authority and is allowed on any row");
}

#[test]
fn safe_key_needs_minor_three() {
    assert_eq!(SAFE_ROW_MINOR, 3);
    assert!(CAPS_FORMAT_MINOR >= SAFE_ROW_MINOR);
    for minor in 0..SAFE_ROW_MINOR {
        let (_, r) = parse(row("LOGD.ELF", minor, "safe = true\n"));
        assert_eq!(r, Err(ParseError::UnknownField), "minor {minor}");
    }
    let (_, r) = parse(row("LOGD.ELF", SAFE_ROW_MINOR + 1, "safe = true\n"));
    assert_eq!(r, Ok(()), "a newer minor still knows the key");
}

#[test]
fn safe_row_round_trips() {
    let (t, r) = parse(row("LOGD.ELF", CAPS_FORMAT_MINOR, "safe = true\n"));
    assert_eq!(r, Ok(()));
    assert_eq!(round_trip(&t), None);
}

#[test]
fn safe_row_extra_grant_refused() {
    let own = cap(CapKind::MemObj, CapPerms::READ.union(CapPerms::MAP), b"klog.ring");
    let extras = [
        cap(CapKind::Endpoint, CapPerms::RW, b"endpoint.estop"),
        cap(CapKind::Endpoint, CapPerms::RW, b"endpoint.power"),
        cap(CapKind::Endpoint, CapPerms::RW, b"endpoint.ota"),
        cap(CapKind::Node, CapPerms::RW, b"/etc"),
        cap(CapKind::Net, CapPerms::RW, b"listen:22"),
        cap(CapKind::Net, CapPerms::RW, b"connect"),
    ];
    for extra in extras {
        let t = built(b"LOGD.ELF", &[own, extra], true);
        assert!(refused_by_safe_rule(&t), "{:?}", extra.target.as_str());
    }
    let motor = cap(CapKind::Endpoint, CapPerms::RW, b"endpoint.motor.left");
    assert!(neverallow::check(&built(b"LOGD.ELF", &[own, motor], true), &SERVER).is_err());
    let names_with_log = built(b"NAMESD.ELF", &[cap(CapKind::Node, CapPerms::RW, b"/fat/LOG")], true);
    assert!(refused_by_safe_rule(&names_with_log), "the log directory is the log sink's, not the name server's");
}
#[test]
fn safe_row_volume_root_refused() {
    for (image, perms) in [(&b"LOGD.ELF"[..], CapPerms::RW), (b"LOGD.ELF", CapPerms::READ), (b"NAMESD.ELF", CapPerms::RW)] {
        let root = cap(CapKind::Node, perms, b"/fat");
        assert!(refused_by_safe_rule(&built(image, &[root], true)), "{image:?} {perms:?}");
    }
}
#[test]
fn builder_log_row_fits() {
    let t = default_minimal();
    host_needs!(crate::optional_row(&t, TASK_LOGD_IMAGE, azos_limits::USERSPACE_LOGD).is_some(), "CONFIG_USERSPACE_LOGD=y");
    let row = crate::shipped_row(&t, TASK_LOGD_IMAGE);
    let own = t.caps_of(row);
    assert!(own.iter().any(|c| c.kind == CapKind::Node && c.target.as_bytes() == b"/fat/LOG"));
    assert!(!refused_by_safe_rule(&built(b"LOGD.ELF", own, true)), "the builder's own grants fit the rule");
    let widened: Vec<CapSpec<'static>> = own
        .iter()
        .map(|c| if c.kind == CapKind::Node { cap(CapKind::Node, c.perms, b"/fat") } else { *c })
        .collect();
    assert!(refused_by_safe_rule(&built(b"LOGD.ELF", &widened, true)), "the same row with the volume root is refused");
}

#[test]
fn safe_row_own_grants_pass() {
    let logd = [
        cap(CapKind::MemObj, CapPerms::READ.union(CapPerms::MAP), b"klog.ring"),
        cap(CapKind::MemObj, CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::MAP), b"klog.ack"),
        cap(CapKind::Node, CapPerms::RW, b"/fat/LOG"),
    ];
    assert!(!refused_by_safe_rule(&built(b"LOGD.ELF", &logd, true)));
    let names = [
        cap(CapKind::Endpoint, CapPerms::READ, b"endpoint.names"),
        cap(CapKind::MemObj, CapPerms::READ.union(CapPerms::MAP), b"inspect.names"),
    ];
    assert!(!refused_by_safe_rule(&built(b"NAMESD.ELF", &names, true)));
}

#[test]
fn unsafe_row_not_judged() {
    let ota = cap(CapKind::Endpoint, CapPerms::RW, b"endpoint.ota");
    assert!(!refused_by_safe_rule(&built(b"LOGD.ELF", &[ota], false)));
}

fn signed_caps(safe: &str) -> String {
    format!(
        "format = \"{CAPS_FORMAT_MAX}.{CAPS_FORMAT_MINOR}\"\ndevice = \"{}\"\ncounter = 1\nsched_sha256 = \"{}\"\n[task.LOGD.ELF]\nsafe = {safe}\ncaps = []\n",
        hex(&DEV),
        hex(&azos_crypto::sha256::sha256(SCHED.as_bytes())),
    )
}

fn ctx() -> DeviceContext {
    DeviceContext { device_id: Some(DEV), floor: 0, bind_device: true, enforce_floor: true }
}

#[test]
fn signed_safe_row_admitted() {
    let caps = signed_caps("true");
    let sig = dsig(key().sign(caps.as_bytes()).to_bytes());
    let files = SignedFiles { caps: caps.as_bytes(), caps_sig: &sig, sched: SCHED.as_bytes() };
    let mut t = Box::new(Topology::empty());
    assert_eq!(fill_signed(&mut t, &files, key().verifying_key().as_bytes(), &ctx()), Ok(Some(1)));
    let action = decide(SourcePolicy::SignedRequired, Candidate::Valid);
    assert_eq!(action, SourceAction::Signed);
    assert!(safe_mode_admits(action, &t.tasks()[0]));
    let plain = built(b"LOGD.ELF", &[], false);
    assert!(!safe_mode_admits(action, &plain.tasks()[0]), "a row that does not say safe is not admitted");
}

#[test]
fn builtin_source_admits_none() {
    let marked = built(b"LOGD.ELF", &[], true);
    let row = &marked.tasks()[0];
    assert!(row.safe);
    for policy in [SourcePolicy::Builtin, SourcePolicy::SignedOrBuiltin { invalid_halts: false }] {
        assert!(!safe_mode_admits(decide(policy, Candidate::Absent), row), "{policy:?} absent");
    }
    assert_eq!(decide(SourcePolicy::Builtin, Candidate::Valid), SourceAction::Builtin);
    assert!(!safe_mode_admits(SourceAction::Builtin, row));
    assert!(!safe_mode_admits(SourceAction::FallbackMissing, row));
}

#[test]
fn refused_set_admits_none() {
    let marked = built(b"LOGD.ELF", &[], true);
    let row = &marked.tasks()[0];
    let refusal = SignedRefusal::SchedHashMismatch;
    for policy in [
        SourcePolicy::SignedRequired,
        SourcePolicy::SignedOrBuiltin { invalid_halts: false },
        SourcePolicy::SignedOrBuiltin { invalid_halts: true },
    ] {
        assert!(!safe_mode_admits(decide(policy, Candidate::Refused(refusal)), row), "{policy:?}");
    }
    assert!(!safe_mode_admits(decide(SourcePolicy::SignedRequired, Candidate::Absent), row));
}

#[test]
fn safe_set_signed_rows_only() {
    let names = built(b"NAMESD.ELF", &[], true);
    let shell = built(b"SH.ELF", &[], false);
    let manager = built(b"COMPMGR.ELF", &[], false);
    let refused = SourceAction::FallbackInvalid(SignedRefusal::SchedHashMismatch);
    for (minimal, action, want) in [
        (true, SourceAction::Signed, [true, false, true]),
        (false, SourceAction::Signed, [false, false, false]),
        (true, SourceAction::Builtin, [false, false, false]),
        (true, SourceAction::FallbackMissing, [false, false, false]),
        (true, refused, [false, false, false]),
    ] {
        let got = [&names, &shell, &manager].map(|t| safe_set_admits(minimal, action, &t.tasks()[0]));
        assert_eq!(got, want, "minimal={minimal} {action:?}");
    }
}

#[test]
fn tampered_safe_row_refused() {
    let signed = signed_caps("false");
    let sig = dsig(key().sign(signed.as_bytes()).to_bytes());
    let forged = signed_caps("true");
    let files = SignedFiles { caps: forged.as_bytes(), caps_sig: &sig, sched: SCHED.as_bytes() };
    let mut t = Box::new(Topology::empty());
    let r = fill_signed(&mut t, &files, key().verifying_key().as_bytes(), &ctx());
    assert!(matches!(r, Err(SignedRefusal::Signature(SignedFile::Caps, _))), "{r:?}");
    assert!(t.tasks().is_empty(), "a refused set leaves no row to admit");
}

const PKG: &[u8] = b"pkg.00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// A safe row and a plain one the manager starts, and the manager row holding
/// what `manager_caps` gives it plus a package, a name no row has and a path.
fn launch_topology() -> Box<Topology<'static>> {
    let mut t = Box::new(Topology::empty());
    for (name, safe) in [(&b"NAMESD.ELF"[..], true), (&b"SH.ELF"[..], false)] {
        t.push_task(MaybeStr::from_bytes(name), MaybeStr::from_bytes(b"best_effort"), 0, &[]).unwrap();
        assert!(t.set_last_task_start(true));
        if safe {
            assert!(matches!(t.set_last_task_safe(), Ok(true)));
        }
    }
    let (held, n) = manager_caps(&t).unwrap();
    let mut caps = held[..n].to_vec();
    caps.push(cap(CapKind::Node, CapPerms::EXEC, PKG));
    caps.push(cap(CapKind::Node, CapPerms::EXEC, b"GHOST.ELF"));
    caps.push(cap(CapKind::Node, CapPerms::READ.union(CapPerms::EXEC), b"/fat/LOG"));
    t.push_task(MaybeStr::from_bytes(TASK_COMPMGR_IMAGE), MaybeStr::from_bytes(b"best_effort"), 0, &caps).unwrap();
    t
}

fn manager_grant<'t>(t: &'t Topology<'static>, target: &[u8]) -> &'t CapSpec<'static> {
    let row = t.tasks().last().unwrap();
    t.caps_of(row).iter().find(|c| c.target.as_bytes() == target).expect("the manager holds it")
}

fn withheld_by(set: LaunchSet, t: &Topology<'static>) -> Vec<&'static [u8]> {
    let row = t.tasks().last().unwrap();
    t.caps_of(row).iter().filter(|c| set.withholds(t, c)).map(|c| c.target.as_bytes()).collect()
}

#[test]
fn safe_mode_withholds_launch_grants() {
    let t = launch_topology();
    for target in [&b"NAMESD.ELF"[..], b"SH.ELF"] {
        let c = manager_grant(&t, target);
        assert_eq!((c.kind, c.perms), (CapKind::Node, CapPerms::EXEC), "manager_caps grants the launch of {target:?}");
    }
    let every = vec![&b"NAMESD.ELF"[..], b"SH.ELF", PKG, b"GHOST.ELF"];
    let refused = SourceAction::FallbackInvalid(SignedRefusal::SchedHashMismatch);
    for (set, want) in [
        (LaunchSet::ALL, vec![]),
        (LaunchSet::new(false, true, SourceAction::Signed), vec![]),
        (LaunchSet::new(true, true, SourceAction::Signed), vec![&b"SH.ELF"[..], PKG, b"GHOST.ELF"]),
        (LaunchSet::new(true, false, SourceAction::Signed), every.clone()),
        (LaunchSet::new(true, true, SourceAction::Builtin), every.clone()),
        (LaunchSet::new(true, true, SourceAction::FallbackMissing), every.clone()),
        (LaunchSet::new(true, true, refused), every.clone()),
    ] {
        assert_eq!(withheld_by(set, &t), want, "{set:?}");
    }
}

#[test]
fn safe_mode_exact_row_names() {
    let t = launch_topology();
    let safe = LaunchSet::new(true, true, SourceAction::Signed);
    assert!(safe.admits_name(&t, b"NAMESD.ELF"));
    assert!(safe.admits_name(&t, TASK_COMPMGR_IMAGE));
    for name in [&b"/fat/NAMESD.ELF"[..], b"x/NAMESD.ELF", b"NAMESD", b"SH.ELF", b""] {
        assert!(!safe.admits_name(&t, name), "{name:?}");
        assert!(LaunchSet::ALL.admits_name(&t, name), "{name:?} outside safe mode");
    }
}

#[test]
fn launch_grant_uses_installed_set() {
    let t = launch_topology();
    let (names, shell) = (manager_grant(&t, b"NAMESD.ELF"), manager_grant(&t, b"SH.ELF"));
    assert_eq!(launch_set(), LaunchSet::ALL, "nothing withheld before the kernel sets a set");
    for (set, want) in [
        (LaunchSet::new(true, true, SourceAction::Signed), (false, true)),
        (LaunchSet::new(true, false, SourceAction::Signed), (true, true)),
        (LaunchSet::new(true, true, SourceAction::Builtin), (true, true)),
        (LaunchSet::ALL, (false, false)),
    ] {
        set_launch_set(set);
        assert_eq!(launch_set(), set);
        assert_eq!((launch_grant_withheld(&t, names), launch_grant_withheld(&t, shell)), want, "{set:?}");
    }
}
