// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A `node` row that is not a directory tree is a launch grant: `EXEC` on one image, or on every image of one signed package (`pkg.` plus 64 hex digits). Any other spelling is a parse error, so a grant seeded to nothing never gets that far.

use azos_abi::cap::{launch_name, CapKind, CapPerms};
use azos_topology::builder::default_minimal;
use azos_topology::{parse_caps, ParseError, Topology};

const ID: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

fn row(target: &str, perm: &str) -> String {
    format!("format = \"1.{}\"\n[task.SH.ELF]\ncaps = [ {{ kind = \"node\", target = \"{target}\", perm = \"{perm}\" }} ]\n", azos_topology::parser::CAPS_FORMAT_MINOR)
}

fn parsed(target: &str, perm: &str) -> Result<Vec<(String, CapPerms)>, ParseError> {
    let text = row(target, perm);
    let mut topo = Topology::empty();
    parse_caps(text.as_bytes(), &mut topo)?;
    Ok(topo.caps_of(&topo.tasks()[0]).iter().map(|c| (c.target.as_str().to_string(), c.perms)).collect())
}

/// **An image grant and a package grant parse, whole.**
///
/// **Canary.** Make `launch_name::parse` return `None` for a package id: the
/// package row is refused.
#[test]
fn an_image_and_a_package_parse() {
    assert_eq!(parsed("TOOLBOX.ELF", "x").unwrap(), vec![("TOOLBOX.ELF".to_string(), CapPerms::EXEC)]);
    let pkg = format!("pkg.{ID}");
    assert_eq!(parsed(&pkg, "x").unwrap(), vec![(pkg.clone(), CapPerms::EXEC)]);
}

/// **A directory tree keeps its own rules.**
#[test]
fn a_tree_is_not_a_launch_grant() {
    assert!(parsed("/fat", "rw").is_ok());
    assert!(parsed("/", "r").is_ok());
}

/// **Only `EXEC`, and only a spelling the kernel can intern.** Every
/// refusal is `BadValue`, at parse, before any boot.
///
/// **Canary.** Drop the check in `cap_spec_from_inline`: each refusal below
/// parses.
#[test]
fn any_other_launch_grant_is_refused() {
    let short = format!("pkg.{}", &ID[..62]);
    let long = format!("pkg.{ID}00");
    let upper = format!("pkg.{}", ID.to_uppercase());
    let nonhex = format!("pkg.{}g", &ID[..63]);
    let bare = format!("{ID}");
    for (target, perm) in [
        ("TOOLBOX.ELF", "r"),
        ("TOOLBOX.ELF", "rx"),
        ("TOOLBOX.ELF", "xd"),
        ("toolbox.elf", "x"),
        ("TOOLBOX", "x"),
        ("TOOLBOX.BIN", "x"),
        ("TOOLBOXES.ELF", "x"),
        ("a/b.ELF", "x"),
        ("", "x"),
        (short.as_str(), "x"),
        (long.as_str(), "x"),
        (upper.as_str(), "x"),
        (nonhex.as_str(), "x"),
        (bare.as_str(), "x"),
    ] {
        assert_eq!(parsed(target, perm), Err(ParseError::BadValue), "{target:?} {perm:?}");
    }
    let pkg = format!("pkg.{ID}");
    for perm in ["r", "rw", "xt", "xd"] {
        assert_eq!(parsed(&pkg, perm), Err(ParseError::BadValue), "package {perm:?}");
    }
}

/// **`transfer = true` on a launch grant is minted as `DUP` beside `EXEC`**: its holder may lend the Domain of the
/// child it starts, and cannot send the grant. A right a launch grant never has is still refused.
///
/// Mutants: `launch-transfer-unminted`, `launch-grant-sendable`.
#[test]
fn lending_launch_grant_is_minted() {
    use crate::cap_seed::{seed_one_cap_outcome, SeedOutcome};
    let tid = crate::cap_seed_bridge_tests::fresh_tid();
    let text = row("TOOLBOX.ELF", "x").replace("perm = \"x\"", "perm = \"x\", transfer = true");
    let mut topo = Topology::empty();
    parse_caps(text.as_bytes(), &mut topo).expect("the row parses");
    let perms = topo.caps_of(&topo.tasks()[0])[0].grant_perms();
    assert_eq!(perms, CapPerms::EXEC.union(CapPerms::DELEGATE));
    let SeedOutcome::Minted(h) = seed_one_cap_outcome(tid, CapKind::Node, perms, "TOOLBOX.ELF") else {
        panic!("the grant was not minted");
    };
    let held = crate::cap_store::with_table(tid, |t| t.peek_raw(h)).flatten().map(|(_, p, _)| p);
    assert_eq!(held, Some(CapPerms::EXEC.union(CapPerms::DUP)));
    let more = perms.union(CapPerms::WRITE);
    assert!(matches!(seed_one_cap_outcome(tid, CapKind::Node, more, "TOOLBOX.ELF"), SeedOutcome::Refused));
}

/// **The id is the 32 bytes the hex spells**, in order.
#[test]
fn a_package_id_is_read_in_order() {
    let Some(launch_name::Target::Package(id)) = launch_name::parse(format!("pkg.{ID}").as_bytes()) else {
        panic!("a package id did not parse");
    };
    assert_eq!(id[0], 0x00);
    assert_eq!(id[1], 0x11);
    assert_eq!(id[15], 0xff);
    assert_eq!(id[16], 0x00);
    assert_eq!(id[31], 0xff);
    assert_eq!(launch_name::parse(b"TOOLBOX.ELF"), Some(launch_name::Target::Image(b"TOOLBOX.ELF")));
}

/// **The built-in topology's launch grants are all well formed**: what the
/// parser would refuse in a signed file, the built-in rows do not hold.
#[test]
fn the_built_in_launch_grants_parse() {
    let topo = default_minimal();
    let mut seen = 0;
    for r in topo.tasks() {
        for c in topo.caps_of(r).iter().filter(|c| c.kind == CapKind::Node && !c.target.as_bytes().starts_with(b"/")) {
            seen += 1;
            assert_eq!(c.perms, CapPerms::EXEC, "{} grants {}", r.name.as_str(), c.target.as_str());
            assert!(launch_name::parse(c.target.as_bytes()).is_some(), "{}", c.target.as_str());
        }
    }
    assert!(seen > 0, "the built-in topology holds no launch grant");
}

/// **A package grant mints EXEC on the package's own resource.** The
/// resource carries `PACKAGE_RESOURCE`, so no image name collides with it; the
/// same id is the same resource however many rows name it; the table holds
/// `MAX_LAUNCH_PACKAGES` and refuses the next, whose grant is not minted and
/// whose refusal is recorded.
///
/// **Canary.** Make `launch_grant_cap` intern a package id as an image name's
/// slot (drop `PACKAGE_RESOURCE`): the bit assertion goes red.
#[test]
fn a_package_grant_mints_on_the_packages_own_resource() {
    use crate::cap::targets;
    use crate::cap_seed::{seed_one_cap_outcome, SeedOutcome};
    use crate::launch_cap::{launch_resource_of, package_resource_of, MAX_LAUNCH_PACKAGES, PACKAGE_RESOURCE};
    use azos_abi::cap::CapKind;

    let tid = crate::cap_seed_bridge_tests::fresh_tid();
    let id_of = |n: u8| {
        let mut id = [0u8; 32];
        id[0] = 0xAC;
        id[1] = n;
        id
    };
    let target = |n: u8| format!("pkg.{}", id_of(n).iter().map(|b| format!("{b:02x}")).collect::<String>());
    assert_eq!(package_resource_of(&id_of(0)), None, "a package no row names has no resource");

    let mint = |n: u8| match seed_one_cap_outcome(tid, CapKind::Node, CapPerms::EXEC, &target(n)) {
        SeedOutcome::Minted(h) => Some(crate::cap::Cap::<targets::Launch>::from_raw(h)),
        SeedOutcome::Refused => None,
        o => panic!("{o:?}"),
    };
    let first = mint(0).expect("a package grant is minted");
    let r = crate::cap_store::get(tid, first, CapPerms::EXEC).expect("it resolves with EXEC");
    assert_ne!(r & PACKAGE_RESOURCE, 0, "a package resource is told from an image's");
    assert_eq!(package_resource_of(&id_of(0)), Some(r));
    assert_eq!(launch_resource_of(target(0).as_bytes()), None, "and it is no image name");

    let again = mint(0).expect("the same id again");
    assert_eq!(crate::cap_store::get(tid, again, CapPerms::EXEC), Ok(r), "one id, one resource");

    for n in 1..MAX_LAUNCH_PACKAGES as u8 {
        assert!(mint(n).is_some(), "package {n} fits the table");
    }
    let table_full = || {
        let want = [CapKind::Node.denial_code() as u64, azos_decision::numbers::DenialWhy::LaunchTableFull.code(), 0];
        let mut n = 0;
        azos_decision::for_each(|r| {
            n += u32::from(r.rule == azos_decision::Rule::CapDenial as u8 && r.verdict == azos_decision::Verdict::Refuse as u8 && r.subject == tid && r.n == want);
        });
        n
    };
    crate::assert_recorded(table_full(), 0, "a grant that fits leaves no refusal");
    assert!(mint(MAX_LAUNCH_PACKAGES as u8).is_none(), "past the table the grant is not minted");
    crate::assert_recorded(table_full(), 1, "and the refusal is recorded against the task");
    assert_eq!(package_resource_of(&id_of(MAX_LAUNCH_PACKAGES as u8)), None);
}

/// **The conformance row lends one child, `abitest`'s:** `ABICHILD.ELF`'s grant says `transfer`, which its check of a lent Domain
/// handle needs, and no other program the row starts may be lent.
///
/// Mutant: `autorun-lends-no-child`.
#[test]
fn only_abichild_is_lent() {
    let topo = default_minimal();
    let row = topo.tasks().iter().find(|t| t.name.as_str() == "autorun").expect("the autorun row");
    let lent: Vec<&str> = topo.caps_of(row).iter().filter(|c| c.perms == CapPerms::EXEC && c.transfer).map(|c| c.target.as_str()).collect();
    let started = cfg!(feature = "ipc-endpoint-canary") && azos_limits::USERSPACE_ABICHILD;
    assert_eq!(lent, if started { vec!["ABICHILD.ELF"] } else { vec![] });
}

/// **The native test's children hold only the `time` warrant of their own:** `NTEST.ELF`'s row grants `WRITE` on `time`
/// (the scheduling checks' `SYS_SCHEDCTL`) and receives only the badged call right on `endpoint.ntest` its parent mints,
/// below the `autorun` row that serves it; that row holds the serving and minting right, starts the image, and holds no
/// `time` warrant.
///
/// Mutant: give the `NTEST.ELF` row `READ` on `endpoint.ntest` or `transfer` on `time`, drop `transfer` from the autorun
/// grant, or give the autorun row the `time` warrant.
#[test]
fn ntest_children_receive_only_the_parents_call_right() {
    let topo = default_minimal();
    let Some(child) = topo.tasks().iter().find(|t| t.name.as_str() == "NTEST.ELF") else {
        assert!(!(cfg!(feature = "ipc-endpoint-canary") && azos_limits::USERSPACE_NTEST), "the NTEST.ELF row is missing");
        return;
    };
    let autorun = topo.tasks().iter().find(|t| t.name.as_str() == "autorun").expect("the autorun row");
    let own: Vec<(CapKind, CapPerms, &str, bool)> =
        topo.caps_of(child).iter().map(|c| (c.kind, c.perms, c.target.as_str(), c.transfer)).collect();
    assert_eq!(own, [(CapKind::Endpoint, CapPerms::WRITE, "time", false)], "NTEST.ELF's row grants the time warrant alone");
    assert!(!topo.caps_of(autorun).iter().any(|c| c.target.as_str() == "time"), "the autorun row holds no time warrant");
    let receives: Vec<&str> = topo.receives_of(child).iter().map(|n| n.as_str()).collect();
    assert_eq!(receives, ["ntest"]);
    assert!(child.priority > autorun.priority, "the server sits above its client");
    let meet: Vec<(CapPerms, bool)> = topo.caps_of(autorun).iter()
        .filter(|c| c.kind == CapKind::Endpoint && c.target.as_str() == "endpoint.ntest")
        .map(|c| (c.perms, c.transfer)).collect();
    assert_eq!(meet, [(CapPerms::RW, true)]);
    assert!(topo.caps_of(autorun).iter().any(|c| c.perms == CapPerms::EXEC && c.target.as_str() == "NTEST.ELF" && !c.transfer));
}
