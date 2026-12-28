// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A `node` row that is not a directory tree is a launch grant: `EXEC` on one image, or on every image of one signed package (`pkg.` plus 64 hex digits). Any other spelling is a parse error, so a grant seeded to nothing never gets that far.

use azos_abi::cap::{launch_name, CapKind, CapPerms, DirRights};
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

/// One table of packages for the whole process: the tests that fill it take turns.
static PACKAGE_TABLE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn package(n: usize) -> [u8; 32] {
    let mut id = [0xAC; 32];
    id[..8].copy_from_slice(&n.to_le_bytes());
    id
}

fn mint_package(tid: u32, n: usize) -> Option<crate::cap::Cap<crate::cap::targets::Launch>> {
    use crate::cap_seed::{seed_one_cap_outcome, SeedOutcome};
    let target = format!("pkg.{}", package(n).iter().map(|b| format!("{b:02x}")).collect::<String>());
    match seed_one_cap_outcome(tid, CapKind::Node, CapPerms::EXEC, &target) {
        SeedOutcome::Minted(h) => Some(crate::cap::Cap::from_raw(h)),
        SeedOutcome::Refused => None,
        o => panic!("{o:?}"),
    }
}

/// **A package grant mints EXEC on the package's own resource.** The
/// resource carries `PACKAGE_RESOURCE`, so no image name collides with it; the
/// same id is the same resource however many rows name it; the table holds
/// `MAX_LAUNCH_PACKAGES` and refuses the next, whose grant is not minted and
/// whose refusal is recorded.
///
/// **Canary.** Make `launch_grant_cap` intern a package id as an image name's
/// slot (drop `PACKAGE_RESOURCE`): the bit assertion goes red.
/// Mutant `launch-held-row-freed`.
#[test]
fn a_package_grant_mints_on_the_packages_own_resource() {
    use crate::launch_cap::{launch_resource_of, package_resource_of, MAX_LAUNCH_PACKAGES, PACKAGE_RESOURCE};
    let _table = PACKAGE_TABLE.lock().unwrap_or_else(|e| e.into_inner());

    let tid = crate::cap_seed_bridge_tests::fresh_tid();
    assert_eq!(package_resource_of(&package(0)), None, "a package no row names has no resource");

    let first = mint_package(tid, 0).expect("a package grant is minted");
    let r = crate::cap_store::get(tid, first, CapPerms::EXEC).expect("it resolves with EXEC");
    assert_ne!(r & PACKAGE_RESOURCE, 0, "a package resource is told from an image's");
    assert_eq!(package_resource_of(&package(0)), Some(r));
    let spelled = format!("pkg.{}", package(0).iter().map(|b| format!("{b:02x}")).collect::<String>());
    assert_eq!(launch_resource_of(spelled.as_bytes()), None, "and it is no image name");

    let again = mint_package(tid, 0).expect("the same id again");
    assert_eq!(crate::cap_store::get(tid, again, CapPerms::EXEC), Ok(r), "one id, one resource");

    for n in 1..MAX_LAUNCH_PACKAGES {
        assert!(mint_package(tid, n).is_some(), "package {n} fits the table");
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
    assert!(mint_package(tid, MAX_LAUNCH_PACKAGES).is_none(), "past the table the grant is not minted");
    crate::assert_recorded(table_full(), 1, "and the refusal is recorded against the task");
    assert_eq!(package_resource_of(&package(MAX_LAUNCH_PACKAGES)), None);
    crate::cap_store::reset(tid);
}

/// **The last grant on a package gives its row back.** The next package takes it under a number no other package had, so the old
/// number, kept by a caller, names neither.
///
/// Mutants `launch-row-kept` and `launch-number-reused`.
#[test]
fn ended_grant_frees_its_row() {
    use crate::launch_cap::{package_resource_of, MAX_LAUNCH_PACKAGES};
    let _table = PACKAGE_TABLE.lock().unwrap_or_else(|e| e.into_inner());
    let (held, gone) = (crate::cap_seed_bridge_tests::fresh_tid(), crate::cap_seed_bridge_tests::fresh_tid());
    let last = 1000 + MAX_LAUNCH_PACKAGES;

    let cap = mint_package(gone, 1000).expect("room");
    let old = crate::cap_store::get(gone, cap, CapPerms::EXEC).expect("resolves");
    for n in 1001..last {
        assert!(mint_package(held, n).is_some(), "package {n} fits the table");
    }
    assert!(mint_package(held, last).is_none(), "every row is held");

    crate::cap_store::reset(gone);
    let cap = mint_package(held, last).expect("the row of the grant that ended");
    let new = crate::cap_store::get(held, cap, CapPerms::EXEC).expect("resolves");
    assert_ne!(new, old, "a number was given to two packages");
    assert_eq!((package_resource_of(&package(last)), package_resource_of(&package(1000))), (Some(new), None));
    for n in 1001..last {
        assert!(package_resource_of(&package(n)).is_some(), "package {n} is held and lost its row");
    }
    crate::cap_store::reset(held);
}

/// **A row is not freed under a grant being minted on it**, nor under one minted while the tables were being read.
///
/// Mutants `launch-minting-ignored` and `launch-late-grant-ignored`.
#[test]
fn new_grant_keeps_its_row() {
    use crate::launch_cap::{package_resource_of, __free_packages_for_tests, __grant_package_for_tests};
    let _table = PACKAGE_TABLE.lock().unwrap_or_else(|e| e.into_inner());
    let tid = crate::cap_seed_bridge_tests::fresh_tid();

    let number = __grant_package_for_tests(package(2000), |number| {
        __free_packages_for_tests(|| {});
        assert_eq!(package_resource_of(&package(2000)), Some(number), "freed before its capability was in a table");
        number
    });
    assert!(number.is_some());

    __free_packages_for_tests(|| {
        let cap = mint_package(tid, 2000).expect("room");
        assert_eq!(crate::cap_store::get(tid, cap, CapPerms::EXEC).ok(), number, "the row was still the package's");
    });
    assert_eq!(package_resource_of(&package(2000)), number, "freed under a grant the reading missed");

    crate::cap_store::reset(tid);
    __free_packages_for_tests(|| {});
    assert_eq!(package_resource_of(&package(2000)), None);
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

/// **`abitest`'s child may be handed the endpoint `abitest` lends it.** A spawn hands a call right only into a row that `receives`
/// the endpoint by name, so the name the program looks up is one its child's row lists, served by the `autorun` row above it;
/// and the child's call carries a file, which only a right that takes files may. The child opens that file itself, and a file is
/// handed on only when the folder it was opened through may be lent.
///
/// Mutants: `abichild-receives-nothing`, `abitest-lends-a-nameless-endpoint`, `abitest-right-takes-no-file`, `abichild-root-not-lent`.
#[test]
fn abichild_receives_what_abitest_lends() {
    let src = include_str!("../../../../userspace/tests/abitest/src/process.rs");
    let check = &src[src.find("fn check_file_moved_by_ipc_outlives_its_sender()").expect("the check moved")..];
    let check = &check[..check.find("\n}\n").expect("the check has no end")];
    let lent = check.split("lookup_endpoint(b\"").nth(1).and_then(|s| s.split('"').next()).expect("the child is lent a nameless endpoint");
    assert!(check.contains("caps::derive_taking_files(ep,"), "a file in the child's call is refused");
    let topo = default_minimal();
    let Some(child) = topo.tasks().iter().find(|t| t.name.as_str() == "ABICHILD.ELF") else {
        assert!(!(cfg!(feature = "ipc-endpoint-canary") && azos_limits::USERSPACE_ABICHILD), "the ABICHILD.ELF row is missing");
        return;
    };
    let receives: Vec<&str> = topo.receives_of(child).iter().map(|n| n.as_str()).collect();
    assert_eq!(receives, [lent]);
    let root = topo.caps_of(child).iter().find(|c| c.target.as_str() == "/").expect("the child opens files beneath /");
    assert_eq!(root.dir_rights(), Some(DirRights::VIEW | DirRights::LEND), "a file the child opens cannot be moved to abitest");
    let autorun = topo.tasks().iter().find(|t| t.name.as_str() == "autorun").expect("the autorun row");
    assert!(child.priority > autorun.priority, "the server sits above its client");
    let target = format!("endpoint.{lent}");
    assert!(topo.caps_of(autorun).iter().any(|c| c.target.as_str() == target && c.perms == CapPerms::RW && c.transfer));
    assert!(!topo.caps_of(child).iter().any(|c| c.target.as_str() == target), "a grant of its own reaches the server unbadged");
}

/// **A test that waits for a call polls for it:** a blocking accept has no time limit, so a deadline around one never passes when
/// the caller ended without calling.
///
/// Mutants: `abitest-file-wait-blocks`, `ntest-parent-wait-blocks`, `ntest-child-wait-blocks`, `ipctest-server-wait-blocks`.
#[test]
fn guest_waits_keep_their_deadline() {
    let waits = [
        (include_str!("../../../../userspace/tests/abitest/src/process.rs"), "fn check_file_moved_by_ipc_outlives_its_sender("),
        (include_str!("../../../../userspace/tests/ntest/src/ipc.rs"), "fn accept_from("),
        (include_str!("../../../../userspace/tests/ntest/src/ipc.rs"), "fn take("),
        (include_str!("../../../../userspace/tests/ipctest/src/peers.rs"), "fn next_msg("),
    ];
    for (src, name) in waits {
        let body = &src[src.find(name).unwrap_or_else(|| panic!("{name} moved"))..];
        let body = &body[..body.find("\n}\n").expect("a function with no end")];
        assert!(body.contains("ipc::accept_msg_poll_taking("), "{name} does not poll");
        assert!(!body.contains("ipc::accept_msg_taking("), "{name} blocks in its accept");
        assert!(body.contains("sys::sleep("), "{name} spins");
    }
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

/// **The file and stream checks have a row of their own, with nothing above what they name:** two write trees, each one directory,
/// and a network of three ports; no `/`, no launch and nothing lent. The `autorun` row starts it and gains neither tree, and the
/// test images carry the directory the second tree names.
///
/// Mutants: `ntfiles-holds-the-volume`, `ntfiles-dials-any-port`.
#[test]
fn ntfiles_row_is_narrow() {
    use azos_topology::builder::{PRIVATE_SCRATCH, SCRATCH_ROOT};
    let topo = default_minimal();
    let Some(row) = topo.tasks().iter().find(|t| t.name.as_str() == "NTFILES.ELF") else {
        assert!(!(cfg!(feature = "ipc-endpoint-canary") && azos_limits::USERSPACE_NTFILES), "the NTFILES.ELF row is missing");
        return;
    };
    let scratch = if PRIVATE_SCRATCH { "/tmp/ntest.d" } else { core::str::from_utf8(SCRATCH_ROOT).unwrap() };
    let own: Vec<(CapKind, CapPerms, &str, bool)> =
        topo.caps_of(row).iter().map(|c| (c.kind, c.perms, c.target.as_str(), c.transfer)).collect();
    assert_eq!(own, [
        (CapKind::Node, CapPerms::RW, scratch, false),
        (CapKind::Node, CapPerms::RW, "/fat/NTEST.D", false),
        (CapKind::Net, CapPerms::RW, "connect>*:7340-7342+listen:7340-7341", false),
    ]);
    assert!(topo.receives_of(row).is_empty(), "nothing is lent to it");
    let autorun = topo.tasks().iter().find(|t| t.name.as_str() == "autorun").expect("the autorun row");
    let held = topo.caps_of(autorun);
    assert!(held.iter().any(|c| c.perms == CapPerms::EXEC && c.target.as_str() == "NTFILES.ELF" && !c.transfer));
    assert!(!held.iter().any(|c| c.target.as_str() == "/fat/NTEST.D" || c.target.as_str() == "/tmp/ntest.d"));
    let images = include_str!("../../../../mk/images.mk");
    assert!(images.contains("mmd -i $@ ::NTEST.D)"), "no image carries the directory");
    assert_eq!(images.lines().filter(|l| *l == "\t$(ntest_dir)").count(), 3, "one recipe per ISA makes it");
}

/// **Each tree of the `NTFILES.ELF` row, seeded as a spawn seeds it, holds the classes its checks use:** a statfs to tell the
/// volumes apart (`LIST`), a file made (`CREATE`), renamed and unlinked (`DELETE`), and its bytes. A directory spelled by the
/// letters of another grant holds read and write alone: the FAT32 directory was minted, its statfs refused, and the names checks
/// found no FAT32 tree.
///
/// Mutant: `ntfiles-fat-tree-rw-only`.
#[cfg(feature = "ipc-endpoint-canary")]
#[test]
fn ntfiles_trees_hold_their_classes() {
    host_needs!(azos_limits::USERSPACE_NTFILES, "CONFIG_USERSPACE_NTFILES=y");
    let topo = default_minimal();
    let row = topo.tasks().iter().position(|t| t.name.as_str() == "NTFILES.ELF").expect("the NTFILES.ELF row");
    let task = &topo.tasks()[row];
    let trees: Vec<_> = topo.caps_of(task).iter().filter(|c| c.dir_rights().is_some()).collect();
    assert_eq!(trees.len(), 2, "the RAM tree and the FAT32 one");
    for c in trees {
        let tid = super::cap_seed_bridge_tests::fresh_tid();
        let outcome = crate::row_seed::mint_row_grant(&topo, task, tid, row, c);
        let crate::cap_seed::SeedOutcome::Minted(h) = outcome else {
            assert!(!crate::cap::SLOT_EXT, "{} was not minted: {outcome:?}", c.target.as_str());
            continue;
        };
        let held = crate::cap_store::with_table(tid, |t| t.dir_rights(h)).flatten();
        assert_eq!(held, Some(DirRights::WORK), "{}", c.target.as_str());
    }
}

/// **A program finds the scratch of every row it may start:** the loader makes them before the `autorun` program runs, on a volume
/// that may carry no component manager, and no scratch of a row that program cannot start.
///
/// Mutant: `autorun-makes-own-scratch-alone`.
#[test]
fn started_rows_have_scratch() {
    use azos_topology::builder::{scratch_of, scratches_for};
    let topo = default_minimal();
    for row in topo.tasks() {
        let starts = |name: &str| topo.caps_of(row).iter().any(|c| c.kind == CapKind::Node && c.perms == CapPerms::EXEC && c.target.as_str() == name);
        let mut want: Vec<&[u8]> = scratch_of(&topo, row).into_iter().collect();
        want.extend(topo.tasks().iter().filter(|r| starts(r.name.as_str())).filter_map(|r| scratch_of(&topo, r)));
        assert_eq!(scratches_for(&topo, row).collect::<Vec<_>>(), want, "{}", row.name.as_str());
    }
    let autorun = topo.tasks().iter().find(|t| t.name.as_str() == "autorun").expect("the autorun row");
    let made = scratches_for(&topo, autorun).any(|d| d == b"/tmp/ntest.d");
    let shipped = cfg!(feature = "ipc-endpoint-canary") && azos_limits::USERSPACE_NTFILES && azos_topology::builder::PRIVATE_SCRATCH;
    assert_eq!(made, shipped, "the scratch of NTFILES.ELF, which the autorun program starts");
}
