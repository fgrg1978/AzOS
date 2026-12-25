// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::cap::{targets, Cap, CapPerms};
use crate::cap_seed::{seed_one_cap_outcome, SeedOutcome};
use crate::cap_store;
use azos_abi::cap::{CapKind, DirRights};
use azos_topology::{parse_caps, Topology};

use super::cap_seed_bridge_tests::fresh_tid;

/// **Canary.** Remove the `CapKind::Node` arm from
/// `seed_one_cap_outcome`: the seed reads `NoMinter` instead of
/// `Minted`/`Refused`.
#[test]
fn a_file_tree_row_parses_and_mints_only_a_plain_absolute_root() {
    let mut topo = Topology::empty();
    let caps = b"format = \"1.31\"\n[task.autorun]\ncaps = [ { kind = \"node\", target = \"/fat\", perm = \"rw\" } ]\n";
    assert!(parse_caps(caps, &mut topo).is_ok(), "the file word must parse");
    let tid = fresh_tid();
    let spec = topo.caps_of(&topo.tasks()[0])[0];
    let h = match crate::cap_seed::seed_one_cap_ops(tid, spec.kind, spec.grant_perms(), spec.target.as_str(), spec.ops) {
        SeedOutcome::Minted(h) => h,
        o => panic!("a plain absolute tree root was not minted: {o:?}"),
    };
    let r = cap_store::get(tid, Cap::<targets::File>::from_raw(h), CapPerms::RW)
        .expect("the tree grant resolves with READ and WRITE");
    let mut path = [0; crate::file_cap::TREE_PATH_MAX];
    let len = crate::file_cap::tree_path(r, &mut path).expect("a tree grant");
    assert_eq!(&path[..len], b"/fat");
    for bad in ["fat", "/fat/../etc", "/fat/./x", ""] {
        assert_eq!(seed_one_cap_outcome(tid, CapKind::Node, CapPerms::RW, bad),
                   SeedOutcome::Refused, "{bad:?}");
    }
    assert_eq!(rights_of(tid, h), Some(DirRights::READ | DirRights::MODIFY));
}

fn rights_of(tid: u32, h: azos_abi::cap::CapHandle) -> Option<DirRights> {
    cap_store::with_table(tid, |t| t.dir_rights(h)).flatten()
}

/// **`perm` on a directory spells its classes**, the capability minted carries those and no other, and the emitter writes the
/// same letters back. `d` is delete and `w` change bytes: neither is the letter of the same name on another grant.
///
/// **Canary (mutant `folder-letters-as-rights`).** A directory read by the letters of the other grants: red.
#[test]
fn directory_letters_name_its_classes() {
    use azos_topology::parser::{dir_letters, CAPS_FORMAT_MINOR};
    use crate::topo_rows::{parse_with, round_trip, SCHED};
    let file = |minor: u16, grant: &str| -> &'static str {
        Box::leak(format!("format = \"1.{minor}\"\n[task.A.ELF]\ncaps = [ {{ kind = \"node\", {grant} }} ]\n").into_boxed_str())
    };
    let read = |grant: &str| {
        let (t, r) = parse_with(SCHED, file(CAPS_FORMAT_MINOR, grant));
        r.map(|()| t)
    };
    let one = |perm: &str| read(&format!("target = \"/fat\", perm = \"{perm}\""));
    let table: Vec<(String, DirRights)> = dir_letters().iter().map(|&(l, r)| ((l as char).to_string(), r)).collect();
    let all = table.iter().fold(String::new(), |s, (l, _)| s + l);
    for (perm, want) in table.iter().filter(|(l, _)| l != "t").cloned().chain([(all, DirRights::ALL), ("LD".into(), DirRights::LIST | DirRights::DELETE)]) {
        let t = one(&perm).unwrap_or_else(|e| panic!("{perm}: {e:?}"));
        let c = t.caps_of(&t.tasks()[0])[0];
        assert_eq!(c.dir_rights(), Some(want), "{perm}");
        assert_eq!(round_trip(&t), None, "{perm}");
        let tid = fresh_tid();
        let SeedOutcome::Minted(h) = crate::cap_seed::seed_one_cap_ops(tid, c.kind, c.grant_perms(), c.target.as_str(), c.ops) else {
            assert!(!crate::cap::SLOT_EXT && c.ops != 0, "{perm} was not minted");
            continue;
        };
        assert_eq!(rights_of(tid, h), Some(want), "{perm}");
    }
    let t = read("target = \"/fat\", perm = \"r\", transfer = true").unwrap();
    assert_eq!(t.caps_of(&t.tasks()[0])[0].dir_rights(), Some(DirRights::READ | DirRights::LEND), "`transfer` is the letter `t`");
    for bad in ["x", "rm", "t", ""] {
        assert!(one(bad).is_err(), "{bad:?} on a directory");
    }
    for more in ["ops = 1024", "ops = [\"READ\"]", "thaws = \"A.ELF\""] {
        assert!(read(&format!("target = \"/fat\", perm = \"r\", {more}")).is_err(), "{more}");
    }
    // The file of an older reader says something else with these letters.
    let old = file(azos_topology::minors::Minor::FolderClasses.number() - 1, "target = \"/fat\", perm = \"r\"");
    assert_eq!(parse_with(SCHED, old).1, Err(azos_topology::ParseError::UnknownEnumValue));
}

/// **A package's row asks for no class its slot does not have**: more letters than the deferred row declares are refused.
#[test]
fn filled_row_keeps_slot_classes() {
    use azos_topology::{install::within_slot, CapSpec, MaybeStr, Topology};
    // Both rows in one topology, as a fill has them: a row's grants are a range of its topology's list.
    let within = |asked: DirRights| {
        let mut t = Topology::empty();
        for (name, rights) in [(b"A.ELF", DirRights::READ | DirRights::MODIFY), (b"B.ELF", asked)] {
            t.push_task(MaybeStr::from_bytes(name), MaybeStr::from_bytes(b"best_effort"), 20, &[CapSpec::folder(b"/fat", rights)]).unwrap();
        }
        within_slot(&t, &t.tasks()[0], &t.tasks()[1])
    };
    for (asked, ok) in [
        (DirRights::READ, true),
        (DirRights::APPEND, true),
        (DirRights::LIST, false),
        (DirRights::READ | DirRights::DELETE, false),
        (DirRights::READ | DirRights::LEND, false),
    ] {
        assert_eq!(within(asked), ok, "{asked:?}");
    }
}

/// **A fork's child gets every grant of its row or does not run**: a mint that finds the table full is told apart from a grant the
/// row does not give, so it is not kept as one.
#[test]
fn fork_grant_needs_its_room() {
    use crate::cap::RowEntry;
    use crate::cap_seed::{seed_fork_grant, seed_row_cap_ops};
    let tid = fresh_tid();
    let seed = |target: &str| seed_fork_grant(tid, || seed_row_cap_ops(tid, 0, CapKind::Node, CapPerms::READ, target, 0));
    assert!(matches!(seed("/fat"), Some((RowEntry::Plain { .. }, Some(_)))));
    assert_eq!(seed("/fat/../etc"), Some((RowEntry::Nothing, None)), "a grant the minter refuses");
    while cap_store::grant::<targets::File>(tid, CapPerms::READ, 7).is_some() {}
    assert_eq!(seed("/fat"), None, "no room");
}
