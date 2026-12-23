// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel finds a package program's key and floor by its SHA-256 alone, so
//! the boot apply binds one digest to one owner and one row name.

use crate::apply::{acme_at, apps, run, signed_device, stage, stage_upgrade, staged_name_of, volume, Log};
use crate::{author, build, row, Spec};
use azos_decision::Verdict;
use azos_pkg::apply::{binding_conflict, BootWhy};
use azos_pkg::{Image, Package, Refusal};

const GRANT: &str = "{ kind = \"endpoint\", target = \"endpoint.acme\", perm = \"rw\" }";

fn acme() -> Vec<u8> {
    build(&Spec::acme(), &author())
}

/// Package `name` whose program `image` carries ACME.ELF's bytes.
fn copy(name: &str, image: &str) -> Vec<u8> {
    let mut s = Spec::acme();
    s.name = name.into();
    s.version = "1.3.0".into();
    s.images = vec![(image.into(), Spec::acme().images[0].1.clone())];
    s.rows = row(image, "best_effort", 22, GRANT);
    build(&s, &author())
}

fn refusals(log: &Log) -> Vec<u64> {
    log.records.iter().filter(|p| p.verdict == Verdict::Refuse as u8).map(|p| p.n[2]).collect()
}

fn binding() -> u64 {
    Refusal::Boot(BootWhy::Binding).code()
}

fn id(p: &[u8]) -> [u8; 32] {
    Package::parse(p).unwrap().id()
}

/// Two owners staged in the same boot: the lower package id binds, whichever
/// file was staged first.
#[test]
fn same_bytes_owners_bind_once() {
    let d = signed_device();
    let (a, b) = (acme(), copy("acme-copy", "COPY.ELF"));
    let (win, name) = if staged_name_of(&a) < staged_name_of(&b) { (&a, "ACME.ELF") } else { (&b, "COPY.ELF") };
    for order in [[&a, &b], [&b, &a]] {
        let mut v = volume();
        for p in order {
            stage(&mut v, p);
        }
        let (t, applied, log) = run(&mut v, d, 0);
        let bound: Vec<_> = applied.images.iter().map(|i| (i.name.clone(), i.package)).collect();
        assert_eq!(bound, vec![(name.as_bytes().to_vec(), id(win))], "{:?}", log.notes);
        assert_eq!(refusals(&log), vec![binding()]);
        assert_eq!(apps(&mut v).keys().cloned().collect::<Vec<_>>(), vec![name.to_string()]);
        assert_eq!(t.tasks().iter().filter(|r| r.name.as_bytes() == b"ACME.ELF" || r.name.as_bytes() == b"COPY.ELF").count(), 1);
    }
}

/// An installed package's binding stands against a package staged later, in
/// either order.
#[test]
fn installed_binding_beats_later_owner() {
    let d = signed_device();
    let (a, b) = (acme(), copy("acme-copy", "COPY.ELF"));
    for (old, new) in [(&a, &b), (&b, &a)] {
        let mut v = volume();
        stage(&mut v, old);
        run(&mut v, d, 0);
        let before = apps(&mut v);
        stage(&mut v, new);
        let (_, applied, log) = run(&mut v, d, 0);
        assert_eq!(refusals(&log), vec![binding()], "{:?}", log.notes);
        assert_eq!(applied.images.iter().map(|i| i.package).collect::<Vec<_>>(), vec![id(old)]);
        assert_eq!(apps(&mut v), before);
    }
}

/// The same signer and package name under another row name is refused too.
#[test]
fn same_bytes_other_row_refused() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &acme());
    stage(&mut v, &copy("acme-vision", "COPY.ELF"));
    let (_, applied, log) = run(&mut v, d, 0);
    assert_eq!(refusals(&log), vec![binding()], "{:?}", log.notes);
    assert_eq!(applied.images.len(), 1);
}

/// Two images of one package with equal bytes and different names.
#[test]
fn sibling_images_same_bytes_refused() {
    let d = signed_device();
    let mut s = Spec::acme();
    s.images.push(("TWIN.ELF".into(), s.images[0].1.clone()));
    s.rows.push_str(&row("TWIN.ELF", "best_effort", 21, GRANT));
    let mut v = volume();
    stage(&mut v, &build(&s, &author()));
    let (_, applied, log) = run(&mut v, d, 0);
    assert_eq!(refusals(&log), vec![binding()], "{:?}", log.notes);
    assert!(applied.images.is_empty());
}

/// An upgrade that ships its program unchanged binds it as before.
#[test]
fn upgrade_with_same_bytes_applies() {
    let d = signed_device();
    let mut v = volume();
    let (old, new) = (acme_at("1.0.0", 7), acme_at("1.3.0", 7));
    stage(&mut v, &old);
    run(&mut v, d, 0);
    run(&mut v, d, 0);
    stage_upgrade(&mut v, &old, &new);
    let (_, applied, log) = run(&mut v, d, 0);
    assert!(refusals(&log).is_empty(), "{:?}", log.notes);
    assert_eq!(applied.images.iter().map(|i| i.package).collect::<Vec<_>>(), vec![id(&new)]);
}

/// The new packages the volume could not take bind nothing: the old version
/// they would have displaced is applied again with its program.
#[test]
fn refused_package_leaves_no_binding() {
    let d = signed_device();
    let mut v = volume();
    let (old, new) = (acme_at("1.0.0", 7), acme_at("1.3.0", 11));
    stage(&mut v, &old);
    run(&mut v, d, 0);
    run(&mut v, d, 0);
    while v.snapshots().len() < azos_pkg::apply::SNAP_MAX {
        v.snapshot_create(azos_pkg::apply::SNAPSHOT_LABEL).unwrap();
    }
    stage_upgrade(&mut v, &old, &new);
    let mut s = Spec::acme();
    s.name = "acme-copy".into();
    s.images = vec![("COPY.ELF".into(), (0..300u32).map(|i| (i * 7) as u8).collect())];
    s.rows = row("COPY.ELF", "best_effort", 22, GRANT);
    stage(&mut v, &build(&s, &author()));
    let (_, applied, log) = run(&mut v, d, 0);
    assert!(!refusals(&log).contains(&binding()), "{:?}", log.notes);
    assert_eq!(applied.images.iter().map(|i| i.package).collect::<Vec<_>>(), vec![id(&old)]);
}

#[test]
fn same_owner_row_no_conflict() {
    let (sha, owner) = ([7u8; 32], [1u8; 32]);
    let im = |name| Image { name, size: 1, sha256: sha, row: "", syscalls: None, ops: None };
    let bound = [(b"ACME.ELF".as_slice(), &sha, &owner)];
    let none = |_: &[u8; 32]| false;
    assert!(!binding_conflict(bound.iter().copied(), &owner, &[im("ACME.ELF")], none));
    assert!(binding_conflict(bound.iter().copied(), &[2; 32], &[im("ACME.ELF")], none), "another owner");
    assert!(binding_conflict(bound.iter().copied(), &owner, &[im("COPY.ELF")], none), "another row name");
    assert!(!binding_conflict(bound.iter().copied(), &[2; 32], &[im("ACME.ELF")], |_| true), "a shipped program's binding stands");
    assert!(binding_conflict(core::iter::empty(), &owner, &[im("ACME.ELF"), im("TWIN.ELF")], none), "siblings");
    assert!(!binding_conflict(core::iter::empty(), &owner, &[im("ACME.ELF"), Image { sha256: [8; 32], ..im("TWIN.ELF") }], none));
}
