// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One row covers a set of the package's images, inside the signer's ceilings.

use super::*;
use azos_pkg::index::{UpgradeWhy, Version};
use azos_pkg::meta::{Meta, MetaError};
use azos_pkg::Package;

fn dev() -> Device0 {
    Device0::with_signers(&signer_text("acme", &author(), CEILING))
}

fn grant(target: &str) -> String {
    format!("{{ kind = \"endpoint\", target = \"{target}\", perm = \"rw\" }}")
}

/// `acme()` plus `HELPER.ELF` and `TWIN.ELF`, with the `(image, row)` marks the test gives.
fn spec() -> Spec {
    let mut s = Spec::acme();
    s.images.push(("HELPER.ELF".into(), vec![3; 64]));
    s.images.push(("TWIN.ELF".into(), vec![4; 64]));
    s
}

/// Builds `s` with a metadata of minor 1 that gives each image of `marks` its `row`.
pub(crate) fn build_set(s: &Spec, marks: &[(&str, &str)]) -> Vec<u8> {
    let mut meta = s.meta().replacen("format = 1\n", "format = \"1.1\"\n", 1);
    for (image, row) in marks {
        meta = meta.replacen(&format!("[image.{image}]\n"), &format!("[image.{image}]\nrow = \"{row}\"\n"), 1);
    }
    let images: Vec<u8> = s.images.iter().flat_map(|(_, d)| d.clone()).collect();
    let sig = author().sign(&azos_pkg::message(1, meta.as_bytes(), s.rows.as_bytes())).to_bytes();
    assemble(1, author().verifying_key().as_bytes(), &sig, meta.as_bytes(), s.rows.as_bytes(), &images)
}

const SET: &[(&str, &str)] = &[("HELPER.ELF", "ACME.ELF"), ("TWIN.ELF", "ACME.ELF")];

#[test]
fn set_row_covers_its_images() {
    let d = dev();
    let mut topo = d.topology();
    let before = topo.tasks().len();
    let b = build_set(&spec(), SET);
    let v = verify(&b, &topo).expect("verifies");
    let a = admit(&v, v.pkg.rows, &mut topo, &device()).expect("admitted");
    assert_eq!((a.first_row, a.rows, topo.tasks().len()), (before, 1, before + 1));
    let m = Package::parse(&b).unwrap();
    let m = Meta::parse(m.meta).unwrap();
    assert_eq!(m.images().iter().map(|i| i.row_name()).collect::<Vec<_>>(), ["ACME.ELF"; 3]);
}

/// **Canary** `pkg-row-any-image-canary`: an image names the row of a file this package does not carry.
#[test]
fn foreign_image_row_refused() {
    let d = dev();
    let b = build_set(&spec(), &[("HELPER.ELF", "OTHER.ELF"), ("TWIN.ELF", "ACME.ELF")]);
    assert_eq!(install(&b, &d), Err(Refusal::Meta(MetaError::Value)), "a row no image of the package leads");
    let b = build_set(&spec(), &[("HELPER.ELF", "TWIN.ELF"), ("TWIN.ELF", "ACME.ELF")]);
    assert_eq!(install(&b, &d), Err(Refusal::Meta(MetaError::Value)), "a row that is itself another image's");
    let mut s = spec();
    s.rows = row("OTHER.ELF", "best_effort", 20, &grant("endpoint.acme"));
    assert_eq!(install(&build_set(&s, SET), &d), Err(Refusal::RowsImages), "a row that no image of the package leads");
}

#[test]
fn set_row_outside_warrants_refused() {
    let d = dev();
    let mut s = spec();
    s.rows = row("ACME.ELF", "best_effort", 20, &format!("{}, {}", grant("endpoint.acme"), grant("endpoint.names")));
    assert_eq!(install(&build_set(&s, SET), &d), Err(Refusal::OutsideWarrants { row: 0, grant: 1 }));
}

/// **Canary** `neverallow-canary`: the rules judge the one row of the set, however many images stand under it.
#[test]
fn set_row_meets_neverallow() {
    let wide = Device0::with_signers(&signer_text("acme", &author(), "mem_pages_max = 64\nwarrants = [\"endpoint:\"]\n"));
    let mut s = spec();
    s.rows = row("ACME.ELF", "best_effort", 20, &grant("pwm.6"));
    assert!(matches!(
        install(&build_set(&s, SET), &wide),
        Err(Refusal::Admission(azos_topology::AdmissionError::Neverallow(_)))
    ));
}

#[test]
fn row_key_needs_its_minor() {
    let b = build_set(&spec(), SET);
    let p = Package::parse(&b).unwrap();
    let old = core::str::from_utf8(p.meta).unwrap().replacen("format = \"1.1\"", "format = 1", 1);
    assert_eq!(Meta::parse(old.as_bytes()).map(|_| ()), Err(MetaError::Unknown));
    let twice = core::str::from_utf8(p.meta).unwrap().replacen("row = \"ACME.ELF\"\n", "row = \"ACME.ELF\"\nrow = \"ACME.ELF\"\n", 1);
    assert_eq!(Meta::parse(twice.as_bytes()).map(|_| ()), Err(MetaError::Repeated));
    let own = core::str::from_utf8(p.meta).unwrap().replacen("row = \"ACME.ELF\"", "row = \"HELPER.ELF\"", 1);
    assert_eq!(Meta::parse(own.as_bytes()).map(|_| ()), Err(MetaError::Value), "an image cannot name its own row");
}

#[test]
fn the_revocation_key_is_reserved() {
    let text = Spec::acme().meta().replacen("format = 1\n", "format = \"1.1\"\nrevokes = []\n", 1);
    assert_eq!(Meta::parse(text.as_bytes()).map(|_| ()), Err(MetaError::Reserved));
}

/// **Canary** `pkg-manifest-floor-canary`: a manifest below the floor the device remembers is admitted.
#[test]
fn manifest_under_floor_is_refused() {
    let d = dev();
    let b = build(&Spec::acme(), &author());
    let at = |floor: Option<Version>| {
        let mut topo = d.topology();
        let v = verify(&b, &topo).unwrap();
        admit(&v, v.pkg.rows, &mut topo, &Device { floor, ..device() }).map(|_| ())
    };
    let ver = |s: &str| Some(Version::parse(s).unwrap());
    assert_eq!(at(ver("1.2.1")), Err(Refusal::Upgrade(UpgradeWhy::BelowFloor)));
    assert_eq!(at(ver("1.2.0")), Ok(()));
    assert_eq!(at(None), Ok(()));
}

/// Two rows may not hold one digest: the kernel finds a program's row by its SHA-256.
#[test]
fn digest_in_two_rows_refused() {
    let owner = [1u8; 32];
    let b = build_set(&spec(), SET);
    let p = Package::parse(&b).unwrap();
    let m = Meta::parse(p.meta).unwrap();
    let none = |_: &[u8; 32]| false;
    assert!(!azos_pkg::apply::binding_conflict(core::iter::empty(), &owner, m.images(), none), "one row, three images");
    let mut twin = spec();
    twin.images[2].1 = twin.images[1].1.clone();
    let b = build_set(&twin, &[("HELPER.ELF", "ACME.ELF")]);
    let p = Package::parse(&b).unwrap();
    let m = Meta::parse(p.meta).unwrap();
    assert!(azos_pkg::apply::binding_conflict(core::iter::empty(), &owner, m.images(), none), "one digest under two rows");
    let b = build_set(&twin, SET);
    let p = Package::parse(&b).unwrap();
    let m = Meta::parse(p.meta).unwrap();
    assert!(!azos_pkg::apply::binding_conflict(core::iter::empty(), &owner, m.images(), none), "one digest twice under one row");
}

/// An exec asks what a program may call by its SHA-256, so two files of the same bytes give up the same calls or the package is
/// refused. Mutant `exec-twin-other-calls`.
#[test]
fn twin_digest_needs_same_calls() {
    let im = |name: &'static str, syscalls| azos_pkg::Image { name, size: 1, sha256: [7; 32], row: if name == "ACME.ELF" { "" } else { "ACME.ELF" }, syscalls, ops: None };
    let conflict = |a, b| azos_pkg::apply::binding_conflict(core::iter::empty(), &[1; 32], &[im("ACME.ELF", a), im("TWIN.ELF", b)], |_| false);
    let meta = |calls: [&str; 2]| {
        let mut m = spec().meta().replacen("format = 1\n", "format = \"1.5\"\n", 1);
        for (image, c) in ["ACME.ELF", "HELPER.ELF"].iter().zip(calls) {
            m = m.replacen(&format!("[image.{image}]\n"), &format!("[image.{image}]\nsyscalls = {c}\n"), 1);
        }
        m
    };
    let same = meta(["[1, 2]", "[1,2]"]);
    let same = Meta::parse(same.as_bytes()).unwrap();
    let other = meta(["[1, 2]", "[1]"]);
    let other = Meta::parse(other.as_bytes()).unwrap();
    assert!(!conflict(same.images()[0].syscalls, same.images()[1].syscalls), "the numbers, not the spelling");
    assert!(conflict(other.images()[0].syscalls, other.images()[1].syscalls));
    assert!(conflict(None, other.images()[1].syscalls), "one of them gives nothing up");
}

/// What the boot binds: each program of the set, in place on the volume, to the one row the set has. Mutant `exec-set-own-row`.
#[test]
fn a_set_has_one_row() {
    use super::apply::{apps, run, signed_device, stage, volume};
    let mut v = volume();
    stage(&mut v, &build_set(&spec(), SET));
    for boot in 0..2 {
        let (topo, a, _) = run(&mut v, signed_device(), 0);
        assert_eq!((a.packages, a.rows), (1, 1), "boot {boot}");
        let names: Vec<_> = a.images.iter().map(|i| (i.name.as_slice(), i.row.as_slice())).collect();
        assert_eq!(names, [(&b"ACME.ELF"[..], &b"ACME.ELF"[..]), (b"HELPER.ELF", b"ACME.ELF"), (b"TWIN.ELF", b"ACME.ELF")]);
        assert!(a.images.iter().all(|im| im.row_in(&topo).is_some_and(|r| r.name.as_bytes() == b"ACME.ELF")));
        assert_eq!(apps(&mut v).len(), 3, "the three programs are on the volume");
    }
}

/// A package whose `B.ELF` leads a set with a file called `file`.
fn taker(file: &str) -> Vec<u8> {
    let mut s = Spec::acme();
    s.name = "acme-taker".into();
    s.images = vec![("B.ELF".into(), vec![8; 70]), (file.into(), vec![9; 80])];
    s.rows = row("B.ELF", "best_effort", 21, &grant("endpoint.acme"));
    build_set(&s, &[(file, "B.ELF")])
}

/// `old` is installed and confirmed; `new`, staged after it, is refused and changes nothing.
fn installed_stands(old: &[u8], new: &[u8]) {
    use super::apply::{apps, run, signed_device, stage, volume};
    let mut v = volume();
    stage(&mut v, old);
    run(&mut v, signed_device(), 0);
    run(&mut v, signed_device(), 0);
    let before = apps(&mut v);
    stage(&mut v, new);
    let (_, a, log) = run(&mut v, signed_device(), 0);
    let clash = Refusal::Boot(azos_pkg::apply::BootWhy::Binding).code();
    assert!(log.records.iter().any(|p| p.n[2] == clash), "{:?}", log.notes);
    assert!(!a.images.is_empty() && a.images.iter().all(|i| i.package == Package::parse(old).unwrap().id()));
    assert_eq!(apps(&mut v), before, "a program was written over");
}

/// A program of a set has no row, so no row name says that its file is another package's. Mutants `pkg-file-taken`,
/// `pkg-file-taken-by-leader`.
#[test]
fn set_takes_no_foreign_file() {
    let acme = build(&Spec::acme(), &author());
    installed_stands(&acme, &taker("ACME.ELF"));
    installed_stands(&taker("ACME.ELF"), &acme);
}

/// Nor one of a version that waits for its upgrade: the upgrade is refused, and the version comes back whole. Mutant
/// `pkg-parked-file-taken`.
#[test]
fn set_takes_no_parked_file() {
    use super::apply::{acme_at, apps, run, signed_device, stage, stage_upgrade, volume};
    let old = acme_at("1.0.0", 7);
    let mut bad = Spec::acme();
    bad.version = "1.3.0".into();
    bad.images[0].1 = vec![5; 90];
    bad.rows = row("ACME.ELF", "best_effort", 20, &grant("endpoint.other"));
    let mut v = volume();
    stage(&mut v, &old);
    run(&mut v, signed_device(), 0);
    run(&mut v, signed_device(), 0);
    let before = apps(&mut v);
    stage_upgrade(&mut v, &old, &build(&bad, &author()));
    stage(&mut v, &taker("ACME.ELF"));
    let (_, a, log) = run(&mut v, signed_device(), 0);
    let applied: Vec<_> = a.images.iter().map(|i| i.package).collect();
    assert_eq!(applied, [Package::parse(&old).unwrap().id()], "{:?}", log.notes);
    assert_eq!(apps(&mut v), before);
}
