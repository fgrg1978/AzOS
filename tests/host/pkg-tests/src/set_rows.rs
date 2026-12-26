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

const CLASH: Refusal = Refusal::Boot(azos_pkg::apply::BootWhy::Binding);

/// A device whose staging directory holds `staged`, put there by its installer.
fn installer(staged: &[&[u8]]) -> super::service::Rig {
    let mut r = super::service::Rig::new(super::service::MemVol::device(&dev(), &owner()));
    for b in staged {
        assert_eq!(asked(&mut r, b), 0);
    }
    r
}

/// The status `r` answers an install of `b` with.
fn asked(r: &mut super::service::Rig, b: &[u8]) -> u64 {
    use azos_packages::Packages;
    let (cap, len) = r.put(1, b);
    r.service().install(cap, len)[0]
}

/// What the boot would refuse for a file that is another package's is refused at the install, and nothing is staged. Mutants
/// `pkg-install-file-taken`, `pkg-install-unasked`.
#[test]
fn installer_refuses_a_taken_file() {
    let acme = build(&Spec::acme(), &author());
    for (old, new) in [(&acme, taker("ACME.ELF")), (&taker("ACME.ELF"), acme.clone())] {
        let mut r = installer(&[old]);
        assert_eq!(asked(&mut r, &new), CLASH.code());
        assert_eq!(r.vol.borrow().staged().len(), 1);
        assert_eq!(r.vol.borrow().journal().last().unwrap().n[2], CLASH.code(), "on record");
    }
    let mut r = installer(&[&acme]);
    assert_eq!(asked(&mut r, &taker("FREE.ELF")), 0, "a file of its own");
    assert_eq!(r.vol.borrow().staged().len(), 2);
}

/// So is a set whose digests the kernel could not bind, alone or beside what is staged. Mutant `pkg-install-digest-bound`.
#[test]
fn installer_refuses_an_unbindable_set() {
    let mut twin = spec();
    twin.images[2].1 = twin.images[1].1.clone();
    assert_eq!(asked(&mut installer(&[]), &build_set(&twin, SET)), 0, "one digest twice under one row");
    twin.rows += &row("TWIN.ELF", "best_effort", 21, &grant("endpoint.acme"));
    let mut r = installer(&[]);
    assert_eq!(asked(&mut r, &build_set(&twin, &[("HELPER.ELF", "ACME.ELF")])), CLASH.code(), "one digest under two rows");
    assert!(r.vol.borrow().staged().is_empty());

    let mut copy = Spec::acme();
    copy.name = "acme-copy".into();
    copy.images[0].0 = "COPY.ELF".into();
    copy.rows = row("COPY.ELF", "best_effort", 22, &grant("endpoint.acme"));
    let mut r = installer(&[&build(&Spec::acme(), &author())]);
    assert_eq!(asked(&mut r, &build(&copy, &author())), CLASH.code(), "another package's program");
}

/// The files of a version that waits for its upgrade are not free either. Mutant `pkg-install-parked-file`.
#[test]
fn installer_refuses_a_parked_file() {
    use super::apply::acme_at;
    let (old, mut new) = (acme_at("1.0.0", 7), Spec::acme());
    new.version = "1.3.0".into();
    new.images = vec![("NEW.ELF".into(), vec![5; 90])];
    new.rows = row("NEW.ELF", "best_effort", 20, &grant("endpoint.acme"));
    let new = build(&new, &author());
    let mut r = installer(&[&old, &new]);
    let id = |b: &[u8]| Package::parse(b).unwrap().id();
    r.vol.borrow_mut().files.insert(b"/fat/PKG/SUPERSEDE.REQ".to_vec(), [id(&old), id(&new)].concat());
    assert_eq!(asked(&mut r, &taker("ACME.ELF")), CLASH.code());
    assert_eq!(asked(&mut r, &taker("FREE.ELF")), 0);
}

/// A version of one package: `leader`, with bytes of its own, and `HELPER.ELF` under its row, the same in every version.
fn set_at(version: &str, leader: &str, fill: u8) -> Vec<u8> {
    let mut s = Spec::acme();
    s.version = version.into();
    s.images = vec![(leader.into(), vec![fill; 90]), ("HELPER.ELF".into(), vec![3; 64])];
    s.rows = row(leader, "best_effort", 20, &grant("endpoint.acme"));
    build_set(&s, &[("HELPER.ELF", leader)])
}

/// The status of the upgrade to `new`, which the repository of `r` offers in its index number `serial`.
fn upgraded(r: &mut super::service::Rig, serial: u32, new: &[u8]) -> u64 {
    use super::service::{Fake, SOURCE_ROWS};
    use azos_packages::{name_words, Packages};
    r.vol.borrow_mut().files.insert(b"/fat/PKG/SOURCE.CFG".to_vec(), SOURCE_ROWS.to_vec());
    let index = build_index(&index_body(serial, &[Offer::of(new, "ACMEV.PKG", None)]), &author());
    let mut svc = r.service_with(Fake::repository(&[("INDEX.AZX", index), ("ACMEV.PKG", new.to_vec())]));
    assert_eq!(svc.refresh()[0], 0);
    svc.upgrade(name_words(b"acme-vision").unwrap())[0]
}

fn id_of(b: &[u8]) -> [u8; 32] {
    Package::parse(b).unwrap().id()
}

/// The version a set replaces has its files and never counts against it, at the installer or at the boot. Mutant
/// `pkg-upgrade-counts-old`.
#[test]
fn set_package_is_upgraded() {
    use super::apply::{run, signed_device, stage, stage_upgrade, volume};
    let (v1, v2) = (set_at("1.0.0", "ACME.ELF", 1), set_at("1.3.0", "ACME.ELF", 2));
    let mut r = installer(&[&v1]);
    assert_eq!(upgraded(&mut r, 7, &v2), 0);
    assert_eq!(r.vol.borrow().staged().len(), 2, "the old one waits for the trial");

    let mut v = volume();
    stage(&mut v, &v1);
    run(&mut v, signed_device(), 0);
    run(&mut v, signed_device(), 0);
    stage_upgrade(&mut v, &v1, &v2);
    let (_, a, log) = run(&mut v, signed_device(), 0);
    assert_eq!(a.images.iter().map(|i| i.package).collect::<Vec<_>>(), [id_of(&v2); 2], "{:?}", log.notes);
}

/// While the upgrade is on trial a third version waits and another package takes no file; once it is settled the third is installed.
#[test]
fn set_upgrade_waits_its_trial() {
    use azos_packages::{status, step};
    let [v1, v2, v3] = [("1.0.0", 1), ("1.3.0", 2), ("1.4.0", 4)].map(|(v, fill)| set_at(v, "ACME.ELF", fill));
    let mut r = installer(&[&v1]);
    assert_eq!(upgraded(&mut r, 7, &v2), 0);
    assert_eq!(asked(&mut r, &v2), status(step::ALREADY_STAGED, 0));
    assert_eq!(upgraded(&mut r, 8, &v3), Refusal::Upgrade(UpgradeWhy::Pending).code());
    assert_eq!(asked(&mut r, &taker("HELPER.ELF")), CLASH.code());
    // What the boot does when the trial is confirmed.
    r.vol.borrow_mut().files.retain(|path, b| *b != v1 && !path.ends_with(b"SUPERSEDE.REQ"));
    assert_eq!(upgraded(&mut r, 9, &v3), 0);
}

/// The old version is still there to go back to, and the new one can be installed again over it: the upgrade record names the
/// pair. Mutant `pkg-install-own-predecessor`.
#[test]
fn set_goes_back_and_again() {
    use azos_packages::{id_words, status, step, Packages};
    // Another leader, so no row of the two versions has one name and only the file is shared.
    let (v1, v2) = (set_at("1.0.0", "ACME.ELF", 1), set_at("1.3.0", "LEAD.ELF", 2));
    let mut r = installer(&[&v1]);
    assert_eq!(upgraded(&mut r, 7, &v2), 0);
    assert_eq!(asked(&mut r, &v1), status(step::ALREADY_STAGED, 0));
    assert_eq!(r.service().remove(id_words(&id_of(&v2)))[0], 0);
    assert_eq!(asked(&mut r, &taker("HELPER.ELF")), CLASH.code(), "another package still takes no file");
    assert_eq!(asked(&mut r, &v2), 0);
    assert_eq!(r.service().remove(id_words(&id_of(&v2)))[0], 0);
    assert_eq!(upgraded(&mut r, 8, &v2), 0);
}
