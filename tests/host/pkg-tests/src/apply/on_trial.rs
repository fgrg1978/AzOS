// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A system on trial takes no package away: the one it is rolled back to finds them all.

use super::*;

/// One boot. `floor`: the security epoch this system asks of a package.
fn start(v: &mut Volume<MemDev>, d: &'static Device0, on_trial: bool, prior: u32, floor: u32) -> (Applied, Log) {
    let mut log = Log::default();
    let b = Boot { device: Device { epoch_floor: floor, ..device() }, on_trial, ..boot(prior) };
    let a = apply(v, &mut topo(d), &b, &mut log);
    (a, log)
}

/// A version of the package signed at security epoch `epoch`.
fn at_epoch(version: &str, fill: u32, epoch: u32) -> Vec<u8> {
    let mut s = Spec::acme();
    s.version = version.into();
    s.sec_epoch = epoch;
    s.images = vec![("ACME.ELF".into(), (0..300u32).map(|i| (i * fill) as u8).collect())];
    build(&s, &author())
}

fn sorted(mut names: Vec<String>) -> Vec<String> {
    names.sort();
    names
}

/// The new system refuses a package the confirmed one runs, and is rolled back: the package runs again at that very boot.
#[test]
fn trial_system_keeps_refused_package() {
    let d = signed_device();
    let mut v = volume();
    let name = stage(&mut v, &at_epoch("1.0.0", 7, 1));
    start(&mut v, d, false, 0, 1);
    start(&mut v, d, false, 0, 1);
    let had = apps(&mut v);
    assert_eq!(had.len(), 1);
    for prior in 0..3 {
        let (a, log) = start(&mut v, d, true, prior, 2);
        assert_eq!(a.packages, 0, "{:?}", log.notes);
        assert!(log.records.iter().any(|p| p.verdict == Verdict::Refuse as u8), "the refusal is on record");
        assert_eq!(apps(&mut v), had, "boot {prior} of the new system");
        assert_eq!(staged(&mut v), vec![name.clone()]);
    }
    let (a, log) = start(&mut v, d, false, 1, 1);
    assert_eq!((a.packages, a.trial), (1, None), "{:?}", log.notes);
}

/// The same new system once confirmed: the programs of the package it refuses go, the staged file stays.
#[test]
fn confirmed_system_removes_refused_programs() {
    let d = signed_device();
    let mut v = volume();
    let name = stage(&mut v, &at_epoch("1.0.0", 7, 1));
    start(&mut v, d, false, 0, 1);
    start(&mut v, d, false, 0, 1);
    start(&mut v, d, true, 0, 2);
    assert_eq!(apps(&mut v).len(), 1);
    assert_eq!(start(&mut v, d, false, 0, 2).0.packages, 0);
    assert!(apps(&mut v).is_empty());
    assert_eq!(staged(&mut v), vec![name]);
}

/// No new package is written by a system on trial, not even one whose programs have the names of a package it refuses.
#[test]
fn trial_system_writes_no_new_package() {
    let d = signed_device();
    let mut v = volume();
    stage(&mut v, &at_epoch("1.0.0", 7, 1));
    start(&mut v, d, false, 0, 1);
    start(&mut v, d, false, 0, 1);
    let had = apps(&mut v);
    let taker = {
        let mut s = Spec::acme();
        s.name = "acme-taker".into();
        s.sec_epoch = 2;
        s.images = vec![("ACME.ELF".into(), vec![9; 200])];
        build(&s, &author())
    };
    stage(&mut v, &taker);
    let (a, log) = start(&mut v, d, true, 0, 2);
    assert_eq!((a.packages, a.trial), (0, None));
    assert!(log.notes.iter().any(|n| n.contains("this system is on trial")), "{:?}", log.notes);
    assert_eq!(apps(&mut v), had);
    assert!(v.snapshots().len() <= 1, "no trial was begun");
    // The confirmed system applies it.
    let (a, log) = start(&mut v, d, false, 0, 2);
    assert!(a.trial.is_some(), "{:?}", log.notes);
}

/// An upgrade confirmed by the last boot of the old system, and refused by the new one: both versions stay staged with their
/// pair, and the old system goes on with the upgrade. The same upgrade refused by a confirmed system is set aside.
#[test]
fn trial_system_sets_no_version_aside() {
    let d = signed_device();
    let (old, new) = (at_epoch("1.0.0", 7, 1), at_epoch("1.3.0", 11, 1));
    let upgraded = |v: &mut Volume<MemDev>| {
        let old_name = stage(v, &old);
        start(v, d, false, 0, 1);
        start(v, d, false, 0, 1);
        let new_name = stage_upgrade(v, &old, &new);
        assert!(start(v, d, false, 0, 1).0.trial.is_some());
        (old_name, new_name)
    };
    let mut v = volume();
    let (old_name, new_name) = upgraded(&mut v);
    let had = apps(&mut v);
    let both = sorted(vec![old_name, new_name.clone()]);
    for prior in 0..3 {
        start(&mut v, d, true, prior, 2);
        assert_eq!(apps(&mut v), had, "boot {prior} of the new system");
        assert_eq!(sorted(staged(&mut v)), both);
    }
    // One that admits the new version does not settle the upgrade either.
    assert_eq!(start(&mut v, d, true, 0, 1).0.packages, 1);
    assert_eq!(sorted(staged(&mut v)), both);
    let (a, log) = start(&mut v, d, false, 0, 1);
    assert_eq!(a.packages, 1, "{:?}", log.notes);
    assert_eq!(apps(&mut v), had);
    assert_eq!(staged(&mut v), vec![new_name], "the confirmed system settles it");

    let mut v = volume();
    let (_, new_name) = upgraded(&mut v);
    start(&mut v, d, false, 0, 2);
    assert!(!staged(&mut v).contains(&new_name));
}

/// A package trial that ran out of boots under a system that is itself on trial is rolled back by a confirmed one.
#[test]
fn trial_system_rolls_no_package_back() {
    let d = signed_device();
    let mut v = volume();
    let name = stage(&mut v, &acme());
    let begun = boot(0);
    let id = apply(&mut v, &mut topo(d), &begun, &mut Log::default()).trial.expect("a trial");
    let again = |v: &mut Volume<MemDev>, on_trial| {
        apply(v, &mut topo(d), &Boot { good: begun.good, on_trial, ..boot(2) }, &mut Log::default());
    };
    again(&mut v, true);
    assert_eq!(table(&mut v), vec![(id, SnapState::Trial)]);
    assert_eq!(staged(&mut v), vec![name]);
    assert_eq!(apps(&mut v).len(), 1);
    again(&mut v, false);
    assert!(staged(&mut v).is_empty() && apps(&mut v).is_empty());
}

/// What the kernel tells the apply is the slot that runs against the last confirmed one.
#[test]
fn kernel_says_the_system_is_on_trial() {
    const SRC: &str = include_str!("../../../../../kernel/src/boot/pkg_boot.rs");
    let at = |text: &str| SRC.find(text).unwrap_or_else(|| panic!("no `{text}`"));
    assert!(at("let on_trial = v.running_slot != v.meta.last_good;") < at("ON_TRIAL.store(on_trial, Ordering::Release);"));
    at("on_trial: ON_TRIAL.load(Ordering::Acquire),");
}
