// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Upgrade behavior over an in-memory volume.

use super::service::{Fake, MemVol, Rig, SOURCE_ROWS};
use super::*;
use azos_decision::{Rule, Verdict};
use azos_packages::{id_words, name_words, standing, step, step_name, step_of, status, FetchErr, Packages};
use azos_pkg::index::{IndexWhy, UpgradeWhy, Version};

fn other() -> SigningKey {
    SigningKey::from_bytes(&[0xC3; 32])
}

fn device_with_two_signers() -> Device0 {
    Device0::with_signers(&format!("{}{}", signer_text("acme", &author(), CEILING), signer_text("other", &other(), CEILING)))
}

fn pkg(version: &str) -> Vec<u8> {
    let mut s = Spec::acme();
    s.version = version.into();
    build(&s, &author())
}

fn v(s: &str) -> u64 {
    Version::parse(s).unwrap().packed()
}

const NAME: &str = "acme-vision";
const ALL: u64 = standing::HAS_INSTALLED | standing::HAS_OFFERED | standing::HAS_FLOOR;

fn rig_with(installed: &str) -> Rig {
    let mut r = Rig::new(MemVol::device(&device_with_two_signers(), &owner()));
    r.vol.borrow_mut().files.insert(b"/fat/PKG/SOURCE.CFG".to_vec(), SOURCE_ROWS.to_vec());
    let (cap, len) = r.put(1, &pkg(installed));
    assert_eq!(r.service().install(cap, len)[0], 0);
    r
}

fn repo(serial: u32, offered: &[u8], floor: Option<&str>, signer: &SigningKey) -> Fake {
    let body = index_body(serial, &[Offer::of(offered, "ACMEV.PKG", floor)]);
    Fake::repository(&[("INDEX.AZX", build_index(&body, signer)), ("ACMEV.PKG", offered.to_vec())])
}

fn row_facts(r: &mut Rig, i: u32) -> [u64; 4] {
    r.service().outdated(i, 1)
}

fn journal_tail(r: &Rig, n: usize) -> Vec<(u8, u8, [u64; 3])> {
    let j = r.vol.borrow().journal();
    j[j.len() - n..].iter().map(|p| (p.rule, p.verdict, p.n)).collect()
}

#[test]
fn refresh_reports_what_is_behind_and_what_is_below_its_floor() {
    let mut r = rig_with("1.0.0");
    assert_eq!(r.service().outdated(0, 1)[0], status(step::NO_REPORT, 0), "no report before a refresh");

    let offered = pkg("1.3.0");
    let mut svc = r.service_with(repo(7, &offered, Some("1.2.0"), &author()));
    let reply = svc.refresh();
    assert_eq!(svc.remote.asked, ["INDEX.AZX"], "the index is the file beside the package the source names");
    drop(svc);
    assert_eq!(reply, [0, 7, 1, 1]);

    assert_eq!(r.service().outdated(0, 0), name_words(NAME.as_bytes()).unwrap());
    let facts = row_facts(&mut r, 0);
    let want = standing::BEHIND | standing::FLOOR_BELOW | standing::BELOW | ALL;
    assert_eq!(facts, [status(step::ROW, want), v("1.0.0"), v("1.3.0"), v("1.2.0")]);
    assert_eq!(r.service().outdated(1, 1), [0; 4], "all zero past the last row");
    assert_eq!(r.service().outdated(0, 2)[0], status(step::BAD_ARG, 1));

    // Retain the verified index for boot-time apply and journal the admission.
    let stored = r.vol.borrow().files[&slot_path(&author())[..]].clone();
    let body = index_body(7, &[Offer::of(&offered, "ACMEV.PKG", Some("1.2.0"))]);
    assert_eq!(stored, build_index(&body, &author()));
    assert_eq!(journal_tail(&r, 1), vec![(Rule::PackageIndex as u8, Verdict::Admit as u8, [1, 7, 0])]);
}

#[test]
fn a_current_package_and_a_package_the_index_does_not_list_are_not_behind() {
    let mut r = rig_with("1.3.0");
    let offered = pkg("1.3.0");
    r.service_with(repo(1, &offered, None, &author())).refresh();
    assert_eq!(row_facts(&mut r, 0)[0], status(step::ROW, standing::CURRENT | standing::HAS_INSTALLED | standing::HAS_OFFERED));
    let mut s = Spec::acme();
    s.name = "elsewhere".into();
    let body = index_body(2, &[Offer::of(&build(&s, &author()), "X.PKG", None)]);
    let fake = Fake::repository(&[("INDEX.AZX", build_index(&body, &author()))]);
    r.service_with(fake).refresh();
    assert_eq!(row_facts(&mut r, 0)[0], status(step::ROW, standing::NOT_LISTED | standing::HAS_INSTALLED));
}

/// **Canary** `pkg-verify-skip-canary`, `pkg-signer-canary`: the forged index is accepted.
#[test]
fn a_refused_index_changes_nothing_and_is_a_decision() {
    let mut r = rig_with("1.0.0");
    let offered = pkg("1.3.0");
    assert_eq!(r.service_with(repo(7, &offered, Some("1.2.0"), &author())).refresh()[0], 0);
    let kept = r.vol.borrow().files[&slot_path(&author())[..]].clone();

    let body = index_body(9, &[Offer::of(&offered, "ACMEV.PKG", Some("99.0"))]);
    let mut tampered = build_index(&body, &author());
    let at = tampered.len() - 3;
    tampered[at] ^= 1;
    let stale_body = index_body(6, &[Offer::of(&offered, "ACMEV.PKG", None)]);
    let cases: [(&str, Vec<u8>, usize, u64); 3] = [
        ("tampered", tampered, 22, 7),
        ("wrong signer", build_index(&body, &stranger()), 22, 6),
        ("older serial", build_index(&stale_body, &author()), 22, 16),
    ];
    for (what, bytes, step_no, detail) in cases {
        let reply = r.service_with(Fake::repository(&[("INDEX.AZX", bytes)])).refresh();
        assert_eq!(step_of(reply[0]), step_no, "{what}: {}", step_name(reply[0]));
        assert_eq!(reply[0] & 0xFF_FFFF, detail, "{what}");
        assert_eq!(r.vol.borrow().files[&slot_path(&author())[..]], kept, "{what}: the stored index is untouched");
        assert_eq!(r.service().outdated(0, 1)[0], status(step::NO_REPORT, 0), "{what}: no report from a refused index");
        assert_eq!(journal_tail(&r, 1)[0].1, Verdict::Refuse as u8, "{what}");
    }
}

#[test]
fn an_index_that_does_not_arrive_is_a_fetch_status_that_records_nothing() {
    let mut r = rig_with("1.0.0");
    let before = r.vol.borrow().journal().len();
    let mut fake = Fake::repository(&[]);
    fake.siblings.insert("INDEX.AZX".into(), Err(FetchErr::Connect));
    assert_eq!(r.service_with(fake).refresh(), [status(step::FETCH, FetchErr::Connect.code()), 0, 0, 0]);
    assert_eq!(r.service_with(Fake::repository(&[])).refresh(), [status(step::FETCH, FetchErr::Status.code()), 0, 0, 0]);
    r.vol.borrow_mut().files.remove(&b"/fat/PKG/SOURCE.CFG"[..]);
    assert_eq!(r.service_with(Fake::repository(&[])).refresh(), [status(step::FETCH, FetchErr::NoSource.code()), 0, 0, 0]);
    assert_eq!(r.vol.borrow().journal().len(), before);
    assert!(r.vol.borrow().files.get(&slot_path(&author())[..]).is_none());
}

#[test]
fn upgrade_installs_the_newer_version_in_place_of_the_staged_one() {
    let mut r = rig_with("1.0.0");
    let (old, offered) = (pkg("1.0.0"), pkg("1.3.0"));
    let (old_id, new_id) = (azos_pkg::Package::parse(&old).unwrap().id(), azos_pkg::Package::parse(&offered).unwrap().id());
    r.service_with(repo(7, &offered, Some("1.2.0"), &author())).refresh();

    let mut svc = r.service_with(repo(7, &offered, Some("1.2.0"), &author()));
    let reply = svc.upgrade(name_words(NAME.as_bytes()).unwrap());
    assert_eq!(svc.remote.asked, ["ACMEV.PKG"], "the package the index names");
    drop(svc);
    assert_eq!(reply[0], 0, "{}", step_name(reply[0]));
    assert_eq!(reply[1], azos_pkg::receipt::id_prefix(&new_id));

    // The old and new versions share a transaction with the supersede pair.
    // Boot omits the old version on trial, removes it on confirmation, and reapplies it on rollback.
    let staged = r.vol.borrow().staged();
    assert_eq!(staged.len(), 2, "{staged:?}");
    let files: Vec<Vec<u8>> = staged.iter().map(|p| r.vol.borrow().files[p.as_bytes()].clone()).collect();
    assert!(files.contains(&old) && files.contains(&offered), "both versions are staged");
    let sup = r.vol.borrow().files[&b"/fat/PKG/SUPERSEDE.REQ"[..]].clone();
    assert_eq!(sup, [old_id, new_id].concat());
    let j = r.vol.borrow().journal();
    let last = j.last().unwrap();
    let id8 = azos_pkg::receipt::id_prefix;
    assert_eq!((last.verdict, last.image_hash_prefix), (Verdict::Admit as u8, id8(&new_id)));
    assert!(j.iter().all(|p| p.verdict != Verdict::Deny as u8), "nothing is removed by the installer");
    assert_eq!(row_facts(&mut r, 0), [status(step::ROW, standing::CURRENT | standing::FLOOR_MET | ALL), v("1.3.0"), v("1.3.0"), v("1.2.0")]);
    let again = r.service_with(repo(7, &offered, Some("1.2.0"), &author())).upgrade(name_words(NAME.as_bytes()).unwrap());
    assert_eq!(again[0], Refusal::Upgrade(UpgradeWhy::Pending).code(), "the upgrade is not confirmed yet: {}", step_name(again[0]));
}

/// Build and signer pinning still apply when `pkg-floor-canary` bypasses the floor check.
#[test]
fn an_upgrade_that_the_index_does_not_allow_is_refused_and_leaves_the_staged_package() {
    let swapped = {
        let mut s = Spec::acme();
        s.version = "1.3.0".into();
        s.images = vec![("ACME.ELF".into(), vec![9; 40])];
        build(&s, &author())
    };
    let mut other_signer = Spec::acme();
    other_signer.version = "1.3.0".into();
    let by_other = build(&other_signer, &other());
    let cases: Vec<(&str, Vec<u8>, Option<&str>, Vec<u8>, u64)> = vec![
        ("another build than pinned", pkg("1.3.0"), None, swapped, 7),
        ("another signer", by_other.clone(), None, by_other, 9),
    ];
    for (what, listed, floor, served, detail) in cases {
        let mut r = rig_with("1.0.0");
        let before = r.vol.borrow().staged();
        let body = index_body(7, &[Offer::of(&listed, "ACMEV.PKG", floor)]);
        let fake = || Fake::repository(&[("INDEX.AZX", build_index(&body, &author())), ("ACMEV.PKG", served.clone())]);
        assert_eq!(r.service_with(fake()).refresh()[0], 0, "{what}");
        let reply = r.service_with(fake()).upgrade(name_words(NAME.as_bytes()).unwrap());
        assert_eq!((step_of(reply[0]), reply[0] & 0xFF_FFFF), (23, detail), "{what}: {}", step_name(reply[0]));
        assert_eq!(r.vol.borrow().staged(), before, "{what}");
        let last = journal_tail(&r, 1)[0];
        assert_eq!((last.0, last.1), (Rule::PackageInstall as u8, Verdict::Refuse as u8), "{what}");
    }
}

/// An offer at or below the staged version must stage nothing.
/// Manual canary: let `upgrade_entry` accept `Availability::Ahead`.
#[test]
fn an_older_offer_is_not_an_upgrade() {
    let mut r = rig_with("2.0.0");
    let offered = pkg("1.5.0");
    r.service_with(repo(7, &offered, None, &author())).refresh();
    assert_eq!(row_facts(&mut r, 0)[0], status(step::ROW, standing::AHEAD | standing::HAS_INSTALLED | standing::HAS_OFFERED));
    let mut svc = r.service_with(repo(7, &offered, None, &author()));
    let reply = svc.upgrade(name_words(NAME.as_bytes()).unwrap());
    assert!(svc.remote.asked.is_empty(), "nothing is fetched for it");
    drop(svc);
    assert_eq!((step_of(reply[0]), reply[0] & 0xFF_FFFF), (23, 5), "{}", step_name(reply[0]));
    assert_eq!(r.vol.borrow().staged().len(), 1);
}

#[test]
fn upgrade_without_a_report_or_for_a_package_that_is_not_staged_is_refused() {
    let mut r = rig_with("1.0.0");
    assert_eq!(r.service().upgrade(name_words(NAME.as_bytes()).unwrap())[0], status(step::NO_REPORT, 0));
    let offered = pkg("1.3.0");
    r.service_with(repo(7, &offered, None, &author())).refresh();
    let reply = r.service().upgrade(name_words(b"nothing-here").unwrap());
    assert_eq!(reply[0], Refusal::Upgrade(UpgradeWhy::NotInstalled).code(), "{}", step_name(reply[0]));
    // The package goes away between the report and the upgrade.
    let id = azos_pkg::Package::parse(&pkg("1.0.0")).unwrap().id();
    assert_eq!(r.service().remove(id_words(&id))[0], 0);
    let reply = r.service_with(repo(7, &offered, None, &author())).upgrade(name_words(NAME.as_bytes()).unwrap());
    assert_eq!((step_of(reply[0]), reply[0] & 0xFF_FFFF), (23, 1), "{}", step_name(reply[0]));
    assert!(r.vol.borrow().staged().is_empty(), "nothing was installed in its place");
}

#[test]
fn an_upgrade_the_journal_cannot_record_is_undone() {
    let mut r = rig_with("1.0.0");
    let (old, offered) = (pkg("1.0.0"), pkg("1.3.0"));
    r.service_with(repo(7, &offered, None, &author())).refresh();
    let before = r.vol.borrow().staged();
    r.vol.borrow_mut().fail_append = true;
    let reply = r.service_with(repo(7, &offered, None, &author())).upgrade(name_words(NAME.as_bytes()).unwrap());
    assert_eq!(step_of(reply[0]), step::IO as usize);
    assert_eq!(r.vol.borrow().staged(), before);
    assert_eq!(r.vol.borrow().files[before[0].as_bytes()], old, "the package that was staged is still the one staged");
}

/// A signed index past its `expires` is refused with a record, one a day before
/// is taken, and a clock set back below the newest accepted `issued` revives nothing.
///
/// **Canary** `pkg-expiry-skip-canary`: an expired index is taken.
#[test]
fn expired_index_refused() {
    let mut r = rig_with("1.0.0");
    let offered = pkg("1.3.0");
    let offer = [Offer::of(&offered, "ACMEV.PKG", None)];
    let refresh = |r: &mut Rig, serial, issued, expires| {
        let body = index_body_valid(serial, issued, expires, &offer);
        r.service_with(Fake::repository(&[("INDEX.AZX", build_index(&body, &author()))])).refresh()
    };

    r.vol.borrow_mut().wall = ISSUED + 9 * DAY;
    assert_eq!(refresh(&mut r, 7, ISSUED, ISSUED + 10 * DAY)[..2], [0, 7], "a day before it expires");
    let kept = r.vol.borrow().files[&slot_path(&author())[..]].clone();

    r.vol.borrow_mut().wall = ISSUED + 10 * DAY;
    let frozen = refresh(&mut r, 8, ISSUED, ISSUED + 10 * DAY);
    assert_eq!((step_of(frozen[0]), frozen[0] & 0xFF_FFFF), (22, 19), "{}", step_name(frozen[0]));
    assert_eq!(r.vol.borrow().files[&slot_path(&author())[..]], kept, "the stored index is untouched");
    assert_eq!(journal_tail(&r, 1)[0].1, Verdict::Refuse as u8, "the refusal is on record");

    r.vol.borrow_mut().wall = 0;
    let replay = refresh(&mut r, 9, ISSUED - 2 * DAY, ISSUED - DAY);
    assert_eq!((step_of(replay[0]), replay[0] & 0xFF_FFFF), (22, 19), "a clock of 0 does not undo the issue time already accepted");
}

/// Each signer owns its index slot and serial. Manual canary: ignore the key ID in `slot_path`;
/// the first assertion after the second refresh should fail.
#[test]
fn each_signer_keeps_its_own_index_and_its_own_serial() {
    let mut r = rig_with("1.0.0");
    let offered = pkg("1.3.0");
    assert_eq!(r.service_with(repo(7, &offered, Some("1.2.0"), &author())).refresh()[..2], [0, 7]);
    let a_slot = r.vol.borrow().files[&slot_path(&author())[..]].clone();

    let mut s = Spec::acme();
    s.name = "other-pkg".into();
    s.version = "1.0.0".into();
    let theirs = build(&s, &other());
    let body = index_body(u32::MAX, &[Offer::of(&theirs, "OTHER.PKG", None)]);
    let fake = Fake::repository(&[("INDEX.AZX", build_index(&body, &other()))]);
    assert_eq!(r.service_with(fake).refresh()[..2], [0, u32::MAX as u64]);
    assert_eq!(r.vol.borrow().files[&slot_path(&author())[..]], a_slot, "the first signer's slot is untouched");
    assert!(r.vol.borrow().files.contains_key(&slot_path(&other())[..]), "the second has its own");
    assert_ne!(slot_path(&author()), slot_path(&other()));

    assert_eq!(r.service_with(repo(8, &offered, Some("1.2.0"), &author())).refresh()[..2], [0, 8]);
    let reply = r.service_with(repo(5, &offered, Some("1.2.0"), &author())).refresh();
    assert_eq!((step_of(reply[0]), reply[0] & 0xFF_FFFF), (22, 16), "{}", step_name(reply[0]));
}

/// A slot that holds another signer's index is not written over: that index guards its own signer's serial.
#[test]
fn taken_index_slot_is_refused() {
    let mut r = rig_with("1.0.0");
    let offered = pkg("1.3.0");
    let theirs = build_index(&index_body(3, &[Offer::of(&offered, "ACMEV.PKG", None)]), &other());
    r.vol.borrow_mut().files.insert(slot_path(&author()), theirs.clone());
    let reply = r.service_with(repo(7, &offered, None, &author())).refresh();
    assert_eq!(reply[0], Refusal::Index(IndexWhy::SlotTaken).code(), "{}", step_name(reply[0]));
    assert_eq!(r.vol.borrow().files[&slot_path(&author())[..]], theirs);
    assert_eq!(journal_tail(&r, 1)[0].1, Verdict::Refuse as u8, "the refusal is on record");
}

/// An equal serial must have an identical index body; an exact replay is accepted.
#[test]
fn an_index_that_differs_at_the_same_serial_is_refused() {
    let mut r = rig_with("1.0.0");
    let offered = pkg("1.3.0");
    assert_eq!(r.service_with(repo(7, &offered, Some("1.2.0"), &author())).refresh()[0], 0);
    assert_eq!(r.service_with(repo(7, &offered, Some("1.2.0"), &author())).refresh()[0], 0, "the same index again");
    let kept = r.vol.borrow().files[&slot_path(&author())[..]].clone();
    let reply = r.service_with(repo(7, &offered, Some("1.1.0"), &author())).refresh();
    assert_eq!((step_of(reply[0]), reply[0] & 0xFF_FFFF), (22, 17), "{}", step_name(reply[0]));
    assert_eq!(r.vol.borrow().files[&slot_path(&author())[..]], kept);
}

/// Read the stored index whole up to the Kconfig bound so a large index still guards the serial.
#[test]
fn a_full_size_index_is_stored_and_still_guards_the_serial() {
    let mut r = rig_with("1.0.0");
    let offers = |serial: u32| {
        let o: Vec<Offer> = (0..azos_pkg::index::MAX_ENTRIES)
            .map(|i| Offer { name: format!("p{i:04}-{}", "x".repeat(20)), version: "1.0.0".into(), sec_floor: Some("0.9.0".into()), id: [i as u8; 32], file: "F".repeat(30) })
            .collect();
        Fake::repository(&[("INDEX.AZX", build_index(&index_body(serial, &o), &author()))])
    };
    assert_eq!(r.service_with(offers(9)).refresh()[..2], [0, 9]);
    let before = r.vol.borrow().files[&slot_path(&author())[..]].clone();
    assert!(before.len() > 8000, "a large index: {}", before.len());
    let reply = r.service_with(offers(8)).refresh();
    assert_eq!((step_of(reply[0]), reply[0] & 0xFF_FFFF), (22, 16), "{}", step_name(reply[0]));
    // A failed write must restore the old index so its serial continues to guard refresh.
    r.vol.borrow_mut().fail_append = true;
    let reply = r.service_with(offers(10)).refresh();
    assert_eq!(step_of(reply[0]), step::IO as usize);
    assert_eq!(r.vol.borrow().files[&slot_path(&author())[..]], before, "restored, not removed");
}

/// While the new version verifies, protect the old version from `azpkg remove`;
/// if the new version stops verifying, the old one becomes the package again.
#[test]
fn the_old_version_of_an_upgrade_is_removable_only_when_the_new_one_is_not_there() {
    let mut r = rig_with("1.0.0");
    let (old, offered) = (pkg("1.0.0"), pkg("1.3.0"));
    let (old_id, new_id) = (azos_pkg::Package::parse(&old).unwrap().id(), azos_pkg::Package::parse(&offered).unwrap().id());
    r.service_with(repo(7, &offered, None, &author())).refresh();
    assert_eq!(r.service_with(repo(7, &offered, None, &author())).upgrade(name_words(NAME.as_bytes()).unwrap())[0], 0);

    let reply = r.service().remove(id_words(&old_id));
    assert_eq!((step_of(reply[0]), reply[0] & 0xFF_FFFF), (23, 12), "{}", step_name(reply[0]));
    assert_eq!(r.vol.borrow().staged().len(), 2);

    let new_path = r.vol.borrow().staged().into_iter().find(|p| r.vol.borrow().files[p.as_bytes()] == offered).unwrap();
    let mut broken = offered.clone();
    broken[azos_pkg::container::HEADER_LEN + 32 + 3] ^= 1;
    r.vol.borrow_mut().files.insert(new_path.into_bytes(), broken);
    assert_eq!(r.service_with(repo(7, &offered, None, &author())).refresh()[2], 1, "one package in the report");
    assert_eq!(r.service().outdated(0, 1)[1], v("1.0.0"), "and it is the old version");

    assert_eq!(r.service().remove(id_words(&new_id))[0], 0);
    assert_eq!(r.service().remove(id_words(&old_id))[0], 0);
}

/// The quota charges only new floored names; a replacement or unfloored install adds none.
/// Manual canary: make `past_floor_quota` return false to stage past the quota.
#[test]
fn an_install_past_the_signers_floor_quota_is_refused() {
    let q = azos_limits::PKG_INDEX_FLOORS_PER_SIGNER as usize;
    let mut r = Rig::new(MemVol::device(&device_with_two_signers(), &owner()));
    let named = |i: usize, version: &str| {
        let mut s = Spec::acme();
        s.name = format!("pkg-{i}");
        s.version = version.into();
        s.images = vec![(format!("PKG{i}.ELF"), (0..300u32).map(|x| (x * (i as u32 + 3)) as u8).collect())];
        s.rows = row(&format!("PKG{i}.ELF"), "best_effort", 20, "{ kind = \"endpoint\", target = \"endpoint.acme\", perm = \"rw\" }");
        build(&s, &author())
    };
    let pkgs: Vec<Vec<u8>> = (0..q + 2).map(|i| named(i, "1.0.0")).collect();
    let upgrade = named(0, "1.1.0");
    let mut offers: Vec<Offer> =
        pkgs.iter().enumerate().map(|(i, b)| Offer::of(b, &format!("P{i}.PKG"), (i <= q).then_some("1.0.0"))).collect();
    offers[0] = Offer::of(&upgrade, "P0.PKG", Some("1.0.0"));
    r.vol.borrow_mut().files.insert(slot_path(&author()), build_index(&index_body(3, &offers), &author()));
    let mut install = |b: &[u8]| {
        let (cap, len) = r.put(1, b);
        r.service().install(cap, len)[0]
    };
    for b in &pkgs[..q] {
        assert_eq!(install(b), 0);
    }
    let reply = install(&pkgs[q]);
    assert_eq!(reply, azos_pkg::Refusal::FloorQuota(q as u16).code(), "{}", step_name(reply));
    assert_eq!(step_name(reply), "floor quota");
    assert_eq!(install(&pkgs[q + 1]), 0, "a package the index does not floor takes no floor");
    r.vol.borrow_mut().files.insert(b"/fat/PKG/SOURCE.CFG".to_vec(), SOURCE_ROWS.to_vec());
    let repo = Fake::repository(&[("INDEX.AZX", build_index(&index_body(4, &offers), &author())), ("P0.PKG", upgrade.clone())]);
    assert_eq!(r.service_with(repo).refresh()[0], 0);
    let repo = Fake::repository(&[("P0.PKG", upgrade.clone())]);
    let reply = r.service_with(repo).upgrade(name_words(b"pkg-0").unwrap());
    assert_eq!(reply[0], 0, "{}", step_name(reply[0]));
}
