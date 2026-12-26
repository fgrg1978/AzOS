// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A deferred row of the topology is taken only by the filler its `filled_by` names.

use super::*;
use azos_crypto::sha256::sha256;

/// Signers `acme` (the author) and `vendor`, and the row `[task.NAME]` with `keys`.
fn device_with(name: &str, keys: &str) -> Device0 {
    let signers = signer_text("acme", &author(), CEILING) + &signer_text("vendor", &stranger(), CEILING);
    Device0::with_signers(&format!("{signers}[task.{name}]\n{keys}mem_pages = 32\ncaps = []\n"))
}

fn deferred(filler: &str) -> String {
    format!("install = \"deferred\"\nfilled_by = {{ {filler} }}\n")
}

/// **Canary** `pkg-filler-canary`: the wrong filler reaches the parser, which refuses it as `FillRefused`.
#[test]
fn wrong_signer_filler_is_refused() {
    let d = device_with("ACME.ELF", &deferred("signer = \"vendor\""));
    let r = install(&build(&Spec::acme(), &author()), &d);
    assert_eq!(r, Err(Refusal::DeferredFiller(0)));
    assert_eq!(r.unwrap_err().code(), 28 << 24);
    let mut s = Spec::acme();
    s.images.push(("OTHER.ELF".into(), vec![9; 40]));
    let grant = "{ kind = \"endpoint\", target = \"endpoint.acme\", perm = \"rw\" }";
    s.rows.push_str(&row("OTHER.ELF", "best_effort", 20, grant));
    let d = device_with("OTHER.ELF", &deferred("signer = \"vendor\""));
    assert_eq!(install(&build(&s, &author()), &d), Err(Refusal::DeferredFiller(1)));
}

#[test]
fn wrong_digest_filler_is_refused() {
    let other = hex(&[0x5a; 32]);
    for filler in [format!("image_sha256 = \"{other}\""), format!("signer = \"acme\", image_sha256 = \"{other}\"")] {
        let d = device_with("ACME.ELF", &deferred(&filler));
        assert_eq!(install(&build(&Spec::acme(), &author()), &d), Err(Refusal::DeferredFiller(0)), "{filler}");
    }
}

/// A deferred row that says what the package's row says, `grant` aside.
pub(crate) fn slot_device(filler: &str, grant: &str) -> Device0 {
    let signers = signer_text("acme", &author(), CEILING) + &signer_text("vendor", &stranger(), CEILING);
    let slot = row("ACME.ELF", "best_effort", 20, grant).replace("caps = [", &format!("{}caps = [", deferred(filler)));
    Device0::with_signers(&format!("{signers}{slot}"))
}

pub(crate) const GRANT: &str = "{ kind = \"endpoint\", target = \"endpoint.acme\", perm = \"rw\" }";

/// The class of a filled row is under the signer's ceiling too; its principal is the word of the topology that declared the row.
#[test]
fn filled_row_keeps_the_slots_principal() {
    let mut s = Spec::acme();
    let keys = |class: &str| row("ACME.ELF", class, 24, GRANT).replace("caps = [", "principal = \"service\"\ncaps = [");
    let slot = |class: &str, ceiling: &str| {
        let row = keys(class).replace("caps = [", &format!("{}caps = [", deferred("signer = \"acme\"")));
        Device0::with_signers(&format!("{}{row}", signer_text("acme", &author(), ceiling)))
    };
    s.rows = keys("best_effort");
    assert_eq!(install(&build(&s, &author()), &slot("best_effort", CEILING)).map(|a| a.filled), Ok(1));
    s.rows = keys("session");
    assert_eq!(install(&build(&s, &author()), &slot("session", CEILING)), Err(Refusal::OutsideClass(0)));
    let listed = format!("{CEILING}classes = [\"session\"]\n");
    assert_eq!(install(&build(&s, &author()), &slot("session", &listed)).map(|a| a.filled), Ok(1));
}

/// **Canary** `pkg-filler-canary` also skips the check the topology repeats: only the parser's refusal stands.
#[test]
fn named_filler_fills_the_row() {
    let s = Spec::acme();
    let digest = hex(&sha256(&s.images[0].1));
    let by_digest = format!("image_sha256 = \"{digest}\"");
    for filler in ["signer = \"acme\"".to_string(), by_digest.clone(), format!("signer = \"acme\", {by_digest}")] {
        let d = slot_device(&filler, GRANT);
        let a = install(&build(&s, &author()), &d).unwrap_or_else(|e| panic!("{filler}: {e:?}"));
        let slot = d.topology().tasks().iter().position(|t| t.name.as_bytes() == b"ACME.ELF").unwrap();
        assert_eq!((a.rows, a.filled, a.first_filled), (0, 1, slot), "{filler}");
    }
}

/// The pin of a deferred row holds for every program that would run under it: a copy of the pinned program does not bring another
/// one in with it. A pin on the signer alone takes the signer's whole set. Mutant `pkg-pin-by-file-name`.
#[test]
fn pin_covers_the_set() {
    let mut s = Spec::acme();
    let digest = format!("image_sha256 = \"{}\"", hex(&sha256(&s.images[0].1)));
    s.images.push(("HELPER.ELF".into(), vec![3; 64]));
    let set = crate::set_rows::build_set(&s, &[("HELPER.ELF", "ACME.ELF")]);
    for filler in [digest.clone(), format!("signer = \"acme\", {digest}")] {
        assert_eq!(install(&set, &slot_device(&filler, GRANT)), Err(Refusal::DeferredFiller(1)), "{filler}");
    }
    assert_eq!(install(&set, &slot_device("signer = \"acme\"", GRANT)).map(|a| a.filled), Ok(1));
}

#[test]
fn filler_may_not_widen_row() {
    let narrow = "{ kind = \"endpoint\", target = \"endpoint.acme\", perm = \"r\" }";
    let d = slot_device("signer = \"acme\"", narrow);
    let r = install(&build(&Spec::acme(), &author()), &d);
    assert_eq!(r, Err(Refusal::Rows(azos_topology::ParseError::FillRefused(azos_topology::install::FillWhy::Envelope))));
}

/// A deferred row may allow what the signer's ceiling does not: the filled row is held to the ceiling too.
/// **Canary** `pkg-fill-ceiling-canary`: the ceilings are checked on appended rows only.
#[test]
fn filled_row_meets_the_ceiling() {
    let outside = "{ kind = \"endpoint\", target = \"endpoint.other\", perm = \"rw\" }";
    let mut s = Spec::acme();
    s.rows = row("ACME.ELF", "best_effort", 20, outside);
    let d = slot_device("signer = \"acme\"", outside);
    assert_eq!(install(&build(&s, &author()), &d), Err(Refusal::OutsideWarrants { row: 0, grant: 0 }));
}

/// A program of a package reads the entropy pool only when the signer's warrants cover the endpoint, and gets no more than `r` of it.
/// Mutant `pkg-entropy-any-warrant`.
#[test]
fn entropy_grant_needs_its_warrant() {
    let grant = "{ kind = \"endpoint\", target = \"entropy\", perm = \"r\" }";
    let mut s = Spec::acme();
    s.rows = row("ACME.ELF", "best_effort", 20, grant);
    let bytes = build(&s, &author());
    for (warrant, covered) in [("endpoint:entropy", true), ("endpoint:endpoint.names", false), ("memobj:entropy", false)] {
        let ceiling = format!("mem_pages_max = 64\nwarrants = [\"{warrant}\"]\n");
        let slot = row("ACME.ELF", "best_effort", 20, grant).replace("caps = [", &format!("{}caps = [", deferred("signer = \"acme\"")));
        let d = Device0::with_signers(&format!("{}{slot}", signer_text("acme", &author(), &ceiling)));
        let mut topo = d.topology();
        let v = verify(&bytes, &topo).unwrap();
        let got = admit(&v, v.pkg.rows, &mut topo, &device()).map(|a| a.filled);
        assert_eq!(got, if covered { Ok(1) } else { Err(Refusal::OutsideWarrants { row: 0, grant: 0 }) }, "{warrant}");
        if covered {
            let task = topo.tasks().iter().find(|t| t.name.as_bytes() == b"ACME.ELF").unwrap();
            let caps: Vec<_> = topo.caps_of(task).iter().map(|c| (c.target.as_bytes().to_vec(), c.perms)).collect();
            assert_eq!(caps, [(b"entropy".to_vec(), azos_abi::cap::CapPerms::READ)]);
        }
    }
}

/// A refused filler leaves the deferred row as it was: the same device then takes a package that fits.
#[test]
fn refused_fill_leaves_the_row() {
    let outside = "{ kind = \"endpoint\", target = \"endpoint.other\", perm = \"rw\" }";
    let mut bad = Spec::acme();
    bad.rows = row("ACME.ELF", "best_effort", 20, outside);
    let d = slot_device("signer = \"acme\"", outside);
    let mut topo = d.topology();
    let bytes = build(&bad, &author());
    let v = verify(&bytes, &topo).unwrap();
    assert!(admit(&v, v.pkg.rows, &mut topo, &device()).is_err());
    let row = topo.tasks().iter().find(|t| t.name.as_bytes() == b"ACME.ELF").unwrap();
    assert!(row.install == azos_topology::install::InstallMode::Deferred && !row.filled);
    assert_eq!(topo.fills_len(), 0);
}

/// The boot-time apply of a package that only fills a deferred row says so: no row was appended, one was filled.
#[test]
fn apply_counts_the_filled_row() {
    let d: &'static Device0 = Box::leak(Box::new(slot_device("signer = \"acme\"", GRANT)));
    let mut v = crate::apply::volume();
    crate::apply::stage(&mut v, &build(&Spec::acme(), &author()));
    let before = d.topology().tasks_len();
    let (t, a, _) = crate::apply::run(&mut v, d, 0);
    assert_eq!((a.packages, a.rows, a.filled, t.tasks_len()), (1, 0, 1, before));
    assert!(t.tasks().iter().any(|r| r.filled && r.name.as_bytes() == b"ACME.ELF"));
}

#[test]
fn required_rows_skip_filler_check() {
    let r = install(&build(&Spec::acme(), &author()), &device_with("ACME.ELF", ""));
    assert!(r.is_err() && !matches!(r, Err(Refusal::DeferredFiller(_))), "{r:?}");
    let d = device_with("VENDOR.ELF", &deferred("signer = \"vendor\""));
    assert!(install(&build(&Spec::acme(), &author()), &d).is_ok());
}
