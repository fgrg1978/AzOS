// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The keys a package's row does not choose: they protect other rows, or take from them.

use super::*;
use azos_topology::install::FillWhy;
use azos_topology::{PackageKey, ParseError, TaskSpec, PACKAGE_CPU_WEIGHT_MAX};

/// Signers `acme` and `vendor`, a row of the topology that holds partition 5 and the highest trust class, and `more`.
fn topology(more: &str) -> Box<Topology<'static>> {
    let signers = signer_text("acme", &author(), CEILING) + &signer_text("vendor", &stranger(), CEILING);
    let guard = "[task.GUARD.ELF]\nsecurity_boundary = true\npartition_id = 5\ntrust_class = 254\nmem_pages = 32\ncaps = []\n";
    Box::leak(Box::new(Device0::with_signers(&format!("{signers}{guard}{more}")))).topology()
}

/// Admit a package of `key` whose one row, `name`, has `keys`; the row as the topology has it.
fn add(topo: &mut Topology<'static>, key: &SigningKey, name: &str, keys: &str) -> Result<TaskSpec<'static>, Refusal> {
    let mut s = Spec::acme();
    s.images[0].0 = name.into();
    let minor = azos_topology::parser::CAPS_FORMAT_MINOR;
    s.rows = format!("format = \"1.{minor}\"\n[task.{name}]\nclass = \"best_effort\"\npriority = 24\nmem_pages = 32\n{keys}caps = []\n");
    let bytes: &'static [u8] = Box::leak(build(&s, key).into_boxed_slice());
    let v = verify(bytes, topo)?;
    let a = admit(&v, v.pkg.rows, topo, &device())?;
    Ok(topo.tasks()[if a.filled != 0 { a.first_filled } else { a.first_row }])
}

fn refused(key: PackageKey) -> Option<Refusal> {
    Some(Refusal::OutsideKey { row: 0, key })
}

/// A package that says nothing of its neighbours is still kept apart from them, and one signer's from another's.
#[test]
fn kernel_sets_what_keeps_packages_apart() {
    let mut t = topology("");
    let one = add(&mut t, &author(), "ONE.ELF", "").unwrap();
    let two = add(&mut t, &author(), "TWO.ELF", "").unwrap();
    let other = add(&mut t, &stranger(), "OTHER.ELF", "").unwrap();
    assert_eq!((one.trust_class, two.trust_class, other.trust_class), (253, 253, 252), "254 is a row's of the topology");
    assert!(one.time_protection && two.time_protection && other.time_protection);
    let guard = t.tasks().iter().find(|r| r.name.as_bytes() == b"GUARD.ELF").unwrap();
    assert_eq!((guard.trust_class, guard.time_protection, guard.package_of), (254, false, 0));
    for class in [1, 253, 254] {
        assert_eq!(add(&mut t, &author(), "THREE.ELF", &format!("trust_class = {class}\n")).err(), refused(PackageKey::TrustClass), "{class}");
    }
}

#[test]
fn partition_of_another_is_refused() {
    let mut t = topology("");
    let keys = |id: u32| format!("security_boundary = true\npartition_id = {id}\n");
    assert_eq!(add(&mut t, &author(), "ONE.ELF", &keys(5)).err(), refused(PackageKey::Partition), "a row of the topology");
    assert_eq!(add(&mut t, &author(), "ONE.ELF", &keys(6)).unwrap().partition_id, 6);
    assert_eq!(add(&mut t, &stranger(), "OTHER.ELF", &keys(6)).err(), refused(PackageKey::Partition), "another signer");
    assert!(add(&mut t, &author(), "TWO.ELF", &keys(6)).is_ok(), "its own signer's");
}

#[test]
fn cpu_weight_and_kernel_memory_are_capped() {
    let mut t = topology("");
    if azos_limits::SCHED_DOMAIN_SHARE {
        let keys = |w: u16| format!("cpu_weight = {w}\n");
        assert_eq!(add(&mut t, &author(), "ONE.ELF", &keys(PACKAGE_CPU_WEIGHT_MAX + 1)).err(), refused(PackageKey::CpuWeight));
        assert!(add(&mut t, &author(), "ONE.ELF", &keys(PACKAGE_CPU_WEIGHT_MAX)).is_ok());
    }
    // `CEILING` gives 64 frames.
    let base = azos_limits::KMEM_DEFAULT_KIB as u32;
    let most = (base + 64 / azos_limits::KMEM_DEFAULT_PAGES_DIV as u32).max(256);
    let keys = |kib: u32| format!("kmem_kib = {kib}\n");
    assert_eq!(add(&mut t, &author(), "TWO.ELF", &keys(most + 1)).err(), refused(PackageKey::KernelMemory));
    assert_eq!(add(&mut t, &author(), "TWO.ELF", &keys(most)).unwrap().kmem_kib, most);
    let absent = add(&mut t, &author(), "THREE.ELF", "").unwrap().kmem_kib;
    assert_eq!(absent, if base == 0 { most } else { 0 }, "never without a limit: 0 is the build's default");
}

/// A deferred row is the topology's word: what it says stands, and what it leaves out is set as for any package.
#[test]
fn filled_row_keeps_the_slots_keys() {
    let slot = |keys: &str| {
        let own = "class = \"best_effort\"\npriority = 24\nmem_pages = 32\ninstall = \"deferred\"\nfilled_by = { signer = \"acme\" }\n";
        topology(&format!("[task.ONE.ELF]\n{own}{keys}caps = []\n"))
    };
    let silent = add(&mut slot(""), &author(), "ONE.ELF", "").unwrap();
    assert_eq!((silent.trust_class, silent.time_protection), (253, true));
    let mut t = slot("trust_class = 7\n");
    let r = add(&mut t, &author(), "ONE.ELF", "").err();
    assert_eq!(r, Some(Refusal::Rows(ParseError::FillRefused(FillWhy::Envelope))), "a class left out is another class");
    assert_eq!(add(&mut t, &author(), "ONE.ELF", "trust_class = 7\n").unwrap().trust_class, 7);
}
