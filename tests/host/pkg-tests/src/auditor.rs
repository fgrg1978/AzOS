// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The package path of a certified auditor (Kconfig `AUDITOR`): a vendor's
//! package whose row asks for what the reference auditor's built-in row
//! holds (the auditor role, the sealed log's ring alone, its own tree) is
//! admitted under a signer the device's owner certified (`auditor = true` in
//! its `[signer.NAME]`), and refused under any other. Run with the option on
//! and off (gate row `auditor(package)`).
//!
//! **Canary** `pkg-auditor-ceiling-canary`: the certification is not
//! checked, and the uncertified vendor's row is admitted.

use super::*;
use azos_topology::{AdmissionError, ParseError};

/// What a vendor's auditor asks for: the same grants as AUDREF.ELF's row, in
/// a tree of its own.
const ROWS: &str = "format = 9\n[task.ACME.ELF]\nclass = \"best_effort\"\npriority = 20\nmem_pages = 32\nauditor = true\ncaps = [\n    \
                    { kind = \"memobj\", target = \"klog.sec\", perm = \"rm\" },\n    \
                    { kind = \"node\", target = \"/fat/ACME\", perm = \"rw\" },\n    \
                    { kind = \"node\", target = \"/\", perm = \"r\" },\n]\n";

const WARRANTS: &str = "mem_pages_max = 64\nwarrants = [\"memobj:klog.sec\", \"node:/\"]\n";

fn vendor(rows: &str) -> Vec<u8> {
    let mut s = Spec::acme();
    s.rows = rows.into();
    build(&s, &author())
}

fn device(certified: bool) -> Device0 {
    let ceiling = if certified { format!("{WARRANTS}auditor = true\n") } else { WARRANTS.to_string() };
    Device0::with_signers(&signer_text("acme", &author(), &ceiling))
}

#[test]
fn a_certified_vendors_auditor_row_is_admitted_and_no_other() {
    if !azos_limits::AUDITOR {
        // Off: no signer can be certified, and no row can take the role.
        let mut t = Box::new(azos_topology::Topology::empty());
        let caps = format!("format = 9\n{}", signer_text("acme", &author(), &format!("{WARRANTS}auditor = true\n")));
        assert_eq!(azos_topology::parse_caps(caps.as_bytes(), &mut t).err(), Some(ParseError::Unsupported));
        assert_eq!(install(&vendor(ROWS), &device(false)).err(), Some(Refusal::Rows(ParseError::Unsupported)));
        return;
    }
    let d = device(true);
    let mut topo = d.topology();
    let bytes = vendor(ROWS);
    let v = verify(&bytes, &topo).expect("verifies");
    let a = admit(&v, v.pkg.rows, &mut topo, &super::device()).expect("a certified vendor's auditor is admitted");
    let row = &topo.tasks()[a.first_row];
    assert!(row.auditor, "with the role");
    let caps = topo.caps_of(row);
    assert!(caps.iter().any(|c| c.target.as_bytes() == b"klog.sec"), "and the security ring alone");
    // The grants are the reference auditor's, but for the tree's name.
    let named = |c: &[azos_topology::CapSpec]| {
        c.iter().map(|c| (c.kind, c.perms, if c.target.as_bytes() == b"/fat/ACME" { b"/fat/AUDIT".to_vec() } else { c.target.as_bytes().to_vec() })).collect::<Vec<_>>()
    };
    assert_eq!(named(caps), named(azos_topology::builder::AUDREF_CAPS), "the package path asks what the built-in row holds");

    // The same package under a signer the owner did not certify.
    assert_eq!(install(&vendor(ROWS), &device(false)), Err(Refusal::Auditor(0)));
    // The role without the ring is refused the same way: certifying is the owner's act.
    let bare = ROWS.replace("    { kind = \"memobj\", target = \"klog.sec\", perm = \"rm\" },\n", "");
    assert_eq!(install(&vendor(&bare), &device(false)), Err(Refusal::Auditor(0)));
    // The ring without the role: the record objects' rule refuses it, certified or not.
    let roleless = ROWS.replace("auditor = true\n", "");
    assert!(matches!(install(&vendor(&roleless), &d), Err(Refusal::Admission(AdmissionError::Neverallow(_)))));
    // The role is no way to the rest of the record region.
    let ring = ROWS.replace("klog.sec", "klog.ring");
    let wide = Device0::with_signers(&signer_text("acme", &author(), "mem_pages_max = 64\nwarrants = [\"memobj:klog.\", \"node:/\"]\nauditor = true\n"));
    assert!(matches!(install(&vendor(&ring), &wide), Err(Refusal::Admission(AdmissionError::Neverallow(_)))));
}

/// The refusal has a step of its own, with a name.
#[test]
fn the_auditor_refusal_has_its_own_step() {
    assert_eq!(Refusal::Auditor(2).code(), 26 << 24 | 2);
    assert_eq!(azos_packages::step_name(Refusal::Auditor(0).code()), "auditor");
}
