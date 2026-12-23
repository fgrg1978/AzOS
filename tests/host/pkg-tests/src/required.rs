// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A package's row cannot hold back the confirmation of a boot, whatever its signer's ceiling.

use super::*;

fn package(line: &str) -> Vec<u8> {
    let mut s = Spec::acme();
    s.rows = format!(
        "format = \"1.{}\"\n[task.ACME.ELF]\nclass = \"best_effort\"\npriority = 20\nmem_pages = 32\nstart = true\n{line}caps = []\n",
        azos_topology::parser::CAPS_FORMAT_MINOR
    );
    build(&s, &author())
}

fn device0() -> Device0 {
    Device0::with_signers(&signer_text("acme", &author(), "mem_pages_max = 64\nwarrants = [\"node:/\"]\n"))
}

#[test]
fn required_package_row_refused() {
    assert!(install(&package(""), &device0()).is_ok());
    assert_eq!(install(&package("required = true\n"), &device0()).err(), Some(Refusal::Required(0)));
}

#[test]
fn required_refusal_has_a_step() {
    assert_eq!(Refusal::Required(2).code(), 27 << 24 | 2);
    assert_eq!(azos_packages::step_name(Refusal::Required(0).code()), "required");
}
