// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The topology contract names every refusal the loader and the admission can give.

use azos_topology::neverallow::RULES;

const DOC: &str = include_str!("../../../../Documentation/contracts/topology.md");
const ELF_BOUNDS: &str = include_str!("../../../../crates/core/image/src/elf_bounds.rs");

fn variants(src: &str, name: &str) -> Vec<String> {
    let head = format!("pub enum {name} {{");
    let at = src.find(&head).unwrap_or_else(|| panic!("{name} is not in elf_bounds.rs"));
    let body = &src[at + head.len()..];
    let body = &body[..body.find("\n}").expect("the enum ends")];
    body.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with('#'))
        .map(|l| l.chars().take_while(|c| c.is_alphanumeric()).collect::<String>())
        .filter(|id| !id.is_empty())
        .collect()
}

/// Every `SegReject` and `RelocReject` variant and every `neverallow` rule id appears in the contract by name.
///
/// **Canary.** Delete a row of a table in the document (the `ForeignInterp` one, say): the name goes missing and this
/// goes red.
#[test]
fn contract_doc_names_every_refusal() {
    let segs = variants(ELF_BOUNDS, "SegReject");
    let relocs = variants(ELF_BOUNDS, "RelocReject");
    assert!(segs.len() >= 9 && relocs.len() >= 8, "the variants were read: {segs:?} {relocs:?}");
    let missing: Vec<String> = segs
        .iter()
        .chain(&relocs)
        .cloned()
        .chain(RULES.iter().map(|r| r.id.to_string()))
        .filter(|name| !DOC.contains(&format!("`{name}`")))
        .collect();
    assert!(missing.is_empty(), "the contract does not name: {missing:?}");
}
