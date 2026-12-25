// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The layouts Documentation/capabilities.md and the capability model print are the ones the code has.

use azos_abi::cap::{slot_word, ty, CapHandle, CapPerms};
use azos_abi::registry::word64;

const PAGE: &str = include_str!("../../../../Documentation/capabilities.md");
const MODEL: &str = include_str!("../../../../Documentation/design/capability-model.md");

/// The cells of the row of `page`'s tables whose second cell is `field`.
fn row<'a>(page: &'a str, field: &str) -> Vec<&'a str> {
    let mut rows = page.lines().filter(|l| l.starts_with('|')).map(|l| l.trim_matches('|').split('|').map(str::trim).collect::<Vec<_>>());
    rows.find(|c| c.get(1) == Some(&field)).unwrap_or_else(|| panic!("no row for {field}"))
}

/// Mutant `layout-doc-slot-width`: a width of the page changed.
#[test]
fn handle_layout_matches_the_docs() {
    for (field, shift, bits) in [
        ("type", word64::TYPE_SHIFT, word64::TYPE_BITS),
        ("check", word64::CHECK_SHIFT, word64::CHECK_BITS),
        ("generation", word64::GEN_SHIFT, word64::GEN_BITS),
        ("slot", word64::SLOT_SHIFT, word64::SLOT_BITS),
    ] {
        let span = format!("{}..{shift}", shift + bits - 1);
        assert_eq!(row(PAGE, field), [&span, field, &bits.to_string()]);
        let model = MODEL.lines().map(|l| l.split_whitespace().collect::<Vec<_>>()).find(|w| w.first() == Some(&"bits") && w.get(2) == Some(&field));
        let model = model.unwrap_or_else(|| panic!("the model has no line for {field}"));
        assert_eq!((model[1], model[3].trim_end_matches(':')), (span.as_str(), bits.to_string().as_str()), "{field} in the model");
    }
    assert!(PAGE.contains(&format!("slot field of a handle bounds at {}.", 1u32 << CapHandle::SLOT_BITS)));
}

#[test]
fn slot_word_matches_the_docs() {
    let page = &PAGE[PAGE.find("### The slot word").expect("the section")..];
    let spans = |field: &str| row(page, field)[0].to_string();
    let bits = |w: u64| format!("{}..{}", w.trailing_zeros(), 64 - w.leading_zeros());
    let full = |ty, perms, gen, res| slot_word::encode(ty, perms, gen, res);
    let none = CapPerms::NONE;
    let null = azos_abi::cap::CapType::NULL;
    assert_eq!(spans("generation"), bits(full(null, none, u16::MAX, 0)));
    assert_eq!(spans("resource"), bits(full(null, none, 0, u32::MAX)));
    assert_eq!(spans("rights"), bits(full(null, CapPerms::ALL, 0, 0)));
    assert_eq!(spans("type"), "0..8");
    assert_eq!(full(ty::CONSOLE, none, 0, 0), u64::from(ty::CONSOLE.raw()));
    assert_eq!((spans("`EXPIRES`"), spans("`WEAK`")), (slot_word::EXPIRES.trailing_zeros().to_string(), slot_word::WEAK.trailing_zeros().to_string()));
}
