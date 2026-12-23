// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Set-once hooks, and the linker-script half of the read-only seal.
//! Sealing is process-global (`tests/ro_hooks_seal.rs`), so it gets a process of its own and cannot turn the checks below into refusals.

use azos_common::hook::{Hook, SetError};

fn one(x: u32) -> u32 { x + 1 }
fn two(x: u32) -> u32 { x + 2 }

type F = fn(u32) -> u32;

#[test]
fn an_unset_hook_reads_none() {
    let h: Hook<F> = Hook::new("t");
    assert!(h.get().is_none());
    assert!(!h.is_set());
    assert_eq!(h.name(), "t");
}

#[test]
fn the_first_installer_wins_and_is_called_back() {
    let h: Hook<F> = Hook::new("t");
    assert_eq!(h.try_set(one), Ok(()));
    assert!(h.is_set());
    assert_eq!(h.get().unwrap()(1), 2);
}

/// The canary: a second, different function is refused and the first stays. If `try_set` were a plain store this reads 3.
#[test]
fn a_second_different_installer_is_refused() {
    let h: Hook<F> = Hook::new("t");
    h.try_set(one).unwrap();
    assert_eq!(h.try_set(two), Err(SetError::AlreadySet));
    assert_eq!(h.get().unwrap()(1), 2, "the first function must still be installed");
}

#[test]
fn installing_the_same_function_again_is_a_no_op() {
    let h: Hook<F> = Hook::new("t");
    h.try_set(one).unwrap();
    assert_eq!(h.try_set(one), Ok(()));
    assert_eq!(h.get().unwrap()(1), 2);
}

#[test]
fn a_hosted_set_replaces_but_try_set_does_not() {
    let h: Hook<F> = Hook::new("t");
    h.set(one);
    h.set(two);
    assert_eq!(h.get().unwrap()(1), 3);
    assert_eq!(h.try_set(one), Err(SetError::AlreadySet));
    h.clear_for_tests();
    assert!(h.get().is_none());
}

#[test]
fn the_macro_declares_a_usable_static() {
    azos_common::ro_hook! {
        static DECLARED: fn() -> u8;
    }
    fn seven() -> u8 { 7 }
    assert!(DECLARED.get().is_none());
    DECLARED.try_set(seven).unwrap();
    assert_eq!(DECLARED.get().unwrap()(), 7);
    assert_eq!(DECLARED.name(), "DECLARED");
}

#[test]
fn the_relaxed_reader_agrees() {
    let h: Hook<F> = Hook::new("t");
    assert!(h.get_relaxed().is_none());
    h.try_set(two).unwrap();
    assert_eq!(h.get_relaxed().unwrap()(1), 3);
}

/// A word, its name and a zero-sized marker: the kernel carries about eighty of them in one page.
#[test]
fn a_hook_is_small() {
    assert_eq!(core::mem::size_of::<Hook<fn()>>(), core::mem::size_of::<usize>() + core::mem::size_of::<&str>());
}

const SCRIPTS: [(&str, &str); 6] = [
    ("linker.ld", include_str!("../../../../arch/riscv/boot/linker.ld")),
    ("linker-fleet.ld", include_str!("../../../../arch/riscv/boot/linker-fleet.ld")),
    ("linker-embedded.ld", include_str!("../../../../arch/riscv/boot/linker-embedded.ld")),
    ("linker-aarch64.ld", include_str!("../../../../arch/aarch64/boot/linker-aarch64.ld")),
    ("linker-x86_64.ld", include_str!("../../../../arch/x86_64/boot/linker-x86_64.ld")),
    ("linker-x86_64-limine.ld", include_str!("../../../../arch/x86_64/boot/linker-x86_64-limine.ld")),
];

/// Whether `ld` lays out nothing itself and takes its whole layout from a script of [`SCRIPTS`].
fn wraps_a_covered_script(ld: &str) -> bool {
    !ld.contains("SECTIONS")
        && ld.lines().filter_map(|l| l.trim().strip_prefix("INCLUDE ")).any(|inc| {
            SCRIPTS.iter().any(|(n, _)| inc.trim().ends_with(&format!("/boot/{n}")))
        })
}

#[test]
fn plain_wrappers_inherit_the_layout() {
    assert!(wraps_a_covered_script("X = 1;\nINCLUDE arch/x86_64/boot/linker-x86_64.ld\nENTRY(a)"));
    assert!(!wraps_a_covered_script("INCLUDE arch/x86_64/boot/linker-x86_64.ld\nSECTIONS { .late : { *(.late) } }"));
    assert!(!wraps_a_covered_script("INCLUDE arch/x86_64/boot/other.ld"));
}

/// The scripts on disk are all of them: a further kernel script added without the section fails here instead of linking an unprotected kernel.
#[test]
fn every_kernel_linker_script_is_covered() {
    let arch = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../arch");
    let mut on_disk: Vec<String> = std::fs::read_dir(arch)
        .unwrap()
        .filter_map(|isa| std::fs::read_dir(isa.unwrap().path().join("boot")).ok())
        .flatten()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let n = p.file_name().unwrap().to_str().unwrap();
            n.starts_with("linker") && n.ends_with(".ld") && !wraps_a_covered_script(&std::fs::read_to_string(p).unwrap())
        })
        .map(|p| p.file_name().unwrap().to_str().unwrap().to_string())
        .collect();
    on_disk.sort();
    let mut listed: Vec<String> = SCRIPTS.iter().map(|(n, _)| n.to_string()).collect();
    listed.sort();
    assert_eq!(on_disk, listed, "arch/*/boot/linker*.ld and SCRIPTS disagree");
}

/// `ALIGN(` followed by a page-size argument, at the start of `s`.
fn page_align_at(s: &str) -> bool {
    ["ALIGN(4K)", "ALIGN(AZOS_PAGE_SIZE)"].iter().any(|a| s.starts_with(a))
}

/// The start symbol is either the first statement of a page-aligned output section, or sits right after a page
/// re-align of the location counter with no output section in between; the end symbol follows a page re-align that
/// comes after the input rule. Both layouts are in use (x86_64 seals `.dynamic` too, so its symbols sit outside).
#[test]
fn every_kernel_linker_script_has_the_section_page_aligned_at_both_ends() {
    for (name, ld) in SCRIPTS {
        let find = |pat: &str| ld.find(pat).unwrap_or_else(|| panic!("{name}: no `{pat}`"));
        let at = find(".data.ro_after_init :");
        let start = find("__ro_after_init_start = .;");
        let input = find("*(.data.ro_after_init)");
        let end = find("__ro_after_init_end = .;");
        assert!(start < input && at < input && input < end, "{name}: start symbol, section, input rule and end symbol are out of order");

        if start > at {
            let brace = at + ld[at..].find('{').unwrap_or_else(|| panic!("{name}: section has no body"));
            let header = &ld[at..brace];
            let align = header.find("ALIGN(").unwrap_or_else(|| panic!("{name}: the section start is not aligned"));
            assert!(page_align_at(&header[align..]), "{name}: the section is not page-aligned");
            assert!(brace < start && ld[brace + 1..start].trim().is_empty(), "{name}: the start symbol is not the first statement of the section");
        } else {
            let realign = ld[..start].rfind(". = ALIGN(").unwrap_or_else(|| panic!("{name}: nothing aligns the start symbol"));
            assert!(page_align_at(&ld[realign + 4..]), "{name}: the start symbol is not page-aligned");
            assert!(!ld[realign..start].contains(['{', '}']), "{name}: an output section between the page re-align and the start symbol");
        }

        let realign = ld[..end].rfind(". = ALIGN(").unwrap_or_else(|| panic!("{name}: the end is not aligned"));
        assert!(input < realign, "{name}: the end is not re-aligned after the input rule");
        assert!(page_align_at(&ld[realign + 4..]), "{name}: the end is not page-aligned");
        assert!(!ld[realign..end].contains("*("), "{name}: an input rule between the re-align and the end symbol");
    }
}

/// `.data`'s glob `*(.data .data.*)` would take `.data.ro_after_init` if this section were listed after it, and the hooks would land in plain `.data`, never sealed.
#[test]
fn the_section_precedes_the_data_glob_and_sits_in_the_data_range() {
    for (name, ld) in SCRIPTS {
        let ro = ld.find(".data.ro_after_init :").unwrap_or_else(|| panic!("{name}: no section"));
        let glob = ld.find("*(.data .data.*)").unwrap_or_else(|| panic!("{name}: no .data glob"));
        assert!(ro < glob, "{name}: .data.ro_after_init is listed after the .data glob");
        let data_start = ld.find("_data_start = .;").unwrap_or_else(|| panic!("{name}: no _data_start"));
        let data_end = ld.find("_data_end = .;").unwrap_or_else(|| panic!("{name}: no _data_end"));
        assert!(data_start < ro && ro < data_end,
            "{name}: the section is outside [_data_start, _data_end), so W^X would never map it RW");
    }
}
