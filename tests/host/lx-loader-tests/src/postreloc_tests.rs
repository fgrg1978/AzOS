// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The post-relocation digest (`DOMAIN_MODULE_MAP_X`, Kconfig
//! `LX_MODULE_POSTRELOC_DIGEST`): the text the build hashes is the text the
//! loader produces, and one flipped byte of it is refused.

use crate::module_postreloc::{judge, outcome, placement, Outcome, Row, Verdict, TAMPER_EXIT_STATUS};
use crate::postreloc::{build, dependency_name, elf_symbols, plan_slots, Built, PAGE};
use azos_lx_loader::Isa;
use std::collections::BTreeMap;

const WIN_BASE: u64 = azos_personality::driver_env::LX.window.base as u64;
const WIN_SIZE: u64 = azos_personality::driver_env::LX.window.size as u64;

fn server() -> BTreeMap<Vec<u8>, u64> {
    [("lx_test_log", 0x1_1000u64), ("lx_test_mix", 0x1_2000)].iter().map(|(n, a)| (n.as_bytes().to_vec(), *a)).collect()
}

fn lxtest(isa: Isa) -> Built {
    let mods = vec![("LXTEST.KO".to_string(), crate::ko(isa))];
    build(isa, WIN_BASE, WIN_SIZE, &mods, &server(), &[], None).unwrap().remove(0)
}

/// The table row the build would write for `b`.
fn row(b: &Built) -> Row {
    let name: &'static str = Box::leak(b.name.clone().into_boxed_str());
    (name, b.text_base, b.text_len, b.digest())
}

#[test]
fn the_digest_is_the_relocated_text_at_the_window_address() {
    for isa in [Isa::Riscv64, Isa::Aarch64] {
        let b = lxtest(isa);
        assert_eq!(b.text_base, WIN_BASE, "{isa:?}: the first module's text is at the window base");
        assert_eq!(b.text_len % PAGE, 0);
        assert_eq!(b.text.len() as u64, b.text_len);
        // The loader run by hand at the planner's addresses gives the same bytes, then zeros.
        let obj = crate::ko(isa);
        let lay = azos_lx_loader::Module::parse(&obj, Some(isa)).unwrap().layout().unwrap();
        let p = azos_lx_loader::Window::new(WIN_BASE, WIN_SIZE, PAGE).unwrap().place(&lay).unwrap();
        let sv = server();
        let l = crate::load_r(&obj, isa, p.text_base, p.data_base, &|n: &[u8]| sv.get(n).copied());
        assert_eq!(&b.text[..l.text.len()], &l.text[..], "{isa:?}: the planner's text is not the loader's");
        assert!(b.text[l.text.len()..].iter().all(|&x| x == 0), "{isa:?}: the page tail is not zero");
        // Another module address changes the bytes: the digest is bound to the placement.
        let moved = build(isa, WIN_BASE + PAGE, WIN_SIZE - PAGE, &[("LXTEST.KO".to_string(), crate::ko(isa))], &server(), &[], None).unwrap();
        assert_ne!(moved[0].digest(), b.digest(), "{isa:?}: the digest ignores the address");
        // The table verdict on the untouched text.
        let t = [row(&b)];
        assert_eq!(placement(&t, b"LXTEST.KO", b.text_base, b.text_len), Verdict::Placed);
        assert_eq!(judge(&t, b"LXTEST.KO", &b.digest()), Verdict::Match);
    }
}

/// A module relocated, one byte of its text flipped (any byte: the first, the
/// last of the code, and one in the zero padding of the last page), then
/// mapped: the kernel's compare refuses each.
#[test]
fn a_flipped_byte_after_relocation_is_refused() {
    for isa in [Isa::Riscv64, Isa::Aarch64] {
        let mut b = lxtest(isa);
        let t = [row(&b)];
        let code = azos_lx_loader::Module::parse(&crate::ko(isa), Some(isa)).unwrap().layout().unwrap().text_size as usize;
        for at in [0, code / 2, code - 1, b.text.len() - 1] {
            b.text[at] ^= 1;
            let got = crate::module_postreloc::digest(b.text.chunks(PAGE as usize));
            assert_eq!(judge(&t, b"LXTEST.KO", &got), Verdict::Tampered, "{isa:?}: a flip at text+{at:#x} was mapped");
            b.text[at] ^= 1;
        }
        assert_eq!(judge(&t, b"LXTEST.KO", &b.digest()), Verdict::Match, "{isa:?}: the restored text is refused");
    }
}

#[test]
fn a_range_other_than_the_built_placement_is_refused() {
    let b = lxtest(Isa::Riscv64);
    let t = [row(&b)];
    for (addr, len) in [(b.text_base + PAGE, b.text_len), (b.text_base, b.text_len + PAGE), (b.text_base, b.text_len - PAGE)] {
        if len == 0 {
            continue;
        }
        assert_eq!(placement(&t, b"LXTEST.KO", addr, len), Verdict::Misplaced, "{addr:#x}+{len:#x}");
    }
    assert_eq!(placement(&t, b"OTHER.KO", b.text_base, b.text_len), Verdict::NoRow);
    assert_eq!(judge(&[], b"LXTEST.KO", &b.digest()), Verdict::NoRow, "an empty table admitted a module");
}

#[test]
fn a_digest_of_another_module_does_not_admit_this_one() {
    let a = lxtest(Isa::Riscv64);
    let other: Row = ("OTHER.KO", a.text_base, a.text_len, [7; 32]);
    let t = [other, row(&a)];
    assert_eq!(judge(&t, b"OTHER.KO", &a.digest()), Verdict::Tampered);
    assert_eq!(judge(&t, b"LXTEST.KO", &[7; 32]), Verdict::Tampered);
}

/// The server's three-module sequence on the Kbuild set: each module's text
/// lands after the previous one's data and guard page, and resolving against
/// lxbase's exports works. Skipped without `make lx-kbuild`.
#[test]
fn the_server_chain_places_and_resolves_in_order() {
    for isa in [Isa::Riscv64, Isa::Aarch64] {
        let (Some(base), Some(xz)) = (crate::kbuild(isa, "lxbase.ko"), crate::kbuild(isa, "xz_dec.ko")) else { continue };
        let abi: Vec<String> = ["lxh_alloc", "lxh_free", "lxh_hwcap", "memcmp", "memcpy", "memmove", "memset"].map(String::from).to_vec();
        let mut sym = server();
        for (i, n) in abi.iter().enumerate() {
            sym.insert(n.as_bytes().to_vec(), 0x2_0000 + 0x100 * i as u64);
        }
        let mods = vec![
            ("LXTEST.KO".to_string(), crate::ko(isa)),
            ("LXBASE.KO".to_string(), base),
            ("XZ_DEC.KO".to_string(), xz),
        ];
        let built = build(isa, WIN_BASE, WIN_SIZE, &mods, &sym, &abi, None).unwrap();
        assert_eq!(built.len(), 3);
        assert!(built.windows(2).all(|w| w[0].text_base + w[0].text_len < w[1].text_base), "{isa:?}: modules overlap");
        assert!(built.iter().all(|b| b.text_len != 0 && b.text_base >= WIN_BASE && b.text_base + b.text_len <= WIN_BASE + WIN_SIZE));
    }
}

/// Every name HOST_ABI lists, and the server's two test exports, has an address
/// in the server image the build hashes against. Skipped until `make lx-modules`
/// has built the server.
#[test]
fn the_server_image_defines_every_host_abi_symbol() {
    let elf = format!("{}/build/lxsrv.elf", env!("AZOS_OUT"));
    let Ok(bytes) = std::fs::read(&elf) else {
        eprintln!("SKIP: {elf} not built (make lx-modules)");
        return;
    };
    let syms = elf_symbols(&bytes).unwrap();
    let abi = std::fs::read_to_string(format!("{}/../../../{}", env!("CARGO_MANIFEST_DIR"), azos_personality::driver_env::LX.host_abi)).unwrap();
    let names = abi.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).chain(["lx_test_log", "lx_test_mix"]);
    for n in names {
        assert!(syms.get(n.as_bytes()).is_some_and(|&a| a != 0), "{n} has no address in lxsrv.elf");
    }
    assert!(elf_symbols(b"not an elf").is_err());
}

/// The same refusal on text that needs no built module, so the gate's canary
/// row (feature `lx-postreloc-canary`: the compare says "match") needs no
/// fixture: the first assertion goes red with it.
#[test]
fn a_flipped_byte_of_any_text_is_refused() {
    let mut text = vec![0x13u8; 2 * PAGE as usize];
    let t: [Row; 1] = [("X.KO", WIN_BASE, text.len() as u64, crate::module_postreloc::digest(text.chunks(PAGE as usize)))];
    for at in [0, PAGE as usize, text.len() - 1] {
        text[at] ^= 1;
        let got = crate::module_postreloc::digest(text.chunks(PAGE as usize));
        assert_eq!(judge(&t, b"X.KO", &got), Verdict::Tampered, "a flip at text+{at:#x} was mapped");
        text[at] ^= 1;
    }
    let got = crate::module_postreloc::digest(text.chunks(PAGE as usize));
    assert_eq!(judge(&t, b"X.KO", &got), Verdict::Match);
}

/// A digest mismatch after relocation ends the server task (the refusal is
/// recorded and the supervisor decides about a restart); it is not an error
/// code the server can ignore and retry. A missing row or a wrong placement
/// stays a refusal, and a match is admitted.
///
/// Canary `lx-postreloc-eperm-canary`: a mismatch is refused with an error
/// code, as before, and the first assertion goes red.
#[test]
fn a_digest_mismatch_ends_the_server_task() {
    let text = vec![0x13u8; PAGE as usize];
    let good = crate::module_postreloc::digest(text.chunks(PAGE as usize));
    let t: [Row; 1] = [("X.KO", WIN_BASE, PAGE, good)];
    let mut bad = text.clone();
    bad[7] ^= 1;
    let got = crate::module_postreloc::digest(bad.chunks(PAGE as usize));
    assert_eq!(outcome(judge(&t, b"X.KO", &got)), Outcome::Terminate, "a tampered text left the server running");
    assert!(TAMPER_EXIT_STATUS > 128, "the exit status does not read as an abnormal end");
    assert_eq!(outcome(judge(&t, b"X.KO", &good)), Outcome::Admit);
    assert_eq!(outcome(judge(&t, b"Y.KO", &good)), Outcome::Refuse, "a module with no row ends the server");
    assert_eq!(outcome(placement(&t, b"X.KO", WIN_BASE + PAGE, PAGE)), Outcome::Refuse, "a misplaced range ends the server");
}

// ── Fixed slots (Kconfig LX_MODULE_MAP_PER_ID) ──────────────────────────────

/// Three modules from one object, under three names: each resolves its two
/// imports against the server, so any subset loads.
fn trio(isa: Isa) -> Vec<(String, Vec<u8>)> {
    ["AAA.KO", "BBB.KO", "CCC.KO"].iter().map(|n| (n.to_string(), crate::ko(isa))).collect()
}

fn abi() -> Vec<String> {
    vec!["lx_test_log".to_string(), "lx_test_mix".to_string()]
}

/// The digest of each module of `subset`, loaded alone or with others, with the
/// slots the whole set got (or, under the canary, the next free place).
fn digests_of(isa: Isa, all: &[(String, Vec<u8>)], subset: &[&str]) -> BTreeMap<String, [u8; 32]> {
    let slots = plan_slots(isa, WIN_BASE, WIN_SIZE, all).unwrap();
    let mods: Vec<_> = all.iter().filter(|(n, _)| subset.contains(&n.as_str())).cloned().collect();
    let slots = if cfg!(feature = "lx-slots-canary") { None } else { Some(&slots[..]) };
    build(isa, WIN_BASE, WIN_SIZE, &mods, &server(), &abi(), slots).unwrap().into_iter().map(|b| (b.name.clone(), b.digest())).collect()
}

#[test]
fn a_module_in_its_slot_has_the_same_text_digest_for_any_subset() {
    for isa in crate::ISAS {
        let all = trio(isa);
        let whole = digests_of(isa, &all, &["AAA.KO", "BBB.KO", "CCC.KO"]);
        assert_eq!(whole.len(), 3);
        for subset in [&["AAA.KO"][..], &["BBB.KO"], &["CCC.KO"], &["AAA.KO", "BBB.KO"], &["BBB.KO", "CCC.KO"], &["AAA.KO", "CCC.KO"]] {
            for (name, d) in digests_of(isa, &all, subset) {
                assert_eq!(d, whole[&name], "{isa:?}: {name} loaded with {subset:?} is not the text the build hashed");
            }
        }
    }
}

#[test]
fn slots_follow_the_planner_and_leave_a_guard_page() {
    let all = trio(Isa::Riscv64);
    let slots = plan_slots(Isa::Riscv64, WIN_BASE, WIN_SIZE, &all).unwrap();
    assert_eq!(slots[0].1.text_base, WIN_BASE);
    for w in slots.windows(2) {
        let (a, b) = (&w[0].1, &w[1].1);
        assert!(a.data_base + a.data_len + PAGE <= b.text_base, "{a:?} and {b:?} touch: no guard page");
    }
    // The planner's own placement of the whole set, one by one, is the slot table.
    let built = build(Isa::Riscv64, WIN_BASE, WIN_SIZE, &all, &server(), &abi(), None).unwrap();
    for (b, (_, slot)) in built.iter().zip(&slots) {
        assert_eq!((b.text_base, b.data_base, b.data_len), (slot.text_base, slot.data_base, slot.data_len));
    }
}

#[test]
fn a_module_without_a_slot_or_outside_it_is_refused() {
    let all = trio(Isa::Riscv64);
    let slots = plan_slots(Isa::Riscv64, WIN_BASE, WIN_SIZE, &all).unwrap();
    let two = &all[..2];
    assert!(build(Isa::Riscv64, WIN_BASE, WIN_SIZE, two, &server(), &abi(), Some(&slots[2..])).is_err(), "no slot for AAA.KO");
    // A window that does not hold the slot refuses the module.
    assert!(build(Isa::Riscv64, WIN_BASE + 64 * PAGE, WIN_SIZE - 64 * PAGE, &all[..1], &server(), &abi(), Some(&slots)).is_err());
}

#[test]
fn dependency_names_read_as_volume_names() {
    assert_eq!(dependency_name("xz_dec"), "XZ_DEC.KO");
    assert_eq!(dependency_name("xhci-pci"), "XHCI_PCI.KO");
}
