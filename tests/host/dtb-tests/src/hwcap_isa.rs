// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `riscv,isa` property inputs of the vDSO hwcap word (Zbb, Zbc, Zknh, V).

use azos_dtb::{isa_prop_has_ext, isa_prop_has_letter};

/// `riscv,isa` of cpu@0 as QEMU 11 `-machine virt` writes it: default
/// `rv64` (Zbb, Zbc, no V, no Zknh) and `-cpu rv64,zknh=true,v=true`.
const QEMU_DEFAULT: &[u8] = b"rv64imafdch_zic64b_zicbom_zicboz_zba_zbb_zbc_zbs_sstc_svadu\0";
const QEMU_V_ZKNH: &[u8] = b"rv64imafdcvh_zicboz_zba_zbb_zbc_zbs_zknh_zve32f_zve64d\0";

#[test]
fn qemu_default_isa_string() {
    assert!(isa_prop_has_ext(QEMU_DEFAULT, false, b"zbb"));
    assert!(isa_prop_has_ext(QEMU_DEFAULT, false, b"zbc"));
    assert!(!isa_prop_has_ext(QEMU_DEFAULT, false, b"zknh"));
    assert!(!isa_prop_has_letter(QEMU_DEFAULT, false, b'v'));
    assert!(isa_prop_has_letter(QEMU_DEFAULT, false, b'h'));
}

#[test]
fn qemu_v_and_zknh() {
    assert!(isa_prop_has_ext(QEMU_V_ZKNH, false, b"zknh"));
    assert!(isa_prop_has_letter(QEMU_V_ZKNH, false, b'v'));
}

/// `v` inside a multi-letter segment (`zve32f`, `svadu`) is not V, and
/// the `rv` prefix's own `v` is not V either.
#[test]
fn v_only_from_the_base_letters() {
    assert!(!isa_prop_has_letter(b"rv64imac_svadu_zve32x\0", false, b'v'));
    assert!(!isa_prop_has_letter(b"rv64i\0", false, b'v'));
    assert!(!isa_prop_has_letter(b"xv64imacv\0", false, b'v'), "not an rv base");
}

/// Ssqosid (RV_SSQOSID) is an exact token, in both property forms, and a
/// longer name that merely starts with it does not count.
#[test]
fn ssqosid_is_an_exact_token() {
    assert!(isa_prop_has_ext(b"rv64imafdc_sstc_ssqosid_svadu\0", false, b"ssqosid"));
    assert!(!isa_prop_has_ext(QEMU_DEFAULT, false, b"ssqosid"));
    assert!(!isa_prop_has_ext(b"rv64imac_ssqosidx\0", false, b"ssqosid"));
    assert!(isa_prop_has_ext(b"i\0m\0ssqosid\0", true, b"ssqosid"));
    assert!(!isa_prop_has_ext(b"i\0m\0ssqosidx\0", true, b"ssqosid"));
}

#[test]
fn isa_extensions_list_form() {
    let list = b"i\0m\0a\0c\0v\0zbb\0zknh\0";
    assert!(isa_prop_has_letter(list, true, b'v'));
    assert!(isa_prop_has_ext(list, true, b"zbb"));
    assert!(isa_prop_has_ext(list, true, b"zknh"));
    assert!(!isa_prop_has_ext(list, true, b"zbc"));
}
