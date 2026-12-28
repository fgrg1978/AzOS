// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! riscv64 V from ring 3. The images are built without V, so between two of these blocks only the kernel touches the
//! vector registers.

#![cfg(target_arch = "riscv64")]

use azos_libsys as sys;

/// Elements of each register written and read: `vl` at SEW 64 with `m1`, which every VLEN of V allows.
pub const ELEMS: usize = 2;
// The blocks below set `vl` with `vsetivli zero, 2` and step 16 bytes per register.
const _: () = assert!(ELEMS == 2);
/// `vtype` of `e64, m1, ta, ma`.
pub const VTYPE_E64_M1: u64 = 0xd8;

pub fn present() -> bool {
    sys::vdso_hwcap() & sys::hwcap::HWCAP_RV_V != 0
}

/// Register `k` holds `p + k` in its first [`ELEMS`] elements; `vl` = [`ELEMS`], `vtype` = [`VTYPE_E64_M1`].
pub fn fill(p: u64) {
    // SAFETY: vector registers and CSRs only; the hwcap word promised V.
    unsafe {
        core::arch::asm!(
            ".option arch, +v",
            "vsetivli zero, 2, e64, m1, ta, ma",
            "addi {t}, {p}, 0", "vmv.v.x v0, {t}", "addi {t}, {p}, 1", "vmv.v.x v1, {t}",
            "addi {t}, {p}, 2", "vmv.v.x v2, {t}", "addi {t}, {p}, 3", "vmv.v.x v3, {t}",
            "addi {t}, {p}, 4", "vmv.v.x v4, {t}", "addi {t}, {p}, 5", "vmv.v.x v5, {t}",
            "addi {t}, {p}, 6", "vmv.v.x v6, {t}", "addi {t}, {p}, 7", "vmv.v.x v7, {t}",
            "addi {t}, {p}, 8", "vmv.v.x v8, {t}", "addi {t}, {p}, 9", "vmv.v.x v9, {t}",
            "addi {t}, {p}, 10", "vmv.v.x v10, {t}", "addi {t}, {p}, 11", "vmv.v.x v11, {t}",
            "addi {t}, {p}, 12", "vmv.v.x v12, {t}", "addi {t}, {p}, 13", "vmv.v.x v13, {t}",
            "addi {t}, {p}, 14", "vmv.v.x v14, {t}", "addi {t}, {p}, 15", "vmv.v.x v15, {t}",
            "addi {t}, {p}, 16", "vmv.v.x v16, {t}", "addi {t}, {p}, 17", "vmv.v.x v17, {t}",
            "addi {t}, {p}, 18", "vmv.v.x v18, {t}", "addi {t}, {p}, 19", "vmv.v.x v19, {t}",
            "addi {t}, {p}, 20", "vmv.v.x v20, {t}", "addi {t}, {p}, 21", "vmv.v.x v21, {t}",
            "addi {t}, {p}, 22", "vmv.v.x v22, {t}", "addi {t}, {p}, 23", "vmv.v.x v23, {t}",
            "addi {t}, {p}, 24", "vmv.v.x v24, {t}", "addi {t}, {p}, 25", "vmv.v.x v25, {t}",
            "addi {t}, {p}, 26", "vmv.v.x v26, {t}", "addi {t}, {p}, 27", "vmv.v.x v27, {t}",
            "addi {t}, {p}, 28", "vmv.v.x v28, {t}", "addi {t}, {p}, 29", "vmv.v.x v29, {t}",
            "addi {t}, {p}, 30", "vmv.v.x v30, {t}", "addi {t}, {p}, 31", "vmv.v.x v31, {t}",
            p = in(reg) p,
            t = out(reg) _,
            options(nomem, nostack),
        );
    }
}

/// `vl`, `vtype` and `vcsr` as found, then the first [`ELEMS`] elements of v0-v31 into `out`.
pub fn dump(out: &mut [u64; 32 * ELEMS]) -> (u64, u64, u64) {
    let (vl, vtype, vcsr): (u64, u64, u64);
    // SAFETY: `out` holds 32 registers of `ELEMS` 8-byte elements; the hwcap word promised V.
    unsafe {
        core::arch::asm!(
            ".option arch, +v",
            "csrr {vl}, vl",
            "csrr {vtype}, vtype",
            "csrr {vcsr}, vcsr",
            "vsetivli zero, 2, e64, m1, ta, ma",
            "vse64.v v0, ({b})", "addi {b}, {b}, 16", "vse64.v v1, ({b})", "addi {b}, {b}, 16",
            "vse64.v v2, ({b})", "addi {b}, {b}, 16", "vse64.v v3, ({b})", "addi {b}, {b}, 16",
            "vse64.v v4, ({b})", "addi {b}, {b}, 16", "vse64.v v5, ({b})", "addi {b}, {b}, 16",
            "vse64.v v6, ({b})", "addi {b}, {b}, 16", "vse64.v v7, ({b})", "addi {b}, {b}, 16",
            "vse64.v v8, ({b})", "addi {b}, {b}, 16", "vse64.v v9, ({b})", "addi {b}, {b}, 16",
            "vse64.v v10, ({b})", "addi {b}, {b}, 16", "vse64.v v11, ({b})", "addi {b}, {b}, 16",
            "vse64.v v12, ({b})", "addi {b}, {b}, 16", "vse64.v v13, ({b})", "addi {b}, {b}, 16",
            "vse64.v v14, ({b})", "addi {b}, {b}, 16", "vse64.v v15, ({b})", "addi {b}, {b}, 16",
            "vse64.v v16, ({b})", "addi {b}, {b}, 16", "vse64.v v17, ({b})", "addi {b}, {b}, 16",
            "vse64.v v18, ({b})", "addi {b}, {b}, 16", "vse64.v v19, ({b})", "addi {b}, {b}, 16",
            "vse64.v v20, ({b})", "addi {b}, {b}, 16", "vse64.v v21, ({b})", "addi {b}, {b}, 16",
            "vse64.v v22, ({b})", "addi {b}, {b}, 16", "vse64.v v23, ({b})", "addi {b}, {b}, 16",
            "vse64.v v24, ({b})", "addi {b}, {b}, 16", "vse64.v v25, ({b})", "addi {b}, {b}, 16",
            "vse64.v v26, ({b})", "addi {b}, {b}, 16", "vse64.v v27, ({b})", "addi {b}, {b}, 16",
            "vse64.v v28, ({b})", "addi {b}, {b}, 16", "vse64.v v29, ({b})", "addi {b}, {b}, 16",
            "vse64.v v30, ({b})", "addi {b}, {b}, 16", "vse64.v v31, ({b})",
            vl = out(reg) vl,
            vtype = out(reg) vtype,
            vcsr = out(reg) vcsr,
            b = inout(reg) out.as_mut_ptr() => _,
            options(nostack),
        );
    }
    (vl, vtype, vcsr)
}

/// Every register `k` reads `p + k` and the CSRs are what [`fill`] set.
pub fn holds(p: u64, got: &[u64; 32 * ELEMS], vl: u64, vtype: u64) -> bool {
    vl == ELEMS as u64
        && vtype == VTYPE_E64_M1
        && got.chunks(ELEMS).zip(0u64..).all(|(e, k)| e.iter().all(|&x| x == p.wrapping_add(k)))
}
