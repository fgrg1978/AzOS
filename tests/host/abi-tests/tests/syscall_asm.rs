// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `syscall_asm!` against a call that changes every floating-point and vector register the contract lets it.

use std::hint::black_box;

/// A "call" that leaves ones in every register the contract gives the kernel.
#[inline(always)]
fn hostile_call() {
    // SAFETY: the block writes only registers `syscall_asm!` declares.
    unsafe {
        #[cfg(target_arch = "aarch64")]
        azos_abi::syscall_asm!(aarch64;
            "movi v0.16b, #255", "movi v1.16b, #255", "movi v2.16b, #255", "movi v3.16b, #255",
            "movi v4.16b, #255", "movi v5.16b, #255", "movi v6.16b, #255", "movi v7.16b, #255",
            "movi v16.16b, #255", "movi v17.16b, #255", "movi v18.16b, #255", "movi v19.16b, #255",
            "movi v20.16b, #255", "movi v21.16b, #255", "movi v22.16b, #255", "movi v23.16b, #255",
            "movi v24.16b, #255", "movi v25.16b, #255", "movi v26.16b, #255", "movi v27.16b, #255",
            "movi v28.16b, #255", "movi v29.16b, #255", "movi v30.16b, #255", "movi v31.16b, #255",
        );
        #[cfg(target_arch = "x86_64")]
        azos_abi::syscall_asm!(x86_64;
            "pcmpeqd xmm0, xmm0", "pcmpeqd xmm1, xmm1", "pcmpeqd xmm2, xmm2", "pcmpeqd xmm3, xmm3",
            "pcmpeqd xmm4, xmm4", "pcmpeqd xmm5, xmm5", "pcmpeqd xmm6, xmm6", "pcmpeqd xmm7, xmm7",
            "pcmpeqd xmm8, xmm8", "pcmpeqd xmm9, xmm9", "pcmpeqd xmm10, xmm10", "pcmpeqd xmm11, xmm11",
            "pcmpeqd xmm12, xmm12", "pcmpeqd xmm13, xmm13", "pcmpeqd xmm14, xmm14", "pcmpeqd xmm15, xmm15",
        );
    }
}

/// **A program's floating-point values survive a kernel that uses its freedom.** Twenty-eight values are live across the
/// call, more than any ISA keeps in registers a call preserves. Mutant `syscall-asm-hides-fp`.
#[test]
fn live_fp_values_survive_call() {
    macro_rules! across {
        ($($v:ident)*) => {{
            let mut n = 0.0f64;
            $(n += 1.0; let $v = black_box(n) * 1.5;)*
            hostile_call();
            let mut n = 0.0f64;
            $(n += 1.0; assert_eq!($v, n * 1.5, "value {n}");)*
        }};
    }
    across!(a b c d e f g h i j k l m o p q r s t u v w x y z aa bb cc);
}

/// The register lists of the ISAs this host cannot run, read from the source, and `v8`..`v15` left out on aarch64:
/// they are kept, and naming one would make every function around a call save it.
#[test]
fn every_isa_names_fp_registers() {
    let src = include_str!("../../../../crates/core/abi/src/syscall_nr.rs");
    let regs = |list: &'static str| -> Vec<&'static str> {
        list.split("lateout(\"").skip(1).map(|r| &r[..r.find('"').unwrap()]).collect()
    };
    let named: Vec<_> = src.split("core::arch::asm!(").skip(1).map(|m| regs(&m[..m.find("options(nostack)").unwrap()])).collect();
    let wide: Vec<_> = src.split("::syscall_asm!(@x86 [").skip(1).map(|m| regs(&m[..m.find(']').unwrap()])).collect();
    let all = |p: &str, r: std::ops::RangeInclusive<u32>| r.map(|i| format!("{p}{i}")).collect::<Vec<_>>();
    let riscv = [all("f", 0..=31), all("v", 0..=31)].concat();
    let aarch64 = [all("v", 0..=7), all("v", 16..=31), all("p", 0..=15), vec!["ffr".to_string()]].concat();
    let x86 = all("xmm", 0..=15);
    assert_eq!(named, [riscv, aarch64, x86]);
    let avx512 = [all("xmm", 16..=31), all("k", 1..=7)].concat();
    assert_eq!(wide, [Vec::new(), avx512], "a plain build adds nothing, an AVX-512 one the rest");
    assert!(src.contains("            $($avx512)*\n            options(nostack),"), "the x86_64 list drops what the build adds");
}
