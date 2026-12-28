// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The control-register writers stay in their arch crate; outside code gets an `unsafe fn`, a value-free reload, or a
//! listed MSR. Mutants `a64-tcr-public`, `a64-sctlr-public`, `a64-ttbr0-flush-public`, `x86-wrmsr-public`.

const A64: &str = include_str!("../../../../arch/aarch64/src/sysregs.rs");
const X86: &str = include_str!("../../../../arch/x86_64/src/cpu/mod.rs");

#[test]
fn control_register_writers_are_not_safe_outside_their_crate() {
    for (src, w) in [
        (A64, "pub fn write_tcr_el1("),
        (A64, "pub fn write_sctlr_el1("),
        (A64, "pub fn install_ttbr0_flush_local("),
        (A64, "pub fn write_mair_el1("),
        (X86, "pub fn wrmsr("),
    ] {
        assert!(!src.contains(w), "`{w}` is safe code from outside the arch crate");
    }
    for (src, w) in [
        (A64, "pub unsafe fn load_tcr_el1("),
        (A64, "pub unsafe fn load_sctlr_el1("),
        (A64, "pub unsafe fn load_ttbr0_flush_local("),
        (A64, "pub fn reload_ttbr0_flush_local() {\n    install_ttbr0_flush_local(read_ttbr0_el1() as usize);"),
        (X86, "pub fn wrmsr_listed(msr: u32, v: u64) -> bool {\n    if !msr_writable_outside(msr) {\n        return false;"),
        (X86, "pub fn set_user_gs_base(v: u64) {\n    wrmsr(IA32_KERNEL_GS_BASE, user_gs_base_word(v));"),
    ] {
        assert!(src.contains(w), "`{w}` is the way in from outside");
    }
}
