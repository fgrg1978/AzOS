// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `azos_arch` with feature `stub` exports the contract (`ARCH`, `ArchImpl`, the traits, `PAGE_SIZE`) and nothing that bypasses it.

#[cfg(test)]
mod x86_desc;

#[cfg(test)]
mod hv_svm;

#[cfg(test)]
mod hv_vmx;

#[cfg(test)]
mod tests {
    use azos_arch::{
        ArchImpl, ArchPlatform, Boot, Cpu, Interrupts, Mmu, Vector, ARCH, PAGE_SHIFT, PAGE_SIZE,
    };

    /// Adding a required method without a stub body fails to compile here.
    fn contract<T: Cpu + Interrupts + Mmu + Boot + Vector + ArchPlatform>(_: &T) {}

    #[test]
    fn stub_satisfies_the_whole_contract() {
        contract::<ArchImpl>(&ARCH);
        assert_eq!(core::mem::size_of::<ArchImpl>(), 0, "the singleton must stay zero-sized");
        let _ = <ArchImpl as Cpu>::percpu_base;
    }

    #[test]
    fn page_geometry_is_the_contract_constant() {
        assert_eq!(PAGE_SIZE, 1 << PAGE_SHIFT);
    }

    #[test]
    #[should_panic(expected = "x86_64: hart_id")]
    fn stub_bodies_panic_instead_of_lying() {
        let _ = ARCH.hart_id();
    }

    #[test]
    #[should_panic(expected = "x86_64: icache_sync_all")]
    fn platform_bodies_panic_instead_of_lying() {
        ARCH.icache_sync_all();
    }
}
