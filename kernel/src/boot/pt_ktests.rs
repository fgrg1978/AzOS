// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The boot's record of whether the kernel's page tables are protected (`seal::lock_pt_pool`).

azos_ktest::ktest! {
    #[cfg(any(feature = "pt-protection", feature = "pt-protection-asked"))]
    fn mm_pt_protection_is_recorded() {
        if !azos_decision::ON {
            return Ok(());
        }
        let found = (1..=azos_decision::total()).filter_map(azos_decision::get)
            .find(|r| r.rule == azos_decision::Rule::HardeningFallback as u8 && r.subject == azos_decision::Guard::PageTablePool as u32)
            .ok_or("the boot left no record of whether the page tables are protected")?;
        #[cfg(feature = "pt-protection")]
        let engaged = azos_mm::ptprot::engaged();
        #[cfg(not(feature = "pt-protection"))]
        let engaged = false;
        if (found.verdict == azos_decision::Verdict::Admit as u8) != engaged {
            return Err("the record of the page-table protection disagrees with the state the boot reached");
        }
        Ok(())
    }
}
