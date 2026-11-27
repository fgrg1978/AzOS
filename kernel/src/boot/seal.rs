// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `.data.ro_after_init` goes read-only after the last installer, before any other CPU.
//! Every function-pointer hook (`azos_common::ro_hook!`) and the x86_64 IDT are still RW until then.

use azos_records::kprintln;

/// Tag the page-table pool and deny writes to it on this CPU. One CPU is up.
#[cfg(feature = "pt-protection")]
pub(crate) fn lock_pt_pool() {
    use azos_mm::ptprot::Engaged;
    match azos_mm::vmm::engage_pt_protection() {
        Engaged::Locked { pages } => kprintln!("[MM] page tables: kernel-root tables write-protected ({} pool pages in use; user roots and DMA not covered)", pages),
        Engaged::SoftLocked { pages, remote } => kprintln!(
            "[MM] page tables: kernel-root tables read-only behind a software window ({} pool pages in use; {}; bug hardening, user roots and DMA not covered)",
            pages, if remote { "every CPU flushed at close" } else { "holds on the writing CPU only on SMP" }),
        Engaged::NoKey => kprintln!("[MM] page tables: kernel-root tables in use, not protected (no supervisor key on this CPU, software window off)"),
        Engaged::LockFailed => azos_records::kerr!("[MM] page tables: kernel-root tables NOT protected: the CPU has the supervisor key but denying writes to it did not take"),
        Engaged::Untaggable => azos_records::kerr!("[MM] page tables: kernel-root tables NOT protected: a pool page is not a 4 KiB leaf of the direct map"),
    }
}

/// Seal, remap read-only, and read the table back.
pub(crate) fn seal_ro_after_init() {
    // The flag first: it lives in the section, which is still writable here.
    azos_common::hook::seal();
    let pages = azos_mm::vmm::seal_ro_after_init();
    let rep = azos_mm::vmm::verify_ro_after_init();
    if pages != 0 && rep.is_clean() {
        kprintln!("[MM] ro_after_init sealed: {} pages read-only (hooks, IDT)", pages);
    } else {
        azos_records::kerr!(
            "[MM] ro_after_init FAILED: {} pages remapped, {} checked, {} writable, \
             {} wrong-flags, {} unmapped, {} unsplit-mega, first bad {:#x}",
            pages, rep.checked, rep.write_exec, rep.wrong_flags, rep.unmapped,
            rep.unsplit_megapage, rep.first_bad,
        );
    }
}
