// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `.data.ro_after_init` goes read-only after the last installer, before any other CPU.
//! Every function-pointer hook (`azos_common::ro_hook!`) and the x86_64 IDT are still RW until then.

use azos_records::kprintln;

/// The second number of the page-table pool's record.
#[cfg(any(feature = "pt-protection", feature = "pt-protection-asked"))]
mod pt_why {
    #[cfg(feature = "pt-protection")]
    pub const KEY: u64 = 0;
    #[cfg(feature = "pt-protection")]
    pub const NO_KEY: u64 = 1;
    #[cfg(not(feature = "pt-protection"))]
    pub const HYPERVISOR: u64 = 2;
    #[cfg(not(feature = "pt-protection"))]
    pub const NO_ISA_KEY: u64 = 3;
    #[cfg(feature = "pt-protection")]
    pub const FAILED: u64 = 4;
    #[cfg(not(feature = "pt-protection"))]
    pub const OFF_BY_CONFIG: u64 = 5;
    #[cfg(feature = "pt-protection")]
    pub const SOFT_WINDOW: u64 = 6;
    #[cfg(feature = "pt-protection")]
    pub const POOL_LAYOUT: u64 = 7;
}

#[cfg(any(feature = "pt-protection", feature = "pt-protection-asked"))]

/// Tag the page-table pool and deny writes to it on this CPU (one CPU is up), then record whether the posture's protection holds.
#[cfg(any(feature = "pt-protection", feature = "pt-protection-asked"))]
pub(crate) fn lock_pt_pool() {
    #[cfg(feature = "pt-protection")]
    let (why, active) = {
        use azos_mm::ptprot::Engaged;
        match azos_mm::vmm::engage_pt_protection() {
            Engaged::Locked { pages } => {
                kprintln!("[MM] page tables: kernel-root tables write-protected ({} pool pages in use; user roots and DMA not covered)", pages);
                (pt_why::KEY, true)
            }
            Engaged::SoftLocked { pages, remote } => {
                kprintln!(
                    "[MM] page tables: kernel-root tables read-only behind a software window ({} pool pages in use; {}; bug hardening, user roots and DMA not covered)",
                    pages, if remote { "every CPU flushed at close" } else { "holds on the writing CPU only on SMP" });
                (pt_why::SOFT_WINDOW, true)
            }
            Engaged::NoKey => {
                kprintln!("[MM] page tables: kernel-root tables in use, not protected (no supervisor key on this CPU, software window off)");
                (pt_why::NO_KEY, false)
            }
            Engaged::LockFailed => {
                azos_records::kerr!("[MM] page tables: kernel-root tables NOT protected: the CPU has the supervisor key but denying writes to it did not take");
                (pt_why::FAILED, false)
            }
            Engaged::Untaggable => {
                azos_records::kerr!("[MM] page tables: kernel-root tables NOT protected: a pool page is not a 4 KiB leaf of the direct map");
                (pt_why::POOL_LAYOUT, false)
            }
        }
    };
    #[cfg(not(feature = "pt-protection"))]
    let (why, active) = {
        use super::isa::{ISA_AARCH64, ISA_CODE, ISA_RISCV64};
        let why = if ISA_CODE == ISA_RISCV64 {
            pt_why::NO_ISA_KEY
        } else if ISA_CODE == ISA_AARCH64 && cfg!(feature = "hv") {
            pt_why::HYPERVISOR
        } else {
            pt_why::OFF_BY_CONFIG
        };
        (why, false)
    };
    super::isa::record_hardening(super::isa::Guard::PageTablePool, why, active);
}

/// Seal, remap read-only, and read the table back.
pub(crate) fn seal_ro_after_init() {
    if !azos_net::socket::owner_ended_probe_installed() {
        azos_records::kerr!("[NET] the socket table cannot tell a task that ended: its number keeps its sockets and its envelope");
    }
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
