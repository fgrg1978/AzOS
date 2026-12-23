// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `canary=tlb-space-mask-drop` makes switch-ins record nothing, so the table names no hart for the space: `not ok`.
//! Harts on another generation (an idle hart is STALE from boot) are marked too, so exactness is read from the table.
//! aarch64 shoots down by broadcast TLBI and keeps no mask (`tlb_space_key` is 0). QEMU x86_64 microvm probes no PCID, so `retaining()` is false. Both return `ok` without running. riscv64 runs it.
//! A rollover between the record and the shootdown (another task forking through the last ASID) resets the table. The test then reports the miss.

use azos_arch::ARCH;
use azos_arch_api::{ArchPlatform, Cpu};
use azos_arch_api::tlb_gen;
use azos_mm::pmm;

const VA: usize = 0x20_0000_0000;

azos_ktest::ktest_late! {
    fn tlb_space_mask_reaches_the_harts_that_ran() {
        let n = azos_percpu::nr_cpu_ids();
        if !tlb_gen::SPACE_MASK || !azos_sched::asid::retaining() || n < 2 {
            return Ok(());
        }
        let frame = match pmm::alloc_page() {
            Ok(p) => p,
            Err(_) => return Err("no frame"),
        };
        let root = frame.as_usize();
        let word = ARCH.user_root_word(root, 1);
        let key = ARCH.tlb_space_key(word);
        if key == 0 {
            pmm::free_page(frame);
            return Ok(());
        }
        // Stay on this hart. `LAST_MARKED[me]` is the shooter's record.
        let _stay = azos_sync::preempt::critical_section();
        let me = ARCH.hart_id();
        let other = (me + 1) % n;
        tlb_gen::note_ran(key, other);
        let _ = azos_mm::shoot::space(root, VA, azos_arch::PAGE_SIZE);
        let marked = tlb_gen::LAST_MARKED[me].load();
        let mut expected = azos_percpu::CpuMask::EMPTY;
        expected.set(other);
        let ran = tlb_gen::SPACES.lookup(key, tlb_gen::SPACE_PROBE);
        pmm::free_page(frame);
        if ran != Some(expected) {
            return Err("the table does not name exactly the hart that ran the space");
        }
        if !marked.contains_all(&expected) {
            return Err("the shootdown did not mark the hart that ran the space");
        }
        Ok(())
    }
}
