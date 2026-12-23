// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Canary (runtime): `canary=asid-per-thread` makes a re-tag ignore the record and take a fresh ASID per thread: `not ok`.
//! `not ok` on any `ASID_BITS` of 2 or more; at 1 every ASID is 1 and the canary cannot show.
//! A boot with no ASID bits (QEMU x86_64 microvm has no PCID) returns `ok` without running.

use azos_arch::ARCH;
use azos_arch_api::{tlb_gen, ArchPlatform};
use azos_mm::pmm;
use azos_sched::asid;

azos_ktest::ktest_late! {
    fn asid_one_per_space_across_rollover() {
        if !asid::retaining() {
            return Ok(());
        }
        let frame = match pmm::alloc_page() {
            Ok(p) => p,
            Err(_) => return Err("no frame"),
        };
        let root = frame.as_usize();
        let old = asid::new_root_word(root);
        let rolls = asid::asid_rollovers();
        // A re-tag of `old` allocates nothing while it still owns its ASID, so an unrelated allocation rolls the generation.
        asid::force_rollover_next();
        let _ = asid::alloc_asid();
        let (t1, _) = asid::switch_word(old);
        let (t2, _) = asid::switch_word(old);
        let a1 = ARCH.user_root_asid(t1);
        let a2 = ARCH.user_root_asid(t2);
        let rec = tlb_gen::SPACES.asid_of(ARCH.user_root_frame(old));
        let rolled = asid::asid_rollovers() != rolls;
        pmm::free_page(frame);
        if !rolled {
            return Err("the forced rollover did not happen");
        }
        if a1 == 0 || a1 != a2 {
            return Err("two threads of one space carry different ASIDs after a rollover");
        }
        if rec != a1 {
            return Err("the space's record does not hold the ASID its threads carry");
        }
        Ok(())
    }
}
