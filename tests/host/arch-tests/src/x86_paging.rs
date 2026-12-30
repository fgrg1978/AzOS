// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A wrong PTE bit stays quiet until hardware walks it (PAT read as PS, a dropped NX).

#[expect(dead_code, reason = "the host tests exercise PTE encoding without installing page tables")]
#[path = "../../../../arch/x86_64/src/mmu.rs"]
pub mod mmu;

#[expect(dead_code, reason = "the host tests exercise flush selection without issuing invalidations")]
#[path = "../../../../arch/x86_64/src/tlb.rs"]
pub mod tlb;

#[cfg(test)]
mod tests {
    use super::mmu::*;
    use super::tlb;
    use azos_arch_api::{MemType, MmuError, PagePerms};
    use std::collections::HashMap;

    const ALL_PERMS: [PagePerms; 10] = [
        PagePerms::KERNEL_RW, PagePerms::KERNEL_RX, PagePerms::KERNEL_RO, PagePerms::KERNEL_RWX,
        PagePerms::USER_RW, PagePerms::USER_RX, PagePerms::USER_RO,
        PagePerms::USER_MMIO_RW, PagePerms::USER_MMIO_RO, PagePerms::MMIO,
    ];

    #[test]
    fn out_of_range_cpu_refused() {
        assert!(tlb::note_hart_online(tlb::TLB_MAX_HARTS - 1));
        assert_eq!(tlb::hart_bound(), tlb::TLB_MAX_HARTS);
        assert!(!tlb::note_hart_online(tlb::TLB_MAX_HARTS));
        assert_eq!(tlb::hart_bound(), tlb::TLB_MAX_HARTS);
    }

    fn boot_walk(pdpt: &[u64; PT_ENTRIES], pds: &[[u64; PT_ENTRIES]], pd_pa: u64, pa: u64) -> Option<u64> {
        let e = pdpt[(pa >> 30) as usize];
        if e & P == 0 {
            return None;
        }
        let leaf = pds[(((e & !0xFFF) - pd_pa) / 4096) as usize][(pa >> 21) as usize % PT_ENTRIES];
        (leaf & (P | PS) == P | PS).then_some((leaf & !0x1F_FFFF) | (pa & 0x1F_FFFF))
    }

    #[test]
    fn far_table_gib_maps_itself() {
        const PD_PA: u64 = 0x50_0000;
        let mut pdpt = [0u64; PT_ENTRIES];
        pdpt[0] = 0x1003;
        let mut pds = [[0u64; PT_ENTRIES]; BOOT_FAR_GIB];
        let table = 0x20_7FE4_5678u64;
        assert_eq!(boot_walk(&pdpt, &pds, PD_PA, table), None);
        assert!(map_boot_gib(&mut pdpt, &mut pds, PD_PA, table));
        assert!(map_boot_gib(&mut pdpt, &mut pds, PD_PA, table + 0x1000), "the same GiB takes no second directory");
        assert!(map_boot_gib(&mut pdpt, &mut pds, PD_PA, 0x1_0000_0000));
        for pa in [table, 0x20_4000_0000, 0x20_7FFF_FFFF, 0x1_0000_0000] {
            assert_eq!(boot_walk(&pdpt, &pds, PD_PA, pa), Some(pa), "{pa:#x}");
        }
        assert_eq!(pds.iter().filter(|pd| pd[0] != 0).count(), 2);
        assert_eq!(pdpt[0], 0x1003, "the boot map's own entries stay");
    }

    #[test]
    fn cr4_bit_leaves_others() {
        for (bit, at) in [(Cr4Bit::Mce, 6), (Cr4Bit::Pce, 8), (Cr4Bit::Cet, 23)] {
            assert_eq!((bit.put(0, true), bit.put(u64::MAX, false)), (1 << at, !(1 << at)));
            assert_eq!((bit.put(u64::MAX, true), bit.put(0, false)), (u64::MAX, 0));
        }
    }

    #[test]
    fn far_tables_run_out() {
        let mut pdpt = [0u64; PT_ENTRIES];
        let mut pds = [[0u64; PT_ENTRIES]; BOOT_FAR_GIB];
        for g in 0..BOOT_FAR_GIB as u64 {
            assert!(map_boot_gib(&mut pdpt, &mut pds, 0x1000, (8 + g) << 30));
        }
        assert!(!map_boot_gib(&mut pdpt, &mut pds, 0x1000, 40 << 30));
        assert_eq!(pdpt[40], 0);
        assert!(!map_boot_gib(&mut pdpt, &mut pds, 0x1000, BOOT_MAP_MAX_BYTES), "past the PDPT");
    }

    /// The mark is software's: the CPU ignores bits 11:9. Only text carries it, and a copy-on-write leaf keeps it.
    #[test]
    fn landing_pad_mark_on_text() {
        let text = PagePerms { guarded: true, ..PagePerms::USER_RX };
        let (plain, marked) = (make_leaf_with(0x5000, PagePerms::USER_RX, 0, true).unwrap(), make_leaf_with(0x5000, text, 0, true).unwrap());
        assert_eq!(marked ^ plain, 1 << 10);
        assert_eq!(perms_of(marked), text);
        assert!(perms_of(break_cow(share_cow(marked))).guarded);
        let data = PagePerms { guarded: true, ..PagePerms::USER_RW };
        assert!(!perms_of(make_leaf_with(0x5000, data, 0, true).unwrap()).guarded);
    }

    #[test]
    fn every_perms_constant_round_trips_at_every_leaf_level() {
        for p in ALL_PERMS {
            for (level, pa) in [(0usize, 0x1234_5000usize), (1, 0x4060_0000), (2, 0x8000_0000)] {
                let w = make_leaf_with(pa, p, level, true).unwrap();
                assert_eq!(perms_of(w), p, "level {level}");
                assert_eq!(phys_addr(w), pa);
                assert!(is_leaf(w, level) && is_valid(w));
                assert!(!is_table(w, level) || level == 0);
            }
        }
    }

    #[test]
    fn each_permission_bit_sits_where_the_sdm_says() {
        let k = |p| attr_bits_with(p, true).unwrap();
        assert_eq!(k(PagePerms::USER_RW) & (RW | US | NX | G), RW | US | NX);
        assert_eq!(k(PagePerms::USER_RX) & (RW | US | NX), US);
        assert_eq!(k(PagePerms::KERNEL_RX) & (RW | US | NX | G), G);
        assert_eq!(k(PagePerms::KERNEL_RW) & (RW | NX | A | D), RW | NX | A | D);
        assert_eq!([P, RW, US, PWT, PCD, A, D, PS, G, NX],
                   [1, 2, 4, 8, 16, 32, 64, 128, 256, 1 << 63]);
        assert_eq!(attr_bits_with(PagePerms::KERNEL_RW, false).unwrap() & G, 0);
        assert_eq!(attr_bits_with(PagePerms::USER_RW, true).unwrap() & G, 0);
    }

    #[test]
    fn device_memory_is_uc_through_pcd_pwt_and_never_the_pat_bit() {
        let w = make_leaf_with(0xFEE0_0000, PagePerms::MMIO, 0, false).unwrap();
        assert_eq!(w & (PCD | PWT), PCD | PWT);
        assert_eq!(w & PAT_4K, 0, "bit 7 at level 0 is PAT, not PS");
        assert_eq!(memory_type(w), PAT_UC);
        let n = make_leaf_with(0x20_0000, PagePerms::KERNEL_RW, 1, false).unwrap();
        assert_eq!(memory_type(n), PAT_WB);
        assert_eq!(n & PAT_HUGE, 0);
        assert!(perms_of(w).mem == MemType::Device && perms_of(n).mem == MemType::WB);
        for (mem, want) in [(MemType::WB, PAT_WB), (MemType::WC, PAT_WC),
                            (MemType::NC, PAT_UC_MINUS), (MemType::Device, PAT_UC)] {
            let w = make_leaf_with(0x4000, PagePerms { mem, ..PagePerms::KERNEL_RW }, 0, false).unwrap();
            assert_eq!(memory_type(w), want, "{mem:?}");
            assert_eq!(perms_of(w).mem, mem, "{mem:?}");
            assert_eq!(w & PAT_4K, 0);
        }
        // Linux's PAT MSR layout.
        assert_eq!(PAT_VALUE, 0x0407_0506_0007_0106);
    }

    #[test]
    fn ps_means_leaf_only_at_levels_one_and_two() {
        let pt = make_leaf_with(0x5000, PagePerms::KERNEL_RW, 0, false).unwrap();
        assert_eq!(pt & PS, 0);
        let pd = make_leaf_with(0x20_0000, PagePerms::KERNEL_RW, 1, false).unwrap();
        assert_ne!(pd & PS, 0);
        assert!(is_leaf(pt | PAT_4K, 0));
        assert!(!is_table(pt, 0) && !is_table(pt | PAT_4K, 0));
        let t = make_table(0x9000);
        for l in 1..=4 { assert!(is_table(t, l) && !is_leaf(t, l)); }
        assert!(!is_table(pd, 1));
        assert!(!is_leaf(t | PS, 3) && !is_leaf(t | PS, 4));
        assert_eq!(make_leaf_with(0, PagePerms::KERNEL_RW, 3, true), Err(MmuError::UnrepresentablePerms));
    }

    #[test]
    fn huge_leaves_need_alignment_and_gb_pages_need_the_cpu() {
        assert_eq!(make_leaf_with(0x1000, PagePerms::KERNEL_RW, 1, true), Err(MmuError::NotAligned));
        assert_eq!(make_leaf_with(0x20_0000, PagePerms::KERNEL_RW, 2, true), Err(MmuError::NotAligned));
        assert_eq!(make_leaf_with(0x4000_0000, PagePerms::KERNEL_RW, 2, false), Err(MmuError::UnrepresentablePerms));
        assert!(make_leaf_with(0x4000_0000, PagePerms::KERNEL_RW, 2, true).is_ok());
        assert_eq!(make_leaf_with(1 << 52, PagePerms::KERNEL_RW, 0, false), Err(MmuError::BadPhys));
    }

    #[test]
    fn no_read_has_no_encoding() {
        let p = PagePerms { read: false, ..PagePerms::USER_RX };
        assert_eq!(attr_bits(p), Err(MmuError::UnrepresentablePerms));
    }

    #[test]
    fn cow_share_and_break() {
        let w = make_leaf_with(0x7000, PagePerms { accessed: true, ..PagePerms::USER_RW }, 0, false).unwrap();
        let s = share_cow(w);
        assert!(is_cow(s) && s & RW == 0 && phys_addr(s) == 0x7000 && is_valid(s));
        let b = break_cow(s);
        assert!(!is_cow(b) && b & RW != 0 && b & D != 0 && phys_addr(b) == 0x7000);
        assert_eq!(b & NX, NX, "exec state survives the round trip");
    }

    /// With the shadow stack no leaf a program can fill is read only and dirty, and what was written stays known.
    /// **Mutation.** Leave D on a read-only leaf, or lose it: red.
    #[test]
    fn read_only_dirty_never_encoded() {
        for user in [false, true] {
            for (write, dirty) in [(false, false), (false, true), (true, false), (true, true)] {
                let p = PagePerms { write, dirty, user, ..PagePerms::USER_RW };
                let w = settled(attr_bits_with(p, true).unwrap(), true);
                assert!(w & (RW | D) != D, "{p:?}");
                assert_eq!(perms_of(w), p, "{p:?}");
            }
        }
        let written = 0x7000 | P | RW | US | NX | A | D;
        let shared = settled((written & !RW) | SW_COW, true);
        assert_eq!((shared & D, is_dirty(shared), is_cow(shared)), (0, true, true));
        let broken = break_cow(shared);
        assert_eq!(broken, written, "the copy is writable, dirty and carries no mark");
        assert!(!is_dirty(clear_dirty(shared)));
        assert_eq!(settled(clear_dirty(shared) | D, true), shared, "a kernel store marks a read-only leaf the same way");
        // Off, a word is what it was.
        assert_eq!(settled(written & !RW, false), written & !RW);
    }

    /// The only read-only dirty leaf is the one asked for, and it is read back as what it is.
    /// **Mutation.** Send it through `settled`: red.
    #[test]
    fn shadow_page_has_own_leaf() {
        let page = PagePerms { write: false, dirty: true, guarded: true, ..PagePerms::USER_RW };
        let leaf = |p: PagePerms| finished(p, attr_bits_with(p, true).unwrap(), true);
        let w = leaf(page);
        assert_eq!(w & (RW | D), D);
        assert!(is_shadow(w));
        assert_eq!(perms_of(w), page, "no store of ring 3 or of the kernel for it is allowed");
        // A program that asks for write permission gets a plain page, and never the way back.
        let open = leaf(PagePerms { write: true, ..perms_of(w) });
        assert!(open & RW != 0 && !is_shadow(open) && !is_shadow(leaf(PagePerms { write: false, ..perms_of(open) })));
        for other in [PagePerms { exec: true, ..page }, PagePerms { user: false, ..page }, PagePerms { guarded: false, ..page },
                      PagePerms { dirty: false, ..page }] {
            assert!(!is_shadow(leaf(other)) && leaf(other) & (RW | D) != D, "{other:?}");
        }
        assert!(!is_shadow(finished(page, attr_bits_with(page, true).unwrap(), false)), "no such page without the option");
    }

    #[test]
    fn vpn_and_canonical_form_for_four_and_five_levels() {
        let va = 0xFFFF_8123_4567_8000usize;
        assert_eq!(vpn(va, 0), (va >> 12) & 0x1FF);
        assert_eq!(vpn(va, 1), (va >> 21) & 0x1FF);
        assert_eq!(vpn(va, 2), (va >> 30) & 0x1FF);
        assert_eq!(vpn(va, 3), 0x102);
        assert!(is_canonical(va, 4) && is_canonical(va, 5));
        assert!(!is_canonical(0x0000_8000_0000_0000, 4));
        assert!(is_canonical(0x0000_8000_0000_0000, 5));
        assert!(!is_canonical(0x0100_0000_0000_0000, 5));
        assert_eq!(user_top(4), 0x0000_8000_0000_0000);
        assert_eq!(user_top(5), 0x0100_0000_0000_0000);
        // -mcmodel=kernel: image in PML4[511]/PDPT[510]. Linux physmap is PML4[273].
        assert_eq!(KERNEL_VA_OFFSET, 0xFFFF_FFFF_8000_0000);
        assert_eq!((vpn(KERNEL_VA_OFFSET as usize, 3), vpn(KERNEL_VA_OFFSET as usize, 2)), (511, 510));
        assert_eq!(vpn(KERNEL_VA_OFFSET as usize, 4), 511);
        assert!(vpn(KERNEL_VA_OFFSET as usize, 3) >= KERNEL_HALF_FIRST_SLOT);
        assert_eq!(DIRECT_MAP_BASE, 0xFFFF_8880_0000_0000);
        assert_eq!((vpn(DIRECT_MAP_BASE as usize, 3), vpn(DIRECT_MAP_BASE as usize, 4)), (273, 511));
        assert_eq!(DIRECT_MAP_BYTES, 64 << 40);
        assert!(is_user_va(0x7FFF_FFFF_F000, 4) && !is_user_va(KERNEL_VA_OFFSET as usize, 4));
    }

    #[test]
    fn cr3_word_carries_the_pcid_only_with_pcide() {
        assert_eq!(make_cr3(0x1000, 0x1ABC, true), 0x1000 | 0xABC);
        assert_eq!(make_cr3(0x1000, 0x1ABC, false), 0x1000);
        assert_eq!(cr3_root(0x1000 | 0xABC), 0x1000);
        assert_eq!(cr3_pcid(0x1000 | 0xABC), 0xABC);
        // `make_cr3` never sets NOFLUSH; the switch sets it when its flush word is 0.
        assert_eq!(make_cr3(0x1000, 0xFFFF, true) & CR3_NOFLUSH, 0);
    }

    struct Mem { tables: HashMap<usize, [u64; 512]>, next: usize, limit: usize }
    impl Mem {
        fn new(limit: usize) -> (Self, usize) {
            let mut m = Mem { tables: HashMap::new(), next: 0x10_0000, limit };
            let root = m.alloc_table().unwrap();
            (m, root)
        }
    }
    impl TableMem for Mem {
        fn read(&self, t: usize, i: usize) -> u64 { self.tables[&t][i] }
        fn write(&mut self, t: usize, i: usize, w: u64) { self.tables.get_mut(&t).unwrap()[i] = w; }
        fn alloc_table(&mut self) -> Option<usize> {
            if self.tables.len() >= self.limit { return None; }
            let pa = self.next;
            self.next += 0x1000;
            self.tables.insert(pa, [0; 512]);
            Some(pa)
        }
    }

    use isolate::{Span, Stays};

    /// An image of 64 pages: entry code in two, the IDT in one, two CPUs' areas of two pages whose first is the kernel's.
    const IMAGE: usize = KERNEL_VA_OFFSET as usize + 0x20_0000;
    const IMAGE_PA: usize = 0x4_1000;

    fn stays() -> [Span; 4] {
        let span = |what, page: usize, pages: usize| Span { what, va: IMAGE + page * 4096, pa: IMAGE_PA + page * 4096, bytes: pages * 4096 };
        [span(Stays::EntryText, 3, 2), span(Stays::Idt, 20, 1), span(Stays::CpuEntry, 41, 1), span(Stays::CpuEntry, 43, 1)]
    }

    /// Ring 3's root is walked whole: each leaf is a page of a span, at the span's frame, with its rights, and none is ring 3's.
    ///
    /// **Mutation.** Map one page more than a span has: the page after it, the kernel's own, is there, red.
    #[test]
    fn ring3_root_holds_only_entry() {
        for levels in [4, 5] {
            let (mut mem, _) = Mem::new(64);
            let root = isolate::build(&mut mem, levels, stays()).unwrap();
            let mut seen = Vec::new();
            for_each_leaf(&mem, root, levels, 0..512, &mut |va, leaf| seen.push((va, leaf)));
            assert_eq!(seen.len(), 5, "levels {levels}: {seen:x?}");
            for (va, leaf) in seen {
                let s = stays().into_iter().find(|s| (s.va..s.va + s.bytes).contains(&va)).unwrap_or_else(|| panic!("{va:#x} is nobody's"));
                assert_eq!((leaf.level, leaf.phys), (0, s.pa + (va - s.va)), "{va:#x}");
                let rights = (leaf.word & RW != 0, leaf.word & NX == 0, leaf.word & US != 0);
                assert_eq!(rights, (s.what == Stays::CpuEntry, s.what == Stays::EntryText, false), "{:?}", s.what);
            }
            for hidden in [IMAGE, IMAGE + 5 * 4096, IMAGE + 40 * 4096, IMAGE + 42 * 4096, DIRECT_MAP_BASE as usize + IMAGE_PA] {
                assert!(translate(&mem, root, levels, hidden).is_none(), "{hidden:#x} is the kernel's");
            }
        }
    }

    #[test]
    fn partial_page_is_refused() {
        let (mut mem, _) = Mem::new(64);
        let whole = stays()[2];
        for bad in [Span { bytes: 0x800, ..whole }, Span { va: whole.va + 0x40, ..whole }, Span { va: 0x40_0000, ..whole }] {
            assert_eq!(isolate::build(&mut mem, 4, [bad]), Err(WalkError::Misaligned), "{bad:x?}");
        }
    }

    /// CR3 goes from either root to the other with one word, and back to what it was, bit 63 aside, which a read never returns.
    ///
    /// **Mutation.** Leave the PCID out of the flip: ring 3 walks its root with the kernel's cached entries, red.
    #[test]
    fn cr3_flips_both_ways() {
        for (pcid, asid) in [(true, 0x7FF), (true, 1), (false, 0)] {
            let kernel = make_cr3(0x1234_4000, asid, pcid);
            let user = kernel ^ isolate::cr3_flip(pcid);
            assert_eq!(cr3_root(user), 0x1234_5000);
            assert_eq!(user & CR3_NOFLUSH != 0, pcid, "bit 63 is reserved without PCIDs");
            assert_eq!(cr3_pcid(user), if pcid { asid | isolate::USER_PCID } else { 0 });
            assert_eq!((user & !CR3_NOFLUSH) ^ isolate::cr3_flip(pcid), kernel | if pcid { CR3_NOFLUSH } else { 0 });
        }
        assert!(isolate::pcid_usable(true, true, true) && isolate::pcid_usable(false, false, false));
        assert!(!isolate::pcid_usable(true, false, true), "no INVPCID");
        assert!(!isolate::pcid_usable(true, true, false), "no CPU with both has run it");
    }

    /// A table mm hangs under the kernel's root follows once; the kernel half and an empty slot never do.
    ///
    /// **Mutation.** Answer true whenever the kernel's root has a table: ring 3 faults on the same address for ever, red.
    #[test]
    fn user_tables_follow_once() {
        use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
        let pair: Box<isolate::Pair> = Box::new([const { AtomicU64::new(0) }; 1024]);
        let word = |i: usize| pair[i].load(Relaxed);
        assert!(!isolate::follow(&pair, 2, 3), "nothing there: mm's fault");
        pair[2].store(make_table(0x5000), Relaxed);
        assert!(isolate::follow(&pair, 2, 3) && !isolate::follow(&pair, 2, 3));
        assert_eq!((word(512 + 2), word(512 + 3)), (make_table(0x5000), 0));
        pair[2].store(word(2) | A, Relaxed);
        assert!(!isolate::follow(&pair, 2, 3), "the walker's A bit is not another table");
        pair[511].store(make_table(0x6000), Relaxed);
        assert!(!isolate::follow(&pair, 511, 3));
        assert_eq!(word(1023), 0, "the kernel's image under ring 3's root");
        let template: Box<[AtomicU64; 512]> = Box::new([const { AtomicU64::new(0) }; 512]);
        template[511].store(make_table(0x7000), Relaxed);
        template[0].store(make_table(0x8000), Relaxed);
        isolate::fill_kernel_half(&pair, &template);
        assert_eq!((word(1023), word(512)), (make_table(0x7000), 0), "the user half is the space's own");
    }

    #[test]
    fn walker_maps_translates_protects_and_unmaps_4k() {
        for levels in [4, 5] {
            let (mut m, root) = Mem::new(64);
            let va = 0x0000_7F12_3456_7000usize;
            map(&mut m, root, levels, va, 0xABC_D000, 0, PagePerms::USER_RW, false).unwrap();
            assert_eq!(m.tables.len(), levels, "one table per level");
            let l = translate(&m, root, levels, va + 0x123).unwrap();
            assert_eq!((l.phys, l.level), (0xABC_D123, 0));
            assert_eq!(map(&mut m, root, levels, va, 0x1000, 0, PagePerms::USER_RW, false),
                       Err(WalkError::AlreadyMapped));
            let old = protect(&mut m, root, levels, va, PagePerms::USER_RO).unwrap();
            assert_ne!(old & RW, 0);
            let l = translate(&m, root, levels, va).unwrap();
            assert_eq!(l.word & RW, 0);
            assert_eq!(phys_addr(l.word), 0xABC_D000, "protect keeps the frame");
            let gone = unmap(&mut m, root, levels, va).unwrap();
            assert_eq!(phys_addr(gone.word), 0xABC_D000);
            assert!(translate(&m, root, levels, va).is_none());
            assert_eq!(unmap(&mut m, root, levels, va), Err(WalkError::NotMapped));
        }
    }

    #[test]
    fn walker_huge_leaves_and_their_conflicts() {
        let (mut m, root) = Mem::new(64);
        let va = 0x4000_0000usize;
        map(&mut m, root, 4, va, 0x8000_0000, 1, PagePerms::KERNEL_RW, false).unwrap();
        let l = translate(&m, root, 4, va + 0x1_2345).unwrap();
        assert_eq!((l.level, l.phys), (1, 0x8001_2345));
        assert_eq!(map(&mut m, root, 4, va + 0x1000, 0x1000, 0, PagePerms::KERNEL_RW, false),
                   Err(WalkError::HugeLeafInTheWay));
        assert_eq!(map(&mut m, root, 4, va + 0x1000, 0x20_0000, 1, PagePerms::KERNEL_RW, false),
                   Err(WalkError::Misaligned));
        assert_eq!(map(&mut m, root, 4, 0x8000_0000, 0x4000_0000, 2, PagePerms::KERNEL_RW, false),
                   Err(WalkError::Mmu(MmuError::UnrepresentablePerms)));
        map(&mut m, root, 4, 0x8000_0000, 0x4000_0000, 2, PagePerms::KERNEL_RW, true).unwrap();
        assert_eq!(translate(&m, root, 4, 0xBFFF_FFFF).unwrap().phys, 0x7FFF_FFFF);
        assert_eq!(unmap(&mut m, root, 4, 0x8000_1000).unwrap().level, 2);
    }

    #[test]
    fn walker_refuses_non_canonical_and_reports_oom() {
        let (mut m, root) = Mem::new(2);
        assert_eq!(map(&mut m, root, 4, 0x0000_8000_0000_0000, 0, 0, PagePerms::USER_RW, false),
                   Err(WalkError::NotCanonical));
        assert_eq!(map(&mut m, root, 4, 0x1000, 0x1000, 0, PagePerms::USER_RW, false),
                   Err(WalkError::NoMemory));
    }

    #[test]
    fn user_roots_share_the_kernel_half_and_nothing_below_it() {
        let (mut m, kroot) = Mem::new(64);
        map(&mut m, kroot, 4, KERNEL_VA_OFFSET as usize, 0, 1, PagePerms::KERNEL_RW, false).unwrap();
        map(&mut m, kroot, 4, 0x1000, 0x1000, 0, PagePerms::KERNEL_RW, false).unwrap();
        let uroot = m.alloc_table().unwrap();
        share_kernel_half(&mut m, kroot, uroot);
        let slot = vpn(KERNEL_VA_OFFSET as usize, 3);
        assert_ne!(m.read(kroot, slot), 0);
        assert_eq!(m.read(uroot, slot), m.read(kroot, slot));
        assert!(translate(&m, uroot, 4, KERNEL_VA_OFFSET as usize).is_some());
        assert!(translate(&m, uroot, 4, 0x1000).is_none(), "the low half is the user's");
    }

    #[test]
    fn leaf_walk_reports_each_half_with_canonical_vas() {
        for levels in [4, 5] {
            let (mut m, root) = Mem::new(64);
            let k = KERNEL_VA_OFFSET as usize;
            map(&mut m, root, levels, k + 0x20_0000, 0x20_0000, 1, PagePerms::KERNEL_RW, false).unwrap();
            map(&mut m, root, levels, k + 0x1000, 0x1000, 0, PagePerms::KERNEL_RX, false).unwrap();
            map(&mut m, root, levels, 0xFEC0_0000, 0xFEC0_0000, 0, PagePerms::MMIO, false).unwrap();
            map(&mut m, root, levels, 0x10_000, 0x5000, 0, PagePerms::USER_RX, false).unwrap();
            let mut low = Vec::new();
            for_each_leaf(&m, root, levels, 0..KERNEL_HALF_FIRST_SLOT, &mut |va, l| low.push((va, l.level, l.phys)));
            assert_eq!(low, vec![(0x10_000, 0, 0x5000), (0xFEC0_0000, 0, 0xFEC0_0000)], "levels {levels}");
            let mut high = Vec::new();
            for_each_leaf(&m, root, levels, KERNEL_HALF_FIRST_SLOT..PT_ENTRIES, &mut |va, l| high.push((va, l.level, l.phys)));
            assert_eq!(high, vec![(k + 0x1000, 0, 0x1000), (k + 0x20_0000, 1, 0x20_0000)], "levels {levels}");
        }
    }

    #[test]
    fn shootdown_targets_cpus_on_the_root_whatever_their_pcid() {
        let ids = |cpus: usize, me: usize, root: usize| {
            let published = |c: usize| [0x5000 | 7, 0x6000, 0x5000 | 9, 0, 0x5000][c];
            let m: azos_percpu::CpuSet<1, 64> = tlb::remote_mask(published, cpus, me, root);
            m.iter().collect::<Vec<_>>()
        };
        assert_eq!(ids(5, 0, 0x5000), [2, 4]);
        assert_eq!(ids(5, 4, 0x5000), [0, 2]);
        assert_eq!(ids(3, 0, 0x5000), [2], "scan bound");
        assert!(ids(5, 0, 0).is_empty(), "root 0 is nobody");
        // usize::MAX means every other CPU that has published a root.
        assert_eq!(ids(5, 0, usize::MAX), [1, 2, 4]);
    }

    #[test]
    fn local_flush_choice_respects_the_ceiling_and_globals() {
        use tlb::{local_flush_for as f, LocalFlush::*, ALL};
        assert_eq!(f(0x1234, 1, false, 33), Pages { start: 0x1000, pages: 1 });
        assert_eq!(f(0x1FFF, 2, false, 33), Pages { start: 0x1000, pages: 2 });
        assert_eq!(f(0, 33 * 4096, false, 33), Pages { start: 0, pages: 33 });
        assert_eq!(f(0, 34 * 4096, false, 33), Context);
        assert_eq!(f(0, 34 * 4096, true, 33), Everything);
        assert_eq!(f(0, ALL, false, 33), Context);
        assert_eq!(f(0, ALL, true, 33), Everything);
    }

    #[test]
    fn kernel_page_leaves_every_pcid() {
        use tlb::{kernel_flush_for as f, LocalFlush::*};
        let page = Pages { start: 0x1000, pages: 1 };
        assert_eq!(f(0x1000, 4096, false, true, 33), Everything, "invlpg would leave the other PCIDs' copies");
        assert_eq!(f(0x1000, 4096, true, true, 33), page, "invlpg drops a global entry whatever the PCID");
        assert_eq!(f(0x1000, 4096, false, false, 33), page, "without PCIDs the live context is the only one");
        assert_eq!(f(0x1000, 0, false, true, 33), Pages { start: 0x1000, pages: 0 }, "the empty request is not a flush");
    }

    #[test]
    fn the_slide_maps_image_addresses_onto_the_frames_the_loader_chose() {
        let link = KERNEL_VA_OFFSET + 0x20_0000; // the Limine script's link base
        for phys in [0x20_0000u64, 0x1000_0000, 0x10_0000, 0x1_2345_6000] {
            let slide = slide_for(link, phys);
            assert_eq!(image_phys_with(link, slide), phys, "the link address lands on the loaded frame");
            assert_eq!(image_phys_with(link + 0x5123, slide), phys + 0x5123, "offsets are kept");
            assert_eq!(slide & 0xFFF, phys & 0xFFF, "page-aligned in, page-aligned out");
        }
        // PVH: the loader honours the script, so the slide is 0.
        assert_eq!(slide_for(KERNEL_VA_OFFSET + 0x10_0000, 0x10_0000), 0);
        assert_eq!(image_phys_with(KERNEL_VA_OFFSET + 0x10_1000, 0), 0x10_1000);
        assert_eq!(image_slide(), 0);
        assert_eq!(image_phys(KERNEL_VA_OFFSET + 0x4000), 0x4000);
        set_image_slide(0x1000_0000);
        assert_eq!(image_phys(KERNEL_VA_OFFSET + 0x4000), 0x1000_4000);
        set_image_slide(0);
    }

    fn image_tables(n: usize) -> ([u64; 512], Vec<[u64; 512]>) {
        ([0; 512], vec![[0; 512]; n])
    }

    #[test]
    fn the_image_map_names_each_frame_and_nothing_else() {
        let link = KERNEL_VA_OFFSET + 0x20_0000;
        let len = 0x95_3000u64; // 9.3 MiB: five 2 MiB slots
        let slide = slide_for(link, 0x73E0_1000); // loaded at an odd page: not 2 MiB-aligned
        let (mut pd, mut pts) = image_tables(8);
        let pt_pa = |k: usize| 0x500_0000 + 0x1000 * k as u64;
        let n = fill_image_map(&mut pd, &mut pts, pt_pa, link, link + len, slide).unwrap();
        assert_eq!(n, 5);
        for (i, e) in pd.iter().enumerate() {
            if (1..=5).contains(&i) {
                assert_eq!(*e, pt_pa(i - 1) | P | RW, "pd[{i}]");
            } else {
                assert_eq!(*e, 0, "pd[{i}]");
            }
        }
        for off in (0..len).step_by(4096) {
            let va = link + off;
            let (slot, j) = ((((va - KERNEL_VA_OFFSET) >> 21) as usize), ((va >> 12) & 511) as usize);
            assert_eq!(pts[slot - 1][j], image_phys_with(va, slide) | P | RW, "va {va:#x}");
        }
        let mapped: usize = pts.iter().flatten().filter(|&&e| e != 0).count();
        assert_eq!(mapped as u64, len / 4096, "no page outside the image is mapped");
        assert!(pts[5..].iter().all(|t| t.iter().all(|&e| e == 0)), "tables past the last slot are untouched");
        // AP start rebuilds this map while a CPU is running on it.
        let (pd2, pts2) = (pd, pts.clone());
        fill_image_map(&mut pd, &mut pts, pt_pa, link, link + len, slide).unwrap();
        assert_eq!((pd, pts), (pd2, pts2));
    }

    #[test]
    fn the_image_map_refuses_what_it_cannot_hold() {
        let link = KERNEL_VA_OFFSET + 0x20_0000;
        let pa = |k: usize| 0x1000 * k as u64;
        let (mut pd, mut pts) = image_tables(2);
        let mut f = |s, e, slide| fill_image_map(&mut pd, &mut pts, pa, s, e, slide);
        assert_eq!(f(link, link + 0x40_0000, 0), Ok(2));
        assert_eq!(f(link, link + 0x40_1000, 0), Err(ImageMapError::TooManyTables), "a third 2 MiB slot");
        assert_eq!(f(link, link, 0), Err(ImageMapError::Empty));
        assert_eq!(f(link + 1, link + 0x2000, 0), Err(ImageMapError::NotAligned));
        assert_eq!(f(link, link + 0x2000, 0x800), Err(ImageMapError::NotAligned), "a slide off the page grid");
        assert_eq!(f(KERNEL_VA_OFFSET - 0x1000, link, 0), Err(ImageMapError::OutsideWindow), "below the top 2 GiB");
        assert_eq!(f(KERNEL_VA_OFFSET + IMAGE_WINDOW - 0x1000, KERNEL_VA_OFFSET + IMAGE_WINDOW + 0x1000, 0),
                   Err(ImageMapError::OutsideWindow), "past the first GiB");
        let (mut pd, mut pts) = image_tables(1);
        assert_eq!(fill_image_map(&mut pd, &mut pts, pa, KERNEL_VA_OFFSET + IMAGE_WINDOW - 0x1000,
                                  KERNEL_VA_OFFSET + IMAGE_WINDOW, 0x4000), Ok(1));
        assert_eq!(pd[511], pa(0) | P | RW);
        assert_eq!(pts[0][511], 0x4000 + IMAGE_WINDOW - 0x1000 | P | RW);
    }

    #[test]
    fn loader_leaves_ring3_no_cr4() {
        const PAE: u64 = 1 << 5;
        let none = PagingCaps::default();
        assert_eq!((CR4_PGE, CR4_FSGSBASE, CR4_PCIDE, CR4_PKE), (1 << 7, 1 << 16, 1 << 17, 1 << 22));
        assert_eq!(paging_cr4(PAE | CR4_FSGSBASE, &none, 0), PAE, "ring 3 would write a GS base no switch saves");
        assert_eq!(paging_cr4(PAE | CR4_PKE, &none, 0), PAE, "ring 3 would write a PKRU no switch saves");
        assert_eq!(paging_cr4(PAE | CR4_PGE, &none, 0), PAE);
        let all = PagingCaps { global: true, pcid: true, ..none };
        assert_eq!(paging_cr4(PAE, &all, 0x1000), PAE | CR4_PGE | CR4_PCIDE);
        assert_eq!(paging_cr4(PAE, &all, 0x1001), PAE | CR4_PGE, "PCIDE on a tagged root is a #GP");
    }

    /// Canary: shift the key field by one (58) and `tag` lands in a neighbour bit.
    #[test]
    fn the_pks_encoding_is_the_sdms() {
        use super::mmu::ptwin::*;
        assert_eq!((PTE_PKEY_SHIFT, PTE_PKEY_MASK), (59, 0x7800_0000_0000_0000));
        assert_eq!((IA32_PKRS, CR4_PKS), (0x6E1, 1 << 24));
        assert_eq!((PKRS_AD, PKRS_WD, PKRS_LOCKED), (0b0100, 0b1000, 0b1000), "key 1 owns bits 3:2");
        assert_eq!(key_bits(), 1 << 59);
    }

    #[test]
    fn tagging_a_leaf_changes_only_the_key_field() {
        use super::mmu::ptwin::tag;
        for perms in ALL_PERMS {
            let w = make_leaf_with(0x1234_5000, perms, 0, true).unwrap();
            let t = tag(w);
            assert_eq!(t & !(0xF << 59), w & !(0xF << 59), "{perms:?}: a bit outside the key field moved");
            assert_eq!((t >> 59) & 0xF, 1);
            assert_eq!(perms_of(t), perms);
        }
        assert_eq!((tag(0x7800_0000_0000_0000 | 0x63) >> 59) & 0xF, 1, "another key is replaced");
    }

    #[test]
    fn the_window_lifts_the_pool_keys_write_deny_only() {
        use super::mmu::ptwin::*;
        assert_eq!(opened(PKRS_LOCKED), 0);
        assert_eq!(opened(PKRS_LOCKED | PKRS_AD | 0b11 | (0b11 << 4)), PKRS_AD | 0b11 | (0b11 << 4));
        assert_eq!(opened(0), 0, "an already open window stays open (nesting)");
        for (pkrs, on) in [(0u64, false), (PKRS_LOCKED, true), (0xFFFF_FFFF, true), (0x8000_0001, false)] {
            assert_eq!(unpack(pack(pkrs, on)), (pkrs, on));
        }
        assert_ne!(pack(0, true), pack(0, false), "the interrupt flag is in the token");
        // NMI and #MC shut the window with interrupts left off.
        for pkrs in [0u64, PKRS_LOCKED, 0xFFFF_FFFF] {
            assert_eq!(unpack(shut_token(pkrs)), (pkrs, false));
        }
    }
}
