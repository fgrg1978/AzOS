// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The one device-window check (`vmm::check_device_window`) and its callers: `map_mmio_region` (every kernel window: the
// hardware bus, PCI BARs, the tree's ranges), `map_framebuffer`, and a task's uncached grant (`phys_map::map_user`).
// Mutants in tools/test/mutants.tsv (`device-window-*`).

use super::harness::serial;
use azos_arch::mmu::PAGE_SIZE;
use azos_arch_api::MemType;
use azos_common::error::KernelError;
use azos_mm::frame::{F_ALLOCATED, F_CACHED, F_FREE, F_RESERVED};
use azos_mm::vmm::{DeviceWindowRefusal as R, MemoryView, SpanKind, SpanTable, WindowKind};
use azos_mm::zone::Zone;

const P: usize = 0x1000;
const MEM: usize = 0x8000_0000;
const MEM_END: usize = MEM + 4 * P;
const IMAGE: usize = 0x9000_0000;
const BLOCK: usize = 0x20_0000;
const MAX: usize = 8 * P;

/// Four frames at `MEM`, each `states[i]`; the image is one page at `IMAGE`.
fn view(states: [u32; 4]) -> MemoryView<impl Fn(WindowKind, usize, usize) -> Option<R>, impl Fn(usize) -> Option<u32>> {
    let mut spans = SpanTable::<4>::new();
    assert!(spans.note(SpanKind::Kernel, IMAGE, IMAGE + P));
    MemoryView {
        page: P,
        max: MAX,
        spans: move |kind: WindowKind, lo: usize, hi: usize| spans.refusal(kind, lo, hi),
        managed: (MEM, MEM_END),
        state: move |pa| (MEM..MEM_END).contains(&pa).then(|| states[(pa - MEM) / P]),
    }
}

const FREE: [u32; 4] = [F_FREE; 4];

#[test]
fn empty_window_refused() {
    assert_eq!(view(FREE).refusal(WindowKind::Registers, 0x1000_0000, 0, P), Err(R::Empty));
}

#[test]
fn wrapping_window_refused() {
    let v = view(FREE);
    assert_eq!(v.refusal(WindowKind::Registers, usize::MAX - 10, 20, P), Err(R::Wraps), "address plus length wraps");
    assert_eq!(v.refusal(WindowKind::Registers, usize::MAX - 10, 5, P), Err(R::Wraps), "its last page wraps");
    assert_eq!(v.refusal(WindowKind::Registers, usize::MAX - BLOCK, P, BLOCK), Err(R::Wraps), "its last block wraps");
    let top = usize::MAX - P + 1 - P;
    assert_eq!(v.refusal(WindowKind::Registers, top, P, P), Ok((top, top + P)), "the last whole page below the top");
}

#[test]
fn window_touching_memory_refused() {
    let v = view(FREE);
    let regs = |base, size| v.refusal(WindowKind::Registers, base, size, P);
    assert_eq!(regs(MEM - P, P), Ok((MEM - P, MEM)), "ends where memory starts");
    assert_eq!(regs(MEM - P, P + 1), Err(R::Memory), "one byte into the first frame");
    assert_eq!(regs(MEM - 1, 1), Ok((MEM - P, MEM)), "an unaligned byte below memory");
    assert_eq!(regs(MEM - 1, 2), Err(R::Memory), "an unaligned window across the edge");
    assert_eq!(regs(MEM_END, P), Ok((MEM_END, MEM_END + P)), "starts where memory ends");
    assert_eq!(regs(MEM_END - 1, 1), Err(R::Memory), "the last byte of the last frame");
    assert_eq!(regs(MEM - P, 6 * P), Err(R::Memory), "covers all of it");
}

#[test]
fn window_on_image_refused() {
    let v = view(FREE);
    let regs = |base, size| v.refusal(WindowKind::Registers, base, size, P);
    assert_eq!(regs(IMAGE - P, P), Ok((IMAGE - P, IMAGE)));
    assert_eq!(regs(IMAGE - P, P + 1), Err(R::KernelImage));
    assert_eq!(regs(IMAGE + P - 1, 1), Err(R::KernelImage));
    assert_eq!(regs(IMAGE + P, P), Ok((IMAGE + P, IMAGE + 2 * P)));
    assert_eq!(v.refusal(WindowKind::Pixels, IMAGE, P, P), Ok((IMAGE, IMAGE + P)), "a display buffer in the image's own `.bss`");
}

#[test]
fn window_past_cap_refused() {
    let v = view(FREE);
    let at = 0x1000_0000;
    for kind in [WindowKind::Registers, WindowKind::Pixels] {
        assert_eq!(v.refusal(kind, at, MAX, P), Ok((at, at + MAX)), "the largest");
        assert_eq!(v.refusal(kind, at, MAX + 1, P), Err(R::TooLarge));
        assert_eq!(v.refusal(kind, at + 1, MAX, P), Err(R::TooLarge), "its whole pages count");
    }
    assert_eq!(v.refusal(WindowKind::Task(None), at, 2 * MAX, P), Ok((at, at + 2 * MAX)), "the bus only offers it: the map has its own bound");
}

#[test]
fn task_window_shows_no_memory() {
    let (ram, fixed) = (0x4000_0000, 0x5000_0000);
    let mut t = SpanTable::<3>::new();
    assert!(t.note(SpanKind::Kernel, IMAGE, IMAGE + P) && t.note(SpanKind::Memory, ram, ram + P) && t.note(SpanKind::Fixed, fixed, fixed + P));
    let seen = |t: &SpanTable<3>, kind| [IMAGE, ram, fixed, fixed + P].map(|at| t.refusal(kind, at, at + P));
    assert_eq!(seen(&t, WindowKind::Task(None)), [Some(R::KernelImage), Some(R::Memory), Some(R::Fixed), None]);
    assert_eq!(seen(&t, WindowKind::Task(Some(SpanKind::Memory))), [Some(R::KernelImage), None, Some(R::Fixed), None], "firmware memory the kernel offers");
    assert_eq!(seen(&t, WindowKind::Task(Some(SpanKind::Fixed))), [Some(R::KernelImage), Some(R::Memory), None, None], "a page of configuration space");
    assert_eq!(seen(&t, WindowKind::Registers), [Some(R::KernelImage), None, None, None], "a firmware table and the firmware's TPM are the kernel's to map");
    assert!(!t.note(SpanKind::Memory, 0x6000_0000, 0x7000_0000), "the table is full");
    assert_eq!(seen(&t, WindowKind::Task(None)), [Some(R::KernelImage), Some(R::Unchecked), Some(R::Unchecked), Some(R::Unchecked)]);
    assert_eq!(seen(&t, WindowKind::Registers), [Some(R::KernelImage), None, None, None]);
}

/// A range of the kernel's that has no entry is still off every register window, and the boot can name it. **Mutants**
/// `device-window-lost-forgotten`, `device-window-lost-any-kind`, `device-window-lost-last-only`.
#[test]
fn lost_kernel_range_stays_shut() {
    let (first, second) = (0xa000_0000, 0xa000_4000);
    let mut t = SpanTable::<1>::new();
    assert!(t.note(SpanKind::Kernel, IMAGE, IMAGE + P));
    assert!(!t.note(SpanKind::Memory, 0x4000_0000, 0x5000_0000));
    assert_eq!(t.lost(), None, "memory that is not the kernel's keeps none of its windows out");
    assert!(!t.note(SpanKind::Kernel, first, first + P));
    let regs = |t: &SpanTable<1>, at| t.refusal(WindowKind::Registers, at, at + P);
    assert_eq!(t.lost(), Some((first, first + P)));
    assert_eq!([first - P, first, first + P].map(|at| regs(&t, at)), [None, Some(R::KernelImage), None]);
    assert!(!t.note(SpanKind::Kernel, second, second + P));
    assert_eq!(t.lost(), Some((first, second + P)), "one range spans what was lost");
    assert_eq!([first, second, second + P].map(|at| regs(&t, at)), [Some(R::KernelImage), Some(R::KernelImage), None]);
    assert_eq!(t.refusal(WindowKind::Task(None), 0x1000, 0x2000), Some(R::Unchecked));
}

/// **Mutant** `device-window-lost-unsaid`.
#[test]
fn boot_names_lost_kernel_range() {
    let boot = include_str!("../../../../kernel/src/boot/hwbus.rs");
    let body = boot.split("fn protect_memory_windows(").nth(1).and_then(|b| b.split("\n}\n").next()).expect("the function");
    assert!(body.contains("if let Some((lo, hi)) = azos_mm::vmm::lost_kernel_span() {\n        azos_records::kerr!("));
}

/// Ranges of one kind that touch or overlap share an entry, one that joins two others too; a range of another kind inside them, and an
/// empty one, take none of it.
#[test]
fn touching_ranges_share_entry() {
    let mut t = SpanTable::<8>::new();
    assert!(t.note(SpanKind::Kernel, 0x8000_1000, 0x8000_2000));
    for i in 0..=8 {
        assert!(t.note(SpanKind::Memory, 0x8000_0000 + i * 0x2000, 0x8000_2000 + i * 0x2000), "{i}: touches the one before");
    }
    let ram = |t: &SpanTable<8>, lo| t.refusal(WindowKind::Task(None), lo, lo + P);
    assert!(t.note(SpanKind::Memory, 0xb000_0000, 0xb000_1000) && t.note(SpanKind::Memory, 0xb000_2000, 0xb000_3000));
    assert!(t.note(SpanKind::Memory, 0xb000_1000, 0xb000_2000), "joins both");
    assert!(t.note(SpanKind::Memory, 0xc000_0000, 0xc000_0000));
    let seen = [0x7fff_f000, 0x8000_0000, 0x8001_1000, 0x8001_2000, 0xb000_2000, 0xc000_0000].map(|lo| ram(&t, lo));
    assert_eq!(seen, [None, Some(R::Memory), Some(R::Memory), None, Some(R::Memory), None]);
    for i in 0..5 {
        assert!(t.note(SpanKind::Memory, 0xd000_0000 + i * 0x2000, 0xd000_1000 + i * 0x2000), "{i}: three entries are taken");
    }
    assert!(!t.note(SpanKind::Memory, 0xf000_0000, 0xf000_1000));
}

/// Only a kernel with a root of its own replays windows in megapages. Elsewhere the 2 MiB block of a window may hold free memory: the
/// ACPI tables of a PC end where its RAM does.
#[test]
fn only_replayed_windows_in_blocks() {
    use azos_mm::vmm::replayed_unit;
    assert_eq!(replayed_unit(true, BLOCK), BLOCK);
    assert_eq!(replayed_unit(true, 16 * BLOCK), PAGE_SIZE, "a larger granule replays page by page");
    assert_eq!(replayed_unit(false, BLOCK), PAGE_SIZE);
    let _g = serial();
    let kpt = kernel_root();
    let pa = azos_mm::pmm::alloc_page().expect("arena").as_usize();
    azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(pa));
    azos_mm::pmm::reserve_range(pa, PAGE_SIZE);
    assert_eq!(azos_mm::vmm::map_mmio_region(pa, PAGE_SIZE), Ok(()), "a firmware table beside free memory");
    assert_eq!(azos_mm::vmm::translate(kpt, pa), Some(pa));
}

#[test]
fn registers_need_reserved_frames() {
    let one = |s| view([F_RESERVED, s, F_RESERVED, F_RESERVED]);
    let regs = |s| one(s).refusal(WindowKind::Registers, MEM, 4 * P, P);
    assert_eq!(regs(F_RESERVED), Ok((MEM, MEM_END)), "a hole the allocator keeps out");
    for s in [F_FREE, F_ALLOCATED, F_FREE | F_CACHED, F_CACHED, F_ALLOCATED | F_RESERVED, 0] {
        assert_eq!(regs(s), Err(R::Memory), "state {s:#x}");
    }
}

#[test]
fn pixels_need_their_own_buffer() {
    let pixels = |s| view([s; 4]).refusal(WindowKind::Pixels, MEM, 4 * P, P);
    assert_eq!(pixels(F_ALLOCATED), Ok((MEM, MEM_END)), "a buffer the kernel gave the display");
    assert_eq!(pixels(F_RESERVED), Ok((MEM, MEM_END)), "a carve-out of the firmware");
    for s in [F_FREE, F_CACHED, 0] {
        assert_eq!(pixels(s), Err(R::Memory), "state {s:#x}");
    }
}

#[test]
fn block_window_checks_whole_blocks() {
    let v = view(FREE);
    let below = MEM - BLOCK;
    assert_eq!(v.refusal(WindowKind::Registers, MEM_END, P, P), Ok((MEM_END, MEM_END + P)), "page by page it clears memory");
    assert_eq!(v.refusal(WindowKind::Registers, MEM_END, P, BLOCK), Err(R::Memory), "its block holds memory");
    assert_eq!(v.refusal(WindowKind::Registers, below, P, BLOCK), Ok((below, below + P)), "the block below holds none");
}

fn kernel_root() -> usize {
    azos_mm::vmm::init(azos_mm::shim_arena_base(), PAGE_SIZE, 0..0).unwrap();
    azos_mm::vmm::kernel_pagetable()
}

#[test]
fn bar_over_program_frame_unmapped() {
    let _g = serial();
    let kpt = kernel_root();
    let pa = azos_mm::pmm::alloc_page().expect("arena").as_usize();
    let before = azos_mm::vmm::translate(kpt, pa);
    assert_eq!(azos_mm::vmm::map_mmio_region(pa, PAGE_SIZE), Err(KernelError::PermissionDenied), "the window lay over memory");
    assert_eq!(azos_mm::vmm::map_mmio_region(pa + 0x10, 0x20), Err(KernelError::PermissionDenied), "an unaligned window inside it");
    assert_eq!(azos_mm::vmm::translate(kpt, pa), before, "the frame's leaf changed");
    azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(pa));
    assert_eq!(azos_mm::vmm::map_mmio_region(pa, PAGE_SIZE), Err(KernelError::PermissionDenied), "a free frame");
}

#[test]
fn wrapping_window_maps_nothing() {
    let _g = serial();
    kernel_root();
    assert_eq!(azos_mm::vmm::map_mmio_region(usize::MAX - 0x800, 0x1000), Err(KernelError::InvalidArg));
    assert_eq!(azos_mm::vmm::map_mmio_region(0x1000_0000, 0), Err(KernelError::InvalidArg));
    assert_eq!(azos_mm::vmm::map_framebuffer(WindowKind::Pixels, usize::MAX - 0x800, 0x1000, MemType::WC), Err(KernelError::InvalidArg));
}

/// A framebuffer goes in the RAM map. Past its end the leaf lands on another address: on Sv39 a low one.
#[test]
fn far_framebuffer_maps_nothing() {
    const REACH: usize = <azos_arch::ArchImpl as azos_arch::ArchPlatform>::RAM_MAP_REACH;
    let _g = serial();
    let kpt = kernel_root();
    let low = 0x34_0000_0000;
    for at in [REACH - PAGE_SIZE, REACH, 2 * REACH + low] {
        let fb = azos_mm::vmm::map_framebuffer(WindowKind::Registers, at, 2 * PAGE_SIZE, MemType::WC);
        assert_eq!(fb, Err(KernelError::InvalidArg), "{at:#x}");
    }
    assert_eq!(azos_mm::vmm::translate(kpt, low), None, "a low address got the leaf");
    assert!(azos_mm::vmm::map_framebuffer(WindowKind::Registers, REACH - PAGE_SIZE, PAGE_SIZE, MemType::WC).is_ok(), "the last page");
}

#[test]
fn kconfig_cap_maps_nothing() {
    let _g = serial();
    let kpt = kernel_root();
    let (at, cap) = (0x32_0000_0000, azos_limits::MM_DEVICE_WINDOW_MAX_MIB << 20);
    assert_eq!(azos_mm::vmm::map_mmio_region(at, cap + 1), Err(KernelError::InvalidArg));
    assert_eq!(azos_mm::vmm::map_framebuffer(WindowKind::Registers, at, cap + 1, MemType::WC), Err(KernelError::InvalidArg));
    assert_eq!(azos_mm::vmm::translate(kpt, at), None);
}

/// The frame descriptors are reserved like a hole, and the kernel reads and writes them all the time.
#[test]
fn window_on_descriptors_unmapped() {
    let _g = serial();
    kernel_root();
    let (start, end) = azos_mm::pmm::descriptor_span();
    assert_eq!((start, end % PAGE_SIZE), (azos_mm::shim_arena_base(), 0));
    assert_eq!(azos_mm::pmm::frame_state(end - PAGE_SIZE), Some(F_RESERVED), "by its state alone it would pass");
    azos_mm::vmm::note_kernel_span(start, end);
    assert_eq!(azos_mm::vmm::map_mmio_region(start, PAGE_SIZE), Err(KernelError::PermissionDenied));
    assert_eq!(azos_mm::vmm::map_mmio_region(end - PAGE_SIZE, PAGE_SIZE), Err(KernelError::PermissionDenied));
}

#[test]
fn live_check_knows_recorded_memory() {
    let bank = 0x33_0000_0000;
    assert!(azos_mm::vmm::note_span(SpanKind::Memory, bank, bank + PAGE_SIZE));
    let ask = |kind| azos_mm::vmm::check_device_window(kind, bank, PAGE_SIZE, PAGE_SIZE);
    assert_eq!(ask(WindowKind::Task(None)), Err(R::Memory));
    assert_eq!(ask(WindowKind::Registers), Ok((bank, bank + PAGE_SIZE)));
}

/// Run `f` with no frame left, not even one of the page-table zone.
fn with_no_memory<T>(f: impl FnOnce() -> T) -> T {
    let mut held = Vec::new();
    while let Ok(p) = azos_mm::pmm::alloc_page_zone(Zone::PageTable) {
        held.push(p);
    }
    while let Ok(p) = azos_mm::pmm::alloc_page() {
        held.push(p);
    }
    let r = f();
    held.into_iter().for_each(azos_mm::pmm::free_page);
    r
}

/// **A window is mapped whole or not at all.** Its first page has a leaf table, its second needs a new one and there is no memory.
#[test]
fn window_without_tables_maps_nothing() {
    let _g = serial();
    let kpt = kernel_root();
    let at = 0x30_0000_0000 + BLOCK - PAGE_SIZE;
    let map = || azos_mm::vmm::map_mmio_region(at, 2 * PAGE_SIZE);
    assert_eq!(azos_mm::vmm::map_mmio_region(at - PAGE_SIZE, PAGE_SIZE), Ok(()), "the first block has its table");
    assert!(with_no_memory(map).is_err());
    assert_eq!(azos_mm::vmm::translate(kpt, at), None, "the first page stayed mapped");
    assert!(!azos_mm::vmm::device_window_in(at + PAGE_SIZE, at + 2 * PAGE_SIZE), "the window left its record");
    assert_eq!(map(), Ok(()));
    assert_eq!([at, at + PAGE_SIZE].map(|va| azos_mm::vmm::translate(kpt, va)), [Some(at), Some(at + PAGE_SIZE)]);
}

/// As `window_without_tables_maps_nothing`, for the framebuffer.
#[test]
fn fb_without_tables_maps_nothing() {
    let _g = serial();
    let kpt = kernel_root();
    let at = 0x31_0000_0000 + BLOCK - PAGE_SIZE;
    let map = |pa, len| azos_mm::vmm::map_framebuffer(WindowKind::Registers, pa, len, MemType::WC).map(|(va, _)| va);
    assert_eq!(map(at - PAGE_SIZE, PAGE_SIZE), Ok(at - PAGE_SIZE), "the first block has its table");
    assert!(with_no_memory(|| map(at, 2 * PAGE_SIZE)).is_err());
    assert_eq!(azos_mm::vmm::translate(kpt, at), None, "the first page stayed mapped");
    assert_eq!(map(at, 2 * PAGE_SIZE), Ok(at));
}

#[test]
fn fb_over_free_memory_unmapped() {
    let _g = serial();
    kernel_root();
    let pa = azos_mm::pmm::alloc_page().expect("arena").as_usize();
    azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(pa));
    assert_eq!(azos_mm::vmm::map_framebuffer(WindowKind::Pixels, pa, PAGE_SIZE, MemType::WC), Err(KernelError::PermissionDenied));
}

/// The kernel gives a display a buffer it allocated; an address the firmware gave may name a frame that is by then the heap's.
#[test]
fn firmware_fb_over_heap_unmapped() {
    let _g = serial();
    kernel_root();
    let pa = azos_mm::pmm::alloc_page().expect("arena").as_usize();
    let map = |kind| azos_mm::vmm::map_framebuffer(kind, pa, PAGE_SIZE, MemType::WC).map(|(va, _)| va);
    assert_eq!(map(WindowKind::Registers), Err(KernelError::PermissionDenied), "the console would draw over the heap");
    assert_eq!(map(WindowKind::Pixels), Ok(pa));
    azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(pa));
}

fn task_space() {
    let old = azos_sched::current_user_pt();
    if old != 0 {
        azos_sched::shim_forget_space(old);
    }
    let pt = azos_mm::pmm::alloc_page().expect("arena").as_usize();
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(1);
    azos_sched::shim_set_page_limit(0);
    azos_sched::shim_set_mem_locked(false);
    azos_sched::shim_set_sched_class(3);
    azos_sched::shim_set_brk(0x10_0000);
}

#[test]
fn task_gets_no_memory_window() {
    let _g = serial();
    task_space();
    let pt = azos_sched::current_user_pt();
    let pa = azos_mm::pmm::alloc_page().expect("arena").as_usize();
    let lend = |mem| crate::phys_map::map_user(&crate::phys_map::Grant { pa, pages: 1, write: true, mem });
    assert_eq!(lend(MemType::Device), None, "an uncached window over a program's frame");
    let ring = lend(MemType::WB).expect("a cached page its owner lends");
    assert_eq!(azos_mm::vmm::translate(pt, ring), Some(pa));
    azos_sched::shim_end_space(pt);
    azos_sched::set_current_user_pt(0);
    azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(pa));
}
