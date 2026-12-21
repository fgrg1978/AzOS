// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `DOMAIN_MMIO_MAP` (509): the one way ring 3 maps device registers.
//
// Real on this path: the handler (`crates/core/syscall/src/mmio.rs`), the argument
// check (`crates/core/ipc/src/mmio_cap.rs`), the capability table, the hardware
// bus (`crates/drivers/hwbus`, `crates/drivers/bus/src/hwbus.rs`) and the Sv39
// walker. The mapper is the real `phys_map::map_user`, whose PTEs
// are read back here by a walk of the table ([`leaf`]). Not through
// `translate_user`: that one is the kernel's own access to user memory, and it
// refuses a device window (front uaccess-mmio-buffer, `uaccess_mmio.rs`).
//
// What a refusal must leave behind is nothing: every refused call below is
// followed by a check that the task's MMIO window is still empty.

use super::harness::serial;
use azos_abi::cap::{CapPerms, ty};
use azos_abi::error::Status;
use azos_drv_bus::hwbus::{self, Access as _};
use std::sync::OnceLock;

/// The cap-store pool slot this file binds its caller to (unused elsewhere).
const SLOT: usize = 30;
const TID: u32 = 0x5100_0001;

const READ: u64 = CapPerms::READ.bits() as u64;
const RW: u64 = CapPerms::RW.bits() as u64;

struct Quiet;
impl hwbus::Sink for Quiet {
    fn event(&mut self, _: &hwbus::Event<'_>) {}
}

struct Accepting;
impl hwbus::Drivers for Accepting {
    fn probe(&mut self, _: &str, _: hwbus::Handle, _: &hwbus::Device) -> Result<(), hwbus::ProbeError> {
        Ok(())
    }
    fn remove(&mut self, _: &str, _: hwbus::Handle, _: &hwbus::Device) -> Result<(), hwbus::ProbeError> {
        Err(hwbus::ProbeError::Busy)
    }
}

/// The handles of the machine: a goldfish RTC, a page of the platform bus, a
/// 0x200 slot in the last quarter of a page (all three nothing drives), and a
/// UART the kernel drives.
struct Machine {
    rtc: u32,
    bus: u32,
    slot: u32,
    uart: u32,
}

fn machine() -> &'static Machine {
    static M: OnceLock<Machine> = OnceLock::new();
    M.get_or_init(|| {
        hwbus::with(|b| {
            let mut q = Quiet;
            b.set_user_pages(azos_arch::PAGE_SIZE as u64, false);
            let rtc = b.add(hwbus::Device::dt("rtc@101000", b"google,goldfish-rtc\0", 0x0010_1000, 0x1000, 11), &mut q).unwrap();
            let bus = b.add(hwbus::Device::dt("page@4000000", b"vendor,page\0", 0x0400_0000, 0x1000, 0), &mut q).unwrap();
            let slot = b.add(hwbus::Device::dt("slot@a003c00", b"vendor,slot\0", 0x0a00_3c00, 0x200, 0), &mut q).unwrap();
            let uart = b.add(hwbus::Device::dt("uart@10000000", b"ns16550a\0", 0x1000_0000, 0x100, 10), &mut q).unwrap();
            let rules = hwbus::Rules::new(&[hwbus::NativeEntry { pattern: hwbus::Pattern::Dt("ns16550a"), driver: "uart", boot: true }], &[], hwbus::Policy::Auto);
            b.bind_all(&rules, &mut Accepting, &mut q);
            Machine { rtc: rtc.0, bus: bus.0, slot: slot.0, uart: uart.0 }
        })
    })
}

/// Ring 3, an empty capability table and a real user page table.
fn ring3() -> usize {
    machine();
    ipc_task_pool::shim_bind(TID, SLOT);
    azos_caps::cap_store::reset(TID);
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(TID);
    pt
}

fn hold(handle: u32, perms: CapPerms) {
    assert!(
        azos_caps::cap_store::with_table(TID, |t| t.grant_raw(ty::MMIO, perms, handle))
            .flatten()
            .is_some(),
        "could not grant mmio {handle:#x}"
    );
}

/// No mapping was recorded in the space of `pt`.
fn window_is_empty(pt: usize) -> bool {
    azos_mm::pager::shim_mappings(azos_sched::shim_space(pt)) == 0
}

/// The frame and permissions of the leaf mapping `va` in `pt`, read from the
/// table words (on the host a physical address is a pointer).
fn leaf(pt: usize, va: usize) -> Option<(usize, azos_arch_api::PagePerms)> {
    use azos_arch_api::Mmu as _;
    use azos_arch::ARCH;
    let mut t = pt;
    for level in (0..3).rev() {
        let w = unsafe { core::ptr::read_volatile((t + ARCH.vpn(va, level) * 8) as *const u64) };
        if !ARCH.pte_is_valid(w) {
            return None;
        }
        if ARCH.pte_is_leaf(w, level) {
            let span = 1usize << (12 + 9 * level);
            return Some((ARCH.pte_phys(w) + (va & (span - 1)), ARCH.pte_perms(w)));
        }
        t = ARCH.pte_phys(w);
    }
    None
}

fn map(handle: u64, access: u64) -> i64 {
    crate::mmio::sys_mmio_map(handle, access)
}

fn einval() -> i64 { Status::Invalid.to_syscall_ret() }

/// Admitted: a READ capability on the RTC maps exactly the RTC's frame,
/// readable and NOT writable.
#[test]
fn a_read_capability_maps_the_window_read_only() {
    let _g = serial();
    let pt = ring3();
    let m = machine();
    hold(m.rtc, CapPerms::READ);
    let va = map(m.rtc as u64, READ);
    assert!(va > 0, "did not map");
    let va = va as usize;
    let (floor, ceiling) = azos_sched::user_mmap_area();
    assert!(va >= floor && va + 0x1000 <= ceiling, "placed outside the mmap area");
    let (pa, perms) = leaf(pt, va).expect("window not mapped");
    assert_eq!(pa, 0x0010_1000, "wrong frame");
    assert!(perms.user && !perms.write, "RTC mapped writable");
    assert!(leaf(pt, va + 0x1000).is_none(), "mapped past the window");
    assert!(azos_mm::pager::has_phys(azos_sched::shim_space(pt), va, va + 0x1000), "no record of the window");
}

/// Admitted: RW with an RW capability is writable.
#[test]
fn a_read_write_capability_maps_the_window_writable() {
    let _g = serial();
    let pt = ring3();
    let m = machine();
    hold(m.bus, CapPerms::RW);
    let va = map(m.bus as u64, RW) as usize;
    let (pa, perms) = leaf(pt, va).expect("window not mapped");
    assert_eq!(pa, 0x0400_0000);
    assert!(perms.user && perms.write, "RW mapping is not writable");
    // A kernel copy into the window is refused (front uaccess-mmio-buffer).
    assert!(azos_mm::vmm::translate_user(pt, va, false).is_none(), "the user walk accepted a device window");
}

/// A window that does not start a page (aarch64 `virt` packs eight virtio-mmio
/// slots in one) maps its page, and the address returned names its registers.
#[test]
fn subpage_windows_name_their_registers() {
    let _g = serial();
    let pt = ring3();
    let m = machine();
    hold(m.slot, CapPerms::RW);
    let va = map(m.slot as u64, RW);
    assert!(va > 0, "did not map");
    let va = va as usize;
    let page = va & !(azos_arch::PAGE_SIZE - 1);
    assert_eq!(va - page, 0xc00, "the address does not name the window");
    let (pa, perms) = leaf(pt, va).expect("window not mapped");
    assert_eq!(pa, 0x0a00_3c00, "wrong frame");
    assert!(perms.user && perms.write, "RW slot is not writable");
    assert!(leaf(pt, page + azos_arch::PAGE_SIZE).is_none(), "mapped past the page");
    assert!(azos_mm::pager::has_phys(azos_sched::shim_space(pt), page, page + azos_arch::PAGE_SIZE), "no record of the page");
}

/// A device window is device memory: its leaf is `Device`, never write-back
/// (a cached register read returns a stale value, and the CPU may merge or
/// reorder writes). Canary `phys-memtype-canary` maps it write-back.
#[test]
fn a_device_window_is_mapped_as_device_memory() {
    let _g = serial();
    let pt = ring3();
    let m = machine();
    hold(m.bus, CapPerms::RW);
    // Svpbmt is the one ISA encoding the host cannot assume; on aarch64 and
    // x86_64 the type is always in the leaf.
    azos_arch::mmu::svpbmt_select(true, true);
    let va = map(m.bus as u64, RW) as usize;
    let perms = leaf(pt, va).map(|(_, p)| p);
    azos_arch::mmu::svpbmt_select(false, false);
    let perms = perms.expect("window not mapped");
    assert_eq!(perms.mem, azos_arch_api::MemType::Device, "the window's leaf is cached");
    assert!(!perms.exec, "a device window is executable");
}

/// Refusal: no capability. `-1` (the dispatch-level `E_PERM`), nothing mapped.
#[test]
fn no_capability_is_refused_and_maps_nothing() {
    let _g = serial();
    let pt = ring3();
    let m = machine();
    assert_eq!(map(m.rtc as u64, READ), -1);
    assert_eq!(map(m.bus as u64, RW), -1);
    assert!(window_is_empty(pt));
}

/// Refusal: a capability for ANOTHER device, or a READ capability asked for
/// RW (WRITE is the capability's to allow), does not admit.
#[test]
fn a_capability_admits_only_its_own_device_and_access() {
    let _g = serial();
    let pt = ring3();
    let m = machine();
    hold(m.bus, CapPerms::READ);
    assert_eq!(map(m.rtc as u64, READ), -1, "a Cap for the page mapped the RTC");
    assert_eq!(map(m.bus as u64, RW), -1, "a READ Cap mapped RW");
    assert!(window_is_empty(pt));
}

/// Refusal before the capability check: an access word other than READ or
/// READ|WRITE is `Invalid` even while holding RW on the device.
#[test]
fn an_access_word_other_than_read_or_read_write_is_einval() {
    let _g = serial();
    let pt = ring3();
    let m = machine();
    hold(m.bus, CapPerms::RW);
    for access in [0u64, CapPerms::WRITE.bits() as u64, 4, RW | 4, u64::MAX, 1 << 32 | READ] {
        assert_eq!(map(m.bus as u64, access), einval(), "access {access:#x}");
    }
    assert!(window_is_empty(pt));
}

/// Refusal: a handle that names no device, and one wider than `u32` that would
/// NARROW to a held handle, are `Invalid`: the holder of the RTC must not reach
/// it through a wide register.
#[test]
fn a_handle_that_names_no_device_or_is_wider_than_u32_is_einval() {
    let _g = serial();
    let pt = ring3();
    let m = machine();
    hold(m.rtc, CapPerms::READ);
    for handle in [hwbus::MAX_DEVICES as u64, 0x7fff, u32::MAX as u64, (m.rtc as u64) | (1 << 32), 1 << 32, u64::MAX] {
        assert_eq!(map(handle, READ), einval(), "handle {handle:#x}");
    }
    assert!(window_is_empty(pt));
}

/// Refusal: a device a kernel driver owns is not ring 3's, whatever the table
/// holds (`grant_raw` bypasses the minter's rule): `Invalid`.
#[test]
fn a_device_the_kernel_drives_is_einval_whatever_is_held() {
    let _g = serial();
    let pt = ring3();
    let m = machine();
    hold(m.uart, CapPerms::RW);
    assert_eq!(map(m.uart as u64, READ), einval());
    assert_eq!(map(m.uart as u64, RW), einval());
    assert!(window_is_empty(pt));
}

/// Refusal: a device still `Detected` (its stage has not run: a kernel driver
/// may take it) or whose probe failed (it may be half set up) is not ring 3's.
#[test]
fn a_device_not_yet_decided_or_whose_probe_failed_is_einval() {
    let _g = serial();
    let pt = ring3();
    let (waiting, failed) = hwbus::with(|b| {
        let mut q = Quiet;
        let waiting = b.add(hwbus::Device::dt("wait@6000000", b"vendor,wait\0", 0x0600_0000, 0x1000, 0), &mut q).unwrap();
        let failed = b.add(hwbus::Device::dt("fail@6001000", b"vendor,fail\0", 0x0600_1000, 0x1000, 0), &mut q).unwrap();
        struct Refusing;
        impl hwbus::Drivers for Refusing {
            fn probe(&mut self, _: &str, _: hwbus::Handle, _: &hwbus::Device) -> Result<(), hwbus::ProbeError> {
                Err(hwbus::ProbeError::Failed)
            }
            fn remove(&mut self, _: &str, _: hwbus::Handle, _: &hwbus::Device) -> Result<(), hwbus::ProbeError> {
                Ok(())
            }
        }
        let rules = hwbus::Rules::new(&[hwbus::NativeEntry { pattern: hwbus::Pattern::Dt("vendor,fail"), driver: "faildrv", boot: false }], &[], hwbus::Policy::Auto);
        b.bind(failed, &rules, &mut Refusing, &mut q);
        (waiting.0, failed.0)
    });
    hold(waiting, CapPerms::RW);
    hold(failed, CapPerms::RW);
    assert_eq!(map(waiting as u64, READ), einval());
    assert_eq!(map(failed as u64, RW), einval());
    assert!(window_is_empty(pt));
}

/// A mapping books the device: a kernel driver the rules later choose for it
/// is not asked, because the task's mapping cannot be taken back.
#[test]
fn a_mapped_device_is_never_bound_to_a_kernel_driver_afterwards() {
    let _g = serial();
    let _pt = ring3();
    let h = hwbus::with(|b| {
        let mut q = Quiet;
        let h = b.add(hwbus::Device::dt("book@7000000", b"vendor,book\0", 0x0700_0000, 0x1000, 0), &mut q).unwrap();
        let none = hwbus::Rules::new(&[], &[], hwbus::Policy::Auto);
        b.bind(h, &none, &mut Accepting, &mut q);
        h
    });
    hold(h.0, CapPerms::RW);
    assert!(map(h.0 as u64, RW) > 0, "an undriven device maps");
    let rules = hwbus::Rules::new(&[hwbus::NativeEntry { pattern: hwbus::Pattern::Dt("vendor,book"), driver: "bookdrv", boot: false }], &[], hwbus::Policy::Auto);
    let state = hwbus::with(|b| {
        b.bind(h, &rules, &mut Accepting, &mut Quiet);
        b.get(h).unwrap().state
    });
    assert_eq!(state, hwbus::State::ProbeFailed);
}

/// A kernel caller has no user page table: admitted by `cap_check`, refused
/// by the mapper, `-1`.
#[test]
fn a_kernel_caller_gets_minus_one() {
    let _g = serial();
    let m = machine();
    assert_eq!(map(m.rtc as u64, READ), -1);
}

// ── `DEVICE_DMA_MAP` / `DEVICE_DMA_UNMAP`: the memory a device reaches ──────
//
// Real: the op (`mmio.rs` `device_op`), the binding table and its teardown
// (`azos_ipc::dma_bind`, `azos_dma::bind`), the memory objects. The device's
// domain is the recording one below, installed as the kernel installs its
// own (`dma_bind::set_hooks`): it logs what happened in which order, and
// whether the object still had its frames when it happened.

mod dma {
    use super::*;
    use azos_abi::invoke::{DEVICE_DMA_MAP, DEVICE_DMA_UNMAP, DMA_BIDIRECTIONAL, DMA_FROM_DEVICE, DMA_TO_DEVICE, INVOKE_REGS};
    use azos_abi::syscall_nr::{SHM_CREATE_KIND_SHIFT, SHM_KIND_CONTIG};
    use azos_dma::{Direction, DmaAddr, DmaDomain, DmaError, DomainKind};
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::Mutex;

    /// What the domain and the quiesce saw: (what, did the object still have
    /// its frames).
    static EVENTS: Mutex<Vec<(&'static str, bool)>> = Mutex::new(Vec::new());
    /// The object under test (its slot index), for the frames check.
    static OBJ: AtomicU32 = AtomicU32::new(u32::MAX);
    static QUIESCE_OK: AtomicBool = AtomicBool::new(true);
    /// What the domain adds to a physical address: a bus address is not one.
    const BUS_OFFSET: u64 = 0x10_0000_0000;

    fn alive() -> bool {
        azos_ipc::memobj::memobj_info(OBJ.load(Ordering::SeqCst)).is_some()
    }

    /// The domain model refuses the next maps (plain error) / the hook has no domain.
    static FAIL_MAP: AtomicBool = AtomicBool::new(false);
    static NO_DOMAIN: AtomicBool = AtomicBool::new(false);

    struct Rec;
    impl DmaDomain for Rec {
        fn map(&self, pa: u64, _len: usize, _dir: Direction) -> Result<DmaAddr, DmaError> {
            EVENTS.lock().unwrap().push(("map", alive()));
            if FAIL_MAP.load(Ordering::SeqCst) {
                return Err(DmaError::NoMemory);
            }
            Ok(DmaAddr(pa + BUS_OFFSET))
        }
        fn unmap(&self, _bus: DmaAddr, _len: usize) -> Result<(), DmaError> {
            EVENTS.lock().unwrap().push(("unmap", alive()));
            Ok(())
        }
        fn settle(&self) -> Result<(), DmaError> {
            Ok(())
        }
        fn coherent(&self) -> bool {
            true
        }
        fn kind(&self) -> DomainKind {
            DomainKind::Soft
        }
        fn enable(&self) -> Result<(), DmaError> {
            Ok(())
        }
        fn allow_msi(&self, _: u64) -> Result<(), DmaError> {
            Ok(())
        }
    }
    static REC: Rec = Rec;

    /// The process the hook was last asked for.
    static ASKED_FOR: AtomicU32 = AtomicU32::new(0);

    fn domain(_dev: u32, _live: bool, owner: u32) -> Option<&'static dyn DmaDomain> {
        ASKED_FOR.store(owner, Ordering::SeqCst);
        if NO_DOMAIN.load(Ordering::SeqCst) {
            return None;
        }
        Some(&REC)
    }
    fn quiesce(_dev: u32) -> bool {
        EVENTS.lock().unwrap().push(("quiesce", alive()));
        QUIESCE_OK.load(Ordering::SeqCst)
    }

    /// What the binding's ends reported.
    static ENDS: Mutex<Vec<azos_ipc::dma_bind::Ended>> = Mutex::new(Vec::new());
    fn report(e: azos_ipc::dma_bind::Ended) {
        ENDS.lock().unwrap().push(e);
    }

    fn hooks(unconfined: bool) {
        azos_ipc::dma_bind::set_hooks(azos_ipc::dma_bind::Hooks { domain, quiesce, unconfined, report });
    }

    /// A translating domain as the kernel hands it out (`hw::ring3_domain`):
    /// it counts what is mapped in it, and the hook below answers it only by
    /// the kernel's reuse rule (`bind::reuse_for_ring3`): to a second map of
    /// a device whose bindings live in it, else only empty.
    struct Iommu(Mutex<usize>);
    impl DmaDomain for Iommu {
        fn map(&self, pa: u64, _len: usize, _dir: Direction) -> Result<DmaAddr, DmaError> {
            // A map the unit did not confirm leaves its entry in the table.
            *self.0.lock().unwrap() += 1;
            EVENTS.lock().unwrap().push(("map", alive()));
            if MAYBE_MAPPED.load(Ordering::SeqCst) {
                return Err(DmaError::MaybeMapped);
            }
            Ok(DmaAddr(pa))
        }
        fn unmap(&self, _bus: DmaAddr, _len: usize) -> Result<(), DmaError> {
            *self.0.lock().unwrap() -= 1;
            EVENTS.lock().unwrap().push(("unmap", alive()));
            Ok(())
        }
        fn settle(&self) -> Result<(), DmaError> {
            Ok(())
        }
        fn coherent(&self) -> bool {
            true
        }
        fn kind(&self) -> DomainKind {
            DomainKind::Iommu("model")
        }
        fn enable(&self) -> Result<(), DmaError> {
            Ok(())
        }
        fn allow_msi(&self, _: u64) -> Result<(), DmaError> {
            Ok(())
        }
    }
    static IOMMU: Iommu = Iommu(Mutex::new(0));
    /// The IOMMU model answers a map `MaybeMapped`.
    static MAYBE_MAPPED: AtomicBool = AtomicBool::new(false);
    static HANDED: AtomicBool = AtomicBool::new(false);

    fn iommu_domain(_dev: u32, live: bool, _owner: u32) -> Option<&'static dyn DmaDomain> {
        let empty = *IOMMU.0.lock().unwrap() == 0;
        let ring3_live = live && HANDED.load(Ordering::SeqCst);
        if !azos_dma::bind::reuse_for_ring3(true, empty, ring3_live) {
            return None;
        }
        HANDED.store(true, Ordering::SeqCst);
        Some(&IOMMU)
    }

    fn setup() -> usize {
        hooks(true);
        ENDS.lock().unwrap().clear();
        EVENTS.lock().unwrap().clear();
        QUIESCE_OK.store(true, Ordering::SeqCst);
        ring3()
    }

    /// The handle of a capability on device `dev` with `perms`.
    fn device(dev: u32, perms: CapPerms) -> u64 {
        azos_caps::cap_store::grant::<azos_caps::cap::targets::Mmio>(TID, perms, dev)
            .expect("cap table full")
            .raw()
            .as_raw() as u64
    }

    /// A `pages`-page object of `kind`, its slot index and its reference.
    fn object(pages: u64, kind: u64) -> (u64, u32, u32) {
        let h = crate::ipc_handlers::sys_shm_create_typed(pages, 1 | kind << SHM_CREATE_KIND_SHIFT);
        assert!(h > 0, "create: {h}");
        let r = azos_caps::cap_store::get(
            TID,
            azos_caps::cap::Cap::<azos_caps::cap::targets::Shm>::from_raw(azos_abi::cap::CapHandle::from_raw(h as u32)),
            CapPerms::NONE,
        )
        .unwrap();
        (h as u64, azos_common::slot_ref::SHM.idx(r), r)
    }

    fn op(dev: u64, op: u16, obj: u64, dir: u64) -> (i64, [u64; 6]) {
        let mut out = crate::dispatch::SyscallOut::new();
        let rc = crate::invoke::sys_invoke(dev, INVOKE_REGS | op as u64, obj, dir, 0, 0, &mut out);
        (rc, out.regs)
    }

    /// **Only a read-write Contig object ring 3 made reaches a device, and only
    /// a device no kernel driver owns, through a capability that carries
    /// `WRITE`; the binding keeps the frames past the task's own release, and
    /// the unmap takes the object out of the domain while it still has them,
    /// then gives them back.**
    ///
    /// **Canary.** Unpin before the domain's unmap in `bind::release`: the
    /// unmap finds the object gone.
    #[test]
    fn a_bound_object_keeps_its_frames_until_it_is_out_of_the_domain() {
        let _g = serial();
        setup();
        let m = machine();
        let dev = device(m.bus, CapPerms::RW);
        let (anon, ..) = object(1, 0);
        assert_eq!(op(dev, DEVICE_DMA_MAP, anon, DMA_BIDIRECTIONAL).0, Status::Invalid.to_syscall_ret(), "an Anon object");
        assert_eq!(crate::ipc_handlers::sys_shm_release_typed(anon), 0);
        let (obj, idx, r) = object(2, SHM_KIND_CONTIG);
        OBJ.store(idx, Ordering::SeqCst);
        let first = azos_ipc::memobj::memobj_page_phys_ref(r, 0).unwrap().unwrap() as u64;
        assert_eq!(op(dev, DEVICE_DMA_MAP, obj, 7).0, Status::Invalid.to_syscall_ret(), "an unknown direction");
        let ro = device(m.rtc, CapPerms::READ);
        assert_eq!(op(ro, DEVICE_DMA_MAP, obj, DMA_TO_DEVICE).0, Status::CapPerms.to_syscall_ret(), "a READ-only device");
        let uart = device(m.uart, CapPerms::RW);
        assert_eq!(op(uart, DEVICE_DMA_MAP, obj, DMA_TO_DEVICE).0, Status::NoDevice.to_syscall_ret(), "the kernel's device");
        assert!(EVENTS.lock().unwrap().is_empty(), "a refused map reached the domain");

        let (rc, regs) = op(dev, DEVICE_DMA_MAP, obj, DMA_BIDIRECTIONAL);
        assert_eq!(rc, 0);
        assert_eq!(regs[0], first + BUS_OFFSET, "the reply is the domain's bus address");
        assert_eq!(regs[1], 2 * azos_arch::PAGE_SIZE as u64, "and the object's length");
        assert_eq!(regs[2], 1, "and the domain's coherence");
        assert_eq!(op(dev, DEVICE_DMA_MAP, obj, DMA_BIDIRECTIONAL).0, Status::Busy.to_syscall_ret(), "bound twice");

        assert_eq!(crate::ipc_handlers::sys_shm_release_typed(obj), 0);
        assert!(alive(), "the task's release freed frames a device can reach");
        assert_eq!(op(dev, DEVICE_DMA_UNMAP, obj, 0).0, Status::CapStale.to_syscall_ret(), "the released handle");
        // The binding is the thread's: its exit ends it (the device stopped
        // first).
        azos_ipc::dma_bind::release_all(TID);
        assert_eq!(
            *EVENTS.lock().unwrap(),
            vec![("map", true), ("quiesce", true), ("unmap", true)],
            "stopped, out of the domain, then the frames"
        );
        assert!(!alive(), "the frames stayed after the unmap");
    }

    /// **The domain hook hears the process that binds, and a second process gets no DMA of a device
    /// the first one holds until that binding ends.**
    ///
    /// **Mutation.** Passing the calling thread instead of its process to the hook; booking with
    /// `claim_user_window` instead of `claim_dma_window` lets the second process bind.
    #[test]
    fn one_process_holds_dma() {
        const OTHER: u32 = 0x5100_0002;
        let _g = serial();
        setup();
        let m = machine();
        let dev = device(m.bus, CapPerms::RW);
        let (obj, idx, r) = object(2, SHM_KIND_CONTIG);
        OBJ.store(idx, Ordering::SeqCst);
        assert_eq!(op(dev, DEVICE_DMA_MAP, obj, DMA_BIDIRECTIONAL).0, 0);
        assert_eq!(ASKED_FOR.load(Ordering::SeqCst), azos_sched::group::proc_tid(TID));
        let seen = EVENTS.lock().unwrap().len();
        assert_eq!(azos_ipc::dma_bind::map(OTHER, m.bus, r, Direction::Bidirectional), Err(azos_ipc::dma_bind::DmaBindError::NoDomain));
        assert_eq!(EVENTS.lock().unwrap().len(), seen, "the refusal came before the domain");
        azos_ipc::dma_bind::release_all(TID);
        assert_eq!(azos_ipc::dma_bind::map(OTHER, m.bus, u32::MAX, Direction::Bidirectional), Err(azos_ipc::dma_bind::DmaBindError::BadObject));
        assert_eq!(ASKED_FOR.load(Ordering::SeqCst), azos_sched::group::proc_tid(OTHER), "past the booking, the hook hears the other process");
        assert_eq!(crate::ipc_handlers::sys_shm_release_typed(obj), 0);
    }

    /// **The driver's unmap ends its binding, once; a second one finds none.**
    #[test]
    fn the_unmap_ends_the_binding_once() {
        let _g = serial();
        setup();
        let m = machine();
        let dev = device(m.bus, CapPerms::RW);
        let (obj, idx, _) = object(1, SHM_KIND_CONTIG);
        OBJ.store(idx, Ordering::SeqCst);
        assert_eq!(op(dev, DEVICE_DMA_MAP, obj, DMA_TO_DEVICE).0, 0);
        assert_eq!(op(dev, DEVICE_DMA_UNMAP, obj, 0).0, 0);
        assert_eq!(op(dev, DEVICE_DMA_UNMAP, obj, 0).0, Status::NotFound.to_syscall_ret());
        assert_eq!(
            *EVENTS.lock().unwrap(),
            vec![("map", true), ("quiesce", true), ("unmap", true)],
            "the kernel stops a device no IOMMU confines before its frames go, whatever the driver did"
        );
        assert!(alive(), "the task still holds the object");
        assert_eq!(crate::ipc_handlers::sys_shm_release_typed(obj), 0);
        assert!(!alive());
    }

    /// **A device given memory is booked with the bus as a mapped window is: a
    /// kernel driver is not asked to bind it while the binding lives, whether
    /// or not ring 3 mapped its registers.**
    ///
    /// **Canary.** Check `user_window` instead of `claim_user_window` in
    /// `dma_bind::map`: the driver binds a device whose pages it does not know
    /// a ring-3 task still has in its domain.
    #[test]
    fn a_device_given_memory_is_not_handed_to_a_kernel_driver() {
        let _g = serial();
        setup();
        let h = hwbus::with(|b| {
            let mut q = Quiet;
            let h = b.add(hwbus::Device::dt("dma@7200000", b"vendor,dmadev\0", 0x0720_0000, 0x1000, 0), &mut q).unwrap();
            let none = hwbus::Rules::new(&[], &[], hwbus::Policy::Auto);
            b.bind(h, &none, &mut Accepting, &mut q);
            h
        });
        let dev = device(h.0, CapPerms::RW);
        let (obj, idx, _) = object(1, SHM_KIND_CONTIG);
        OBJ.store(idx, Ordering::SeqCst);
        assert_eq!(op(dev, DEVICE_DMA_MAP, obj, DMA_TO_DEVICE).0, 0);
        let rules = hwbus::Rules::new(&[hwbus::NativeEntry { pattern: hwbus::Pattern::Dt("vendor,dmadev"), driver: "dmadrv", boot: false }], &[], hwbus::Policy::Auto);
        let state = hwbus::with(|b| {
            b.bind(h, &rules, &mut Accepting, &mut Quiet);
            b.get(h).unwrap().state
        });
        assert_eq!(state, hwbus::State::ProbeFailed, "a kernel driver took a device ring 3 gave memory to");
        assert_eq!(op(dev, DEVICE_DMA_UNMAP, obj, 0).0, 0);
        assert_eq!(crate::ipc_handlers::sys_shm_release_typed(obj), 0);
        assert!(!alive());
    }

    /// **Without the build's acceptance a device no IOMMU confines is given no
    /// memory, and the refusal touches neither the object nor the domain.**
    ///
    /// **Canary.** `dma-ring3-unconfined-canary`: the map is admitted.
    #[test]
    fn an_unconfined_device_is_refused_without_the_acceptance() {
        let _g = serial();
        setup();
        hooks(false);
        let m = machine();
        let dev = device(m.bus, CapPerms::RW);
        let (obj, idx, _) = object(1, SHM_KIND_CONTIG);
        OBJ.store(idx, Ordering::SeqCst);
        assert_eq!(op(dev, DEVICE_DMA_MAP, obj, DMA_TO_DEVICE).0, Status::NoDevice.to_syscall_ret());
        assert!(EVENTS.lock().unwrap().is_empty(), "a refused map reached the domain");
        assert_eq!(crate::ipc_handlers::sys_shm_release_typed(obj), 0);
        assert!(!alive(), "the refusal kept a reference");
        hooks(true);
    }

    /// **A read-write Contig object the kernel made (a terminal's region, a
    /// tracer's) is never given to a device, though a task holds it
    /// read-write: only what ring 3 created device-visible is.**
    ///
    /// **Canary.** Drop the `device_visible` test in `memobj_dma_pin`: the
    /// kernel's region reaches the device.
    #[test]
    fn a_kernel_made_contig_object_is_refused() {
        use azos_ipc::memobj::{memobj_create_kernel, MemPerms, MemSpec};
        let _g = serial();
        setup();
        let m = machine();
        let dev = device(m.bus, CapPerms::RW);
        let (r, _) = memobj_create_kernel(1, &MemSpec::contig(MemPerms::ReadWrite, false)).expect("a kernel region");
        let h = azos_caps::cap_store::grant::<azos_caps::cap::targets::Shm>(TID, CapPerms::RW, r)
            .expect("cap table full")
            .raw()
            .as_raw() as u64;
        assert_eq!(op(dev, DEVICE_DMA_MAP, h, DMA_BIDIRECTIONAL).0, Status::Invalid.to_syscall_ret());
        assert!(EVENTS.lock().unwrap().is_empty(), "the kernel's region reached the domain");
        azos_ipc::memobj::memobj_frames_unpin(r);
    }

    /// A device of its own, that nothing drives: a parked binding keeps its
    /// device for the rest of the suite.
    fn fresh_device(name: &str, compatible: &'static [u8], base: u64) -> u32 {
        hwbus::with(|b| {
            let mut q = Quiet;
            let h = b.add(hwbus::Device::dt(name, compatible, base, 0x1000, 0), &mut q).unwrap();
            let none = hwbus::Rules::new(&[], &[], hwbus::Policy::Auto);
            b.bind(h, &none, &mut Accepting, &mut q);
            h.0
        })
    }

    /// **A device whose pages were kept gets no ring-3 memory again: a crash
    /// loop of its driver keeps one object, not one per restart.**
    ///
    /// **Canary.** Drop the `parked` test in `Table::can_insert`: the
    /// restarted driver's map is admitted.
    #[test]
    fn a_device_whose_pages_were_kept_takes_no_new_binding() {
        let _g = serial();
        setup();
        let dev = device(fresh_device("park@7300000", b"vendor,parkdev\0", 0x0730_0000), CapPerms::RW);
        let (obj, idx, r) = object(1, SHM_KIND_CONTIG);
        OBJ.store(idx, Ordering::SeqCst);
        assert_eq!(op(dev, DEVICE_DMA_MAP, obj, DMA_TO_DEVICE).0, 0);
        QUIESCE_OK.store(false, Ordering::SeqCst);
        assert_eq!(op(dev, DEVICE_DMA_UNMAP, obj, 0).0, Status::Io.to_syscall_ret(), "an unmap of a device not shown stopped");
        assert!(alive());
        let (again, idx2, _) = object(1, SHM_KIND_CONTIG);
        OBJ.store(idx2, Ordering::SeqCst);
        assert_eq!(op(dev, DEVICE_DMA_MAP, again, DMA_TO_DEVICE).0, Status::Busy.to_syscall_ret(), "a second binding of a parked device");
        assert_eq!(ENDS.lock().unwrap().last().map(|e| e.outcome), Some(azos_ipc::dma_bind::Outcome::NotStopped));
        assert_eq!(crate::ipc_handlers::sys_shm_release_typed(again), 0);
        assert_eq!(crate::ipc_handlers::sys_shm_release_typed(obj), 0);
        // The suite shares one object table: the kept reference goes here.
        azos_ipc::memobj::memobj_frames_unpin(r);
    }

    /// **Behind an IOMMU a binding ends through the domain it was mapped in:
    /// the frames go back and nothing is parked (no quiesce asked), a second
    /// map of the device while the first lives is admitted, and the driver
    /// that comes after binds again.**
    ///
    /// **Canaries.** Look the domain up again in `dma_bind::end` (the hook
    /// answers none while the binding's own mapping is in it): the end parks
    /// and the next map is refused. `ring3-reuse-canary` (empty only): the
    /// second map of the live device is refused.
    #[test]
    fn behind_an_iommu_a_binding_ends_freed_and_the_device_binds_again() {
        let _g = serial();
        setup();
        azos_ipc::dma_bind::set_hooks(azos_ipc::dma_bind::Hooks { domain: iommu_domain, quiesce, unconfined: false, report });
        HANDED.store(false, Ordering::SeqCst);
        let dev = device(fresh_device("pci@7500000", b"vendor,iommudev\0", 0x0750_0000), CapPerms::RW);
        let (ring, ring_idx, _) = object(1, SHM_KIND_CONTIG);
        let (bufs, bufs_idx, _) = object(1, SHM_KIND_CONTIG);
        OBJ.store(ring_idx, Ordering::SeqCst);
        assert_eq!(op(dev, DEVICE_DMA_MAP, ring, DMA_BIDIRECTIONAL).0, 0, "the first map");
        assert_eq!(op(dev, DEVICE_DMA_MAP, bufs, DMA_FROM_DEVICE).0, 0, "a second map of the live device");
        assert_eq!(op(dev, DEVICE_DMA_UNMAP, bufs, 0).0, 0, "an unmap under the IOMMU");
        azos_ipc::dma_bind::release_all(TID);
        let ends = ENDS.lock().unwrap().clone();
        assert_eq!(ends.len(), 2);
        assert!(ends.iter().all(|e| e.outcome == azos_ipc::dma_bind::Outcome::Released), "an end parked: {ends:?}");
        assert!(!EVENTS.lock().unwrap().iter().any(|(e, _)| *e == "quiesce"), "the IOMMU confines it: no quiesce");
        assert_eq!(*IOMMU.0.lock().unwrap(), 0, "the domain still maps something");
        assert_eq!(crate::ipc_handlers::sys_shm_release_typed(bufs), 0);
        assert_eq!(crate::ipc_handlers::sys_shm_release_typed(ring), 0);
        assert!(azos_ipc::memobj::memobj_info(bufs_idx).is_none() && !alive(), "the frames stayed");
        // The driver that comes after.
        let (again, idx, _) = object(1, SHM_KIND_CONTIG);
        OBJ.store(idx, Ordering::SeqCst);
        assert_eq!(op(dev, DEVICE_DMA_MAP, again, DMA_TO_DEVICE).0, 0, "the restarted driver's map");
        assert_eq!(op(dev, DEVICE_DMA_UNMAP, again, 0).0, 0);
        assert_eq!(crate::ipc_handlers::sys_shm_release_typed(again), 0);
        hooks(true);
    }

    /// **A map the unit did not confirm taking back keeps the frames and
    /// parks the device.** The domain's entry may still be in the unit, so
    /// the object stays pinned (the task's release frees nothing), the bytes
    /// are counted, the device gets no new binding (`Busy`, not "no domain":
    /// the domain is not empty), and the driver is told the memory is kept.
    ///
    /// **Canaries.** `dma-map-unpin-canary`: the failed map is unpinned and
    /// forgotten like a refused one. Ask the domain before `can_insert` in
    /// `bind_claimed`: the second map answers `NoDevice`.
    #[test]
    fn a_map_the_unit_did_not_confirm_keeps_its_frames_and_parks_the_device() {
        let _g = serial();
        setup();
        azos_ipc::dma_bind::set_hooks(azos_ipc::dma_bind::Hooks { domain: iommu_domain, quiesce, unconfined: false, report });
        HANDED.store(false, Ordering::SeqCst);
        let dev = device(fresh_device("pci@7600000", b"vendor,flushdev\0", 0x0760_0000), CapPerms::RW);
        let (obj, idx, r) = object(1, SHM_KIND_CONTIG);
        OBJ.store(idx, Ordering::SeqCst);
        MAYBE_MAPPED.store(true, Ordering::SeqCst);
        let kept = azos_dma::leaked_bytes();
        let rc = op(dev, DEVICE_DMA_MAP, obj, DMA_BIDIRECTIONAL).0;
        MAYBE_MAPPED.store(false, Ordering::SeqCst);
        assert_eq!(rc, Status::Io.to_syscall_ret(), "the map the unit did not confirm");
        assert_eq!(ENDS.lock().unwrap().last().map(|e| e.outcome), Some(azos_ipc::dma_bind::Outcome::MapUnconfirmed));
        assert_eq!(crate::ipc_handlers::sys_shm_release_typed(obj), 0);
        assert!(alive(), "the task's release freed frames the domain may still map");
        assert_eq!(azos_dma::leaked_bytes(), kept + azos_arch::PAGE_SIZE as u64, "the kept page is not counted");
        let (again, idx2, _) = object(1, SHM_KIND_CONTIG);
        OBJ.store(idx2, Ordering::SeqCst);
        assert_eq!(op(dev, DEVICE_DMA_MAP, again, DMA_TO_DEVICE).0, Status::Busy.to_syscall_ret(), "a parked device, behind an IOMMU");
        assert_eq!(crate::ipc_handlers::sys_shm_release_typed(again), 0);
        // The suite shares one object table: the kept reference goes here.
        azos_ipc::memobj::memobj_frames_unpin(r);
        // The model's table is shared with the next test.
        *IOMMU.0.lock().unwrap() = 0;
        hooks(true);
    }

    /// **At the exit, a device that cannot be shown stopped keeps the frames
    /// it was given out of the allocator, counted.**
    ///
    /// **Canary.** Ignore the quiesce's answer in `dma_bind::release_all`:
    /// the frames go while the device may still write them.
    #[test]
    fn a_device_not_shown_stopped_keeps_its_frames() {
        let _g = serial();
        setup();
        let dev = device(fresh_device("keep@7400000", b"vendor,keepdev\0", 0x0740_0000), CapPerms::RW);
        let (obj, idx, r) = object(1, SHM_KIND_CONTIG);
        OBJ.store(idx, Ordering::SeqCst);
        assert_eq!(op(dev, DEVICE_DMA_MAP, obj, DMA_TO_DEVICE).0, 0);
        assert_eq!(crate::ipc_handlers::sys_shm_release_typed(obj), 0);
        QUIESCE_OK.store(false, Ordering::SeqCst);
        let kept = azos_dma::leaked_bytes();
        azos_ipc::dma_bind::release_all(TID);
        assert_eq!(*EVENTS.lock().unwrap(), vec![("map", true), ("quiesce", true)], "unmapped though not stopped");
        assert!(alive(), "the frames went while the device may still write them");
        assert_eq!(azos_dma::leaked_bytes(), kept + azos_arch::PAGE_SIZE as u64, "the kept page is not counted");
        // The suite shares one object table: the kept reference goes here, as
        // nothing in the kernel ever gives it back.
        azos_ipc::memobj::memobj_frames_unpin(r);
        assert!(!alive());
    }
    /// **A process that holds its share of the binding table (a quarter of
    /// `DMA_MAP_ENTRIES`) is refused the next map, and the refusal is a record
    /// (`ring3-dma`, why 9).** Each binding pins an object, so the share must
    /// fit in the object table (`MAX_MEMOBJS`): the gate row for this test
    /// builds the suite with `DMA_MAP_ENTRIES` 16 and sets
    /// `AZOS_REQUIRE_DMA_SHARE`, which turns "not reachable under this
    /// configuration" from a pass into a failure.
    ///
    /// **Canary.** `dma-refusal-silent-canary`: the refusal leaves no record.
    #[test]
    fn a_process_cannot_hold_more_than_its_share_of_the_table() {
        let _g = serial();
        setup();
        let share = (azos_limits::DMA_MAP_ENTRIES as usize / 4).max(1);
        if share + 8 > azos_limits::MAX_MEMOBJS as usize {
            assert!(
                std::env::var_os("AZOS_REQUIRE_DMA_SHARE").is_none(),
                "the share ({share}) does not fit the object table ({})",
                azos_limits::MAX_MEMOBJS
            );
            return;
        }
        let dev_h = fresh_device("share@7900000", b"vendor,sharedev\0", 0x0790_0000);
        let dev = device(dev_h, CapPerms::RW);
        for n in 0..=share {
            let (o, ..) = object(1, SHM_KIND_CONTIG);
            let rc = op(dev, DEVICE_DMA_MAP, o, DMA_TO_DEVICE).0;
            assert_eq!(rc != 0, n == share, "map {n} of {share}");
            assert_eq!(crate::ipc_handlers::sys_shm_release_typed(o), 0);
        }
        assert_eq!(refusals(dev_h, 9), 1, "the refusal is a record");
        azos_ipc::dma_bind::release_all(TID);
    }

    /// The `Ring3Dma` refusals about `dev` by `tid` with `why` (the third word).
    fn refusals(dev: u32, why: u64) -> usize {
        let mut n = 0;
        azos_decision::for_each(|r| {
            n += usize::from(
                r.rule == azos_decision::Rule::Ring3Dma as u8
                    && r.verdict == azos_decision::Verdict::Refuse as u8
                    && r.subject == dev
                    && r.n[0] == u64::from(TID)
                    && r.n[2] == why,
            );
        });
        n
    }

    /// **Every refusal of a ring-3 map or unmap is a decision record
    /// (`ring3-dma`), whatever stopped it:** a device a kernel driver owns
    /// (why 6), a device with no domain (7), an object or device already bound
    /// (8), an object that is not a device-visible Contig one (10), a domain
    /// that refused the mapping (11), an unmap of a binding the caller does
    /// not hold (12). A process holding its share of the table (9) is
    /// `a_process_cannot_hold_more_than_its_share_of_the_table`.
    ///
    /// **Canary.** `dma-refusal-silent-canary`: those refusals write nothing.
    #[test]
    fn every_refused_ring3_map_is_recorded() {
        let _g = serial();
        setup();
        let m = machine();
        let dev_h = fresh_device("rec@7800000", b"vendor,recdev\0", 0x0780_0000);
        let dev = device(dev_h, CapPerms::RW);
        let (anon, ..) = object(1, 0);
        let (obj, idx, _) = object(1, SHM_KIND_CONTIG);
        OBJ.store(idx, Ordering::SeqCst);
        let refused = |rc: i64| assert_ne!(rc, 0, "the call was admitted");

        refused(op(device(m.uart, CapPerms::RW), DEVICE_DMA_MAP, obj, DMA_TO_DEVICE).0);
        assert_eq!(refusals(m.uart, 6), 1, "a kernel driver's device");

        NO_DOMAIN.store(true, Ordering::SeqCst);
        refused(op(dev, DEVICE_DMA_MAP, obj, DMA_TO_DEVICE).0);
        NO_DOMAIN.store(false, Ordering::SeqCst);
        assert_eq!(refusals(dev_h, 7), 1, "no domain");

        refused(op(dev, DEVICE_DMA_MAP, anon, DMA_TO_DEVICE).0);
        assert_eq!(crate::ipc_handlers::sys_shm_release_typed(anon), 0);
        assert_eq!(refusals(dev_h, 10), 1, "an object a device may not have");

        FAIL_MAP.store(true, Ordering::SeqCst);
        refused(op(dev, DEVICE_DMA_MAP, obj, DMA_TO_DEVICE).0);
        FAIL_MAP.store(false, Ordering::SeqCst);
        assert_eq!(refusals(dev_h, 11), 1, "the domain refused");

        assert_eq!(op(dev, DEVICE_DMA_MAP, obj, DMA_TO_DEVICE).0, 0);
        refused(op(dev, DEVICE_DMA_MAP, obj, DMA_TO_DEVICE).0);
        assert_eq!(refusals(dev_h, 8), 1, "bound twice");

        assert_eq!(op(dev, DEVICE_DMA_UNMAP, obj, 0).0, 0);
        refused(op(dev, DEVICE_DMA_UNMAP, obj, 0).0);
        assert_eq!(refusals(dev_h, 12), 1, "an unmap of nothing");

        assert_eq!(crate::ipc_handlers::sys_shm_release_typed(obj), 0);
    }
}

/// **The open of I/O ports a kernel driver took after the grant is refused
/// (`NoDevice`), books nothing and is recorded (`ring3-dma`, why 5) with the
/// function's handle and the ports.** The ISA with no port space answers
/// before this (`ioport_op`); the open is called past that test.
///
/// **Canary.** `ioport-open-unrecorded-canary`: the open skips the call that records the refusal.
#[test]
fn the_open_of_ports_a_kernel_driver_took_since_the_grant_is_refused_and_recorded() {
    use azos_abi::invoke::DEVICE_IOPORT_ENABLE;
    let _g = serial();
    ring3();
    let function = hwbus::with(|b| {
        let mut q = Quiet;
        let h = b
            .add(
                hwbus::Device::pci(hwbus::PciId { bus: 0, device: 9, function: 0, vendor: 0x1af4, device_id: 0x1000, class: 0x02_0000 })
                    .with_io_bar(0x300, 0x20),
                &mut q,
            )
            .unwrap();
        let rules = hwbus::Rules::new(&[hwbus::NativeEntry {
                pattern: hwbus::Pattern::Pci { vendor: 0x1af4, device: 0x1000, class: 0, class_mask: 0 },
                driver: "nic",
                boot: true,
            }], &[], hwbus::Policy::Auto);
        b.bind_all(&rules, &mut Accepting, &mut q);
        h.0
    });
    let range = azos_abi::cap::ioport_range(0x300, 0x20).expect("a range");
    let handle = azos_caps::cap_store::grant::<azos_caps::cap::targets::IoPorts>(TID, CapPerms::RW, range).expect("cap table full").raw();
    let mut call = crate::invoke::Call {
        tid: TID,
        handle: handle.as_raw(),
        op: DEVICE_IOPORT_ENABLE,
        w: [0; azos_abi::ipc_msg::MSG_WORDS_MAX],
        rep: [0; azos_abi::ipc_msg::MSG_WORDS_MAX],
        nrep: 0,
    };
    let recorded = || {
        let mut n = 0;
        azos_decision::for_each(|r| {
            n += usize::from(
                r.rule == azos_decision::Rule::Ring3Dma as u8
                    && r.subject == function
                    && r.n[0] == u64::from(TID)
                    && r.n[1] == (0x300 | 0x31f << 16)
                    && r.n[2] == 5,
            );
        });
        n
    };
    assert_eq!(crate::ioport::open_ports(&mut call), Status::NoDevice.to_syscall_ret(), "a kernel driver's function");
    assert_eq!(recorded(), 1, "the open-time refusal is a record");
    assert_eq!(hwbus::may_master_bus(function), Some(true));
}
