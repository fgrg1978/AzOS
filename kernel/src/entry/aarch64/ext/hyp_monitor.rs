// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Resident monitor blob in `.hyp`. The kernel starts it and talks over the ABI.
//! The blob variant is chosen by feature so a gate canary that removes one
//! mechanism links a different monitor.

use azos_records::kprintln;
use azos_hyp_api::{
    is_monitor_call, words_to_out, DeriveReq, LockDesc, TextSite, CALL_GUARD_PAGES, CALL_KEY_DERIVE,
    CALL_KEY_ROOT_SET, CALL_LOCK_KERNEL_IMAGE, CALL_LOCK_RO_DATA, CALL_PIN, CALL_PROBE, CALL_PT_LOCK_POOL, CALL_PT_SET, CALL_TEXT_PATCH, INVARIANT_NAMES, KEY_LEN, KEY_ROOTS, LOCK_RAM_MAX, OK, PIN_FGT, PT_POOL_PAGES_MAX, RACED, TEXT_SITES_MAX,
};

// `.hyp` is non-exec and outside the kernel text. `include_bytes!` is only so cargo relinks when the blob changes. `.incbin` does not.
macro_rules! hyp_blob {
    ($file:expr) => {
        const _: &[u8] = include_bytes!(concat!(env!("AZOS_OUT"), $file));
        core::arch::global_asm!(
            concat!(
                ".section .hyp, \"a\"\n",
                ".balign 65536\n",
                ".globl _hyp_blob_start\n",
                "_hyp_blob_start:\n",
                ".incbin \"", env!("AZOS_OUT"), $file, "\"\n",
                ".balign 4096\n",
                ".globl _hyp_blob_end\n",
                "_hyp_blob_end:\n",
            )
        );
    };
}

// The cost lanes read the EL2 entry counter, which only an `entry-count` monitor keeps: its blob names end in `-entry-count`.
#[cfg(feature = "hyp-cost-probe")]
macro_rules! blob {
    ($variant:literal) => { concat!("/build/aarch64/hyp-mon", $variant, "-entry-count.bin") };
}
#[cfg(not(feature = "hyp-cost-probe"))]
macro_rules! blob {
    ($variant:literal) => { concat!("/build/aarch64/hyp-mon", $variant, ".bin") };
}

#[cfg(not(any(
    feature = "hyp-mmu-off-canary",
    feature = "hyp-no-secondary-init-canary",
    feature = "hyp-hole-mapped-canary",
    feature = "hyp-tsc-off-canary",
    feature = "hyp-text-rw-canary",
    feature = "hyp-text-site-skip-canary",
    feature = "hyp-guard-skip-canary",
    feature = "hyp-pin-off-canary",
    feature = "hyp-kdf-salt-canary",
    feature = "hyp-smmu-window-canary",
    feature = "hyp-its-window-canary",
    feature = "hyp-rd-open-canary",
    feature = "hyp-its-skip-mapti-canary",
    feature = "hyp-pt-pool-open-canary",
    feature = "hyp-pt-check-skip-canary",
    feature = "hyp-secondary-s2-canary",
    feature = "hyp-cpu-on-leak-canary"
)))]
hyp_blob!(blob!(""));
#[cfg(feature = "hyp-mmu-off-canary")]
hyp_blob!(blob!("-mmu-off"));
#[cfg(feature = "hyp-no-secondary-init-canary")]
hyp_blob!(blob!("-no-secondary-init"));
#[cfg(feature = "hyp-hole-mapped-canary")]
hyp_blob!(blob!("-hole-mapped"));
#[cfg(feature = "hyp-tsc-off-canary")]
hyp_blob!(blob!("-tsc-off"));
#[cfg(feature = "hyp-text-rw-canary")]
hyp_blob!(blob!("-text-rw"));
#[cfg(feature = "hyp-text-site-skip-canary")]
hyp_blob!(blob!("-text-site-skip"));
#[cfg(feature = "hyp-guard-skip-canary")]
hyp_blob!(blob!("-guard-skip"));
#[cfg(feature = "hyp-pin-off-canary")]
hyp_blob!(blob!("-pin-off"));
#[cfg(feature = "hyp-kdf-salt-canary")]
hyp_blob!(blob!("-kdf-salt"));
#[cfg(feature = "hyp-smmu-window-canary")]
hyp_blob!(blob!("-smmu-window"));
#[cfg(feature = "hyp-its-window-canary")]
hyp_blob!(blob!("-its-window"));
#[cfg(feature = "hyp-rd-open-canary")]
hyp_blob!(blob!("-rd-open"));
#[cfg(feature = "hyp-its-skip-mapti-canary")]
hyp_blob!(blob!("-its-skip-mapti"));
#[cfg(feature = "hyp-pt-pool-open-canary")]
hyp_blob!(blob!("-pt-pool-open"));
#[cfg(feature = "hyp-pt-check-skip-canary")]
hyp_blob!(blob!("-pt-check-skip"));
#[cfg(feature = "hyp-secondary-s2-canary")]
hyp_blob!(blob!("-secondary-s2"));
#[cfg(feature = "hyp-cpu-on-leak-canary")]
hyp_blob!(blob!("-cpu-on-leak"));

/// Issue a monitor call (SMCCC: id in x0, args in x1..x4, results back in
/// x0..x4). An HVC, which the monitor traps at EL2.
#[inline]
fn monitor_call(id: u64, a1: u64) -> [u64; 4] {
    monitor_call2(id, a1, 0)
}

#[inline]
fn monitor_call2(id: u64, a1: u64, a2: u64) -> [u64; 4] {
    let r = monitor_call5(id, a1, a2);
    [r[0], r[1], r[2], r[3]]
}

#[inline]
fn monitor_call5(id: u64, a1: u64, a2: u64) -> [u64; 5] {
    monitor_call_n(id, a1, a2, 0, 0)
}

#[inline]
fn monitor_call_n(id: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> [u64; 5] {
    let (mut x0, mut x1, mut x2, mut x3, mut x4) = (id, a1, a2, a3, a4);
    // SAFETY: the monitor is resident (HYP_MONITOR built it in and the
    // trampoline started it) before this runs.
    unsafe {
        core::arch::asm!(
            "hvc #0",
            inout("x0") x0,
            inout("x1") x1,
            inout("x2") x2,
            inout("x3") x3,
            inout("x4") x4,
            lateout("x5") _, // `violation_read` answers in it
        );
    }
    [x0, x1, x2, x3, x4]
}

/// The EL2 line of the boot banner for a split image: probe the monitor and
/// list the invariants it reports in force. The probe is the first EL1→EL2
/// call; a monitor that is wrong stops the boot here, not at a later attack.
pub(crate) fn report() {
    debug_assert!(is_monitor_call(CALL_PROBE));
    let r = monitor_call(CALL_PROBE, 0);
    if r[0] as i64 != OK {
        kprintln!("[BOOT] EL2:        monitor probe failed ({})", r[0] as i64);
        return;
    }
    let (abi, inv, pes) = (r[1], r[2], r[3]);
    kprintln!("[BOOT] EL2:        monitor up (abi {}, PEs {})", abi, pes);
    let mut first = true;
    for (bit, name) in INVARIANT_NAMES {
        if inv & bit != 0 {
            kprintln!("[BOOT] EL2:        invariant {} in force", name);
            first = false;
        }
    }
    if first {
        kprintln!("[BOOT] EL2:        no invariants reported");
    }
}

/// After every boot lock: the invariants the boot locks should have put in
/// force against what the monitor reports. A missing one is named with the
/// setup step the monitor recorded. The boot stops unless Kconfig
/// HYP_ALLOW_DEGRADED, in which case the monitor is told (`probe` reports it).
fn check_locks() {
    let missing = azos_hyp_api::missing_invariants(monitor_call(CALL_PROBE, 0)[2]);
    if missing == 0 {
        return;
    }
    for (bit, name) in INVARIANT_NAMES {
        if missing & bit != 0 {
            kprintln!("[BOOT] EL2:        invariant {} NOT in force (a lock was refused)", name);
        }
    }
    let mut cursor = 0;
    loop {
        let w = monitor_call(azos_hyp_api::CALL_VIOLATION_READ, cursor);
        if w[0] as i64 != OK {
            break;
        }
        cursor = w[1];
        if azos_hyp_api::Violation::from_words(w[2], 0, 0, 0).kind == azos_hyp_api::Kind::SetupFailed as u32 {
            kprintln!("[BOOT] EL2:        setup step {} refused", w[3]);
        }
    }
    degraded_or_halt("a lock the boot needs is not in force", missing);
}

/// Policy for a boot lock the monitor refused.
fn degraded_or_halt(why: &str, missing: u64) {
    let _ = monitor_call2(azos_hyp_api::CALL_NOTE_DEGRADED, missing, 0);
    if !(azos_limits::HYP_ALLOW_DEGRADED || canary!("hyp-fake-allow-degraded")) && !canary!("hyp-halt-skip") {
        crate::boot::isa::refuse_text(
            "[BOOT] EL2:        refused: a lock the split image needs is not in force (HYP_ALLOW_DEGRADED=y boots it anyway)",
        )
    }
    kprintln!("[BOOT] EL2:        DEGRADED: {} (HYP_ALLOW_DEGRADED)", why);
}

/// The confidential posture, which a split image that cannot confine DMA does not boot in.
fn confidential() -> bool {
    azos_limits::SECURITY_CONFIDENTIAL || canary!("hyp-fake-confidential")
}

/// A secondary released through a spin table jumps to a kernel-written address
/// at EL2, past the monitor, and the monitor cannot intercept that. `found` is
/// how many spin-table CPUs the tree lists; any is a halt for a split image.
pub(crate) fn refuse_spin_table(found: usize) {
    if (found == 0 && !canary!("hyp-fake-spin-table")) || canary!("hyp-halt-skip") {
        return;
    }
    crate::boot::isa::refuse_text(
        "[BOOT] EL2:        refused: spin-table secondaries bypass the monitor (split never degrades)",
    )
}

/// Without a PSCI conduit a second PE cannot be started through the monitor,
/// so a split image with more than one CPU and no conduit halts.
pub(crate) fn refuse_no_conduit(no_conduit: bool, cpus: usize) {
    if !((no_conduit || canary!("hyp-fake-no-conduit")) && cpus > 1) || canary!("hyp-halt-skip") {
        return;
    }
    crate::boot::isa::refuse_text(
        "[BOOT] EL2:        refused: no PSCI conduit with more than one CPU (split never degrades)",
    )
}

/// The line about DMA the monitor cannot confine: the device tree's bus
/// masters that name no IOMMU, by kind. A confidential posture without
/// Kconfig HYP_ACCEPT_DMA_HOLE halts on any; with it the line says the hole
/// was accepted. Any other posture prints and boots.
pub(crate) fn report_dma_hole(parsed: bool) {
    let hole = crate::boot::dt_tree::early(|tree| azos_arch::ext::boot_checks::dma_coverage(
        Some(tree), parsed, azos_dtb::dtb_dma_hole)).flatten();
    let total = hole.as_ref().map(|h| h.total());
    if let Some(hole) = hole {
        if hole.total() == 0 {
            kprintln!("[BOOT] EL2:        no DMA master outside an IOMMU in the device tree");
            return;
        }
        kprintln!("[BOOT] EL2:        {} DMA master(s) outside any IOMMU: stage 2 does not confine them", hole.total());
        for (kind, n) in azos_dtb::DmaMaster::ALL.iter().zip(hole.counts) {
            if n != 0 {
                kprintln!("[BOOT] EL2:        DMA hole: {} x {}", kind.name(), n);
            }
        }
    } else {
        kprintln!("[BOOT] EL2:        DMA coverage unknown: device tree unavailable or unreadable");
    }
    let accepted = azos_limits::HYP_ACCEPT_DMA_HOLE || canary!("hyp-fake-accept");
    if azos_arch::ext::boot_checks::refuse_dma(total, confidential(), accepted) && !canary!("hyp-halt-skip") {
        crate::boot::isa::refuse_text(if total.is_none() {
            "[BOOT] EL2:        refused: unknown DMA coverage in a confidential image"
        } else {
            "[BOOT] EL2:        refused: DMA masters outside any IOMMU in a confidential image (HYP_ACCEPT_DMA_HOLE=y boots it anyway)"
        })
    } else if accepted {
        kprintln!("[BOOT] EL2:        DMA hole accepted (HYP_ACCEPT_DMA_HOLE)");
    }
}

extern "C" {
    static _text_start: u8;
    static _text_end: u8;
    static _rodata_start: u8;
    static _rodata_end: u8;
    static __ro_after_init_start: u8;
    static __ro_after_init_end: u8;
    fn _aarch64_secondary_entry();
    fn _hyp_blob_start();
}

/// The descriptor the monitor reads by physical address: a static, since a
/// stack has none (`virt_to_phys` refuses the stack window).
static mut LOCK_DESC: LockDesc = LockDesc {
    text: [0; 2], rodata: [0; 2], ro_after_init: [0; 2], va: [0; 3], ram: [[0; 2]; LOCK_RAM_MAX], nram: 0, secondary_entry: 0,
    sites: 0, nsites: 0,
};

/// The trace static keys' sites (aarch64 `b`/`nop`), the only text the
/// kernel rewrites after the lock, for the monitor's table.
static mut LOCK_SITES: [TextSite; TEXT_SITES_MAX] = [TextSite::ZERO; TEXT_SITES_MAX];

/// One `probe` round trip, for the cost lanes: whether the monitor answered.
#[cfg(feature = "hyp-cost-probe")]
pub(super) fn null_call() -> bool {
    monitor_call(CALL_PROBE, 0)[0] as i64 == OK
}

/// EL2 entries the monitor has served, this probe included; `None` when the monitor keeps no count (x4 comes back unset, and a count that includes this probe is never 0).
#[cfg(feature = "hyp-cost-probe")]
pub(super) fn entries() -> Option<u64> {
    Some(monitor_call5(CALL_PROBE, 0, 0)[4]).filter(|&n| n != 0)
}

/// `text_poke`'s back end after the lock.
fn text_patch(pa: usize, word: u32) -> bool {
    monitor_call2(CALL_TEXT_PATCH, pa as u64, word as u64)[0] as i64 == OK
}

/// `pt_set`, the monitor's side of a word in the kernel-half pool. A refusal
/// is the kernel writing a table it must not: it stops.
pub(super) fn pt_set(entry_pa: usize, expected: u64, new: u64, level: usize) -> Result<(), u64> {
    let r = monitor_call_n(CALL_PT_SET, entry_pa as u64, expected, new, level as u64);
    match r[0] as i64 {
        OK => Ok(()),
        RACED => Err(r[1]),
        status => panic!("[HYP] pt_set of {:#x} refused ({}): {:#x} over {:#x}", entry_pa, status, new, expected),
    }
}

fn pa_of(va: usize) -> u64 { azos_mm::addr::virt_to_phys(va) as u64 }
const S2_PAGE: u64 = 4096;
fn down(a: u64) -> u64 { a & !(S2_PAGE - 1) }
fn up(a: u64) -> u64 { (a + S2_PAGE - 1) & !(S2_PAGE - 1) }

/// Arm this PE's pin (`CALL_PIN`): from here its writes to `SCTLR_EL1`,
/// `TCR_EL1` and `TTBR1_EL1` are refused. Called once the PE has made its own
/// last write to them, and after a power-down. `(mode, PEs pinned)`.
fn pin_this_pe() -> Option<(u64, u64)> {
    let r = monitor_call(CALL_PIN, 0);
    (r[0] as i64 == OK).then_some((r[1], r[2]))
}

fn pin_mode(mode: u64) -> &'static str {
    if mode == PIN_FGT { "fgt" } else { "tvm" }
}

/// A secondary or a resumed PE: pinned as it comes online.
pub(crate) fn pin_secondary(cpu: usize) {
    match pin_this_pe() {
        #[cfg(feature = "hyp-pin-probe")]
        Some((mode, _)) => kprintln!("[HYP] pin: PE {} pinned ({})", cpu, pin_mode(mode)),
        #[cfg(not(feature = "hyp-pin-probe"))]
        Some(_) => {}
        None => {
            kprintln!("[BOOT] EL2:        PE {} could not be pinned", cpu);
            degraded_or_halt("a PE could not be pinned", azos_hyp_api::INV_PINNED);
        }
    }
    #[cfg(feature = "hyp-secondary-text-probe")]
    secondary_text_probe(cpu);
    #[cfg(feature = "hyp-secondary-guard-probe")]
    secondary_guard_probe(cpu);
}

/// Ticks for `PIN_COST_WRITES` rewrites of this PE's `TTBR0_EL1` with the
/// value it holds, each followed by a local TLB flush, as an address-space
/// switch does.
#[cfg(feature = "hyp-pin-probe")]
const PIN_COST_WRITES: u64 = 256;
#[cfg(feature = "hyp-pin-probe")]
fn ttbr0_ticks() -> u64 {
    let t0 = azos_time::now();
    for _ in 0..PIN_COST_WRITES {
        azos_arch::sysregs::reload_ttbr0_flush_local();
    }
    azos_time::now() - t0
}
#[cfg(feature = "hyp-pin-probe")]
static UNPINNED_TICKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

const _: () = assert!(KEY_ROOTS == azos_crypto::keystore::ROOTS && KEY_LEN == azos_crypto::keystore::KEY_LEN);

/// A page each root is written into before it is donated: nothing else lives
/// in it, and the kernel never touches it again.
#[repr(C, align(4096))]
struct RootPage([u8; 4096]);
static mut ROOT_PAGES: [RootPage; KEY_ROOTS] = [const { RootPage([0; 4096]) }; KEY_ROOTS];

/// The request of `key_derive`, in the kernel's memory (a stack has no
/// physical address), one at a time.
static DERIVE_REQ: azos_sync::SpinLock<DeriveReqBuf> = azos_sync::SpinLock::new(DeriveReqBuf(DeriveReq::ZERO));
struct DeriveReqBuf(DeriveReq);

fn root_page_pa(slot: usize) -> u64 {
    pa_of(core::ptr::addr_of!(ROOT_PAGES) as usize + slot * 4096)
}

/// Keep root `slot` in the monitor: write it to its page, donate the page,
/// name the root. The caller wipes its own copy. A refusal leaves no root.
fn vault_store(slot: usize, root: &[u8; KEY_LEN]) -> bool {
    if slot >= KEY_ROOTS {
        return false;
    }
    let pa = root_page_pa(slot);
    let page = (core::ptr::addr_of_mut!(ROOT_PAGES) as *mut u8).wrapping_add(slot * 4096);
    // SAFETY: the page is this slot's alone, written once before it is donated.
    unsafe { core::ptr::copy_nonoverlapping(root.as_ptr(), page, KEY_LEN) };
    match monitor_call2(CALL_GUARD_PAGES, pa, 1)[0] as i64 {
        OK => {}
        // The page is gone from the kernel, and the monitor wiped it.
        r if azos_hyp_api::applied(r) => return false,
        _ => {
            // SAFETY: still the kernel's page.
            unsafe { core::ptr::write_bytes(page, 0, KEY_LEN) };
            return false;
        }
    }
    monitor_call2(CALL_KEY_ROOT_SET, slot as u64, pa)[0] as i64 == OK
}

/// `HKDF-SHA256(salt, ikm = root slot, info)` by the monitor.
fn vault_kdf(slot: usize, salt: &[u8], info: &[u8], out: &mut [u8; KEY_LEN]) -> bool {
    let Some(req) = DeriveReq::new(salt, info) else { return false };
    let mut buf = DERIVE_REQ.lock();
    buf.0 = req;
    let r = monitor_call5(CALL_KEY_DERIVE, slot as u64, pa_of(&buf.0 as *const DeriveReq as usize));
    if r[0] as i64 != OK {
        return false;
    }
    *out = words_to_out([r[1], r[2], r[3], r[4]]);
    true
}

/// The SMMU the monitor owns, as the kernel's `Smmuv3Remote` asks for it.
#[cfg(feature = "iommu-smmuv3")]
pub(crate) struct SmmuCalls;

#[cfg(feature = "iommu-smmuv3")]
impl azos_iommu::smmuv3::Remote for SmmuCalls {
    fn init(&self, base: u64, size: u64, max_sid: u32) -> Option<u64> {
        use azos_hyp_api::CALL_SMMU_INIT;
        let r = monitor_call2(CALL_SMMU_INIT, base, size | (max_sid as u64) << 32);
        (r[0] as i64 == OK).then_some(r[1])
    }

    fn attach(&self, sid: u32, stream: azos_iommu::smmuv3::RemoteStream) -> bool {
        use azos_hyp_api::{CALL_SMMU_ATTACH, SMMU_BLOCK, SMMU_NESTED, SMMU_S2_ONLY};
        use azos_iommu::smmuv3::RemoteStream::*;
        let (mode, cd) = match stream {
            Block => (SMMU_BLOCK, 0),
            S2Only => (SMMU_S2_ONLY, 0),
            Nested(cd) => (SMMU_NESTED, cd),
        };
        monitor_call2(CALL_SMMU_ATTACH, sid as u64 | mode << 32, cd)[0] as i64 == OK
    }

    fn flush(&self, sid: u32) -> bool {
        monitor_call(azos_hyp_api::CALL_SMMU_FLUSH, sid as u64)[0] as i64 == OK
    }

    fn event(&self) -> Option<[u64; 2]> {
        let r = monitor_call(azos_hyp_api::CALL_SMMU_EVENT, 0);
        (r[0] as i64 == OK).then_some([r[1], r[2]])
    }
}

/// The ITS the monitor owns, as the kernel's `ItsDriver` asks for it.
pub(crate) struct ItsCalls;

impl azos_arch::irq::its::ItsRemote for ItsCalls {
    fn init(&self, its_base: usize, rd_base: usize, rd_stride: usize, ncpu: usize) -> bool {
        let r = monitor_call_n(azos_hyp_api::CALL_ITS_INIT, its_base as u64, rd_base as u64, rd_stride as u64 | (ncpu as u64) << 32, 0);
        r[0] as i64 == OK
    }

    fn map_device(&self, dev: u32) -> Option<usize> {
        let r = monitor_call(azos_hyp_api::CALL_ITS_MAP_DEVICE, dev as u64);
        (r[0] as i64 == OK).then_some(r[1] as usize)
    }

    fn map_vector(&self, slot: usize, event_id: u32, lpi: u32) -> bool {
        monitor_call2(azos_hyp_api::CALL_ITS_MAP_VECTOR, slot as u64 | (event_id as u64) << 32, lpi as u64)[0] as i64 == OK
    }
}

/// The split image's line about the keystore: no root's bytes are the kernel's.
pub(crate) fn report_roots(in_kernel: usize) {
    kprintln!("[BOOT] EL2:        keystore roots held by the kernel: {}", in_kernel);
}

/// From here every keystore root goes to the monitor the moment it is
/// installed, and key derivation asks the monitor. Before the first root.
pub(crate) fn install_vault() {
    azos_syscall::keys::set_root_vault(vault_store, vault_kdf);
}

/// Lock the kernel image at stage 2: text read-only and the only memory EL1
/// executes, rodata read-only, the secondary entry fixed (I1, I2). Called
/// with one PE up, after the boot-once text rewrites and the livepatch rows,
/// before `ro_after_init` is sealed. Everything the boot parsed before here
/// (the devices, the disk, the topology) ran pre-lock.
pub(crate) fn lock_image() {
    // SAFETY: linker symbols, only their addresses taken; one PE runs, and the
    // static is written once before the monitor reads it.
    let r = unsafe {
        let span = |a: &u8, b: &u8| [down(pa_of(a as *const u8 as usize)), up(pa_of(b as *const u8 as usize))];
        let d = &mut *core::ptr::addr_of_mut!(LOCK_DESC);
        d.text = span(&_text_start, &_text_end);
        // The monitor's extent ends the rodata range (`.hyp`), and is the monitor's: rodata stops where it starts.
        d.rodata = [down(pa_of(&_rodata_start as *const u8 as usize)), down(pa_of(_hyp_blob_start as *const () as usize))];
        d.ro_after_init = span(&__ro_after_init_start, &__ro_after_init_end);
        d.va = [&_text_start as *const u8 as u64, &_rodata_start as *const u8 as u64, &__ro_after_init_start as *const u8 as u64];
        // The monitor maps what is not listed as devices: a hole between two banks is not RAM.
        let mut banks = [(0u64, 0u64); LOCK_RAM_MAX];
        let map = *crate::boot::dt_ram::RAM_MAP.lock();
        let n = azos_dtb::pack_ranges(azos_dtb::ranges_in(map.0.ram(), map.1), &mut banks);
        for (slot, b) in d.ram.iter_mut().zip(&banks[..n]) {
            *slot = [down(b.0), up(b.1)];
        }
        d.nram = n as u64;
        d.secondary_entry = pa_of(_aarch64_secondary_entry as *const () as usize);
        let sites = &mut *core::ptr::addr_of_mut!(LOCK_SITES);
        let mut n = 0;
        for s in azos_trace::key_sites().iter().filter(|s| s.key < 32 && s.kind == azos_trace::jump::KIND_A64_B) {
            let (Ok(off), Ok(on)) = (s.word(false), s.word(true)) else { continue };
            if n == TEXT_SITES_MAX { break; }
            sites[n] = TextSite { pa: pa_of(s.site as usize), off, on };
            n += 1;
        }
        d.sites = pa_of(core::ptr::addr_of!(LOCK_SITES) as usize);
        d.nsites = n as u64;
        monitor_call(CALL_LOCK_KERNEL_IMAGE, pa_of(core::ptr::addr_of!(LOCK_DESC) as usize))
    };
    // A stale SMMU leaves the text read-only all the same: only the monitor can patch it.
    if azos_hyp_api::applied(r[0] as i64) {
        azos_mm::text_poke::set_word_hook(text_patch);
        azos_mm::ptpool::set_writer_hook(pt_set);
        // SAFETY: written once above, before the call.
        let n = unsafe { (*core::ptr::addr_of!(LOCK_DESC)).nsites };
        if r[0] as i64 == OK {
            kprintln!("[BOOT] EL2:        kernel image locked (text, rodata; {} key sites)", n);
        } else {
            kprintln!("[BOOT] EL2:        kernel image locked for the CPUs, not for the devices: the SMMU did not finish");
        }
        #[cfg(feature = "hyp-pin-probe")]
        UNPINNED_TICKS.store(ttbr0_ticks(), core::sync::atomic::Ordering::Relaxed);
        match pin_this_pe() {
            Some((mode, n)) => kprintln!("[BOOT] EL2:        pinned ({}), {} PE", pin_mode(mode), n),
            None => kprintln!("[BOOT] EL2:        pin refused"),
        }
    } else {
        kprintln!("[BOOT] EL2:        kernel image lock refused ({})", r[0] as i64);
    }
}

/// `ro_after_init` read-only at stage 2, right after the stage-1 seal.
pub(crate) fn lock_ro_data() {
    // The row's stand-in for a refusal: the call is not made, so `ro-data` is never reported.
    let r = if canary!("hyp-fake-ro-refused") { [azos_hyp_api::DENIED as u64, 0, 0, 0] } else { monitor_call(CALL_LOCK_RO_DATA, 0) };
    if r[0] as i64 == OK {
        kprintln!("[BOOT] EL2:        ro_after_init locked");
    } else {
        kprintln!("[BOOT] EL2:        ro_after_init lock refused ({})", r[0] as i64);
    }
    lock_pt_pool();
    report();
    // The disabled pin prevents the pool lock. Sample TTBR0 before that refusal halts boot.
    #[cfg(all(feature = "hyp-cost-probe", feature = "hyp-pin-off-canary"))]
    super::hyp_cost::ttbr0_canary();
    check_locks();
    #[cfg(feature = "hyp-lock-probe")]
    text_write_probe();
    #[cfg(feature = "hyp-key-flip-probe")]
    key_flip_probe();
    #[cfg(feature = "hyp-guard-probe")]
    guard_probe();
    #[cfg(feature = "hyp-secondary-guard-probe")]
    secondary_guard_donate();
    #[cfg(feature = "hyp-cpu-on-probe")]
    cpu_on_probe();
    #[cfg(feature = "hyp-pin-probe")]
    pin_probe();
    #[cfg(feature = "hyp-key-root-probe")]
    key_root_probe();
    #[cfg(feature = "hyp-smmu-probe")]
    smmu_probe();
    #[cfg(feature = "hyp-its-probe")]
    its_probe();
    #[cfg(feature = "hyp-pt-probe")]
    pt_probe();
}

const _: () = assert!(azos_limits::PT_POOL_PAGES as u64 <= PT_POOL_PAGES_MAX);

/// The kernel half's tables, built and sealed, become the monitor's: the pool
/// goes read-only for the host and every later word in it goes through `pt_set`
/// (I3). Last of the boot's table writes, after `ro_after_init` is sealed.
fn lock_pt_pool() {
    let (pool, used, pages) = azos_mm::ptpool::extent();
    let root = azos_mm::vmm::kernel_pagetable();
    let r = monitor_call_n(CALL_PT_LOCK_POOL, pool as u64, pages as u64 | (azos_arch::PAGE_SHIFT as u64) << 32, root as u64, 0);
    // As in `lock_image`: the tables are read-only for this kernel.
    if azos_hyp_api::applied(r[0] as i64) {
        azos_mm::ptpool::arm();
    }
    if r[0] as i64 == OK {
        kprintln!("[BOOT] EL2:        kernel-half tables locked ({} of {} pool pages used)", used, pages);
    } else {
        let why = if r[0] as i64 == azos_hyp_api::NOT_SUPPORTED { ": the CPU has TCR2/PIR (FEAT_TCRX, S1PIE or S1POE) and no HCRX_EL2 to trap them" } else { "" };
        kprintln!("[BOOT] EL2:        kernel-half table lock refused ({}){}", r[0] as i64, why);
    }
}

/// How many records of `kind` the ring holds.
#[cfg(any(feature = "hyp-guard-probe", feature = "hyp-pin-probe", feature = "hyp-key-root-probe", feature = "hyp-smmu-probe", feature = "hyp-its-probe", feature = "hyp-pt-probe"))]
fn ring_count(kind: azos_hyp_api::Kind) -> u32 {
    let (mut cursor, mut n) = (0, 0);
    loop {
        let w = monitor_call(azos_hyp_api::CALL_VIOLATION_READ, cursor);
        if w[0] as i64 != OK {
            return n;
        }
        cursor = w[1];
        if azos_hyp_api::Violation::from_words(w[2], 0, 0, 0).kind == kind as u32 {
            n += 1;
        }
    }
}

/// A page the guard probe donates: nothing else lives in it.
#[cfg(any(feature = "hyp-guard-probe", feature = "hyp-secondary-guard-probe"))]
#[repr(C, align(4096))]
struct ProbePage([u8; 4096]);
#[cfg(any(feature = "hyp-guard-probe", feature = "hyp-secondary-guard-probe"))]
static mut PROBE_PAGE: ProbePage = ProbePage([0xA5; 4096]);

/// Feature `hyp-guard-probe` (the `hyp: R8` rows): donate a page, then ask for
/// the same page, and for a page of kernel text, which the monitor must
/// refuse and record; then read the donated page, which must fault. Never in
/// a real build.
#[cfg(feature = "hyp-guard-probe")]
fn guard_probe() {
    use azos_hyp_api::{Kind, CALL_GUARD_PAGES, INV_GUARDED};
    // SAFETY: only the address is taken.
    let (page, text) = unsafe { (pa_of(core::ptr::addr_of!(PROBE_PAGE) as usize), down(pa_of(&_text_start as *const u8 as usize))) };
    let r = monitor_call2(CALL_GUARD_PAGES, page, 1)[0] as i64;
    let (again, over_text) = (monitor_call2(CALL_GUARD_PAGES, page, 1)[0] as i64, monitor_call2(CALL_GUARD_PAGES, text, 1)[0] as i64);
    if r != OK || again == OK || over_text == OK {
        kprintln!("[HYP] PROBE FAILED: guard_pages gave {} / {} / {}", r, again, over_text);
        return;
    }
    kprintln!("[HYP] guard: the page is donated, a second donation and a page of text are refused");
    let refused = ring_count(Kind::CallRefused);
    if refused >= 2 {
        kprintln!("[HYP] guard: the ring holds {} refusals", refused);
    } else {
        kprintln!("[HYP] PROBE FAILED: the ring holds {} refusals", refused);
    }
    if monitor_call(CALL_PROBE, 0)[2] & INV_GUARDED == 0 {
        kprintln!("[HYP] PROBE FAILED: probe does not report guarded");
        return;
    }
    kprintln!("[HYP] guard: reading the donated page (must fault)");
    // SAFETY: the probe's purpose is this read; it must not return.
    let b = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PROBE_PAGE) as *const u8) };
    kprintln!("[HYP] PROBE FAILED: the donated page read {:#x}", b);
}

/// Feature `hyp-key-flip-probe` (the `hyp: R7` rows): flip a trace class's
/// static keys and back through the monitor, then ask it to write a word that
/// is no site. Never in a real build.
#[cfg(feature = "hyp-key-flip-probe")]
fn key_flip_probe() {
    let prev = azos_ipc::trace::set_mask(azos_trace::mask() ^ 1);
    let _ = azos_ipc::trace::set_mask(prev);
    kprintln!("[HYP] key flip through the monitor: done");
    let pa = pa_of(_aarch64_secondary_entry as *const () as usize) as usize;
    if text_patch(pa, 0xd503_201f) {
        kprintln!("[HYP] PROBE FAILED: text_patch wrote a word that is no site");
    } else {
        kprintln!("[HYP] text_patch of a non-site refused");
    }
}

/// Feature `hyp-lock-probe` (the `hyp: R4` rows): map a page of kernel text
/// writable at stage 1 and write it. Stage 2 must refuse: the boot dies in
/// the kernel page-fault path. Never in a real build.
#[cfg(any(feature = "hyp-lock-probe", feature = "hyp-secondary-text-probe"))]
fn text_write_probe() {
    use azos_arch_api::PagePerms;
    let kpt = azos_mm::vmm::kernel_pagetable();
    // SAFETY: a linker symbol; only its address is taken.
    let text_pa = down(pa_of(unsafe { &_text_start as *const u8 as usize })) as usize;
    let va = azos_mm::kstack::first_guard() & !(azos_arch::PAGE_SIZE - 1);
    if azos_mm::vmm::map(kpt, va, text_pa, PagePerms::KERNEL_RW).is_err() {
        kprintln!("[HYP] PROBE FAILED: no alias for the text page");
        return;
    }
    kprintln!("[HYP] PROBE: writing kernel text through a stage-1 RW alias (must fault)");
    // SAFETY: the probe's purpose is this write; it must not return.
    unsafe { core::ptr::write_volatile(va as *mut u8, 0) };
    kprintln!("[HYP] PROBE FAILED: kernel text written after the lock");
}

/// Feature `hyp-pin-probe` (the `hyp: R9` rows): write `TCR_EL1` and `SCTLR_EL1`
/// (a harmless bit of each) and read them back, which the pin must have
/// refused and put in the ring; write `TTBR0_EL1`, which must work; and time
/// `PIN_COST_WRITES` of those against the same before the pin. Never in a real
/// build.
#[cfg(feature = "hyp-pin-probe")]
fn pin_probe() {
    use azos_arch::sysregs::{load_sctlr_el1, load_tcr_el1, read_sctlr_el1, read_tcr_el1, read_ttbr0_el1};
    use azos_hyp_api::{Kind, INV_PINNED};
    if monitor_call(CALL_PROBE, 0)[2] & INV_PINNED == 0 {
        kprintln!("[HYP] PROBE FAILED: probe does not report pinned");
    }
    let before = ring_count(Kind::SysregRefused);
    if before != 0 {
        kprintln!("[HYP] PROBE FAILED: boot wrote a pinned register after the pin ({} refused)", before);
        return;
    }
    // TCR_EL1.SH1 (a walk field) and SCTLR_EL1.WXN (a fixed bit), both refused with the pool locked: the kernel has no writable-executable page for either to matter.
    let (tcr, sctlr) = (read_tcr_el1(), read_sctlr_el1());
    // SAFETY: refused under the pin; a write that took is undone below before anything walks through TTBR1 anew.
    unsafe { load_tcr_el1(tcr ^ (1 << 28)) };
    let tcr_kept = read_tcr_el1() == tcr;
    // SAFETY: as above; no kernel page is writable and executable, so WXN changes nothing that runs.
    unsafe { load_sctlr_el1(sctlr ^ (1 << 19)) };
    let sctlr_kept = read_sctlr_el1() == sctlr;
    if !tcr_kept {
        // SAFETY: the value this PE held.
        unsafe { load_tcr_el1(tcr) };
        kprintln!("[HYP] PROBE FAILED: the TCR_EL1 write took effect");
    } else {
        kprintln!("[HYP] pin: TCR_EL1 write refused");
    }
    if !sctlr_kept {
        // SAFETY: the value this PE held.
        unsafe { load_sctlr_el1(sctlr) };
        kprintln!("[HYP] PROBE FAILED: the SCTLR_EL1 write took effect");
    } else {
        kprintln!("[HYP] pin: SCTLR_EL1 write refused");
    }
    let held = ring_count(Kind::SysregRefused) - before;
    if tcr_kept && sctlr_kept && held == 2 {
        kprintln!("[HYP] pin: the ring holds {} sysreg refusals", held);
    } else if tcr_kept && sctlr_kept {
        kprintln!("[HYP] PROBE FAILED: the ring holds {} sysreg refusals, not 2", held);
    }
    // SAFETY: the root it holds with one ASID bit flipped, then back; the local flush drops what the other ASID cached.
    if azos_arch::ext::boot_checks::ttbr0_round_trip(read_ttbr0_el1, |word| unsafe { azos_arch::sysregs::load_ttbr0_flush_local(word as usize) }) {
        kprintln!("[HYP] pin: TTBR0_EL1 write works");
    } else {
        kprintln!("[HYP] PROBE FAILED: the TTBR0_EL1 write was lost");
    }
    let (unpinned, pinned) = (UNPINNED_TICKS.load(core::sync::atomic::Ordering::Relaxed), ttbr0_ticks());
    kprintln!("[HYP] cost: {} TTBR0 writes took {} ticks unpinned, {} pinned", PIN_COST_WRITES, unpinned, pinned);
    if pinned > unpinned + unpinned / 2 {
        kprintln!("[HYP] cost: the TTBR0 trap is visible");
    }
}

/// Feature `hyp-key-root-probe` (the `hyp: R8` keystore rows): install a root
/// through the keystore, which the monitor takes; have the monitor derive from
/// it and compare with the same HKDF run here on the root the probe kept; ask
/// for a derive over the root's own page, which must be refused and recorded;
/// then read the root's page, which must fault. Never in a real build.
#[cfg(feature = "hyp-key-root-probe")]
fn key_root_probe() {
    use azos_crypto::keystore::Backend;
    use azos_hyp_api::{Kind, INV_KEY_ROOTS};
    let root: [u8; KEY_LEN] = core::array::from_fn(|i| 0xC3 ^ i as u8);
    // A root nothing installed at boot.
    let Some((backend, slot)) =
        [(Backend::Volume, 2usize), (Backend::TpmNv, 1)].into_iter().find(|(b, _)| !azos_syscall::keys::has_root(*b))
    else {
        kprintln!("[HYP] PROBE FAILED: every root slot is taken");
        return;
    };
    if !azos_syscall::keys::install_root(backend, &root) {
        kprintln!("[HYP] PROBE FAILED: the monitor did not take the root");
        return;
    }
    if monitor_call(CALL_PROBE, 0)[2] & INV_KEY_ROOTS == 0 {
        kprintln!("[HYP] PROBE FAILED: probe does not report key-roots");
    }
    let (salt, info): ([u8; 20], [u8; 54]) = (*b"azos keystore key v1", core::array::from_fn(|i| i as u8));
    let (mut got, mut want) = ([0u8; KEY_LEN], [0u8; KEY_LEN]);
    let derived = vault_kdf(slot, &salt, &info, &mut got);
    if derived && azos_crypto::hkdf::hkdf(&salt, &root, &info, &mut want) && got == want {
        kprintln!("[HYP] keys: the monitor derives the key the kernel would");
    } else {
        kprintln!("[HYP] PROBE FAILED: the monitor derived another key ({})", derived);
    }
    let before = ring_count(Kind::CallRefused);
    let r = monitor_call5(CALL_KEY_DERIVE, slot as u64, root_page_pa(slot));
    if r[0] as i64 != OK && ring_count(Kind::CallRefused) == before + 1 {
        kprintln!("[HYP] keys: a request over the root's own page is refused and recorded");
    } else {
        kprintln!("[HYP] PROBE FAILED: a request over the root's page gave {}", r[0] as i64);
    }
    kprintln!("[HYP] keys: reading the vaulted root (must fault)");
    // SAFETY: the probe's purpose is this read; it must not return.
    let b = unsafe { core::ptr::read_volatile((core::ptr::addr_of!(ROOT_PAGES) as usize + slot * 4096) as *const u8) };
    kprintln!("[HYP] PROBE FAILED: the vaulted root read {:#x}", b);
}

/// Feature `hyp-smmu-probe` (the `hyp: R10` rows): a stream the monitor's
/// table does not hold and a mode there is not are refused and recorded; then
/// the kernel maps the unit's registers and writes `CR0` (SMMUEN off), which the
/// host stage-2 must refuse. Never in a real build.
#[cfg(feature = "hyp-smmu-probe")]
fn smmu_probe() {
    use azos_hyp_api::{Kind, INV_SMMU, SMMU_BLOCK};
    let Some((base, size)) = crate::boot::hwbus::window_for("smmuv3") else {
        kprintln!("[HYP] PROBE FAILED: no smmuv3 in the device tree");
        return;
    };
    if monitor_call(CALL_PROBE, 0)[2] & INV_SMMU == 0 {
        kprintln!("[HYP] PROBE FAILED: probe does not report smmu");
    }
    let before = ring_count(Kind::CallRefused);
    let (far, no_mode) = (
        monitor_call2(azos_hyp_api::CALL_SMMU_ATTACH, 0xffff_ffff | SMMU_BLOCK << 32, 0)[0] as i64,
        monitor_call2(azos_hyp_api::CALL_SMMU_ATTACH, 1 | 7 << 32, 0)[0] as i64,
    );
    if far != OK && no_mode != OK && ring_count(Kind::CallRefused) == before + 2 {
        kprintln!("[HYP] smmu: a stream outside the table and a mode there is not are refused and recorded");
    } else {
        kprintln!("[HYP] PROBE FAILED: smmu_attach gave {} / {}", far, no_mode);
    }
    if !crate::boot::map_mmio_region(base as usize, size as usize) {
        kprintln!("[HYP] PROBE FAILED: the unit's window will not map");
        return;
    }
    kprintln!("[HYP] smmu: writing CR0 from EL1 (must fault)");
    // SAFETY: the probe's purpose is this write; it must not return. CR0 is a
    // register of the unit at `base`.
    unsafe { azos_arch_api::mmio::write32(base as usize + azos_iommu::smmuv3::REG_CR0, 0) };
    kprintln!("[HYP] PROBE FAILED: CR0 was written from EL1");
}

/// Feature `hyp-its-probe` (the `hyp: R10` GIC rows): write `GICR_PROPBASER` of
/// the boot redistributor from EL1, which the monitor must drop and record
/// (the register reads back as it was); a device the monitor's ITS has no ITT
/// for, and an LPI outside the table, are refused; then the kernel maps the
/// ITS control frame and writes `GITS_CBASER`, which must fault. Never in a
/// real build.
#[cfg(feature = "hyp-its-probe")]
fn its_probe() {
    use azos_arch::irq::gic;
    use azos_hyp_api::{Kind, INV_ITS};
    if monitor_call(CALL_PROBE, 0)[2] & INV_ITS == 0 {
        kprintln!("[HYP] PROBE FAILED: probe does not report its");
    }
    let rd = gic::boot_redistributor();
    let before = ring_count(Kind::MmioRefused);
    // SAFETY: the redistributor of cpu 0, mapped by the interrupt driver; the
    // monitor's read-only mapping makes the write its to carry out or refuse.
    let (kept, was) = unsafe {
        let was = azos_arch_api::mmio::read64(rd + 0x70);
        azos_arch_api::mmio::write64(rd + 0x70, 0xdead_0000);
        (azos_arch_api::mmio::read64(rd + 0x70) == was, was)
    };
    if kept && ring_count(Kind::MmioRefused) == before + 1 {
        kprintln!("[HYP] its: a write to GICR_PROPBASER from EL1 is dropped and recorded");
    } else {
        kprintln!("[HYP] PROBE FAILED: GICR_PROPBASER kept={} (was {:#x}) or the write was not recorded", kept, was);
    }
    let bad_slot = monitor_call2(azos_hyp_api::CALL_ITS_MAP_VECTOR, 63, gic::LPI_INTID_BASE as u64)[0] as i64;
    let bad_lpi = monitor_call2(azos_hyp_api::CALL_ITS_MAP_VECTOR, 0, 1 << 20)[0] as i64;
    if bad_slot != OK && bad_lpi != OK {
        kprintln!("[HYP] its: a vector on a device never mapped and an LPI outside the table are refused");
    } else {
        kprintln!("[HYP] PROBE FAILED: its_map_vector gave {} / {}", bad_slot, bad_lpi);
    }
    let Some((its, _)) = gic::its_window(0) else {
        kprintln!("[HYP] PROBE FAILED: no ITS in the device tree");
        return;
    };
    if !crate::boot::map_mmio_region(its, 0x1_0000) {
        kprintln!("[HYP] PROBE FAILED: the ITS window will not map");
        return;
    }
    kprintln!("[HYP] its: writing GITS_CBASER from EL1 (must fault)");
    // SAFETY: the probe's purpose is this write; it must not return.
    unsafe { azos_arch_api::mmio::write64(its + 0x80, 0) };
    kprintln!("[HYP] PROBE FAILED: GITS_CBASER was written from EL1");
}

/// A page the pt probe points a table at: not the pool's.
#[cfg(feature = "hyp-pt-probe")]
#[repr(C, align(4096))]
struct PtProbePage([u8; 4096]);
#[cfg(feature = "hyp-pt-probe")]
static mut PT_PROBE_PAGE: PtProbePage = PtProbePage([0; 4096]);

/// Feature `hyp-pt-probe` (the `hyp: R11` rows): words that break a rule, written
/// into a free slot of the kernel root, are refused and recorded: writable and
/// executable, without AF, a table outside the pool, a table of the wrong level,
/// and the slot that leads to the kernel's text. A good word is written and
/// cleared, a stale expectation answers RACED, and a map and an unmap through
/// the funnel work. Then a direct store into a table of the pool, which must
/// fault. Never in a real build.
#[cfg(feature = "hyp-pt-probe")]
fn pt_probe() {
    use azos_arch::mmu::{make_table, pte_fmt::{AF, PXN, UXN}};
    use azos_hyp_api::{Kind, DENIED, INV_KERNEL_TABLES, RACED};
    if monitor_call(CALL_PROBE, 0)[2] & INV_KERNEL_TABLES == 0 {
        kprintln!("[HYP] PROBE FAILED: probe does not report kernel-tables");
    }
    let root = azos_mm::vmm::kernel_pagetable();
    let word_at = |i: usize| unsafe { core::ptr::read_volatile(azos_mm::addr::phys_to_virt(root + i * 8) as *const u64) };
    let Some(free) = (0..512).find(|&i| word_at(i) == 0) else {
        kprintln!("[HYP] PROBE FAILED: the kernel root has no free slot");
        return;
    };
    let entry = (root + free * 8) as u64;
    let set = |slot: u64, expected: u64, new: u64, level: u64| monitor_call_n(CALL_PT_SET, slot, expected, new, level);
    // A 1 GiB block of Device-like memory at the root: valid, inner-shareable, attribute index 1.
    let block = |pa: u64, flags: u64| pa | 1 | AF | 0b11 << 8 | 1 << 2 | flags;
    let page = pa_of(core::ptr::addr_of!(PT_PROBE_PAGE) as usize);
    let text = core::ptr::addr_of!(_text_start) as usize;
    let before = ring_count(Kind::CallRefused);
    let wx = set(entry, 0, block(1 << 32, 0), 2)[0] as i64;
    let no_af = set(entry, 0, block(1 << 32, PXN | UXN) & !AF, 2)[0] as i64;
    let foreign = set(entry, 0, make_table(page as usize), 2)[0] as i64;
    let wrong_level = set(entry, 0, make_table(root), 2)[0] as i64;
    // The leaf that maps the first page of text, with a software bit set: harmless
    // were it written, refused because the slot maps the image.
    let (mut table, mut text_leaf) = (root, None);
    for level in (0..azos_arch::mmu::LEVELS).rev() {
        let slot = table + azos_arch::mmu::vpn(text, level) * 8;
        let w = unsafe { core::ptr::read_volatile(azos_mm::addr::phys_to_virt(slot) as *const u64) };
        if azos_arch::mmu::is_leaf(w, level) { text_leaf = Some((slot as u64, w, level as u64)); break; }
        if !azos_arch::mmu::is_table(w, level) { break; }
        table = azos_arch::mmu::phys_addr(w);
    }
    let image = text_leaf.map_or(OK as i64 + 1, |(slot, w, level)| set(slot, w, w | 1 << 57, level)[0] as i64);
    let refused = ring_count(Kind::CallRefused) - before;
    if [wx, no_af, foreign, wrong_level, image] == [DENIED; 5] && refused == 5 {
        kprintln!("[HYP] pt: words that break a rule are refused and recorded");
    } else {
        kprintln!("[HYP] PROBE FAILED: pt_set refused {:?} and recorded {}", [wx, no_af, foreign, wrong_level, image], refused);
    }
    let good = block(1 << 32, PXN | UXN);
    let wrote = set(entry, 0, good, 2)[0] as i64;
    let raced = set(entry, 0, 0, 2);
    let cleared = set(entry, good, 0, 2)[0] as i64;
    if wrote == OK && raced[0] as i64 == RACED && raced[1] == good && cleared == OK && word_at(free) == 0 {
        kprintln!("[HYP] pt: a good word is written and cleared, a stale expectation is raced");
    } else {
        kprintln!("[HYP] PROBE FAILED: pt_set gave {} / {} / {}", wrote, raced[0] as i64, cleared);
    }
    let va = azos_mm::kstack::first_guard() & !(azos_arch::PAGE_SIZE - 1);
    let kpt = root;
    let mapped = azos_arch::ext::boot_checks::temporary_mapping(
        azos_mm::vmm::map(kpt, va, page as usize, azos_arch_api::PagePerms::KERNEL_RW),
        || azos_mm::vmm::translate(kpt, va) == Some(page as usize),
        || azos_mm::vmm::unmap_kernel(kpt, va),
    ).unwrap_or(false);
    if mapped && azos_mm::vmm::translate(kpt, va).is_none() {
        kprintln!("[HYP] pt: a map and an unmap go through the monitor");
    } else {
        kprintln!("[HYP] PROBE FAILED: the map or the unmap did not take (mapped {})", mapped);
    }
    kprintln!("[HYP] pt: writing a table of the pool from EL1 (must fault)");
    // SAFETY: the probe's purpose is this write; it must not return.
    unsafe { core::ptr::write_volatile(azos_mm::addr::phys_to_virt(root + free * 8) as *mut u64, 0) };
    kprintln!("[HYP] PROBE FAILED: a table of the pool was written from EL1");
}

/// Feature `hyp-secondary-text-probe` (the `hyp: R4` secondary rows): the text
/// write of `hyp-lock-probe`, from the second PE once it is online. Host stage
/// 2 is per PE, so the lock the boot PE made must hold here too.
#[cfg(feature = "hyp-secondary-text-probe")]
fn secondary_text_probe(cpu: usize) {
    if cpu == 1 {
        kprintln!("[HYP] PE 1 is online and writes kernel text next");
        text_write_probe();
    }
}

/// Feature `hyp-secondary-guard-probe`: the boot PE donates a page before the
/// second PE is up (in `lock_ro_data`'s probes)...
#[cfg(feature = "hyp-secondary-guard-probe")]
fn secondary_guard_donate() {
    let page = pa_of(core::ptr::addr_of!(PROBE_PAGE) as usize);
    if monitor_call2(CALL_GUARD_PAGES, page, 1)[0] as i64 == OK {
        kprintln!("[HYP] guard: PE 0 donated the probe page");
    } else {
        kprintln!("[HYP] PROBE FAILED: the probe page was not donated");
    }
}

/// ...and the second PE reads it, which its stage 2 must refuse.
#[cfg(feature = "hyp-secondary-guard-probe")]
fn secondary_guard_probe(cpu: usize) {
    if cpu != 1 {
        return;
    }
    kprintln!("[HYP] guard: PE 1 reading the donated page (must fault)");
    // SAFETY: the probe's purpose is this read; it must not return.
    let b = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PROBE_PAGE) as *const u8) };
    kprintln!("[HYP] PROBE FAILED: PE 1 read the donated page ({:#x})", b);
}

/// Feature `hyp-cpu-on-probe`: eight `CPU_ON`s for PEs that do not exist, from
/// the boot PE before the real ones are started. Firmware refuses each; the
/// monitor must give the slot it set aside back, or the real PEs find none.
#[cfg(feature = "hyp-cpu-on-probe")]
fn cpu_on_probe() {
    const PSCI_CPU_ON_64: u64 = 0xC400_0003;
    let entry = pa_of(_aarch64_secondary_entry as *const () as usize);
    let refused = (0..8u64).filter(|i| (monitor_call_n(PSCI_CPU_ON_64, 0x1_0000_0000 | i << 8, entry, 0, 0)[0] as i64) < 0).count();
    kprintln!("[HYP] cpu_on: {} bogus targets refused", refused);
}
