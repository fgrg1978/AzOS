// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! INIT-SIPI-SIPI through a real-mode trampoline below 1 MiB (`ext/ap_trampoline.S`).
//! The image map names the loader's frames. It is not a fixed physical window.

#![cfg(target_arch = "x86_64")]

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use azos_arch_api::{BootTable, BootToken, HartStartError};

use crate::irq::encode;
use crate::mmu::{fill_image_map, image_phys, ImageMapError, KERNEL_VA_OFFSET};
use crate::firmware::platform::platform;

core::arch::global_asm!(
    include_str!("ext/ap_trampoline.S"),
    off_cr0 = const core::mem::offset_of!(ApBoot, cr0),
    off_cr3 = const core::mem::offset_of!(ApBoot, cr3),
    off_cr4 = const core::mem::offset_of!(ApBoot, cr4),
    off_efer = const core::mem::offset_of!(ApBoot, efer),
    off_gdtr = const core::mem::offset_of!(ApBoot, gdtr),
    off_idtr = const core::mem::offset_of!(ApBoot, idtr),
    off_cs = const core::mem::offset_of!(ApBoot, cs),
    off_ss = const core::mem::offset_of!(ApBoot, ss),
    off_entry = const core::mem::offset_of!(ApBoot, entry),
    off_arg = const core::mem::offset_of!(ApBoot, arg),
    off_ack = const core::mem::offset_of!(ApBoot, ack),
    options(att_syntax)
);

unsafe extern "C" {
    static x86_ap_trampoline_start: u8;
    static x86_ap_trampoline_end: u8;
    // Inside the copied page. `install` patches these.
    static x86_ap_tr_gdtr: u8;
    static x86_ap_tr_far32: u8;
    static x86_ap_tr_far64: u8;
    static x86_ap_tr_cr3: u8;
    static x86_ap_tr_la57: u8;
    static x86_ap_gdt: u8;
    static x86_ap_start32: u8;
    static x86_ap_start64: u8;
}

/// Layout read by `ext/ap_trampoline.S`. `gdtr`/`idtr` hold the 10-byte image in the first bytes.
#[repr(C, align(16))]
pub struct ApBoot {
    pub cr0: AtomicU64,
    pub cr3: AtomicU64,
    pub cr4: AtomicU64,
    pub efer: AtomicU64,
    pub gdtr: [AtomicU64; 2],
    pub idtr: [AtomicU64; 2],
    pub cs: AtomicU64,
    pub ss: AtomicU64,
    pub entry: AtomicU64,
    pub arg: AtomicU64,
    /// `arg + 1` once the AP has read the block. 0 while pending.
    pub ack: AtomicU64,
}

#[unsafe(no_mangle)]
pub static X86_AP_BOOT: ApBoot = ApBoot {
    cr0: AtomicU64::new(0),
    cr3: AtomicU64::new(0),
    cr4: AtomicU64::new(0),
    efer: AtomicU64::new(0),
    gdtr: [AtomicU64::new(0), AtomicU64::new(0)],
    idtr: [AtomicU64::new(0), AtomicU64::new(0)],
    cs: AtomicU64::new(0),
    ss: AtomicU64::new(0),
    entry: AtomicU64::new(0),
    arg: AtomicU64::new(0),
    ack: AtomicU64::new(0),
};

/// Far-return stack. `X86_AP_STACK_TOP` is the end.
#[repr(C, align(16))]
pub struct ApStack(pub [u64; 8]);
#[unsafe(no_mangle)]
pub static X86_AP_STACK: BootTable<ApStack> = BootTable::new(ApStack([0; 8]));
core::arch::global_asm!(
    ".pushsection .data.x86_ap_stack_top, \"aw\"",
    ".balign 8",
    ".globl X86_AP_STACK_TOP",
    ".set X86_AP_STACK_TOP, X86_AP_STACK + 64",
    ".popsection",
);

#[repr(C, align(4096))]
pub struct PageTable(pub [u64; 512]);

/// The 32-bit stage reads these. The CPU sets A bits.
#[unsafe(no_mangle)]
pub static X86_AP_PML4: BootTable<PageTable> = BootTable::new(PageTable([0; 512]));
#[unsafe(no_mangle)]
pub static X86_AP_PDPT: BootTable<PageTable> = BootTable::new(PageTable([0; 512]));
#[unsafe(no_mangle)]
pub static X86_AP_PD: BootTable<PageTable> = BootTable::new(PageTable([0; 512]));
/// [`KERNEL_VA_OFFSET`] slot. Its image GiB names [`X86_IMAGE_PD`].
#[unsafe(no_mangle)]
pub static X86_AP_PDPT_HI: BootTable<PageTable> = BootTable::new(PageTable([0; 512]));
/// Used when the boot CPU has LA57 set. Sits above [`X86_AP_PML4`].
#[unsafe(no_mangle)]
pub static X86_AP_PML5: BootTable<PageTable> = BootTable::new(PageTable([0; 512]));

/// One table per 2 MiB of image, plus one when the start is not 2 MiB-aligned.
pub const IMAGE_PT_PAGES: usize = (azos_limits::X86_IMAGE_MAX_MIB as usize).div_ceil(2) + 1;

/// Image's first GiB. Limine boots on it, and every AP reuses it.
#[unsafe(no_mangle)]
pub static X86_IMAGE_PD: BootTable<PageTable> = BootTable::new(PageTable([0; 512]));
#[repr(C, align(4096))]
pub struct ImageTables(pub [[u64; 512]; IMAGE_PT_PAGES]);
#[unsafe(no_mangle)]
pub static X86_IMAGE_PTS: BootTable<ImageTables> = BootTable::new(ImageTables([[0; 512]; IMAGE_PT_PAGES]));

/// Limine already built it. `install` must not rebuild it under that CPU.
static IMAGE_MAP_BUILT: AtomicBool = AtomicBool::new(false);

const PTE_P: u64 = 1;
const PTE_RW: u64 = 1 << 1;
const PTE_PS: u64 = 1 << 7;
const FOUR_GIB: u64 = 1 << 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InstallError {
    /// No RAM page below 1 MiB is free of boot information.
    NoTrampolinePage,
    /// The 32-bit stage loads CR3 with a 32-bit move.
    TablesAbove4GiB,
    /// Larger than `X86_IMAGE_MAX_MIB`, or outside the first GiB of its window.
    Image(ImageMapError),
    /// Another holder has the boot tables' token.
    TablesHeld,
}

/// Image address through the slide [`crate::mmu::image_phys`] recorded.
#[inline]
fn pa_of<T>(p: *const T) -> u64 {
    image_phys(p as u64)
}

/// Physical address of the directory. Later calls return the one already built.
/// Called once the slide ([`crate::mmu::set_image_slide`]) is recorded. `held` keeps every other writer out, and no CPU loads the
/// map before this answered.
pub fn build_image_map(held: &mut BootToken, start: usize, end: usize) -> Result<u64, InstallError> {
    let pa = pa_of(X86_IMAGE_PD.as_ptr());
    if IMAGE_MAP_BUILT.load(Ordering::Acquire) {
        return Ok(pa);
    }
    let pts_pa = pa_of(X86_IMAGE_PTS.as_ptr());
    let tables_pa = |k: usize| pts_pa + (k * core::mem::size_of::<PageTable>()) as u64;
    let (pd, pts) = held.pair(&X86_IMAGE_PD, &X86_IMAGE_PTS).ok_or(InstallError::TablesHeld)?;
    fill_image_map(&mut pd.0, &mut pts.0, tables_pa, start as u64, end as u64, crate::mmu::image_slide())
        .map_err(InstallError::Image)?;
    if pa >= FOUR_GIB || tables_pa(IMAGE_PT_PAGES - 1) >= FOUR_GIB {
        return Err(InstallError::TablesAbove4GiB);
    }
    IMAGE_MAP_BUILT.store(true, Ordering::Release);
    Ok(pa)
}

/// # Safety
/// Boot CPU, from `firmware_table`, after `firmware::platform::discover`, no AP
/// started; `[image_start, image_end)` is the kernel image (kernel virtual
/// addresses). The trampoline page is written through the direct map (boot
/// tables map PA 0..4 GiB there).
pub unsafe fn install(image_start: usize, image_end: usize) -> Result<u64, InstallError> {
    let tramp = platform().trampoline_pa.ok_or(InstallError::NoTrampolinePage)?;
    let mut held = BootToken::take().ok_or(InstallError::TablesHeld)?;
    let held = &mut held;
    let pml4 = pa_of(X86_AP_PML4.as_ptr());
    let pdpt = pa_of(X86_AP_PDPT.as_ptr());
    let pdpt_hi = pa_of(X86_AP_PDPT_HI.as_ptr());
    let pd = pa_of(X86_AP_PD.as_ptr());
    let pml5 = pa_of(X86_AP_PML5.as_ptr());
    let image_pd = build_image_map(held, image_start, image_end)?;
    if [pml4, pdpt, pdpt_hi, pd, pml5].iter().any(|&pa| pa >= FOUR_GIB) {
        return Err(InstallError::TablesAbove4GiB);
    }
    let kva = KERNEL_VA_OFFSET as usize;
    let table = |pa: u64| pa | PTE_P | PTE_RW;
    // 1:1 first GiB for the trampoline page. The high slot names the image directory.
    // Under LA57 both PML5 slots name this PML4.
    let root = X86_AP_PML4.get_mut(held);
    root.0[0] = table(pdpt);
    root.0[crate::mmu::vpn(kva, 3)] = table(pdpt_hi);
    let top = X86_AP_PML5.get_mut(held);
    top.0[0] = table(pml4);
    top.0[crate::mmu::vpn(kva, 4)] = table(pml4);
    X86_AP_PDPT.get_mut(held).0[0] = table(pd);
    X86_AP_PDPT_HI.get_mut(held).0[crate::mmu::vpn(kva, 2)] = table(image_pd);
    for (i, e) in X86_AP_PD.get_mut(held).0.iter_mut().enumerate() {
        *e = ((i as u64) << 21) | PTE_P | PTE_RW | PTE_PS;
    }
    // SAFETY: the caller's contract: no AP runs; the trampoline page is RAM below 1 MiB that only this CPU writes.
    unsafe {
        // Stage code is position independent. The parameters name this page and these tables.
        let src = &raw const x86_ap_trampoline_start;
        let len = (&raw const x86_ap_trampoline_end) as usize - src as usize;
        let dst = (tramp + crate::mmu::DIRECT_MAP_BASE) as usize as *mut u8;
        core::ptr::copy_nonoverlapping(src, dst, len);
        let off = |sym: *const u8| sym as usize - src as usize;
        let put32 = |sym: *const u8, v: u32| (dst.add(off(sym)) as *mut u32).write_unaligned(v);
        let here = |sym: *const u8| tramp as u32 + off(sym) as u32;
        // Far-jump selectors stay in the stub. These are the offsets, CR3, and the LA57 flag.
        put32((&raw const x86_ap_tr_gdtr).add(2), here(&raw const x86_ap_gdt));
        put32(&raw const x86_ap_tr_far32, here(&raw const x86_ap_start32));
        put32(&raw const x86_ap_tr_far64, here(&raw const x86_ap_start64));
        let la57 = read_cr4() & (1 << 12) != 0;
        put32(&raw const x86_ap_tr_cr3, if la57 { pml5 } else { pml4 } as u32);
        put32(&raw const x86_ap_tr_la57, la57 as u32);
    }
    Ok(tramp)
}

fn read_cr0() -> u64 {
    let v: u64;
    // SAFETY: reading a control register at CPL0.
    unsafe { core::arch::asm!("mov {}, cr0", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}
fn read_cr3() -> u64 {
    let v: u64;
    // SAFETY: as above.
    unsafe { core::arch::asm!("mov {}, cr3", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}
fn read_cr4() -> u64 {
    let v: u64;
    // SAFETY: as above.
    unsafe { core::arch::asm!("mov {}, cr4", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

fn publish(entry: usize, arg: usize) {
    let b = &X86_AP_BOOT;
    let (mut gdtr, mut idtr) = ([0u64; 2], [0u64; 2]);
    let (cs, ss): (u16, u16);
    // SAFETY: sgdt/sidt store 10 bytes into the 16-byte buffers; segment
    // register reads have no side effect.
    unsafe {
        core::arch::asm!("sgdt [{}]", in(reg) gdtr.as_mut_ptr(), options(nostack, preserves_flags));
        core::arch::asm!("sidt [{}]", in(reg) idtr.as_mut_ptr(), options(nostack, preserves_flags));
        core::arch::asm!("mov {0:x}, cs", "mov {1:x}, ss", out(reg) cs, out(reg) ss, options(nomem, nostack, preserves_flags));
    }
    b.cr0.store(read_cr0(), Ordering::Relaxed);
    // CR4.PCIDE may only be set with CR3[11:0] clear.
    b.cr3.store(read_cr3() & !0xFFF, Ordering::Relaxed);
    b.cr4.store(read_cr4(), Ordering::Relaxed);
    b.efer.store(crate::cpu::rdmsr(0xC000_0080), Ordering::Relaxed);
    for i in 0..2 {
        b.gdtr[i].store(gdtr[i], Ordering::Relaxed);
        b.idtr[i].store(idtr[i], Ordering::Relaxed);
    }
    b.cs.store(cs as u64, Ordering::Relaxed);
    b.ss.store(ss as u64, Ordering::Relaxed);
    b.entry.store(entry as u64, Ordering::Relaxed);
    b.arg.store(arg as u64, Ordering::Relaxed);
    // Release: the fields above are visible before ack == 0 and before the IPI.
    b.ack.store(0, Ordering::Release);
}

fn acked(arg: usize) -> bool {
    X86_AP_BOOT.ack.load(Ordering::Acquire) == arg as u64 + 1
}

fn send_init(apic_id: u32) -> bool {
    let sent = crate::irq::apic::send_raw(apic_id, encode::icr_init());
    if sent {
        crate::irq::apic::send_raw(apic_id, encode::icr_init_deassert());
    }
    sent
}

/// Waiting for a STARTUP since [`prepare_starts`], whose delay has passed. Boot CPU only.
static RESET: [AtomicBool; azos_limits::NR_CPUS] = [const { AtomicBool::new(false) }; azos_limits::NR_CPUS];

/// INIT for every CPU below `cpus` but this one, then one wait for all of them: [`hart_start`] is left with the STARTUP, microseconds each.
/// The STARTUPs stay one at a time, because the CPUs share [`X86_AP_BOOT`] and its stack.
pub fn prepare_starts(cpus: usize) {
    let p = platform();
    if p.trampoline_pa.is_none() {
        return;
    }
    let me = crate::irq::apic::id();
    let mut any = false;
    for (cpu, reset) in RESET.iter().enumerate().take(cpus).skip(1) {
        if p.apic_id(cpu).is_some_and(|id| id != me && send_init(id)) {
            reset.store(true, Ordering::Relaxed);
            any = true;
        }
    }
    if any {
        crate::timer::udelay(azos_limits::X86_AP_INIT_DELAY_US);
    }
}

/// `true` once the AP has read the block, `false` after `us` microseconds.
fn wait_ack(arg: usize, us: u64) -> bool {
    let deadline = crate::timer::tsc_after_us(us);
    loop {
        if acked(arg) {
            return true;
        }
        if crate::cpu::rdtsc() >= deadline {
            return false;
        }
        core::hint::spin_loop();
    }
}

/// INIT unless [`prepare_starts`] sent it, then up to two STARTUPs. `%rdi = arg`, no stack. The entry sets its own.
pub fn hart_start(cpu: usize, entry: usize, arg: usize) -> Result<(), HartStartError> {
    let p = platform();
    let apic_id = p.apic_id(cpu).ok_or(HartStartError::InvalidHartId)?;
    if cpu == 0 || apic_id == crate::irq::apic::id() {
        return Err(HartStartError::AlreadyOn);
    }
    let page = p.trampoline_pa.ok_or(HartStartError::Other(-2))?;
    let sipi = encode::icr_sipi(page).ok_or(HartStartError::Other(-2))?;
    publish(entry, arg);

    // Once: a CPU that ran since needs its own INIT.
    if !RESET.get(cpu).is_some_and(|r| r.swap(false, Ordering::Relaxed)) {
        if !send_init(apic_id) {
            return Err(HartStartError::Denied);
        }
        crate::timer::udelay(azos_limits::X86_AP_INIT_DELAY_US);
    }
    for _ in 0..2 {
        crate::irq::apic::send_raw(apic_id, sipi);
        if wait_ack(arg, azos_limits::X86_AP_SIPI_DELAY_US) {
            return Ok(());
        }
    }
    if wait_ack(arg, azos_limits::X86_AP_START_TIMEOUT_MS.saturating_mul(1000)) {
        return Ok(());
    }
    Err(HartStartError::Other(-3))
}

/// What `azos_cpu_save_run` returns when the CPU comes back through the resume entry.
/// HLT, MWAIT and C-states keep architectural state. Only this stop, and S3, drop it.
pub const RESUMED: isize = isize::MAX;

/// Callee-saved registers, the stack pointer, and CR3, in the order `azos_cpu_save_run` stores them.
#[repr(C, align(16))]
pub struct SaveArea {
    /// 1 from the save until the resume entry takes it, or the saving call returns.
    pub pending: AtomicU64,
    pub rbx: u64,
    pub rbp: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rsp: u64,
    pub cr3: u64,
}

// Nine words, 16-byte aligned.
const _: () = assert!(core::mem::size_of::<SaveArea>() == 80);
const _: () = assert!(core::mem::offset_of!(SaveArea, rbx) == 8);
const _: () = assert!(core::mem::offset_of!(SaveArea, cr3) == 64);

impl SaveArea {
    pub const EMPTY: SaveArea = SaveArea {
        pending: AtomicU64::new(0), rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0, rsp: 0, cr3: 0,
    };
}

/// Set just before the halt. Cleared when the CPU is back.
static PARKED: [AtomicBool; azos_limits::NR_CPUS] = [const { AtomicBool::new(false) }; azos_limits::NR_CPUS];

azos_common::ro_hook! {
    static RESUME_HOOK: fn(usize);
}
static SAVE_SLOTS: core::sync::atomic::AtomicPtr<SaveArea> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
static SAVE_COUNT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// `hook` redoes interrupt and timer state after the CPU is back. `slots` is one [`SaveArea`] per CPU, given for good.
pub fn set_resume(hook: fn(usize), slots: &'static mut [SaveArea]) {
    SAVE_SLOTS.store(slots.as_mut_ptr(), Ordering::Release);
    SAVE_COUNT.store(slots.len(), Ordering::Release);
    RESUME_HOOK.set(hook);
}

fn slot(cpu: usize) -> Option<*mut SaveArea> {
    if cpu < SAVE_COUNT.load(Ordering::Acquire) {
        Some(SAVE_SLOTS.load(Ordering::Acquire).wrapping_add(cpu))
    } else {
        None
    }
}

/// Taken once (`pending` cleared), or null. Asked after this CPU's tables are loaded.
pub fn resume_area(cpu: usize) -> *mut SaveArea {
    match slot(cpu) {
        // SAFETY: `slot` returned a valid area.
        Some(a) if unsafe { &(*a).pending }.swap(0, Ordering::AcqRel) != 0 => a,
        _ => core::ptr::null_mut(),
    }
}

unsafe extern "C" {
    fn azos_cpu_save_run(area: *mut SaveArea, finisher: extern "C" fn(usize) -> isize, arg: usize) -> isize;
}

/// Never returns. A stop cannot fail on x86_64.
extern "C" fn finish_cpu_park(cpu: usize) -> isize {
    if let Some(p) = PARKED.get(cpu) {
        p.store(true, Ordering::Release);
    }
    loop {
        // SAFETY: interrupts are off; the CPU waits for INIT.
        unsafe { core::arch::asm!("cli", "hlt", options(nomem, nostack)) };
    }
}

/// Returns [`RESUMED`] once [`hart_start`] brings the CPU back, and then runs on from here.
///
/// # Safety
/// The CPU's queues drained and its timers moved (`azos_sched::smp`); the
/// resume hook set.
pub unsafe fn stop_current() -> isize {
    // percpu-hint: the hotplug stop runs in the pinned offline thread with interrupts off (smp::offline_thread masks first)
    let cpu = crate::cpu::percpu_id();
    let Some(area) = slot(cpu) else { return -1 };
    let flags = crate::cpu::rflags();
    crate::cpu::cli();
    // Before the save: VMX root would block the INIT that parks the CPU, and CR4.VMXE would come back on resume.
    #[cfg(target_os = "none")]
    crate::hv::leave_this_cpu();
    #[cfg(target_os = "none")]
    crate::ext::mce::release(cpu);
    // SAFETY: `slot` returned this CPU's own area.
    unsafe { (*area).pending.store(1, Ordering::Release) };
    // SAFETY: `area` is this CPU's own slot; the asm stores into it only.
    let r = unsafe { azos_cpu_save_run(area, finish_cpu_park, cpu) };
    // SAFETY: as above.
    unsafe { (*area).pending.store(0, Ordering::Relaxed) };
    if r == RESUMED {
        if let Some(p) = PARKED.get(cpu) {
            p.store(false, Ordering::Release);
        }
        if let Some(f) = RESUME_HOOK.get() {
            f(cpu);
        }
    }
    if flags & (1 << 9) != 0 {
        crate::cpu::sti();
    }
    r
}

pub fn cpu_parked(cpu: usize) -> bool {
    PARKED.get(cpu).is_some_and(|p| p.load(Ordering::Acquire))
}

/// Wait-for-SIPI via INIT. `false` if the APIC id is unknown or out of reach.
pub fn park_init(cpu: usize) -> bool {
    platform().apic_id(cpu).is_some_and(send_init)
}

/// APIC id known, and the trampoline page [`hart_start`] needs is present.
pub fn cpu_stop_available(cpu: usize) -> bool {
    let p = platform();
    p.apic_id(cpu).is_some() && p.trampoline_pa.is_some()
}
