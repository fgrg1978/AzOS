// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Interrupts are off before the hart id is read. A migration in between would flush the wrong hart.
//! `hstatus.VTW` turns `wfi` into a wait exit. Guest FP stays off (`sstatus.FS`).

use core::mem::size_of;

use azos_arch_api::{Exit as CommonExit, GuestCtx, MmioAccess, MmioDone, GUEST_FRAME_WORDS};

use super::csr::{self, HSTATUS_VTW};
use super::enter::{GuestFrame, SSTATUS_SIE, SSTATUS_SPIE, SSTATUS_SPP};
use super::fault::{self, FaultInsn};
use super::inject::{self, hvip_level, hvip_with, VsIrq};
use super::vscsr::VsCsrs;

pub const VM_HSTATUS: u64 = HSTATUS_VTW;

/// 4 bytes. `wfi` has no compressed form.
const WFI_LEN: u8 = 4;

const NO_HART: u64 = u64::MAX;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VcpuState {
    pub frame: GuestFrame,
    pub vs: VsCsrs,
    /// Hart this vCPU last ran on. That hart may still cache its translations.
    pub last_hart: u64,
    /// Guest `time` is host `time` plus this. Paused time is subtracted so the vCPUs agree.
    pub htimedelta: u64,
    /// Guest interrupt file this vCPU holds on `last_hart`, numbered from 1. 0 means none.
    pub vsfile: u64,
}

const _: () = assert!(
    size_of::<VcpuState>() <= size_of::<[u64; GUEST_FRAME_WORDS]>()
        && core::mem::align_of::<VcpuState>() <= core::mem::align_of::<u64>()
);

pub fn load(ctx: &GuestCtx) -> VcpuState {
    // SAFETY: `VcpuState` is plain `repr(C)` words that fit the array. All-zero is a valid state.
    unsafe { core::ptr::read(ctx.frame.as_ptr() as *const VcpuState) }
}

pub fn store(ctx: &mut GuestCtx, st: &VcpuState) {
    // SAFETY: as in [`load`]; `ctx.frame` is exclusively borrowed.
    unsafe { core::ptr::write(ctx.frame.as_mut_ptr() as *mut VcpuState, *st) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prepared {
    /// This vCPU has not run on the current hart since the tables changed.
    pub flush: bool,
}

/// Sign-extend `lb`, `lh`, and `lw`. Zero-extend the rest.
pub const fn load_value(value: u64, size: u8, signed: bool) -> u64 {
    if size >= 8 {
        return value;
    }
    let bits = size as u32 * 8;
    let v = value & ((1u64 << bits) - 1);
    if signed && v >> (bits - 1) & 1 != 0 { v | (u64::MAX << bits) } else { v }
}

/// `MmioAccess` carries no sign bit. The sign is still in `htinst`.
fn complete_mmio(f: &mut GuestFrame, done: MmioDone) {
    let a = done.access;
    if !a.write && a.reg != 0 && (a.reg as usize) < f.gpr.len() {
        let signed = matches!(fault::decode_htinst(f.htinst), FaultInsn::Mem(m) if m.signed);
        f.gpr[a.reg as usize] = load_value(done.value, a.size, signed);
    }
    f.skip_insn(a.insn_len);
}

pub fn begin(st: &mut VcpuState, ctx: &mut GuestCtx, hart: u64) -> Prepared {
    if !ctx.started {
        st.frame = GuestFrame::new(ctx.entry_pc, VM_HSTATUS);
        st.frame.gpr[10] = ctx.vcpu as u64;
        st.frame.gpr[11] = ctx.entry_arg;
        st.vs = VsCsrs::reset();
        st.last_hart = NO_HART;
        st.htimedelta = 0;
        st.vsfile = 0;
    }
    // `htimedelta` is in counts of `time`, the skip in the host clock's ticks.
    st.htimedelta = st.htimedelta.wrapping_sub(azos_arch_api::clock_scale::COUNTER.to_counter().apply(ctx.time_skip));
    if let Some(done) = ctx.completed.take() {
        complete_mmio(&mut st.frame, done);
    }
    st.vs.hvip = lines_to_hvip(st.vs.hvip, ctx.irqs);
    let flush = st.last_hart != hart;
    st.last_hart = hart;
    Prepared { flush }
}

/// Software, once raised, stays until the guest clears it. Timer and external follow their lines.
pub const fn lines_to_hvip(hvip: u64, irqs: u64) -> u64 {
    let mut h = hvip;
    if irqs & csr::VSSIP != 0 {
        h = hvip_with(h, VsIrq::Software);
    }
    h = hvip_level(h, VsIrq::Timer, irqs & csr::VSTIP != 0);
    hvip_level(h, VsIrq::External, irqs & csr::VSEIP != 0)
}

pub fn finish(st: &mut VcpuState, ctx: &mut GuestCtx) -> CommonExit {
    let f = &mut st.frame;
    let raw = azos_arch_api::RawExit { code: f.scause, info: [f.stval, f.htval, f.htinst, f.hstatus] };
    let exit = super::decode_common(&raw);
    match exit {
        // `wfi` was answered by sleeping. Step past it.
        CommonExit::Wait => f.skip_insn(WFI_LEN),
        // Finished in `begin` on the next entry, after the device model answers. A store hands its value over now.
        CommonExit::Mmio(MmioAccess { write: true, reg, .. }) => {
            ctx.mmio_value = if reg == 0 { 0 } else { f.gpr[reg as usize & 31] };
        }
        // Run the same instruction again. Drop the trap's leftover bits.
        CommonExit::HostInterrupt => f.rearm(),
        _ => {}
    }
    exit
}

/// The guest's own exception behind an exit the monitor does not serve: `(cause, stval)`.
/// A delegated cause still arrives here when firmware redirected it to HS-mode.
/// A virtual-instruction trap is an instruction this machine does not have.
fn guest_trap(f: &GuestFrame) -> Option<(u64, u64)> {
    match f.scause {
        csr::EXC_VIRTUAL_INSTRUCTION => {
            (!cfg!(feature = "canary-guest-illegal-fatal")).then_some((csr::EXC_ILLEGAL_INSTRUCTION, f.stval))
        }
        c if c < 64 && csr::HEDELEG_GUEST >> c & 1 != 0 => Some((c, f.stval)),
        _ => None,
    }
}

/// Trap into VS-mode, as the hart does for a delegated exception.
fn trap_into_guest(st: &mut VcpuState, cause: u64, stval: u64) {
    let (f, vs) = (&mut st.frame, &mut st.vs);
    let from_vs = f.sstatus & SSTATUS_SPP != 0;
    let was_on = vs.vsstatus & SSTATUS_SIE != 0;
    vs.vsstatus &= !(SSTATUS_SIE | SSTATUS_SPIE | SSTATUS_SPP);
    vs.vsstatus |= if was_on { SSTATUS_SPIE } else { 0 } | if from_vs { SSTATUS_SPP } else { 0 };
    (vs.vsepc, vs.vscause, vs.vstval) = (f.sepc, cause, stval);
    // An exception enters at the base in either `vstvec` mode.
    f.sepc = vs.vstvec & !3;
    f.sstatus |= SSTATUS_SPP;
    f.rearm();
}

pub trait Hart {
    fn irqs_off(&mut self) -> bool;
    fn irqs_restore(&mut self, were_on: bool);
    /// Names the hart the guest runs on only while interrupts are off.
    fn hart_id(&mut self) -> u64;
    /// GEILEN. 0 means none, or guest files are not wired.
    fn guest_files(&mut self) -> u32 {
        0
    }
    /// Note that `vcpu` ([`vcpu_tag`]) enters on `hart` now, and return who did before it. 0: unknown.
    fn swap_vcpu(&mut self, hart: u64, vcpu: u64) -> u64 {
        let _ = (hart, vcpu);
        0
    }
    /// `clear` drops the previous owner's state, then the `msi` identities are pending.
    fn file_enter(&mut self, gei: u32, clear: bool, msi: u64) {
        let _ = (gei, clear, msi);
    }
    /// While the guest waits, an identity in its file has to reach the host.
    fn file_exit(&mut self, gei: u32, waits: bool) {
        let _ = (gei, waits);
    }
    /// Same contract as [`run`].
    ///
    /// # Safety
    /// As [`run`].
    unsafe fn run(&mut self, st: &mut VcpuState, hgatp: u64, vmid: u16, flush: bool);

    /// The 16 bits at guest virtual `gva`, fetched as an execute access at the privilege `hstatus.SPVP` names. `None` if the guest cannot read them.
    ///
    /// # Safety
    /// As [`run`], right after it returned: the guest's `hgatp` and `vsatp` are still loaded, and `hstatus` is the guest's exit value.
    unsafe fn fetch16(&mut self, gva: u64, hstatus: u64) -> Option<u16> {
        let _ = (gva, hstatus);
        None
    }
}

/// The guest instruction at `pc`: 16 bits, or 32 when the low two say so.
fn fetch_insn<H: Hart>(h: &mut H, pc: u64, hstatus: u64) -> Option<u32> {
    // SAFETY: the guest has just exited, so its translation is still loaded.
    unsafe {
        let lo = u32::from(h.fetch16(pc, hstatus)?);
        if lo & 3 != 3 {
            return Some(lo);
        }
        let hi = u32::from(h.fetch16(pc.checked_add(2)?, hstatus)?);
        Some(lo | hi << 16)
    }
}

/// A hart may leave `htinst` at 0 on a load or store fault, or `stval` at 0 on a virtual-instruction trap. The instruction is read back from the guest.
fn fill_trap_info<H: Hart>(h: &mut H, f: &mut GuestFrame) {
    let mem = matches!(f.scause, csr::EXC_LOAD_GUEST_PAGE_FAULT | csr::EXC_STORE_GUEST_PAGE_FAULT) && f.htinst == 0;
    let virt = f.scause == csr::EXC_VIRTUAL_INSTRUCTION && f.stval == 0;
    if !mem && !virt {
        return;
    }
    let Some(insn) = fetch_insn(h, f.sepc, f.hstatus) else { return };
    if mem {
        f.htinst = fault::htinst_of(insn);
    } else {
        f.stval = u64::from(insn);
    }
}

/// Never 0.
fn vcpu_tag(ctx: &GuestCtx) -> u64 {
    1 << 63 | u64::from(ctx.vmid) << 8 | u64::from(ctx.vcpu)
}

/// The hart id is read with interrupts off, so `last_hart` is the hart the guest actually ran on.
///
/// # Safety
/// As [`run`].
pub unsafe fn enter_vcpu<H: Hart>(h: &mut H, ctx: &mut GuestCtx, hgatp: u64) -> CommonExit {
    let irqs_were_on = h.irqs_off();
    let mut st = load(ctx);
    let hart = h.hart_id();
    // Refuse before touching the vCPU, so it can still run on the hart that holds its file.
    if st.vsfile != 0 && st.last_hart != hart {
        h.irqs_restore(irqs_were_on);
        return CommonExit::InvalidState;
    }
    let mut prep = begin(&mut st, ctx, hart);
    // The vCPUs of a VM share its VMID, and each one's kernel tags its address spaces as if the hart were its own.
    let me = vcpu_tag(ctx);
    prep.flush |= h.swap_vcpu(hart, me) != me && !cfg!(feature = "canary-guest-tlb-shared");
    let exit = enter_loop(h, &mut st, ctx, hart, hgatp, prep);
    store(ctx, &st);
    h.irqs_restore(irqs_were_on);
    exit
}

fn enter_loop<H: Hart>(
    h: &mut H,
    st: &mut VcpuState,
    ctx: &mut GuestCtx,
    hart: u64,
    hgatp: u64,
    prep: Prepared,
) -> CommonExit {
    let mut msi = inject::msi_bits(ctx.irqs);
    let mut flush = prep.flush;
    let mut clear = false;
    let mut adopted = false;
    loop {
        if st.vsfile == 0 && msi != 0 {
            // A line only a file can present. The guest is using the IMSIC.
            match bind_file(h, st, ctx, hart) {
                Some(()) => clear = true,
                None => return CommonExit::InvalidState,
            }
        }
        let gei = st.vsfile as u32;
        if gei != 0 {
            h.file_enter(gei, core::mem::take(&mut clear), core::mem::take(&mut msi));
        }
        // SAFETY: the caller's contract.
        unsafe { h.run(st, hgatp, ctx.vmid, flush) };
        flush = false;
        fill_trap_info(h, &mut st.frame);
        let exit = finish(st, ctx);
        if gei != 0 {
            h.file_exit(gei, matches!(exit, CommonExit::Wait));
        }
        let first_reach = matches!(exit, CommonExit::Other(csr::EXC_VIRTUAL_INSTRUCTION))
            && st.vsfile == 0
            && !adopted
            && inject::adoptable(st.frame.stval);
        if first_reach && bind_file(h, st, ctx, hart).is_some() {
            adopted = true;
            clear = true;
            msi = inject::msi_bits(ctx.irqs);
            st.frame.rearm();
            continue;
        }
        if let (CommonExit::Other(_), Some((cause, stval))) = (exit, guest_trap(&st.frame)) {
            trap_into_guest(st, cause, stval);
            // Out to the monitor's loop, which looks at a stop before it enters again.
            return CommonExit::HostInterrupt;
        }
        return exit;
    }
}

fn bind_file<H: Hart>(h: &mut H, st: &mut VcpuState, ctx: &GuestCtx, hart: u64) -> Option<()> {
    if h.guest_files() == 0 {
        return None;
    }
    let gei = inject::FILES.bind(hart as usize, ctx.s2.root, ctx.vcpu).ok()?;
    st.vsfile = gei as u64;
    st.frame.hstatus = inject::hstatus_with_vgein(st.frame.hstatus, gei);
    Some(())
}

#[cfg(target_arch = "riscv64")]
pub struct Csr;

/// Per hart: the [`vcpu_tag`] that entered on it last.
#[cfg(target_arch = "riscv64")]
static LAST_VCPU: [core::sync::atomic::AtomicU64; azos_limits::NR_CPUS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; azos_limits::NR_CPUS];

#[cfg(target_arch = "riscv64")]
impl Hart for Csr {
    fn swap_vcpu(&mut self, hart: u64, vcpu: u64) -> u64 {
        // Only this hart touches its word, with interrupts off.
        LAST_VCPU.get(hart as usize).map_or(0, |w| w.swap(vcpu, core::sync::atomic::Ordering::Relaxed))
    }
    fn irqs_off(&mut self) -> bool {
        csr_clear_sie()
    }
    fn irqs_restore(&mut self, were_on: bool) {
        if were_on {
            csr_set_sie();
        }
    }
    fn hart_id(&mut self) -> u64 {
        crate::cpu::hart_id() as u64
    }
    fn guest_files(&mut self) -> u32 {
        if inject::wiring().guest_ids == 0 {
            return 0;
        }
        let hart = crate::cpu::hart_id();
        if let Some(n) = inject::FILES.geilen(hart) {
            return n;
        }
        // SAFETY: a guest is being entered, so H is available, and interrupts are off.
        let n = unsafe { inject::geilen_probe() };
        inject::FILES.set_geilen(hart, n);
        if n > 0 {
            // Cause 12. The kernel trap vector hands it to `sgei_take`.
            // SAFETY: as above; the handler exists in every build that has a monitor to enter a guest.
            unsafe { inject::sgei_enable() };
        }
        n
    }
    fn file_enter(&mut self, gei: u32, clear: bool, msi: u64) {
        let ids = clear.then_some(inject::wiring().guest_ids);
        // SAFETY: `gei` was bound on this hart. Interrupts are off. Nothing else owns `vsiselect` until [`run`].
        unsafe {
            inject::file_disarm(gei);
            crate::irq::imsic::vs_prepare(gei, ids, msi);
        }
    }
    fn file_exit(&mut self, gei: u32, waits: bool) {
        if waits {
            // SAFETY: as in [`Self::file_enter`].
            unsafe { inject::file_arm(gei) };
        }
    }
    unsafe fn run(&mut self, st: &mut VcpuState, hgatp: u64, vmid: u16, flush: bool) {
        // SAFETY: the caller's contract.
        unsafe { run(st, hgatp, vmid, flush) }
    }
    unsafe fn fetch16(&mut self, gva: u64, hstatus: u64) -> Option<u16> {
        // SAFETY: the caller's contract: the guest's `hgatp` and `vsatp` are loaded.
        u16::try_from(unsafe { azos_hv_fetch16(gva, hstatus) }).ok()
    }
}

/// `hlvx.hu a0, (a0)`. Hand-encoded: the assembler has no `h` feature.
#[cfg(target_arch = "riscv64")]
const HLVX_HU_A0: u32 = 0x6430_4073 | 10 << 15 | 10 << 7;

// A trap on the load returns -1. `stvec`, `hstatus`, and `sstatus` come back as found. Interrupts are already off (`run`'s contract).
#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    ".pushsection .text.azos_hv_fetch16, \"ax\"",
    ".globl azos_hv_fetch16",
    ".p2align 2",
    "azos_hv_fetch16:",
    "    csrr   t3, sstatus",
    "    csrr   t1, stvec",
    "    la     t0, 1f",
    "    csrw   stvec, t0",
    "    csrrw  t4, hstatus, a1",
    "    .word  {hlvx}",
    "2:",
    "    csrw   hstatus, t4",
    "    csrw   stvec, t1",
    "    csrw   sstatus, t3",
    "    ret",
    ".p2align 2",
    "1:",
    "    li     a0, -1",
    "    la     t0, 2b",
    "    csrw   sepc, t0",
    "    sret",
    ".popsection",
    hlvx = const HLVX_HU_A0,
);

#[cfg(target_arch = "riscv64")]
unsafe extern "C" {
    fn azos_hv_fetch16(gva: u64, hstatus: u64) -> u64;
}

/// # Safety
///
/// H is available. `hgatp` names a live G-stage root. `sstatus.SIE` is clear.
#[cfg(target_arch = "riscv64")]
unsafe fn run(st: &mut VcpuState, hgatp: u64, vmid: u16, flush: bool) {
    use super::{enter, gstage, probe, vscsr::{write_ctl, VmCtl}};
    use gstage::Fence;

    let caps = inject::caps(st.vsfile != 0);

    // The guest's CSRs are live from the load until the save. Nothing else may read `scounteren` in that window.
    let (counteren, envcfg) = (read_csr_scounteren(), read_csr_senvcfg());
    // SAFETY: the caller's contract; the hart is H-capable, `ctl` names its VM.
    unsafe {
        VmCtl::new(hgatp, st.htimedelta, caps).load_with(|a, v| write_ctl(a, v));
        let fence = gstage::fence_for(flush, vmid, probe::vmid_bits_cached(), gstage::MAX_VMID);
        gstage::issue(fence);
        // The guest's own tables may have changed under this VMID, on the hart it last ran on.
        if fence != Fence::Skip {
            gstage::hfence_vvma_all();
        }
        st.vs.restore(caps);
        enter::enter(&mut st.frame);
        st.vs.save(caps);
    }
    write_csr_scounteren(counteren);
    write_csr_senvcfg(envcfg);
}

#[cfg(target_arch = "riscv64")]
fn csr_clear_sie() -> bool {
    let old: u64;
    // SAFETY: clears `sstatus.SIE` and returns the old `sstatus`.
    unsafe { core::arch::asm!("csrrci {o}, sstatus, 2", o = out(reg) old, options(nostack)) };
    old & 2 != 0
}

#[cfg(target_arch = "riscv64")]
fn csr_set_sie() {
    // SAFETY: re-enables the interrupts `csr_clear_sie` found enabled.
    unsafe { core::arch::asm!("csrsi sstatus, 2", options(nostack)) };
}

#[cfg(target_arch = "riscv64")]
fn read_csr_scounteren() -> u64 {
    let v: u64;
    // SAFETY: a CSR read.
    unsafe { core::arch::asm!("csrr {v}, {a}", v = out(reg) v, a = const csr::SCOUNTEREN, options(nomem, nostack)) };
    v
}

#[cfg(target_arch = "riscv64")]
fn write_csr_scounteren(v: u64) {
    // SAFETY: a CSR write of the value read before the guest ran.
    unsafe { core::arch::asm!("csrw {a}, {v}", v = in(reg) v, a = const csr::SCOUNTEREN, options(nomem, nostack)) };
}

#[cfg(target_arch = "riscv64")]
fn read_csr_senvcfg() -> u64 {
    let v: u64;
    // SAFETY: a CSR read.
    unsafe { core::arch::asm!("csrr {v}, {a}", v = out(reg) v, a = const csr::SENVCFG, options(nomem, nostack)) };
    v
}

#[cfg(target_arch = "riscv64")]
fn write_csr_senvcfg(v: u64) {
    // SAFETY: a CSR write of the value read before the guest ran.
    unsafe { core::arch::asm!("csrw {a}, {v}", v = in(reg) v, a = const csr::SENVCFG, options(nomem, nostack)) };
}
