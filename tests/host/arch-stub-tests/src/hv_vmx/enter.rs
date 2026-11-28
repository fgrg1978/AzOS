// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;
use azos_arch::hv::apic::{ApicEvent, Gp, LocalApic};
use azos_arch::hv::cpuid::Leaf;
use azos_arch::hv::ept;
use azos_arch::hv::npt::GuestAccess;
use azos_arch::hv::probe::SvmCaps;
use azos_arch::hv::mmio::{GuestMem, Mode, OFF_INSN_BYTES, OFF_INSN_LEN};
use azos_arch::hv::serve::{mov_to_cr4, Env, Served, VcpuState};
use azos_arch::hv::svm::{code, ctl, efer, off, GuestRegs, Vmcb};
use azos_arch::hv::vcpu::{self, Claim, Machine, Ran, VcpuMem, VmHost, VmInfo, PAGE};
use azos_arch::hv::vmx::{Controls, Extra, HostState, MsrEntry, Site, VmxCpu, VmxRegs};
use azos_arch::mmu::TableMem;
use azos_arch_api::{Exit, GuestCtx, MmioAccess, MmioDone, Stage2Root};
use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};
use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard};

const FP_BYTES: usize = 832;
const ENTRY: u64 = 0x20_0000;
const DEVICE: u64 = 0x1000_1000;
/// The entry keeps its slots and per-CPU records in statics.
static LOCK: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// ── the kernel ──────────────────────────────────────────────────────

#[derive(Default)]
struct Apic {
    pending: Option<u8>,
    acked: Vec<u8>,
    events: VecDeque<ApicEvent>,
}

impl LocalApic for Apic {
    fn msr_read(&mut self, _msr: u32, _tsc: u64) -> Result<u64, Gp> {
        Err(Gp)
    }
    fn msr_write(&mut self, _msr: u32, _val: u64, _tsc: u64) -> Result<(), Gp> {
        Err(Gp)
    }
    fn tick(&mut self, _tsc: u64) {}
    fn pending(&self) -> Option<u8> {
        self.pending
    }
    fn ack(&mut self) -> Option<u8> {
        let v = self.pending.take();
        self.acked.extend(v);
        v
    }
    fn take_event(&mut self) -> Option<ApicEvent> {
        self.events.pop_front()
    }
    fn has_work(&self) -> bool {
        self.pending.is_some()
    }
    fn next_deadline(&self) -> Option<u64> {
        None
    }
    fn init_reset(&mut self) {}
    fn owns_mmio(&self, _gpa: u64) -> bool {
        false
    }
    fn mmio_read(&mut self, _gpa: u64, _size: u8, _tsc: u64) -> u32 {
        0
    }
    fn mmio_write(&mut self, _gpa: u64, _size: u8, _val: u32, _tsc: u64) {}
}

struct Host {
    apic: Mutex<Apic>,
    pages: Mutex<Vec<(u64, usize)>>,
    vcpus: u8,
}

impl Host {
    fn new(vcpus: u8) -> Host {
        Host { apic: Mutex::new(Apic::default()), pages: Mutex::new(Vec::new()), vcpus }
    }
}

fn layout(pages: usize) -> Layout {
    Layout::from_size_align(pages * PAGE, PAGE).unwrap()
}

impl Drop for Host {
    fn drop(&mut self) {
        for (pa, n) in self.pages.get_mut().unwrap().drain(..) {
            // SAFETY: allocated by `alloc_pages` with the same layout, not freed since.
            unsafe { dealloc(pa as *mut u8, layout(n)) };
        }
    }
}

impl VmHost for Host {
    fn alloc_pages(&self, pages: usize) -> Option<u64> {
        // SAFETY: a non-zero, page-aligned layout.
        let p = unsafe { alloc_zeroed(layout(pages)) };
        if p.is_null() {
            return None;
        }
        self.pages.lock().unwrap().push((p as u64, pages));
        Some(p as u64)
    }
    fn free_pages(&self, pa: u64, pages: usize) {
        self.pages.lock().unwrap().retain(|(p, _)| *p != pa);
        // SAFETY: as in `Drop`.
        unsafe { dealloc(pa as *mut u8, layout(pages)) };
    }
    fn vm_info(&self, _vmid: u16) -> Option<VmInfo> {
        Some(VmInfo { vcpus: self.vcpus, tsc_khz: 2_000_000, apic_khz: 100_000 })
    }
    fn reset_vm(&self, vmid: u16) -> Option<VmInfo> {
        self.vm_info(vmid)
    }
    fn with_apic(&self, _vmid: u16, _vcpu: u8, f: &mut dyn FnMut(&mut dyn LocalApic)) -> bool {
        f(&mut *self.apic.lock().unwrap());
        true
    }
    fn raise_lines(&self, _vmid: u16, _lines: u64) {}
    fn release_vm(&self, _vmid: u16) {}
}

/// Guest-physical tables in host memory (pa = host address).
struct Tables(Vec<u64>);

impl Tables {
    fn frame(&mut self) -> usize {
        // SAFETY: a non-zero, page-aligned layout; freed in `Drop`.
        let p = unsafe { alloc_zeroed(layout(1)) };
        if p.is_null() {
            handle_alloc_error(layout(1));
        }
        self.0.push(p as u64);
        p as usize
    }
}

impl Drop for Tables {
    fn drop(&mut self) {
        for p in self.0.drain(..) {
            // SAFETY: allocated by `frame`, freed once.
            unsafe { dealloc(p as *mut u8, layout(1)) };
        }
    }
}

impl TableMem for Tables {
    fn read(&self, table: usize, idx: usize) -> u64 {
        // SAFETY: `table` is a frame of this set.
        unsafe { *(table as *const u64).add(idx) }
    }
    fn write(&mut self, table: usize, idx: usize, word: u64) {
        // SAFETY: as `read`.
        unsafe { *(table as *mut u64).add(idx) = word }
    }
    fn alloc_table(&mut self) -> Option<usize> {
        Some(self.frame())
    }
}

// ── the CPU ─────────────────────────────────────────────────────────

/// A step of the guest: it runs when the entry does, sees and changes the
/// VMCS the entry filled and the registers, and says whether the
/// instruction worked.
type Step = Box<dyn FnOnce(&mut Vmcs, &mut VmxRegs) -> bool>;

struct Cpu {
    vmcs: Vmcs,
    steps: VecDeque<Step>,
    log: Vec<String>,
    launched: Vec<bool>,
    cr2: u64,
    dr6: u64,
    extra: *mut Extra,
    lists: Vec<([MsrEntry; 5], [MsrEntry; 5])>,
    refuse_load: bool,
    /// What the hardware does to the entry's side page during the next run.
    hook: Option<Box<dyn FnOnce(&mut Extra)>>,
    invept_ok: bool,
    invvpid_ok: bool,
}

impl Cpu {
    fn new() -> Cpu {
        Cpu {
            vmcs: Vmcs::default(),
            steps: VecDeque::new(),
            log: Vec::new(),
            launched: Vec::new(),
            cr2: 0xC0DE,
            dr6: 0xFFFF_0FF0,
            extra: core::ptr::null_mut(),
            lists: Vec::new(),
            refuse_load: false,
            hook: None,
            invept_ok: true,
            invvpid_ok: true,
        }
    }
    fn hook(&mut self, f: impl FnOnce(&mut Extra) + 'static) {
        self.hook = Some(Box::new(f));
    }
    fn then(&mut self, f: impl FnOnce(&mut Vmcs, &mut VmxRegs) -> bool + 'static) -> &mut Cpu {
        self.steps.push_back(Box::new(f));
        self
    }
}

impl VmcsIo for Cpu {
    fn read(&mut self, field: u32) -> u64 {
        self.vmcs.read(field)
    }
    fn write(&mut self, field: u32, value: u64) {
        self.vmcs.write(field, value)
    }
}

impl VmxCpu for Cpu {
    fn host_state(&mut self) -> HostState {
        HostState { rip: 0xFFFF_8000_0000_1234, cr3: 0x1000, ..HostState::default() }
    }
    fn rdmsr(&mut self, msr: u32) -> u64 {
        0xAA00_0000_0000 | msr as u64
    }
    fn cr2(&mut self) -> u64 {
        self.cr2
    }
    fn set_cr2(&mut self, v: u64) {
        self.log.push(format!("cr2={v:#x}"));
        self.cr2 = v;
    }
    fn dr6(&mut self) -> u64 {
        self.dr6
    }
    fn set_dr6(&mut self, v: u64) {
        self.log.push(format!("dr6={v:#x}"));
        self.dr6 = v;
    }
    fn vmclear(&mut self, pa: u64) -> bool {
        self.log.push(format!("vmclear {}", pa != 0));
        self.vmcs = Vmcs::default();
        true
    }
    fn vmptrld(&mut self, _pa: u64) -> bool {
        self.log.push("vmptrld".into());
        !self.refuse_load
    }
    fn invept(&mut self, single: bool, eptp: u64) -> bool {
        self.log.push(format!("invept {} {eptp:#x}", if single { "single" } else { "all" }));
        self.invept_ok
    }
    fn invvpid(&mut self, single: bool, vpid: u16) -> bool {
        self.log.push(format!("invvpid {} {vpid}", if single { "single" } else { "all" }));
        self.invvpid_ok
    }
    fn enter(&mut self, regs: &mut VmxRegs, launched: bool) -> bool {
        self.log.push(format!("enter {launched}"));
        self.launched.push(launched);
        // SAFETY: the test machine set it to the vCPU's `Extra` before the run;
        // this plays the hardware, which reads and writes it behind the entry's back.
        let x = unsafe { &mut *self.extra };
        self.lists.push((x.guest, x.host));
        if let Some(h) = self.hook.take() {
            h(x);
        }
        let step = self.steps.pop_front().expect("the guest ran out of script");
        let ok = step(&mut self.vmcs, regs);
        if !ok {
            self.vmcs.f.insert(field::INSN_ERROR, 7);
        }
        ok
    }
    fn after_exit(&mut self) {
        self.log.push("after_exit".into());
    }
    fn take_nmi(&mut self) {
        self.log.push("nmi".into());
    }
    fn take_machine_check(&mut self) {
        self.log.push("mc".into());
    }
    fn io_failed(&mut self) -> bool {
        false
    }
}

fn intel(leaf: u32, _sub: u32) -> Leaf {
    match leaf {
        0 => Leaf { eax: 0x1B, ebx: 0x756E_6547, ecx: 0x6C65_746E, edx: 0x4965_6E69 },
        1 => Leaf { eax: 0x000606A6, ebx: 0x0010_0800, ecx: 0x7FFE_FBFF, edx: 0xBFEB_FBFF },
        _ => Leaf { eax: 0, ebx: 0, ecx: 0, edx: 0 },
    }
}

/// Host memory at its own address, as the tests lay out guest frames.
fn read_raw(pa: u64, buf: &mut [u8]) -> bool {
    // SAFETY: the tests only name addresses of their own frames.
    unsafe { core::ptr::copy_nonoverlapping(pa as *const u8, buf.as_mut_ptr(), buf.len()) };
    true
}

struct M {
    cpu: Cpu,
    k: Controls,
    at: usize,
    pku: bool,
}

impl M {
    fn new() -> M {
        M { cpu: Cpu::new(), k: ctls(), at: 0, pku: false }
    }
}

impl Machine for M {
    fn cpu(&self) -> usize {
        self.at
    }
    fn host_tsc(&self) -> u64 {
        1_000_000
    }
    fn ticks_to_tsc(&self, ticks: u64) -> u64 {
        ticks
    }
    fn host_cpuid(&self, leaf: u32, sub: u32) -> Leaf {
        let l = intel(leaf, sub);
        // CPUID.(EAX=7,ECX=0):ECX bit 3 is PKU.
        if self.pku && (leaf, sub) == (7, 0) { Leaf { ecx: l.ecx | 1 << 3, ..l } } else { l }
    }
    fn svm_caps(&self) -> SvmCaps {
        vmx::svm_caps()
    }
    fn fp_bytes(&self) -> usize {
        FP_BYTES
    }
    fn extra_pages(&self) -> usize {
        vmx::EXTRA_PAGES
    }
    fn read_phys(&self, pa: u64, buf: &mut [u8]) -> bool {
        read_raw(pa, buf)
    }
    fn map(&self, pa: u64) -> *mut u8 {
        pa as *mut u8
    }
    fn vmrun(&mut self, v: &mut VcpuMem, fp: *mut u8, _xcr0: u64, cpu: usize, claim: &Claim) -> Ran {
        let extra = vcpu::extra_offset(FP_BYTES) - vcpu::fp_offset();
        let pa = v.run.pa + (vcpu::fp_offset() + extra) as u64;
        let site = Site { vmcs_pa: pa, extra_pa: pa + PAGE as u64, msr_bitmap_pa: 0x7000 };
        // SAFETY: the vCPU's pages end with the two extra pages (`extra_pages`).
        let x = unsafe { &mut *(fp.add(extra + PAGE) as *mut Extra) };
        self.cpu.extra = x;
        vmx::run(&mut self.cpu, &self.k, &site, v, x, claim, cpu, &read_raw);
        Ran::Done
    }
}

fn ctls() -> Controls {
    Controls {
        revision: 1,
        pin: 0x1_0001 | vmx::bits::PIN_EXTERNAL_INTERRUPT | vmx::bits::PIN_NMI | vmx::bits::PIN_VIRTUAL_NMI,
        proc: vmx::bits::PROC_HLT | vmx::bits::PROC_SECONDARY | vmx::bits::PROC_MSR_BITMAPS,
        proc2: vmx::bits::PROC2_EPT | vmx::bits::PROC2_UNRESTRICTED_GUEST | vmx::bits::PROC2_VPID,
        exit: 0x36DFE,
        entry: 0x11FB,
        vpid: true,
        invvpid_single: true,
        invept_single: true,
        ept_ad: false,
        cr0_forced: 1 << 5,
        cr0_fixed1: 0xFFFF_FFFF,
        cr4_forced: 1 << 13,
        cr4_fixed1: 0x0037_77FF,
    }
}

/// A one-vCPU VM: EPT with the code page at `ENTRY`, a machine with the
/// script, a context starting at `ENTRY` with `DEVICE` in EBX.
struct Rig {
    host: Host,
    m: M,
    ctx: GuestCtx,
    _mem: Tables,
    vmid: u16,
}

impl Rig {
    fn new(vmid: u16, code: &[u8]) -> Rig {
        Rig::with_vcpus(vmid, 1, code)
    }

    fn with_vcpus(vmid: u16, vcpus: u8, code: &[u8]) -> Rig {
        let (mem, ctx) = guest(vmid, code);
        Rig { host: Host::new(vcpus), m: M::new(), ctx, _mem: mem, vmid }
    }

    fn enter(&mut self) -> Exit {
        vcpu::enter(&mut self.m, &self.host, &mut self.ctx)
    }

    /// The vCPU's state image, after at least one entry.
    fn img(&self) -> &VcpuMem {
        // SAFETY: `frame[0]` is the address of the vCPU's `VcpuMem`, set on the first entry.
        unsafe { &*(self.ctx.frame[0] as *const VcpuMem) }
    }
}

fn guest(vmid: u16, code: &[u8]) -> (Tables, GuestCtx) {
    let mut mem = Tables(vec![]);
    let root = mem.frame();
    let page = mem.frame();
    // SAFETY: `page` is a fresh frame of PAGE bytes.
    unsafe { core::ptr::copy_nonoverlapping(code.as_ptr(), page as *mut u8, code.len()) };
    ept::map(&mut mem, root, ENTRY as usize, page, GuestAccess::RX).unwrap();
    let s2 = Stage2Root { root: root as u64, aux: ept::LEVELS as u64 };
    (mem, GuestCtx::new(s2, vmid, 0, ENTRY, DEVICE))
}

impl Drop for Rig {
    fn drop(&mut self) {
        azos_arch::hv::vcpu::slots_release(&self.host, self.ctx.s2.root);
        let _ = self.vmid;
    }
}

fn exit_with(v: &mut Vmcs, reason: u32, q: u64, ilen: u64) {
    v.f.insert(field::EXIT_REASON, reason as u64);
    v.f.insert(field::EXIT_QUALIFICATION, q);
    v.f.insert(field::EXIT_INSN_LEN, ilen);
}

#[test]
fn the_boot_cpu_starts_in_pvh_state_and_its_cpuid_is_answered_without_leaving() {
    let _g = serial();
    let mut r = Rig::new(1, &[0x0F, 0xA2, 0xF4]);
    r.m.cpu
        .then(|v, regs| {
            // First entry: the protocol's state, EBX = the start info (our DEVICE value here).
            assert_eq!(v.get(field::GUEST_RIP), ENTRY);
            assert_eq!(regs.g.rbx, DEVICE);
            assert_eq!(v.get(field::GUEST_CS_AR), 0xC09B);
            assert_eq!(v.get(field::EPT_POINTER) & 0x3F, 3 << 3 | 6, "4-level write-back");
            exit_with(v, reason::CPUID, 0, 2);
            true
        })
        .then(|v, regs| {
            // The service answered CPUID(0) and stepped past it, no exit to the monitor.
            assert_eq!(v.get(field::GUEST_RIP), ENTRY + 2);
            assert_ne!(regs.rax, 0, "CPUID leaf 0 has a maximum leaf");
            exit_with(v, reason::HLT, 0, 1);
            true
        });
    assert_eq!(r.enter(), Exit::Wait);
    // Two entries, both launches of a freshly cleared VMCS, the VMCS cleared after each.
    assert_eq!(r.m.cpu.launched, vec![false, false]);
    let l = &r.m.cpu.log;
    assert_eq!(l.iter().filter(|s| s.starts_with("vmclear")).count(), 4, "before and after each entry: {l:?}");
    assert_eq!(l.last().unwrap(), "vmclear true", "inactive before the thread can move");
    // The first entry flushes (a start asks for it), with the VM's EPT root and VPID.
    let eptp = r.m.cpu.log.iter().find(|s| s.starts_with("invept")).unwrap().clone();
    assert!(eptp.starts_with("invept single 0x"), "{eptp}");
    assert!(r.m.cpu.log.contains(&format!("invvpid single {}", r.vmid)));
    // Only the first: the second entry has nothing stale to flush.
    assert_eq!(r.m.cpu.log.iter().filter(|s| s.starts_with("invept")).count(), 1);
}

#[test]
fn a_device_access_in_the_ept_is_decoded_from_guest_memory_and_completed() {
    let _g = serial();
    // mov eax, [ebx] (32-bit protected mode); hlt.
    let mut r = Rig::new(1, &[0x8B, 0x03, 0xF4]);
    r.m.cpu
        .then(|v, _| {
            // A read of an unmapped page: EPT violation, final address, nothing present.
            exit_with(v, reason::EPT_VIOLATION, 1 | 1 << 7 | 1 << 8, 0);
            v.f.insert(field::GUEST_PHYS_ADDR, DEVICE);
            true
        })
        .then(|v, regs| {
            // The monitor's answer reached EAX and the guest is past the instruction.
            assert_eq!(regs.rax, 0xCAFE);
            assert_eq!(v.get(field::GUEST_RIP), ENTRY + 2);
            exit_with(v, reason::HLT, 0, 1);
            true
        });
    let access = MmioAccess { gpa: DEVICE, size: 4, write: false, reg: 0, insn_len: 2 };
    assert_eq!(r.enter(), Exit::Mmio(access));
    r.ctx.completed = Some(MmioDone { access, value: 0xCAFE });
    assert_eq!(r.enter(), Exit::Wait);
}

#[test]
fn a_device_access_in_a_larger_vm_is_decoded_from_the_bytes_the_entry_recorded() {
    let _g = serial();
    // SVM's decode assist hands the service the instruction; VMX has none, so the
    // entry reads the bytes itself: without them a VM of two vCPUs cannot
    // emulate a device access at all (the service reads memory only for one vCPU).
    // mov [ebx], eax (store EAX); hlt.
    let mut r = Rig::with_vcpus(1, 2, &[0x89, 0x03, 0xF4]);
    r.m.cpu
        .then(|v, regs| {
            regs.rax = 0x1122_3344;
            exit_with(v, reason::EPT_VIOLATION, 1 << 1 | 1 << 7 | 1 << 8, 0);
            v.f.insert(field::GUEST_PHYS_ADDR, DEVICE);
            true
        })
        .then(|v, _| {
            assert_eq!(v.get(field::GUEST_RIP), ENTRY + 2);
            exit_with(v, reason::HLT, 0, 1);
            true
        });
    let access = MmioAccess { gpa: DEVICE, size: 4, write: true, reg: 0, insn_len: 2 };
    // The store's value is the register's, delivered with the exit.
    assert_eq!(r.enter(), Exit::Mmio(access));
    assert_eq!(r.ctx.mmio_value, 0x1122_3344);
    r.ctx.completed = Some(MmioDone { access, value: 0 });
    assert_eq!(r.enter(), Exit::Wait);
}

#[test]
fn only_a_data_access_to_unmapped_memory_has_its_bytes_recorded() {
    let _g = serial();
    let mut r = Rig::with_vcpus(1, 2, &[0x89, 0x03, 0xF4]);
    let insn_len = |r: &Rig| r.img().vmcb.rd8(azos_arch::hv::mmio::OFF_INSN_LEN);
    r.m.cpu
        .then(|v, _| {
            // A permission fault on mapped memory: nothing to decode.
            exit_with(v, reason::EPT_VIOLATION, 1 << 1 | 1 << 3 | 1 << 5 | 1 << 7 | 1 << 8, 0);
            v.f.insert(field::GUEST_PHYS_ADDR, ENTRY);
            true
        })
        .then(|v, _| {
            // A fetch from unmapped memory.
            exit_with(v, reason::EPT_VIOLATION, 1 << 2 | 1 << 7 | 1 << 8, 0);
            v.f.insert(field::GUEST_PHYS_ADDR, DEVICE);
            true
        })
        .then(|v, _| {
            // The guest's own page-table walk faulted.
            exit_with(v, reason::EPT_VIOLATION, 1 << 1 | 1 << 7, 0);
            v.f.insert(field::GUEST_PHYS_ADDR, DEVICE);
            true
        });
    for _ in 0..3 {
        assert!(matches!(r.enter(), Exit::Fault { .. }));
        assert_eq!(insn_len(&r), 0);
    }
}

#[test]
fn a_fault_on_mapped_memory_is_the_monitors() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    r.m.cpu.then(|v, _| {
        // A write to the read-only code page: present (readable and executable entry).
        exit_with(v, reason::EPT_VIOLATION, 1 << 1 | 1 << 3 | 1 << 5 | 1 << 7 | 1 << 8, 0);
        v.f.insert(field::GUEST_PHYS_ADDR, ENTRY);
        true
    });
    assert_eq!(r.enter(), Exit::Fault { gpa: ENTRY, access: azos_arch_api::StageAccess::Write });
}

#[test]
fn a_port_nobody_serves_is_an_empty_bus() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xEC, 0xF4]);
    r.m.cpu
        .then(|v, _| {
            // `in al, dx` on port 0x3F8: size 1, IN.
            exit_with(v, reason::IO_INSTRUCTION, 1 << 3 | 0x3F8 << 16, 1);
            true
        })
        .then(|v, regs| {
            assert_eq!(v.get(field::GUEST_RIP), ENTRY + 1);
            assert_eq!(regs.rax & 0xFF, 0xFF, "an IN from nothing reads all ones");
            exit_with(v, reason::HLT, 0, 1);
            true
        });
    assert_eq!(r.enter(), Exit::Wait);
}

#[test]
fn an_interrupt_waits_for_the_window_then_goes_in() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    r.host.apic.lock().unwrap().pending = Some(0x41);
    r.m.cpu
        .then(|v, _| {
            // IF is clear in the PVH state: the vector cannot go in, the window is asked for.
            assert_eq!(v.get(field::ENTRY_INT_INFO), 0);
            assert_ne!(v.get(field::PROC_BASED) & vmx::bits::PROC_INTERRUPT_WINDOW as u64, 0);
            // The guest enables interrupts, and the window opens.
            v.f.insert(field::GUEST_RFLAGS, 0x202);
            exit_with(v, reason::INTERRUPT_WINDOW, 0, 0);
            true
        })
        .then(|v, _| {
            assert_eq!(v.get(field::ENTRY_INT_INFO), 1 << 31 | 0x41);
            assert_eq!(v.get(field::PROC_BASED) & vmx::bits::PROC_INTERRUPT_WINDOW as u64, 0, "withdrawn");
            exit_with(v, reason::HLT, 0, 1);
            true
        });
    assert_eq!(r.enter(), Exit::Wait);
    assert_eq!(r.host.apic.lock().unwrap().acked, vec![0x41]);
    assert!(!r.img().vmcb.event_queued(), "the injected event went in with the entry");
}

#[test]
fn an_exit_that_interrupts_event_delivery_does_not_lose_the_event() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    r.host.apic.lock().unwrap().pending = Some(0x50);
    r.m.cpu
        .then(|v, _| {
            v.f.insert(field::GUEST_RFLAGS, 0x202);
            exit_with(v, reason::INTERRUPT_WINDOW, 0, 0);
            true
        })
        .then(|v, _| {
            // The vector went in, and delivering it faulted in the EPT (the stack page).
            assert_eq!(v.get(field::ENTRY_INT_INFO), 1 << 31 | 0x50);
            v.f.insert(field::IDT_VECTORING_INFO, 1 << 31 | 0x50);
            exit_with(v, reason::EPT_VIOLATION, 1 << 1 | 1 << 7 | 1 << 8, 0);
            v.f.insert(field::GUEST_PHYS_ADDR, 0x7000);
            true
        });
    // A write to unmapped memory by an instruction that is not a store: the monitor gets the fault.
    assert_eq!(r.enter(), Exit::Fault { gpa: 0x7000, access: azos_arch_api::StageAccess::Write });
    // The event is queued for the next entry.
    assert_eq!(r.img().vmcb.rd32(off::EVENT_INJ), 1 << 31 | 0x50);
}

#[test]
fn a_physical_nmi_is_run_by_the_host_and_an_interrupt_is_left_for_it() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    r.m.cpu
        .then(|v, _| {
            exit_with(v, reason::EXCEPTION_NMI, 0, 0);
            v.f.insert(field::EXIT_INT_INFO, 1 << 31 | 2 << 8 | 2);
            true
        })
        .then(|v, _| {
            exit_with(v, reason::EXTERNAL_INTERRUPT, 0, 0);
            true
        });
    assert_eq!(r.enter(), Exit::HostInterrupt);
    assert_eq!(r.m.cpu.log.iter().filter(|s| *s == "nmi").count(), 1);
    let n = r.m.cpu.log.iter().position(|s| s == "nmi").unwrap();
    assert_eq!(r.m.cpu.log[n - 1], "after_exit", "the descriptor tables are back before the handler runs");
    assert_eq!(r.enter(), Exit::HostInterrupt);
    assert_eq!(r.m.cpu.log.iter().filter(|s| *s == "nmi").count(), 1, "an external interrupt is not an NMI");
}

fn exception_exit(v: &mut Vmcs, info: u32, q: u64, ilen: u64) {
    exit_with(v, reason::EXCEPTION_NMI, q, ilen);
    v.f.insert(field::EXIT_INT_INFO, (1 << 31 | info) as u64);
}

fn mc_runs(c: &Cpu) -> usize {
    c.log.iter().filter(|s| *s == "mc").count()
}

#[test]
fn a_machine_check_exit_runs_the_host_handler_after_the_tables_are_back() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    r.m.cpu.then(|v, _| {
        exception_exit(v, 3 << 8 | 18, 0, 0);
        true
    });
    assert_eq!(r.enter(), Exit::Other(0x52));
    assert_eq!(mc_runs(&r.m.cpu), 1);
    let n = r.m.cpu.log.iter().position(|s| s == "mc").unwrap();
    assert_eq!(r.m.cpu.log[n - 1], "after_exit", "the descriptor tables are back before the handler runs");
}

#[test]
fn a_machine_check_during_entry_runs_the_host_handler_and_other_failures_do_not() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    r.m.cpu.then(|v, _| {
        exit_with(v, reason::MACHINE_CHECK_ENTRY | reason::ENTRY_FAILURE, 0, 0);
        true
    });
    r.enter();
    assert_eq!(mc_runs(&r.m.cpu), 1);
    let mut r = Rig::new(1, &[0xF4]);
    r.m.cpu.then(|v, _| {
        exit_with(v, reason::INVALID_GUEST_STATE | reason::ENTRY_FAILURE, 2, 0);
        true
    });
    r.enter();
    assert_eq!(mc_runs(&r.m.cpu), 0);
}

#[test]
fn only_a_machine_check_exception_runs_the_host_handler() {
    let _g = serial();
    for info in [3 << 8 | 1, 1 << 11 | 3 << 8 | 17, 3 << 8 | 14, 2 << 8 | 2, 4 << 8 | 18, 6 << 8 | 18] {
        let mut r = Rig::new(1, &[0xF4]);
        r.m.cpu
            .then(move |v, _| {
                exception_exit(v, info, 0, 0);
                true
            })
            .then(|v, _| {
                exit_with(v, reason::HLT, 0, 1);
                true
            });
        r.enter();
        assert_eq!(mc_runs(&r.m.cpu), 0, "info {info:#x}");
    }
}

fn dr6_writes(c: &Cpu) -> Vec<&str> {
    c.log.iter().filter(|s| s.starts_with("dr6=")).map(|s| s.as_str()).collect()
}

#[test]
fn a_debug_trap_merges_its_cause_into_dr6_and_is_reflected_to_the_guest() {
    let _g = serial();
    let mut r = Rig::new(1, &[0x90, 0xF4]);
    r.m.cpu.dr6 = 0xFFFF_1FF3;
    r.m.cpu
        .then(|v, _| {
            assert_eq!(v.get(field::EXCEPTION_BITMAP), 1 << 1 | 1 << 17 | 1 << 18, "#DB, #AC and #MC exit");
            // A single step: a trap, RIP already past the instruction; BS in the qualification.
            exception_exit(v, 3 << 8 | 1, 1 << 14, 0);
            v.f.insert(field::GUEST_RIP, ENTRY + 1);
            true
        })
        .then(|v, _| {
            assert_eq!(v.get(field::GUEST_RIP), ENTRY + 1);
            assert_eq!(v.get(field::ENTRY_INT_INFO), 1 << 31 | 3 << 8 | 1, "#DB back to the guest");
            exit_with(v, reason::HLT, 0, 1);
            true
        });
    assert_eq!(r.enter(), Exit::Wait);
    assert_eq!(dr6_writes(&r.m.cpu), ["dr6=0xffff4ff0"], "B0-B3 and bit 12 cleared, BS set");
    assert_eq!(r.img().run.dr[4], vmx::dr6_after_db(0xFFFF_1FF3, 1 << 14), "the vCPU keeps the DR6 its guest sees");
}

#[test]
fn an_icebp_is_reflected_after_the_instruction() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF1, 0xF4]);
    r.m.cpu
        .then(|v, _| {
            exception_exit(v, 5 << 8 | 1, 0, 1);
            true
        })
        .then(|v, _| {
            assert_eq!(v.get(field::GUEST_RIP), ENTRY + 1, "the #DB of ICEBP is a trap after it");
            assert_eq!(v.get(field::ENTRY_INT_INFO), 1 << 31 | 3 << 8 | 1);
            exit_with(v, reason::HLT, 0, 1);
            true
        });
    assert_eq!(r.enter(), Exit::Wait);
    assert_eq!(dr6_writes(&r.m.cpu), ["dr6=0xffff0ff0"]);
}

#[test]
fn an_alignment_check_is_reflected_and_no_other_exit_touches_dr6() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    r.m.cpu
        .then(|v, _| {
            exception_exit(v, 1 << 11 | 3 << 8 | 17, 0, 0);
            true
        })
        .then(|v, _| {
            assert_eq!(v.get(field::GUEST_RIP), ENTRY, "a fault: RIP at the instruction");
            assert_eq!(v.get(field::ENTRY_INT_INFO), 1 << 31 | 1 << 11 | 3 << 8 | 17, "#AC back, error code 0");
            assert_eq!(v.get(field::ENTRY_ERROR_CODE), 0);
            exit_with(v, reason::HLT, 0, 1);
            true
        });
    assert_eq!(r.enter(), Exit::Wait);
    assert_eq!(dr6_writes(&r.m.cpu), Vec::<&str>::new());
}

#[test]
fn cr8_is_emulated_without_leaving_the_entry() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    r.m.cpu
        .then(|v, regs| {
            // mov cr8, rcx: CR8 is the vLAPIC's task priority class.
            regs.g.rcx = 5;
            v.f.insert(field::GUEST_RIP, ENTRY + 0x10);
            exit_with(v, reason::CR_ACCESS, 8 | 1 << 8, 3);
            true
        })
        .then(|v, regs| {
            // Still the same VMCS, resumed past the instruction; now mov rdx, cr8.
            assert_eq!(v.get(field::GUEST_RIP), ENTRY + 0x13);
            assert_eq!(regs.g.rdx, 0);
            exit_with(v, reason::CR_ACCESS, 8 | 1 << 4 | 2 << 8, 3);
            true
        })
        .then(|v, regs| {
            assert_eq!(v.get(field::GUEST_RIP), ENTRY + 0x16);
            assert_eq!(regs.g.rdx, 5);
            exit_with(v, reason::HLT, 0, 1);
            true
        });
    assert_eq!(r.enter(), Exit::Wait);
    assert_eq!(r.m.cpu.launched, vec![false, true, true], "one VMLAUNCH, then VMRESUME on the same VMCS");
    assert_eq!(r.m.cpu.log.iter().filter(|s| s.starts_with("vmptrld")).count(), 1);
}

#[test]
fn a_cr_access_nothing_serves_ends_the_vcpu_visibly() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    // mov cr0, rax clearing a forced bit: control register 0, MOV to CR.
    r.m.cpu.then(|v, _| {
        exit_with(v, reason::CR_ACCESS, 0, 3);
        true
    });
    assert_eq!(r.enter(), Exit::Other(vmx::OTHER_BASE + reason::CR_ACCESS as u64));
}

#[test]
fn a_refusal_by_the_cpu_is_an_invalid_state_and_leaves_the_vmcs_clear() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    r.m.cpu.then(|_, _| false);
    assert_eq!(r.enter(), Exit::InvalidState);
    assert_eq!(r.m.cpu.log.last().unwrap(), "vmclear true");
    // The entry failure with an exit reason (invalid guest state) is the same.
    let mut r = Rig::new(1, &[0xF4]);
    r.m.cpu.then(|v, _| {
        exit_with(v, reason::INVALID_GUEST_STATE | reason::ENTRY_FAILURE, 2, 0);
        true
    });
    assert_eq!(r.enter(), Exit::InvalidState);
    // A VMCS that cannot be made current: nothing runs.
    let mut r = Rig::new(1, &[0xF4]);
    r.m.cpu.refuse_load = true;
    assert_eq!(r.enter(), Exit::InvalidState);
    assert!(r.m.cpu.launched.is_empty());
    assert_eq!(r.m.cpu.log.last().unwrap(), "vmclear true");
}

#[test]
fn the_ept_is_invalidated_only_when_the_tables_change() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    for _ in 0..3 {
        r.m.cpu.then(|v, _| {
            exit_with(v, reason::EXTERNAL_INTERRUPT, 0, 0);
            true
        });
    }
    let count = |r: &Rig| r.m.cpu.log.iter().filter(|s| s.starts_with("invept")).count();
    assert_eq!(r.enter(), Exit::HostInterrupt);
    assert_eq!(count(&r), 1, "the start");
    assert_eq!(r.enter(), Exit::HostInterrupt);
    assert_eq!(count(&r), 1, "nothing changed");
    // The monitor unmapped a page: the epoch moves, the next entry invalidates.
    vcpu::flush(r.vmid, usize::MAX, &mut |_| {});
    assert_eq!(r.enter(), Exit::HostInterrupt);
    assert_eq!(count(&r), 2);
    assert_eq!(r.m.cpu.log.iter().filter(|s| s.starts_with("invvpid")).count(), 2);
}

#[test]
fn the_syscall_msrs_cr2_and_the_registers_round_trip_through_an_entry() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    // The CPU stores the guest's listed MSRs at the exit; here the guest changed two.
    r.m.cpu.hook(|x| {
        x.guest[4].value = 0x55;
        x.guest[1].value = 0xFFFF_8000_0000_0100;
    });
    r.m.cpu
        .then(|v, regs| {
            regs.g.r12 = 0x1212;
            regs.rax = 0xAAAA;
            v.f.insert(field::GUEST_FS_BASE, 0x2000);
            exit_with(v, reason::EXTERNAL_INTERRUPT, 0, 0);
            true
        })
        .then(|v, regs| {
            assert_eq!((regs.g.r12, regs.rax), (0x1212, 0xAAAA), "the registers survive the exit and the next entry");
            exit_with(v, reason::HLT, 0, 1);
            true
        });
    assert_eq!(r.enter(), Exit::HostInterrupt);
    let img = &r.img().vmcb;
    assert_eq!(img.rd64(off::KERNEL_GS_BASE), 0x55);
    assert_eq!(img.rd64(off::LSTAR), 0xFFFF_8000_0000_0100);
    assert_eq!(img.segment(off::FS).3, 0x2000);
    assert_eq!(img.rd64(off::RAX), 0xAAAA);
    // The guest's CR2 (the image's, zero) went in, the host's came back.
    let l = &r.m.cpu.log;
    let enter = l.iter().position(|s| s == "enter false").unwrap();
    assert!(l[..enter].contains(&"cr2=0x0".to_string()));
    assert_eq!(l[l.len() - 2], "cr2=0xc0de", "{l:?}");
    // The next entry loads what the exit stored, and the host's values for the exit.
    assert_eq!(r.enter(), Exit::Wait);
    let (guest, host) = r.m.cpu.lists[1];
    assert_eq!(guest.map(|e| e.index), [0xC000_0081, 0xC000_0082, 0xC000_0083, 0xC000_0084, 0xC000_0102]);
    assert_eq!(guest[4].value, 0x55);
    assert_eq!(guest[1].value, 0xFFFF_8000_0000_0100);
    assert_eq!(host.map(|e| e.index), guest.map(|e| e.index));
    assert_eq!(host[0].value, 0xAA00_0000_0000 | 0xC000_0081);
}

fn host_interrupt(v: &mut Vmcs, _: &mut VmxRegs) -> bool {
    exit_with(v, reason::EXTERNAL_INTERRUPT, 0, 0);
    true
}

fn refused_flush(r: &mut Rig) {
    r.m.cpu.then(|v, _| {
        exit_with(v, reason::HLT, 0, 1);
        true
    });
    assert_eq!(r.enter(), Exit::InvalidState);
    assert!(r.m.cpu.launched.is_empty(), "no VMLAUNCH on stale translations");
    let img = &r.img().vmcb;
    assert_eq!(img.rd64(off::EXIT_CODE), azos_arch::hv::svm::code::INVALID);
    assert_eq!(img.rd64(off::EXIT_INFO_1), vmx::REFUSED_FLUSH);
    assert_eq!(r.m.cpu.log.last().unwrap(), "vmclear true");
}

#[test]
fn a_failed_invept_refuses_the_entry() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    r.m.cpu.invept_ok = false;
    refused_flush(&mut r);
}

#[test]
fn a_failed_invvpid_refuses_the_entry() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    assert!(r.m.k.vpid);
    r.m.cpu.invvpid_ok = false;
    refused_flush(&mut r);
    assert_eq!(r.m.cpu.log.iter().filter(|s| s.starts_with("invvpid")).count(), 1);
}

#[test]
fn a_refused_flush_is_retried_on_the_next_entry() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    r.m.cpu.invept_ok = false;
    refused_flush(&mut r);
    r.m.cpu.invept_ok = true;
    r.m.cpu.then(|v, _| {
        exit_with(v, reason::HLT, 0, 1);
        true
    });
    assert_eq!(r.enter(), Exit::Wait);
    assert_eq!(r.m.cpu.log.iter().filter(|s| s.starts_with("invept")).count(), 2, "the request outlived the refusal");
    assert_eq!(r.m.cpu.launched, vec![false]);
}

#[test]
fn a_reserved_cr8_value_is_a_gp_in_the_guest_without_leaving_the_entry() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    let gp = 1 << 31 | 1 << 11 | 3 << 8 | 13;
    assert_eq!(gp, 0x8000_0B0D);
    r.m.cpu
        .then(|v, regs| {
            regs.g.rcx = 5;
            v.f.insert(field::GUEST_RIP, ENTRY + 0x10);
            exit_with(v, reason::CR_ACCESS, 8 | 1 << 8, 3);
            true
        })
        .then(|v, regs| {
            // Bits 63:4 of the source are reserved.
            regs.g.rcx = 0x13;
            exit_with(v, reason::CR_ACCESS, 8 | 1 << 8, 3);
            true
        })
        .then(move |v, _| {
            assert_eq!(v.get(field::GUEST_RIP), ENTRY + 0x13, "a fault: RIP stays on the MOV");
            assert_eq!(v.get(field::ENTRY_INT_INFO), gp);
            assert_eq!(v.get(field::ENTRY_ERROR_CODE), 0);
            // The entry delivered it: the CPU clears the valid bit. Now mov rdx, cr8.
            v.f.insert(field::ENTRY_INT_INFO, 0);
            exit_with(v, reason::CR_ACCESS, 8 | 1 << 4 | 2 << 8, 3);
            true
        })
        .then(|v, regs| {
            assert_eq!(regs.g.rdx, 5, "the TPR kept the last valid write");
            assert_eq!(v.get(field::GUEST_RIP), ENTRY + 0x16);
            exit_with(v, reason::HLT, 0, 1);
            true
        });
    assert_eq!(r.enter(), Exit::Wait);
    assert_eq!(r.m.cpu.launched, vec![false, true, true, true], "inline: one VMLAUNCH");
}

#[test]
fn the_nmi_window_ends_the_block_so_a_second_nmi_goes_in_at_the_same_rip() {
    let _g = serial();
    let nmi = 1 << 31 | 2 << 8 | 2;
    let mut r = Rig::new(1, &[0xF4]);
    r.host.apic.lock().unwrap().events.push_back(ApicEvent::Nmi);
    r.m.cpu
        .then(move |v, _| {
            assert_eq!(v.get(field::ENTRY_INT_INFO), nmi);
            assert_ne!(v.get(field::PROC_BASED) & vmx::bits::PROC_NMI_WINDOW as u64, 0);
            // The handler ran and returned to where it was taken.
            v.f.insert(field::ENTRY_INT_INFO, 0);
            exit_with(v, reason::NMI_WINDOW, 0, 0);
            true
        })
        .then(|v, _| {
            assert_eq!(v.get(field::ENTRY_INT_INFO), 0);
            assert_eq!(v.get(field::PROC_BASED) & vmx::bits::PROC_NMI_WINDOW as u64, 0, "withdrawn");
            exit_with(v, reason::EXTERNAL_INTERRUPT, 0, 0);
            true
        })
        .then(move |v, _| {
            assert_eq!(v.get(field::GUEST_RIP), ENTRY);
            assert_eq!(v.get(field::ENTRY_INT_INFO), nmi, "the second NMI is not held behind the first");
            exit_with(v, reason::HLT, 0, 1);
            true
        });
    assert_eq!(r.enter(), Exit::HostInterrupt);
    r.host.apic.lock().unwrap().events.push_back(ApicEvent::Nmi);
    assert_eq!(r.enter(), Exit::Wait);
}

#[test]
fn rdpmc_is_a_gp_in_the_guest() {
    let _g = serial();
    let mut r = Rig::new(1, &[0x0F, 0x33, 0xF4]);
    r.m.cpu
        .then(|v, _| {
            exit_with(v, reason::RDPMC, 0, 2);
            true
        })
        .then(|v, _| {
            assert_eq!(v.get(field::GUEST_RIP), ENTRY, "a fault: RIP stays on RDPMC");
            assert_eq!(v.get(field::ENTRY_INT_INFO), 0x8000_0B0D);
            assert_eq!(v.get(field::ENTRY_ERROR_CODE), 0);
            exit_with(v, reason::HLT, 0, 1);
            true
        });
    assert_eq!(r.enter(), Exit::Wait);
}

/// Guest memory: one zeroed page at guest-physical 0x1000 that starts with `code`.
struct Code(&'static [u8]);

impl GuestMem for Code {
    fn read(&self, gpa: u64, buf: &mut [u8]) -> bool {
        if !(0x1000..0x2000).contains(&gpa) || gpa + buf.len() as u64 > 0x2000 {
            return false;
        }
        for (k, b) in buf.iter_mut().enumerate() {
            *b = *self.0.get(gpa as usize - 0x1000 + k).unwrap_or(&0);
        }
        true
    }
}

fn serve(st: &mut VcpuState, vmcb: &mut Vmcb, regs: &mut GuestRegs, mem: &dyn GuestMem, c: u64) -> Served {
    let mut apic = Apic::default();
    let mut env = Env { host_cpuid: &intel, apic: &mut apic, mem, host_tsc: 0 };
    st.serve(azos_arch::hv::exit::Exit::Other(c), vmcb, regs, &mut env)
}

#[test]
fn the_service_answers_rdpmc_with_gp_and_invlpga_with_ud() {
    for (c, inj, err) in [(code::RDPMC, 0x8000_0B0Du32, Some(0u32)), (code::INVLPGA, 1 << 31 | 3 << 8 | 6, None)] {
        let mut vmcb = Vmcb::new();
        vmcb.init_real_mode(0x1000, 1);
        vmcb.wr32(off::EVENT_INJ_ERR, 0xEE);
        let mut st = VcpuState::new(0, 1, 1);
        assert_eq!(serve(&mut st, &mut vmcb, &mut GuestRegs::default(), &Code(&[]), c), Served::Resume);
        assert_eq!(vmcb.rd32(off::EVENT_INJ), inj, "exit {c:#x}");
        assert_eq!(vmcb.rd64(off::RIP), 0x1000, "exit {c:#x}: a fault");
        if let Some(e) = err {
            assert_eq!(vmcb.rd32(off::EVENT_INJ_ERR), e);
        }
    }
}

/// Frames come back last-freed first, as a free list does.
struct Lifo {
    host: Host,
    free: Mutex<Vec<(u64, usize)>>,
}

impl VmHost for Lifo {
    fn alloc_pages(&self, pages: usize) -> Option<u64> {
        let mut f = self.free.lock().unwrap();
        match f.iter().rposition(|&(_, n)| n == pages) {
            Some(i) => Some(f.remove(i).0),
            None => self.host.alloc_pages(pages),
        }
    }
    fn free_pages(&self, pa: u64, pages: usize) {
        self.free.lock().unwrap().push((pa, pages));
    }
    fn vm_info(&self, vmid: u16) -> Option<VmInfo> {
        self.host.vm_info(vmid)
    }
    fn reset_vm(&self, vmid: u16) -> Option<VmInfo> {
        self.host.reset_vm(vmid)
    }
    fn with_apic(&self, vmid: u16, vcpu: u8, f: &mut dyn FnMut(&mut dyn LocalApic)) -> bool {
        self.host.with_apic(vmid, vcpu, f)
    }
    fn raise_lines(&self, vmid: u16, lines: u64) {
        self.host.raise_lines(vmid, lines)
    }
    fn release_vm(&self, vmid: u16) {
        self.host.release_vm(vmid)
    }
}

/// A VM on the LIFO host, its slots released through it.
struct Reused {
    host: Lifo,
    m: M,
    ctx: GuestCtx,
    _mem: Tables,
}

impl Drop for Reused {
    fn drop(&mut self) {
        vcpu::slots_release(&self.host, self.ctx.s2.root);
    }
}

#[test]
fn a_cpu_that_ran_a_released_vcpu_flushes_when_its_frame_comes_back() {
    let _g = serial();
    // No other test uses this VM id, nor CPUs 1 and 2.
    const VMID: u16 = 2;
    const A: usize = 1;
    const B: usize = 2;
    let (mem, ctx) = guest(VMID, &[0xF4]);
    let host = Lifo { host: Host::new(1), free: Mutex::new(vec![]) };
    let mut x = Reused { host, m: M::new(), ctx, _mem: mem };
    let invepts = |x: &Reused| x.m.cpu.log.iter().filter(|s| s.starts_with("invept")).count();
    let enter_on = |x: &mut Reused, cpu: usize| {
        x.m.at = cpu;
        x.m.cpu.then(host_interrupt);
        assert_eq!(vcpu::enter(&mut x.m, &x.host, &mut x.ctx), Exit::HostInterrupt);
    };
    enter_on(&mut x, A);
    enter_on(&mut x, B);
    assert_eq!(invepts(&x), 2, "the start, then the move");
    let frame = x.ctx.frame[0];
    vcpu::slots_release(&x.host, x.ctx.s2.root);
    x.ctx = GuestCtx::new(x.ctx.s2, VMID, 0, ENTRY, DEVICE);
    enter_on(&mut x, B);
    assert_eq!(x.ctx.frame[0], frame, "the same frame and VM id again");
    assert_eq!(invepts(&x), 3, "the start");
    enter_on(&mut x, A);
    assert_eq!(invepts(&x), 4, "CPU A still holds the first VM's translations");
}

#[test]
fn a_vcpu_back_on_a_cpu_it_left_flushes_there() {
    let _g = serial();
    const A: usize = 3;
    const B: usize = 4;
    let mut r = Rig::new(1, &[0xF4]);
    for (cpu, n) in [(A, 1), (B, 2), (A, 3)] {
        r.m.at = cpu;
        r.m.cpu.then(host_interrupt);
        assert_eq!(r.enter(), Exit::HostInterrupt);
        assert_eq!(r.m.cpu.log.iter().filter(|s| s.starts_with("invept")).count(), n, "on CPU {cpu}");
    }
}

#[test]
fn an_entry_on_a_cpu_beyond_the_per_cpu_records_is_refused() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    let nr_cpus = azos_arch_api::tlb_gen::HARTS;
    r.m.at = nr_cpus;
    r.m.cpu.then(|v, _| {
        exit_with(v, reason::HLT, 0, 1);
        true
    });
    assert_eq!(r.enter(), Exit::InvalidState);
    assert!(r.m.cpu.launched.is_empty(), "not folded onto another CPU's records");
}

const PAE: u64 = 1 << 5;
const PKE: u64 = 1 << 22;
const GP: u32 = 0x8000_0B0D;

#[test]
fn a_mov_to_cr4_that_sets_pke_is_a_gp_in_the_guest_without_leaving_the_entry() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    r.m.cpu
        .then(|v, regs| {
            regs.g.rcx = PAE | PKE;
            v.f.insert(field::GUEST_RIP, ENTRY + 0x10);
            exit_with(v, reason::CR_ACCESS, 4 | 1 << 8, 3);
            true
        })
        .then(|v, _| {
            assert_eq!(v.get(field::GUEST_RIP), ENTRY + 0x10, "a fault: RIP stays on the MOV");
            assert_eq!(v.get(field::ENTRY_INT_INFO), GP as u64);
            assert_eq!(v.get(field::ENTRY_ERROR_CODE), 0);
            v.f.insert(field::ENTRY_INT_INFO, 0);
            // The same through RSP, which lives in the VMCS.
            v.f.insert(field::GUEST_RSP, PKE);
            exit_with(v, reason::CR_ACCESS, 4 | 4 << 8, 3);
            true
        })
        .then(|v, _| {
            assert_eq!(v.get(field::ENTRY_INT_INFO), GP as u64);
            assert_eq!(v.get(field::GUEST_CR4) & PKE, 0);
            exit_with(v, reason::HLT, 0, 1);
            true
        });
    assert_eq!(r.enter(), Exit::Wait);
    assert_eq!(r.m.cpu.launched, vec![false, true, true], "inline: one VMLAUNCH");
    assert_eq!(r.img().vmcb.rd64(off::CR4) & PKE, 0);
}

#[test]
fn a_mov_to_cr4_without_pke_that_exits_is_not_served() {
    let _g = serial();
    let mut r = Rig::new(1, &[0xF4]);
    r.m.cpu.then(|v, regs| {
        regs.g.rcx = PAE;
        exit_with(v, reason::CR_ACCESS, 4 | 1 << 8, 3);
        true
    });
    assert_eq!(r.enter(), Exit::Other(vmx::OTHER_BASE + reason::CR_ACCESS as u64));
}

#[test]
fn cr4_writes_are_intercepted_only_on_a_host_with_protection_keys() {
    let _g = serial();
    for pku in [false, true] {
        let mut r = Rig::new(1, &[0xF4]);
        r.m.pku = pku;
        r.m.cpu.then(|v, _| {
            exit_with(v, reason::HLT, 0, 1);
            true
        });
        assert_eq!(r.enter(), Exit::Wait);
        let img = r.img();
        assert_eq!(img.vmcb.rd32(off::INTERCEPT_CR) & 1 << 20 != 0, pku, "PKU {pku}");
        assert!(img.run.st.flush_by_asid, "VMX flushes by VPID");
    }
}

/// A guest in 64-bit mode (EFER.LMA, CS.L) or 32-bit protected mode with paging off, RIP 0x1000.
fn cr4_guest(long: bool) -> Vmcb {
    let mut v = Vmcb::new();
    let mut regs = GuestRegs::default();
    v.init_pvh(&mut regs, 0x1000, 0, 1).unwrap();
    if long {
        v.wr64(off::EFER, v.rd64(off::EFER) | efer::LME | efer::LMA);
        // VMCB attributes: G 11, L 9, the access byte in 7:0.
        v.wr16(off::CS + 2, 1 << 11 | 1 << 9 | 0x9B);
    }
    assert_eq!(Mode::of(&v), Some(if long { Mode::Long } else { Mode::Prot32 }));
    // An entry already took the start's flush.
    v.wr32(off::TLB_CTL, 0);
    v
}

#[test]
fn the_service_writes_cr4_from_the_decode_assist_and_refuses_pke() {
    for flush_by_asid in [false, true] {
        let mut v = cr4_guest(true);
        v.wr64(off::EXIT_INFO_1, 1 << 63 | 1);
        v.wr64(off::NEXT_RIP, 0x1003);
        let mut st = VcpuState::new(0, 2, 1);
        (st.nrips, st.flush_by_asid) = (true, flush_by_asid);
        let mut regs = GuestRegs { rcx: PAE, ..GuestRegs::default() };
        assert_eq!(serve(&mut st, &mut v, &mut regs, &Code(&[]), code::CR4_WRITE), Served::Resume);
        assert_eq!((v.rd64(off::CR4), v.rd64(off::RIP)), (PAE, 0x1003));
        assert_eq!(v.rd8(off::TLB_CTL), if flush_by_asid { 3 } else { 1 }, "the TLB a real MOV CR4 drops");
        for bad in [PAE | PKE, 1 << 32 | PAE] {
            let mut v = cr4_guest(true);
            v.wr64(off::EXIT_INFO_1, 1 << 63 | 1);
            v.wr64(off::NEXT_RIP, 0x1003);
            let cr4 = v.rd64(off::CR4);
            regs.rcx = bad;
            assert_eq!(serve(&mut st, &mut v, &mut regs, &Code(&[]), code::CR4_WRITE), Served::Resume);
            assert_eq!((v.rd32(off::EVENT_INJ), v.rd32(off::EVENT_INJ_ERR)), (GP, 0), "{bad:#x}");
            assert_eq!((v.rd64(off::CR4), v.rd64(off::RIP), v.rd8(off::TLB_CTL)), (cr4, 0x1000, 0), "{bad:#x}");
        }
    }
    assert_eq!((ctl::TLB_FLUSH_ALL, ctl::TLB_FLUSH_ASID), (1, 3));
}

#[test]
fn without_the_decode_assist_the_service_reads_the_mov_from_the_guest() {
    // 32-bit, one vCPU: mov cr4, ecx from memory; the upper half of a register is not CR4's.
    let mut v = cr4_guest(false);
    let mut st = VcpuState::new(0, 1, 1);
    let mut regs = GuestRegs { rcx: 1 << 32 | PAE, ..GuestRegs::default() };
    assert_eq!(serve(&mut st, &mut v, &mut regs, &Code(&[0x0F, 0x22, 0xE1]), code::CR4_WRITE), Served::Resume);
    assert_eq!((v.rd64(off::CR4), v.rd64(off::RIP)), (PAE, 0x1003));
    // 64-bit: mov cr4, r8 (REX.B), the bytes the exit left.
    let mut v = cr4_guest(true);
    for (k, b) in [0x41u8, 0x0F, 0x22, 0xE0].into_iter().enumerate() {
        v.wr8(OFF_INSN_BYTES + k, b);
    }
    v.wr8(OFF_INSN_LEN, 4);
    let mut regs = GuestRegs { r8: PAE, ..GuestRegs::default() };
    assert_eq!(serve(&mut st, &mut v, &mut regs, &Code(&[]), code::CR4_WRITE), Served::Resume);
    assert_eq!((v.rd64(off::CR4), v.rd64(off::RIP)), (PAE, 0x1004));
    // Two vCPUs: another one may have rewritten the bytes since the exit.
    let mut v = cr4_guest(false);
    let mut st = VcpuState::new(0, 2, 1);
    let r = serve(&mut st, &mut v, &mut GuestRegs::default(), &Code(&[0x0F, 0x22, 0xE1]), code::CR4_WRITE);
    assert!(matches!(r, Served::Unserved(_)), "{r:?}");
}

#[test]
fn only_a_mov_to_cr4_from_a_register_is_decoded() {
    let long = |c: &[u8]| mov_to_cr4(c, Mode::Long);
    assert_eq!(long(&[0x0F, 0x22, 0xE0]), Some((0, 3)));
    assert_eq!(long(&[0x0F, 0x22, 0xE7]), Some((7, 3)));
    assert_eq!(long(&[0x41, 0x0F, 0x22, 0xE0]), Some((8, 4)), "REX.B");
    assert_eq!(long(&[0x0F, 0x22, 0x20]), Some((0, 3)), "mod is ignored: always a register");
    assert_eq!(long(&[0x44, 0x0F, 0x22, 0xE0]), None, "REX.R: CR12 does not exist");
    assert_eq!(long(&[0x0F, 0x22, 0xD8]), None, "CR3");
    assert_eq!(long(&[0x0F, 0x20, 0xE0]), None, "a read of CR4");
    assert_eq!(long(&[0x0F, 0x22]), None, "cut short");
    assert_eq!(mov_to_cr4(&[0x41, 0x0F, 0x22, 0xE0], Mode::Prot32), None, "0x41 is INC ECX outside 64-bit mode");
}

#[test]
fn a_cr4_write_raises_the_gp_of_the_cpu_the_guest_sees() {
    use azos_arch::hv::serve::cr4_refused;
    const PGE: u64 = 1 << 7;
    const PCE: u64 = 1 << 8;
    const VMXE: u64 = 1 << 13;
    const LA57: u64 = 1 << 12;
    const PCIDE: u64 = 1 << 17;
    const CET: u64 = 1 << 23;
    // CPUID.1: EDX PAE 6, PGE 13; ECX VMX 5, PCID 17. CPUID.7: ECX LA57 16, PKU 3, CET_SS 7.
    let l1 = Leaf { edx: 1 << 6 | 1 << 13, ecx: 1 << 17, ..Leaf::default() };
    let l7 = Leaf { ecx: 1 << 16 | 1 << 3 | 1 << 7, ..Leaf::default() };
    let (long, prot) = (cr4_guest(true), cr4_guest(false));
    let refused = |v: &Vmcb, old, new| cr4_refused(old, new, v, l1, l7);
    assert!(!refused(&long, PAE, PAE | PGE | PCE), "offered bits, and PCE always");
    assert!(cr4_refused(PAE, PAE | PGE, &long, Leaf { edx: 1 << 6, ..Leaf::default() }, l7), "PGE not offered");
    assert!(refused(&long, PAE, PAE | VMXE), "VMX not offered");
    assert!(refused(&long, PAE, PAE | PKE), "PKE even where PKU is offered");
    let mut v = cr4_guest(true);
    v.wr64(off::CR3, 0x5000);
    assert!(!refused(&v, PAE, PAE | PCIDE));
    v.wr64(off::CR3, 0x5001);
    assert!(refused(&v, PAE, PAE | PCIDE), "PCIDE 0 to 1 with CR3[11:0] set");
    assert!(!refused(&v, PAE | PCIDE, PAE | PCIDE | PGE), "only the 0 to 1 change is checked");
    assert!(refused(&prot, PAE, PAE | PCIDE), "PCIDE outside IA-32e mode");
    assert!(refused(&long, PAE, PAE | LA57), "LA57 changed in IA-32e mode");
    assert!(refused(&long, PAE | LA57, PAE), "LA57 changed in IA-32e mode");
    assert!(!refused(&prot, PAE, PAE | LA57));
    assert!(refused(&long, PAE, 0), "PAE cleared in IA-32e mode");
    assert!(!refused(&prot, PAE, 0));
    let mut v = cr4_guest(true);
    v.wr64(off::CR0, v.rd64(off::CR0) & !(1 << 16));
    assert!(refused(&v, PAE, PAE | CET), "CET with CR0.WP clear");
    v.wr64(off::CR0, v.rd64(off::CR0) | 1 << 16);
    assert!(!refused(&v, PAE, PAE | CET));
    // CET_SS or IBT (CPUID.7 EDX bit 20) offers CR4.CET.
    let ibt = Leaf { edx: 1 << 20, ..Leaf::default() };
    assert!(!cr4_refused(PAE, PAE | CET, &v, l1, ibt), "IBT alone");
    assert!(cr4_refused(PAE, PAE | CET, &v, l1, Leaf::default()), "neither");
}

#[test]
fn the_service_refuses_a_cr4_bit_the_guest_is_not_offered() {
    let mut v = cr4_guest(true);
    v.wr64(off::CR4, PAE);
    v.wr64(off::EXIT_INFO_1, 1 << 63 | 1);
    v.wr64(off::NEXT_RIP, 0x1003);
    let mut st = VcpuState::new(0, 1, 1);
    st.nrips = true;
    let mut regs = GuestRegs { rcx: PAE | 1 << 13, ..GuestRegs::default() };
    assert_eq!(serve(&mut st, &mut v, &mut regs, &Code(&[]), code::CR4_WRITE), Served::Resume);
    assert_eq!((v.rd32(off::EVENT_INJ), v.rd32(off::EVENT_INJ_ERR)), (GP, 0), "VMXE");
    assert_eq!((v.rd64(off::CR4), v.rd64(off::RIP)), (PAE, 0x1000));
}

#[test]
fn without_nrips_the_length_comes_from_the_bytes_even_with_the_decode_assist() {
    let mut v = cr4_guest(true);
    v.wr64(off::CR4, PAE);
    v.wr64(off::EXIT_INFO_1, 1 << 63 | 8);
    for (k, b) in [0x41u8, 0x0F, 0x22, 0xE0].into_iter().enumerate() {
        v.wr8(OFF_INSN_BYTES + k, b);
    }
    v.wr8(OFF_INSN_LEN, 4);
    let mut st = VcpuState::new(0, 1, 1);
    let mut regs = GuestRegs { r8: PAE | 1 << 7, ..GuestRegs::default() };
    assert_eq!(serve(&mut st, &mut v, &mut regs, &Code(&[]), code::CR4_WRITE), Served::Resume);
    assert_eq!((v.rd64(off::CR4), v.rd64(off::RIP)), (PAE | 1 << 7, 0x1004), "mov cr4, r8 is four bytes");
}
