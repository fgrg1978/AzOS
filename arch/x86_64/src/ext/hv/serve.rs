// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Exits answered from the VMCB and the vLAPIC. `XCR0` is not in the VMCB.
//! The VMCB has no NMI-block bit. Injecting an NMI arms the `IRET` intercept, and the block ends once `RIP` leaves that `IRET`. One NMI stays latched.
//! Fault bytes are the VMCB decode assist. Guest memory is read only in a one-vCPU VM, because another vCPU can rewrite the instruction.

use azos_arch_api::MmioAccess;

use super::apic::{ApicEvent, Gp, LocalApic};
use super::cpuid::{self, Guest, Leaf};
use super::entry::{Power, Start};
use super::exit::{Exit, NestedFault};
use super::inject::vector;
use super::mmio::{self, GuestMem, Insn, Mode};
use super::msr;
use super::svm::{code, cr0, cr4, ctl, efer, off, GuestRegs, Vmcb};
use super::vmx;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Served {
    Resume,
    /// `HLT` with nothing pending. Sleep until a virtual interrupt or a stop.
    Wait,
    HostInterrupt,
    Shutdown,
    InvalidState,
    /// Not the interrupt controllers. `value` is what a store writes. Answer with [`VcpuState::finish_mmio`] before the next entry.
    Mmio { access: MmioAccess, value: u64 },
    /// The loop decides.
    Unserved(Exit),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Entry {
    Run,
    /// An AP before its SIPI. Do not enter.
    WaitSipi,
}

pub struct Env<'a> {
    pub host_cpuid: &'a dyn Fn(u32, u32) -> Leaf,
    pub apic: &'a mut dyn LocalApic,
    /// Instruction bytes and page tables of a nested page fault.
    pub mem: &'a dyn GuestMem,
    pub host_tsc: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct VcpuState {
    /// APIC ID.
    pub id: u32,
    pub vcpus: u32,
    /// CPUID leaf `0x4000_0010`, kHz. 0 unknown.
    pub tsc_khz: u32,
    /// Leaf `0x4000_0010`, kHz. 0 unknown.
    pub apic_khz: u32,
    pub asid: u32,
    /// `SvmCaps::nrips`. Otherwise the lengths below are used.
    pub nrips: bool,
    /// `SvmCaps::flush_by_asid`: an emulated `CR4` write drops this ASID's translations only.
    pub flush_by_asid: bool,
    /// `CPUID.1:EAX`. An INIT-started AP finds it in `EDX`.
    pub signature: u32,
    xcr0: u64,
    power: Power,
    /// Latched, waiting to be injected.
    nmi: bool,
    /// Injected, and the handler has not returned. No other NMI is injected.
    nmi_blocked: bool,
    /// `RIP` of the `IRET` that ended the handler. The block ends once the guest has left it.
    iret_at: Option<u64>,
    mmio: Option<Insn>,
}

impl VcpuState {
    /// The boot CPU runs from its first entry. Any other waits for its SIPI.
    pub fn new(id: u32, vcpus: u32, asid: u32) -> VcpuState {
        VcpuState {
            id,
            vcpus,
            tsc_khz: 0,
            apic_khz: 0,
            asid,
            nrips: false,
            flush_by_asid: false,
            signature: 0,
            xcr0: 1,
            power: if id == 0 { Power::Running } else { Power::WaitSipi },
            nmi: false,
            nmi_blocked: false,
            iret_at: None,
            mmio: None,
        }
    }

    /// Loaded before `VMRUN`. The host's value goes back after.
    pub fn xcr0(&self) -> u64 {
        self.xcr0
    }

    pub fn power(&self) -> Power {
        self.power
    }

    fn guest(&self, vmcb: &Vmcb) -> Guest {
        Guest {
            vcpu: self.id,
            vcpus: self.vcpus,
            tsc_khz: self.tsc_khz,
            apic_khz: self.apic_khz,
            xcr0: self.xcr0,
            osxsave: vmcb.rd64(off::CR4) & cr4::OSXSAVE != 0,
        }
    }

    /// `NEXT_RIP` when `nrips`, otherwise `RIP + len`.
    fn skip(&self, vmcb: &mut Vmcb, len: u64) {
        let rip = if self.nrips { vmcb.rd64(off::NEXT_RIP) } else { vmcb.rd64(off::RIP).wrapping_add(len) };
        vmcb.wr64(off::RIP, rip);
    }

    pub fn serve(&mut self, e: Exit, vmcb: &mut Vmcb, regs: &mut GuestRegs, env: &mut Env<'_>) -> Served {
        // An exit in the middle of delivering an event must not lose the event.
        vmcb.requeue_exit_event();
        match e {
            Exit::Cpuid => {
                let (leaf, sub) = (vmcb.rd64(off::RAX) as u32, regs.rcx as u32);
                let l = cpuid::answer(env.host_cpuid, &self.guest(vmcb), leaf, sub);
                vmcb.wr64(off::RAX, l.eax as u64);
                regs.rbx = l.ebx as u64;
                regs.rcx = l.ecx as u64;
                regs.rdx = l.edx as u64;
                self.skip(vmcb, 2);
                Served::Resume
            }
            Exit::Msr { write } => {
                let m = regs.rcx as u32;
                let done = if write {
                    let val = (regs.rdx & 0xFFFF_FFFF) << 32 | (vmcb.rd64(off::RAX) & 0xFFFF_FFFF);
                    msr::write(vmcb, env.apic, m, val, env.host_tsc)
                } else {
                    msr::read(vmcb, env.apic, m, env.host_tsc).map(|v| {
                        vmcb.wr64(off::RAX, v & 0xFFFF_FFFF);
                        regs.rdx = v >> 32;
                    })
                };
                match done {
                    Ok(()) => self.skip(vmcb, 2),
                    Err(Gp) => vmcb.inject_exception(vector::GP, Some(0)),
                }
                Served::Resume
            }
            Exit::Xsetbv => {
                self.xsetbv(vmcb, regs, env);
                Served::Resume
            }
            Exit::Halt => {
                self.skip(vmcb, 1);
                if (self.nmi && !self.nmi_blocked) || env.apic.has_work() { Served::Resume } else { Served::Wait }
            }
            Exit::IntWindow => {
                vmcb.clear_window();
                Served::Resume
            }
            Exit::Interrupt | Exit::Nmi => Served::HostInterrupt,
            Exit::Shutdown => Served::Shutdown,
            Exit::InvalidState => Served::InvalidState,
            Exit::Other(c) => match c {
                code::IRET => {
                    // Let the handler return. The block ends once the guest has left this `IRET`.
                    vmcb.set_iret_intercept(false);
                    self.iret_at = Some(vmcb.rd64(off::RIP));
                    Served::Resume
                }
                vmx::NMI_WINDOW => {
                    // VMX exits once virtual-NMI blocking has ended: the handler's `IRET` already ran.
                    vmcb.set_iret_intercept(false);
                    self.nmi_blocked = false;
                    self.iret_at = None;
                    Served::Resume
                }
                code::CR4_WRITE => self.cr4_write(e, vmcb, regs, env),
                code::RDPMC => {
                    // No counters are offered: the #GP of an index the CPU does not have.
                    vmcb.inject_exception(vector::GP, Some(0));
                    Served::Resume
                }
                code::WBINVD | code::INVD => {
                    self.skip(vmcb, 2);
                    Served::Resume
                }
                code::RDTSCP | code::MONITOR | code::MWAIT | code::SKINIT | code::VMRUN | code::VMLOAD
                | code::VMSAVE | code::STGI | code::CLGI | code::INVLPGA => {
                    vmcb.inject_exception(vector::UD, None);
                    Served::Resume
                }
                code::DB => {
                    vmcb.reflect_exception(vector::DB, None);
                    Served::Resume
                }
                code::AC => {
                    vmcb.reflect_exception(vector::AC, Some(0));
                    Served::Resume
                }
                _ => Served::Unserved(e),
            },
            Exit::NestedFault(f) => self.mmio_fault(e, f, vmcb, regs, env),
            Exit::Io(_) | Exit::Hypercall => Served::Unserved(e),
        }
    }

    /// `MOV CR4` under the `CR4_WRITE` intercept: the register from the decode assist or the instruction bytes.
    fn cr4_write(&mut self, e: Exit, vmcb: &mut Vmcb, regs: &GuestRegs, env: &mut Env<'_>) -> Served {
        let mode = Mode::of(vmcb);
        let i1 = vmcb.rd64(off::EXIT_INFO_1);
        // Without NRIPS the length comes from the bytes even when the decode assist names the register.
        let (gpr, len) = if i1 & 1 << 63 != 0 && self.nrips {
            ((i1 & 0xF) as u8, 0)
        } else {
            let m = mode.unwrap_or(Mode::Prot32);
            let Some((code, n)) = mmio::fetch(vmcb, env.mem, m, self.vcpus == 1) else { return Served::Unserved(e) };
            let Some(x) = mov_to_cr4(&code[..n], m) else { return Served::Unserved(e) };
            x
        };
        let v = mmio::gpr(vmcb, regs, gpr);
        let v = if mode == Some(Mode::Long) { v } else { v & 0xFFFF_FFFF };
        let leaf = |l| cpuid::answer(env.host_cpuid, &self.guest(vmcb), l, 0);
        if cr4_refused(vmcb.rd64(off::CR4), v, vmcb, leaf(1), leaf(7)) {
            vmcb.inject_exception(vector::GP, Some(0));
            return Served::Resume;
        }
        vmcb.wr64(off::CR4, v);
        // The intercepted `MOV` did not flush the guest's TLB as a real one does (`PGE`, `PCIDE`, paging mode).
        vmcb.wr32(off::TLB_CTL, if self.flush_by_asid { ctl::TLB_FLUSH_ASID } else { ctl::TLB_FLUSH_ALL } as u32);
        self.skip(vmcb, len as u64);
        Served::Resume
    }

    /// No RAM at the guest-physical address. Interrupt-controller registers are answered here. The rest go to the device model.
    fn mmio_fault(&mut self, e: Exit, f: NestedFault, vmcb: &mut Vmcb, regs: &mut GuestRegs, env: &mut Env<'_>) -> Served {
        // A permission fault, an instruction fetch, or a fault on the guest's own page tables is not a device access.
        if f.present || f.exec || !f.final_translation {
            return Served::Unserved(e);
        }
        let Some(mode) = Mode::of(vmcb) else { return Served::Unserved(e) };
        let Some((code, n)) = mmio::fetch(vmcb, env.mem, mode, self.vcpus == 1) else { return Served::Unserved(e) };
        let Some(insn) = mmio::decode(&code[..n], mode) else { return Served::Unserved(e) };
        if insn.write != f.write {
            // The page-fault error code and the instruction disagree, so these bytes are not what faulted.
            return Served::Unserved(e);
        }
        let tsc = env.host_tsc.wrapping_add(vmcb.rd64(off::TSC_OFFSET));
        if env.apic.owns_mmio(f.gpa) {
            if insn.write {
                env.apic.mmio_write(f.gpa, insn.size, mmio::store_value(&insn, vmcb, regs) as u32, tsc);
                mmio::skip(&insn, vmcb);
            } else {
                let v = env.apic.mmio_read(f.gpa, insn.size, tsc);
                mmio::complete_load(&insn, vmcb, regs, v as u64);
            }
            return Served::Resume;
        }
        self.mmio = Some(insn);
        let value = if insn.write { mmio::store_value(&insn, vmcb, regs) } else { 0 };
        Served::Mmio {
            access: MmioAccess { gpa: f.gpa, size: insn.size, write: insn.write, reg: insn.reg, insn_len: insn.len },
            value,
        }
    }

    /// Write a load's `value` and step past the instruction. `false` when nothing was waiting.
    pub fn finish_mmio(&mut self, vmcb: &mut Vmcb, regs: &mut GuestRegs, value: u64) -> bool {
        let Some(insn) = self.mmio.take() else { return false };
        if insn.write {
            mmio::skip(&insn, vmcb);
        } else {
            mmio::complete_load(&insn, vmcb, regs, value);
        }
        true
    }

    fn xsetbv(&mut self, vmcb: &mut Vmcb, regs: &GuestRegs, env: &Env<'_>) {
        // `XSETBV` outside ring 0 is #GP; with `CR4.OSXSAVE` clear it is #UD.
        if vmcb.rd64(off::CR4) & cr4::OSXSAVE == 0 {
            return vmcb.inject_exception(vector::UD, None);
        }
        let val = (regs.rdx & 0xFFFF_FFFF) << 32 | (vmcb.rd64(off::RAX) & 0xFFFF_FFFF);
        if vmcb.rd8(off::CPL) & 3 != 0 || regs.rcx as u32 != 0 || !cpuid::xcr0_valid(env.host_cpuid, val) {
            return vmcb.inject_exception(vector::GP, Some(0));
        }
        self.xcr0 = val;
        self.skip(vmcb, 3);
    }

    /// Fire a due APIC timer, take INIT or SIPI, and inject the pending vector or open the window.
    pub fn before_entry(&mut self, vmcb: &mut Vmcb, regs: &mut GuestRegs, env: &mut Env<'_>) -> Entry {
        let guest_tsc = env.host_tsc.wrapping_add(vmcb.rd64(off::TSC_OFFSET));
        env.apic.tick(guest_tsc);
        while let Some(ev) = env.apic.take_event() {
            match ev {
                ApicEvent::Init => {
                    let s = self.power.init();
                    self.start(s, vmcb, regs, env);
                }
                ApicEvent::Startup(v) => {
                    let s = self.power.sipi(v);
                    self.start(s, vmcb, regs, env);
                }
                ApicEvent::Nmi => self.nmi = true,
                // SMI is not offered. ExtINT needs an 8259, which the guest does not have.
                ApicEvent::Smi | ApicEvent::ExtInt => {}
            }
        }
        if self.power == Power::WaitSipi {
            return Entry::WaitSipi;
        }
        if self.iret_at.is_some_and(|at| vmcb.rd64(off::RIP) != at) {
            self.nmi_blocked = false;
            self.iret_at = None;
        }
        let mut window = false;
        if self.nmi && !self.nmi_blocked && !vmcb.event_queued() {
            if vmcb.in_shadow() {
                window = true;
            } else {
                self.nmi = false;
                self.nmi_blocked = true;
                self.iret_at = None;
                vmcb.set_iret_intercept(true);
                vmcb.inject_nmi();
            }
        }
        // The vector injected is the highest requested, so one event per entry loses nothing.
        if let Some(v) = env.apic.pending() {
            if vmcb.can_take_interrupt() {
                vmcb.inject_interrupt(v);
                env.apic.ack();
            } else {
                window = true;
            }
        }
        if window {
            vmcb.request_window();
        } else {
            vmcb.clear_window();
        }
        Entry::Run
    }

    fn start(&mut self, s: Start, vmcb: &mut Vmcb, regs: &mut GuestRegs, env: &mut Env<'_>) {
        match s {
            Start::Nothing => {}
            Start::Reset => {
                env.apic.init_reset();
                self.xcr0 = 1;
                self.nmi = false;
                self.nmi_blocked = false;
                self.iret_at = None;
                // Back to the reset state; the vCPU does not run until its SIPI.
                vmcb.init_startup(regs, 0, self.asid, self.signature);
            }
            Start::Run(v) => vmcb.init_startup(regs, v, self.asid, self.signature),
        }
        // A started or reset vCPU is not inside an NMI handler.
        if s != Start::Nothing {
            vmcb.set_iret_intercept(false);
        }
    }
}

/// `MOV CR4, r` (`[REX] 0F 22 /r`, a register operand whatever `mod` says): the register and the length.
pub fn mov_to_cr4(code: &[u8], mode: Mode) -> Option<(u8, u8)> {
    let rex = match code.first() {
        Some(&b @ 0x40..=0x4F) if mode == Mode::Long => b,
        _ => 0,
    };
    let i = (rex != 0) as usize;
    let &[0x0F, 0x22, modrm] = code.get(i..i + 3)? else { return None };
    (modrm >> 3 & 7 == 4 && rex & 4 == 0).then_some(((modrm & 7) | (rex & 1) << 3, i as u8 + 3))
}

/// `CR4` bits and the guest `CPUID` bits (leaf, register: 0 `EBX`, 1 `ECX`, 2 `EDX`, bit) that offer them: `CET` by shadow stacks or IBT.
const CR4_OFFERED: [(u32, u32, u8, u32); 23] = [
    (0, 1, 2, 1), (1, 1, 2, 1), (2, 1, 2, 4), (3, 1, 2, 2), (4, 1, 2, 3), (5, 1, 2, 6), (6, 1, 2, 7),
    (7, 1, 2, 13), (9, 1, 2, 24), (10, 1, 2, 25), (11, 7, 1, 2), (12, 7, 1, 16), (13, 1, 1, 5), (14, 1, 1, 6),
    (16, 7, 0, 0), (17, 1, 1, 17), (18, 1, 1, 26), (20, 7, 0, 7), (21, 7, 0, 20), (22, 7, 1, 3), (23, 7, 1, 7),
    (23, 7, 2, 20), (24, 7, 1, 31),
];

/// The #GP a `MOV CR4` raises on the CPU the guest sees (SDM vol. 2B, `MOV`—Move to/from Control Registers):
/// a bit its `CPUID` does not offer, `PCIDE` set outside IA-32e mode or with `CR3[11:0]` non-zero, `LA57` changed
/// or `PAE` cleared in IA-32e mode, `CET` with `CR0.WP` clear.
pub fn cr4_refused(old: u64, new: u64, vmcb: &Vmcb, l1: Leaf, l7: Leaf) -> bool {
    const CET: u64 = crate::cpu::cfi::CR4_CET;
    let offered = CR4_OFFERED.iter().fold(cr4::PCE, |m, &(bit, leaf, reg, from)| {
        let l = if leaf == 1 { l1 } else { l7 };
        let r = [l.ebx, l.ecx, l.edx][reg as usize];
        if r >> from & 1 != 0 { m | 1 << bit } else { m }
    });
    let long = vmcb.rd64(off::EFER) & efer::LMA != 0;
    let changed = old ^ new;
    new & !(offered & !cr4::PKE) != 0
        || (new & cr4::PCIDE != 0 && old & cr4::PCIDE == 0 && (!long || vmcb.rd64(off::CR3) & 0xFFF != 0))
        || (long && (changed & cr4::LA57 != 0 || new & cr4::PAE == 0))
        || (new & CET != 0 && vmcb.rd64(off::CR0) & cr0::WP == 0)
}
