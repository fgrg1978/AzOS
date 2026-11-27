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
use super::svm::{code, off, GuestRegs, Vmcb};

/// `CR4.OSXSAVE`.
const CR4_OSXSAVE: u64 = 1 << 18;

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
            osxsave: vmcb.rd64(off::CR4) & CR4_OSXSAVE != 0,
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
                code::WBINVD | code::INVD => {
                    self.skip(vmcb, 2);
                    Served::Resume
                }
                code::RDTSCP | code::MONITOR | code::MWAIT | code::SKINIT | code::VMRUN | code::VMLOAD
                | code::VMSAVE | code::STGI | code::CLGI => {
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
        if vmcb.rd64(off::CR4) & CR4_OSXSAVE == 0 {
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
