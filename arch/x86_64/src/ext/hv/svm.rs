// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! AMD SVM VMCB (APM vol. 2, chapter 15 and appendix B). One 4 KiB page: control in `0..0x400`, save area from `0x400`. Little-endian fields at fixed offsets. A struct would hide which offset a bug is at.
//! [`Vmcb::check`] asks before `VMRUN`. `VMEXIT_INVALID` has no hint. A guest never gets the host's I/O ports or MSRs by default.

pub const PAGE: usize = 4096;
/// One bit per port, 64 Ki ports, plus the spill page.
pub const IOPM_BYTES: usize = 3 * PAGE;
/// Two bits (read, write) per MSR, three ranges.
pub const MSRPM_BYTES: usize = 2 * PAGE;

/// Bytes from the start of the VMCB.
pub mod off {
    /// CR reads in 15:0, writes in 31:16.
    pub const INTERCEPT_CR: usize = 0x00;
    pub const INTERCEPT_DR: usize = 0x04;
    /// Exception vectors 0..31.
    pub const INTERCEPT_EXCEPTIONS: usize = 0x08;
    pub const INTERCEPT_W3: usize = 0x0C;
    pub const INTERCEPT_W4: usize = 0x10;
    pub const INTERCEPT_W5: usize = 0x14;
    pub const PAUSE_FILTER_THRESH: usize = 0x3C;
    pub const PAUSE_FILTER_COUNT: usize = 0x3E;
    pub const IOPM_BASE_PA: usize = 0x40;
    pub const MSRPM_BASE_PA: usize = 0x48;
    pub const TSC_OFFSET: usize = 0x50;
    /// 0 is the host's ASID and is invalid for a guest.
    pub const GUEST_ASID: usize = 0x58;
    pub const TLB_CTL: usize = 0x5C;
    pub const INT_CTL: usize = 0x60;
    pub const INT_VECTOR: usize = 0x64;
    pub const INT_STATE: usize = 0x68;
    pub const EXIT_CODE: usize = 0x70;
    pub const EXIT_INFO_1: usize = 0x78;
    pub const EXIT_INFO_2: usize = 0x80;
    pub const EXIT_INT_INFO: usize = 0x88;
    pub const EXIT_INT_INFO_ERR: usize = 0x8C;
    /// Nested paging enable is bit 0.
    pub const NESTED_CTL: usize = 0x90;
    pub const EVENT_INJ: usize = 0xA8;
    pub const EVENT_INJ_ERR: usize = 0xAC;
    pub const NESTED_CR3: usize = 0xB0;
    /// LBR virtualization, virtual VMLOAD/VMSAVE.
    pub const VIRT_EXT: usize = 0xB8;
    /// Zero means reload everything.
    pub const CLEAN: usize = 0xC0;
    /// RIP after the intercepted instruction, with NRIPS.
    pub const NEXT_RIP: usize = 0xC8;

    pub const SAVE: usize = 0x400;
    /// Selector (u16), attributes (u16), limit (u32), base (u64).
    pub const ES: usize = 0x400;
    pub const CS: usize = 0x410;
    pub const SS: usize = 0x420;
    pub const DS: usize = 0x430;
    pub const FS: usize = 0x440;
    pub const GS: usize = 0x450;
    /// Limit and base only.
    pub const GDTR: usize = 0x460;
    pub const LDTR: usize = 0x470;
    /// Limit and base only.
    pub const IDTR: usize = 0x480;
    pub const TR: usize = 0x490;
    pub const CPL: usize = 0x4CB;
    /// `SVME` must be set.
    pub const EFER: usize = 0x4D0;
    pub const CR4: usize = 0x548;
    pub const CR3: usize = 0x550;
    pub const CR0: usize = 0x558;
    pub const DR7: usize = 0x560;
    pub const DR6: usize = 0x568;
    pub const RFLAGS: usize = 0x570;
    pub const RIP: usize = 0x578;
    pub const RSP: usize = 0x5D8;
    /// The one general register the VMCB holds.
    pub const RAX: usize = 0x5F8;
    pub const STAR: usize = 0x600;
    pub const LSTAR: usize = 0x608;
    pub const CSTAR: usize = 0x610;
    pub const SFMASK: usize = 0x618;
    pub const KERNEL_GS_BASE: usize = 0x620;
    pub const SYSENTER_CS: usize = 0x628;
    pub const SYSENTER_ESP: usize = 0x630;
    pub const SYSENTER_EIP: usize = 0x638;
    pub const CR2: usize = 0x640;
    /// Used with nested paging.
    pub const G_PAT: usize = 0x668;
}

pub mod icpt {
    pub const INTR: u32 = 1 << 0;
    pub const NMI: u32 = 1 << 1;
    pub const SMI: u32 = 1 << 2;
    pub const INIT: u32 = 1 << 3;
    /// Interrupt window: `V_IRQ` set in `INT_CTL` and the guest can take it.
    pub const VINTR: u32 = 1 << 4;
    /// The exit comes before IRET runs.
    pub const IRET: u32 = 1 << 20;
    pub const INVD: u32 = 1 << 22;
    pub const RDPMC: u32 = 1 << 15;
    pub const INVLPGA: u32 = 1 << 26;
    /// In `INTERCEPT_CR`.
    pub const CR4_WRITE: u32 = 1 << (16 + 4);
    pub const CPUID: u32 = 1 << 18;
    pub const HLT: u32 = 1 << 24;
    /// IN/OUT, per the I/O permission map.
    pub const IOIO_PROT: u32 = 1 << 27;
    /// RDMSR/WRMSR, per the MSR permission map.
    pub const MSR_PROT: u32 = 1 << 28;
    /// Shutdown (triple fault).
    pub const SHUTDOWN: u32 = 1 << 31;
    /// Mandatory. A VMCB without it fails the VMRUN checks.
    pub const VMRUN: u32 = 1 << 0;
    pub const VMMCALL: u32 = 1 << 1;
    pub const VMLOAD: u32 = 1 << 2;
    pub const VMSAVE: u32 = 1 << 3;
    pub const STGI: u32 = 1 << 4;
    pub const CLGI: u32 = 1 << 5;
    pub const SKINIT: u32 = 1 << 6;
    pub const RDTSCP: u32 = 1 << 7;
    pub const WBINVD: u32 = 1 << 9;
    pub const MONITOR: u32 = 1 << 10;
    pub const MWAIT: u32 = 1 << 11;
    pub const XSETBV: u32 = 1 << 13;
    /// Word 4 bits a guest with `EFER.SVME` would use to load or save host state at a physical address, or to mask host interrupts.
    pub const W4_FLOOR: u32 = VMRUN | VMLOAD | VMSAVE | STGI | CLGI | SKINIT;
    /// `#DB` and `#AC`: an exception whose delivery raises itself again loops inside the CPU without an exit (CVE-2015-8104, CVE-2015-5307).
    /// `#MC`: the host's, never the guest IDT's.
    pub const EXCEPTION_FLOOR: u32 =
        1 << super::super::inject::vector::DB | 1 << super::super::inject::vector::AC | 1 << super::super::inject::vector::MC;
}

pub mod ctl {
    pub const NP_ENABLE: u64 = 1;
    /// Pending virtual interrupt. With the `VINTR` intercept that is an exit.
    pub const V_IRQ: u32 = 1 << 8;
    /// `V_IRQ` is taken whatever the guest TPR says. The vLAPIC already checked priority.
    pub const V_IGN_TPR: u32 = 1 << 20;
    /// Host `EFLAGS.IF` masks physical interrupts in the guest, so a guest `cli` cannot hold off the host timer.
    pub const V_INTR_MASKING: u32 = 1 << 24;
    /// Shadow of `sti` / `mov ss`.
    pub const INT_SHADOW: u32 = 1;
    pub const EVENT_VALID: u32 = 1 << 31;
    pub const EVENT_ERR: u32 = 1 << 11;
    pub const EVENT_TYPE: u32 = 7 << 8;
    pub const EVENT_INTR: u32 = 0 << 8;
    pub const EVENT_NMI: u32 = 2 << 8;
    pub const EVENT_EXCEPTION: u32 = 3 << 8;
    pub const TLB_DO_NOTHING: u8 = 0;
    pub const TLB_FLUSH_ALL: u8 = 1;
    pub const TLB_FLUSH_ASID: u8 = 3;
    pub const TLB_FLUSH_ASID_LOCAL: u8 = 7;
}

pub mod code {
    /// An intercepted exception exits with this plus its vector.
    pub const EXCEPTION_BASE: u64 = 0x40;
    pub const DB: u64 = EXCEPTION_BASE + super::super::inject::vector::DB as u64;
    pub const AC: u64 = EXCEPTION_BASE + super::super::inject::vector::AC as u64;
    pub const MC: u64 = EXCEPTION_BASE + super::super::inject::vector::MC as u64;
    pub const INTR: u64 = 0x60;
    pub const NMI: u64 = 0x61;
    pub const VINTR: u64 = 0x64;
    pub const CPUID: u64 = 0x72;
    pub const PAUSE: u64 = 0x77;
    pub const CR4_WRITE: u64 = 0x14;
    pub const RDPMC: u64 = 0x6F;
    pub const IRET: u64 = 0x74;
    pub const INVLPGA: u64 = 0x7A;
    pub const HLT: u64 = 0x78;
    pub const IOIO: u64 = 0x7B;
    pub const MSR: u64 = 0x7C;
    pub const SMI: u64 = 0x62;
    pub const INIT: u64 = 0x63;
    pub const INVD: u64 = 0x76;
    pub const WBINVD: u64 = 0x89;
    /// Triple fault.
    pub const SHUTDOWN: u64 = 0x7F;
    pub const VMRUN: u64 = 0x80;
    pub const VMMCALL: u64 = 0x81;
    pub const VMLOAD: u64 = 0x82;
    pub const VMSAVE: u64 = 0x83;
    pub const STGI: u64 = 0x84;
    pub const CLGI: u64 = 0x85;
    pub const SKINIT: u64 = 0x86;
    pub const RDTSCP: u64 = 0x87;
    pub const MONITOR: u64 = 0x8A;
    pub const MWAIT: u64 = 0x8B;
    pub const XSETBV: u64 = 0x8D;
    pub const NPF: u64 = 0x400;
    /// Failed the VMRUN consistency checks.
    pub const INVALID: u64 = u64::MAX;
}

pub mod efer {
    pub const LME: u64 = 1 << 8;
    pub const LMA: u64 = 1 << 10;
    /// Must be set in the guest EFER.
    pub const SVME: u64 = 1 << 12;
}

pub mod cr0 {
    pub const PE: u64 = 1 << 0;
    pub const WP: u64 = 1 << 16;
    /// Not write-through.
    pub const NW: u64 = 1 << 29;
    pub const CD: u64 = 1 << 30;
    pub const PG: u64 = 1 << 31;
}

pub mod cr4 {
    pub const PAE: u64 = 1 << 5;
    pub const PCE: u64 = 1 << 8;
    pub const LA57: u64 = 1 << 12;
    pub const PCIDE: u64 = 1 << 17;
    pub const OSXSAVE: u64 = 1 << 18;
    /// Protection keys: never offered, so a guest that sets it gets the #GP of a CPU without them.
    pub const PKE: u64 = 1 << 22;
}

/// `RFLAGS` bit 1 is always set.
pub const RFLAGS_RESERVED1: u64 = 1 << 1;

/// A segment's attribute word from a GDT descriptor: the access byte
/// (descriptor bits 47:40) in bits 7:0 and the flags nibble (55:52) in
/// bits 11:8.
pub const fn attrib_from_descriptor(desc: u64) -> u16 {
    (((desc >> 40) & 0xFF) | ((desc >> 44) & 0xF00)) as u16
}

/// Attributes of a real-mode code segment (present, readable, accessed).
pub const ATTR_REAL_CODE: u16 = 0x9B;
/// Attributes of a real-mode data segment (present, writable, accessed).
pub const ATTR_REAL_DATA: u16 = 0x93;
/// Attributes of a busy 64-bit TSS.
pub const ATTR_TSS_BUSY: u16 = 0x8B;
/// Attributes of an LDT.
pub const ATTR_LDT: u16 = 0x82;

/// GPRs other than RAX. `VMRUN` swaps nothing else, so the stub loads and stores them. Field order is the stub's offsets.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(C)]
pub struct GuestRegs {
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
}

#[derive(Clone)]
#[repr(C, align(4096))]
pub struct Vmcb {
    bytes: [u8; PAGE],
}

impl Default for Vmcb {
    fn default() -> Self {
        Self::new()
    }
}

/// Why `VMRUN` would refuse this VMCB (AMD APM vol. 2, 15.5.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Invalid {
    GuestEferSvme,
    NoVmrunIntercept,
    AsidZero,
    Cr0CdNw,
    Cr0High,
    LongModeWithoutPae,
    EferReserved,
    DrHigh,
    AsidAboveCount,
    /// I/O or MSR intercept clear would hand the guest the host's ports or MSRs (`VM_HSAVE_PA`, `APIC_BASE`, `SPEC_CTRL`, ...).
    NoProtIntercepts,
    /// An [`icpt::W4_FLOOR`] or [`icpt::EXCEPTION_FLOOR`] intercept is clear.
    NoFloorIntercepts,
    BadPermissionMap,
    BadNestedCr3,
}

impl Vmcb {
    pub const fn new() -> Self {
        Self { bytes: [0; PAGE] }
    }

    pub fn as_bytes(&self) -> &[u8; PAGE] {
        &self.bytes
    }

    pub fn rd8(&self, at: usize) -> u8 {
        self.bytes[at]
    }

    pub fn wr8(&mut self, at: usize, v: u8) {
        self.bytes[at] = v;
    }

    pub fn rd16(&self, at: usize) -> u16 {
        u16::from_le_bytes([self.bytes[at], self.bytes[at + 1]])
    }

    pub fn rd32(&self, at: usize) -> u32 {
        let mut b = [0; 4];
        b.copy_from_slice(&self.bytes[at..at + 4]);
        u32::from_le_bytes(b)
    }

    pub fn rd64(&self, at: usize) -> u64 {
        let mut b = [0; 8];
        b.copy_from_slice(&self.bytes[at..at + 8]);
        u64::from_le_bytes(b)
    }

    pub fn wr16(&mut self, at: usize, v: u16) {
        self.bytes[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }

    pub fn wr32(&mut self, at: usize, v: u32) {
        self.bytes[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    pub fn wr64(&mut self, at: usize, v: u64) {
        self.bytes[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }

    pub fn or32(&mut self, at: usize, bits: u32) {
        let v = self.rd32(at) | bits;
        self.wr32(at, v);
    }

    pub fn set_segment(&mut self, at: usize, selector: u16, attrib: u16, limit: u32, base: u64) {
        self.wr16(at, selector);
        self.wr16(at + 2, attrib);
        self.wr32(at + 4, limit);
        self.wr64(at + 8, base);
    }

    pub fn segment(&self, at: usize) -> (u16, u16, u32, u64) {
        (self.rd16(at), self.rd16(at + 2), self.rd32(at + 4), self.rd64(at + 8))
    }

    /// `VMRUN` plus the SVM state instructions. `IOIO_PROT` and `MSR_PROT` or the guest reaches host ports and MSRs. `INVD`, `WBINVD`, `SMI` and `INIT` would touch host caches or the firmware. `HLT` must sleep the vCPU thread. `XSETBV` would write the host `XCR0` (not in the VMCB). `MONITOR`, `MWAIT`, `RDTSCP` and `SKINIT` are not offered by CPUID (`RDTSCP` also reads `TSC_AUX`, which the VMCB does not hold). `RDPMC` would read the host's counters; `INVLPGA` (live under the forced `EFER.SVME`) would drop TLB entries of any ASID.
    pub fn intercept_minimum(&mut self) {
        self.or32(off::INTERCEPT_W4,
            icpt::W4_FLOOR | icpt::VMMCALL | icpt::WBINVD | icpt::XSETBV | icpt::MONITOR | icpt::MWAIT | icpt::RDTSCP);
        self.or32(off::INTERCEPT_EXCEPTIONS, icpt::EXCEPTION_FLOOR);
        self.or32(off::INTERCEPT_W3,
            icpt::SHUTDOWN | icpt::INTR | icpt::IOIO_PROT | icpt::MSR_PROT | icpt::INVD | icpt::SMI | icpt::INIT
                | icpt::HLT | icpt::RDPMC | icpt::INVLPGA);
    }

    pub fn enable_nested_paging(&mut self, n_cr3: u64) {
        self.wr64(off::NESTED_CTL, self.rd64(off::NESTED_CTL) | ctl::NP_ENABLE);
        self.wr64(off::NESTED_CR3, n_cr3);
    }

    /// [`Vmcb::check`] refuses a VMCB whose map is unset or not page-aligned.
    pub fn set_iopm(&mut self, pa: u64) {
        self.wr64(off::IOPM_BASE_PA, pa);
    }

    pub fn set_msrpm(&mut self, pa: u64) {
        self.wr64(off::MSRPM_BASE_PA, pa);
    }

    /// 16-bit flat real mode at `rip` (`< 0x10000`), `EFER.SVME` set. Caller still sets both permission maps and nested paging before [`Vmcb::check`] passes.
    pub fn init_real_mode(&mut self, rip: u16, asid: u32) {
        for seg in [off::ES, off::SS, off::DS, off::FS, off::GS] {
            self.set_segment(seg, 0, ATTR_REAL_DATA, 0xFFFF, 0);
        }
        self.set_segment(off::CS, 0, ATTR_REAL_CODE, 0xFFFF, 0);
        self.set_segment(off::LDTR, 0, ATTR_LDT, 0xFFFF, 0);
        self.set_segment(off::TR, 0, ATTR_TSS_BUSY, 0xFFFF, 0);
        self.set_segment(off::GDTR, 0, 0, 0xFFFF, 0);
        self.set_segment(off::IDTR, 0, 0, 0xFFFF, 0);
        self.wr64(off::EFER, efer::SVME);
        // ET (bit 4) is the reset value's always-one bit; CD/NW stay clear.
        self.wr64(off::CR0, 1 << 4);
        self.wr64(off::RFLAGS, RFLAGS_RESERVED1);
        self.wr64(off::RIP, rip as u64);
        self.wr64(off::DR6, super::vcpu::DR_RESET[4]);
        self.wr64(off::DR7, 0x400);
        // The architectural PAT reset value.
        self.wr64(off::G_PAT, 0x0007_0406_0007_0406);
        self.wr32(off::GUEST_ASID, asid);
        self.intercept_minimum();
        // The state a start or an INIT leaves, whatever the VMCB held before:
        // no paging structures, no event queued for injection, no interrupt
        // shadow, no interrupt window, and the ASID's old translations stale.
        for f in [off::CR2, off::CR3, off::CR4] {
            self.wr64(f, 0);
        }
        for f in [off::EVENT_INJ, off::EVENT_INJ_ERR, off::INT_STATE, off::EXIT_INT_INFO, off::EXIT_INT_INFO_ERR] {
            self.wr32(f, 0);
        }
        self.wr32(off::INT_CTL, ctl::V_INTR_MASKING);
        self.wr32(off::INTERCEPT_W3, self.rd32(off::INTERCEPT_W3) & !icpt::VINTR);
        self.wr32(off::TLB_CTL, ctl::TLB_FLUSH_ALL as u32);
    }

    /// First violation only, in the APM's order. `nasid` is `SvmCaps::nasid`: an ASID at or above it is `VMEXIT_INVALID`.
    pub fn check(&self, nasid: u32) -> Result<(), Invalid> {
        let efer = self.rd64(off::EFER);
        if efer & efer::SVME == 0 {
            return Err(Invalid::GuestEferSvme);
        }
        if self.rd32(off::INTERCEPT_W4) & icpt::VMRUN == 0 {
            return Err(Invalid::NoVmrunIntercept);
        }
        let asid = self.rd32(off::GUEST_ASID);
        if asid == 0 {
            return Err(Invalid::AsidZero);
        }
        if asid >= nasid {
            return Err(Invalid::AsidAboveCount);
        }
        let cr0 = self.rd64(off::CR0);
        if cr0 >> 32 != 0 {
            return Err(Invalid::Cr0High);
        }
        if cr0 & cr0::CD == 0 && cr0 & cr0::NW != 0 {
            return Err(Invalid::Cr0CdNw);
        }
        // Defined EFER bits: SCE 0, LME 8, LMA 10, NXE 11, SVME 12, LMSLE 13,
        // FFXSR 14, TCE 15, AIBRSE 21 (this port sets none beyond SVME).
        const EFER_DEFINED: u64 = 1 | 1 << 8 | 1 << 10 | 1 << 11 | 1 << 12 | 1 << 13 | 1 << 14 | 1 << 15 | 1 << 21;
        if efer & !EFER_DEFINED != 0 || (efer & efer::LMA != 0 && efer & efer::LME == 0) {
            return Err(Invalid::EferReserved);
        }
        if efer & efer::LME != 0 && cr0 & cr0::PG != 0
            && (self.rd64(off::CR4) & cr4::PAE == 0 || cr0 & cr0::PE == 0)
        {
            return Err(Invalid::LongModeWithoutPae);
        }
        if self.rd64(off::DR6) >> 32 != 0 || self.rd64(off::DR7) >> 32 != 0 {
            return Err(Invalid::DrHigh);
        }
        let w3 = self.rd32(off::INTERCEPT_W3);
        if w3 & (icpt::IOIO_PROT | icpt::MSR_PROT) != icpt::IOIO_PROT | icpt::MSR_PROT {
            return Err(Invalid::NoProtIntercepts);
        }
        if self.rd32(off::INTERCEPT_W4) & icpt::W4_FLOOR != icpt::W4_FLOOR
            || self.rd32(off::INTERCEPT_EXCEPTIONS) & icpt::EXCEPTION_FLOOR != icpt::EXCEPTION_FLOOR
        {
            return Err(Invalid::NoFloorIntercepts);
        }
        let bad = |pa: u64| pa == 0 || pa & (PAGE as u64 - 1) != 0;
        if bad(self.rd64(off::IOPM_BASE_PA)) || bad(self.rd64(off::MSRPM_BASE_PA)) {
            return Err(Invalid::BadPermissionMap);
        }
        if self.rd64(off::NESTED_CTL) & ctl::NP_ENABLE != 0 && self.rd64(off::NESTED_CR3) & (PAGE as u64 - 1) != 0 {
            return Err(Invalid::BadNestedCr3);
        }
        Ok(())
    }
}
