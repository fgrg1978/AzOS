// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Probe is a pure decision over CPUID and the lock MSRs (`VM_CR.SVMDIS`, `IA32_FEATURE_CONTROL`). Firmware off is no hypervisor, with a record, unless Kconfig is `require`.
//! SVM when it is usable, otherwise VMX with EPT, unrestricted guest and `INVEPT` when [`vmx::Controls::resolve`] accepts every control. Nothing here runs a guest until the monitor asks.

/// The syscall entry's BHB-clearing loop after a VM exit, before any host indirect branch. Clobbers eax and ecx.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
macro_rules! bhb_clear_after_exit {
    () => {
        ".if {mit_bhb}
        cmp word ptr [rip + {user_mit} + 1], 0
        je 2f
        call x86_bhb_clear_loop
        2:
        .endif"
    };
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
const BHB_ON_EXIT: u32 =
    (azos_arch_api::isa::x86_64::MIT_BHI.allowed() && !cfg!(feature = "x86-bhb-vmexit-canary")) as u32;

/// Zeroes every GPR but rsp once the guest's values are saved, so no host path can consume them, even speculatively.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
macro_rules! clear_guest_gprs_after_exit {
    () => {
        ".if {clear_gprs}
        xor eax, eax
        xor ebx, ebx
        xor ecx, ecx
        xor edx, edx
        xor esi, esi
        xor edi, edi
        xor ebp, ebp
        xor r8d, r8d
        xor r9d, r9d
        xor r10d, r10d
        xor r11d, r11d
        xor r12d, r12d
        xor r13d, r13d
        xor r14d, r14d
        xor r15d, r15d
        .endif"
    };
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
const CLEAR_GPRS_ON_EXIT: u32 = !cfg!(feature = "x86-gpr-vmexit-canary") as u32;

/// Overwrites the guest's return stack entries before the host's first unbalanced RET: byte 3 of `X86_USER_MIT`
/// holds the number of rounds, each two calls whose return addresses are dropped. The lfence stops a mispredicted
/// loop exit. Clobbers ecx.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
macro_rules! rsb_fill_after_exit {
    () => {
        ".if {mit_rsb}
        movzx ecx, byte ptr [rip + {user_mit} + 3]
        test ecx, ecx
        jz 4f
        3:
        call 5f
        int3
        5:
        call 6f
        int3
        6:
        add rsp, 16
        dec ecx
        jnz 3b
        lfence
        4:
        .endif"
    };
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
const RSB_ON_EXIT: u32 =
    (azos_arch_api::isa::x86_64::MIT_SPECTRE_V2.allowed() && !cfg!(feature = "x86-rsb-vmexit-canary")) as u32;

pub mod apic;
pub mod cpuid;
pub mod entry;
pub mod ept;
pub mod exit;
pub mod inject;
pub mod mmio;
pub mod msr;
pub mod npt;
pub mod probe;
pub mod serve;
pub mod svm;
pub mod vcpu;
pub mod vmx;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod hw;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod vmx_hw;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
use azos_arch_api::GuestCtx;
use azos_arch_api::{
    Exit as CommonExit, HvKind, HvStatus, Hypervisor, RawExit, Stage2Root, StageError, StagePerms, StageTableMem,
};

use crate::mmu::{self, WalkError};

#[derive(Clone, Copy, Debug, Default)]
pub struct HvImpl;

/// NPT entries are x86 PTEs. EPT entries are not ([`ept`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    Npt,
    Ept,
}

impl HvImpl {
    pub fn format() -> Format {
        if probe::record().kind == probe::Kind::Vmx { Format::Ept } else { Format::Npt }
    }
}

/// An NPT table is one 4 KiB frame.
struct Tables<'a>(&'a mut dyn StageTableMem);

impl mmu::TableMem for Tables<'_> {
    fn read(&self, table: usize, idx: usize) -> u64 {
        self.0.read(table as u64 + idx as u64 * 8)
    }
    fn write(&mut self, table: usize, idx: usize, word: u64) {
        self.0.write(table as u64 + idx as u64 * 8, word)
    }
    fn alloc_table(&mut self) -> Option<usize> {
        self.0.alloc(1).map(|pa| pa as usize)
    }
}

struct View<'a>(&'a dyn StageTableMem);

impl mmu::TableMem for View<'_> {
    fn read(&self, table: usize, idx: usize) -> u64 {
        self.0.read(table as u64 + idx as u64 * 8)
    }
    fn write(&mut self, _table: usize, _idx: usize, _word: u64) {}
    fn alloc_table(&mut self) -> Option<usize> {
        None
    }
}

fn walk_error(e: WalkError) -> StageError {
    match e {
        WalkError::NotCanonical => StageError::OutOfRange,
        WalkError::Misaligned | WalkError::Mmu(_) => StageError::Misaligned,
        WalkError::NoMemory => StageError::NoMemory,
        WalkError::AlreadyMapped | WalkError::HugeLeafInTheWay => StageError::Overlap,
        WalkError::NotMapped => StageError::NotMapped,
    }
}

fn access(p: StagePerms) -> npt::GuestAccess {
    npt::GuestAccess { write: p.write, exec: p.exec }
}

fn free_tree(mem: &mut dyn StageTableMem, f: Format, table: u64, level: usize) {
    if level > 0 {
        for i in 0..512u64 {
            let w = mem.read(table + i * 8);
            let next = match f {
                Format::Npt => mmu::is_table(w, level).then(|| mmu::phys_addr(w) as u64),
                Format::Ept => ept::is_table(w, level).then_some(w & ept::ADDR_MASK),
            };
            if let Some(next) = next {
                free_tree(mem, f, next, level - 1);
            }
        }
    }
    mem.free(table, 1);
}

/// Leaves SVM or VMX operation on this CPU, interrupts off, before it parks or restarts: VMX root blocks INIT.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn leave_this_cpu() {
    vmx_hw::disable_this_cpu();
    if hw::svm_enabled_this_cpu() {
        hw::svm_disable_this_cpu();
    }
}

impl Format {
    /// 47 for both: the host PTE builder refuses a non-canonical address, and EPT uses the same walk.
    pub const fn gpa_bits(self) -> u8 {
        47
    }

    /// Levels live in `Stage2Root::aux`. The guest memory walk reads them.
    pub fn create(self, mem: &mut dyn StageTableMem) -> Result<Stage2Root, StageError> {
        let root = mem.alloc(1).ok_or(StageError::NoMemory)?;
        let levels = match self {
            Format::Npt => mmu::levels(),
            Format::Ept => ept::LEVELS,
        };
        Ok(Stage2Root { root, aux: levels as u64 })
    }

    pub fn map(
        self,
        s2: &Stage2Root,
        mem: &mut dyn StageTableMem,
        gpa: u64,
        hpa: u64,
        perms: StagePerms,
    ) -> Result<(), StageError> {
        if gpa >> self.gpa_bits() != 0 {
            return Err(StageError::OutOfRange);
        }
        let (root, gpa, hpa) = (s2.root as usize, gpa as usize, hpa as usize);
        let r = match self {
            Format::Npt => npt::map(&mut Tables(mem), root, s2.aux as usize, gpa, hpa, 0, access(perms), false),
            Format::Ept => ept::map(&mut Tables(mem), root, gpa, hpa, access(perms)),
        };
        r.map_err(walk_error)
    }

    pub fn unmap(self, s2: &Stage2Root, mem: &mut dyn StageTableMem, gpa: u64) -> Result<u64, StageError> {
        let (root, gpa) = (s2.root as usize, gpa as usize);
        let r = match self {
            Format::Npt => {
                match mmu::translate(&View(mem), root, s2.aux as usize, gpa) {
                    // A larger leaf covers it: unmapping part of it is not a 4 KiB unmap.
                    Some(l) if l.level != 0 => return Err(StageError::Overlap),
                    _ => {}
                }
                mmu::unmap(&mut Tables(mem), root, s2.aux as usize, gpa).map(|l| l.phys as u64)
            }
            Format::Ept => ept::unmap(&mut Tables(mem), root, gpa),
        };
        r.map_err(walk_error)
    }

    pub fn translate(self, s2: &Stage2Root, mem: &dyn StageTableMem, gpa: u64) -> Option<(u64, StagePerms)> {
        let (root, gpa) = (s2.root as usize, gpa as usize);
        let (phys, a) = match self {
            Format::Npt => {
                let l = mmu::translate(&View(mem), root, s2.aux as usize, gpa)?;
                let p = mmu::perms_of(l.word);
                (l.phys as u64, npt::GuestAccess { write: p.write, exec: p.exec })
            }
            Format::Ept => {
                let l = ept::translate(&View(mem), root, gpa)?;
                (l.phys, ept::access_of(l.word))
            }
        };
        Some((phys, StagePerms { write: a.write, exec: a.exec }))
    }
}

impl Hypervisor for HvImpl {
    fn kind(&self) -> HvKind {
        match probe::record().kind {
            probe::Kind::Vmx => HvKind::X86Vmx,
            _ => HvKind::X86Svm,
        }
    }

    fn status(&self) -> HvStatus {
        let c = probe::record();
        match c.kind {
            probe::Kind::Svm => HvStatus::Usable(HvKind::X86Svm),
            #[cfg(all(target_arch = "x86_64", target_os = "none"))]
            probe::Kind::Vmx if vmx_hw::controls().is_none() => {
                HvStatus::Absent("VMX lacks a control the guest entry needs")
            }
            probe::Kind::Vmx => HvStatus::Usable(HvKind::X86Vmx),
            probe::Kind::None => HvStatus::Absent(c.why.name()),
        }
    }

    fn gpa_bits(&self) -> u8 {
        Self::format().gpa_bits()
    }

    fn stage2_create(&self, mem: &mut dyn StageTableMem) -> Result<Stage2Root, StageError> {
        Self::format().create(mem)
    }

    fn stage2_map(
        &self,
        s2: &Stage2Root,
        mem: &mut dyn StageTableMem,
        gpa: u64,
        hpa: u64,
        perms: StagePerms,
    ) -> Result<(), StageError> {
        Self::format().map(s2, mem, gpa, hpa, perms)
    }

    fn stage2_unmap(&self, s2: &Stage2Root, mem: &mut dyn StageTableMem, gpa: u64) -> Result<u64, StageError> {
        Self::format().unmap(s2, mem, gpa)
    }

    fn stage2_translate(&self, s2: &Stage2Root, mem: &dyn StageTableMem, gpa: u64) -> Option<(u64, StagePerms)> {
        Self::format().translate(s2, mem, gpa)
    }

    /// `TLB_CTL` on the next entry (VMX: `INVEPT` and `INVVPID`). A CPU in the guest is kicked with the reschedule IPI and waited for.
    fn stage2_flush(&self, vmid: u16) {
        // Interrupts stay masked for the whole flush. `me` is skipped and every other CPU is kicked, so a migration after the id is read would miss a CPU still in this guest. Waiting needs the other CPU's interrupts.
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            use azos_arch_api::Interrupts as _;
            let irq = crate::X86_64.disable_all();
            vcpu::flush(vmid, crate::cpu::percpu_id(), &mut |cpu| {
                crate::irq::apic::send_ipi(cpu, crate::irq::encode::RESCHED_VECTOR);
            });
            crate::X86_64.restore(irq);
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        vcpu::flush(vmid, usize::MAX, &mut |_| {});
    }

    fn stage2_destroy(&self, s2: Stage2Root, mem: &mut dyn StageTableMem) {
        if let Some(h) = vcpu::host() {
            vcpu::slots_release(h, s2.root);
        }
        free_tree(mem, Self::format(), s2.root, (s2.aux as usize).saturating_sub(1));
    }

    /// Both backends hand SVM exit words. VMX translates first ([`vmx::to_svm`]).
    fn decode_exit(&self, raw: &RawExit) -> CommonExit {
        vcpu::common(exit::svm(raw.code, raw.info[0], raw.info[1]))
    }

    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    fn can_enter(&self) -> bool {
        match probe::record().kind {
            probe::Kind::Svm => vcpu::host().is_some(),
            probe::Kind::Vmx => vcpu::host().is_some() && vmx_hw::controls().is_some(),
            probe::Kind::None => false,
        }
    }

    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    fn enter(&self, ctx: &mut GuestCtx) -> CommonExit {
        let Some(h) = vcpu::host() else { return CommonExit::InvalidState };
        match probe::record().kind {
            probe::Kind::Svm => vcpu::enter(&mut hw::Hw(h), h, ctx),
            probe::Kind::Vmx => vcpu::enter(&mut vmx_hw::VmxHw(hw::Hw(h)), h, ctx),
            probe::Kind::None => CommonExit::InvalidState,
        }
    }
}
