// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! With CR4.MCE clear a machine check is a shutdown.
//! The handler runs on its IST stack with IF and NMIs as the interrupted code left them, so the record is atomics: no lock, no allocation.

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

use crate::cpu::features::{CpuIdent, Vendor};

/// CR4 bit 6.
pub const CR4_MCE: u64 = 1 << 6;
pub const MSR_MCG_CAP: u32 = 0x179;
pub const MSR_MCG_STATUS: u32 = 0x17a;
pub const MSR_MCG_CTL: u32 = 0x17b;
/// IA32_MCG_EXT_CTL, bit 0: a machine check goes to the CPU it concerns and no other.
pub const MSR_MCG_EXT_CTL: u32 = 0x4d0;
const MSR_MC0_CTL: u32 = 0x400;

/// IA32_MCi_STATUS; ADDR and MISC follow it.
pub const fn status_msr(bank: u32) -> u32 {
    MSR_MC0_CTL + 4 * bank + 1
}
/// The banks the architectural registers reach.
pub const MAX_BANKS: u32 = 32;

/// IA32_MCG_STATUS.
pub mod mcg {
    /// The interrupted code can go on.
    pub const RIPV: u64 = 1 << 0;
    /// The saved RIP is the instruction that met the error.
    pub const EIPV: u64 = 1 << 1;
    /// Another check while this is set shuts the machine down.
    pub const MCIP: u64 = 1 << 2;
    /// Only this CPU was told.
    pub const LMCES: u64 = 1 << 3;
}

/// IA32_MCi_STATUS. POISON and DEFERRED are AMD's.
pub mod st {
    pub const VAL: u64 = 1 << 63;
    pub const OVER: u64 = 1 << 62;
    pub const UC: u64 = 1 << 61;
    pub const EN: u64 = 1 << 60;
    pub const MISCV: u64 = 1 << 59;
    pub const ADDRV: u64 = 1 << 58;
    pub const PCC: u64 = 1 << 57;
    pub const S: u64 = 1 << 56;
    pub const AR: u64 = 1 << 55;
    pub const DEFERRED: u64 = 1 << 44;
    pub const POISON: u64 = 1 << 43;
}

/// The two error codes the SDM gives an action for: a data load, an instruction fetch.
const CODES_CONSUMED: [u64; 2] = [0x134, 0x150];

/// Banks that are not switched on whole: vendor, family, last model, bank, control word. 0 leaves the register alone.
/// From Linux `arch/x86/kernel/cpu/mce`: before Nehalem the control of bank 0 belongs to the firmware, and the K8 north bridge
/// reports graphics-aperture walks that are no error.
const CONTROL_EXCEPTIONS: [(Vendor, u16, u16, u32, u64); 2] =
    [(Vendor::Intel, 6, 0x19, 0, 0), (Vendor::Amd, 0xF, u16::MAX, 4, !(1 << 10))];

/// What this CPU's banks can do. A hybrid part's cores differ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    pub banks: u32,
    pub ctl: bool,
    pub cmci: bool,
    pub lmce: bool,
    /// STATUS.S and STATUS.AR mean something.
    pub ser: bool,
    /// AMD: consumed poison stops at the task that met it.
    pub succor: bool,
    /// AMD: OVER does not hide a lost fatal error.
    pub overflow_ok: bool,
    /// A check that is not local reaches every CPU at once.
    pub broadcast: bool,
    pub ident: CpuIdent,
}

/// What a bank says, from nothing to the worst.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Grade {
    Empty,
    Corrected,
    Deferred,
    /// Another thread of this core is about to consume it. The bank is that thread's to clear.
    Elsewhere,
    /// This CPU was about to consume it.
    Consumed,
    Fatal,
}

impl Caps {
    /// Does a corrected error raise an interrupt? `wanted`: Kconfig `X86_MCA_CMCI`. Without it only the look of each period finds one.
    pub const fn interrupts(&self, wanted: bool) -> bool {
        wanted && self.cmci
    }

    pub fn decode(mcg_cap: u64, e7_ebx: u32, ident: CpuIdent) -> Self {
        let on = |bit: u32| mcg_cap >> bit & 1 != 0;
        let amd = matches!(ident.vendor, Vendor::Amd | Vendor::Hygon);
        Self {
            banks: (mcg_cap as u32 & 0xff).min(MAX_BANKS),
            ctl: on(8),
            cmci: on(10),
            lmce: on(27),
            ser: on(24),
            succor: amd && e7_ebx & 1 << 1 != 0,
            overflow_ok: amd && e7_ebx & 1 != 0,
            broadcast: matches!(ident.vendor, Vendor::Intel) && (ident.family > 6 || ident.family == 6 && ident.model >= 0x0E),
            ident,
        }
    }

    pub const fn all(&self) -> u32 {
        if self.banks >= MAX_BANKS { u32::MAX } else { (1 << self.banks) - 1 }
    }

    /// The word that switches `bank` on; `None` leaves its register alone.
    pub fn control(&self, bank: u32) -> Option<u64> {
        let id = &self.ident;
        CONTROL_EXCEPTIONS.iter()
            .find(|&&(v, family, last, b, _)| v == id.vendor && family == id.family && id.model <= last && b == bank)
            .map_or(Some(u64::MAX), |&(.., word)| (word != 0).then_some(word))
    }

    /// SDM vol. 3B, the classes of uncorrected recoverable errors; the AMD APM vol. 2 for a part without them.
    pub fn grade(&self, status: u64, mcg_status: u64) -> Grade {
        let has = |bit: u64| status & bit != 0;
        if !has(st::VAL) {
            return Grade::Empty;
        }
        if has(st::PCC) {
            return Grade::Fatal;
        }
        if !has(st::UC) {
            return if !self.ser && has(st::DEFERRED) { Grade::Deferred } else { Grade::Corrected };
        }
        // Not enabled: logged, and not what raised a check.
        if !has(st::EN) {
            return Grade::Deferred;
        }
        if !self.ser {
            return if self.succor && (self.overflow_ok || !has(st::OVER)) { Grade::Consumed } else { Grade::Fatal };
        }
        match (has(st::S), has(st::AR)) {
            (_, false) => Grade::Deferred,
            (false, true) => Grade::Fatal,
            (true, true) if has(st::OVER) || !CODES_CONSUMED.contains(&(status & 0xffff)) => Grade::Fatal,
            (true, true) if mcg_status & (mcg::RIPV | mcg::EIPV) == mcg::RIPV => Grade::Elsewhere,
            (true, true) => Grade::Consumed,
        }
    }

    /// The machine address of the page the bank names, when it names one and the error is no wider.
    pub const fn page(&self, bank: &Bank) -> Option<u64> {
        if bank.status & st::ADDRV == 0 {
            return None;
        }
        let known = if self.ser {
            // MISC: bits 5:0 the lowest address bit that is valid, 8:6 the kind of address, 2 a physical one.
            bank.status & st::MISCV != 0 && bank.misc & 0x3f <= 12 && bank.misc >> 6 & 7 == 2
        } else {
            bank.status & st::POISON != 0
        };
        if known { Some(bank.addr & 0x000f_ffff_ffff_f000) } else { None }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Bank {
    pub status: u64,
    pub addr: u64,
    pub misc: u64,
}

/// Can the CPU leave the check at all? Ring 3 can also be left behind: its task ends.
pub const fn can_leave(mcg_status: u64, user: bool) -> bool {
    mcg_status & mcg::RIPV != 0 || user && mcg_status & mcg::EIPV != 0
}

/// One CPU's rate of corrected-error interrupts: has it had more than `limit` in this second? `word` is the second and the count.
///
/// Mutation: never start a new second, and a machine that lives long enough polls for good.
pub fn storm(word: &AtomicU64, now_ms: u64, limit: u32) -> bool {
    let second = now_ms / 1000;
    let old = word.load(Ordering::Relaxed);
    let n = if old >> 32 == second & 0xffff_ffff { old as u32 } else { 0 };
    word.store(second << 32 | u64::from(n.saturating_add(1)), Ordering::Relaxed);
    n >= limit
}

/// Which of a CPU's two #MC stacks are in use. The CPU starts at the top of the stack its TSS names, so a check that comes while
/// the handler of the last one is on its way out would be written over that one's frame.
pub struct CheckStacks(AtomicU8);

impl CheckStacks {
    pub const fn new() -> Self {
        Self(AtomicU8::new(0))
    }

    /// The handler is on stack `on`, 0 or 1. The stack for the next check: the other, or this one again when the other holds an
    /// interrupted handler. `None`: this one did too, and its frame is gone.
    ///
    /// Before MCG_STATUS.MCIP is cleared: until then the CPU takes no second check.
    pub fn enter(&self, on: usize) -> Option<usize> {
        let before = self.0.fetch_or(1 << on, Ordering::AcqRel);
        if before >> on & 1 != 0 {
            return None;
        }
        Some(if before >> (on ^ 1) & 1 != 0 { on } else { on ^ 1 })
    }

    pub fn leave(&self, on: usize) {
        self.0.fetch_and(!(1 << on), Ordering::AcqRel);
    }
}

impl Default for CheckStacks {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Met {
    /// A bank of some CPU says why.
    Explained,
    /// No bank of any CPU says anything.
    Unexplained,
    /// A CPU did not come in time, or one is halting the machine.
    Alone,
}

/// A check that reaches every CPU: they come in, look at their banks one after the other, since cores share some, and leave
/// together. After [`Met::Alone`] the machine halts, so nothing is put back.
pub struct Rendezvous {
    round: AtomicU32,
    came: AtomicU32,
    turn: AtomicU32,
    explained: AtomicU32,
    left: AtomicU32,
}

impl Rendezvous {
    pub const fn new() -> Self {
        Self {
            round: AtomicU32::new(0),
            came: AtomicU32::new(0),
            turn: AtomicU32::new(0),
            explained: AtomicU32::new(0),
            left: AtomicU32::new(0),
        }
    }

    /// `look` answers whether this CPU's banks said anything. `give_up` ends the wait.
    pub fn meet(&self, cpus: u32, give_up: impl Fn() -> bool, look: impl FnOnce() -> bool) -> Met {
        let wait = |done: &dyn Fn() -> bool| {
            while !done() {
                if give_up() {
                    return false;
                }
                core::hint::spin_loop();
            }
            true
        };
        let round = self.round.load(Ordering::Acquire);
        let me = self.came.fetch_add(1, Ordering::AcqRel);
        if !wait(&|| self.came.load(Ordering::Acquire) >= cpus) || !wait(&|| self.turn.load(Ordering::Acquire) == me) {
            return Met::Alone;
        }
        if look() {
            self.explained.fetch_add(1, Ordering::Relaxed);
        }
        self.turn.fetch_add(1, Ordering::AcqRel);
        if !wait(&|| self.turn.load(Ordering::Acquire) >= cpus) {
            return Met::Alone;
        }
        let met = if self.explained.load(Ordering::Relaxed) == 0 { Met::Unexplained } else { Met::Explained };
        if self.left.fetch_add(1, Ordering::AcqRel) + 1 == cpus {
            for w in [&self.came, &self.turn, &self.explained, &self.left] {
                w.store(0, Ordering::Relaxed);
            }
            self.round.store(round.wrapping_add(1), Ordering::Release);
        } else if !wait(&|| self.round.load(Ordering::Acquire) != round) {
            return Met::Alone;
        }
        met
    }
}

impl Default for Rendezvous {
    fn default() -> Self {
        Self::new()
    }
}
/// CPUID.1:EDX bit 7 (MCE) and bit 14 (MCA).
const CPUID_MCE: u32 = 1 << 7;
const CPUID_MCA: u32 = 1 << 14;

pub const fn has_mce(edx: u32) -> bool {
    edx & CPUID_MCE != 0
}

/// Both MCE and MCA: `MCG_STATUS` exists.
pub const fn has_mcg_status(edx: u32) -> bool {
    edx & (CPUID_MCE | CPUID_MCA) == CPUID_MCE | CPUID_MCA
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Seen {
    pub count: u64,
    pub cpu: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub mcg_status: u64,
}

/// A second check on another CPU overwrites the fields. `count` says how many came.
pub struct Record {
    count: AtomicU64,
    cpu: AtomicU64,
    rip: AtomicU64,
    cs: AtomicU64,
    rflags: AtomicU64,
    mcg_status: AtomicU64,
}

impl Record {
    pub const fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            cpu: AtomicU64::new(0),
            rip: AtomicU64::new(0),
            cs: AtomicU64::new(0),
            rflags: AtomicU64::new(0),
            mcg_status: AtomicU64::new(0),
        }
    }

    /// Fields first, count last: a non-zero count sees this check or a later one.
    pub fn note(&self, cpu: u64, rip: u64, cs: u64, rflags: u64, mcg_status: u64) -> u64 {
        self.cpu.store(cpu, Ordering::Relaxed);
        self.rip.store(rip, Ordering::Relaxed);
        self.cs.store(cs, Ordering::Relaxed);
        self.rflags.store(rflags, Ordering::Relaxed);
        self.mcg_status.store(mcg_status, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn seen(&self) -> Seen {
        let count = self.count.load(Ordering::Acquire);
        Seen {
            count,
            cpu: self.cpu.load(Ordering::Relaxed),
            rip: self.rip.load(Ordering::Relaxed),
            cs: self.cs.load(Ordering::Relaxed),
            rflags: self.rflags.load(Ordering::Relaxed),
            mcg_status: self.mcg_status.load(Ordering::Relaxed),
        }
    }
}

impl Default for Record {
    fn default() -> Self {
        Self::new()
    }
}

pub static RECORD: Record = Record::new();

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use hw::*;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod hw {
    use super::*;
    use crate::cpu::{features, rdmsr, wrmsr};
    use crate::firmware::platform::cpuid;

    const MSR_FEATURE_CONTROL: u32 = 0x3a;
    /// IA32_FEATURE_CONTROL: locked, and the firmware allows LMCE.
    const FEATURE_LMCE: u64 = 1 << 20 | 1;
    const MSR_MC0_CTL2: u32 = 0x280;
    /// IA32_MCi_CTL2: bit 30 asks for the interrupt, 14:0 is how many errors it takes.
    const CTL2_CMCI: u64 = 1 << 30;
    const CTL2_THRESHOLD: u64 = 0x7fff;

    /// The banks whose corrected errors interrupt this CPU.
    static MINE: [AtomicU32; azos_limits::NR_CPUS] = [const { AtomicU32::new(0) }; azos_limits::NR_CPUS];
    /// A bank that held an error when its CPU started: the last one's status, and how many there were.
    static LEFT_OVER: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

    /// Call after the #MC gate has its own IST stack. The bool is CR4.MCE as read back.
    pub fn enable_this_cpu() -> bool {
        if !has_mce(cpuid(1, 0).3) {
            return false;
        }
        let cr4 = crate::mmu::cpu::read_cr4();
        if cr4 & CR4_MCE == 0 {
            // SAFETY: CPL 0; CR4.MCE is architectural when CPUID.1:EDX.MCE.
            unsafe { core::arch::asm!("mov cr4, {}", in(reg) cr4 | CR4_MCE, options(nostack, preserves_flags)) };
        }
        crate::mmu::cpu::read_cr4() & CR4_MCE != 0
    }

    /// `IA32_MCG_STATUS`, or 0 when the CPU has no MCA. A missing MSR raises #GP, and the #MC handler must not take one.
    pub fn mcg_status() -> u64 {
        if has_mcg_status(cpuid(1, 0).3) { rdmsr(MSR_MCG_STATUS) } else { 0 }
    }

    /// `None`: no banks to read. CPUID and one MSR, so a handler may ask.
    pub fn caps() -> Option<Caps> {
        if !has_mcg_status(cpuid(1, 0).3) {
            return None;
        }
        let e7_ebx = if cpuid(0x8000_0000, 0).0 >= 0x8000_0007 { cpuid(0x8000_0007, 0).1 } else { 0 };
        Some(Caps::decode(rdmsr(MSR_MCG_CAP), e7_ebx, features::detect().ident))
    }

    /// Switch this CPU's banks on. What the last boot left in them is counted, then cleared: it is not this boot's.
    pub fn banks_on() {
        let Some(caps) = caps() else { return };
        if caps.ctl {
            wrmsr(MSR_MCG_CTL, u64::MAX);
        }
        for bank in 0..caps.banks {
            if let Some(word) = caps.control(bank) {
                wrmsr(MSR_MC0_CTL + 4 * bank, word);
            }
            let status = rdmsr(status_msr(bank));
            if status & st::VAL != 0 {
                LEFT_OVER[0].store(status, Ordering::Relaxed);
                LEFT_OVER[1].fetch_add(1, Ordering::Relaxed);
            }
            clear(bank);
        }
        if caps.lmce && rdmsr(MSR_FEATURE_CONTROL) & FEATURE_LMCE == FEATURE_LMCE {
            wrmsr(MSR_MCG_EXT_CTL, rdmsr(MSR_MCG_EXT_CTL) | 1);
        }
    }

    /// Once: the status and the number of errors the banks held.
    pub fn take_left_over() -> Option<(u64, u64)> {
        let n = LEFT_OVER[1].swap(0, Ordering::Relaxed);
        (n != 0).then(|| (LEFT_OVER[0].load(Ordering::Relaxed), n))
    }

    pub fn read(bank: u32) -> Bank {
        let at = status_msr(bank);
        let status = rdmsr(at);
        let when = |valid: u64, msr: u32| if status & (st::VAL | valid) == st::VAL | valid { rdmsr(msr) } else { 0 };
        Bank { status, addr: when(st::ADDRV, at + 1), misc: when(st::MISCV, at + 2) }
    }

    pub fn clear(bank: u32) {
        wrmsr(status_msr(bank), 0);
    }

    /// The check is dealt with: another may come.
    pub fn done() {
        wrmsr(MSR_MCG_STATUS, 0);
    }

    /// Ask for an interrupt from every bank no other CPU has asked for. The banks this CPU then has.
    pub fn claim(cpu: usize, caps: &Caps) -> u32 {
        let mut mine = MINE[cpu].load(Ordering::Relaxed);
        for bank in 0..caps.banks {
            if mine >> bank & 1 != 0 {
                continue;
            }
            let msr = MSR_MC0_CTL2 + bank;
            let old = rdmsr(msr);
            if old & CTL2_CMCI != 0 {
                continue;
            }
            wrmsr(msr, old & !CTL2_THRESHOLD | CTL2_CMCI | 1);
            // A bank without the interrupt keeps the bit clear.
            if rdmsr(msr) & CTL2_CMCI != 0 {
                mine |= 1 << bank;
            }
        }
        MINE[cpu].store(mine, Ordering::Relaxed);
        mine
    }

    /// Give the banks up: before this CPU stops, and in a storm.
    pub fn release(cpu: usize) {
        let mine = MINE[cpu].swap(0, Ordering::Relaxed);
        for bank in (0..MAX_BANKS).filter(|b| mine >> b & 1 != 0) {
            wrmsr(MSR_MC0_CTL2 + bank, rdmsr(MSR_MC0_CTL2 + bank) & !CTL2_CMCI);
        }
    }

    pub fn mine(cpu: usize) -> u32 {
        MINE[cpu].load(Ordering::Relaxed)
    }
}
