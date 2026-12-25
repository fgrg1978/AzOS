// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! C-state ladder for `Cpu::cpu_idle`. Depth 0 is `hlt`.
//! A latency is never guessed. Too short a number lets the governor miss a real-time deadline (I3). AMD and Hygon get one `MWAITX` C1. Deeper states come from ACPI I/O, not from a hint.

use super::features::{decode_ident, CpuIdent, CpuidLeaves, Vendor};

/// The energy model keeps four states per domain. One of them is `hlt`.
pub const MAX_STATES: usize = 3;
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CState {

    pub name: &'static str,
    /// MWAIT EAX. Bits 7:4 are the C-state (0 means C1). Bits 3:0 are the sub-state.
    pub hint: u8,
    /// Microseconds from a wake event back to running.
    pub exit_latency_us: u32,

    pub target_residency_us: u32,
}

impl CState {
    const fn new(name: &'static str, hint: u8, exit: u32, residency: u32) -> Self {
        Self { name, hint, exit_latency_us: exit, target_residency_us: residency }
    }

    /// A non-zero C-state in bits 7:4 may stop the local APIC timer and the TSC. C1 never does.
    pub const fn may_stop_timer(&self) -> bool {
        self.hint >> 4 != 0
    }
}


#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wait {

    Mwait,

    Mwaitx,
}


#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ladder {
    n: u8,
    wait: Wait,
    states: [CState; MAX_STATES],
}

const NO_STATE: CState = CState::new("", 0, 0, 0);

impl Ladder {

    pub const EMPTY: Self = Self { n: 0, wait: Wait::Mwait, states: [NO_STATE; MAX_STATES] };


    pub fn states(&self) -> &[CState] {
        &self.states[..self.n as usize]
    }


    pub fn wait(&self) -> Wait {
        self.wait
    }

    /// Name, exit latency in microseconds, residency in microseconds. Depth 0 is `hlt`, which I3 does not bound. Past the ladder, the deepest state.
    pub fn model_state(&self, depth: u8) -> (&'static str, u32, u32) {
        match self.pick(depth) {
            None => ("hlt", 0, 0),
            Some(s) => (s.name, s.exit_latency_us, s.target_residency_us),
        }
    }

    /// `None` means `hlt`. A depth past the ladder clamps to the deepest state, never deeper than asked.
    pub fn pick(&self, depth: u8) -> Option<&CState> {
        let n = self.n as usize;
        if depth == 0 || n == 0 {
            return None;
        }
        Some(&self.states[(depth as usize).min(n) - 1])
    }

    /// True when the real exit is slower than the model claimed, so I3 would miss. `hlt` is not checked.
    pub fn understates(&self, depth: u8, model_exit_us: u32) -> bool {
        self.pick(depth).is_some_and(|s| s.exit_latency_us > model_exit_us)
    }

    /// `claims[i]` is the exit latency claimed for depth `i + 1`. Stops at the first depth that understates it.
    pub fn depth_within_claims(&self, claims: &[u32]) -> u8 {
        let ok = claims.iter().enumerate().take_while(|(i, c)| !self.understates(*i as u8 + 1, **c)).count();
        ok.min(u8::MAX as usize) as u8
    }
}

// Exit latency and target residency, in microseconds. Shallow C1 is `hlt` and is not listed. Each family has C1E, C6, and its deepest package state.

const HSW: &[CState] =
    &[CState::new("C1E", 0x01, 10, 20), CState::new("C6", 0x20, 133, 400), CState::new("C10", 0x60, 2600, 7700)];
const SKL: &[CState] =
    &[CState::new("C1E", 0x01, 10, 20), CState::new("C6", 0x20, 85, 200), CState::new("C10", 0x60, 890, 5000)];
/// C6 exit costs about twice what Skylake's does.
const ICL: &[CState] = &[CState::new("C1E", 0x01, 4, 4), CState::new("C6", 0x20, 170, 600)];
const SKX: &[CState] = &[CState::new("C1E", 0x01, 10, 20), CState::new("C6", 0x20, 133, 600)];
const ICX: &[CState] = &[CState::new("C1E", 0x01, 4, 4), CState::new("C6", 0x20, 170, 600)];
const SPR: &[CState] = &[CState::new("C1E", 0x01, 2, 4), CState::new("C6", 0x20, 290, 800)];
const ADL: &[CState] =
    &[CState::new("C1E", 0x01, 2, 4), CState::new("C6", 0x20, 220, 600), CState::new("C10", 0x60, 680, 2000)];
/// Goldmont and Goldmont Plus. The firmware sets the exit of C6 and deeper in the package IRTL registers, which nothing here reads.
const BXT: &[CState] = &[CState::new("C1E", 0x01, 10, 20)];
const DNV: &[CState] = &[CState::new("C1E", 0x01, 10, 20), CState::new("C6", 0x20, 50, 500)];
const SNR: &[CState] = &[CState::new("C1E", 0x01, 15, 25), CState::new("C6", 0x20, 130, 500)];
/// Alder Lake-N: Gracemont cores alone.
const GMT: &[CState] =
    &[CState::new("C1E", 0x01, 2, 4), CState::new("C6", 0x20, 195, 585), CState::new("C10", 0x60, 660, 1980)];
const MTL: &[CState] =
    &[CState::new("C1E", 0x01, 1, 1), CState::new("C6", 0x20, 140, 420), CState::new("C10", 0x60, 310, 930)];
const GRR: &[CState] = &[CState::new("C1E", 0x01, 2, 10), CState::new("C6S", 0x22, 140, 500)];
/// Sierra Forest and Clearwater Forest.
const SRF: &[CState] =
    &[CState::new("C1E", 0x01, 2, 10), CState::new("C6S", 0x22, 270, 700), CState::new("C6SP", 0x23, 310, 900)];
/// `MWAITX` hint 0 is C1. A store to the monitored line can wake the CPU.
const AMD: &[CState] = &[CState::new("C1", 0x00, 1, 2)];

/// No table for this model. A latency is never filled in by guess.
fn intel_table(model: u16) -> Option<&'static [CState]> {
    Some(match model {

        0x3C | 0x45 | 0x46 | 0x3D | 0x47 => HSW,

        0x4E | 0x5E | 0x8E | 0x9E | 0xA5 | 0xA6 => SKL,

        0x7E | 0x8C | 0x8D | 0xA7 => ICL,

        0x55 => SKX,

        0x6A | 0x6C => ICX,

        0x8F | 0xCF => SPR,

        0x97 | 0x9A | 0xB7 | 0xBA | 0xBF => ADL,

        0xAA => MTL,

        0x5C | 0x7A => BXT,

        0x5F => DNV,

        0x86 => SNR,

        0xBE => GMT,

        0xB6 => GRR,

        0xAF | 0xDD => SRF,
        _ => return None,
    })
}


pub fn table_for(id: &CpuIdent) -> Option<&'static [CState]> {
    match id.vendor {
        Vendor::Intel if id.family == 6 => intel_table(id.model),
        Vendor::Amd | Vendor::Hygon => Some(AMD),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct IdleCpuid {

    pub base: CpuidLeaves,
    /// CPUID.5:ECX. Bit 0: extensions are enumerated. Bit 1: an interrupt breaks `MWAIT` even with `IF` clear.
    pub l5_ecx: u32,
    /// CPUID.5:EDX. Sub-state count for each C-state, one nibble apiece.
    pub l5_edx: u32,
    /// CPUID.6:EAX. Bit 2 is ARAT, a local APIC timer that does not stop in C-states.
    pub l6_eax: u32,
}

const L1_ECX_MONITOR: u32 = 1 << 3;
const E1_ECX_MONITORX: u32 = 1 << 29;
const E7_EDX_INVARIANT_TSC: u32 = 1 << 8;
const L5_ECX_EXTENSIONS: u32 = 1 << 0;
const L5_ECX_IRQ_BREAK: u32 = 1 << 1;
const L6_EAX_ARAT: u32 = 1 << 2;

/// Sub-state count for hint bits 7:4 == `n` sits in EDX nibble `n + 1`. Nibble 0 is C0.
const fn substates(l5_edx: u32, hint: u8) -> u32 {
    let nibble = (hint >> 4) as u32 + 1;
    if nibble >= 8 {
        return 0;
    }
    (l5_edx >> (nibble * 4)) & 0xF
}


pub fn build(c: &IdleCpuid) -> Ladder {
    let id = decode_ident(&c.base);
    let Some(table) = table_for(&id) else { return Ladder::EMPTY };
    let (wait, usable) = match id.vendor {
        Vendor::Intel => (
            Wait::Mwait,
            c.base.l1_ecx & L1_ECX_MONITOR != 0
                && c.l5_ecx & (L5_ECX_EXTENSIONS | L5_ECX_IRQ_BREAK) == L5_ECX_EXTENSIONS | L5_ECX_IRQ_BREAK,
        ),
        _ => (Wait::Mwaitx, c.base.e1_ecx & E1_ECX_MONITORX != 0),
    };
    if !usable {
        return Ladder::EMPTY;
    }
    // Past C1 or C1E only where the APIC timer and the TSC both keep running.
    let timer_safe = c.l6_eax & L6_EAX_ARAT != 0 && c.base.e7_edx & E7_EDX_INVARIANT_TSC != 0;
    let mut l = Ladder { n: 0, wait, states: [NO_STATE; MAX_STATES] };
    for s in table {
        // Leaf 5 is an Intel enumeration. AMD's only state is C1, so that leaf is not read.
        let listed = wait == Wait::Mwaitx || substates(c.l5_edx, s.hint) != 0;
        if listed && (timer_safe || !s.may_stop_timer()) && (l.n as usize) < MAX_STATES {
            l.states[l.n as usize] = *s;
            l.n += 1;
        }
    }
    l
}

/// A hosted build reads zeros, so a test does not describe the CPU it happens to run on.
pub fn read() -> IdleCpuid {
    #[allow(unused_mut, reason = "only the bare-metal cpuid reads write it")]
    let mut r = IdleCpuid { base: super::features::read_cpuid(), ..IdleCpuid::default() };
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        use core::arch::x86_64::__cpuid_count;
        let max = __cpuid_count(0, 0).eax;
        if max >= 5 {
            let l5 = __cpuid_count(5, 0);
            (r.l5_ecx, r.l5_edx) = (l5.ecx, l5.edx);
        }
        if max >= 6 {
            r.l6_eax = __cpuid_count(6, 0).eax;
        }
    }
    r
}

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU8, Ordering};

struct Installed {
    /// 0 unprobed, 1 being probed, 2 ready.
    state: AtomicU8,
    ladder: UnsafeCell<Ladder>,
}

// SAFETY: `ladder` is written once, by the CPU that moves `state` 0 -> 1, and
// read only after `state` is 2 (Release store, Acquire load).
unsafe impl Sync for Installed {}

static INSTALLED: Installed = Installed { state: AtomicU8::new(0), ladder: UnsafeCell::new(Ladder::EMPTY) };

/// Deepest depth `cpu_idle` may enter. Boot lowers it when a state would be slower than I3's claim.
static DEPTH_CAP: AtomicU8 = AtomicU8::new(u8::MAX);

/// Cap at `depth`. Zero leaves only `hlt`. A later call cannot raise the cap.
pub fn cap_depth(depth: u8) {
    DEPTH_CAP.fetch_min(depth, Ordering::Relaxed);
}

/// [`u8::MAX`] until boot lowers it.
pub fn depth_cap() -> u8 {
    DEPTH_CAP.load(Ordering::Relaxed)
}

/// One ladder for the package, filled the first time it is needed.
pub fn ladder() -> &'static Ladder {
    loop {
        match INSTALLED.state.load(Ordering::Acquire) {
            // SAFETY: state 2 means the single write finished.
            2 => return unsafe { &*INSTALLED.ladder.get() },
            0 => {
                if INSTALLED.state.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                    // SAFETY: the winner of the 0 -> 1 exchange is the only writer.
                    unsafe { *INSTALLED.ladder.get() = build(&read()) };
                    INSTALLED.state.store(2, Ordering::Release);
                }
            }
            _ => core::hint::spin_loop(),
        }
    }
}

/// Until a store to `word` or an interrupt, unless the word no longer holds `expected` once it is monitored.
/// `sti; mwait` retires `mwait` before an interrupt is delivered. ECX[0] returns at once if one is already pending.
#[cfg(target_arch = "x86_64")]
pub fn enter_while(wait: Wait, hint: u8, word: &core::sync::atomic::AtomicU32, expected: u32) {
    let (hint, line) = (hint as u32, word.as_ptr());
    // SAFETY: `monitor`/`mwait` (`monitorx`/`mwaitx`) at CPL0 on a CPU the
    // ladder says has them; `cli`/`sti` bracket the arming and `IF` is set
    // again on exit, as the caller had it. No memory is touched.
    unsafe {
        match wait {
            Wait::Mwait => core::arch::asm!(
                "cli", "xor ecx, ecx", "xor edx, edx", "monitor", "cmp dword ptr [rax], {e:e}", "mov eax, {h:e}", "mov ecx, 1",
                "jne 2f", "sti", "mwait", "2: sti",
                h = in(reg) hint, e = in(reg) expected, inout("rax") line => _, out("ecx") _, out("edx") _,
                options(nostack),
            ),
            Wait::Mwaitx => core::arch::asm!(
                "cli", "xor ecx, ecx", "xor edx, edx", "monitorx", "cmp dword ptr [rax], {e:e}", "mov eax, {h:e}", "mov ecx, 1",
                "jne 2f", "sti", "mwaitx", "2: sti",
                h = in(reg) hint, e = in(reg) expected, inout("rax") line => _, out("ecx") _, out("edx") _,
                options(nostack),
            ),
        }
    }
}
