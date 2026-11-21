// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The vDSO and the seams the ring-3 syscall layer calls back into the kernel
//! through.

use crate::*;

/// The Linux runtime (`userspace/services/lxrt`), built before the kernel
/// (`make $AZOS_OUT/build/linux_rt.elf`, a prerequisite of the image-hash table every
/// kernel target depends on, when Kconfig `PERSONALITY_LINUX_RUNTIME` is on) and embedded
/// so the kernel image's signature covers it.
#[cfg(all(feature = "personality-linux-runtime", target_arch = "riscv64"))]
static LINUX_RUNTIME_ELF: &[u8] = include_bytes!(concat!(env!("AZOS_OUT"), "/build/linux_rt.elf"));
#[cfg(all(feature = "personality-linux-runtime", target_arch = "aarch64"))]
static LINUX_RUNTIME_ELF: &[u8] = include_bytes!(concat!(env!("AZOS_OUT"), "/build/aarch64/linux_rt.elf"));
#[cfg(all(feature = "personality-linux-runtime", target_arch = "x86_64"))]
static LINUX_RUNTIME_ELF: &[u8] = include_bytes!(concat!(env!("AZOS_OUT"), "/build/x86_64/linux_rt.elf"));
#[cfg(all(feature = "personality-linux-runtime", not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64"))))]
compile_error!("Kconfig PERSONALITY_LINUX_RUNTIME hosts the Linux personality on riscv64, aarch64 and x86_64 only");

/// Allocate and publish the vDSO page: the shared timing page every
/// user process maps read-only at `VDSO_USER_BASE` so ring 3 can read
/// kernel time data without an ecall/svc.
///
/// Shared between both `kernel_main`s (riscv64 called this in place; aarch64 never called it at all — `azos_mm::vdso::
/// vdso_phys()` stayed 0 there, so `crates/core/sched/src/process.rs`'s exec
/// path found `vdso_phys != 0` false and silently skipped the map on every
/// aarch64 process; `abitest` then took a page fault the moment it read
/// `VDSO_USER_BASE`, since nothing — not even the ecall fallback the
/// module doc describes — was mapped there at all). `timebase_hz` is the
/// clock's rate, Kconfig `TIMER_FREQ`.
///
/// The `VDSO_FLAG_RDTIME_NATIVE` flag says ring 3 reads the counter itself:
/// riscv64 sets it when the boot hart's trap-probe of `time` passes; x86_64 and
/// aarch64 with `counter_scale` (`ArchEntry::vdso_counter_scale`), the counter's
/// conversion to the clock, which ring 3 applies to its own `rdtsc` or
/// `cntvct_el0`.
pub(crate) fn install_vdso(timebase_hz: u64, counter_scale: Option<(u64, u64, u64)>) {
    {
        azos_mm::vdso::vdso_init();
        // Kconfig PERSONALITY_LINUX_RUNTIME: the ring-3 half of the Linux personality,
        // which `spawn` maps into every Linux process.
        #[cfg(feature = "personality-linux-runtime")]
        azos_sched::foreign::set_runtime_image(LINUX_RUNTIME_ELF);
        // The code page: the native syscall entries, and the riscv64
        // sigreturn trampoline Linux handlers return to.
        #[cfg(feature = "personality-linux")]
        azos_mm::vdso::code_page_init(&azos_linux_abi::signal::RV_SIGRETURN_CODE);
        #[cfg(not(feature = "personality-linux"))]
        azos_mm::vdso::code_page_init(&[]);
        if azos_limits::SYSCALL_VDSO_ONLY {
            azos_mm::vdso::vdso_set_flags(azos_abi::vdso::VDSO_FLAG_SYSCALL_VDSO_ONLY);
        }
        azos_mm::vdso::vdso_set_timebase(timebase_hz);
        // riscv64: ring 3 reads `time` itself when the boot hart's read of it
        // did not trap into S-mode (`cpu::time_readable` says why that is the
        // U-mode answer too). `vdso-force-syscall` keeps the trap.
        #[cfg(all(not(feature = "vdso-force-syscall"), target_arch = "riscv64"))]
        {
            let readable = azos_arch::cpu::time_readable();
            if readable {
                azos_mm::vdso::vdso_set_flags(azos_mm::vdso::VDSO_FLAG_RDTIME_NATIVE);
            }
            kprintln!("[VDSO] rdtime from U-mode: {} (trap-probe)", if readable { "yes" } else { "no, DOMAIN_UPTIME" });
        }
        // An ISA whose ring-3 counter runs at another rate (x86_64's TSC)
        // publishes the kernel's own conversion; ring 3 then reads the
        // counter natively, with the clock's semantics.
        if let Some((counter_base, ticks_base, mult)) = counter_scale {
            azos_mm::vdso::vdso_set_counter_scale(counter_base, ticks_base, mult);
            azos_mm::vdso::vdso_set_flags(azos_mm::vdso::VDSO_FLAG_RDTIME_NATIVE);
        }
        let hwcap = detect_hwcap();
        azos_mm::vdso::vdso_set_hwcap(hwcap);
        kprintln!("[VDSO] Shared timing page ready at user VA {:#x}", azos_mm::vdso::VDSO_USER_BASE);
        print_hwcap(hwcap);
        select_sha256(hwcap);
    }
}

/// riscv64: the vDSO `hwcap` bits every CPU's device-tree ISA declares
/// (`boot_hooks` stores them right after the DTB walk, before
/// [`install_vdso`]). aarch64 reads its ID registers instead.
#[cfg(target_arch = "riscv64")]
pub(crate) static DTB_HWCAP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// A CPU coming up, before it counts as online: the `hwcap` word keeps only what
/// this CPU has too, since a task may migrate here, and the kernel's SHA-256
/// follows it. No task runs on this CPU yet and a hash already running stays on
/// a CPU that has the instructions.
pub(crate) fn narrow_hwcap_to_this_cpu(cpu: usize) {
    let mine = detect_hwcap();
    // arch-only: riscv64's weak CPU is in the device tree.
    #[cfg(not(target_arch = "riscv64"))]
    let mine = if cpu + 1 != azos_percpu::nr_cpu_ids() {
        mine
    } else if canary!("asym-weak-last-cpu") {
        mine & !weak_cpu_lacks()
    } else if canary!("asym-weak-other-bit") {
        mine & !weak_cpu_lacks_other()
    } else {
        mine
    };
    if canary!("asym-hwcap-boot-only") {
        return;
    }
    let Some(shared) = azos_mm::vdso::vdso_narrow_hwcap(mine) else { return };
    azos_records::kwarn!("[VDSO] CPU {} lacks hwcap bits the others have: the shared word is now {:#x}", cpu, shared);
    sha256_after_narrowing(shared);
}

/// The boot selection is sealed (`select_hook` panics from then on) and CPUs
/// narrow the word concurrently, so a CPU only ever leaves the instructions for
/// the portable path, and no order of CPUs can bring them back.
fn sha256_after_narrowing(shared: u64) {
    // arch-only: FEAT_SHA256 is the only backend chosen by a bit a CPU can lack
    // here; riscv64's word already is the weakest before the selection.
    #[cfg(target_arch = "aarch64")]
    if shared & azos_abi::vdso::HWCAP_A64_SHA2 == 0 {
        azos_crypto::sha256::select_generic();
        kprintln!("[CRYPTO] sha256 blocks: generic");
    }
    let _ = shared;
}

/// Runtime canary `asym-weak-last-cpu`: the bit the last CPU claims to lack,
/// because QEMU has one CPU type per machine: the one the kernel's own SHA-256
/// reads on aarch64.
// arch-only: each ISA numbers its hwcap bits.
#[cfg(not(target_arch = "riscv64"))]
fn weak_cpu_lacks() -> u64 {
    #[cfg(target_arch = "aarch64")]
    return azos_abi::vdso::HWCAP_A64_SHA2;
    #[cfg(target_arch = "x86_64")]
    return azos_abi::vdso::HWCAP_X86_POPCNT;
}

/// Runtime canary `asym-weak-other-bit`: a bit no SHA-256 backend reads.
// arch-only: each ISA numbers its hwcap bits.
#[cfg(not(target_arch = "riscv64"))]
fn weak_cpu_lacks_other() -> u64 {
    #[cfg(target_arch = "aarch64")]
    return azos_abi::vdso::HWCAP_A64_CRC32;
    #[cfg(target_arch = "x86_64")]
    return azos_abi::vdso::HWCAP_X86_BMI1;
}

/// Ktest: the bit one CPU of this machine lacks, and whether one does. riscv64
/// has it from the device tree of a machine whose `cpus_differ`, the others from
/// `canary=asym-weak-last-cpu`.
#[cfg(feature = "ktest")]
pub(crate) fn weak_cpu_hwcap(cpus_differ: bool) -> (u64, bool) {
    // arch-only: each ISA numbers its hwcap bits.
    #[cfg(target_arch = "riscv64")]
    return (azos_abi::vdso::HWCAP_RV_ZBB, cpus_differ);
    // arch-only: each ISA numbers its hwcap bits.
    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = cpus_differ;
        if canary!("asym-weak-other-bit") {
            (weak_cpu_lacks_other(), true)
        } else {
            (weak_cpu_lacks(), canary!("asym-weak-last-cpu"))
        }
    }
}

/// Ktest: the kernel's SHA-256 follows the word: off the instructions if `bit`
/// was theirs, and on them if another bit went (aarch64, whose hook is sealed).
#[cfg(feature = "ktest")]
pub(crate) fn sha256_follows(bit: u64) -> bool {
    // arch-only: the SHA-256 backends are per ISA.
    #[cfg(target_arch = "aarch64")]
    return (azos_crypto::sha256::backend() == "generic") == (bit == azos_abi::vdso::HWCAP_A64_SHA2);
    // arch-only: the SHA-256 backends are per ISA.
    #[cfg(target_arch = "riscv64")]
    return bit != azos_abi::vdso::HWCAP_RV_ZBB || azos_crypto::sha256::backend() == "generic";
    // arch-only: the SHA-256 backends are per ISA.
    #[cfg(target_arch = "x86_64")]
    {
        let _ = bit;
        true
    }
}

/// The vDSO `hwcap` word (the AT_HWCAP analogue): what this CPU
/// implements, from the ID registers (aarch64), CPUID (x86_64) or the
/// device tree (riscv64), never from build flags, under each extension's
/// Kconfig policy. An extension the OS must switch on for ring 3 is
/// published only when the kernel did (riscv64 V needs `rvv`, which saves
/// the vector state, as Linux's HWCAP does; x86_64 and aarch64 read the
/// enabling register). Under `hwcap-clear-canary` the bits lxbase.ko keys its CRC path on
/// are cleared, so the gate can prove the fallback is taken.
pub(crate) fn detect_hwcap() -> u64 {
    // The hwcap bits are named inside each ISA's branch: each ISA numbers
    // its own from 0, and imports only its own table.
    #[cfg(target_arch = "aarch64")]
    let h = {
        use azos_abi::vdso::*;
        // Kconfig `n` (azos_arch_api::isa::aarch64) hides an extension
        // from ring 3 and from the kernel's own SHA-256 selection below.
        use azos_arch_api::isa::aarch64 as p;
        use azos_arch::sysregs::{read_sctlr_el1, SCTLR_EL1_ATA0, SCTLR_EL1_ENIA};
        let regs = azos_arch::cpu::features::read_id_regs();
        let f = regs.features();
        // PAuth, BTI, MTE and SVE also need the kernel to switch them on
        // for EL0; each reads that switch, not a constant.
        let sctlr = read_sctlr_el1();
        let pauth_on = sctlr & SCTLR_EL1_ENIA != 0;
        let bti_on = azos_arch::mmu::user_text_is_guarded();
        let mte_on = sctlr & SCTLR_EL1_ATA0 != 0 && azos_arch::mmu::mair_has_tagged_normal();
        let sve_on = crate::entry::aarch64::fp::EL0_SVE_UNTRAPPED;
        let mte = p::MTE.gate(f.mte) && mte_on;
        [(p::CRC32.gate(f.crc32), HWCAP_A64_CRC32), (p::AES.gate(f.aes), HWCAP_A64_AES),
         (p::PMULL.gate(f.pmull), HWCAP_A64_PMULL), (p::SHA2.gate(f.sha2), HWCAP_A64_SHA2),
         (p::LSE.gate(f.lse), HWCAP_A64_ATOMICS),
         (p::PAUTH.gate(f.pauth) && pauth_on, HWCAP_A64_PAUTH),
         (p::BTI.gate(f.bti) && bti_on, HWCAP_A64_BTI),
         (mte, HWCAP_A64_MTE), (mte && f.mte_sync, HWCAP_A64_MTE_SYNC),
         (p::SVE.gate(regs.sve()) && sve_on, HWCAP_A64_SVE)]
            .iter()
            .fold(0u64, |h, &(on, bit)| if on { h | bit } else { h })
    };
    #[cfg(target_arch = "x86_64")]
    let h = {
        use azos_abi::vdso::*;
        use azos_arch::mmu::cpu::{read_cr4, CR4_CET, CR4_FSGSBASE, CR4_PKE};
        // Kconfig `n` (azos_arch_api::isa::x86_64) hides an extension from
        // ring 3. FSGSBASE, PKU and CET also need their CR4 enable, and
        // AVX2/FMA the YMM state in XCR0 (`fp::init_cpu` ran in
        // `trap_init`): each reads that switch, not a constant.
        use azos_arch_api::isa::x86_64 as p;
        let f = azos_arch::cpu::features::detect();
        let cr4 = read_cr4();
        let ymm = azos_arch::fp::xcr0() & azos_arch::fp::XCR0_AVX != 0;
        [(p::SSE4_2.gate(f.sse4_2), HWCAP_X86_SSE4_2), (p::POPCNT.gate(f.popcnt), HWCAP_X86_POPCNT),
         (p::AVX2.gate(f.avx2) && ymm, HWCAP_X86_AVX2), (p::BMI1.gate(f.bmi1), HWCAP_X86_BMI1),
         (p::BMI2.gate(f.bmi2), HWCAP_X86_BMI2), (p::FMA.gate(f.fma) && ymm, HWCAP_X86_FMA),
         (p::MOVBE.gate(f.movbe), HWCAP_X86_MOVBE), (p::AES.gate(f.aes), HWCAP_X86_AES),
         (p::PCLMULQDQ.gate(f.pclmulqdq), HWCAP_X86_PCLMULQDQ), (p::SHA_NI.gate(f.sha_ni), HWCAP_X86_SHA_NI),
         (p::RDRAND.gate(f.rdrand), HWCAP_X86_RDRAND), (p::RDSEED.gate(f.rdseed), HWCAP_X86_RDSEED),
         (p::ADX.gate(f.adx), HWCAP_X86_ADX),
         (p::FSGSBASE.gate(f.fsgsbase) && cr4 & CR4_FSGSBASE != 0, HWCAP_X86_FSGSBASE),
         (p::PKU.gate(f.pku) && cr4 & CR4_PKE != 0, HWCAP_X86_PKU),
         (p::CET_IBT.gate(f.cet_ibt) && cr4 & CR4_CET != 0, HWCAP_X86_CET_IBT),
         (p::CET_SHSTK.gate(f.cet_shstk) && cr4 & CR4_CET != 0, HWCAP_X86_CET_SHSTK),
         (p::INVARIANT_TSC.gate(f.invariant_tsc), HWCAP_X86_INVARIANT_TSC)]
            .iter()
            .fold(0u64, |h, &(on, bit)| if on { h | bit } else { h })
    };
    #[cfg(target_arch = "riscv64")]
    let h = {
        use azos_abi::vdso::{HWCAP_RV_V, HWCAP_RV_ZBB};
        let h = DTB_HWCAP.load(core::sync::atomic::Ordering::Acquire);
        // As if the device tree's cpu@0 spoke for every CPU.
        let h = if canary!("asym-hwcap-boot-only") { h | HWCAP_RV_ZBB } else { h };
        if cfg!(feature = "rvv") { h } else { h & !HWCAP_RV_V }
    };
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "x86_64")))]
    let h = 0u64;
    // Each ISA numbers its bits from 0, so the canary names its bit per ISA.
    #[cfg(all(feature = "hwcap-clear-canary", target_arch = "aarch64"))]
    let h = h & !azos_abi::vdso::HWCAP_A64_CRC32;
    #[cfg(all(feature = "hwcap-clear-canary", target_arch = "riscv64"))]
    let h = h & !azos_abi::vdso::HWCAP_RV_ZBC;
    // Ring 3's PMU counters, when the probe found them and the kernel opened them.
    h | pmu_hwcap()
}

/// The `[PMU]` boot line: what the probe found ([`azos_arch::pmu::verify`]
/// ran on this CPU just before), then, when a programmable counter exists, a
/// self-test of `Pmu::event`: mispredicted branches over a loop whose
/// branches are data-dependent. A counter that reads 0 there on real
/// hardware is the line's tell that the event selector or the firmware's
/// counter grant is wrong; under QEMU TCG it is expected to read 0.
pub(crate) fn pmu_report(isa: &str, caps: azos_arch::pmu::PmuCaps) {
    use azos_arch::Pmu as _;
    if caps.events == 0 {
        kprintln!("[PMU] {} {}", isa, caps);
        return;
    }
    let sel = azos_arch::pmu::branch_miss_event();
    let miss = azos_arch::ARCH.event(sel).map(|a| {
        let mut x = 0x9E37_79B9u32;
        let mut taken = 0u32;
        for _ in 0..4096 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            if core::hint::black_box(x) & 1 == 0 {
                taken += 1;
            }
        }
        core::hint::black_box(taken);
        azos_arch::ARCH.event(sel).map(|b| azos_arch::pmu::delta(caps.event_bits, a, b))
    });
    match miss.flatten() {
        Some(n) => kprintln!("[PMU] {} {} branch-miss={} (4096 data-dependent branches)", isa, caps, n),
        None => kprintln!("[PMU] {} {} branch-miss=unavailable", isa, caps),
    }
}

/// The PMU bits of the hwcap word: a counter the probe found live AND the
/// kernel opened to ring 3 (Kconfig `PMU_USER`), so a program that checks the
/// bit never traps on the read. Read after `cpu_features`, which probes.
fn pmu_hwcap() -> u64 {
    use azos_arch::Pmu as _;
    use azos_abi::vdso::*;
    let c = azos_arch::ARCH.caps();
    #[cfg(target_arch = "aarch64")]
    let (cycles, instr, fixed) = (HWCAP_A64_PMU_CYCLES, HWCAP_A64_PMU_INSTR, 0);
    #[cfg(target_arch = "riscv64")]
    let (cycles, instr, fixed) = (HWCAP_RV_PMU_CYCLES, HWCAP_RV_PMU_INSTR, 0);
    #[cfg(target_arch = "x86_64")]
    let (cycles, instr, fixed) = (
        HWCAP_X86_PMU_CYCLES,
        HWCAP_X86_PMU_INSTR,
        if azos_arch::pmu::user_fixed_indices() { HWCAP_X86_PMU_FIXED } else { 0 },
    );
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "x86_64")))]
    let (cycles, instr, fixed) = (0u64, 0u64, 0u64);
    let mut h = 0;
    if c.user_cycles {
        h |= cycles;
    }
    if c.user_instructions {
        h |= instr;
    }
    // The index scheme only means something with a counter to index.
    if h != 0 {
        h |= fixed;
    }
    h
}

/// riscv64 boot: record the device-tree ISA every CPU declares for
/// [`detect_hwcap`].
#[cfg(target_arch = "riscv64")]
pub(crate) fn note_dtb_isa(zbb: bool, zbc: bool, zknh: bool, v: bool) {
    use azos_abi::vdso::*;
    let mut h = 0u64;
    for (on, bit) in [(zbb, HWCAP_RV_ZBB), (zbc, HWCAP_RV_ZBC), (zknh, HWCAP_RV_ZKNH), (v, HWCAP_RV_V)] {
        if on {
            h |= bit;
        }
    }
    DTB_HWCAP.store(h, core::sync::atomic::Ordering::Release);
}

/// The kernel's SHA-256 (module verify, image digests) on the CPU's SHA-2
/// instructions when the hwcap word says it has them: aarch64
/// FEAT_SHA256, riscv64 Zknh, else riscv64 Zbb rotates, else generic. Each
/// path is kept only after its self-test (`azos_crypto::sha256`). Runs at
/// boot, before anything else hashes, and again if a CPU narrows the word.
fn select_sha256(h: u64) {
    #[cfg(target_arch = "aarch64")]
    let name = if h & azos_abi::vdso::HWCAP_A64_SHA2 != 0
        && azos_crypto::sha256::select_hook(sha256_ce)
    {
        "armv8-ce"
    } else {
        azos_crypto::sha256::select_generic();
        "generic"
    };
    #[cfg(target_arch = "riscv64")]
    let name = azos_crypto::sha256::select_riscv(
        h & azos_abi::vdso::HWCAP_RV_ZBB != 0,
        h & azos_abi::vdso::HWCAP_RV_ZKNH != 0,
    );
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    let name = { let _ = h; "generic" };
    kprintln!("[CRYPTO] sha256 blocks: {}", name);
}

/// aarch64: FEAT_SHA256 blocks with the SIMD registers taken from ring 3
/// for at most 16 blocks (1 KiB) at a time, IRQs masked meanwhile.
#[cfg(target_arch = "aarch64")]
fn sha256_ce(state: &mut [u32; 8], blocks: &[u8]) {
    for run in blocks.chunks(16 * 64) {
        // SAFETY: selected only when ID_AA64ISAR0_EL1 reports FEAT_SHA256;
        // `with_kernel_simd` frees the SIMD registers and masks IRQs.
        crate::entry::aarch64::fp::with_kernel_simd(|| unsafe {
            azos_arch::ext::sha2_ce::sha256_blocks(state, run)
        });
    }
}

fn print_hwcap(h: u64) {
    use azos_abi::vdso::*;
    // The running ISA's table only: the word means what this ISA says.
    #[cfg(target_arch = "aarch64")]
    let names: &[(u64, &str)] = &[
        (HWCAP_A64_CRC32, "crc32"), (HWCAP_A64_AES, "aes"), (HWCAP_A64_PMULL, "pmull"),
        (HWCAP_A64_SHA2, "sha2"), (HWCAP_A64_ATOMICS, "atomics"), (HWCAP_A64_PAUTH, "pauth"),
        (HWCAP_A64_BTI, "bti"), (HWCAP_A64_MTE, "mte"), (HWCAP_A64_MTE_SYNC, "mte-sync"),
        (HWCAP_A64_SVE, "sve"), (HWCAP_A64_PMU_CYCLES, "pmu-cycles"), (HWCAP_A64_PMU_INSTR, "pmu-instr"),
    ];
    #[cfg(target_arch = "riscv64")]
    let names: &[(u64, &str)] = &[
        (HWCAP_RV_ZBB, "zbb"), (HWCAP_RV_ZBC, "zbc"), (HWCAP_RV_V, "v"), (HWCAP_RV_ZKNH, "zknh"),
        (HWCAP_RV_PMU_CYCLES, "pmu-cycles"), (HWCAP_RV_PMU_INSTR, "pmu-instr"),
    ];
    #[cfg(target_arch = "x86_64")]
    let names: &[(u64, &str)] = &[
        (HWCAP_X86_SSE4_2, "sse4.2"), (HWCAP_X86_POPCNT, "popcnt"), (HWCAP_X86_AVX2, "avx2"),
        (HWCAP_X86_BMI1, "bmi1"), (HWCAP_X86_BMI2, "bmi2"), (HWCAP_X86_FMA, "fma"),
        (HWCAP_X86_MOVBE, "movbe"), (HWCAP_X86_AES, "aes"), (HWCAP_X86_PCLMULQDQ, "pclmulqdq"),
        (HWCAP_X86_SHA_NI, "sha-ni"), (HWCAP_X86_RDRAND, "rdrand"), (HWCAP_X86_RDSEED, "rdseed"),
        (HWCAP_X86_ADX, "adx"), (HWCAP_X86_FSGSBASE, "fsgsbase"), (HWCAP_X86_PKU, "pku"),
        (HWCAP_X86_CET_IBT, "cet-ibt"), (HWCAP_X86_CET_SHSTK, "cet-shstk"),
        (HWCAP_X86_INVARIANT_TSC, "invariant-tsc"), (HWCAP_X86_PMU_CYCLES, "pmu-cycles"),
        (HWCAP_X86_PMU_INSTR, "pmu-instr"), (HWCAP_X86_PMU_FIXED, "pmu-fixed"),
    ];
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "x86_64")))]
    let names: &[(u64, &str)] = &[];
    // Every name fits: the longest table's names, joined, are well under this.
    let mut buf = [0u8; 256];
    let mut n = 0;
    for &(bit, name) in names {
        if h & bit != 0 && n + name.len() + 1 <= buf.len() {
            buf[n] = b' ';
            buf[n + 1..n + 1 + name.len()].copy_from_slice(name.as_bytes());
            n += 1 + name.len();
        }
    }
    kprintln!("[VDSO] hwcap={:#x}:{}", h, core::str::from_utf8(&buf[..n]).unwrap_or(""));
}

/// Ring-3-facing seams every board installs once, at the same relative
/// point in boot, on either ISA: the RAM file systems, the `FileOps` seam behind
/// `NODE_OPENAT`/`SYS_SPAWN_EX` (`crates/core/syscall`'s
/// `file_ops` module), the actuation gate, and the io_ring motor/PWM ops.
///
/// **Why this exists.** riscv64's `kernel_main` used to inline all of this
/// directly in its own body; aarch64's never called any of it — not a
/// deliberate omission, just code nobody ported. `crates/core/syscall::file_ops`
/// returns `-1` from every entry point until [`azos_syscall::file_ops::
/// set_file_ops`] runs (see that module's doc), which is exactly the
/// failure this task found: `SYS_OPEN` (and `SYS_SPAWN_EX`, which reads the
/// child image through the same seam) failing on aarch64 with a FAT32
/// volume correctly mounted underneath it. `azos_safety_core::actuation
/// ::install()` was the same story for the e-stop gate. Hoisted here, once,
/// so both ISAs call the identical code rather than growing a second copy —
/// the seams this touches are core (`crates/core/syscall`, `crates/domains/robot/safety-core`,
/// `crates/core/ipc`), never per-ISA.
///
/// `#[inline(always)]`: riscv64's `kernel_main` used to have this inlined
/// directly, and every function body inside (`KernelFileOps`'s methods,
/// `fd_caller_may_use`, `fd_quota_available`) is unchanged byte-for-byte —
/// only their enclosing scope moved. Forcing the inline keeps riscv64's
/// codegen at that call site the same as before this hoist; without it the
/// compiler is free to leave a real call there instead.
/// `lat-fat`: where `KERNEL_FD_TABLE` lives, so the F1 report names it.
#[cfg(feature = "lat-fat")]
pub(crate) static FD_TABLE_ADDR: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

#[inline(always)]
pub(crate) fn install_ring3_seams() {
    // A hosted op's refusal is recorded by the dispatcher's recorder, which the
    // device hosts below it cannot name.
    azos_devhost::denial::set_sink(azos_syscall::handlers::note_typed_denial_recorded);
    azos_devhost::denial::set_untyped_sink(azos_syscall::handlers::record_cap_denial);
    azos_fs::init();
    kprintln!("[FS] tmpfs mounted at / and /tmp");

    // The filesystem behind the file syscalls.
    //
    // `crates/core/syscall` is core — it is the gate ring 3 passes through to reach
    // the motors — and `crates/fs` is scaffolding, so the syscall crate names a
    // `FileOps` trait and the kernel, the composition root, supplies the VFS
    // behind it. Same shape as `KernelLogStorage` for the flight recorder; this
    // one closed the last of the TCB violations.
    //
    // Installed HERE, above the FAT32 block and not inside it: `/fat` is one
    // filesystem among several, and the RAM file systems answer file
    // syscalls on a board with no disk at all. Installing on mount success
    // would have made `open` return -1 in every scenario that boots without a
    // drive.
    {
        struct KernelFileOps;

        /// **A `Mutex`, and for the same reason `BLK_LOCK` is one.**
        ///
        /// `open` holds this across `vfs_open`, which loads the ENTIRE file
        /// from FAT32 — a real, synchronous disk read that descends into the
        /// block driver's hardware poll. `close` holds it across `vfs_close`,
        /// which writes a dirty file back. So the two most ordinary filesystem
        /// syscalls in the system hold a global lock for as long as the disk
        /// takes.
        ///
        /// Under a `SpinLock` that section became non-preemptible with K-C29
        /// step 2, and it inherits the block driver's worst case transitively:
        /// fixing the driver's own lock does nothing for this one.
        ///
        /// Copying the table out and writing it back — what `read_whole` does
        /// below — does NOT work for `open`. That path opens on a throwaway
        /// copy and never persists the descriptor; a real `open` has to, and
        /// two concurrent opens would each copy, each pick the same slot, and
        /// one would silently clobber the other. The lock genuinely has to be
        /// held for the duration. What it must not be is non-preemptible while
        /// it is.
        ///
        /// This lived in `crates/core/syscall/src/handlers.rs` until the seam went
        /// in. Nothing about the reasoning changed with the move — but the
        /// reasoning is about holding a lock across a FAT32 read, which is an
        /// implementation concern and belongs on this side of the boundary.
        static KERNEL_FD_TABLE: azos_sync::kmutex::Mutex<azos_fs::FdTable> =
            azos_sync::kmutex::Mutex::new(azos_fs::FdTable::new());

        /// May the running task operate on `fd`?
        ///
        /// **This check did not exist.** The owner was stamped in `open`
        /// and read at task death, and nothing consulted it in between:
        /// `vfs_read`/`vfs_write`/`vfs_close`/`vfs_lseek`/`fd_dup`
        /// test only `fd < MAX_FDS && in_use`. `KERNEL_FD_TABLE`
        /// is one machine-wide array of 16 slots and the syscall filter is
        /// opt-in, so **any ring-3 task could read, write, seek, dup or
        /// close any descriptor any other task had open** — sixteen
        /// guesses covers the table. That is the same finding
        /// `socket_access_ok` was written to close for sockets, on the one
        /// table of five that never got it.
        ///
        /// It has to live here and not in `crates/core/syscall`: that crate is
        /// deliberately forbidden from knowing a descriptor is a table
        /// index (the `FileOps` seam exists for that), and the stamp is on
        /// this side of it.
        ///
        /// Kernel callers pass: `current_user_pt() == 0` is how the rest of
        /// this kernel recognises them, and a descriptor a kernel task
        /// opened keeps `FD_NO_OWNER`, which no ring-3 tid can equal —
        /// `fd_set_owner` refuses to stamp that value.
        ///
        /// The owner is the PROCESS (`current_proc_tid`), so every
        /// thread of a process uses its descriptors.
        #[inline]
        fn fd_caller_may_use(t: &azos_fs::FdTable, fd: i32) -> bool {
            azos_syscall::file_ops::fd_access_allowed(
                azos_fs::fd_owner(t, fd),
                azos_sched::current_proc_tid(),
                azos_sched::current_user_pt() == 0,
                azos_fs::FD_NO_OWNER,
            )
        }

        /// Has the running task room for one more descriptor?
        ///
        /// Kernel callers are not charged: their descriptors carry
        /// `FD_NO_OWNER` and are not reclaimed on task death, so a quota on
        /// them would bound the kernel against itself. Ring 3 is what the
        /// table needs protecting from.
        #[inline]
        fn fd_quota_available(t: &azos_fs::FdTable) -> bool {
            if azos_sched::current_user_pt() == 0 {
                return true;
            }
            let tid = azos_sched::current_proc_tid();
            if tid == azos_fs::FD_NO_OWNER {
                return false;
            }
            azos_fs::fd_count_owned(t, tid) < azos_fs::FDS_PER_TASK
        }

        /// Gate canary `fd-table-pi-canary`: the device part
        /// of a descriptor operation runs with `KERNEL_FD_TABLE` held again,
        /// the locked shape; the `lat-fat` smoke's `pi_io_site` must
        /// name the table.
        #[inline(always)]
        fn fd_canary_hold() -> Option<azos_sync::kmutex::MutexGuard<'static, azos_fs::FdTable>> {
            if cfg!(feature = "fd-table-pi-canary") { Some(KERNEL_FD_TABLE.lock()) } else { None }
        }

        /// Close `fd` (already checked by the caller, under `t`): the slot
        /// under the lock, the flush of a dirty proxy outside it (`KERNEL_FD_TABLE` is a `Mutex`, never held across a device
        /// wait). Takes the guard and releases it.
        fn fd_close_unlocked(
            mut t: azos_sync::kmutex::MutexGuard<'_, azos_fs::FdTable>, fd: i32,
        ) -> i32 {
            let lone = azos_fs::fd_detach(&mut *t, fd);
            drop(t);
            match lone {
                Some(mut lone) => {
                    let _c = fd_canary_hold();
                    azos_fs::vfs_close(&mut lone, 0)
                }
                None => 0,
            }
        }

        /// `read` (`write` false) or `write` of `fd`, checked by the caller
        /// under `t`: a device-backed streaming file transfers with the
        /// table released, under its description's position lock (owner
        /// rule F1; `azos_fs::fd_stream_transfer`); tmpfs, proxy and
        /// device files (a copy: no device wait) under the
        /// lock as before. Takes the guard and releases it.
        fn fd_transfer(
            mut t: azos_sync::kmutex::MutexGuard<'_, azos_fs::FdTable>,
            fd: i32, write: bool, buf: *mut u8, len: usize,
        ) -> i64 {
            if !azos_fs::fd_streams(&t, fd) {
                return if write {
                    azos_fs::vfs_write(&mut *t, fd, buf as *const u8, len)
                } else {
                    azos_fs::vfs_read(&mut *t, fd, buf, len)
                } as i64;
            }
            drop(t);
            azos_fs::fd_stream_transfer(
                &|f: &mut dyn FnMut(&mut azos_fs::FdTable)| f(&mut *KERNEL_FD_TABLE.lock()),
                fd_canary_hold, fd, write, buf, len)
        }

        impl azos_syscall::file_ops::FileOps for KernelFileOps {
            fn open_at(&self, root: &[u8], rel: &[u8], flags: azos_abi::fs::OpenFlags) -> i64 {
                // Quota BEFORE the open (fail fast), and again under the lock
                // that allocates the slot (`fd_adopt` below).
                if !fd_quota_available(&KERNEL_FD_TABLE.lock()) { return -1; }
                // Owner rule F1: every device access of an open (the backend
                // lookup, the proxy load, the create) happens inside
                // `vfs_open_at`, before its slot is allocated, so it runs on a
                // scratch table with `KERNEL_FD_TABLE` released; the
                // descriptor then moves into the table under the lock.
                let mut scratch = azos_fs::ScratchFds::new();
                let sfd = {
                    let _c = fd_canary_hold();
                    azos_fs::vfs::vfs_open_at(&mut scratch, root, rel, azos_fs::vfs::native_open_word(flags))
                };
                if sfd < 0 { return -1; }
                let mut t = KERNEL_FD_TABLE.lock();
                // Quota BEFORE allocation, under the lock that allocates.
                // `MAX_FDS` is the whole machine's table — sixteen slots — and
                // nothing capped what one task could take of it, so a ring-3
                // program opening files in a loop denied descriptors to
                // everyone, the flight recorder's rotation and the ELF loader
                // included. Counting and then taking the lock would let two of
                // a task's own threads both pass; that is the bug one level
                // down, and it is why this sits inside the guard rather than
                // above it. Same rule and same reasoning as
                // `MAX_SOCKETS_PER_TASK`.
                if !fd_quota_available(&t) {
                    drop(t);
                    azos_fs::fd_free(&mut scratch, sfd);
                    return -1;
                }
                let fd = azos_fs::fd_adopt(&mut *t, &mut scratch, sfd);
                if fd < 0 {
                    drop(t);
                    azos_fs::fd_free(&mut scratch, sfd);
                    return -1;
                }
                // Stamp the owner here, under the same lock that allocated the
                // slot. `crates/fs` deliberately does not know about the
                // scheduler; the kernel is the only place that holds the table
                // AND knows who is running. A descriptor opened by a kernel
                // task keeps `FD_NO_OWNER` and is never auto-reclaimed.
                if fd >= 0 {
                    let tid = azos_sched::current_proc_tid();
                    if tid != azos_fs::FD_NO_OWNER && tid != u32::MAX {
                        azos_fs::fd_set_owner(&mut *t, fd, tid);
                    }
                }
                fd as i64
            }
            fn release_all(&self, tid: u32) -> usize {
                // CLOSED, not freed raw: a FAT32 file's bytes and
                // size sit in its inode until `vfs_close` flushes them, and a
                // program the user shell runs routinely exits with a moved
                // descriptor still open (`args > f`) — freeing the slot raw
                // lost the file. What `vfs_close` misses is still reclaimed.
                // One descriptor at a time, each flushed with the table
                // released (`fd_close_unlocked`).
                //
                // Every task exit comes here and most exiting tasks own no
                // descriptor: one acquisition says so, instead of MAX_FDS + 1
                // of this machine-wide sleeping lock (the F7 note of the arm
                // chaos soak: two RT tasks exiting on CPUs 1 and 2 met here).
                // A descriptor stamped for `tid` after this check is missed,
                // as one stamped after the final sweep below always was.
                if tid == azos_fs::FD_NO_OWNER
                    || azos_fs::fd_count_owned(&KERNEL_FD_TABLE.lock(), tid) == 0
                {
                    return 0;
                }
                let mut closed = 0usize;
                for fd in 0..azos_fs::MAX_FDS as i32 {
                    let t = KERNEL_FD_TABLE.lock();
                    if azos_fs::fd_owner(&t, fd) == Some(tid) {
                        fd_close_unlocked(t, fd);
                        closed += 1;
                    }
                }
                closed + azos_fs::fd_release_owned(&mut *KERNEL_FD_TABLE.lock(), tid)
            }
            fn set_owner(&self, fd: i32, from: u32, to: u32) -> i64 {
                let mut t = KERNEL_FD_TABLE.lock();
                if from == azos_fs::FD_NO_OWNER || to == azos_fs::FD_NO_OWNER
                    || azos_fs::fd_owner(&t, fd) != Some(from)
                    || azos_fs::fd_count_owned(&t, to) >= azos_fs::FDS_PER_TASK
                {
                    return -1;
                }
                azos_fs::fd_set_owner(&mut *t, fd, to);
                0
            }
            fn close(&self, fd: i32) -> i64 {
                let t = KERNEL_FD_TABLE.lock();
                if !fd_caller_may_use(&t, fd) { return -1; }
                fd_close_unlocked(t, fd) as i64
            }
            fn read(&self, fd: i32, dst: &mut [u8]) -> i64 {
                let t = KERNEL_FD_TABLE.lock();
                if !fd_caller_may_use(&t, fd) { return -1; }
                fd_transfer(t, fd, false, dst.as_mut_ptr(), dst.len())
            }
            fn write(&self, fd: i32, src: &[u8]) -> i64 {
                let t = KERNEL_FD_TABLE.lock();
                if !fd_caller_may_use(&t, fd) { return -1; }
                fd_transfer(t, fd, true, src.as_ptr() as *mut u8, src.len())
            }
            // On behalf of `tid` (the io_ring owner, from the SQ poller): the
            // owner stamp, under the same lock as the transfer.
            fn read_as(&self, tid: u32, fd: i32, dst: &mut [u8]) -> i64 {
                let t = KERNEL_FD_TABLE.lock();
                if !azos_syscall::file_ops::fd_owned_by(
                    azos_fs::fd_owner(&t, fd), tid, azos_fs::FD_NO_OWNER) {
                    return -1;
                }
                fd_transfer(t, fd, false, dst.as_mut_ptr(), dst.len())
            }
            fn write_as(&self, tid: u32, fd: i32, src: &[u8]) -> i64 {
                let t = KERNEL_FD_TABLE.lock();
                if !azos_syscall::file_ops::fd_owned_by(
                    azos_fs::fd_owner(&t, fd), tid, azos_fs::FD_NO_OWNER) {
                    return -1;
                }
                fd_transfer(t, fd, true, src.as_ptr() as *mut u8, src.len())
            }
            fn lseek(&self, fd: i32, offset: i64, whence: i32) -> i64 {
                let mut t = KERNEL_FD_TABLE.lock();
                if !fd_caller_may_use(&t, fd) { return -1; }
                azos_fs::vfs_lseek(&mut *t, fd, offset, whence)
            }
            fn dup(&self, fd: i32) -> i64 {
                let mut t = KERNEL_FD_TABLE.lock();
                if !fd_caller_may_use(&t, fd) { return -1; }
                // A dup allocates a slot like an open does. Charging only
                // `open` would put the whole table one `dup` loop away.
                if !fd_quota_available(&t) { return -1; }
                let new_fd = azos_fs::fd_dup(&mut *t, fd);
                // A duplicate inherits the owner, or it would be unusable by
                // the task that just made it — `fd_dup` copies the whole entry
                // including `owner_task`, so this is an assertion of intent
                // rather than a fix. Stamped explicitly anyway: if that copy
                // ever narrows, the duplicate must not become ownerless and
                // therefore reachable by everyone.
                if new_fd >= 0 {
                    let tid = azos_sched::current_proc_tid();
                    if tid != azos_fs::FD_NO_OWNER && tid != u32::MAX {
                        azos_fs::fd_set_owner(&mut *t, new_fd, tid);
                    }
                }
                new_fd as i64
            }
            fn mkdir(&self, root: &[u8], path: &[u8]) -> i64 {
                match azos_fs::vfs::vfs_mkdir_beneath(root, path) { Ok(()) => 0, Err(e) => fs_errno(e) }
            }
            fn unlink(&self, root: &[u8], path: &[u8]) -> i64 {
                match azos_fs::vfs::vfs_unlink_beneath(root, path) { Ok(()) => 0, Err(e) => fs_errno(e) }
            }
            fn readdir(&self, path: &[u8], index: u32) -> Option<([u8; azos_abi::syscall_nr::READDIR_NAME_BYTES], u32, bool)> {
                self.readdir_beneath(azos_fs::vfs::ROOT_DIR, path, index).ok()?
            }
            fn readdir_beneath(&self, root: &[u8], path: &[u8], index: u32) -> Result<Option<([u8; azos_abi::syscall_nr::READDIR_NAME_BYTES], u32, bool)>, i64> {
                // The cookie is opaque, so the `index`-th entry is reached by
                // walking from the last stop of this directory, else the start.
                static CURSOR: azos_sync::SpinLock<azos_fs::dir_cursor::DirCursor> =
                    azos_sync::SpinLock::new(azos_fs::dir_cursor::DirCursor::new());
                let key = azos_fs::dir_cursor::DirCursor::key(root, path);
                let (mut at, mut cookie) = CURSOR.lock().resume(key, index);
                let mut ent = azos_fs::DirEnt::new();
                let step = |cookie: u64, ent: &mut azos_fs::DirEnt| {
                    azos_fs::vfs::vfs_readdir_beneath(root, path, cookie, ent).map_err(fs_errno)
                };
                while at < index {
                    match step(cookie, &mut ent) {
                        Ok(Some(next)) => cookie = next,
                        other => {
                            CURSOR.lock().clear();
                            return other.map(|_| None);
                        }
                    }
                    at += 1;
                }
                match step(cookie, &mut ent) {
                    Ok(Some(next)) => CURSOR.lock().note(key, index + 1, next),
                    other => {
                        CURSOR.lock().clear();
                        return other.map(|_| None);
                    }
                }
                // A name that does not fit fills the whole buffer with no NUL: the
                // caller can tell it was cut.
                let mut name = [0u8; azos_abi::syscall_nr::READDIR_NAME_BYTES];
                let n = ent.name().len().min(name.len());
                name[..n].copy_from_slice(&ent.name()[..n]);
                Ok(Some((name, ent.size.min(u32::MAX as u64) as u32, ent.is_dir)))
            }
            fn read_whole(&self, path: &[u8], dst: &mut [u8]) -> usize {
                // A throwaway table: the descriptor this opens is never handed
                // to anyone, so it must not consume a slot in the real one. A
                // `ScratchFds`, not a copy of `KERNEL_FD_TABLE`: with open
                // descriptions the copy was 8 KiB on fleet and overran the
                // frame budget.
                let mut table = azos_fs::ScratchFds::new();
                let fd = azos_fs::vfs_open(&mut table, path, azos_fs::O_RDONLY);
                if fd < 0 { return 0; }
                let mut total = 0usize;
                loop {
                    // Never hand `vfs_read` a length that would run past the
                    // buffer: the remaining-space clamp is what makes the cap
                    // real.
                    let want = dst.len().saturating_sub(total);
                    if want == 0 {
                        // The file reached the cap. Refuse the whole read
                        // rather than return a prefix the caller would exec as
                        // a truncated image and misreport as a corrupt ELF. A
                        // file of exactly `dst.len()` is refused too, erring
                        // toward the safe side.
                        azos_fs::vfs_close(&mut table, fd);
                        return 0;
                    }
                    let n = azos_fs::vfs_read(
                        &mut table, fd,
                        unsafe { dst.as_mut_ptr().add(total) },
                        want,
                    );
                    if n <= 0 { break; }
                    // Defensive clamp: a driver returning more than `want` must
                    // not be able to walk `total` past the buffer end.
                    total = total.saturating_add((n as usize).min(want)).min(dst.len());
                }
                azos_fs::vfs_close(&mut table, fd);
                total
            }

            /// `read_whole` in runs of at most
            /// [`HASH_RUN`] bytes, each handed to `sink` as soon as it is in
            /// `dst`.
            fn read_whole_with(&self, path: &[u8], dst: &mut [u8], sink: &mut dyn FnMut(&[u8])) -> usize {
                const HASH_RUN: usize = 16 * 1024;
                let mut table = azos_fs::ScratchFds::new();
                let fd = azos_fs::vfs_open(&mut table, path, azos_fs::O_RDONLY);
                if fd < 0 { return 0; }
                let mut total = 0usize;
                loop {
                    let room = dst.len().saturating_sub(total);
                    if room == 0 {
                        // Same refusal as `read_whole`: no prefix of a file
                        // that does not fit.
                        azos_fs::vfs_close(&mut table, fd);
                        return 0;
                    }
                    let want = room.min(HASH_RUN);
                    let n = azos_fs::vfs_read(
                        &mut table, fd,
                        unsafe { dst.as_mut_ptr().add(total) },
                        want,
                    );
                    if n <= 0 { break; }
                    let n = (n as usize).min(want);
                    sink(&dst[total..total + n]);
                    total += n;
                }
                azos_fs::vfs_close(&mut table, fd);
                total
            }

            fn content_stamp(&self, path: &[u8]) -> Option<azos_syscall::file_ops::ContentStamp> {
                const _: () = assert!(azos_fs::vfs::STAMP_FS_FAT32_REMOVABLE == azos_syscall::file_ops::STAMP_FS_REMOVABLE);
                azos_fs::vfs_content_stamp(path).map(|s| azos_syscall::file_ops::ContentStamp {
                    fs: s.fs, epoch: s.epoch, id: s.id, size: s.size,
                })
            }

            /// The VFS's `vfs_stat` (the backend mounted under the path), as
            /// the native record; the syscall layer fills its rights.
            fn stat(&self, path: &[u8]) -> Result<azos_abi::fs::Stat, i64> {
                self.stat_beneath(azos_fs::vfs::ROOT_DIR, path)
            }
            fn stat_beneath(&self, root: &[u8], path: &[u8]) -> Result<azos_abi::fs::Stat, i64> {
                azos_fs::vfs::vfs_stat_beneath(root, path).map(|st| st.native()).map_err(fs_errno)
            }

            // ── Owner round 23: rmdir, rename, truncate, fsync, statfs ──
            //
            // Straight onto the VFS's P2 entry points; `fs_errno` is the one
            // `FsErr` -> errno table.

            fn rmdir(&self, root: &[u8], path: &[u8]) -> i64 {
                match azos_fs::vfs::vfs_rmdir_beneath(root, path) { Ok(()) => 0, Err(e) => fs_errno(e) }
            }
            fn rename(&self, root: &[u8], from: &[u8], to: &[u8]) -> i64 {
                match azos_fs::vfs::vfs_rename_beneath(root, from, to) { Ok(()) => 0, Err(e) => fs_errno(e) }
            }
            fn truncate(&self, root: &[u8], path: &[u8], len: u64) -> i64 {
                match azos_fs::vfs::vfs_truncate_beneath(root, path, len) { Ok(()) => 0, Err(e) => fs_errno(e) }
            }
            fn fsync(&self, fd: i32) -> i64 {
                let t = KERNEL_FD_TABLE.lock();
                if !fd_caller_may_use(&t, fd) {
                    return azos_abi::error::Status::BadHandle.to_syscall_ret();
                }
                // Owner rule F1: the write and the sync outside the table's
                // lock, on a copy of a dirty proxy's bytes.
                let work = azos_fs::fd_fsync_begin(&t, fd);
                drop(t);
                let r = work.and_then(|w| {
                    let _c = fd_canary_hold();
                    azos_fs::fd_fsync_finish(w)
                });
                match r { Ok(()) => 0, Err(e) => fs_errno(e) }
            }
            fn map_source(&self, fd: i32) -> Option<azos_syscall::file_ops::FileMapSource> {
                let t = KERNEL_FD_TABLE.lock();
                if !fd_caller_may_use(&t, fd) {
                    return None;
                }
                let s = azos_fs::page_source(&*t, fd)?;
                Some(azos_syscall::file_ops::FileMapSource {
                    backing: s.backing, key: s.key, size: s.size, writable: s.writable,
                })
            }
            fn fsync_request_as(&self, tid: u32, fd: i32) -> Result<u64, i64> {
                let backend = {
                    let t = KERNEL_FD_TABLE.lock();
                    if !azos_syscall::file_ops::fd_owned_by(
                        azos_fs::fd_owner(&t, fd), tid, azos_fs::FD_NO_OWNER) {
                        return Err(azos_abi::error::Status::BadHandle.to_syscall_ret());
                    }
                    azos_fs::fd_file_backing(&t, fd).and_then(|(b, _)| b.fs)
                };
                // The synchronous answer K1 replaced: the submitter waits
                // for the device (ktest `ioring_fsync_completes_after_flush`).
                if canary!("ioring-fsync-inline") {
                    return match self.fsync(fd) { 0 => Ok(0), e => Err(e) };
                }
                // The ticket of the backend that holds the file (FAT32: the
                // volume's flush), asked outside the table's lock (F1). A
                // file whose backend has no ticketed flush (tmpfs, azvol, a
                // proxy) or no backend at all is made durable here, as the
                // default seam does: a FAT32 ticket would say nothing about
                // it. `fsync_done` reads only FAT32 tickets, the only ones
                // handed out.
                match backend.and_then(|b| b.flush_request()) {
                    Some(ticket) => Ok(ticket),
                    None => match self.fsync(fd) { 0 => Ok(0), e => Err(e) },
                }
            }
            fn fsync_done(&self, ticket: u64) -> Option<i64> {
                if ticket == 0 { return Some(0); }
                azos_fs::fat32_flush_done(ticket)
                    .map(|r| if r.is_ok() { 0 } else { azos_abi::error::Status::Io.to_syscall_ret() })
            }
            fn sync_all(&self) -> azos_syscall::file_ops::SyncAllOut {
                // The QEMU row `sh: power-off keeps a written file` must lose
                // the file with both layers' sync gone (the power service's
                // `Power::sync` and the orderly path both come here).
                if canary!("power-off-sync-skip") {
                    return azos_syscall::file_ops::SyncAllOut::default();
                }
                use azos_time::{now, TIMER_FREQ};
                let step = azos_limits::POWER_OFF_STEP_TIMEOUT_MS as u64 * TIMER_FREQ / 1000;
                // A look every millisecond while FAT32's `fs-wb` task or the log
                // flusher writes; the waiter sleeps, so they get the CPU.
                let look = |deadline: u64| {
                    let until = now().saturating_add((TIMER_FREQ / 1000).max(1)).min(deadline);
                    azos_sched::task_block(azos_sched::WaitReason::Timer(until));
                };
                let deadline = now().saturating_add(step);
                if !canary!("orderly-drain-skip")
                    && !azos_actuation::logger::logger_drain(&|| now() >= deadline, &|| look(deadline))
                {
                    azos_records::kwarn!("[ORDERLY] flight recorder: durable records still not on the medium after {} ms",
                        azos_limits::POWER_OFF_STEP_TIMEOUT_MS);
                }
                let deadline = now().saturating_add(step);
                let r = azos_fs::vfs_sync_all(&|| now() >= deadline, &|| look(deadline));
                azos_syscall::file_ops::SyncAllOut { volumes: r.volumes, failed: r.failed, timed_out: r.timed_out }
            }
            fn clean_unmount(&self) -> bool {
                // Canary (QEMU row `boot count: orderly reboot`): the boot
                // volume left mounted, so the next boot checks it. The unmount
                // writes the cache back too, so `power-off-sync-skip` (the
                // row `power-off keeps a written file canary`: every
                // write-back gone) skips it as well.
                if canary!("power-off-unmount-skip") || canary!("power-off-sync-skip") {
                    return false;
                }
                azos_fs::fat32_unmount(azos_fs::Volume::assume_mounted()).is_ok()
            }
            fn statfs(&self, path: &[u8]) -> Result<azos_syscall::file_ops::StatFsOut, i64> {
                self.statfs_beneath(azos_fs::vfs::ROOT_DIR, path)
            }
            fn statfs_beneath(&self, root: &[u8], path: &[u8]) -> Result<azos_syscall::file_ops::StatFsOut, i64> {
                let st = azos_fs::vfs::vfs_statfs_beneath(root, path).map_err(fs_errno)?;
                Ok(azos_syscall::file_ops::StatFsOut {
                    fs_type: st.fs_type, block_size: st.block_size, blocks: st.blocks,
                    blocks_free: st.blocks_free, files: st.files, files_free: st.files_free,
                    name_max: st.name_max,
                })
            }
        }

        /// The errno a VFS failure returns to ring 3.
        fn fs_errno(e: azos_fs::FsErr) -> i64 {
            use azos_abi::error::Status;
            use azos_fs::FsErr as F;
            match e {
                F::Unsupported => Status::Unsupported,
                F::NotFound => Status::NotFound,
                F::Exists => Status::Exists,
                F::NotEmpty => Status::NotEmpty,
                F::NotDir => Status::NotDir,
                F::IsDir => Status::IsDir,
                F::NoSpace => Status::NoSpace,
                F::Io => Status::Io,
                F::Invalid => Status::Invalid,
                F::NameTooLong => Status::NameTooLong,
                F::Busy => Status::Busy,
                F::ReadOnly => Status::ReadOnly,
                F::Denied => Status::Denied,
                F::Stale => Status::CapStale,
            }
            .to_syscall_ret()
        }

        static KERNEL_FILE_OPS: KernelFileOps = KernelFileOps;
        azos_syscall::file_ops::set_file_ops(&KERNEL_FILE_OPS);

        // The orderly power-off's last steps (`handlers::orderly_storage_down`,
        // after the filesystems and the boot disk): the devices the kernel
        // holds. A USB disk first, the TPM last: nothing uses it after its
        // Shutdown.
        fn orderly_devices_down() {
            #[cfg(feature = "usb-storage")]
            crate::boot::usb::storage_shutdown();
            #[cfg(feature = "tpm")]
            crate::boot::tpm::shutdown();
        }
        azos_syscall::handlers::set_orderly_devices_hook(orderly_devices_down);
        // An orderly reboot or power-off before the
        // boot is confirmed voids this boot's mark instead of counting as a
        // crash (`ota_void_unconfirmed_boot`, with the A/B slots). The shell
        // calls it directly; `sys_reboot`/`sys_shutdown` reach it through this
        // hook, which also leaves the next boot a fresh entropy seed.
        fn orderly_power_off() {
            // The security log's last seal, while logd can still write it.
            crate::boot::seclog::seal_at_power_off();
            #[cfg(feature = "boot-slots")]
            let _ = azos_ota::ota_void_unconfirmed_boot();
            crate::boot::entropy_seed_refresh_at_power_off();
        }
        azos_syscall::handlers::set_orderly_power_hook(orderly_power_off);
        // Native modules (Kconfig AZ_MODULES) are signed by a module key of
        // their own; the topology and the update key never sign one.
        #[cfg(feature = "az-modules")]
        {
            fn az_verdict(head: &[u8], len: u64, digest: &azos_crypto::sha256::Digest) -> Result<u32, azos_azmod::Refusal> {
                let modules = azos_ota::module_keys();
                let others = [&azos_topology::verify::TRUSTED_PUBKEY, &azos_ota::secure_boot::SECURE_BOOT_PUBKEY];
                azos_azmod::kernel_verdict(head, len, digest, &azos_azmod::Trust { modules: &modules, others })
            }
            // The rollback floors live in BOOTMETA, beside the update's: without
            // the A/B slots there is no BOOTMETA to keep them, and none is kept.
            #[cfg(feature = "boot-slots")]
            fn az_floor(name: &[u8]) -> Option<u32> {
                azos_ota::ota_mod_floor(name)
            }
            #[cfg(feature = "boot-slots")]
            fn az_raise_floor(name: &[u8], epoch: u32) -> bool {
                azos_ota::ota_raise_mod_floor(name, epoch)
            }
            #[cfg(not(feature = "boot-slots"))]
            fn az_floor(_: &[u8]) -> Option<u32> {
                Some(0)
            }
            #[cfg(not(feature = "boot-slots"))]
            fn az_raise_floor(_: &[u8], _: u32) -> bool {
                true
            }
            #[cfg(not(feature = "boot-slots"))]
            azos_records::kwarn!("[AZ] no BOOT_SLOTS: native modules have no rollback floor");
            static AZ_TRUST: azos_syscall::module_ops::AzTrust =
                azos_syscall::module_ops::AzTrust { verdict: az_verdict, floor: az_floor, raise_floor: az_raise_floor };
            azos_syscall::module_ops::set_az_trust(&AZ_TRUST);
        }
        #[cfg(feature = "lat-fat")]
        FD_TABLE_ADDR.store(&KERNEL_FD_TABLE as *const _ as usize,
            core::sync::atomic::Ordering::Relaxed);
    }

    // The config/OTA typed calls run the console's own command bodies
    // (`azos_recovery::families`), flight and behavior the robot's
    // (`azos_safety_core::console`), which a core crate cannot name. Installed
    // with the other seams, before any ring-3 task exists; without the Robot
    // domain flight and behavior answer `Unsupported`.
    {
        struct KernelFamilyOps;
        impl azos_syscall::families::FamilyOps for KernelFamilyOps {
            #[cfg(feature = "use-robot")]
            fn flight(&self, op: u64) -> i64 {
                azos_safety_core::console::flight(op)
            }
            #[cfg(not(feature = "use-robot"))]
            fn flight(&self, _op: u64) -> i64 {
                azos_abi::error::Status::Unsupported.to_syscall_ret()
            }
            #[cfg(feature = "use-robot")]
            fn behavior(&self, op: u64, layer: u64) -> i64 {
                azos_safety_core::console::behavior(op, layer)
            }
            #[cfg(not(feature = "use-robot"))]
            fn behavior(&self, _op: u64, _layer: u64) -> i64 {
                azos_abi::error::Status::Unsupported.to_syscall_ret()
            }
            fn config_get(&self, key: &[u8], out: &mut [u8]) -> i64 {
                azos_recovery::families::config_get(key, out)
            }
            fn config_set(&self, key: &[u8], val: &[u8]) -> i64 {
                azos_recovery::families::config_set(key, val)
            }
            fn ota(&self, op: u64) -> i64 {
                azos_recovery::families::ota(op)
            }
        }
        static KERNEL_FAMILY_OPS: KernelFamilyOps = KernelFamilyOps;
        azos_syscall::families::set_family_ops(&KERNEL_FAMILY_OPS);
    }

    // The actuation gate. Installed here, next to the other seams. It lives in
    // `crates/domains/robot/safety-core`, which sees both the motor driver and the safety
    // layer — `crates/domains/robot/robot` does not depend on `crates/domains/robot/behavior`.
    //
    // Until this ran, the thesis was not true. `motor_envelope` and the e-stop
    // were applied by `rt_motor_task` alone, and `sys_motor_speed` /
    // `sys_motor_enable` reach `motor_set` without passing through it. The
    // autorun task grants `Motor(0)`/`Motor(1)` to a TID that `exec_user`
    // reuses, so a ring-3 program held those capabilities and could drive the
    // motors at any speed — including immediately after an e-stop, which is a
    // one-shot stop plus a flag only the RT task reads. Nothing re-stopped it.
    #[cfg(feature = "use-robot")]
    azos_safety_core::actuation::install();
    // The physical kill switch (Kconfig KILL_SWITCH): its report and
    // its task run from the provider table's boot phases.
    #[cfg(feature = "kill-switch")]
    if let Err(e) = azos_actuation::providers::install(&azos_kill_switch::KILL_SWITCH) {
        panic!("the kill switch was refused by the provider table: {:?}", e);
    }
    // The part every domain shares: recorders, ring-3 e-stop, and
    // the `gate_installed` flag the loader checks. After the robot's install,
    // so a robot image prints the same lines in the same order as before.
    // The actuation core sits below the syscall layer, so the kernel names the
    // layer's seams for it.
    fn motor_served(e: &azos_syscall::motor_host::MotorEffect) -> bool {
        azos_actuation::gate::motor_served(e.toward_safe, e.wheel, e.tid)
    }
    azos_syscall::motor_host::set_provider_check(motor_served);
    fn donation_floored(tid: u32) {
        azos_syscall::topo_sched::record_refusal(azos_syscall::topo_sched::SITE_DONATION_FLOOR, tid);
    }
    fn link_send_exempt(fd: i32) -> bool {
        azos_syscall::handlers::contained_send_exempt(fd as u64)
    }
    static ACTUATION_SEAMS: azos_actuation::gate::Seams = azos_actuation::gate::Seams {
        cap_deny: azos_syscall::handlers::set_cap_deny_recorder,
        cap_deny_typed: azos_syscall::handlers::set_cap_deny_typed_recorder,
        cap_deny_limiter: azos_syscall::handlers::set_cap_deny_limiter,
        cap_deny_flush: azos_syscall::handlers::cap_denial_flush_pending,
        seccomp_audit: azos_syscall::handlers::set_seccomp_audit_recorder,
        exec_refused: azos_syscall::handlers::set_exec_refused_recorder,
        topo_class_refused: azos_syscall::topo_sched::set_refusal_recorder,
        donation_floored,
        estop: azos_syscall::handlers::set_estop_handler,
        link_send_exempt,
    };
    azos_actuation::gate::install(&ACTUATION_SEAMS);
    // The storage-delete kind of the effect gate (Kconfig EFFECT_WRITE_AHEAD).
    // Installed here rather than by `azos_actuation`: `fs` is scaffolding,
    // and a core crate may not depend on it (tools/lint/tcb_check.sh).
    #[cfg(feature = "effect-gate")]
    azos_fs::set_delete_gate(azos_actuation::delete_gate);
    // After the actuation hooks: an io_ring motor or PWM entry goes through the
    // same typed functions, and so the same halt rule.
    azos_ipc::io_ring::io_ring_register_ops(&azos_syscall::ioring_ops::KERNEL_IORING_OPS);
    // The io_ring SQ poller's spawn and wake. Registering them starts nothing:
    // a poller exists only for a ring whose owner's topology row declares
    // `sqpoll_idle_ms` (see the autorun seed) and that asked for one.
    azos_syscall::ioring_sqpoll::install();
}

// The device hosts' refusal recorders are installed before the hooks are
// sealed: installed and sealed means no later installer could have set them,
// and a hosted op's refusal is recorded from the first ring-3 task on.
#[cfg(feature = "ktest")]
azos_ktest::ktest! {
    fn devhost_denial_sinks_installed_before_the_seal() {
        if !azos_common::hook::is_sealed() {
            return Err("the boot never sealed the hooks");
        }
        if !azos_devhost::denial::installed() {
            return Err("a device-host denial sink is not installed");
        }
        Ok(())
    }
}
