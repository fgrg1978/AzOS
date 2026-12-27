// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The vDSO and the seams the ring-3 syscall layer calls back into the kernel
//! through.

use crate::*;

/// Embedded so the kernel image's signature covers it.
#[cfg(feature = "personality-linux-runtime")]
static LINUX_RUNTIME_ELF: &[u8] = include_bytes!(env!("AZOS_LINUX_RUNTIME_ELF"));

/// The Linux vDSO object of this ISA (`userspace/services/lxvdso`), embedded so the kernel image's signature covers it.
#[cfg(feature = "personality-linux")]
static LINUX_VDSO_SO: &[u8] = include_bytes!(env!("AZOS_LINUX_VDSO_SO"));

/// `e_machine` of an ELF image (bytes 18..20, little endian).
#[cfg(any(feature = "personality-linux", feature = "personality-linux-runtime"))]
const fn elf_machine(image: &[u8]) -> u16 {
    u16::from_le_bytes([image[18], image[19]])
}

#[cfg(feature = "personality-linux-runtime")]
const _: () = assert!(
    elf_machine(LINUX_RUNTIME_ELF) == <azos_arch::ArchImpl as azos_arch::ArchPlatform>::ELF_MACHINE,
    "the embedded Linux runtime is not an object of this ISA"
);
#[cfg(feature = "personality-linux")]
const _: () = assert!(
    elf_machine(LINUX_VDSO_SO) == <azos_arch::ArchImpl as azos_arch::ArchPlatform>::ELF_MACHINE,
    "the embedded Linux vDSO is not an object of this ISA"
);

/// Ring 3 maps this read-only at `VDSO_USER_BASE`. `timebase_hz` is Kconfig `TIMER_FREQ`.
/// `counter_scale` is `None` where ring 3 must not read the counter (riscv64: the boot hart's `time` read trapped; x86_64: the TSC is not the clock).
pub(crate) fn install_vdso(timebase_hz: u64, counter_scale: Option<(u64, u64, u64)>) {
    {
        // Exercise a publication before the page exists, without crediting input.
        #[cfg(feature = "ktest")]
        azos_crypto::rng::fill_any(&mut [0]);
        azos_mm::vdso::vdso_init();
        azos_mm::vdso::vdso_set_rng(azos_crypto::rng::generation(), azos_crypto::rng::seeded());
        #[cfg(feature = "ktest")]
        super::entropy_pool::observe_initial_publication();
        // `spawn` maps this into every Linux process.
        #[cfg(feature = "personality-linux-runtime")]
        azos_sched::foreign::set_runtime_image(LINUX_RUNTIME_ELF);
        // The riscv64 sigreturn trampoline Linux handlers return to.
        #[cfg(feature = "personality-linux")]
        azos_mm::vdso::code_page_init(&azos_linux_abi::signal::RV_SIGRETURN_CODE);
        // `spawn` and `execve` map this into every Linux process and name it in `AT_SYSINFO_EHDR`.
        #[cfg(feature = "personality-linux")]
        super::sched::seal_vdso(LINUX_VDSO_SO);
        #[cfg(not(feature = "personality-linux"))]
        azos_mm::vdso::code_page_init(&[]);
        if azos_limits::SYSCALL_VDSO_ONLY {
            azos_mm::vdso::vdso_set_flags(azos_abi::vdso::VDSO_FLAG_SYSCALL_VDSO_ONLY);
        }
        azos_mm::vdso::vdso_set_timebase(timebase_hz);
        #[cfg(all(not(feature = "vdso-force-syscall"), target_arch = "riscv64"))]
        kprintln!("[VDSO] rdtime from U-mode: {} (trap-probe)", if counter_scale.is_some() { "yes" } else { "no, DOMAIN_UPTIME" });
        if let Some((counter_base, ticks_base, mult)) = counter_scale {
            azos_mm::vdso::vdso_set_counter_scale(counter_base, ticks_base, mult);
            azos_mm::vdso::vdso_set_flags(azos_abi::vdso::VDSO_FLAG_RDTIME_NATIVE);
        }
        let hwcap = detect_hwcap();
        azos_mm::vdso::vdso_set_hwcap(hwcap);
        azos_mm::vdso::vdso_publish_cpus();
        kprintln!("[VDSO] Shared timing page ready at user VA {:#x}", azos_mm::vdso::VDSO_USER_BASE);
        print_hwcap(hwcap);
        select_sha256(hwcap);
    }
}

/// riscv64: every CPU's device-tree ISA, stored before [`install_vdso`]. aarch64 reads its ID registers.
#[cfg(target_arch = "riscv64")]
pub(crate) static DTB_HWCAP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Before the CPU counts as online. A task may migrate here, so the word keeps only what this CPU has. A hash already running stays on a CPU that has the instructions.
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

/// The boot selection is sealed, and CPUs narrow the word concurrently, so a CPU can only drop instructions.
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

/// Runtime canary `asym-weak-last-cpu`: the bit the last CPU claims to lack. QEMU has one CPU type, so this is the bit the kernel's SHA-256 reads on aarch64.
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

/// From the ID registers, CPUID or the device tree, never from build flags. An extension ring 3 must have switched on is published only then.
pub(crate) fn detect_hwcap() -> u64 {
    // Each ISA numbers its bits from 0 and imports only its own table.
    #[cfg(target_arch = "aarch64")]
    let h = {
        use azos_abi::vdso::*;
        // Kconfig `n` hides an extension from ring 3 and from the kernel's SHA-256 selection.
        use azos_arch_api::isa::aarch64 as p;
        use azos_arch::sysregs::{read_sctlr_el1, SCTLR_EL1_ATA0, SCTLR_EL1_ENIA};
        let regs = azos_arch::cpu::features::read_id_regs();
        let f = regs.features();
        // PAuth, MTE and SVE read the enable, not a constant; BTI, what the loader asks before it maps text guarded.
        let sctlr = read_sctlr_el1();
        let pauth_on = sctlr & SCTLR_EL1_ENIA != 0;
        let mte_on = sctlr & SCTLR_EL1_ATA0 != 0 && azos_arch::mmu::mair_has_tagged_normal();
        let sve_on = crate::entry::aarch64::fp::EL0_SVE_UNTRAPPED;
        let mte = p::MTE.gate(f.mte) && mte_on;
        [(p::CRC32.gate(f.crc32), HWCAP_A64_CRC32), (p::AES.gate(f.aes), HWCAP_A64_AES),
         (p::PMULL.gate(f.pmull), HWCAP_A64_PMULL), (p::SHA2.gate(f.sha2), HWCAP_A64_SHA2),
         (p::LSE.gate(f.lse), HWCAP_A64_ATOMICS),
         (p::PAUTH.gate(f.pauth) && pauth_on, HWCAP_A64_PAUTH),
         (azos_arch_api::Mmu::guards_user_text(&azos_arch::ARCH), HWCAP_A64_BTI),
         (mte, HWCAP_A64_MTE), (mte && f.mte_sync, HWCAP_A64_MTE_SYNC),
         (p::SVE.gate(regs.sve()) && sve_on, HWCAP_A64_SVE)]
            .iter()
            .fold(0u64, |h, &(on, bit)| if on { h | bit } else { h })
    };
    #[cfg(target_arch = "x86_64")]
    let h = {
        use azos_abi::vdso::*;
        use azos_arch::mmu::cpu::{read_cr4, CR4_FSGSBASE, CR4_PKE};
        // Kconfig `n` hides an extension from ring 3. FSGSBASE and PKU read CR4. AVX2 and FMA read the YMM state in XCR0.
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
         (f.cet_ibt && azos_arch_api::Mmu::guards_user_text(&azos_arch::ARCH), HWCAP_X86_CET_IBT),
         (f.cet_shstk && azos_arch::cpu::cfi::user_shadow_stack(), HWCAP_X86_CET_SHSTK),
         (p::INVARIANT_TSC.gate(f.invariant_tsc), HWCAP_X86_INVARIANT_TSC)]
            .iter()
            .fold(0u64, |h, &(on, bit)| if on { h | bit } else { h })
    };
    #[cfg(target_arch = "riscv64")]
    let h = {
        use azos_abi::vdso::{HWCAP_RV_V, HWCAP_RV_ZBB};
        let h = DTB_HWCAP.load(core::sync::atomic::Ordering::Acquire);
        // V reads the enable: the first-use trap and the per-task save, which need the width checked.
        let h = if azos_arch::fp::user_v_ready() && !canary!("rv-hwcap-v-early") { h } else { h & !HWCAP_RV_V };
        // As if the device tree's cpu@0 spoke for every CPU.
        if canary!("asym-hwcap-boot-only") { h | HWCAP_RV_ZBB } else { h }
    };
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "x86_64")))]
    let h = 0u64;
    // Ring 3's PMU counters, when the probe found them and the kernel opened them.
    h | pmu_hwcap()
}

/// What the probe found, then a self-test of mispredicted branches. A counter that reads 0 on hardware means the event selector or the firmware grant is wrong. QEMU TCG is expected to read 0.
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

/// A counter the probe found live and the kernel opened to ring 3 (`PMU_USER`). Read after `cpu_features`.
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
pub(crate) fn note_dtb_isa(bits: &[(bool, u64)]) {
    let h = bits.iter().fold(0, |h, &(on, bit)| if on { h | bit } else { h });
    DTB_HWCAP.store(h, core::sync::atomic::Ordering::Release);
}

/// aarch64 FEAT_SHA256, riscv64 Zknh, else Zbb rotates, else generic. Each path stays only after its self-test. Before anything else hashes.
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

/// aarch64: at most 16 blocks (1 KiB) with the SIMD registers taken from ring 3, IRQs masked.
#[cfg(target_arch = "aarch64")]
fn sha256_ce(state: &mut [u32; 8], blocks: &[u8]) {
    for run in blocks.chunks(16 * 64) {
        // SAFETY: selected only when ID_AA64ISAR0_EL1 reports FEAT_SHA256. `with_kernel_simd` frees the SIMD registers and masks IRQs.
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
        (HWCAP_RV_FD, "fd"), (HWCAP_RV_ZBA, "zba"), (HWCAP_RV_ZBS, "zbs"), (HWCAP_RV_ZICOND, "zicond"),
        (HWCAP_RV_ZFA, "zfa"), (HWCAP_RV_ZFH, "zfh"), (HWCAP_RV_ZCB, "zcb"), (HWCAP_RV_ZAWRS, "zawrs"),
        (HWCAP_RV_ZACAS, "zacas"), (HWCAP_RV_ZTSO, "ztso"),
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

/// Where `KERNEL_FD_TABLE` lives, so the `lat-fat` smoke can name it.
#[cfg(feature = "lat-fat")]
pub(crate) static FD_TABLE_ADDR: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

#[inline(always)]
pub(crate) fn install_ring3_seams() {
    // Without a registered place no microphone or camera opens: the console is the indicator.
    azos_devhost::effect::set_indicator(azos_devhost::effect::console_indicator);
    azos_devhost::motor_commander::set_on_lost(super::sched::commander_lost);
    // A hosted op's refusal is recorded by the dispatcher's recorder. The device hosts below it cannot name that.
    azos_devhost::denial::set_sink(azos_syscall::handlers::note_typed_denial_recorded);
    azos_devhost::denial::set_untyped_sink(azos_syscall::handlers::record_cap_denial);
    // A periodic actuator row that stops writing is driven to its safe state by the system watchdog's pass.
    static STALE_CLOCK: azos_devhost::bus_stale::Clock =
        azos_devhost::bus_stale::Clock { now: azos_time::awake_now, asleep: || azos_time::slept_until() == u64::MAX, ticks_per_second: azos_time::TIMER_FREQ };
    azos_devhost::bus_stale::set_clock(&STALE_CLOCK);
    azos_actuation::sys_wdt::set_stale_output_hooks(azos_devhost::bus_stale::due, azos_devhost::bus_stale::apply);
    // A pin, a channel or a bus device the topology marks as an actuator goes through the effect gate, as a wheel does.
    #[cfg(feature = "effect-gate")]
    azos_devhost::output_gate::set_output_gate(|e, op| azos_actuation::output::issue(e.tid, e.iface, e.badge, e.pct, e.stop_known, op) == Some(true));
    azos_fs::init();
    kprintln!("[FS] tmpfs mounted at / and /tmp");

    // Installed with or without a disk. Waiting for the FAT32 mount would make `open` return -1 on a board that has none.
    {
        struct KernelFileOps;

        /// A `Mutex`: `open` holds it across a FAT32 read. A `SpinLock` would stay non-preemptible for the whole disk wait. Two opens on copies would take the same slot.
        static KERNEL_FD_TABLE: azos_sync::kmutex::Mutex<azos_fs::FdTable> =
            azos_sync::kmutex::Mutex::new(azos_fs::FdTable::new());

        /// A use of a file that closed: the table, or this.
        const STALE: i64 = azos_abi::error::Status::CapStale.to_syscall_ret();

        /// The table locked, and the descriptor `file` names in it. `None` once it closed: whoever holds a live reference may use it.
        #[inline]
        fn fd_open(file: i32) -> Option<(azos_sync::kmutex::MutexGuard<'static, azos_fs::FdTable>, i32)> {
            let t = KERNEL_FD_TABLE.lock();
            let fd = azos_fs::fd_live(&*t, file)?;
            Some((t, fd))
        }

        /// The reference to the descriptor `take` allocates for the caller, its quota counted under the same lock, or why none.
        fn fd_claim(take: &mut dyn FnMut(&mut azos_fs::FdTable) -> i32) -> i64 {
            let (mut t, got) = super::fd_claim::fd_claim_in(&|| KERNEL_FD_TABLE.lock(), &fd_quota_available, take);
            let Some(fd) = got else { return super::fd_claim::refused(&*t, &fd_quota_available) };
            // The filesystem does not know who is running. A kernel opener keeps `FD_NO_OWNER`.
            let tid = azos_sched::current_proc_tid();
            if tid != azos_fs::FD_NO_OWNER && tid != u32::MAX {
                azos_fs::fd_set_owner(&mut *t, fd, tid);
            }
            i64::from(azos_fs::fd_ref(&*t, fd))
        }

        /// Kernel descriptors carry `FD_NO_OWNER` and are not reclaimed, so a quota on them would bound the kernel against itself.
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

        /// Gate canary `fd-table-pi-canary`: the device part runs with `KERNEL_FD_TABLE` held. The `lat-fat` smoke's `pi_io_site` must name the table.
        #[inline(always)]
        fn fd_canary_hold() -> Option<azos_sync::kmutex::MutexGuard<'static, azos_fs::FdTable>> {
            if cfg!(feature = "fd-table-pi-canary") { Some(KERNEL_FD_TABLE.lock()) } else { None }
        }

        /// The slot under the lock. A dirty proxy flushes after the guard drops: the `Mutex` is never held across a device wait.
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

        /// A streaming file transfers with the table released, under its position lock. A copy stays under the lock, and waits for a run in progress on its description.
        fn fd_transfer(
            t: azos_sync::kmutex::MutexGuard<'_, azos_fs::FdTable>,
            fd: i32, place: azos_abi::fs::Place, write: bool, buf: *mut u8, len: usize,
        ) -> i64 {
            azos_fs::fd_transfer(
                t, &|f: &mut dyn FnMut(&mut azos_fs::FdTable)| f(&mut *KERNEL_FD_TABLE.lock()),
                fd_canary_hold, fd, place, write, buf, len)
        }

        const HASH_RUN: usize = 16 * 1024;

        /// All of the file, or 0. A prefix would be exec'd as a truncated ELF. A file of exactly `dst.len()` is refused too.
        fn whole_or_nothing(path: &[u8], dst: &mut [u8], run: usize, sink: &mut dyn FnMut(&[u8])) -> usize {
            match azos_fs::vfs_read_whole(path, dst, run, sink) {
                azos_fs::WholeFile::Read(n) if n < dst.len() => n,
                _ => 0,
            }
        }

        impl azos_syscall::file_ops::FileOps for KernelFileOps {
            fn open_at(&self, root: &[u8], path: &[u8], flags: azos_abi::fs::OpenFlags) -> i64 {
                // Again under the lock that allocates the slot.
                if !fd_quota_available(&KERNEL_FD_TABLE.lock()) { return super::fd_claim::OWN_CEILING; }
                // Device access runs on a scratch table with `KERNEL_FD_TABLE` released. The descriptor moves in under the lock.
                let mut scratch = azos_fs::ScratchFds::new();
                let opened = {
                    let _c = fd_canary_hold();
                    azos_fs::vfs_open_beneath(&mut scratch, root, path, azos_fs::vfs::native_open_word(flags))
                };
                let sfd = match opened { Ok(sfd) => sfd, Err(e) => return e.errno() };
                let file = fd_claim(&mut |t| azos_fs::fd_adopt(t, &mut scratch, sfd));
                if file < 0 { azos_fs::fd_free(&mut scratch, sfd); }
                file
            }
            fn release_all(&self, tid: u32) -> usize {
                // Closed, not freed raw: the bytes sit in the inode until `vfs_close` flushes them.
                // One acquisition when the task owns nothing. A descriptor stamped after this check is missed.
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
            fn set_owner(&self, file: i32, from: u32, to: u32) -> i64 {
                match self.restamp(file, from, to) {
                    Ok(()) => 0,
                    Err(azos_caps::cap::CapError::Stale) => STALE,
                    Err(_) => azos_abi::error::Status::Refused.to_syscall_ret(),
                }
            }
            fn restamp(&self, file: i32, from: u32, to: u32) -> Result<(), azos_caps::cap::CapError> {
                use azos_caps::cap::CapError;
                match azos_fs::fd_restamp(&mut *KERNEL_FD_TABLE.lock(), file, from, to) {
                    azos_fs::Restamp::Moved => Ok(()),
                    azos_fs::Restamp::Closed => Err(CapError::Stale),
                    azos_fs::Restamp::NotOwned => Err(CapError::MissingPerms),
                    azos_fs::Restamp::OverQuota => Err(CapError::NoSpace),
                }
            }
            fn give_back(&self, file: i32, holder: u32, owner: u32) -> bool {
                let mut t = KERNEL_FD_TABLE.lock();
                match azos_fs::fd_give_back(&mut *t, file, holder, owner, azos_syscall::ending::owner_ended) {
                    azos_fs::GivenBack::Back => true,
                    azos_fs::GivenBack::Orphan(fd) => {
                        let _ = fd_close_unlocked(t, fd);
                        false
                    }
                    azos_fs::GivenBack::Not => false,
                }
            }
            fn close(&self, file: i32) -> i64 {
                let Some((t, fd)) = fd_open(file) else { return STALE };
                fd_close_unlocked(t, fd) as i64
            }
            fn withdraw(&self, file: i32) -> bool {
                azos_fs::fd_withdraw(&mut *KERNEL_FD_TABLE.lock(), file).is_some()
            }
            fn close_withdrawn(&self, at: u32) -> bool {
                let t = KERNEL_FD_TABLE.lock();
                if azos_fs::fd_step_under_way(&*t, at as i32) {
                    return false;
                }
                let _ = fd_close_unlocked(t, at as i32);
                true
            }
            fn read(&self, file: i32, place: azos_abi::fs::Place, dst: &mut [u8]) -> i64 {
                let Some((t, fd)) = fd_open(file) else { return STALE };
                fd_transfer(t, fd, place, false, dst.as_mut_ptr(), dst.len())
            }
            fn write(&self, file: i32, place: azos_abi::fs::Place, src: &[u8]) -> i64 {
                let Some((t, fd)) = fd_open(file) else { return STALE };
                fd_transfer(t, fd, place, true, src.as_ptr() as *mut u8, src.len())
            }
            fn transfer_run(
                &self, file: i32, place: azos_abi::fs::Place, write: bool, total: usize,
                direct: Option<&mut dyn azos_common::caller_mem::CallerMem>, bounce: &mut [u8],
                proceed: &mut dyn FnMut() -> bool, step: &mut dyn FnMut(&mut [u8]) -> usize,
            ) -> i64 {
                let Some((table, fd)) = fd_open(file) else { return STALE };
                azos_fs::fd_transfer_run(table,
                    &|f: &mut dyn FnMut(&mut azos_fs::FdTable)| f(&mut *KERNEL_FD_TABLE.lock()),
                    fd_canary_hold, fd, place, write, total, direct, bounce, proceed, step)
            }
            fn dup(&self, file: i32) -> i64 {
                if fd_open(file).is_none() { return STALE; }
                // A dup allocates a slot. Charging only `open` would put the table one `dup` loop away.
                fd_claim(&mut |t| azos_fs::fd_live(t, file).map_or(-1, |fd| azos_fs::fd_dup(t, fd)))
            }
            fn mkdir(&self, root: &[u8], path: &[u8]) -> i64 {
                match azos_fs::vfs::vfs_mkdir_beneath(root, path) { Ok(()) => 0, Err(e) => e.errno() }
            }
            fn unlink(&self, root: &[u8], path: &[u8]) -> i64 {
                match azos_fs::vfs::vfs_unlink_beneath(root, path) { Ok(()) => 0, Err(e) => e.errno() }
            }
            fn list(
                &self, root: &[u8], path: &[u8], cookie: u64,
                each: &mut dyn FnMut(&azos_abi::fs::DirItem<'_>) -> bool,
            ) -> Result<bool, i64> {
                use azos_abi::fs::{DirItem, NodeKind};
                azos_fs::vfs::vfs_readdir_each(root, path, cookie, &mut |e, next| {
                    let kind = if e.is_dir { NodeKind::Dir } else { NodeKind::File };
                    each(&DirItem { next, size: e.size, kind, name: e.name() })
                })
                .map_err(azos_fs::FsErr::errno)
            }
            fn read_whole(&self, path: &[u8], dst: &mut [u8]) -> usize {
                whole_or_nothing(path, dst, usize::MAX, &mut |_| {})
            }

            /// Runs of at most [`HASH_RUN`] bytes, each handed to `sink` as soon as it is in `dst`.
            fn read_whole_with(&self, path: &[u8], dst: &mut [u8], sink: &mut dyn FnMut(&[u8])) -> usize {
                whole_or_nothing(path, dst, HASH_RUN, sink)
            }

            fn content_stamp(&self, path: &[u8]) -> Option<azos_syscall::file_ops::ContentStamp> {
                const _: () = assert!(azos_fs::vfs::STAMP_FS_FAT32_REMOVABLE == azos_syscall::file_ops::STAMP_FS_REMOVABLE);
                azos_fs::vfs_content_stamp(path).map(|s| azos_syscall::file_ops::ContentStamp {
                    fs: s.fs, epoch: s.epoch, id: s.id, size: s.size,
                })
            }

            /// The backend mounted under the path. The syscall layer fills the rights.
            fn stat(&self, path: &[u8]) -> Result<azos_abi::fs::Stat, i64> {
                self.stat_beneath(azos_fs::vfs::ROOT_DIR, path)
            }
            fn stat_beneath(&self, root: &[u8], path: &[u8]) -> Result<azos_abi::fs::Stat, i64> {
                azos_fs::vfs::vfs_stat_beneath(root, path).map(|st| st.native()).map_err(azos_fs::FsErr::errno)
            }

            fn names_fold(&self, path: &[u8]) -> Option<usize> {
                azos_fs::vfs::vfs_names_fold(path)
            }
            fn rmdir(&self, root: &[u8], path: &[u8]) -> i64 {
                match azos_fs::vfs::vfs_rmdir_beneath(root, path) { Ok(()) => 0, Err(e) => e.errno() }
            }
            fn rename_as(&self, root: &[u8], from: &[u8], to: &[u8], mode: azos_abi::fs::RenameMode) -> i64 {
                match azos_fs::vfs::vfs_rename_as(root, from, to, mode) { Ok(()) => 0, Err(e) => e.errno() }
            }
            fn set_times(&self, root: &[u8], path: &[u8], atime: Option<u64>, mtime: Option<u64>) -> i64 {
                match azos_fs::vfs::vfs_set_times_beneath(root, path, atime, mtime) { Ok(()) => 0, Err(e) => e.errno() }
            }
            fn truncate(&self, root: &[u8], path: &[u8], len: u64) -> i64 {
                match azos_fs::vfs::vfs_truncate_beneath(root, path, len) { Ok(()) => 0, Err(e) => e.errno() }
            }
            fn fsync(&self, file: i32) -> i64 {
                let Some((t, fd)) = fd_open(file) else { return STALE };
                if canary!("fsync-answers-first") { return 0; }
                // The write and the sync stay outside the table lock, on a copy of a dirty proxy.
                let work = azos_fs::fd_fsync_begin(&t, fd);
                drop(t);
                let r = work.and_then(|w| {
                    let _c = fd_canary_hold();
                    azos_fs::fd_fsync_finish(w)
                });
                match r { Ok(()) => 0, Err(e) => e.errno() }
            }
            fn stat_file(&self, file: i32) -> Result<azos_abi::fs::Stat, i64> {
                let open = fd_open(file).and_then(|(t, fd)| azos_fs::fd_open_file(&t, fd)).ok_or(STALE)?;
                open.stat().map(|st| st.native()).map_err(azos_fs::FsErr::errno)
            }
            fn open_mode(&self, file: i32) -> Option<(u64, bool)> {
                let (t, fd) = fd_open(file)?;
                Some((azos_fs::fd_open_id(&t, fd)?, azos_fs::fd_open_file(&t, fd)?.only_adds()))
            }
            fn truncate_file(&self, file: i32, len: u64) -> i64 {
                let Some(open) = fd_open(file).and_then(|(t, fd)| azos_fs::fd_open_file(&t, fd)) else { return STALE };
                match open.set_size(len) { Ok(()) => 0, Err(e) => e.errno() }
            }
            fn map_source(&self, file: i32) -> Option<azos_syscall::file_ops::FileMapSource> {
                let (t, fd) = fd_open(file)?;
                let s = azos_fs::page_source(&*t, fd)?;
                Some(azos_syscall::file_ops::FileMapSource {
                    backing: s.backing, key: s.key, size: s.size, writable: s.writable,
                })
            }
            fn fsync_request(&self, file: i32) -> Result<u64, i64> {
                let backend = {
                    let (t, fd) = fd_open(file).ok_or(STALE)?;
                    azos_fs::fd_file_backing(&t, fd).and_then(|(b, _)| b.fs)
                };
                // The submitter waits for the device (ktest `ioring_fsync_completes_after_flush`).
                if canary!("ioring-fsync-inline") {
                    return match self.fsync(file) { 0 => Ok(0), e => Err(e) };
                }
                // Asked outside the table lock. A backend with no ticketed flush is made durable here. `fsync_done` reads only FAT32 tickets.
                match backend.and_then(|b| b.flush_request()) {
                    Some(ticket) => Ok(ticket),
                    None => match self.fsync(file) { 0 => Ok(0), e => Err(e) },
                }
            }
            fn fsync_done(&self, ticket: u64) -> Option<i64> {
                if ticket == 0 { return Some(0); }
                azos_fs::fat32_flush_done(ticket)
                    .map(|r| if r.is_ok() { 0 } else { azos_abi::error::Status::Io.to_syscall_ret() })
            }
            fn sync_all(&self) -> azos_syscall::file_ops::SyncAllOut {
                // `sh: power-off keeps a written file` must lose the file with both layers' sync gone.
                if canary!("power-off-sync-skip") {
                    return azos_syscall::file_ops::SyncAllOut::default();
                }
                use azos_time::{now, TIMER_FREQ};
                let step = azos_limits::POWER_OFF_STEP_TIMEOUT_MS as u64 * TIMER_FREQ / 1000;
                // The waiter sleeps, so `fs-wb` and the log flusher get the CPU.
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
                // Canary (QEMU row `boot count: orderly reboot`): the boot volume stays mounted so the next boot checks it. `power-off-sync-skip` (the row `power-off keeps a written file canary`) skips the unmount too.
                if canary!("power-off-unmount-skip") || canary!("power-off-sync-skip") {
                    return false;
                }
                azos_fs::fat32_unmount(azos_fs::Volume::assume_mounted()).is_ok()
            }
            fn statfs(&self, path: &[u8]) -> Result<azos_syscall::file_ops::StatFsOut, i64> {
                self.statfs_beneath(azos_fs::vfs::ROOT_DIR, path)
            }
            fn statfs_beneath(&self, root: &[u8], path: &[u8]) -> Result<azos_syscall::file_ops::StatFsOut, i64> {
                let st = azos_fs::vfs::vfs_statfs_beneath(root, path).map_err(azos_fs::FsErr::errno)?;
                Ok(azos_syscall::file_ops::StatFsOut {
                    fs_type: st.fs_type, block_size: st.block_size, blocks: st.blocks,
                    blocks_free: st.blocks_free, files: st.files, files_free: st.files_free,
                    name_max: st.name_max,
                })
            }
        }

        static KERNEL_FILE_OPS: KernelFileOps = KernelFileOps;
        azos_syscall::file_ops::set_file_ops(&KERNEL_FILE_OPS);

        // After the filesystems and the boot disk. A USB disk first, then the TPM. The watchdog guards all of it. From its last line nothing kicks
        // it, so it ends a reset that hangs. A power-off stops it: a machine that was asked to stay off is not started again.
        fn orderly_devices_down(power_off: bool) {
            #[cfg(feature = "usb-storage")]
            crate::boot::usb::storage_shutdown();
            #[cfg(feature = "tpm")]
            crate::boot::tpm::shutdown();
            // What waits for the wire goes while the watchdog is still kicked.
            azos_console::uart::console_flush_for_reboot();
            let stopped_ms = azos_wdt::wdt_going_down(power_off && !canary!("power-off-wdt-armed"));
            if stopped_ms != 0 {
                kprintln!("[WDT] stopped before the power-off (it was armed for {} ms)", stopped_ms);
            }
        }
        azos_syscall::handlers::set_orderly_devices_hook(orderly_devices_down);
        fn power_off_refused() {
            azos_records::kerr!("[ORDERLY] the firmware did not cut the power: actuators held, the watchdog ends this machine");
            azos_wdt::wdt_power_off_refused();
            azos_console::uart::console_flush_for_reboot();
        }
        azos_arch_api::power_refused::set_power_off_refused(power_off_refused);
        // An orderly reboot before the boot is confirmed voids the mark instead of counting as a crash, and leaves a fresh entropy seed.
        fn orderly_power_off() -> bool {
            if !azos_actuation::power_down::begin() {
                azos_records::kwarn!("[ORDERLY] REFUSED: the vehicle is armed for flight, and falls if the kernel stops");
                return false;
            }
            // The security log's last seal, while logd can still write it.
            crate::boot::seclog::seal_at_power_off();
            #[cfg(feature = "boot-slots")]
            let _ = azos_ota::ota_void_unconfirmed_boot();
            crate::boot::entropy_seed_refresh_at_power_off();
            true
        }
        azos_syscall::handlers::set_orderly_power_hook(orderly_power_off);
        // Signed by a module key. The topology and the update key never sign one.
        #[cfg(feature = "az-modules")]
        {
            fn az_verdict(head: &[u8], len: u64, digest: &azos_crypto::sha256::Digest) -> Result<u32, azos_azmod::Refusal> {
                let modules = azos_ota::module_keys();
                let others = [&azos_topology::verify::TRUSTED_PUBKEY, &azos_ota::secure_boot::SECURE_BOOT_PUBKEY];
                azos_azmod::kernel_verdict(head, len, digest, &azos_azmod::Trust { modules: &modules, others })
            }
            // The floors live in BOOTMETA. Without the A/B slots there is nowhere to keep them.
            #[cfg(feature = "boot-slots")]
            fn az_floor(name: &[u8]) -> Option<u32> {
                azos_ota::ota_mod_floor(name)
            }
            #[cfg(feature = "boot-slots")]
            fn az_raise_floor(name: &[u8], epoch: u32) -> bool {
                !canary!("az-floor-unkept") && azos_ota::ota_admit_mod_floor(name, epoch)
            }
            #[cfg(not(feature = "boot-slots"))]
            fn az_floor(_: &[u8]) -> Option<u32> {
                Some(0)
            }
            #[cfg(not(feature = "boot-slots"))]
            fn az_raise_floor(_: &[u8], _: u32) -> bool {
                !canary!("az-floor-unkept")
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

    // A core crate cannot name the console bodies. Without the Robot domain, flight and behavior answer `Unsupported`.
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

    // `sys_motor_speed` reaches `motor_set` without the RT task. The e-stop is a one-shot the RT task alone used to read.
    #[cfg(feature = "use-robot")]
    azos_safety_core::actuation::install();
    // Its report and its task run from the provider table's boot phases.
    #[cfg(feature = "kill-switch")]
    if let Err(e) = azos_actuation::providers::install(&azos_kill_switch::KILL_SWITCH) {
        panic!("the kill switch was refused by the provider table: {:?}", e);
    }
    // After the robot's install, so a robot image prints the same lines in the same order. The actuation core cannot name the syscall layer.
    fn motor_served(e: &azos_syscall::motor_host::MotorEffect) -> bool {
        azos_actuation::gate::motor_served(e.toward_safe, e.wheel, e.tid)
    }
    azos_syscall::motor_host::set_provider_check(motor_served);
    super::install_target::install();
    #[cfg(feature = "tpm")]
    super::floor_loss::install();
    #[cfg(feature = "usb-hc")]
    super::usb::install_answer();
    fn donation_floored(tid: u32) {
        azos_syscall::topo_sched::record_refusal(azos_syscall::topo_sched::SITE_DONATION_FLOOR, tid);
    }
    fn link_send_exempt(fd: i32) -> bool {
        azos_syscall::handlers::contained_send_exempt(fd as u64)
    }
    fn arm_ring3_estop() {
        use azos_syscall::handlers::{set_estop_handler, StopTaken};
        set_estop_handler(|| StopTaken::of(azos_actuation::gate::ring3_estop().is_landing()));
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
        arm_ring3_estop,
        link_send_exempt,
    };
    azos_actuation::gate::install(&ACTUATION_SEAMS);
    // Installed here: a core crate may not depend on `fs`.
    #[cfg(feature = "effect-gate")]
    azos_fs::set_delete_gate(azos_actuation::delete_gate);
    azos_fs::vfs::set_unmount_hook(azos_caps::file_cap::volume_gone);
    // An io_ring motor or PWM entry goes through the same halt rule.
    azos_ipc::io_ring::io_ring_register_ops(&azos_syscall::ioring_ops::KERNEL_IORING_OPS);
    if !canary!("ring-child-end-silent") {
        azos_sched::scheduler::set_child_ended_hook(azos_ipc::io_ring::io_ring_child_ended);
    }
    // Registering starts nothing. A poller exists only for a row that declares `sqpoll_idle_ms` and asked for one.
    if azos_limits::IORING_SQPOLL {
        azos_syscall::ioring_sqpoll::install();
    }
}

// Installed before the hooks are sealed, so no later installer can set them.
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

#[cfg(feature = "ktest")]
azos_ktest::ktest_late! {
    fn devhost_dead_buffer_handle_recorded() {
        use azos_abi::cap::{ty, CapHandle, CapPerms};
        let tid = azos_sched::current_task_tid();
        let dead = CapHandle::pack_checked(ty::SHM, 5, 7).ok_or("the handle's fields do not fit")?.to_word();
        let before = azos_decision::total();
        let who = azos_devhost::caller::Caller { tid, badge: 0, rights: CapPerms::ALL, ep: 0 };
        if who.copy_from_buffer(dead, 1, 0, &mut [0]) != Err(azos_devif::outcome::BAD_ARGUMENT) {
            return Err("a buffer handle that names nothing was not refused");
        }
        let told = [u64::from(ty::SHM.denial_code()), u64::from(azos_caps::cap::CapError::Stale.code())];
        let recorded = (before + 1..=azos_decision::total()).filter_map(azos_decision::get)
            .any(|r| r.rule == azos_decision::Rule::CapDenial as u8 && r.subject == tid && r.n[..2] == told);
        if azos_decision::ON && !recorded {
            return Err("a buffer handle that names nothing left no record");
        }
        Ok(())
    }
}

#[cfg(feature = "ktest")]
azos_ktest::ktest! {
    fn hwcap_hides_what_ring3_cannot_use() {
        #[cfg(target_arch = "x86_64")]
        if azos_mm::vdso::vdso_hwcap() & azos_abi::vdso::HWCAP_X86_CET_SHSTK != 0 && !azos_arch::cpu::cfi::user_shadow_stack() {
            return Err("the published hwcap carries a shadow stack no program gets");
        }
        #[cfg(target_arch = "riscv64")]
        {
            let published = azos_mm::vdso::vdso_hwcap() & azos_abi::vdso::HWCAP_RV_V != 0;
            let dt_v = DTB_HWCAP.load(core::sync::atomic::Ordering::Acquire) & azos_abi::vdso::HWCAP_RV_V != 0;
            if published && !azos_arch::fp::user_v_ready() {
                return Err("the published hwcap carries V without the first-use trap and its save");
            }
            if !published && dt_v && azos_arch::fp::user_v_ready() {
                return Err("V is usable by ring 3 but the hwcap word was built without it");
            }
        }
        Ok(())
    }
}
