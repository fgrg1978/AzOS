// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `0x2000_0000` is inside VPN[2]=0. `0x5000_0000` shares VPN[2]=1 with RAM at `0x4000_0000`.
//! A kernel entry for any byte of a 2 MiB window claims the whole window.
pub const VDSO_USER_BASE: usize = 0x2000_0000;

const VDSO_SIZE: usize = VDSO_CODE_OFFSET + VDSO_GRANULE_MAX;
const VDSO_GRANULE_MAX: usize = 0x1_0000;

pub const fn ranges_share_a_2mib_slot(
    a_base: usize, a_size: usize,
    b_base: usize, b_size: usize,
) -> bool {
    const SLOT_SHIFT: u32 = 21;
    let a_first = a_base >> SLOT_SHIFT;
    let a_last = (a_base + a_size - 1) >> SLOT_SHIFT;
    let b_first = b_base >> SLOT_SHIFT;
    let b_last = (b_base + b_size - 1) >> SLOT_SHIFT;
    a_first <= b_last && b_first <= a_last
}

pub const fn vdso_shares_a_2mib_slot_with(device_base: usize, device_size: usize) -> bool {
    ranges_share_a_2mib_slot(VDSO_USER_BASE, VDSO_SIZE, device_base, device_size)
}

/// Entirely below `ram_base`. RAM grows up from there by a size this crate cannot see.
pub const fn vdso_is_below_ram(ram_base: usize) -> bool {
    VDSO_USER_BASE + VDSO_SIZE <= ram_base
}

// The only place a native syscall instruction may sit (`SYSCALL_VDSO_ONLY`). A trap whose PC is not that number's own entry is refused. No stack is touched (`ra` / `x30` / `r12`).

pub const VDSO_CODE_OFFSET: usize = 0x1_0000;

pub const VDSO_CODE_VA: usize = VDSO_USER_BASE + VDSO_CODE_OFFSET;
pub const VDSO_SYSCALL_STRIDE: usize = 8;
pub const VDSO_SYSCALL_ENTRIES: usize = 64;
/// Past every native entry. Linux `rt_sigreturn` on riscv64.
pub const VDSO_SIGTRAMP_OFFSET: usize = 0x800;
pub const VDSO_FLAGS_OFFSET: usize = 12;
pub const VDSO_FLAG_SYSCALL_VDSO_ONLY: u32 = 1 << 1;


#[inline(always)]
pub const fn syscall_entry(nr: u64) -> usize {
    VDSO_CODE_VA + (nr as usize) * VDSO_SYSCALL_STRIDE
}

/// `trap_pc` is 0 on riscv64 (`sepc` is the `ecall`), 4 on aarch64, 2 on x86_64.
#[inline(always)]
pub const fn is_syscall_entry_trap(pc: u64, nr: u64, trap_pc: u64) -> bool {
    if cfg!(feature = "vdso-entry-range-canary") {
        return pc.wrapping_sub(VDSO_CODE_VA as u64) < (VDSO_SYSCALL_ENTRIES * VDSO_SYSCALL_STRIDE) as u64;
    }
    nr < VDSO_SYSCALL_ENTRIES as u64
        && pc.wrapping_sub(VDSO_CODE_VA as u64 + trap_pc) == nr << VDSO_SYSCALL_STRIDE.trailing_zeros()
}

const _: () = {
    assert!(VDSO_SYSCALL_STRIDE.is_power_of_two());
    assert!(VDSO_SYSCALL_ENTRIES * VDSO_SYSCALL_STRIDE <= VDSO_SIGTRAMP_OFFSET);
    assert!(VDSO_SIGTRAMP_OFFSET + 8 <= 0x1000);
    assert!(VDSO_CODE_OFFSET >= VDSO_GRANULE_MAX && VDSO_CODE_OFFSET % VDSO_GRANULE_MAX == 0);
    assert!(crate::syscall_nr::SYS_NR_RESERVED_UPPER <= VDSO_SYSCALL_ENTRIES as u64);
    assert!(VDSO_CODE_VA >> 21 == VDSO_USER_BASE >> 21, "the code page leaves the data page's 2 MiB slot");
    assert!(VDSO_CODE_VA + VDSO_GRANULE_MAX <= crate::foreign::RUNTIME_BASE);
};

pub const VDSO_TASK_MAGIC: u32 = 0x5654_534B;
pub const VTP_MAGIC: usize = 0;
pub const VTP_SEQ: usize = 8;
pub const VTP_OWNER_TID: usize = 12;
pub const VTP_CPU_TIME: usize = 16;
pub const VTP_SW_VOLUNTARY: usize = 24;
pub const VTP_SW_PREEMPTED: usize = 32;
pub const VTP_LAST_READY_SITE: usize = 40;
pub const VTP_SENSOR_MASK: usize = 44;
pub const VTP_PUBLISHES: usize = 48;
pub const VTP_LAST_SAMPLE: usize = 56;
pub const VTP_SENSORS: usize = 64;
/// `seq u32, len u32, stamp u64, data [u8; 32], acq_ns u64`, padded to 64.
pub const VTP_SENSOR_STRIDE: usize = 64;
pub const VTP_SENSOR_DATA: usize = 16;
pub const VTP_SENSOR_DATA_MAX: usize = 32;
pub const VTP_SENSOR_SLOTS: usize = 10;
/// Domain's own count from 1, never a record id. Written outside the seqlock.
pub const VTP_LAST_DECISION: usize = VTP_SENSORS + VTP_SENSOR_SLOTS * VTP_SENSOR_STRIDE;
pub const VTP_VERSION: usize = 4;
/// A reader takes any minor of its major and reads the offsets it knows.
pub const VDSO_TASK: crate::version::Version = crate::version::Version::new(1, 0);
pub const VDSO_TASK_VERSION: u32 = VDSO_TASK.to_word();
/// Acquisition time on the vDSO clock. `stamp` (offset 8) stays the publication timebase. 0 means unknown.
pub const VTP_SENSOR_ACQ_NS: usize = 48;

// A bit is set only when policy, the CPU, and any kernel enable all agree. 0 until that enable is wired.
pub const VDSO_HWCAP_OFFSET: usize = 40;

// ticks = ticks_base + ((counter - counter_base) * mult) >> 32. All three are 0 when the counter is the clock.
pub const VDSO_COUNTER_BASE_OFFSET: usize = 48;
pub const VDSO_TICKS_BASE_OFFSET: usize = 56;
pub const VDSO_COUNTER_MULT_OFFSET: usize = 64;

pub const VDSO_HWCAP2_OFFSET: usize = 72;
pub const VDSO_LAYOUT_VERSION_OFFSET: usize = 80;
pub const VDSO_LAYOUT: crate::version::Version = crate::version::Version::new(1, 0);
pub const VDSO_LAYOUT_VERSION: u32 = VDSO_LAYOUT.to_word();
pub const VDSO_ABI_VERSION_OFFSET: usize = 84;
/// Real, TAI and boot offsets under their own seqlock, not the page's `seq`.
pub const VDSO_CLOCK_WORDS_OFFSET: usize = 88;

pub const HWCAP_A64_CRC32: u64 = 1 << 0;
pub const HWCAP_A64_AES: u64 = 1 << 1;
pub const HWCAP_A64_PMULL: u64 = 1 << 2;
pub const HWCAP_A64_SHA2: u64 = 1 << 3;
pub const HWCAP_A64_ATOMICS: u64 = 1 << 4;

/// ISAR1.APA or API >= 1, and SCTLR_EL1.EnIA. Without EnIA `pacia`/`autia` are no-ops.
pub const HWCAP_A64_PAUTH: u64 = 1 << 5;
/// PFR1.BT >= 1 and the GP bit in ring 3's leaf descriptors. Without GP a `bti` pad is a no-op.
pub const HWCAP_A64_BTI: u64 = 1 << 6;
/// PFR1.MTE >= 1, SCTLR_EL1.ATA0, and a Normal-Tagged MAIR_EL1 attribute.
pub const HWCAP_A64_MTE: u64 = 1 << 7;
/// PFR1.MTE >= 2, so a synchronous tag-check fault exists. Only with [`HWCAP_A64_MTE`].
pub const HWCAP_A64_MTE_SYNC: u64 = 1 << 8;
/// PFR0.SVE >= 1 and CPACR_EL1.ZEN untrapped for EL0. The kernel does not save SVE state.
pub const HWCAP_A64_SVE: u64 = 1 << 9;
/// `PMCCNTR_EL0` live and opened (`PMUSERENR_EL0`, Kconfig `PMU_USER`).
pub const HWCAP_A64_PMU_CYCLES: u64 = 1 << 10;
/// `PMEVCNTR0_EL0` counting INST_RETIRED. 32 bits wide unless the PMU is v3p5.
pub const HWCAP_A64_PMU_INSTR: u64 = 1 << 11;

pub const HWCAP_RV_ZBB: u64 = 1 << 0;
pub const HWCAP_RV_ZBC: u64 = 1 << 1;
/// Published only when the kernel saves and restores the vector state for ring 3.
pub const HWCAP_RV_V: u64 = 1 << 2;
pub const HWCAP_RV_ZKNH: u64 = 1 << 3;
/// `rdcycle` from U-mode: probe live and `scounteren.CY` set (Kconfig `PMU_USER`).
pub const HWCAP_RV_PMU_CYCLES: u64 = 1 << 4;
/// `rdinstret` from U-mode (`scounteren.IR`).
pub const HWCAP_RV_PMU_INSTR: u64 = 1 << 5;

pub const HWCAP_X86_SSE4_2: u64 = 1 << 0;
pub const HWCAP_X86_POPCNT: u64 = 1 << 1;
/// Only with YMM enabled in XCR0. An XSAVE area too small for it clears the bit.
pub const HWCAP_X86_AVX2: u64 = 1 << 2;
pub const HWCAP_X86_BMI1: u64 = 1 << 3;
pub const HWCAP_X86_BMI2: u64 = 1 << 4;
pub const HWCAP_X86_FMA: u64 = 1 << 5;
pub const HWCAP_X86_MOVBE: u64 = 1 << 6;
pub const HWCAP_X86_AES: u64 = 1 << 7;
pub const HWCAP_X86_PCLMULQDQ: u64 = 1 << 8;
pub const HWCAP_X86_SHA_NI: u64 = 1 << 9;
pub const HWCAP_X86_RDRAND: u64 = 1 << 10;
pub const HWCAP_X86_RDSEED: u64 = 1 << 11;
pub const HWCAP_X86_ADX: u64 = 1 << 12;
/// `rdfsbase`/`wrgsbase` need CR4.FSGSBASE, or they #UD.
pub const HWCAP_X86_FSGSBASE: u64 = 1 << 13;
/// `rdpkru`/`wrpkru` need CR4.PKE, or they #UD.
pub const HWCAP_X86_PKU: u64 = 1 << 14;
/// Indirect-branch tracking needs CR4.CET.
pub const HWCAP_X86_CET_IBT: u64 = 1 << 15;
/// Shadow stack needs CR4.CET.
pub const HWCAP_X86_CET_SHSTK: u64 = 1 << 16;
/// CPUID.0x80000007:EDX\[8\]. `rdtsc` keeps its rate across C/P-states.
pub const HWCAP_X86_INVARIANT_TSC: u64 = 1 << 17;
/// `rdpmc` from ring 3 (`CR4.PCE`, Kconfig `PMU_USER`). Index is [`HWCAP_X86_PMU_FIXED`]'s.
pub const HWCAP_X86_PMU_CYCLES: u64 = 1 << 18;
pub const HWCAP_X86_PMU_INSTR: u64 = 1 << 19;
/// Set: Intel fixed counters, `rdpmc` takes `(1 << 30) | 1` (cycles) and `1 << 30` (instructions). Clear: AMD core counters 0 and 1. 48 bits wide.
pub const HWCAP_X86_PMU_FIXED: u64 = 1 << 20;

const fn all_unique_single_bits(bits: &[u64]) -> bool {
    let mut all = 0u64;
    let mut i = 0;
    while i < bits.len() {
        if bits[i].count_ones() != 1 || all & bits[i] != 0 {
            return false;
        }
        all |= bits[i];
        i += 1;
    }
    true
}

const fn union(bits: &[u64]) -> u64 {
    let mut all = 0u64;
    let mut i = 0;
    while i < bits.len() {
        all |= bits[i];
        i += 1;
    }
    all
}

const A64_BITS: [u64; 12] = [
    HWCAP_A64_CRC32, HWCAP_A64_AES, HWCAP_A64_PMULL, HWCAP_A64_SHA2, HWCAP_A64_ATOMICS,
    HWCAP_A64_PAUTH, HWCAP_A64_BTI, HWCAP_A64_MTE, HWCAP_A64_MTE_SYNC, HWCAP_A64_SVE,
    HWCAP_A64_PMU_CYCLES, HWCAP_A64_PMU_INSTR,
];
const RV_BITS: [u64; 6] = [
    HWCAP_RV_ZBB, HWCAP_RV_ZBC, HWCAP_RV_V, HWCAP_RV_ZKNH, HWCAP_RV_PMU_CYCLES, HWCAP_RV_PMU_INSTR,
];
const X86_BITS: [u64; 21] = [
    HWCAP_X86_SSE4_2, HWCAP_X86_POPCNT, HWCAP_X86_AVX2, HWCAP_X86_BMI1, HWCAP_X86_BMI2,
    HWCAP_X86_FMA, HWCAP_X86_MOVBE, HWCAP_X86_AES, HWCAP_X86_PCLMULQDQ, HWCAP_X86_SHA_NI,
    HWCAP_X86_RDRAND, HWCAP_X86_RDSEED, HWCAP_X86_ADX, HWCAP_X86_FSGSBASE, HWCAP_X86_PKU,
    HWCAP_X86_CET_IBT, HWCAP_X86_CET_SHSTK, HWCAP_X86_INVARIANT_TSC,
    HWCAP_X86_PMU_CYCLES, HWCAP_X86_PMU_INSTR, HWCAP_X86_PMU_FIXED,
];

pub const HWCAP_A64_ALL: u64 = union(&A64_BITS);
pub const HWCAP_RV_ALL: u64 = union(&RV_BITS);
pub const HWCAP_X86_ALL: u64 = union(&X86_BITS);

const _: () = assert!(all_unique_single_bits(&A64_BITS));
const _: () = assert!(all_unique_single_bits(&RV_BITS));
const _: () = assert!(all_unique_single_bits(&X86_BITS));
const _: () = assert!(
    HWCAP_A64_ALL.count_ones() as usize == A64_BITS.len()
        && HWCAP_RV_ALL.count_ones() as usize == RV_BITS.len()
        && HWCAP_X86_ALL.count_ones() as usize == X86_BITS.len()
);
