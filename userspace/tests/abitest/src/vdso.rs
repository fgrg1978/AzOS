// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The vDSO page, hwcap word, clock reads and sleeps.

use crate::*;

/// The volume of a boot with `TAI.TST` signs a leap table that ends at 37 s, and the machine has a real-time clock.
pub(crate) fn check_boot_tai() {
    use azos_abi::time::ClockId;
    const LEAP_NS: u64 = 37_000_000_000;
    let read = |id| sys::clock_now(id).unwrap_or(0);
    let (before, tai, after) = (read(ClockId::REAL), read(ClockId::TAI), read(ClockId::REAL));
    expect_true(b"the wall clock is set", before > 1_483_228_800_000_000_000);
    expect_true(b"TAI is UTC and 37 seconds", tai >= before + LEAP_NS && tai <= after + LEAP_NS);
}

pub(crate) fn check_vdso() {
    // Monotonicity does not catch a read of the seqlock at offset 8 instead of `uptime_ticks` at offset 16. `seq` advances by 2 per publish.
    // `uptime_ticks` (offset 16) is TICK_COUNT, one per timer interrupt. `uptime_ms` (offset 24) is one unit per millisecond. The two rates are not ordered.

    let ms0 = sys::vdso_uptime_ms();
    let t0 = sys::vdso_uptime_ticks();
    // Nonzero implies the magic matched — `vdso_read_u64` returns 0 outright
    // on a bad or unmapped page.
    expect_true(b"vdso page mapped + magic ok (ms nonzero)", ms0 != 0);
    expect_true(b"vdso uptime_ticks nonzero", t0 != 0);
    expect_true(b"vdso kernel_version nonzero", sys::vdso_kernel_version() != 0);

    // Burn a known wall-clock interval, then check `uptime_ms` moved by
    // about that many units. This is the assertion the offset bug fails:
    // the seqlock counter advances a couple of units per timer interrupt,
    // nowhere near one per millisecond. The window is deliberately wide
    // (>= 20, <= 5000 for a 50 ms sleep) — it is checking the field's
    // *units*, not the host's timekeeping accuracy.
    const SLEEP_MS: u64 = 50;
    sys::sleep(SLEEP_MS);
    let ms1 = sys::vdso_uptime_ms();
    let t1 = sys::vdso_uptime_ticks();

    expect_true(b"vdso ms monotonic", ms1 >= ms0);
    expect_true(b"vdso ticks monotonic", t1 >= t0);

    // `saturating_sub`, not `-`: the assertions above REPORT non-monotonicity,
    // they do not prevent it. Under `overflow-checks = true` a plain
    // subtraction on a failing kernel would underflow, and `panic = "abort"`
    // turns that into a board reset — a diagnostic tool must not brick the
    // board it is diagnosing.
    let d_ms = ms1.saturating_sub(ms0);
    let d_ticks = t1.saturating_sub(t0);
    expect_true(
        b"vdso uptime_ms really counts MILLISECONDS",
        d_ms >= SLEEP_MS / 2 && d_ms <= SLEEP_MS * 100,
    );
    out(b"[ABITEST]        vdso d_ms over 50ms sleep = ");
    print_i(d_ms as isize);
    out(b", d_ticks = ");
    print_i(d_ticks as isize);
    out(b"\n");

    // The tick field must be a live counter, not a frozen value: the timer
    // interrupt fires many times during a 50 ms sleep.
    expect_true(b"vdso uptime_ticks advanced during sleep", t1 > t0);

    // `DOMAIN_UPTIME` counts nanoseconds of the clock whose milliseconds the
    // page carries: raw ticks, or the interrupt count, fall outside the window.
    let ms = sys::uptime_ecall() / 1_000_000;
    expect_true(b"uptime_ecall() counts nanoseconds", ms >= ms1 && ms < ms1 + 10_000);
}

/// The vDSO hwcap word (`sys::vdso_hwcap`, the AT_HWCAP analogue): printed
/// as `[ABITEST] hwcap=0x...` for the gate to compare with the kernel's
/// `[VDSO] hwcap=` line, and checked from ring 3:
///   * every set bit is one this ISA defines (`hwcap::HWCAP_*_ALL`: each
///     ISA numbers its own bits from 0);
///   * the page is layout version 1 and its `hwcap2` word reads 0 (reserved:
///     no ISA defines a bit there yet);
///   * x86_64: every set bit is one CPUID also reports (CPUID is legal in
///     ring 3), with the OS enable CPUID reflects where there is one
///     (OSXSAVE + XCR0 YMM for AVX2/FMA, OSPKE for PKU);
///   * x86_64: the instruction behind every set bit runs here. One that
///     #UDs kills abitest before its summary, which fails the row.
/// The expected set under a given QEMU `-cpu` is the gate's to state, not
/// this program's: real hardware may lack any of them.
pub(crate) fn check_hwcap() {
    let h = sys::vdso_hwcap();
    out(b"[ABITEST] hwcap=0x");
    let mut buf = [0u8; 16];
    for (i, b) in buf.iter_mut().enumerate() {
        let nib = ((h >> (60 - 4 * i)) & 0xF) as u8;
        *b = if nib < 10 { b'0' + nib } else { b'a' + nib - 10 };
    }
    let first = buf.iter().position(|&b| b != b'0').unwrap_or(15);
    out(&buf[first..]);
    out(b"\n");
    #[cfg(target_arch = "riscv64")]
    let all = sys::hwcap::HWCAP_RV_ALL;
    #[cfg(target_arch = "aarch64")]
    let all = sys::hwcap::HWCAP_A64_ALL;
    #[cfg(target_arch = "x86_64")]
    let all = sys::hwcap::HWCAP_X86_ALL;
    #[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
    let all = 0u64;
    expect_true(b"hwcap: every set bit is one this ISA defines", h & !all == 0);
    #[cfg(not(target_arch = "x86_64"))]
    pmu_user_reads(h);
    // 1.4 as its word (`azos_abi::vdso::VDSO_LAYOUT`); a literal so that a layout change must be
    // made here on purpose.
    expect_true(b"vdso layout version is 1.4", sys::vdso_layout_version() == 0x0004_0001);
    check_cpu_words();
    check_domain_label();
    check_va_top();
    expect_true(b"vdso publishes the ABI version this program was built against", sys::abi_matches());
    expect_true(b"vdso page word is the page the kernel maps by", page_is_the_kernels());
    expect_true(b"vdso hwcap2 (reserved) reads 0", sys::vdso_hwcap2() == 0);
    // arch-only: x86_64 cross-checks hwcap against CPUID (legal in ring 3); aarch64's ID registers and riscv64's ISA string are not readable from ring 3.
    #[cfg(target_arch = "x86_64")]
    {
        expect_true(b"hwcap: every set bit is one CPUID reports, OS enable included", x86_hwcap_cpuid_mismatch(h) == 0);
        let ran = x86_hwcap_run(h);
        expect_true(b"hwcap: the instruction behind every set bit ran in ring 3", ran == (h & sys::hwcap::HWCAP_X86_ALL).count_ones());
    }
}

/// The CPUs online are some of the machine's, and the published words hold them all.
fn check_cpu_words() {
    let mut mask = [0u64; azos_abi::vdso::VDSO_ONLINE_MASK_MAX / 8];
    let words = sys::online_cpus(&mut mask);
    let online: usize = mask.iter().map(|w| w.count_ones() as usize).sum();
    out(b"[ABITEST] cpus=");
    print_i(sys::cpu_count() as isize);
    out(b" online=");
    print_i(online as isize);
    out(b"\n");
    expect_true(b"vdso online mask covers every CPU", words >= 1 && words * 64 >= sys::cpu_count());
    expect_true(b"vdso online mask: this CPU at least, never more than the machine has", (1..=sys::cpu_count()).contains(&online));
}

/// The label is a number, not a name: the calls that take a handle refuse it.
fn check_domain_label() {
    let page = sys::vdso_task_map().ok();
    let label = page.and_then(|p| p.domain_label()).unwrap_or(0);
    expect_true(b"vdso: this Domain has a label", label != 0);
    let (wait, _) = sys::invoke_values::<{ sys::invoke_abi::DOMAIN_WAIT }>(label as azos_abi::cap::HandleWord, [0; 4]);
    let (info, _) = sys::invoke_values::<{ sys::invoke_abi::DOMAIN_INFO }>(label as azos_abi::cap::HandleWord, [0; 4]);
    expect_true(b"vdso: no op takes the label for a Domain", wait < 0 && info < 0);
}

/// The published ceiling holds for the stack and a fresh map, and an image with no wide-address note is under 2^47.
fn check_va_top() {
    let top = sys::vdso_task_map().ok().and_then(|p| p.user_va_top()).unwrap_or(0);
    let on_stack = 0u8;
    let map = sys::mem::map_anon(1, sys::Prot::READ_WRITE).map_or(u64::MAX, |p| p.as_ptr() as usize as u64);
    expect_true(b"vdso: every address is below the published ceiling", (&raw const on_stack as u64) < top && map < top);
    expect_true(b"vdso: the ceiling keeps to 47 bits", top <= 1 << azos_abi::USER_VA_BITS);
}

/// Anonymous maps are placed next to each other, so two of one byte lie one kernel page apart.
fn page_is_the_kernels() -> bool {
    let map = || sys::mem::map_anon(1, sys::Prot::READ_WRITE).map_or(0, |p| p.as_ptr() as usize);
    let (a, b) = (map(), map());
    a != 0 && b != 0 && a.abs_diff(b) == sys::page_size()
}

/// The counters the hwcap PMU bits publish are readable from ring 3: a read
/// the kernel did not open would trap and kill abitest before its summary, so
/// this row going red is the missing-`scounteren` / missing-`PMUSERENR_EL0`
/// canary. x86_64 does the same inside `x86_hwcap_run`.
// arch-only: the counter registers are named per ISA; x86_64's `rdpmc` is in `x86_hwcap_run`.
#[cfg(not(target_arch = "x86_64"))]
fn pmu_user_reads(h: u64) {
    #[cfg(target_arch = "riscv64")]
    let (cycles_bit, instr_bit) = (sys::hwcap::HWCAP_RV_PMU_CYCLES, sys::hwcap::HWCAP_RV_PMU_INSTR);
    #[cfg(target_arch = "aarch64")]
    let (cycles_bit, instr_bit) = (sys::hwcap::HWCAP_A64_PMU_CYCLES, sys::hwcap::HWCAP_A64_PMU_INSTR);
    #[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64")))]
    let (cycles_bit, instr_bit) = (0u64, 0u64);
    let mut ran = 0u32;
    // SAFETY (both blocks): a read of the counter the hwcap bit publishes as
    // open to ring 3; no memory is touched.
    if h & cycles_bit != 0 {
        #[cfg(target_arch = "riscv64")]
        unsafe { core::arch::asm!("rdcycle {0}", out(reg) _, options(nomem, nostack)) };
        #[cfg(target_arch = "aarch64")]
        unsafe { core::arch::asm!("mrs {0}, PMCCNTR_EL0", out(reg) _, options(nomem, nostack)) };
        #[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64")))]
        {}
        ran += 1;
    }
    if h & instr_bit != 0 {
        #[cfg(target_arch = "riscv64")]
        unsafe { core::arch::asm!("rdinstret {0}", out(reg) _, options(nomem, nostack)) };
        #[cfg(target_arch = "aarch64")]
        unsafe { core::arch::asm!("mrs {0}, PMEVCNTR0_EL0", out(reg) _, options(nomem, nostack)) };
        #[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64")))]
        {}
        ran += 1;
    }
    expect_true(b"hwcap: the counter behind every PMU bit read in ring 3", ran == (h & (cycles_bit | instr_bit)).count_ones());
}

/// The set bits of `h` CPUID does not back (0 = none).
// arch-only: x86_64 cross-checks hwcap against CPUID (legal in ring 3); aarch64's ID registers and riscv64's ISA string are not readable from ring 3.
#[cfg(target_arch = "x86_64")]
fn x86_hwcap_cpuid_mismatch(h: u64) -> u64 {
    use core::arch::x86_64::{__cpuid_count, _xgetbv};
    let max = __cpuid_count(0, 0).eax;
    let max_ext = __cpuid_count(0x8000_0000, 0).eax;
    let l1 = __cpuid_count(1, 0);
    let l7 = if max >= 7 { __cpuid_count(7, 0) } else { __cpuid_count(0, 0) };
    let (b7, c7, d7) = if max >= 7 { (l7.ebx, l7.ecx, l7.edx) } else { (0, 0, 0) };
    let e7 = if max_ext >= 0x8000_0007 { __cpuid_count(0x8000_0007, 0).edx } else { 0 };
    let has = |w: u32, b: u32| w & (1 << b) != 0;
    // OSXSAVE (CPUID.1:ECX[27]) mirrors CR4.OSXSAVE: XGETBV is legal then.
    // SAFETY: XGETBV with ECX=0 in ring 3, gated on OSXSAVE.
    let ymm = has(l1.ecx, 27) && unsafe { _xgetbv(0) } & 0b110 == 0b110;
    let table: [(u64, bool); 18] = [
        (sys::hwcap::HWCAP_X86_SSE4_2, has(l1.ecx, 20)),
        (sys::hwcap::HWCAP_X86_POPCNT, has(l1.ecx, 23)),
        (sys::hwcap::HWCAP_X86_AVX2, has(b7, 5) && ymm),
        (sys::hwcap::HWCAP_X86_BMI1, has(b7, 3)),
        (sys::hwcap::HWCAP_X86_BMI2, has(b7, 8)),
        (sys::hwcap::HWCAP_X86_FMA, has(l1.ecx, 12) && ymm),
        (sys::hwcap::HWCAP_X86_MOVBE, has(l1.ecx, 22)),
        (sys::hwcap::HWCAP_X86_AES, has(l1.ecx, 25)),
        (sys::hwcap::HWCAP_X86_PCLMULQDQ, has(l1.ecx, 1)),
        (sys::hwcap::HWCAP_X86_SHA_NI, has(b7, 29)),
        (sys::hwcap::HWCAP_X86_RDRAND, has(l1.ecx, 30)),
        (sys::hwcap::HWCAP_X86_RDSEED, has(b7, 18)),
        (sys::hwcap::HWCAP_X86_ADX, has(b7, 19)),
        (sys::hwcap::HWCAP_X86_FSGSBASE, has(b7, 0)),
        // OSPKE (CPUID.7:ECX[4]) mirrors CR4.PKE.
        (sys::hwcap::HWCAP_X86_PKU, has(c7, 3) && has(c7, 4)),
        (sys::hwcap::HWCAP_X86_CET_IBT, has(d7, 20)),
        (sys::hwcap::HWCAP_X86_CET_SHSTK, has(c7, 7)),
        (sys::hwcap::HWCAP_X86_INVARIANT_TSC, has(e7, 8)),
    ];
    let mut backed = 0u64;
    for (bit, on) in table {
        if on {
            backed |= bit;
        }
    }
    // The PMU bits are the kernel's to publish (a live counter, Kconfig PMU_USER,
    // `CR4.PCE`), not a CPUID feature: `x86_hwcap_run` proves them by reading.
    let kernel_owned = sys::hwcap::HWCAP_X86_PMU_CYCLES | sys::hwcap::HWCAP_X86_PMU_INSTR | sys::hwcap::HWCAP_X86_PMU_FIXED;
    h & sys::hwcap::HWCAP_X86_ALL & !backed & !kernel_owned
}

/// Run the instruction behind each set bit; returns how many ran.
// arch-only: x86_64 cross-checks hwcap against CPUID (legal in ring 3); aarch64's ID registers and riscv64's ISA string are not readable from ring 3.
#[cfg(target_arch = "x86_64")]
fn x86_hwcap_run(h: u64) -> u32 {
    use core::arch::asm;
    let mut ran = 0u32;
    let mut on = |bit: u64| {
        let set = h & bit != 0;
        if set {
            ran += 1;
        }
        set
    };
    let (mut a, b): (u64, u64) = (0x1234_5678, 0x0f0f_0f0f);
    let word: u32 = 0x1122_3344;
    // SAFETY (every block): one unprivileged instruction the hwcap bit says
    // this CPU has and the kernel enabled for ring 3; the clobbers name
    // every register it writes.
    unsafe {
        if on(sys::hwcap::HWCAP_X86_SSE4_2) {
            asm!("crc32 {0:e}, {1:e}", inout(reg) a, in(reg) b, options(nomem, nostack));
        }
        if on(sys::hwcap::HWCAP_X86_POPCNT) {
            asm!("popcnt {0}, {1}", out(reg) a, in(reg) b, options(nomem, nostack));
        }
        if on(sys::hwcap::HWCAP_X86_AVX2) {
            asm!("vpaddd ymm0, ymm0, ymm0", "vzeroupper", out("xmm0") _, options(nomem, nostack, preserves_flags));
        }
        if on(sys::hwcap::HWCAP_X86_BMI1) {
            asm!("andn {0}, {1}, {1}", out(reg) a, in(reg) b, options(nomem, nostack));
        }
        if on(sys::hwcap::HWCAP_X86_BMI2) {
            asm!("pdep {0}, {1}, {1}", out(reg) a, in(reg) b, options(nomem, nostack, preserves_flags));
        }
        if on(sys::hwcap::HWCAP_X86_FMA) {
            asm!("vfmadd231ps xmm0, xmm0, xmm0", out("xmm0") _, options(nomem, nostack, preserves_flags));
        }
        if on(sys::hwcap::HWCAP_X86_MOVBE) {
            let p = &word as *const u32;
            asm!("movbe {0:e}, dword ptr [{1}]", out(reg) a, in(reg) p, options(readonly, nostack, preserves_flags));
        }
        if on(sys::hwcap::HWCAP_X86_AES) {
            asm!("aesenc xmm0, xmm0", out("xmm0") _, options(nomem, nostack, preserves_flags));
        }
        if on(sys::hwcap::HWCAP_X86_PCLMULQDQ) {
            asm!("pclmulqdq xmm0, xmm0, 0", out("xmm0") _, options(nomem, nostack, preserves_flags));
        }
        if on(sys::hwcap::HWCAP_X86_SHA_NI) {
            asm!("sha256msg1 xmm0, xmm1", out("xmm0") _, out("xmm1") _, options(nomem, nostack, preserves_flags));
        }
        if on(sys::hwcap::HWCAP_X86_RDRAND) {
            asm!("rdrand {0}", out(reg) a, options(nomem, nostack));
        }
        if on(sys::hwcap::HWCAP_X86_RDSEED) {
            asm!("rdseed {0}", out(reg) a, options(nomem, nostack));
        }
        if on(sys::hwcap::HWCAP_X86_ADX) {
            asm!("adcx {0}, {1}", inout(reg) a, in(reg) b, options(nomem, nostack));
        }
        if on(sys::hwcap::HWCAP_X86_FSGSBASE) {
            asm!("rdfsbase {0}", out(reg) a, options(nomem, nostack, preserves_flags));
        }
        if on(sys::hwcap::HWCAP_X86_PKU) {
            asm!("rdpkru", in("ecx") 0u32, out("eax") _, out("edx") _, options(nomem, nostack, preserves_flags));
        }
        if on(sys::hwcap::HWCAP_X86_CET_IBT) {
            asm!("endbr64", options(nomem, nostack, preserves_flags));
        }
        if on(sys::hwcap::HWCAP_X86_CET_SHSTK) {
            asm!("rdsspq {0}", inout(reg) a, options(nomem, nostack, preserves_flags));
        }
        if on(sys::hwcap::HWCAP_X86_INVARIANT_TSC) {
            asm!("rdtsc", out("eax") _, out("edx") _, options(nomem, nostack, preserves_flags));
        }
        // The PMU counters (Kconfig PMU_USER, `CR4.PCE`): `rdpmc` at the index
        // PMU_FIXED names; without PCE it is a #GP that kills abitest.
        let fixed: u32 = if h & sys::hwcap::HWCAP_X86_PMU_FIXED != 0 { 1 << 30 } else { 0 };
        if on(sys::hwcap::HWCAP_X86_PMU_CYCLES) {
            let idx = if fixed != 0 { fixed | 1 } else { 0 };
            asm!("rdpmc", in("ecx") idx, out("eax") _, out("edx") _, options(nomem, nostack, preserves_flags));
        }
        if on(sys::hwcap::HWCAP_X86_PMU_INSTR) {
            let idx = if fixed != 0 { fixed } else { 1 };
            asm!("rdpmc", in("ecx") idx, out("eax") _, out("edx") _, options(nomem, nostack, preserves_flags));
        }
        // An index scheme, not an instruction: it ran if it was published.
        on(sys::hwcap::HWCAP_X86_PMU_FIXED);
    }
    core::hint::black_box(a);
    ran
}

/// `uptime()` reads the counter without a trap where `rdtime` is native.
///
/// Three claims, each caught by a different mistake:
///
///   * **The kernel published the flag.** A kernel whose boot trap-probe of
///     the `time` CSR passed (it does on QEMU) sets vDSO `flags` bit 0; one
///     built to force the trap, one whose probe trapped, or one that never
///     calls `vdso_set_flags` leaves it clear, and this line fails.
///   * **One counter.** An `rdtime` read taken between two `DOMAIN_UPTIME` reads
///     lies between them. `uptime()` wired to the page's `uptime_ticks` — an
///     interrupt count, orders of magnitude smaller — fails the lower bound.
///   * **No trap.** The bracket passes just as well against an `uptime()`
///     that still issues the `ecall`, since both read the same clock. What
///     a trap changes from ring 3 is the cost, so the cheapest of eight
///     batches of each is compared: under QEMU TCG a trapped read costs tens
///     of times an `rdtime`, and the check asks only for half. The minimum
///     over batches drops a batch a preemption landed in.
pub(crate) fn check_uptime_without_a_trap() {
    let native = sys::vdso_rdtime_native();
    expect_true(b"vdso flags bit 0: rdtime native (the time probe passed)", native);

    let lo = sys::uptime_ecall();
    let mid = azos_abi::time::ticks_to_ns(sys::uptime() as u64, sys::vdso_timebase_hz());
    let hi = sys::uptime_ecall();
    report(
        b"uptime_ecall() <= uptime() <= uptime_ecall() (one counter)",
        lo > 0 && lo <= mid && mid <= hi,
        mid as isize,
    );

    if !native {
        return;
    }
    const BATCHES: usize = 8;
    const CALLS: u32 = 64;
    let mut best_page = u64::MAX;
    let mut best_trap = u64::MAX;
    for _ in 0..BATCHES {
        let t0 = sys::vdso_now_ns();
        for _ in 0..CALLS { core::hint::black_box(sys::uptime() as isize); }
        let t1 = sys::vdso_now_ns();
        for _ in 0..CALLS { core::hint::black_box(sys::uptime_ecall()); }
        let t2 = sys::vdso_now_ns();
        best_page = best_page.min(t1.saturating_sub(t0));
        best_trap = best_trap.min(t2.saturating_sub(t1));
    }
    out(b"[ABITEST]        64 x uptime() = ");
    print_i(best_page as isize);
    out(b" ns, 64 x uptime_ecall() = ");
    print_i(best_trap as isize);
    out(b" ns (cheapest of 8)\n");
    expect_true(
        b"uptime() costs under half of the uptime op: no trap",
        best_page.saturating_mul(2) < best_trap,
    );
}

/// This task's voluntary context switches so far: `DOMAIN_TASKINFO` slot 2, which
/// the scheduler counts where a task actually gives up the CPU to yield or
/// block, and nowhere else.
fn voluntary_switches() -> u64 {
    let mut ti = [0u8; sys::TASKINFO_BYTES];
    if sys::taskinfo(&mut ti) != Ok(sys::TASKINFO_BYTES) {
        return 0;
    }
    u64::from_le_bytes([ti[16], ti[17], ti[18], ti[19], ti[20], ti[21], ti[22], ti[23]])
}

fn sleep_rc(r: Result<sys::time::Sleep, sys::call_error::SleepError>) -> isize {
    match r {
        Ok(sys::time::Sleep::Slept) => 0,
        Ok(sys::time::Sleep::Overrun) => 1,
        Err(e) => -(e.code() as isize),
    }
}

/// `SYS_SLEEP_UNTIL` and `SYS_SLEEP_UNTIL` block the caller.
///
/// **Blocking against spinning, from ring 3.** `SYS_SLEEP_UNTIL` used to loop on
/// the counter inside the syscall. A spinning sleep and a blocking one return
/// at the same time; what differs is whether the task gave the CPU away.
/// Blocking goes through `block_current`, which switches with
/// `SwitchReason::Voluntary` and so adds to `DOMAIN_TASKINFO`'s voluntary count;
/// a loop inside the syscall adds nothing there, since the timer can only
/// preempt it, which counts in the other slot. So each sleep below is
/// bracketed by that count, with no other call inside the bracket that could
/// yield.
///
/// **Deadlines.** The kernel converts a deadline to ticks rounding up, and
/// `vdso_now_ns` converts ticks back rounding down with the same frequency, so
/// every return reads at or after its deadline.
///
/// **How late is NOT judged here.** This check used to require the
/// last wake within two ticks (20 ms) of its deadline. On QEMU the guest clock
/// is the host's, so a vCPU the host descheduled reads as a late wake: the
/// aarch64 row read 24.6 ms with the timer heap and 20.3 ms without it, at
/// host loads 2-11, with nothing late in the kernel. What is checked instead
/// is the condition, once the clock has passed the deadline: the last sleep
/// WOKE on its own timer (`Slept`, read at or after its deadline; this task
/// has no other wake source). That the sleeps block is the voluntary-switch
/// check above it; requiring a switch of the LAST one alone would fail when
/// its deadline passes between the entry check and the block. Wake latency is measured where it can be — under `-icount`, in the
/// `lat:` rows (bound 100 us) and vsbench's `timer-periodic` lane.
// covers: SYS_SLEEP_UNTIL good
pub(crate) fn check_sleep_blocks() {
    let hz = sys::vdso_timebase_hz();
    expect_true(b"vdso publishes the timebase (the sleep checks read the clock)", hz != 0);
    if hz == 0 {
        return;
    }

    // SYS_SLEEP_UNTIL (15), relative milliseconds.
    const SLEEP_MS: u64 = 20;
    let v0 = voluntary_switches();
    let t0 = sys::vdso_now_ns();
    sys::sleep(SLEEP_MS);
    let t1 = sys::vdso_now_ns();
    let v1 = voluntary_switches();
    let elapsed = t1.saturating_sub(t0);
    report(b"sleep(20) returns no earlier than 20 ms (us)",
           elapsed >= SLEEP_MS * 1_000_000, (elapsed / 1_000) as isize);
    report(b"sleep(20) BLOCKS: >= 1 voluntary switch (a busy-wait makes 0)",
           v1 > v0, v1.saturating_sub(v0) as isize);

    // A deadline long past answers Overrun, without blocking.
    let v2 = voluntary_switches();
    let r = sys::time::sleep_until(1);
    let v3 = voluntary_switches();
    report(b"sleep_until_ns(past) -> Overrun (1)", r == Ok(sys::time::Sleep::Overrun), sleep_rc(r));
    report(b"sleep_until_ns(past) did not block: 0 voluntary switches",
           v3 == v2, v3.saturating_sub(v2) as isize);

    // 100 periods of 10 ms, `next += period`.
    const PERIODS: u32 = 100;
    const PERIOD_NS: u64 = 10_000_000;
    let mut slept = 0u64;
    let mut overrun = 0u64;
    let mut early = 0u64;
    let mut refused = 0isize;
    let mut max_late = 0u64;
    let mut last_wake_late = u64::MAX;
    // The last sleep: (result was Slept, read at or after its deadline).
    let mut last = (false, false);
    let v4 = voluntary_switches();
    let mut next = sys::vdso_now_ns().saturating_add(PERIOD_NS);
    for _ in 0..PERIODS {
        let r = sys::time::sleep_until(next);
        let now = sys::vdso_now_ns();
        last = (r == Ok(sys::time::Sleep::Slept), now >= next);
        let late = now.saturating_sub(next);
        if now < next {
            early += 1;
        }
        match r {
            Ok(sys::time::Sleep::Slept) => {
                slept += 1;
                last_wake_late = late;
            }
            Ok(sys::time::Sleep::Overrun) => overrun += 1,
            Err(e) => {
                refused = -(e.code() as isize);
                break;
            }
        }
        max_late = max_late.max(late);
        next = next.saturating_add(PERIOD_NS);
    }
    // The last sleep is judged on a deadline taken now, not on the fixed
    // grid: a grid wake late by more than one period (the host descheduled
    // the vCPU) leaves the next grid deadline already past, and that call
    // rightly answers Overrun. A fresh deadline can only be missed if the
    // sleep itself is broken.
    if refused == 0 {
        let fresh = sys::vdso_now_ns().saturating_add(PERIOD_NS);
        let r = sys::time::sleep_until(fresh);
        let now = sys::vdso_now_ns();
        last = (r == Ok(sys::time::Sleep::Slept), now >= fresh);
        last_wake_late = now.saturating_sub(fresh);
    }
    let v5 = voluntary_switches();
    let vol = v5.saturating_sub(v4);

    out(b"[ABITEST]        100 x 10 ms: slept ");
    print_i(slept as isize);
    out(b", overrun ");
    print_i(overrun as isize);
    out(b", voluntary switches ");
    print_i(vol as isize);
    out(b", max late ");
    print_i((max_late / 1_000) as isize);
    out(b" us\n");

    expect_eq(b"sleep_until_ns() answered, not refused", refused, 0);
    report(b"every sleep_until_ns() return reads vdso_now_ns() >= its deadline",
           early == 0, early as isize);
    // Half, not all: a wait can end without a switch when the deadline passes
    // between the call's entry check and its block. A busy-wait makes none.
    report(b"sleep_until_ns() BLOCKS: voluntary switches >= slept/2 (a busy-wait makes 0)",
           slept > 0 && vol >= (slept / 2).max(1), vol as isize);
    // The value printed is the last wake's lateness (us), for the record.
    report(b"the last sleep woke on its timer, at or after its deadline (late us)",
           last.0 && last.1,
           (last_wake_late.min(i64::MAX as u64) / 1_000) as isize);
}
