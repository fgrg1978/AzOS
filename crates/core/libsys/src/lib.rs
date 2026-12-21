// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `libsys`: the native syscall wrappers of AzOS for no_std programs. Every primitive loads the
//! trap registers (number in a7, x8 or rax; arguments in a0..a5, x0..x5 or rdi rsi rdx r10 r8 r9) and
//! branches to its number's vDSO entry (`azos_abi::vdso::syscall_entry`); with Kconfig SYSCALL_VDSO_ONLY
//! the kernel refuses a trap from anywhere else. Register contract: `crates/core/abi/src/syscall_nr.rs`.

#![no_std]

// Every primitive selects its trap per ISA: an ISA with no branch stops here.
#[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("libsys: no syscall instruction for this ISA (riscv32, riscv64, aarch64, x86_64)");
// The full API has a branch per 64-bit ISA: a new one stops here.
#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64", target_pointer_width = "32")))]
compile_error!("libsys: the full API has no branch for this 64-bit ISA");

// riscv32 (AzOS-micro) has only `rv32`'s API and the typed modules: the rest is written in 64-bit
// words, and truncating them silently is worse than not compiling. `word64!` gates all of it.
#[cfg(target_arch = "riscv32")]
mod rv32;
#[cfg(target_arch = "riscv32")]
pub use rv32::*;
#[cfg(target_arch = "riscv32")]
use rv32::{invoke_desc, syscall1, syscall2, syscall3, syscall4, syscall5, syscall6};

macro_rules! word64 {
    ($($item:item)*) => { $( #[cfg(not(target_arch = "riscv32"))] $item )* };
}

// The process entry the target spec names (`-e _azos_entry`). `std` and C programs take it from
// stdrt and relibc (`--cfg azos_std`); here it reaches `_start` with the kernel's first two argument registers intact; before `_start`, `rand::init` takes the tagged seed slot in the third.
#[cfg(all(target_arch = "riscv64", target_os = "azos", not(azos_std)))]
core::arch::global_asm!(
    ".globl _azos_entry",
    ".type _azos_entry, @function",
    "_azos_entry:",
    "    addi sp, sp, -16",
    "    sd a0, 0(sp)",
    "    sd a1, 8(sp)",
    "    mv a0, a2",
    "    call {keep}",
    "    ld a0, 0(sp)",
    "    ld a1, 8(sp)",
    "    addi sp, sp, 16",
    "    j _start",
    ".size _azos_entry, . - _azos_entry",
    keep = sym rand::init,
);
#[cfg(all(target_arch = "aarch64", target_os = "azos", not(azos_std)))]
core::arch::global_asm!(
    ".globl _azos_entry",
    ".type _azos_entry, %function",
    "_azos_entry:",
    "    stp x0, x1, [sp, #-16]!",
    "    mov x0, x2",
    "    bl {keep}",
    "    ldp x0, x1, [sp], #16",
    "    b _start",
    ".size _azos_entry, . - _azos_entry",
    keep = sym rand::init,
);
// x86_64: the kernel enters with rsp 16-aligned; a function expects rsp + 8 aligned.
#[cfg(all(target_arch = "x86_64", target_os = "azos", not(azos_std)))]
core::arch::global_asm!(
    ".globl _azos_entry",
    ".type _azos_entry, @function",
    "_azos_entry:",
    "    xor ebp, ebp",
    "    and rsp, -16",
    "    push rdi",
    "    push rsi",
    "    mov rdi, rdx",
    "    call {keep}",
    "    pop rsi",
    "    pop rdi",
    "    call _start",
    "    ud2",
    ".size _azos_entry, . - _azos_entry",
    keep = sym rand::init,
);

#[cfg(not(target_arch = "riscv32"))]
mod pure;
#[cfg(not(target_arch = "riscv32"))]
pub use pure::*;
#[cfg(not(target_arch = "riscv32"))]
pub mod utest;
#[cfg(not(target_arch = "riscv32"))]
pub mod pipe;
#[cfg(not(target_arch = "riscv32"))]
mod lock;
#[cfg(not(target_arch = "riscv32"))]
pub mod roles;
#[cfg(not(target_arch = "riscv32"))]
pub use lock::{Lock, LockGuard};

#[cfg(not(target_arch = "riscv32"))]
pub mod dev;

// The typed calls: free functions over `Cap<T>` answering the call family's error (`azos_abi::call_error`).
pub mod caps;
#[cfg(not(target_arch = "riscv32"))]
pub mod device;
pub mod domain;
#[cfg(not(target_arch = "riscv32"))]
pub mod fs;
#[cfg(not(target_arch = "riscv32"))]
pub mod posix;
#[cfg(not(target_arch = "riscv32"))]
pub mod ipc;
pub mod mem;
#[cfg(not(target_arch = "riscv32"))]
pub mod pi;
#[cfg(not(target_arch = "riscv32"))]
pub mod port;
#[cfg(not(target_arch = "riscv32"))]
pub mod ring;
pub mod sched;
#[cfg(not(target_arch = "riscv32"))]
pub mod thread;
pub mod time;
pub use azos_abi::call_error;
pub use azos_abi::cap::{targets, Cap, CapPerms, CapRef, CapTarget};
#[cfg(not(target_arch = "riscv32"))]
pub use azos_abi::fs::{NodeKind, OpenFlags, Stat};
#[cfg(not(target_arch = "riscv32"))]
pub use azos_abi::mem::{MapFlags, Prot};

word64! {
pub mod rand;
use core::arch::asm;

/// `#[main]` and `#[test]`; import this crate as `azos` to write `#[azos::main]`.
pub use azos_libsys_macros::{main, test};
// The shm rings (`azos_rings::region`), at this crate's root.
pub use azos_rings::region::*;

use azos_abi::syscall_nr::{CAP_INFO_ENDPOINT, CAP_INFO_LOOKUP, CAP_INFO_QUERY};
use azos_abi::syscall_nr::{
    SYS_EXIT, SYS_INVOKE,
    SYS_YIELD,
    SYS_THREAD_EXIT, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
    SYS_CAP_INFO, SYS_CAP_CLOSE, SYS_CAP_DERIVE,
    SYS_IPC_CALL, SYS_IPC_ACCEPT,
    SYS_MO_CREATE, SYS_MO_UNMAP,
    SYS_MO_MAP,
    SYS_IPC_REPLY_ACCEPT,
    SYS_SLEEP_UNTIL, SLEEP_RELATIVE,
    SYS_SPAWN_EX, SYS_STOP,
    SYS_FOREIGN_ENTRY, SYS_FOREIGN_RESUME, SYS_FOREIGN_FORK,
};

// Sensor type IDs: the badge of a `sensor.<type>` endpoint (`dev::lookup(key::SENSOR, ty)`)
pub const SENSOR_TYPE_IMU: u64 = azos_abi::sensor_sample::instance::IMU as u64;
pub const SENSOR_TYPE_ODOM: u64 = azos_abi::sensor_sample::instance::ODOM as u64;
pub const SENSOR_TYPE_ENCODER: u64 = azos_abi::sensor_sample::instance::ENCODER as u64;
pub const SENSOR_TYPE_RANGE: u64 = azos_abi::sensor_sample::instance::RANGE as u64;
pub const SENSOR_TYPE_BATTERY: u64 = azos_abi::sensor_sample::instance::BATTERY as u64;
pub const SENSOR_TYPE_GPS: u64 = azos_abi::sensor_sample::instance::GPS as u64;
pub const SENSOR_TYPE_LIDAR: u64 = azos_abi::sensor_sample::instance::LIDAR as u64;
pub const SENSOR_TYPE_GPIO_FLAGS: u64 = azos_abi::sensor_sample::instance::FLAGS as u64;
pub const SENSOR_TYPE_CAMERA: u64 = azos_abi::sensor_sample::instance::CAMERA as u64;
pub const SENSOR_TYPE_POWER: u64 = azos_abi::sensor_sample::instance::POWER as u64;

/// The filter profiles of [`domain::filter`].
pub const PROFILE_UNRESTRICTED: u64 = 0;
pub const PROFILE_NET: u64 = 1;
pub const PROFILE_MINIMAL: u64 = 2;

/// The vDSO page's user address (`azos_abi::vdso`).
use azos_abi::vdso::VDSO_USER_BASE;

fn vdso_user_base() -> usize {
    VDSO_USER_BASE
}

/// The monotonic uptime tick counter from the vDSO page, with no trap; 0 when the page has bad magic.
/// # Safety
/// Faults where the kernel mapped no page at [`VDSO_USER_BASE`]: no software fallback can catch that.
pub fn vdso_uptime_ticks() -> u64 {
    // Offset 16; offset 8 is the seqlock counter, which also looks monotonic.
    unsafe { vdso_read_u64(16) }
}

/// Read the uptime in milliseconds from the vDSO page without issuing an ecall.
pub fn vdso_uptime_ms() -> u64 {
    unsafe { vdso_read_u64(24) } // uptime_ms at byte offset 24
}

/// Frequency of the `time` counter in Hz, or 0 when the kernel publishes none.
pub fn vdso_timebase_hz() -> u64 {
    unsafe { vdso_read_u64(32) } // timebase_hz at byte offset 32
}

/// Exact monotonic nanoseconds with no trap: the counter read in ring 3 scaled by the published
/// frequency ([`vdso_uptime_ms`] moves only per tick). 0 when the page publishes no frequency.
pub fn vdso_now_ns() -> u64 {
    let hz = vdso_timebase_hz();
    if hz == 0 { return 0; }
    // aarch64: `cntvct_el0` is always EL0-readable; the vDSO flag is a riscv64 statement.
    #[cfg(target_arch = "aarch64")]
    let ticks = read_time_csr();
    #[cfg(not(target_arch = "aarch64"))]
    let ticks = if vdso_rdtime_native() { read_time_csr() } else { uptime_ecall() as u64 };
    ticks_to_ns(ticks, hz)
}

/// The real, TAI and boot offsets from the vDSO page, under their own seqlock; all zero without a page.
pub fn vdso_clock_offsets() -> ClockOffsets {
    // SAFETY: the vDSO page is mapped (magic checked in `page_clock_offsets`); `ClockWords` fits in it.
    unsafe {
        pure::page_clock_offsets(
            core::ptr::read_volatile(VDSO_USER_BASE as *const u32),
            &*((VDSO_USER_BASE + azos_abi::vdso::VDSO_CLOCK_WORDS_OFFSET) as *const ClockWords),
        )
    }
}

/// Now in ns on clock `id`, no trap: [`vdso_now_ns`] plus the published `REAL`, `TAI` or `BOOT` offset
/// (zero until the wall clock is set); other reserved ids are [`ClockError::Unsupported`].
pub fn clock_now(id: ClockId) -> Result<u64, ClockError> {
    clock_now_with(id, vdso_now_ns, vdso_clock_offsets)
}

/// The clock counter read in ring 3: `rdtime` (riscv64), `cntvct_el0` (aarch64) or the TSC (x86_64),
/// the latter two scaled to the kernel clock's ticks.
#[inline(always)]
fn read_time_csr() -> u64 {
    let t: u64;
    #[cfg(target_arch = "riscv64")]
    unsafe { core::arch::asm!("rdtime {}", out(reg) t, options(nomem, nostack)); }
    // aarch64: scaled by the multiplier the kernel published once before any user task.
    #[cfg(target_arch = "aarch64")]
    {
        let c: u64;
        unsafe { core::arch::asm!("mrs {}, cntvct_el0", out(reg) c, options(nomem, nostack)); }
        // SAFETY: the page is mapped at VDSO_USER_BASE for every user task.
        let mult = unsafe { core::ptr::read_volatile((VDSO_USER_BASE + azos_abi::vdso::VDSO_COUNTER_MULT_OFFSET) as *const u64) };
        t = ((c as u128 * mult as u128) >> 32) as u64;
    }
    // x86_64: `CR4.TSD` is clear, so `rdtsc` runs in ring 3; scaled as the kernel's `now_ticks`.
    #[cfg(target_arch = "x86_64")]
    {
        let (lo, hi): (u32, u32);
        unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack)); }
        let tsc = ((hi as u64) << 32) | lo as u64;
        // SAFETY: the page is mapped at VDSO_USER_BASE for every user task.
        let rd = |off: usize| unsafe { core::ptr::read_volatile((VDSO_USER_BASE + off) as *const u64) };
        let (base, ticks, mult) = (rd(azos_abi::vdso::VDSO_COUNTER_BASE_OFFSET),
                                   rd(azos_abi::vdso::VDSO_TICKS_BASE_OFFSET),
                                   rd(azos_abi::vdso::VDSO_COUNTER_MULT_OFFSET));
        t = ticks.wrapping_add(((tsc.wrapping_sub(base) as u128 * mult as u128) >> 32) as u64);
    }
    t
}

/// Does the kernel say the `time` CSR reads without a trap here (vDSO `flags` bit 0, its boot probe)?
pub fn vdso_rdtime_native() -> bool {
    // Written before any user task, but it can go clear later (x86_64 TSC demoted): read every call.
    unsafe { rdtime_is_native(vdso_read_u32(0), vdso_read_u32(12)) }
}

/// The CPU capabilities ring 3 may use ([`hwcap`]`::HWCAP_*`), the AT_HWCAP analogue; 0 without a vDSO page.
pub fn vdso_hwcap() -> u64 {
    // SAFETY: the page at VDSO_USER_BASE is mapped (or zero-filled); the magic gates the read.
    unsafe {
        if vdso_read_u32(0) != VDSO_MAGIC {
            return 0;
        }
        core::ptr::read_volatile((VDSO_USER_BASE + azos_abi::vdso::VDSO_HWCAP_OFFSET) as *const u64)
    }
}

/// The page's layout version (`azos_abi::vdso::VDSO_LAYOUT_VERSION`).
pub fn vdso_layout_version() -> u32 {
    // SAFETY: the page is mapped at VDSO_USER_BASE; the offset is inside it.
    unsafe { vdso_read_u32(azos_abi::vdso::VDSO_LAYOUT_VERSION_OFFSET) }
}

/// The native ABI version the running kernel publishes in the vDSO page; 0.0 without a page.
pub fn vdso_abi_version() -> azos_abi::version::Version {
    // SAFETY: the page at VDSO_USER_BASE is mapped (or zero-filled); the offset is inside it.
    azos_abi::version::Version::from_word(unsafe { vdso_read_u32(azos_abi::vdso::VDSO_ABI_VERSION_OFFSET) })
}

/// Does the running kernel serve this program's ABI (the same major, a minor at least ours)?
pub fn abi_matches() -> bool {
    kernel_serves(vdso_abi_version())
}

/// The ELF note naming the ABI this program was built against; the loader refuses a mismatch.
#[repr(C, align(4))]
struct AbiNote {
    namesz: u32,
    descsz: u32,
    ty: u32,
    name: [u8; 8],
    desc: u32,
}

#[used]
#[link_section = ".note.azos.abi"]
static ABI_NOTE: AbiNote = AbiNote {
    namesz: 5,
    descsz: 4,
    ty: azos_abi::ABI_NOTE_TYPE,
    name: *b"AZOS\0\0\0\0",
    desc: azos_abi::ABI_VERSION,
};

/// The second capability word (the AT_HWCAP2 analogue); no ISA defines a bit in it yet.
pub fn vdso_hwcap2() -> u64 {
    // SAFETY: as `vdso_hwcap`.
    unsafe {
        core::ptr::read_volatile((VDSO_USER_BASE + azos_abi::vdso::VDSO_HWCAP2_OFFSET) as *const u64)
    }
}

/// The bits of [`vdso_hwcap`], numbered per ISA (`crates/core/abi/src/vdso.rs`).
pub mod hwcap {
    pub use azos_abi::vdso::{
        HWCAP_A64_AES, HWCAP_A64_ALL, HWCAP_A64_ATOMICS, HWCAP_A64_BTI, HWCAP_A64_CRC32,
        HWCAP_A64_MTE, HWCAP_A64_MTE_SYNC, HWCAP_A64_PAUTH, HWCAP_A64_PMULL, HWCAP_A64_SHA2,
        HWCAP_A64_PMU_CYCLES, HWCAP_A64_PMU_INSTR, HWCAP_A64_SVE, HWCAP_RV_ALL,
        HWCAP_RV_PMU_CYCLES, HWCAP_RV_PMU_INSTR, HWCAP_RV_V, HWCAP_RV_ZBB, HWCAP_RV_ZBC,
        HWCAP_RV_ZKNH, HWCAP_X86_PMU_CYCLES, HWCAP_X86_PMU_FIXED, HWCAP_X86_PMU_INSTR,
        HWCAP_X86_ADX, HWCAP_X86_AES, HWCAP_X86_ALL, HWCAP_X86_AVX2, HWCAP_X86_BMI1,
        HWCAP_X86_BMI2, HWCAP_X86_CET_IBT, HWCAP_X86_CET_SHSTK, HWCAP_X86_FMA,
        HWCAP_X86_FSGSBASE, HWCAP_X86_INVARIANT_TSC, HWCAP_X86_MOVBE, HWCAP_X86_PCLMULQDQ,
        HWCAP_X86_PKU, HWCAP_X86_POPCNT, HWCAP_X86_RDRAND, HWCAP_X86_RDSEED, HWCAP_X86_SHA_NI,
        HWCAP_X86_SSE4_2,
    };
}

/// Read the kernel version from the vDSO page.
pub fn vdso_kernel_version() -> u32 {
    unsafe { vdso_read_u32(4) } // kernel_version at byte offset 4
}

/// Seqlock read of the u64 at `offset` in the vDSO page; 0 on bad magic.
/// # Safety
/// `offset` must be within the vDSO page (< 4096).
#[inline]
unsafe fn vdso_read_u64(offset: usize) -> u64 {
    let magic_ptr = (VDSO_USER_BASE) as *const u32;
    if core::ptr::read_volatile(magic_ptr) != VDSO_MAGIC {
        return 0;
    }
    // VdsoData (mm/vdso.rs): +0 magic u32, +4 kernel_version u32, +8 seq u32, +12 flags u32,
    // +16 uptime_ticks, +24 uptime_ms, +32 timebase_hz, +40 hwcap, +48 counter_base, +56 ticks_base,
    // +64 counter_mult, +72 hwcap2 (u64), +80 layout_version u32.
    let seq_ptr   = (VDSO_USER_BASE + 8)      as *const u32;
    let data_ptr  = (VDSO_USER_BASE + offset)  as *const u64;

    loop {
        let seq1 = core::ptr::read_volatile(seq_ptr);
        if seq1 & 1 != 0 {
            core::hint::spin_loop();
            continue;
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        let val = core::ptr::read_volatile(data_ptr);
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        let seq2 = core::ptr::read_volatile(seq_ptr);
        if seq1 == seq2 {
            return val;
        }
        core::hint::spin_loop();
    }
}

/// The u32 at `offset` in the vDSO page, no seqlock: those fields are written once at init.
#[inline]
unsafe fn vdso_read_u32(offset: usize) -> u32 {
    core::ptr::read_volatile((VDSO_USER_BASE + offset) as *const u32)
}

// The per-task vDSO page, futex waits on ring words, and SPSC rings over shm.

use azos_abi::vdso::{
    VDSO_TASK_MAGIC, VTP_CPU_TIME, VTP_LAST_READY_SITE, VTP_LAST_SAMPLE, VTP_MAGIC,
    VTP_OWNER_TID, VTP_PUBLISHES, VTP_SENSORS, VTP_SENSOR_DATA, VTP_SENSOR_DATA_MAX,
    VTP_SENSOR_MASK, VTP_SENSOR_SLOTS, VTP_SENSOR_STRIDE, VTP_SEQ, VTP_SW_PREEMPTED,
    VTP_SW_VOLUNTARY, VTP_SENSOR_ACQ_NS, VTP_VERSION, VTP_LAST_DECISION,
};

/// Where [`vdso_task_map`] mapped this process's per-task page; 0 = not yet.
static VDSO_TASK_VA: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Map this task's own vDSO page (`DOMAIN_VDSO_MAP`) and remember where. A forked child does not
/// inherit it and calls this again.
pub fn vdso_task_map() -> Result<usize, call_error::DomainError> {
    match domain_op(invoke_abi::DOMAIN_VDSO_MAP, [0; 4]) {
        r if r > 0 => {
            VDSO_TASK_VA.store(r as usize, core::sync::atomic::Ordering::Release);
            Ok(r as usize)
        }
        r => Err(call_error::DomainError::from_word(r)),
    }
}

/// Read `f` from the per-task page under its seqlock. `None` when the page is
/// not mapped in this process or carries the wrong magic.
#[inline]
fn vdso_task_read<T>(mut f: impl FnMut(usize) -> T) -> Option<T> {
    use core::sync::atomic::{fence, Ordering};
    let base = VDSO_TASK_VA.load(Ordering::Acquire);
    if base == 0 {
        return None;
    }
    // SAFETY: `base` is the page `vdso_task_map` mapped read-only; every offset is inside it.
    unsafe {
        if core::ptr::read_volatile((base + VTP_MAGIC) as *const u32) != VDSO_TASK_MAGIC {
            return None;
        }
        let seq = (base + VTP_SEQ) as *const u32;
        loop {
            let s1 = core::ptr::read_volatile(seq);
            if s1 & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            fence(Ordering::Acquire);
            let v = f(base);
            fence(Ordering::Acquire);
            if core::ptr::read_volatile(seq) == s1 {
                return Some(v);
            }
        }
    }
}

/// This task's own counters from its page (`VdsoTaskPage`, `crates/core/mm/src/vdso.rs`).
#[derive(Clone, Copy, Debug, Default)]
pub struct VdsoTaskCounters {
    pub owner_tid: u32,
    /// Timebase ticks, sampled at timer interrupts (tick-granular).
    pub cpu_time: u64,
    pub switches_voluntary: u64,
    pub switches_preempted: u64,
    /// `ready_site` tag: low nibble 1 create, 2 preempt, 3 kc24, 4 wake,
    /// 5 reap, 6 rebalance; the bits above the nibble the hart that set it.
    pub last_ready_site: u32,
    pub sensor_mask: u32,
    pub publishes: u64,
    pub last_sample: u64,
}

/// Read [`VdsoTaskCounters`] without a syscall. `None` before [`vdso_task_map`].
pub fn vdso_task_counters() -> Option<VdsoTaskCounters> {
    vdso_task_read(|b| unsafe {
        let u32_at = |o: usize| core::ptr::read_volatile((b + o) as *const u32);
        let u64_at = |o: usize| core::ptr::read_volatile((b + o) as *const u64);
        VdsoTaskCounters {
            owner_tid: u32_at(VTP_OWNER_TID),
            cpu_time: u64_at(VTP_CPU_TIME),
            switches_voluntary: u64_at(VTP_SW_VOLUNTARY),
            switches_preempted: u64_at(VTP_SW_PREEMPTED),
            last_ready_site: u32_at(VTP_LAST_READY_SITE),
            sensor_mask: u32_at(VTP_SENSOR_MASK),
            publishes: u64_at(VTP_PUBLISHES),
            last_sample: u64_at(VTP_LAST_SAMPLE),
        }
    })
}

/// The receipt of this task's last refusal and this task's id, the pair `Decisions::resolve` takes.
/// `None` before [`vdso_task_map`]; 0 is none yet.
pub fn vdso_last_decision() -> Option<(u32, u64)> {
    vdso_task_read(|b| unsafe {
        (
            core::ptr::read_volatile((b + VTP_OWNER_TID) as *const u32),
            core::ptr::read_volatile((b + VTP_LAST_DECISION) as *const u64),
        )
    })
}

/// One published sensor value's header, from [`vdso_sensor_read`].
#[derive(Clone, Copy, Debug)]
pub struct VdsoSensorValue {
    /// Publications of this sensor into the page (never 0 here).
    pub seq: u32,
    /// Bytes copied into the caller's buffer.
    pub len: usize,
    /// Timebase counter when PUBLISHED into the page.
    pub stamp: u64,
    /// When the value was acquired, on [`vdso_now_ns`]'s clock; 0 when unknown (layout < 2).
    pub acq_ns: u64,
}

/// Copy sensor `sensor_type`'s latest published value into `out`, with no trap. `None` without a
/// page, a slot or a publication (only bound sensors are published).
pub fn vdso_sensor_read(sensor_type: u32, out: &mut [u8]) -> Option<VdsoSensorValue> {
    if sensor_type as usize >= VTP_SENSOR_SLOTS {
        return None;
    }
    let slot = VTP_SENSORS + sensor_type as usize * VTP_SENSOR_STRIDE;
    // Whole words inside the seqlock, bytes after: a `copy_from_slice` per word is a `memcpy` each.
    let mut w = [0u64; VTP_SENSOR_DATA_MAX / 8];
    let (mask, seq, len, stamp, acq_ns) = vdso_task_read(|b| unsafe {
        for (i, x) in w.iter_mut().enumerate() {
            *x = core::ptr::read_volatile((b + slot + VTP_SENSOR_DATA + i * 8) as *const u64);
        }
        // A page of another layout major reads the acquire stamp as unknown.
        let page = azos_abi::version::Version::from_word(core::ptr::read_volatile((b + VTP_VERSION) as *const u32));
        let acq = if page.major == azos_abi::vdso::VDSO_TASK.major {
            core::ptr::read_volatile((b + slot + VTP_SENSOR_ACQ_NS) as *const u64)
        } else {
            0
        };
        (
            core::ptr::read_volatile((b + VTP_SENSOR_MASK) as *const u32),
            core::ptr::read_volatile((b + slot) as *const u32),
            core::ptr::read_volatile((b + slot + 4) as *const u32) as usize,
            core::ptr::read_volatile((b + slot + 8) as *const u64),
            acq,
        )
    })?;
    // `seq == 0` alone decides: filtering on `mask` too would hide a kernel that published an
    // unbound sensor, the failure vsbench's scope canary catches.
    let _ = mask;
    if seq == 0 {
        return None;
    }
    let n = len.min(out.len()).min(VTP_SENSOR_DATA_MAX);
    let (whole, tail) = out[..n].split_at_mut(n & !7);
    for (c, x) in whole.chunks_exact_mut(8).zip(w.iter()) {
        c.copy_from_slice(&x.to_le_bytes());
    }
    let last = w[(n / 8).min(w.len() - 1)].to_le_bytes();
    tail.copy_from_slice(&last[..tail.len()]);
    Some(VdsoSensorValue { seq, len: n, stamp, acq_ns })
}

/// [`futex_wait`] on a word named by address (a shm ring's index word); the kernel keys it by region
/// and offset, so a peer that maps the region elsewhere meets the same word.
pub fn futex_wait_addr(addr: usize, expected: u32, timeout_ns: u64) -> isize {
    unsafe { syscall3(SYS_FUTEX_WAIT, addr as u64, expected as u64, timeout_ns) }
}

/// [`futex_wake`] on a word named by address ([`futex_wait_addr`]).
pub fn futex_wake_addr(addr: usize, n: u32) -> isize {
    unsafe { syscall2(SYS_FUTEX_WAKE, addr as u64, n as u64) }
}

/// `a1` of a PI futex call: the operation and its flags.
const fn pi_op(op: u64, flags: u32) -> u64 {
    op << azos_abi::syscall_nr::FUTEX_OP_SHIFT | flags as u64
}

/// A PI futex call `nr` on the word at `addr`; `timeout_ns` 0 for a wake.
fn pi_trap(nr: u64, addr: usize, op: u64, flags: u32, timeout_ns: u64) -> isize {
    // SAFETY: a plain call; the kernel checks the address.
    unsafe { syscall3(nr, addr as u64, pi_op(op, flags), timeout_ns) }
}

/// Take the PI word at `addr` (`FUTEX_OP_PI_LOCK`, see [`pi::PiLock`]); its owner runs at least at
/// this thread's attribute meanwhile. `timeout_ns` relative, 0: none.
pub fn futex_lock_pi_addr(addr: usize, timeout_ns: u64) -> isize {
    pi_trap(SYS_FUTEX_WAIT, addr, azos_abi::syscall_nr::FUTEX_OP_PI_LOCK, 0, timeout_ns)
}

/// Take the PI word at `addr` if it is free (`FUTEX_OP_PI_TRYLOCK`).
pub fn futex_trylock_pi_addr(addr: usize) -> isize {
    pi_trap(SYS_FUTEX_WAIT, addr, azos_abi::syscall_nr::FUTEX_OP_PI_TRYLOCK, 0, 0)
}

/// Release the PI word at `addr` to its top waiter (`FUTEX_OP_PI_UNLOCK`).
pub fn futex_unlock_pi_addr(addr: usize) -> isize {
    pi_trap(SYS_FUTEX_WAKE, addr, azos_abi::syscall_nr::FUTEX_OP_PI_UNLOCK, 0, 0)
}

/// The answer of a call that answers 0 or a status.
pub(crate) fn status_of(r: isize) -> Result<(), azos_abi::error::Status> {
    if r >= 0 {
        Ok(())
    } else {
        Err(azos_abi::error::Status::from_syscall_ret(r as i64).unwrap_or(azos_abi::error::Status::Invalid))
    }
}

/// [`futex_lock_pi_addr`] (or the trylock) on a word holding the names this process's threads
/// gave themselves ([`futex_pi_name`]): a personality runtime's PI words.
pub fn futex_lock_pi_foreign_addr(addr: usize, timeout_ns: u64, try_only: bool) -> Result<(), azos_abi::error::Status> {
    use azos_abi::syscall_nr::{FUTEX_OP_PI_LOCK, FUTEX_OP_PI_TRYLOCK, FUTEX_PI_FOREIGN};
    let op = if try_only { FUTEX_OP_PI_TRYLOCK } else { FUTEX_OP_PI_LOCK };
    status_of(pi_trap(SYS_FUTEX_WAIT, addr, op, FUTEX_PI_FOREIGN, timeout_ns))
}

/// [`futex_unlock_pi_addr`] on a word of foreign names.
pub fn futex_unlock_pi_foreign_addr(addr: usize) -> Result<(), azos_abi::error::Status> {
    use azos_abi::syscall_nr::{FUTEX_OP_PI_UNLOCK, FUTEX_PI_FOREIGN};
    status_of(pi_trap(SYS_FUTEX_WAKE, addr, FUTEX_OP_PI_UNLOCK, FUTEX_PI_FOREIGN, 0))
}

/// Name the calling thread `name` in foreign PI words (`FUTEX_OP_PI_NAME`; 0 drops it).
pub fn futex_pi_name(name: u32) -> Result<(), azos_abi::error::Status> {
    status_of(pi_trap(SYS_FUTEX_WAKE, 0, azos_abi::syscall_nr::FUTEX_OP_PI_NAME, name, 0))
}

/// `TimedOut`: what a futex wait answers when its timeout passes.
pub const FUTEX_ETIMEDOUT: isize = azos_abi::error::Status::TimedOut.to_syscall_ret() as isize;

/// Kernel entries a ring side made, for the caller to report.
#[derive(Clone, Copy, Debug, Default)]
pub struct RingStats {
    /// `SYS_FUTEX_WAIT` calls (the side found the ring empty/full).
    pub waits: u64,
    /// `SYS_FUTEX_WAKE` calls (the other side said it may be asleep).
    pub wakes: u64,
    /// Waits that ended by timeout: each one is a lost wake.
    pub timeouts: u64,
}

/// Backstop on every ring sleep, so a lost wake cannot hang the caller.
pub const RING_WAIT_NS: u64 = 1_000_000_000;

/// Sleep as `s` says, then withdraw the announcement (`woke`) whatever ended the wait.
fn ring_sleep(s: RingSleep, woke: impl FnOnce(), stats: &mut RingStats) {
    if let RingSleep::Wait { addr, expected } = s {
        stats.waits += 1;
        if futex_wait_addr(addr, expected, RING_WAIT_NS) == FUTEX_ETIMEDOUT {
            stats.timeouts += 1;
        }
        woke();
    }
}

/// Append `v`, sleeping while the ring is full; enters the kernel only to sleep or to wake a sleeping
/// consumer. The retry loop is out of line so the no-trap path spills no callee-saved registers.
pub fn ring_push(r: &SpscRing, v: u64, stats: &mut RingStats) {
    match r.try_push(v) {
        RingStep::Done => {}
        RingStep::DoneWake { addr } => ring_wake(addr, stats),
        RingStep::Blocked => ring_push_blocked(r, v, stats),
    }
}

/// The wake a side owes after a move that found the other side asleep.
#[inline(always)]
fn ring_wake(addr: usize, stats: &mut RingStats) {
    stats.wakes += 1;
    let _ = futex_wake_addr(addr, 1);
}

/// [`ring_push`] on a full ring: sleep, retry, until the item moves.
#[inline(never)]
fn ring_push_blocked(r: &SpscRing, v: u64, stats: &mut RingStats) {
    loop {
        ring_sleep(r.producer_sleep(), || r.producer_woke(), stats);
        match r.try_push(v) {
            RingStep::Done => return,
            RingStep::DoneWake { addr } => return ring_wake(addr, stats),
            RingStep::Blocked => {}
        }
    }
}

/// Take the oldest item, sleeping while the ring is empty; the sleep is out of line as in [`ring_push`].
pub fn ring_pop(r: &SpscRing, stats: &mut RingStats) -> u64 {
    match r.try_pop() {
        (RingStep::Done, v) => v,
        (RingStep::DoneWake { addr }, v) => {
            ring_wake(addr, stats);
            v
        }
        (RingStep::Blocked, _) => ring_pop_blocked(r, stats),
    }
}

/// [`ring_pop`] on an empty ring: sleep, retry, until an item comes.
#[inline(never)]
fn ring_pop_blocked(r: &SpscRing, stats: &mut RingStats) -> u64 {
    loop {
        ring_sleep(r.consumer_sleep(), || r.consumer_woke(), stats);
        match r.try_pop() {
            (RingStep::Done, v) => return v,
            (RingStep::DoneWake { addr }, v) => {
                ring_wake(addr, stats);
                return v;
            }
            (RingStep::Blocked, _) => {}
        }
    }
}

/// [`ring_push`] for a `W`-word slot ring ([`SpscSlots`]).
pub fn slots_push<const W: usize>(r: &SpscSlots<W>, item: &[u64; W], stats: &mut RingStats) {
    match r.try_push(item) {
        RingStep::Done => {}
        RingStep::DoneWake { addr } => ring_wake(addr, stats),
        RingStep::Blocked => slots_push_blocked(r, item, stats),
    }
}

/// [`slots_push`] on a full ring.
#[inline(never)]
fn slots_push_blocked<const W: usize>(r: &SpscSlots<W>, item: &[u64; W], stats: &mut RingStats) {
    loop {
        ring_sleep(r.producer_sleep(), || r.producer_woke(), stats);
        match r.try_push(item) {
            RingStep::Done => return,
            RingStep::DoneWake { addr } => return ring_wake(addr, stats),
            RingStep::Blocked => {}
        }
    }
}

/// [`ring_pop`] for a `W`-word slot ring ([`SpscSlots`]).
pub fn slots_pop<const W: usize>(r: &SpscSlots<W>, out: &mut [u64; W], stats: &mut RingStats) {
    match r.try_pop(out) {
        RingStep::Done => {}
        RingStep::DoneWake { addr } => ring_wake(addr, stats),
        RingStep::Blocked => slots_pop_blocked(r, out, stats),
    }
}

/// [`slots_pop`] on an empty ring.
#[inline(never)]
fn slots_pop_blocked<const W: usize>(r: &SpscSlots<W>, out: &mut [u64; W], stats: &mut RingStats) {
    loop {
        ring_sleep(r.consumer_sleep(), || r.consumer_woke(), stats);
        match r.try_pop(out) {
            RingStep::Done => return,
            RingStep::DoneWake { addr } => return ring_wake(addr, stats),
            RingStep::Blocked => {}
        }
    }
}

// The kernel has two "denied" codes: a handler's authority check answers `NotOwner`, the seccomp
// filter and the dispatch arms' capability checks `Refused`. Test `rc < 0` unless you know which.

/// Refused by a handler-side authority check: `NotOwner`.
pub const E_PERM_HANDLER: isize = azos_abi::error::Status::NotOwner.to_syscall_ret() as isize;

/// Denied by the dispatcher (seccomp, or a capability check in the dispatch arm): `Refused`.
pub const E_PERM_DISPATCH: isize = azos_abi::error::Status::Refused.to_syscall_ret() as isize;

/// `Invalid`: what this library answers before the trap (see [`has_nul`]), and the kernel to a malformed call.
pub const E_INVAL: isize = azos_abi::error::Status::Invalid.to_syscall_ret() as isize;
/// `BadHandle`: a handle or pipe end the caller does not hold.
pub const E_BADF: isize = azos_abi::error::Status::BadHandle.to_syscall_ret() as isize;
/// `Interrupted`: a wait ended by a stop request or a child's exit.
pub const E_INTR: isize = azos_abi::error::Status::Interrupted.to_syscall_ret() as isize;
/// `BrokenPipe`: a write to a pipe with no reader left.
pub const E_PIPE: isize = azos_abi::error::Status::BrokenPipe.to_syscall_ret() as isize;

}

/// A `&'static [u8; N + 1]` from a byte-string literal, the NUL appended at compile time: the kernel
/// reads a path up to its NUL, never by the slice length. An embedded NUL is a compile error.
#[macro_export]
macro_rules! cstr {
    ($lit:literal) => {{
        const SRC: &[u8] = $lit;
        const N: usize = SRC.len() + 1;
        const BUF: [u8; N] = {
            let mut out = [0u8; N];
            let mut i = 0;
            while i < SRC.len() {
                // An embedded NUL would truncate the path the kernel opens.
                assert!(SRC[i] != 0, "cstr!: embedded NUL in literal");
                out[i] = SRC[i];
                i += 1;
            }
            out
        };
        &BUF
    }};
}

word64! {
// Raw syscall primitives: one function each, its `asm!` branch per ISA chosen by `#[cfg]` (the
// seccomp-tests `libsys_fns()` scanner refuses two definitions of one name).

#[inline(always)]
unsafe fn syscall0(nr: u64) -> isize {
    let ret: isize;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        asm!(
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("a7") nr,
            lateout("a0") ret,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        asm!(
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("x8") nr,
            lateout("x0") ret,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
            options(nostack),
        );
        // x86_64: arguments in rdi rsi rdx r10 r8 r9, number and result in rax; `syscall` writes rcx and r11.
        #[cfg(target_arch = "x86_64")]
        asm!(
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            inlateout("rax") nr as isize => ret,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
            options(nostack),
        );
    }
    ret
}

#[inline(always)]
unsafe fn syscall1(nr: u64, a0: u64) -> isize {
    let ret: isize;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        asm!(
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("a7") nr,
            inlateout("a0") a0 as isize => ret,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        asm!(
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("x8") nr,
            inlateout("x0") a0 as isize => ret,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
            options(nostack),
        );
        // x86_64: arguments in rdi rsi rdx r10 r8 r9, number and result in rax; `syscall` writes rcx and r11.
        #[cfg(target_arch = "x86_64")]
        asm!(
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            inlateout("rax") nr as isize => ret,
            in("rdi") a0,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
            options(nostack),
        );
    }
    ret
}

#[inline(always)]
unsafe fn syscall2(nr: u64, a0: u64, a1: u64) -> isize {
    let ret: isize;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        asm!(
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("a7") nr,
            inlateout("a0") a0 as isize => ret,
            in("a1") a1,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        asm!(
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("x8") nr,
            inlateout("x0") a0 as isize => ret,
            in("x1") a1,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
            options(nostack),
        );
        // x86_64: arguments in rdi rsi rdx r10 r8 r9, number and result in rax; `syscall` writes rcx and r11.
        #[cfg(target_arch = "x86_64")]
        asm!(
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            inlateout("rax") nr as isize => ret,
            in("rdi") a0,
            in("rsi") a1,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
            options(nostack),
        );
    }
    ret
}

#[inline(always)]
unsafe fn syscall3(nr: u64, a0: u64, a1: u64, a2: u64) -> isize {
    let ret: isize;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        asm!(
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("a7") nr,
            inlateout("a0") a0 as isize => ret,
            in("a1") a1,
            in("a2") a2,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        asm!(
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("x8") nr,
            inlateout("x0") a0 as isize => ret,
            in("x1") a1,
            in("x2") a2,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
            options(nostack),
        );
        // x86_64: arguments in rdi rsi rdx r10 r8 r9, number and result in rax; `syscall` writes rcx and r11.
        #[cfg(target_arch = "x86_64")]
        asm!(
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            inlateout("rax") nr as isize => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
            options(nostack),
        );
    }
    ret
}

#[inline(always)]
unsafe fn syscall4(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    let ret: isize;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        asm!(
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("a7") nr,
            inlateout("a0") a0 as isize => ret,
            in("a1") a1,
            in("a2") a2,
            in("a3") a3,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        asm!(
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("x8") nr,
            inlateout("x0") a0 as isize => ret,
            in("x1") a1,
            in("x2") a2,
            in("x3") a3,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
            options(nostack),
        );
        // x86_64: arguments in rdi rsi rdx r10 r8 r9, number and result in rax; `syscall` writes rcx and r11.
        #[cfg(target_arch = "x86_64")]
        asm!(
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            inlateout("rax") nr as isize => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
            options(nostack),
        );
    }
    ret
}

#[inline(always)]
unsafe fn syscall5(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> isize {
    let ret: isize;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        asm!(
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("a7") nr,
            inlateout("a0") a0 as isize => ret,
            in("a1") a1,
            in("a2") a2,
            in("a3") a3,
            in("a4") a4,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        asm!(
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("x8") nr,
            inlateout("x0") a0 as isize => ret,
            in("x1") a1,
            in("x2") a2,
            in("x3") a3,
            in("x4") a4,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
            options(nostack),
        );
        // x86_64: arguments in rdi rsi rdx r10 r8 r9, number and result in rax; `syscall` writes rcx and r11.
        #[cfg(target_arch = "x86_64")]
        asm!(
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            inlateout("rax") nr as isize => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            in("r8") a4,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
            options(nostack),
        );
    }
    ret
}

#[inline(always)]
unsafe fn syscall6(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> isize {
    let ret: isize;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        asm!(
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("a7") nr,
            inlateout("a0") a0 as isize => ret,
            in("a1") a1,
            in("a2") a2,
            in("a3") a3,
            in("a4") a4,
            in("a5") a5,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        asm!(
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            in("x8") nr,
            inlateout("x0") a0 as isize => ret,
            in("x1") a1,
            in("x2") a2,
            in("x3") a3,
            in("x4") a4,
            in("x5") a5,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
            options(nostack),
        );
        // x86_64: arguments in rdi rsi rdx r10 r8 r9, number and result in rax; `syscall` writes rcx and r11.
        #[cfg(target_arch = "x86_64")]
        asm!(
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(nr),
            inlateout("rax") nr as isize => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            in("r8") a4,
            in("r9") a5,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
            options(nostack),
        );
    }
    ret
}

/// `invoke` on the caller's own domain; the op's first reply word is the result.
#[inline(always)]
fn domain_op(op: u16, w: [u64; 4]) -> isize {
    invoke(invoke_abi::DOMAIN_SELF.as_raw(), op, w).0
}

/// Write a single character to the console.
pub fn putchar(c: u8) {
    let _ = console_write(STDOUT, &[c]);
}

// Processes and threads.

/// Terminate the current process with the given exit code.
pub fn exit(code: i32) -> ! {
    unsafe { syscall1(SYS_EXIT, code as u64); }
    loop {}
}

/// Yield the CPU to the scheduler.
pub fn yield_now() {
    unsafe { syscall0(SYS_YIELD); }
}

/// Sleep for `ms` milliseconds.
pub fn sleep(ms: u64) {
    unsafe { syscall2(SYS_SLEEP_UNTIL, ms.saturating_mul(1_000_000), SLEEP_RELATIVE); }
}

/// A thread's entry ([`thread::create`]), called with `(0, stack, arg)`; it ends with [`thread_exit`] or [`exit`].
pub type ThreadEntry = extern "C" fn(u64, u64, u64) -> !;

/// End the calling thread only; the last thread's end ends the process.
pub fn thread_exit(code: i32) -> ! {
    unsafe {
        syscall1(SYS_THREAD_EXIT, code as u64);
    }
    loop {}
}

/// Wait while `addr` holds `expected`, at most `timeout_ns` (0: no limit): 0 when woken, `Again`
/// when the word differed, `TimedOut` or `Interrupted`.
pub fn futex_wait(addr: &core::sync::atomic::AtomicU32, expected: u32, timeout_ns: u64) -> isize {
    unsafe { syscall3(SYS_FUTEX_WAIT, addr.as_ptr() as u64, expected as u64, timeout_ns) }
}

/// Wake at most `n` threads of this process waiting on `addr`; answers how many.
pub fn futex_wake(addr: &core::sync::atomic::AtomicU32, n: u32) -> isize {
    unsafe { syscall2(SYS_FUTEX_WAKE, addr.as_ptr() as u64, n as u64) }
}

pub use azos_abi::sensor_sample::{sample_is_fresh_ns, SENSOR_SAMPLE_FLAG_SYNTHETIC};

/// The `a1` on which a `syscall-abi-canary` kernel flips a callee-saved bit on the trap exit.
pub use azos_abi::syscall_nr::SYSCALL_ABI_CANARY_A1;

/// The [`domain::exit_stat`] selectors.
pub use azos_abi::syscall_nr::{
    EXIT_STAT_EARLY_NOTICES, EXIT_STAT_EXIT_TEARDOWNS,
    EXIT_STAT_NOTICE_DROPS, EXIT_STAT_NOTICE_REFUSALS,
    EXIT_STAT_REUSE_TEARDOWNS,
};

/// The base page this image was built for: 4096, or the aarch64 granule `AZOS_PAGE_SIZE` gives at
/// build time. The kernel loads only images of its own granule, so it is the kernel's page size too.
pub const PAGE_SIZE: usize = match option_env!("AZOS_PAGE_SIZE") {
    None => 4096,
    Some(s) => parse_page_size(s.as_bytes()),
};

const fn parse_page_size(s: &[u8]) -> usize {
    let mut v = 0usize;
    let mut i = 0;
    while i < s.len() {
        assert!(s[i] >= b'0' && s[i] <= b'9', "AZOS_PAGE_SIZE must be a decimal byte count");
        v = v * 10 + (s[i] - b'0') as usize;
        i += 1;
    }
    assert!(v == 4096 || v == 16384 || v == 65536, "AZOS_PAGE_SIZE must be 4096, 16384 or 65536");
    v
}

// I/O and handles.

/// Largest single transfer the kernel takes ([`posix::file_read_typed`]); a short count is normal.
pub use azos_abi::syscall_nr::IO_MAX_BYTES;

/// Write `buf` to [`STDOUT`] or [`STDERR`] through the console handle; any other `stream` is
/// [`E_INVAL`]. Answers the clamped count ([`IO_MAX_BYTES`]), not the bytes the UART emitted.
pub fn console_write(stream: u64, buf: &[u8]) -> isize {
    if stream != STDOUT && stream != STDERR {
        return E_INVAL;
    }
    let h = console_cap();
    if h < 0 {
        return h;
    }
    invoke(h as u32, invoke_abi::LOG_CONSOLE_WRITE, [buf.as_ptr() as u64, buf.len() as u64, 0, 0]).0
}

/// The word of a typed pipe answer, as the handle calls below answer.
pub(crate) fn pipe_word<T>(r: Result<T, call_error::IoError>, ok: impl FnOnce(T) -> isize) -> isize {
    r.map_or_else(|e| -(e.code() as isize), ok)
}

/// Revoke a capability and release what it names: a `File`, `Socket` or `Endpoint` (the last `READ`
/// one of a served endpoint ends the service) or an I/O port range; other kinds are `CapKind`, a
/// second close `CapStale`. A pipe token gives up its end ([`pipe::close`]).
pub fn close_typed(cap: u32) -> isize {
    if pipe::is_token(cap) {
        return pipe_word(pipe::close(cap), |()| 0);
    }
    unsafe { syscall1(SYS_CAP_CLOSE, cap as u64) }
}

/// The close a dropped `Cap` makes: never a pipe token, so the bare call, its answer dropped.
#[no_mangle]
pub extern "Rust" fn azos_cap_close(raw: u32) {
    unsafe { syscall1(SYS_CAP_CLOSE, raw as u64) };
}

pub use azos_abi::error::Status;

/// Size of the name buffer [`posix::readdir_at`] takes; the kernel always writes all of it, zero-padded.
pub use azos_abi::syscall_nr::READDIR_NAME_BYTES;

/// Change the protection of this task's own pages (`DOMAIN_MPROTECT`).
pub fn mprotect(addr: u64, len: u64, prot: Prot) -> isize {
    domain_op(invoke_abi::DOMAIN_MPROTECT, [addr, len, prot.bits(), 0])
}

/// Name the word the calling thread's end clears and wakes (`DOMAIN_SET_CLEAR_TID`;
/// 0: none), as `thread::create`'s `ctid` does for a new thread.
pub fn set_clear_tid(addr: u64) -> isize {
    domain_op(invoke_abi::DOMAIN_SET_CLEAR_TID, [addr, 0, 0, 0])
}

/// Number of free physical pages (times [`PAGE_SIZE`] for bytes).
pub fn meminfo() -> Result<u64, call_error::DomainError> {
    match invoke(invoke_abi::DOMAIN_SELF.as_raw(), invoke_abi::DOMAIN_MEMINFO, [0; 4]).0 {
        r if r >= 0 => Ok(r as u64),
        r => Err(call_error::DomainError::from_word(r)),
    }
}

/// Byte count [`taskinfo`] writes.
pub use azos_abi::syscall_nr::TASKINFO_BYTES;

/// Facts about the calling task: tid, priority, voluntary and preempted switch counts (switches,
/// not calls), its hart and its parent. Writes [`TASKINFO_BYTES`] into `out`; `Invalid` if short.
pub fn taskinfo(out: &mut [u8]) -> Result<usize, call_error::DomainError> {
    match invoke(invoke_abi::DOMAIN_SELF.as_raw(), invoke_abi::DOMAIN_TASKINFO, [out.as_mut_ptr() as u64, out.len() as u64, 0, 0]).0 {
        r if r >= 0 => Ok(r as usize),
        r => Err(call_error::DomainError::from_word(r)),
    }
}

/// The `time` counter in ticks, not milliseconds: read in ring 3 when [`vdso_rdtime_native`], else
/// by `DOMAIN_UPTIME`, so a seccomp row keeps that op. Nanoseconds are [`vdso_now_ns`].
pub fn uptime() -> isize {
    if vdso_rdtime_native() {
        read_time_csr() as isize
    } else {
        uptime_ecall()
    }
}

/// `DOMAIN_UPTIME` always as a trap, for a caller measuring the trap itself.
pub fn uptime_ecall() -> isize {
    domain_op(invoke_abi::DOMAIN_UPTIME, [0; 4])
}

// Network.

/// The current IPv4 address as `u32::from_be_bytes(addr)`, the first octet most significant.
pub fn net_getip() -> isize {
    invoke(invoke_abi::DOMAIN_SELF.as_raw(), invoke_abi::DOMAIN_NET_GETIP, [0; 4]).0
}

/// A socket's kind and the address shape every socket call takes (both families).
pub use azos_abi::net::{SockAddr, SocketKind, SOCKADDR_LEN};

/// [`connect_typed`]'s deadline for "the stack's own handshake budget".
pub const NO_DEADLINE: u64 = u64::MAX;

/// Largest payload one [`send_typed`] transmits; a longer buffer is clamped, not refused.
pub const SOCK_SEND_MAX: usize = 1460;
/// Largest payload one [`recv_typed`] returns.
pub const SOCK_RECV_MAX: usize = 4096;

#[inline(always)]
fn addr_words(a: Option<&SockAddr>) -> (u64, u64) {
    a.map_or((0, 0), |a| (a as *const SockAddr as u64, SOCKADDR_LEN as u64))
}

/// Create a socket of `kind`, bound to `bind` when given, as a `Cap<Socket>` (`READ | WRITE`): the
/// handle, `-1` (no socket or address), `Invalid`, `Unsupported`, `Denied` or `TableFull`.
pub fn socket_typed(kind: SocketKind, bind: Option<&SockAddr>) -> isize {
    let (p, n) = addr_words(bind);
    invoke(invoke_abi::DOMAIN_SELF.as_raw(), invoke_abi::DOMAIN_SOCKET, [kind.word(), p, n, 0]).0
}

/// Connect a `Cap<Socket>` to `to` by `deadline_ns` (absolute; [`NO_DEADLINE`]: the stack's own),
/// else `TimedOut` (`Deadline` if already past). Needs `WRITE`: `Again` while contained.
pub fn connect_typed(cap: u32, to: &SockAddr, deadline_ns: u64) -> isize {
    let (p, n) = addr_words(Some(to));
    invoke(cap, invoke_abi::NODE_CONNECT, [p, n, deadline_ns, 0]).0
}

/// Send through a `Cap<Socket>`. Needs `WRITE`: `Again` while degraded mode is contained.
pub fn send_typed(cap: u32, buf: &[u8]) -> isize {
    invoke(cap, invoke_abi::NODE_SEND, [buf.as_ptr() as u64, buf.len() as u64, 0, 0]).0
}

/// Receive through a `Cap<Socket>` (`READ`) without blocking: nothing yet is `Again` on a datagram
/// socket (0 is an empty datagram) and 0 on a stream; a TCP stream that ended answers `Eof`.
pub fn recv_typed(cap: u32, buf: &mut [u8]) -> isize {
    invoke(cap, invoke_abi::NODE_RECV, [buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0]).0
}

/// Bind a `Cap<Socket>` to the local `addr`. Needs `WRITE`.
pub fn bind_typed(cap: u32, addr: &SockAddr) -> isize {
    let (p, n) = addr_words(Some(addr));
    invoke(cap, invoke_abi::NODE_BIND, [p, n, 0, 0]).0
}

/// Listen on a bound TCP `Cap<Socket>`. Needs `WRITE`.
pub fn listen_typed(cap: u32) -> isize {
    invoke(cap, invoke_abi::NODE_LISTEN, [0; 4]).0
}

/// Take one connection from a listening `Cap<Socket>` (`READ`) without blocking: a new socket handle
/// or `Again`. A ring's `OP_NET_ACCEPT` takes many per trap.
pub fn accept_typed(cap: u32) -> isize {
    invoke(cap, invoke_abi::NODE_ACCEPT, [0; 4]).0
}

/// Send `buf` to `to`, or to the connected peer for `None` (`WRITE`); an empty `buf` is an empty datagram.
pub fn sendto_typed(cap: u32, buf: &[u8], to: Option<&SockAddr>) -> isize {
    let p = to.map_or(0, |a| a as *const SockAddr as u64);
    invoke(cap, invoke_abi::NODE_SENDTO, [buf.as_ptr() as u64, buf.len() as u64, p, 0]).0
}

/// Receive into `buf` without blocking, the sender into `from` (`READ`); `Again` when nothing is queued.
pub fn recvfrom_typed(cap: u32, buf: &mut [u8], from: Option<&mut SockAddr>) -> isize {
    let p = from.map_or(0, |a| a as *mut SockAddr as u64);
    invoke(cap, invoke_abi::NODE_RECVFROM, [buf.as_mut_ptr() as u64, buf.len() as u64, p, 0]).0
}

/// Join the IPv4 multicast `group` on a UDP `Cap<Socket>` bound to the group's port (`WRITE`); its
/// close leaves it. `Invalid` outside 224.0.0.0/4 or inside 224.0.0.0/24, `Quota` past four groups,
/// `NoSpace` when the kernel's table is full.
pub fn mcast_join_typed(cap: u32, group: [u8; 4]) -> isize {
    invoke(cap, invoke_abi::NODE_MCAST_JOIN, [u32::from_be_bytes(group) as u64, 0, 0, 0]).0
}

/// Leave a group joined with [`mcast_join_typed`]; needs only a live capability.
pub fn mcast_leave_typed(cap: u32, group: [u8; 4]) -> isize {
    invoke(cap, invoke_abi::NODE_MCAST_LEAVE, [u32::from_be_bytes(group) as u64, 0, 0, 0]).0
}

/// Write a byte string to stdout.
pub fn print(s: &[u8]) {
    console_write(STDOUT, s);
}

/// Write a byte string and a newline to stdout in one call, so another task's output cannot land
/// between the line and its newline. A line of `MAX` bytes or more takes two calls.
pub fn println(s: &[u8]) {
    /// A log line's worth, on the stack for the call only.
    const MAX: usize = 256;
    if s.len() < MAX {
        let mut line = [0u8; MAX];
        line[..s.len()].copy_from_slice(s);
        line[s.len()] = b'\n';
        console_write(STDOUT, &line[..s.len() + 1]);
    } else {
        console_write(STDOUT, s);
        putchar(b'\n');
    }
}

// Supervision and capability lookup.

/// The component manager gives up the row whose task ran in the Domain `dead` names: the kernel
/// releases the endpoints held for its restart and records it. 0, `NotFound`, or the handle's refusal.
pub fn sup_give_up(dead: CapRef<'_, targets::Domain>) -> isize {
    domain_op(invoke_abi::DOMAIN_SUP_GIVE_UP, [u64::from(dead.raw()), 0, 0, 0])
}

/// The handle of a capability this task holds: `kind` a [`CapType`] raw value, `resource` what it
/// names (an IRQ line, a bus device). `NotFound` otherwise; it reads only this task's table.
pub fn cap_lookup(kind: u8, resource: u32) -> isize {
    unsafe { syscall4(SYS_CAP_INFO, 0, CAP_INFO_LOOKUP, kind as u64, resource as u64) }
}

/// This task's capability on `endpoint.<name>` with every right of `need` and none of `deny`: its
/// handle, `NotFound` when the row grants none, `CapStale` when the task does not hold the one granted.
pub fn cap_lookup_endpoint(name: &[u8], need: u8, deny: u8) -> isize {
    unsafe {
        syscall4(SYS_CAP_INFO, name.as_ptr() as u64, CAP_INFO_ENDPOINT, name.len() as u64, need as u64 | (deny as u64) << 8)
    }
}

/// This task's capability to the kernel-hosted interface `key` (`azos_devif::key`) carrying `badge`
/// (the row's resource, 0 for none), or `NotFound`. [`dev::lookup`] is its typed form.
pub(crate) fn cap_lookup_host(key: u16, badge: u32) -> isize {
    unsafe { syscall4(SYS_CAP_INFO, 0, CAP_INFO_LOOKUP, ty::ENDPOINT.raw() as u64, (key as u64) << 32 | badge as u64) }
}

/// The [`CapType`] a [`cap_lookup`] asks about: `cap_lookup(ty::IRQ.raw(), line)`.
pub use azos_abi::cap::{ty, CapKind, CapType};

/// The ops of every handle type, and the self handles.
pub use azos_abi::invoke as invoke_abi;

/// Invoke `op` on `handle` in the register form: words in `a2..a5`, the value back in `a0` and four
/// reply words in `a1..a4` (the words passed in when the op replies none). Its own `asm!` because
/// the replies land in argument registers, which `syscall6` declares as plain inputs.
#[inline(always)]
pub fn invoke(handle: u32, op: u16, w: [u64; 4]) -> (isize, [u64; 4]) {
    let opw = op as u64 | azos_abi::invoke::INVOKE_REGS;
    let ret: isize;
    let (r1, r2, r3, r4): (u64, u64, u64, u64);
    unsafe {
        #[cfg(target_arch = "riscv64")]
        asm!(
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_INVOKE),
            in("a7") SYS_INVOKE,
            inlateout("a0") handle as u64 => ret,
            inlateout("a1") opw => r1,
            inlateout("a2") w[0] => r2,
            inlateout("a3") w[1] => r3,
            inlateout("a4") w[2] => r4,
            inlateout("a5") w[3] => _,
            lateout("a6") _,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        asm!(
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_INVOKE),
            in("x8") SYS_INVOKE,
            inlateout("x0") handle as u64 => ret,
            inlateout("x1") opw => r1,
            inlateout("x2") w[0] => r2,
            inlateout("x3") w[1] => r3,
            inlateout("x4") w[2] => r4,
            inlateout("x5") w[3] => _,
            lateout("x6") _,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
            options(nostack),
        );
        // x86_64: a1..a6 come back in rdx rsi rdi r8 r9 r10 (the kernel's `SYSCALL_OUT`).
        #[cfg(target_arch = "x86_64")]
        asm!(
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_INVOKE),
            inlateout("rax") SYS_INVOKE as isize => ret,
            inlateout("rdi") handle as u64 => r3,
            inlateout("rsi") opw => r2,
            inlateout("rdx") w[0] => r1,
            inlateout("r10") w[1] => _,
            inlateout("r8") w[2] => r4,
            inlateout("r9") w[3] => _,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
            options(nostack),
        );
    }
    (ret, [r1, r2, r3, r4])
}

/// Invoke `op` on `handle` in the descriptor form: `*desc` carries the words in and the reply out.
pub fn invoke_desc(handle: u32, op: u16, desc: &mut MsgDesc) -> isize {
    // `a3..a5` must be zero: the descriptor form refuses anything else, and a three-argument call
    // would leave them to whatever the registers held.
    unsafe { syscall6(SYS_INVOKE, handle as u64, op as u64, desc as *mut MsgDesc as u64, 0, 0, 0) }
}

static CONSOLE_CAP: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// This task's console handle, looked up once (`NotFound` when it holds none).
fn console_cap() -> isize {
    use core::sync::atomic::Ordering;
    let h = CONSOLE_CAP.load(Ordering::Relaxed);
    if h != 0 {
        return h as isize;
    }
    let r = cap_lookup(ty::CONSOLE.raw(), 0);
    if r > 0 {
        CONSOLE_CAP.store(r as u32, Ordering::Relaxed);
    }
    r
}

pub use azos_abi::syscall_nr::{
    PORT_EVENT_CALLS, PORT_EVENT_CALL_NOTICE, PORT_EVENT_CODE_OFFSET, PORT_EVENT_DOORBELL, PORT_EVENT_IRQ,
    PORT_EVENT_NO_SENDERS, PORT_EVENT_RING, PORT_EVENT_PRESSURE, PORT_EVENT_SOURCE_GONE, PORT_EVENT_TIMER,
    PORT_EVENT_LAZY, PORT_SRC_CALLS, PORT_SRC_DOMAIN, PORT_SRC_DOORBELL, PORT_SRC_ENDPOINT, PORT_SRC_IRQ, PORT_SRC_LAZY, PORT_SRC_PRESSURE,
    PORT_SRC_RING, PORT_SRC_TIMER,
};

// Fast-path IPC, the typed calls of `ipc`: each has its own `asm!` because its results land in
// argument registers that must be declared `lateout`. x86_64 returns a1..a6 in rdx rsi rdi r8 r9 r10.

/// Pre-loaded into `a1` before an accept and looked for on return: a TID is a
/// `u32` widened to 64 bits, so a delivered `a1` is never `u64::MAX`.
pub(crate) const FAST_ACCEPT_SENTINEL: u64 = u64::MAX;

/// The register-form call (`SYS_IPC_CALL`, `a1 = 0`): `a2..a5` the words.
/// a0 and the reply's words, `[a0, a1, a2, a3]`.
#[inline(always)]
pub(crate) fn fast_call_regs(endpoint: u32, words: [u64; 4]) -> (isize, [u64; 4]) {
    let ret: isize;
    let r1: u64;
    let r2: u64;
    let r3: u64;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        asm!(
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_IPC_CALL),
            in("a7") SYS_IPC_CALL,
            inlateout("a0") endpoint as u64 => ret,
            inlateout("a1") 0u64 => r1,
            inlateout("a2") words[0] => r2,
            inlateout("a3") words[1] => r3,
            inlateout("a4") words[2] => _,
            inlateout("a5") words[3] => _,
            // The kernel writes `a6` on every `SyscallOut` arm.
            lateout("a6") _,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        asm!(
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_IPC_CALL),
            in("x8") SYS_IPC_CALL,
            inlateout("x0") endpoint as u64 => ret,
            inlateout("x1") 0u64 => r1,
            inlateout("x2") words[0] => r2,
            inlateout("x3") words[1] => r3,
            inlateout("x4") words[2] => _,
            inlateout("x5") words[3] => _,
            lateout("x6") _,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
            options(nostack),
        );
        #[cfg(target_arch = "x86_64")]
        asm!(
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_IPC_CALL),
            inlateout("rax") SYS_IPC_CALL as isize => ret,
            inlateout("rdi") endpoint as u64 => r3,
            inlateout("rsi") 0u64 => r2,
            inlateout("rdx") words[0] => r1,
            inlateout("r10") words[1] => _,
            inlateout("r8") words[2] => _,
            inlateout("r9") words[3] => _,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
            options(nostack),
        );
    }
    (ret, [ret as u64, r1, r2, r3])
}

/// The register-form accept (`a0 = 0`): a0 the handle or -1, a1 the caller or the sentinel, a2..a5
/// the words, a6 the handle a moved capability took.
#[inline(always)]
pub(crate) fn fast_accept_regs() -> (isize, u64, [u64; 4], u64) {
    let ret: isize;
    let caller: u64;
    let w0: u64;
    let w1: u64;
    let w2: u64;
    let w3: u64;
    let moved: u64;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        asm!(
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_IPC_ACCEPT),
            in("a7") SYS_IPC_ACCEPT,
            inlateout("a0") 0u64 => ret,
            inlateout("a1") FAST_ACCEPT_SENTINEL => caller,
            lateout("a2") w0,
            lateout("a3") w1,
            lateout("a4") w2,
            lateout("a5") w3,
            // a6 = the handle a moved capability took in THIS task's table, or 0.
            lateout("a6") moved,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        asm!(
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_IPC_ACCEPT),
            in("x8") SYS_IPC_ACCEPT,
            inlateout("x0") 0u64 => ret,
            inlateout("x1") FAST_ACCEPT_SENTINEL => caller,
            lateout("x2") w0,
            lateout("x3") w1,
            lateout("x4") w2,
            lateout("x5") w3,
            lateout("x6") moved,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
            options(nostack),
        );
        #[cfg(target_arch = "x86_64")]
        asm!(
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_IPC_ACCEPT),
            inlateout("rax") SYS_IPC_ACCEPT as isize => ret,
            inlateout("rsi") FAST_ACCEPT_SENTINEL => w0,
            lateout("rdx") caller,
            inlateout("rdi") 0u64 => w1,
            lateout("r8") w2,
            lateout("r9") w3,
            lateout("r10") moved,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
            options(nostack),
        );
    }
    (ret, caller, [w0, w1, w2, w3], moved)
}

/// `SYS_IPC_REPLY_ACCEPT`: the reply `words` to `handle`, then the accept;
/// the results as [`fast_accept_regs`]'s.
#[inline(always)]
pub(crate) fn fast_reply_accept_regs(handle: u64, words: [u64; 4]) -> (isize, u64, [u64; 4], u64) {
    let ret: u64;
    let caller: u64;
    let w0: u64;
    let w1: u64;
    let w2: u64;
    let w3: u64;
    let moved: u64;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        asm!(
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_IPC_REPLY_ACCEPT),
            in("a7") SYS_IPC_REPLY_ACCEPT,
            inlateout("a0") handle => ret,
            inlateout("a1") FAST_ACCEPT_SENTINEL => caller,
            inlateout("a2") words[0] => w0,
            inlateout("a3") words[1] => w1,
            inlateout("a4") words[2] => w2,
            inlateout("a5") words[3] => w3,
            // a6 is read, not discarded: a moved capability reaches a looping server here, and
            // dropping it would leak authority.
            lateout("a6") moved,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        asm!(
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_IPC_REPLY_ACCEPT),
            in("x8") SYS_IPC_REPLY_ACCEPT,
            inlateout("x0") handle => ret,
            inlateout("x1") FAST_ACCEPT_SENTINEL => caller,
            inlateout("x2") words[0] => w0,
            inlateout("x3") words[1] => w1,
            inlateout("x4") words[2] => w2,
            inlateout("x5") words[3] => w3,
            lateout("x6") moved,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
            options(nostack),
        );
        #[cfg(target_arch = "x86_64")]
        asm!(
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_IPC_REPLY_ACCEPT),
            inlateout("rax") SYS_IPC_REPLY_ACCEPT => ret,
            inlateout("rdi") handle => w1,
            inlateout("rsi") FAST_ACCEPT_SENTINEL => w0,
            inlateout("rdx") words[0] => caller,
            inlateout("r10") words[1] => moved,
            inlateout("r8") words[2] => w2,
            inlateout("r9") words[3] => w3,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
            options(nostack),
        );
    }
    (ret as isize, caller, [w0, w1, w2, w3], moved)
}

// Shared memory.

/// Shared-memory access mode for [`shm_create_typed`]. Read-only.
pub const SHM_RO: u64 = 0;
/// Shared-memory access mode for [`shm_create_typed`]. Read-write.
pub const SHM_RW: u64 = 1;

/// Create a MemObj of `pages` pages as a `Cap<Shm>`: `perms` is [`SHM_RO`] or [`SHM_RW`], with the
/// `SYS_MO_CREATE` fields of `azos_abi` (attributes, copy-on-write clone). The handle or `-Status`;
/// a full cap table rolls the region back.
pub fn shm_create_typed(pages: u64, perms: u64) -> isize {
    unsafe { syscall2(SYS_MO_CREATE, pages, perms) }
}

/// Bytes written by [`shm_acquire_typed`]: `page_count u32 LE`, `perms u8`
/// (0 = RO, 1 = RW), 3 bytes of padding.
pub const SHM_INFO_BYTES: usize = 8;

/// Take a reference on a `Cap<Shm>`'s region and read its geometry into `out` (`READ`); given back by
/// [`shm_release_typed`].
pub fn shm_acquire_typed(cap: u32, out: &mut [u8]) -> isize {
    if out.len() < SHM_INFO_BYTES {
        return E_INVAL;
    }
    invoke(cap, invoke_abi::MEMOBJ_ACQUIRE, [out.as_mut_ptr() as u64, 0, 0, 0]).0
}

/// Map a `Cap<Shm>`'s region and answer its address (`READ`, and `WRITE` for a read-write region,
/// mapped writable exactly then). `Again` for a read-write region under containment, `Busy` when
/// already mapped here, `BadHandle` when the region has no room for a holder, `NoMemory` (the
/// reference then stays booked until exit).
pub fn shm_map_typed(cap: u32) -> isize {
    // `a1 = 0` selects the map; the kernel reads it.
    unsafe { syscall2(SYS_MO_MAP, cap as u64, 0) }
}

/// Map the kernel's introspection region `key` (`SHM_INSPECT_PUBLIC` or `_ADMIN`) read-only: its
/// address and size, or the first refusal (no such capability, the acquire or the map).
pub fn inspect_map(key: u32) -> Result<(*const u8, usize), isize> {
    let cap = cap_lookup(ty::SHM.raw(), key);
    if cap < 0 {
        return Err(cap);
    }
    let mut info = [0u8; SHM_INFO_BYTES];
    let rc = shm_acquire_typed(cap as u32, &mut info);
    if rc < 0 {
        return Err(rc);
    }
    let pages = u32::from_le_bytes([info[0], info[1], info[2], info[3]]) as usize;
    let va = shm_map_typed(cap as u32);
    if va <= 0 {
        return Err(va);
    }
    Ok((va as *const u8, pages * PAGE_SIZE))
}

/// Give back a `Cap<Shm>` (`READ`): unmap it here, drop every reference this task holds on the region
/// and revoke the capability. A second call answers `CapStale`.
pub fn shm_release_typed(cap: u32) -> isize {
    unsafe { syscall3(SYS_MO_UNMAP, cap as u64, 0, 0) }
}

/// Give up the pipe `ends` this process holds on a `Cap<Shm>`'s region (`MEMOBJ_END_DROP`); the
/// kernel wakes the peers when an end loses its last holder.
pub(crate) fn shm_end_drop_typed(cap: u32, ends: u64) -> isize {
    invoke(cap, invoke_abi::MEMOBJ_END_DROP, [ends, 0, 0, 0]).0
}

// The user shell's calls and the process startup.

pub use azos_abi::ushell::{
    SpawnReq, Move, Role, RoleEntry, Shape, StartupBlock, MOVE_F_OFFER, MOVE_KIND_ENDPOINT, MOVE_KIND_HANDLE,
    SPAWN_F_DIE_WITH_PARENT, SPAWN_F_CONSOLE_IN, SPAWN_F_DOMAIN_CAP,
    KILL_REQUEST, KILL_FORCE, KILL_SUBTREE, StopReason, CONSOLE_WAIT_FOREVER, SPAWN_REQ_VERSION,
};

/// What a process knows about itself: its startup block, set once before any thread runs.
struct ProcState {
    startup: Option<StartupBlock>,
}

struct ProcCell(core::cell::UnsafeCell<ProcState>);
// SAFETY: `startup` is written once by `startup_init` before any thread exists, then only read.
unsafe impl Sync for ProcCell {}

static PROC: ProcCell = ProcCell(core::cell::UnsafeCell::new(ProcState { startup: None }));

fn proc_state() -> &'static mut ProcState {
    // SAFETY: see `ProcCell`; no reference outlives the call that takes it.
    unsafe { &mut *PROC.0.get() }
}

/// Read the startup block `SYS_SPAWN_EX` left (`a1` of `_start`), first thing in `_start`; 0 or an
/// invalid block leaves the defaults. Whether a block was taken.
pub fn startup_init(a1: usize) -> bool {
    if a1 == 0 || a1 % 8 != 0 {
        return false;
    }
    // SAFETY: the kernel wrote the block at `a1` on this process's stack, above its start sp.
    let raw = unsafe { core::slice::from_raw_parts(a1 as *const u8, azos_abi::ushell::STARTUP_BLOCK_SIZE) };
    let Some(sb) = StartupBlock::from_bytes(raw).filter(|b| b.validate()) else { return false };
    let p = proc_state();
    // A pipe end arrives as a `Cap<Shm>` and becomes a token.
    let mut roles = sb.roles;
    pipe::adopt_startup(&mut roles);
    p.startup = Some(StartupBlock { roles, ..sb });
    true
}

fn startup_blob(ptr: u64, len: u32) -> &'static [u8] {
    if ptr == 0 || len == 0 {
        return &[];
    }
    // SAFETY: pointer and length come from the validated block the kernel laid on this stack.
    unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) }
}

/// Number of arguments (0 without a startup block).
pub fn argc() -> usize {
    proc_state().startup.map_or(0, |b| b.argc as usize)
}

/// Argument `i` (`arg(0)` is the name the program was run by).
pub fn arg(i: usize) -> Option<&'static [u8]> {
    let b = proc_state().startup?;
    cstr_at(startup_blob(b.argv, b.argv_bytes), i)
}

/// The spawner's value for `key` in the startup block's `KEY=VALUE` list (relibc builds `environ`
/// from [`env_at`]).
pub fn config(key: &[u8]) -> Option<&'static [u8]> {
    let b = proc_state().startup?;
    env_lookup(startup_blob(b.env, b.env_bytes), key)
}

/// Environment string `i` (`KEY=VALUE`).
pub fn env_at(i: usize) -> Option<&'static [u8]> {
    let b = proc_state().startup?;
    cstr_at(startup_blob(b.env, b.env_bytes), i)
}

/// Where the spawner started this process, a path beneath its root; `/` if none ([`fs::here`]).
pub(crate) fn start_place() -> &'static [u8] {
    match proc_state().startup {
        Some(b) if b.cwd != 0 => startup_blob(b.cwd, b.cwd_bytes),
        _ => b"/",
    }
}

/// The slot lent to this process as `role` (a pipe already a token), `None` without one.
pub(crate) fn startup_role(role: Role) -> Option<RoleEntry> {
    proc_state().startup?.role(role)
}

/// The startup block's roles (pipes already tokens), `None` without a block.
pub(crate) fn startup_roles() -> Option<&'static [RoleEntry; azos_abi::ushell::STARTUP_ROLES]> {
    proc_state().startup.as_ref().map(|b| &b.roles)
}

/// Start the image at `path` under the launch grant (`SYS_SPAWN_EX`); `req` carries arguments,
/// environment, cwd and moves, valid for the call, and with `SPAWN_F_DOMAIN_CAP` gets the child's
/// Domain handle back. The child's TID or a negative status.
pub fn spawn_ex(launch: azos_abi::cap::CapRef<'_, azos_abi::cap::targets::Launch>, path: &[u8], req: Option<&mut SpawnReq>) -> isize {
    if !has_nul(path) {
        return E_INVAL;
    }
    let r = req.map_or(0, |r| r as *mut SpawnReq as u64);
    unsafe { syscall3(SYS_SPAWN_EX, launch.raw() as u64, r, path.as_ptr() as u64) }
}

/// Wait for console input or a child's exit: bytes read, 0 on timeout, `E_INTR` for an exit notice
/// or stop request, `Busy` when another task owns the input. An empty `buf` waits only for an exit.
pub fn console_wait(buf: &mut [u8], timeout_ns: u64) -> isize {
    let h = console_cap();
    if h < 0 {
        return h;
    }
    invoke(h as u32, invoke_abi::LOG_CONSOLE_WAIT, [buf.as_mut_ptr() as u64, buf.len() as u64, timeout_ns, 0]).0
}

/// Ask the Domain `domain` (`WRITE`) to stop (`SYS_STOP`): `how` `KILL_REQUEST` or `KILL_FORCE`,
/// `flags` `KILL_SUBTREE` or 0. Tasks told, or `CapStale`, `Unsupported`.
pub fn domain_stop(domain: u32, how: u64, reason: StopReason, flags: u64) -> isize {
    unsafe { syscall5(SYS_STOP, domain as u64, how, u64::from(reason.word()), flags, 0) }
}

/// A handle (`READ | WRITE`) to the Domain of child `tid`, forked or adopted, for a host of a foreign
/// program only (`Invalid` otherwise). `NoTask`, `Denied` once handed out, or `Unsupported`.
pub fn domain_child_cap(tid: u32) -> isize {
    domain_op(invoke_abi::DOMAIN_CHILD_CAP, [tid as u64, 0, 0, 0])
}

/// The power family's operations and limits (`POWER_OP_*`).
pub use azos_abi::power;

/// The kernel tracer's operations, classes and event ids.
pub use azos_abi::trace as trace_abi;

/// The kernel tracer's control: `LOG_TRACE_*` `op` with `arg` on the tracer's `Log` handle `cap`;
/// its value, or `Unsupported` (tracer compiled out), `CapPerms`.
pub fn trace_ctl(cap: u32, op: u16, arg: u64) -> isize {
    invoke(cap, op, [arg, 0, 0, 0]).0
}

/// The descriptor of the call family's descriptor form.
pub use azos_abi::ipc_msg::{self as ipc_msg_abi, CapDesc, MsgDesc};

/// Mint a copy of the unbadged endpoint `ep` with `badge` and `rights`, lapsing at `expiry_ns`
/// (absolute MONO ns, 0 none): the new handle or a capability error.
pub fn cap_derive(ep: u32, rights: u16, badge: u32, expiry_ns: u64) -> isize {
    unsafe { syscall4(SYS_CAP_DERIVE, ep as u64, rights as u64, badge as u64, expiry_ns) }
}

/// [`cap_derive`] with `caveats` (`(kind, argument)`, at most [`invoke_abi::ENDPOINT_DERIVE_CAVEATS_MAX`])
/// added after the source's. `Invalid` for too many, `CapPerms` for an unknown kind.
pub fn endpoint_derive(ep: u32, rights: u8, badge: u32, expiry_ns: u64, caveats: &[(u8, u64)]) -> isize {
    if caveats.len() > invoke_abi::ENDPOINT_DERIVE_CAVEATS_MAX {
        return E_INVAL;
    }
    // Seven words, past the register form: rights, count and badge; deadline; kinds; arguments.
    let mut d = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, n_words: 7, ..MsgDesc::default() };
    d.words[0] = rights as u64 | (caveats.len() as u64) << 8 | (badge as u64) << 32;
    d.words[1] = expiry_ns;
    for (i, &(kind, arg)) in caveats.iter().enumerate() {
        d.words[2] |= (kind as u64) << (8 * i);
        d.words[3 + i] = arg;
    }
    invoke_desc(ep, invoke_abi::ENDPOINT_DERIVE, &mut d)
}

/// What a held handle is (`SYS_CAP_INFO`, `CAP_INFO_QUERY`): its type, rights,
/// badge and expiry. `Err` is a negative capability error (`CapStale`).
pub fn cap_info(handle: u32) -> Result<CapInfo, isize> {
    let ret: isize;
    let (badge, expiry): (u64, u64);
    unsafe {
        #[cfg(target_arch = "riscv64")]
        asm!(
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_CAP_INFO),
            in("a7") SYS_CAP_INFO,
            inlateout("a0") handle as u64 => ret,
            inlateout("a1") CAP_INFO_QUERY => badge,
            inlateout("a2") 0u64 => expiry,
            inlateout("a3") 0u64 => _,
            lateout("a4") _, lateout("a5") _, lateout("a6") _,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        asm!(
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_CAP_INFO),
            in("x8") SYS_CAP_INFO,
            inlateout("x0") handle as u64 => ret,
            inlateout("x1") CAP_INFO_QUERY => badge,
            inlateout("x2") 0u64 => expiry,
            inlateout("x3") 0u64 => _,
            lateout("x4") _, lateout("x5") _, lateout("x6") _,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
            options(nostack),
        );
        // x86_64: a1..a6 come back in rdx rsi rdi r8 r9 r10.
        #[cfg(target_arch = "x86_64")]
        asm!(
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_CAP_INFO),
            inlateout("rax") SYS_CAP_INFO as isize => ret,
            inlateout("rdi") handle as u64 => _,
            inlateout("rsi") CAP_INFO_QUERY => expiry,
            inlateout("rdx") 0u64 => badge,
            inlateout("r10") 0u64 => _,
            lateout("r8") _, lateout("r9") _,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
            options(nostack),
        );
    }
    if ret < 0 {
        return Err(ret);
    }
    Ok(CapInfo { ty: (ret & 0xFF) as u8, rights: ((ret >> 8) as u8) & azos_abi::cap::CapPerms::ALL.bits(), badge: badge as u32, expiry_ns: expiry })
}

/// The answer of [`cap_info`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapInfo {
    /// The raw `CapType` (`azos_abi::cap::ty`).
    pub ty: u8,
    /// The rights (`CapPerms` bits).
    pub rights: u8,
    /// The badge a derived endpoint copy carries; 0 for none.
    pub badge: u32,
    /// Absolute ns on the MONO clock the capability lapses at; 0 for never.
    pub expiry_ns: u64,
}

/// The flight, behavior, config and OTA families' operations and limits.
pub use azos_abi::families;

/// Check module FILE bytes `module` against the kernel's digest table under the 8.3 `name`: a
/// one-shot token for [`module_map_x`], `Refused`, or `Unsupported` without a module loader.
pub fn module_verify(module: &[u8], name: &[u8]) -> isize {
    domain_op(invoke_abi::DOMAIN_MODULE_VERIFY, [
        module.as_ptr() as u64, module.len() as u64, name.as_ptr() as u64, name.len() as u64,
    ])
}

/// Turn the caller's relocated module text at `addr` (page-aligned, its own anonymous memory) from
/// read-write to read-execute, consuming `token`. 0, `Refused` or `Invalid`.
pub fn module_map_x(token: u64, addr: u64, len: u64) -> isize {
    domain_op(invoke_abi::DOMAIN_MODULE_MAP_X, [token, addr, len, 0])
}

/// The foreign-ABI family (`azos_abi::foreign`).
pub use azos_abi::foreign as foreign_abi;

/// Register the calling thread's foreign-ABI trap entry (`SYS_FOREIGN_ENTRY`);
/// 0 withdraws it. 0 or a negative errno.
pub fn foreign_entry(entry: u64) -> i64 {
    unsafe { syscall2(SYS_FOREIGN_ENTRY, entry, 0) as i64 }
}

/// Copy the calling process for a hosted foreign `fork`: 0 in the child, its id in the parent. Only
/// a thread with a foreign entry may ask; a native program uses [`spawn_ex`].
pub fn foreign_fork() -> isize {
    let r = unsafe { syscall0(SYS_FOREIGN_FORK) };
    if r == 0 {
        pipe::forget_owner();
    }
    r
}

/// Hand the calling thread back to its foreign program with `frame`; returns only on failure.
/// # Safety
/// The kernel restores every register of `frame`: the caller answers for its pc and sp.
pub unsafe fn foreign_resume(frame: *const foreign_abi::ForeignFrame) -> i64 {
    unsafe { syscall1(SYS_FOREIGN_RESUME, frame as u64) as i64 }
}
}
