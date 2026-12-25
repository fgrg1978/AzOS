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
#[path = "../../rt-core/src/checked.rs"]
mod checked;
#[cfg(target_arch = "riscv32")]
pub use checked::{invoke_args, invoke_name, invoke_reads, invoke_values, invoke_writes, Name};
#[cfg(target_arch = "riscv32")]
pub use rv32::*;
#[cfg(target_arch = "riscv32")]
use rv32::{invoke_desc, syscall1, syscall2, syscall3, syscall4, syscall5, syscall6, syscall_replies};
#[cfg(not(target_arch = "riscv32"))]
use azos_rt_core::{syscall0, syscall1, syscall2, syscall3, syscall4, syscall5, syscall6, syscall_replies};

macro_rules! word64 {
    ($($item:item)*) => { $( #[cfg(not(target_arch = "riscv32"))] $item )* };
}

// The process entry the target spec names (`-e _azos_entry`). `std` programs take it from
// stdrt (`--cfg azos_std`); here it reaches `_start` with the kernel's first two argument registers intact; before `_start`, `entry_init` takes the startup block in the second and the tagged seed slot in the third.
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
    keep = sym entry_init,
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
    keep = sym entry_init,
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
    keep = sym entry_init,
);

/// What `_azos_entry` runs before `_start`: the vDSO base first, which every call and the seed's generation read.
/// # Safety
/// As [`rand::init`]: once, by the entry, with the registers the kernel started the image with.
#[cfg(all(target_os = "azos", not(azos_std), not(target_arch = "riscv32")))]
unsafe extern "C" fn entry_init(seed: usize, startup: usize) {
    // SAFETY: the caller's contract.
    unsafe {
        adopt_vdso(startup);
        rand::init(seed)
    }
}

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
pub use lock::{Claim, Lock, LockGuard};

#[cfg(not(target_arch = "riscv32"))]
pub mod dev;

// The typed calls: free functions over `Cap<T>` answering the call family's error (`azos_abi::call_error`).
pub mod caps;
#[cfg(not(target_arch = "riscv32"))]
pub mod device;
pub mod domain;
pub mod spawn;
pub mod swap;
#[cfg(not(target_arch = "riscv32"))]
pub mod fs;
#[cfg(not(target_arch = "riscv32"))]
pub mod ipc;
pub mod mem;
#[cfg(all(not(target_arch = "riscv32"), feature = "input-wire"))]
pub mod input_map;
#[cfg(not(target_arch = "riscv32"))]
pub mod net;
#[cfg(not(target_arch = "riscv32"))]
pub mod module;
#[cfg(not(target_arch = "riscv32"))]
pub mod pi;
#[cfg(not(target_arch = "riscv32"))]
pub mod port;
#[cfg(not(target_arch = "riscv32"))]
pub mod ring;
pub mod sched;
#[cfg(not(target_arch = "riscv32"))]
mod task_page;
#[cfg(not(target_arch = "riscv32"))]
pub use task_page::{TaskPage, VdsoSensorValue, VdsoTaskCounters};
#[cfg(not(target_arch = "riscv32"))]
pub mod thread;
pub mod time;
pub use azos_abi::call_error;
pub use azos_abi::cap::{rights, targets, Cap, CapPerms, CapRef, CapTarget, DirRights, HandleWord};
#[cfg(not(target_arch = "riscv32"))]
pub use azos_abi::fs::{NodeKind, OpenFlags, Stat};
#[cfg(not(target_arch = "riscv32"))]
pub use azos_abi::mem::{MapFlags, Prot};
#[cfg(not(target_arch = "riscv32"))]
pub use net::{SockAddr, SocketKind, NO_DEADLINE, SOCKADDR_LEN, SOCK_RECV_MAX};

word64! {
pub mod rand;

/// `#[main]` and `#[test]`; import this crate as `azos` to write `#[azos::main]`.
pub use azos_libsys_macros::{main, test};
// The shm rings (`azos_rings::region`), at this crate's root.
pub use azos_rings::region::*;

use core::sync::atomic::AtomicU32;

use azos_abi::syscall_nr::CAP_INFO_LOOKUP;
use azos_abi::syscall_nr::{
    SYS_EXIT,
    SYS_YIELD,
    SYS_THREAD_EXIT, SYS_FUTEX_WAIT, SYS_FUTEX_WAKE,
    SYS_CAP_INFO, SYS_CAP_CLOSE,
    SYS_IPC_CALL, SYS_IPC_ACCEPT,
    SYS_IPC_REPLY_ACCEPT,
    SYS_SLEEP_UNTIL, SLEEP_RELATIVE,
};

// The board's own sensors by instance: the badge of a `sensor.<n>` endpoint (`dev::lookup(key::SENSOR, n)`)
pub const SENSOR_INSTANCE_IMU: u64 = azos_devif::sensor::instance::IMU as u64;
pub const SENSOR_INSTANCE_ODOM: u64 = azos_devif::sensor::instance::ODOM as u64;
pub const SENSOR_INSTANCE_ENCODER: u64 = azos_devif::sensor::instance::ENCODER as u64;
pub const SENSOR_INSTANCE_RANGE: u64 = azos_devif::sensor::instance::RANGE as u64;
pub const SENSOR_INSTANCE_BATTERY: u64 = azos_devif::sensor::instance::BATTERY as u64;
pub const SENSOR_INSTANCE_GPS: u64 = azos_devif::sensor::instance::GPS as u64;
pub const SENSOR_INSTANCE_LIDAR: u64 = azos_devif::sensor::instance::LIDAR as u64;
pub const SENSOR_INSTANCE_GPIO_FLAGS: u64 = azos_devif::sensor::instance::FLAGS as u64;
pub const SENSOR_INSTANCE_CAMERA: u64 = azos_devif::sensor::instance::CAMERA as u64;
pub const SENSOR_INSTANCE_POWER: u64 = azos_devif::sensor::instance::POWER as u64;

/// The filter profiles of [`domain::filter`].
pub use azos_abi::invoke::{PROFILE_MINIMAL, PROFILE_UNRESTRICTED};

/// The vDSO page's address in this process, from its startup block; its system-call entries are `azos_abi::vdso::syscall_entry`.
pub use azos_abi::vdso::user_base as vdso_user_base;

/// `page` on a page of this reader's layout major, else `fallback`: the gate of every reader of a fixed word.
#[inline(always)]
fn gate<T>(page: impl FnOnce() -> T, fallback: impl FnOnce() -> T) -> T {
    pure::on_page(vdso_layout_version(), page, fallback)
}

/// The monotonic uptime tick counter from the vDSO page, with no trap; 0 when the page has bad magic or
/// is of another layout major (no call returns ticks without the frequency).
/// # Safety
/// Faults where the kernel mapped no page at [`vdso_user_base`]: no software fallback can catch that.
pub fn vdso_uptime_ticks() -> u64 {
    // Offset 16; offset 8 is the seqlock counter, which also looks monotonic.
    gate(|| unsafe { vdso_read_u64(16) }, || 0)
}

/// Read the uptime in milliseconds from the vDSO page without issuing an ecall; on a page of another
/// layout major, from the call.
pub fn vdso_uptime_ms() -> u64 {
    gate(|| unsafe { vdso_read_u64(24) }, || uptime_ecall() / 1_000_000) // uptime_ms at byte offset 24
}

/// Rate of the kernel's clock in Hz ([`uptime`]'s unit), or 0 when the kernel publishes none or the page is of another layout major.
/// Not the rate of the counter an instruction reads: that is [`vdso_counter_hz`].
pub fn vdso_timebase_hz() -> u64 {
    gate(page_timebase_hz, || 0)
}

/// Rate in Hz of the counter ring 3 reads itself (`rdtime`, `cntvct_el0`, `rdtsc`), or 0 where the page gives it no counter.
pub fn vdso_counter_hz() -> u64 {
    // SAFETY: the page is mapped at the base for every user task; the word lies in it.
    gate(|| azos_abi::time::counter_hz(page_timebase_hz(), unsafe { vdso_read_u64(azos_abi::vdso::VDSO_COUNTER_MULT_OFFSET) }), || 0)
}

fn page_timebase_hz() -> u64 {
    unsafe { vdso_read_u64(32) } // timebase_hz at byte offset 32
}

/// Exact monotonic nanoseconds with no trap: the counter read in ring 3 scaled by the published
/// frequency ([`vdso_uptime_ms`] moves only per tick). 0 when the page publishes no frequency.
pub fn vdso_now_ns() -> u64 {
    if pure::layout_served(vdso_layout_version()) { page_now_ns() } else { uptime_ecall() }
}

/// [`vdso_now_ns`] on a page whose layout major is this reader's.
fn page_now_ns() -> u64 {
    let hz = page_timebase_hz();
    if hz == 0 { return 0; }
    match native_ticks_page() {
        Some(t) => ticks_to_ns(t, hz),
        None => uptime_ecall(),
    }
}

/// The real, TAI and boot offsets from the vDSO page, under their own seqlock; all zero without a page.
pub fn vdso_clock_offsets() -> ClockOffsets {
    // SAFETY: the vDSO page is mapped (magic checked in `page_clock_offsets`); both clock blocks fit in it.
    unsafe {
        pure::page_clock_offsets(
            core::ptr::read_volatile(vdso_user_base() as *const u32),
            &*((vdso_user_base() + azos_abi::vdso::VDSO_CLOCK_WORDS_OFFSET) as *const ClockWords),
            &*((vdso_user_base() + azos_abi::vdso::VDSO_CLOCK2_OFFSET) as *const ClockRateWords),
        )
    }
}

/// Now in ns on clock `id`, no trap: [`vdso_now_ns`] plus the published `REAL`, `TAI` or `BOOT` offset
/// (zero until the wall clock is set); other reserved ids are [`ClockError::Unsupported`]. On a page of
/// another layout major the monotonic clock is read through the call and the others are `Unsupported`.
pub fn clock_now(id: ClockId) -> Result<u64, ClockError> {
    pure::clock_now_checked(id, vdso_layout_version(), page_now_ns, uptime_ecall, vdso_clock_offsets)
}

/// The clock's ticks read in ring 3 and scaled as the page says; `None` where the kernel must be asked.
#[inline(always)]
fn native_ticks() -> Option<u64> {
    gate(native_ticks_page, || None)
}

/// [`native_ticks`] on a page whose layout major is this reader's.
#[inline(always)]
fn native_ticks_page() -> Option<u64> {
    // aarch64: `cntvct_el0` is always EL0-readable; the vDSO flag is a statement of the others.
    if !cfg!(target_arch = "aarch64") && !page_rdtime_native() {
        return None;
    }
    // SAFETY: the page is mapped at the base for every user task; both word blocks lie in it.
    let (clock, scale) = unsafe {
        (
            &*((vdso_user_base() + azos_abi::vdso::VDSO_CLOCK_WORDS_OFFSET) as *const ClockWords),
            &*((vdso_user_base() + azos_abi::vdso::VDSO_COUNTER_BASE_OFFSET) as *const azos_abi::time::CounterWords),
        )
    };
    azos_abi::time::counter_ticks(clock, scale, counter)
}

/// The counter ring 3 reads: `rdtime` (riscv64), `cntvct_el0` (aarch64) or the TSC (x86_64).
#[inline(always)]
fn counter() -> u64 {
    let c: u64;
    #[cfg(target_arch = "riscv64")]
    unsafe { core::arch::asm!("rdtime {}", out(reg) c, options(nomem, nostack)); }
    #[cfg(target_arch = "aarch64")]
    // The `isb` orders the read after earlier instructions, as in the kernel's clock.
    unsafe { core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) c, options(nostack, preserves_flags)); }
    // `CR4.TSD` is clear, so `rdtsc` runs in ring 3.
    #[cfg(target_arch = "x86_64")]
    {
        let (lo, hi): (u32, u32);
        unsafe { core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack)); }
        c = ((hi as u64) << 32) | lo as u64;
    }
    c
}

/// Does the kernel say the `time` CSR reads without a trap here (vDSO `flags` bit 0, its boot probe)?
pub fn vdso_rdtime_native() -> bool {
    // Written before any user task, but it can go clear later (x86_64 TSC demoted): read every call.
    gate(page_rdtime_native, || false)
}

fn page_rdtime_native() -> bool {
    // SAFETY: the page at the base is mapped (or zero-filled); both words are plain u32 reads.
    unsafe { rdtime_is_native(vdso_read_u32(0), vdso_read_u32(12)) }
}

/// The CPU capabilities ring 3 may use ([`hwcap`]`::HWCAP_*`), the AT_HWCAP analogue; 0 without a vDSO page
/// or on a page of another layout major (no extension is claimed from a word at an unknown offset).
pub fn vdso_hwcap() -> u64 {
    // SAFETY: the page at the base is mapped (or zero-filled); the magic gates the read.
    gate(
        || unsafe {
            if vdso_read_u32(0) != VDSO_MAGIC {
                return 0;
            }
            core::ptr::read_volatile((vdso_user_base() + azos_abi::vdso::VDSO_HWCAP_OFFSET) as *const u64)
        },
        || 0,
    )
}

/// How many CPUs this machine has, online or not; at least 1.
pub fn cpu_count() -> usize {
    (vdso_word(azos_abi::vdso::VDSO_NCPU_OFFSET) as usize).max(1)
}

/// The CPUs online now, CPU `i` as bit `i % 64` of `out[i / 64]`. Answers how many words the kernel publishes: more than
/// `out` holds means `out` is a prefix. It changes with hotplug, and is the machine's, not the row's `cpus`.
pub fn online_cpus(out: &mut [u64]) -> usize {
    azos_abi::vdso::online_mask(vdso_word, out)
}

/// The page's layout version (`azos_abi::vdso::VDSO_LAYOUT_VERSION`).
pub fn vdso_layout_version() -> u32 {
    vdso_word(azos_abi::vdso::VDSO_LAYOUT_VERSION_OFFSET)
}

/// The native ABI version the running kernel publishes in the vDSO page; 0.0 without a page.
pub fn vdso_abi_version() -> azos_abi::version::Version {
    azos_abi::version::Version::from_word(vdso_word(azos_abi::vdso::VDSO_ABI_VERSION_OFFSET))
}

/// The running kernel's page size, read once at program start; no libsys constant names one.
#[inline]
pub fn page_size() -> usize {
    azos_rt_core::page::size()
}

fn vdso_word(offset: usize) -> u32 {
    // SAFETY: the page at the base is mapped (or zero-filled); every caller passes a field offset of the layout, inside the page.
    unsafe { vdso_read_u32(offset) }
}

/// Does the running kernel serve this program's ABI (the same major, a minor at least ours)? Its page size was checked at start ([`page_size`]).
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

/// The second capability word (the AT_HWCAP2 analogue); no ISA defines a bit in it yet. 0 on a page of another layout major.
pub fn vdso_hwcap2() -> u64 {
    // SAFETY: as `vdso_hwcap`.
    gate(
        || unsafe { core::ptr::read_volatile((vdso_user_base() + azos_abi::vdso::VDSO_HWCAP2_OFFSET) as *const u64) },
        || 0,
    )
}

/// The bits of [`vdso_hwcap`], numbered per ISA (`crates/core/abi/src/vdso.rs`).
pub mod hwcap {
    pub use azos_abi::vdso::{
        HWCAP_A64_AES, HWCAP_A64_ALL, HWCAP_A64_ATOMICS, HWCAP_A64_BTI, HWCAP_A64_CRC32,
        HWCAP_A64_MTE, HWCAP_A64_MTE_SYNC, HWCAP_A64_PAUTH, HWCAP_A64_PMULL, HWCAP_A64_SHA2,
        HWCAP_A64_PMU_CYCLES, HWCAP_A64_PMU_INSTR, HWCAP_A64_SVE, HWCAP_RV_ALL,
        HWCAP_RV_FD, HWCAP_RV_PMU_CYCLES, HWCAP_RV_PMU_INSTR, HWCAP_RV_V, HWCAP_RV_ZACAS, HWCAP_RV_ZAWRS,
        HWCAP_RV_ZBA, HWCAP_RV_ZBB, HWCAP_RV_ZBC, HWCAP_RV_ZBS, HWCAP_RV_ZCB, HWCAP_RV_ZFA, HWCAP_RV_ZFH,
        HWCAP_RV_ZICBOM, HWCAP_RV_ZICBOZ, HWCAP_RV_ZICOND, HWCAP_RV_ZKNH, HWCAP_RV_ZTSO, HWCAP_X86_PMU_CYCLES, HWCAP_X86_PMU_FIXED, HWCAP_X86_PMU_INSTR,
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
    let magic_ptr = vdso_user_base() as *const u32;
    if core::ptr::read_volatile(magic_ptr) != VDSO_MAGIC {
        return 0;
    }
    // VdsoData (mm/vdso.rs): +0 magic u32, +4 kernel_version u32, +8 seq u32, +12 flags u32,
    // +16 uptime_ticks, +24 uptime_ms, +32 timebase_hz, +40 hwcap, +48 counter_base, +56 ticks_base,
    // +64 counter_mult, +72 hwcap2 (u64), +80 layout_version u32.
    let seq_ptr   = (vdso_user_base() + 8)      as *const u32;
    let data_ptr  = (vdso_user_base() + offset)  as *const u64;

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
    core::ptr::read_volatile((vdso_user_base() + offset) as *const u32)
}

/// Map the calling thread's own vDSO page (`DOMAIN_VDSO_MAP`); again answers the same page. A read of it takes no
/// system call. The page goes with the thread, so each thread maps its own, and so does a forked child.
pub fn vdso_task_map() -> Result<TaskPage, call_error::DomainError> {
    let r = invoke_values::<{ invoke_abi::DOMAIN_VDSO_MAP }>(invoke_abi::DOMAIN_SELF.to_word(), [0; 4]).0;
    if r <= 0 {
        return Err(call_error::DomainError::from_word(r));
    }
    // SAFETY: the kernel mapped the page read-only at `r`, until this thread ends.
    unsafe { TaskPage::at(r as *const u8) }
        .ok_or(call_error::DomainError::from_word(-(azos_abi::error::Status::AbiVersion as isize)))
}

// Futex waits on ring words, and SPSC rings over shm.

pub use azos_rt_core::futex;

/// A futex call `nr` on `word`; `a1` is the operation word, the rest are its arguments.
/// # Safety
/// An argument that is an address names an atomic word that lives as long as the call.
unsafe fn futex_trap(nr: u64, word: &AtomicU32, a1: u64, a2: u64, a3: u64, a4: u64) -> isize {
    // SAFETY: the caller's contract; the call reads and writes `word` as the atomic it is.
    unsafe { syscall5(nr, word.as_ptr() as u64, a1, a2, a3, a4) }
}

/// A PI futex call `nr` on `word`; `timeout_ns` 0 for a call that takes none.
fn pi_trap(nr: u64, word: &AtomicU32, op: u64, timeout_ns: u64) -> isize {
    // SAFETY: `word` is the only address of these calls.
    unsafe { futex_trap(nr, word, azos_abi::syscall_nr::futex_a1(op, 0), timeout_ns, 0, 0) }
}

/// Wait on the condition word `cond` while it holds `expected`, to wake owning the PI word `pi`
/// (`FUTEX_OP_PI_WAIT_REQUEUE`, see [`pi::PiCondvar`]). `Ok(true)` means the caller owns `pi`; `Ok(false)` or an error, it owns nothing.
pub fn futex_wait_requeue_pi(cond: &AtomicU32, expected: u32, timeout_ns: u64, pi: &AtomicU32) -> Result<bool, azos_abi::error::Status> {
    use azos_abi::syscall_nr::{futex_a1, FUTEX_OP_PI_WAIT_REQUEUE};
    // SAFETY: `pi` is borrowed for the call.
    let r = unsafe { futex_trap(SYS_FUTEX_WAIT, cond, futex_a1(FUTEX_OP_PI_WAIT_REQUEUE, expected), timeout_ns, pi.as_ptr() as u64, 0) };
    status_of(r)?;
    Ok(r == 0)
}

/// Signal the condition word `cond`, which holds `expected`, to the PI word `pi` its caller holds
/// (`FUTEX_OP_PI_REQUEUE`): the top waiter wakes owning `pi` if it was free, up to `nr_requeue` others wait for it.
/// Answers how many woke or moved.
pub fn futex_cmp_requeue_pi(cond: &AtomicU32, nr_requeue: u32, pi: &AtomicU32, expected: u32) -> Result<u32, azos_abi::error::Status> {
    use azos_abi::syscall_nr::{futex_a1, FUTEX_OP_PI_REQUEUE};
    // SAFETY: `pi` is borrowed for the call.
    let r = unsafe { futex_trap(SYS_FUTEX_WAKE, cond, futex_a1(FUTEX_OP_PI_REQUEUE, nr_requeue), pi.as_ptr() as u64, expected as u64, 0) };
    status_of(r)?;
    Ok(r as u32)
}

/// Wake up to `nr_wake` waiters on `from` and move up to `nr_requeue` of the rest to `to`, when `from` holds `expected`
/// (`FUTEX_OP_REQUEUE`). Answers `(woken, moved)`.
pub fn futex_requeue(from: &AtomicU32, nr_wake: u32, to: &AtomicU32, nr_requeue: u32, expected: u32) -> Result<(u32, u32), azos_abi::error::Status> {
    use azos_abi::syscall_nr::{futex_a1, FUTEX_OP_REQUEUE};
    // SAFETY: `to` is borrowed for the call.
    let r = unsafe { futex_trap(SYS_FUTEX_WAKE, from, futex_a1(FUTEX_OP_REQUEUE, nr_wake), to.as_ptr() as u64, nr_requeue as u64, expected as u64) };
    status_of(r)?;
    Ok((r as u32, (r as u64 >> 32) as u32))
}

/// Take the PI word `word` (`FUTEX_OP_PI_LOCK`, see [`pi::PiLock`]); its owner runs at least at
/// this thread's attribute meanwhile. `timeout_ns` relative, [`WAIT_FOREVER`]: none.
pub fn futex_lock_pi(word: &AtomicU32, timeout_ns: u64) -> Result<(), Status> {
    status_of(pi_trap(SYS_FUTEX_WAIT, word, azos_abi::syscall_nr::FUTEX_OP_PI_LOCK, timeout_ns))
}

/// Take the PI word `word` if it is free (`FUTEX_OP_PI_TRYLOCK`).
pub fn futex_trylock_pi(word: &AtomicU32) -> Result<(), Status> {
    status_of(pi_trap(SYS_FUTEX_WAIT, word, azos_abi::syscall_nr::FUTEX_OP_PI_TRYLOCK, 0))
}

/// Release the PI word `word` to its top waiter (`FUTEX_OP_PI_UNLOCK`).
pub fn futex_unlock_pi(word: &AtomicU32) -> Result<(), Status> {
    status_of(pi_trap(SYS_FUTEX_WAKE, word, azos_abi::syscall_nr::FUTEX_OP_PI_UNLOCK, 0))
}

/// The answer of a call that answers 0 or a status.
pub(crate) fn status_of(r: isize) -> Result<(), azos_abi::error::Status> {
    if r >= 0 {
        Ok(())
    } else {
        Err(azos_abi::error::Status::from_syscall_ret(r as i64).unwrap_or(azos_abi::error::Status::Invalid))
    }
}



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
pub const RING_WAIT_NS: u64 = azos_rt_core::futex::BACKSTOP_NS;

/// Sleep as `s` says, then withdraw the announcement (`woke`) whatever ended the wait.
fn ring_sleep(s: RingSleep, woke: impl FnOnce(), stats: &mut RingStats) {
    if let RingSleep::Wait { addr, expected } = s {
        stats.waits += 1;
        if futex::wait(addr, expected, RING_WAIT_NS) == Err(Status::TimedOut) {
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
    let _ = futex::wake(addr, 1);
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

/// "No limit" as a futex's or a child wait's `timeout_ns`; 0 does not wait.
pub use azos_abi::invoke::WAIT_FOREVER;

pub use azos_abi::sensor_sample::{sample_is_fresh_ns, SENSOR_SAMPLE_FLAG_SYNTHETIC};

/// The `a1` on which a `syscall-abi-canary` kernel flips a callee-saved bit on the trap exit.
pub use azos_abi::syscall_nr::SYSCALL_ABI_CANARY_A1;

// I/O and handles.

/// Largest single transfer the kernel takes (the POSIX layers' `file_read_typed`); a short count is normal.
pub use azos_abi::syscall_nr::{IO_MAX_BYTES, PATH_MAX_BYTES};

/// Write `buf` to [`STDOUT`] or [`STDERR`] through the console handle; any other `stream` is
/// `Invalid`. Answers the clamped count ([`IO_MAX_BYTES`]), not the bytes the UART emitted.
pub fn console_write(stream: u64, buf: &[u8]) -> Result<usize, call_error::IoError> {
    if stream != STDOUT && stream != STDERR {
        return Err(call_error::IoError::Invalid);
    }
    moved(invoke_reads::<{ invoke_abi::LOG_CONSOLE_WRITE }>(console()?, buf, 0, 0).0)
}

/// The console handle, as the console's calls refuse without one.
fn console() -> Result<HandleWord, call_error::IoError> {
    console_cap().map_err(|e| call_error::IoError::from_word(e.word()))
}

/// The bytes a console call moved.
fn moved(r: isize) -> Result<usize, call_error::IoError> {
    match r {
        r if r >= 0 => Ok(r as usize),
        r => Err(call_error::IoError::from_word(r)),
    }
}

/// The close a dropped `Cap` makes: never a pipe end, so the bare call, its answer dropped.
#[no_mangle]
pub extern "Rust" fn azos_cap_close(raw: azos_abi::cap::HandleWord) {
    unsafe { syscall1(SYS_CAP_CLOSE, raw as u64) };
}

pub use azos_abi::error::Status;

/// A buffer for any entry's name and a NUL ([`fs::DirItem::name`] is at most 255 bytes).
pub use azos_abi::syscall_nr::READDIR_NAME_BYTES;

/// Set the calling thread's thread pointer (`DOMAIN_SET_THREAD_POINTER`). x86_64
/// only: `Unsupported` where ring 3 writes the register itself.
/// # Safety
/// `base` is a thread block laid out as this program's thread-local accesses expect, live until the thread ends or moves it again.
pub unsafe fn set_thread_pointer(base: u64) -> Result<(), Status> {
    // SAFETY: the caller's contract.
    status_of(unsafe { invoke(invoke_abi::DOMAIN_SELF.to_word(), invoke_abi::DOMAIN_SET_THREAD_POINTER, [base, 0, 0, 0]) }.0)
}

/// Byte count [`taskinfo`] writes.
pub use azos_abi::syscall_nr::TASKINFO_BYTES;

/// Facts about the calling task: tid, priority, voluntary and preempted switch counts (switches,
/// not calls), its hart and its parent. Writes [`TASKINFO_BYTES`] into `out`; `Invalid` if short.
pub fn taskinfo(out: &mut [u8]) -> Result<usize, call_error::DomainError> {
    match invoke_writes::<{ invoke_abi::DOMAIN_TASKINFO }>(invoke_abi::DOMAIN_SELF.to_word(), out, 0, 0).0 {
        r if r >= 0 => Ok(r as usize),
        r => Err(call_error::DomainError::from_word(r)),
    }
}

/// The `time` counter in ticks, not milliseconds: read in ring 3 when [`vdso_rdtime_native`], else
/// from `DOMAIN_UPTIME`, so a seccomp row keeps that op. Nanoseconds are [`vdso_now_ns`].
pub fn uptime() -> u64 {
    native_ticks().unwrap_or_else(|| azos_abi::time::ns_to_ticks_ceil(uptime_ecall(), vdso_timebase_hz()))
}

/// `DOMAIN_UPTIME`, nanoseconds, always as a trap; 0 when the caller's profile refuses the op.
pub fn uptime_ecall() -> u64 {
    match invoke_values::<{ invoke_abi::DOMAIN_UPTIME }>(invoke_abi::DOMAIN_SELF.to_word(), [0; 4]) {
        (0, [ns, ..]) => ns,
        _ => 0,
    }
}

/// Write a byte string to stdout.
pub fn print(s: &[u8]) {
    let _ = console_write(STDOUT, s);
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
        let _ = console_write(STDOUT, &line[..s.len() + 1]);
    } else {
        let _ = console_write(STDOUT, s);
        putchar(b'\n');
    }
}

// Supervision and capability lookup.

/// The component manager gives up the row whose task ran in the Domain `dead` names: the kernel
/// releases the endpoints held for its restart and records it. `NotFound`, or the handle's refusal.
pub fn sup_give_up(dead: CapRef<'_, targets::Domain>) -> Result<(), Status> {
    status_of(invoke_values::<{ invoke_abi::DOMAIN_SUP_GIVE_UP }>(invoke_abi::DOMAIN_SELF.to_word(), [dead.raw() as u64, 0, 0, 0]).0)
}

/// This task's capability to the kernel-hosted interface `key` (`azos_devif::key`) carrying `badge`
/// (the row's resource, 0 for none), or `NotFound`. [`dev::lookup`] is its typed form.
pub(crate) fn cap_lookup_host(key: u16, badge: u32) -> isize {
    unsafe { syscall4(SYS_CAP_INFO, 0, CAP_INFO_LOOKUP, ty::ENDPOINT.raw() as u64, (key as u64) << 32 | badge as u64) }
}

/// The types of a handle.
pub use azos_abi::cap::{ty, CapKind, CapType};

/// The ops of every handle type, and the self handles.
pub use azos_abi::invoke as invoke_abi;

pub use azos_rt_core::{invoke, invoke_desc};
pub use azos_rt_core::{invoke_args, invoke_name, invoke_reads, invoke_values, invoke_writes, Name};

static CONSOLE_CAP: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// This task's console handle, looked up once (`NotFound` when it holds none).
fn console_cap() -> Result<azos_abi::cap::HandleWord, call_error::TableError> {
    use core::sync::atomic::Ordering;
    let h = CONSOLE_CAP.load(Ordering::Relaxed);
    if h != 0 {
        return Ok(h);
    }
    let found = caps::find::<targets::Console>(0)?.raw();
    CONSOLE_CAP.store(found, Ordering::Relaxed);
    Ok(found)
}

pub use azos_abi::syscall_nr::{
    PORT_EVENT_CALLS, PORT_EVENT_CALL_NOTICE, PORT_EVENT_CODE_OFFSET, PORT_EVENT_DOORBELL, PORT_EVENT_IRQ,
    PORT_EVENT_NO_SENDERS, PORT_EVENT_RING, PORT_EVENT_PRESSURE, PORT_EVENT_SOURCE_GONE, PORT_EVENT_TIMER, PORT_EVENT_TRIM,
    PORT_EVENT_LAZY, PORT_EVENT_OBJECT, PORT_SRC_CALLS, PORT_SRC_DOMAIN, PORT_SRC_DOORBELL, PORT_SRC_ENDPOINT, PORT_SRC_IRQ, PORT_SRC_LAZY, PORT_SRC_OBJECT, PORT_SRC_PRESSURE,
    PORT_SRC_RING, PORT_SRC_TIMER,
};

// Fast-path IPC, the typed calls of `ipc`: each has its own `asm!` because its results land in
// argument registers that must be declared `lateout`. x86_64 returns a1..a6 in rdx rsi rdi r8 r9 r10.

/// The register-form call (`SYS_IPC_CALL`, `a1 = 0`): `a2..a5` the words.
/// a0 the status, a1..a4 the reply's words.
#[inline(always)]
pub(crate) fn fast_call_regs(endpoint: azos_abi::cap::HandleWord, words: [u64; 4]) -> (isize, [u64; 4]) {
    let ret: isize;
    let r0: u64;
    let r1: u64;
    let r2: u64;
    let r3: u64;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        azos_abi::syscall_asm!(riscv;
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_IPC_CALL),
            in("a7") SYS_IPC_CALL,
            inlateout("a0") endpoint as u64 => ret,
            inlateout("a1") 0u64 => r0,
            inlateout("a2") words[0] => r1,
            inlateout("a3") words[1] => r2,
            inlateout("a4") words[2] => r3,
            inlateout("a5") words[3] => _,
            // The kernel writes `a6` on every `SyscallOut` arm.
            lateout("a6") _,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
        );
        #[cfg(target_arch = "aarch64")]
        azos_abi::syscall_asm!(aarch64;
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_IPC_CALL),
            in("x8") SYS_IPC_CALL,
            inlateout("x0") endpoint as u64 => ret,
            inlateout("x1") 0u64 => r0,
            inlateout("x2") words[0] => r1,
            inlateout("x3") words[1] => r2,
            inlateout("x4") words[2] => r3,
            inlateout("x5") words[3] => _,
            lateout("x6") _,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
        );
        #[cfg(target_arch = "x86_64")]
        azos_abi::syscall_asm!(x86_64;
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_IPC_CALL),
            inlateout("rax") SYS_IPC_CALL as isize => ret,
            inlateout("rdi") endpoint as u64 => r2,
            inlateout("rsi") 0u64 => r1,
            inlateout("rdx") words[0] => r0,
            inlateout("r10") words[1] => _,
            inlateout("r8") words[2] => r3,
            inlateout("r9") words[3] => _,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
        );
    }
    (ret, [r0, r1, r2, r3])
}

/// The register-form accept (`a0 = 0`): a0 the handle or -1, a1 the endpoint's word, a2..a5
/// the words, a6 the handle a moved capability took.
#[inline(always)]
pub(crate) fn fast_accept_regs() -> (isize, u64, [u64; 4], u64) {
    let ret: isize;
    let endpoint: u64;
    let w0: u64;
    let w1: u64;
    let w2: u64;
    let w3: u64;
    let moved: u64;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        azos_abi::syscall_asm!(riscv;
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_IPC_ACCEPT),
            in("a7") SYS_IPC_ACCEPT,
            inlateout("a0") 0u64 => ret,
            inlateout("a1") 0u64 => endpoint,
            inlateout("a2") 0u64 => w0,
            inlateout("a3") 0u64 => w1,
            inlateout("a4") 0u64 => w2,
            inlateout("a5") 0u64 => w3,
            // a6 = the handle a moved capability took in THIS task's table, or 0.
            lateout("a6") moved,
            lateout("t0") _, lateout("t1") _, lateout("t2") _, lateout("t3") _,
            lateout("t4") _, lateout("t5") _, lateout("t6") _, lateout("a7") _,
            out("ra") _,
        );
        #[cfg(target_arch = "aarch64")]
        azos_abi::syscall_asm!(aarch64;
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_IPC_ACCEPT),
            in("x8") SYS_IPC_ACCEPT,
            inlateout("x0") 0u64 => ret,
            inlateout("x1") 0u64 => endpoint,
            inlateout("x2") 0u64 => w0,
            inlateout("x3") 0u64 => w1,
            inlateout("x4") 0u64 => w2,
            inlateout("x5") 0u64 => w3,
            lateout("x6") moved,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
        );
        #[cfg(target_arch = "x86_64")]
        azos_abi::syscall_asm!(x86_64;
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_IPC_ACCEPT),
            inlateout("rax") SYS_IPC_ACCEPT as isize => ret,
            inlateout("rsi") 0u64 => w0,
            inlateout("rdx") 0u64 => endpoint,
            inlateout("rdi") 0u64 => w1,
            inlateout("r8") 0u64 => w2,
            inlateout("r9") 0u64 => w3,
            inlateout("r10") 0u64 => moved,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
        );
    }
    (ret, endpoint, [w0, w1, w2, w3], moved)
}

/// `SYS_IPC_REPLY_ACCEPT`: the reply `words` to `handle`, then the accept;
/// the results as [`fast_accept_regs`]'s.
#[inline(always)]
pub(crate) fn fast_reply_accept_regs(handle: u64, words: [u64; 4]) -> (isize, u64, [u64; 4], u64) {
    let ret: u64;
    let endpoint: u64;
    let w0: u64;
    let w1: u64;
    let w2: u64;
    let w3: u64;
    let moved: u64;
    unsafe {
        #[cfg(target_arch = "riscv64")]
        azos_abi::syscall_asm!(riscv;
            "jalr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_IPC_REPLY_ACCEPT),
            in("a7") SYS_IPC_REPLY_ACCEPT,
            inlateout("a0") handle => ret,
            inlateout("a1") 0u64 => endpoint,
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
        );
        #[cfg(target_arch = "aarch64")]
        azos_abi::syscall_asm!(aarch64;
            "blr {entry}",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_IPC_REPLY_ACCEPT),
            in("x8") SYS_IPC_REPLY_ACCEPT,
            inlateout("x0") handle => ret,
            inlateout("x1") 0u64 => endpoint,
            inlateout("x2") words[0] => w0,
            inlateout("x3") words[1] => w1,
            inlateout("x4") words[2] => w2,
            inlateout("x5") words[3] => w3,
            lateout("x6") moved,
            lateout("x7") _, lateout("x8") _, lateout("x9") _, lateout("x10") _,
            lateout("x11") _, lateout("x12") _, lateout("x13") _, lateout("x14") _,
            lateout("x15") _, lateout("x16") _, lateout("x17") _,
            out("x30") _,
        );
        #[cfg(target_arch = "x86_64")]
        azos_abi::syscall_asm!(x86_64;
            "lea r12, [rip + 2f]",
            "jmp {entry}",
            "2:",
            entry = in(reg) azos_abi::vdso::syscall_entry(SYS_IPC_REPLY_ACCEPT),
            inlateout("rax") SYS_IPC_REPLY_ACCEPT => ret,
            inlateout("rdi") handle => w1,
            inlateout("rsi") 0u64 => w0,
            inlateout("rdx") words[0] => endpoint,
            inlateout("r10") words[1] => moved,
            inlateout("r8") words[2] => w2,
            inlateout("r9") words[3] => w3,
            lateout("rcx") _,
            lateout("r11") _,
            out("r12") _,
        );
    }
    (ret as isize, endpoint, [w0, w1, w2, w3], moved)
}

// Shared memory.

pub use mem::{SHM_RO, SHM_RW};

/// Map the kernel's introspection region `key` (`SHM_INSPECT_PUBLIC`, `_ADMIN` or a view) read-only, for the rest of the
/// task, as the words the kernel stores: [`map_region`]. A task maps a region once: a second call is `Busy`, so read all of a
/// view through one mapping. `Invalid` for the key of any other region, which is not written as words.
pub fn inspect_map(key: u32) -> Result<&'static [core::sync::atomic::AtomicU64], call_error::MemError> {
    if !azos_abi::cap::is_inspect_key(key) {
        return Err(call_error::MemError::Invalid);
    }
    let (base, bytes) = map_region(key)?;
    // SAFETY: a page-aligned mapping of `bytes` that lasts until the program itself unmaps it or releases the region
    // ([`mem::release`]), which no caller of this does; the kernel stores to an introspection region only as aligned 64-bit
    // words, and a 64-bit atomic load is a plain load, so a read-only page serves it.
    Ok(unsafe { core::slice::from_raw_parts(base.cast::<core::sync::atomic::AtomicU64>(), bytes / 8) })
}

/// Map the region the row grants under `key` for the rest of the task, or the first refusal (no such capability, the
/// acquire or the map).
#[cfg(target_pointer_width = "64")]
pub fn shared_region(key: u32) -> Result<SharedMap<'static>, call_error::MemError> {
    let cap = caps::find::<targets::Shm>(key).map_err(|e| call_error::MemError::from_word(e.word()))?;
    mem::map_whole(cap).map(|(_, map)| map)
}

/// [`shared_region`] as its address and size.
pub fn map_region(key: u32) -> Result<(*const u8, usize), call_error::MemError> {
    let cap = caps::find::<targets::Shm>(key).map_err(|e| call_error::MemError::from_word(e.word()))?;
    let region = mem::acquire(cap)?;
    Ok((mem::map(cap)?.as_ptr().cast_const(), region.pages * page_size()))
}

// The user shell's calls and the process startup.

pub use azos_abi::ushell::{
    SpawnReq, Move, Role, RoleEntry, Shape, StartupBlock, STARTUP_ROLES, MOVE_F_OFFER, MOVE_KIND_ENDPOINT, MOVE_KIND_HANDLE,
    SPAWN_F_DIE_WITH_PARENT, SPAWN_F_CONSOLE_IN, SPAWN_F_DOMAIN_CAP, SPAWN_F_DOMAIN_LEND,
    KILL_REQUEST, KILL_FORCE, KILL_SUBTREE, StopReason, CONSOLE_WAIT_FOREVER, SPAWN_REQ_VERSION,
};

/// The second register the kernel enters a program with: the address of its startup block, or 0. Only the entry gets one, as
/// `a1` of `_start`; no code makes another.
#[repr(transparent)]
pub struct StartupWord(usize);

/// Read the startup block `SYS_SPAWN_EX` left (`a1` of `_start`), first thing in `_start`; 0 leaves the
/// defaults. Whether there was a block. One this program cannot read ends it with `EXIT_STARTUP_REFUSED`. It also takes the page size
/// ([`page_size`]), once the vDSO is where the block says.
pub fn startup_init(a1: StartupWord) -> bool {
    page_size();
    // SAFETY: `a1` is the entry register the kernel passed; `_start` runs before any thread exists.
    match unsafe { azos_rt_core::startup::init(a1.0, pipe::adopt_role) } {
        Ok(taken) => taken,
        Err(code) => exit(i32::from(code)),
    }
}

/// Take the vDSO base from the startup block at `a1` (0: none), before the first call. `_azos_entry`
/// does it; an image with an entry of its own calls it first.
/// # Safety
/// `a1` is the entry register the kernel passed, or 0.
pub unsafe fn adopt_vdso(a1: usize) {
    // SAFETY: the caller's contract.
    unsafe { azos_rt_core::startup::adopt_vdso(a1) }
}

pub use azos_rt_core::startup::{arg, argc, argv_blob, personality_blob};

/// The startup block's counted roles as the kernel wrote them, `None` without a block.
pub(crate) use azos_rt_core::startup::roles as startup_roles;

/// Wait for console input or a child's exit: bytes read, 0 on timeout, `Interrupted` for an exit notice
/// or stop request, `Other` with `Busy` when another task owns the input. An empty `buf` waits only for an exit.
pub fn console_wait(buf: &mut [u8], timeout_ns: u64) -> Result<usize, call_error::IoError> {
    moved(invoke_writes::<{ invoke_abi::LOG_CONSOLE_WAIT }>(console()?, buf, timeout_ns, 0).0)
}

/// The words of the power family's two interfaces.
pub use azos_abi::power;

/// The kernel tracer's operations, classes and event ids.
pub use azos_abi::trace as trace_abi;

/// The kernel tracer's control: the `LOG_TRACE_*` op `OP` with `arg` on the tracer's `Log` handle `cap`;
/// its value, or `Unsupported` (tracer compiled out), `CapPerms`.
pub fn trace_ctl<const OP: u16>(cap: impl caps::Names<targets::Trace>, arg: u64) -> Result<usize, Status> {
    let r = invoke_values::<OP>(cap.name(), [arg, 0, 0, 0]).0;
    status_of(r).map(|()| r as usize)
}

/// The descriptor of the call family's descriptor form.
pub use azos_abi::ipc_msg::{self as ipc_msg_abi, CapDesc, MsgDesc};

pub use caps::CapInfo;

/// The word `endpoint.<name>`, which this task serves, has in an accepted call (`MsgDesc::endpoint`,
/// [`ipc::Request::endpoint`]); `None` when the row grants no such endpoint. A server of several
/// endpoints picks the interface by it, never by what the caller wrote.
pub fn served_endpoint(name: &[u8]) -> Option<u64> {
    let ep = caps::lookup_endpoint(name, CapPerms::READ, CapPerms::NONE).ok()?.leak();
    caps::info(ep).ok().map(|i| i.endpoint).filter(|&e| e != 0)
}

/// The flight, behavior, config and OTA families' operations and limits.
pub use azos_abi::families;

}
