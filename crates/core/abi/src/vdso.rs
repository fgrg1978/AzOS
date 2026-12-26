// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The vDSO's user-space virtual address: the one this kernel maps it at
//! ([`VDSO_USER_BASE`]) and the one a program finds it at ([`user_base`], what
//! its startup block says). The constant is the kernel's choice, not a
//! contract: a program never uses it.
//!
//! ## Why this lives in `abi` and not `mm`
//!
//! `crates/core/mm::vdso` is RV64/aarch64-only (it allocates the physical page
//! and owns the seqlock). `crates/core/libsys` (built for the SAME target as
//! user ELFs, but a separate compilation) needs the same offsets in ring-3
//! code that reads the page directly, without a syscall. `abi` is the one
//! crate both already depend on, and has zero dependencies of its own. `mm::vdso`
//! re-exports this constant so kernel-side callers keep using
//! `azos_mm::vdso::VDSO_USER_BASE`.
//!
//! ## Why `0x2000_0000` and not `0x5000_0000`
//!
//! The kernel identity-maps a fixed set of physical windows (RAM plus each
//! board's MMIO) into every process's page table lazily, at VPN\[1\] (2 MiB)
//! granularity — see `crates/core/mm/src/vmm.rs`'s `copy_kernel_entries_to_user`
//! and `write_would_enter_kernel_table`. A vDSO placed inside a VPN\[1\] slot
//! the kernel also claims is refused (or, worse, silently shares the
//! kernel's live L1 table with user code, on a board whose kernel entries
//! merge *before* the vDSO is mapped).
//!
//! `0x5000_0000` has VPN\[2\] (1 GiB slot) index 1. On QEMU riscv64 (RAM at
//! `0x8000_0000`, VPN\[2\]=2) that slot happens to be unclaimed, so the
//! vDSO worked there by luck. On VF2 and on aarch64 QEMU `virt` (RAM at
//! `0x4000_0000`, VPN\[2\]=1 on BOTH), it collides with the kernel's own RAM
//! identity map.
//!
//! `0x2000_0000` sits inside VPN\[2\]=0, the slot every board's *low* MMIO
//! cluster lives in (CLINT/PLIC/UART/GPIO/I2C/… — see
//! `crates/drivers/base/src/platform.rs`). Within that slot it still needs to
//! avoid every individual VPN\[1\] (2 MiB) window a board's `hw` module
//! declares; each `hw` module carries a `const` assertion proving that
//! (`same_2mib_slot` below is the shared check), so a moved or added
//! device that collides fails the board's own build instead of silently
//! losing the vDSO. Where RAM starts at 0 the kernel maps it above the user
//! half (riscv64 `RV_LINEAR_HIGH`, x86_64), clear of this page.
use core::sync::atomic::{AtomicUsize, Ordering};

/// Where this kernel maps the vDSO page when it does not move it (Kconfig
/// `USER_ASLR` off, no seed, a foreign image). See the module doc above for
/// why `0x2000_0000` and not `0x5000_0000`. A program reads the base with
/// [`user_base`]; a process started with no block has the page here.
pub const VDSO_USER_BASE: usize = 0x2000_0000;

/// The word a program calls through, one for each copy of this crate in it. The kernel finds it by its mark and writes the base in
/// it before it seals the page, so nothing in the program can move its calls. An image with the ABI note and no such word is refused.
#[repr(C, align(32))]
struct BaseWord {
    mark: [u8; BASE_AT],
    base: AtomicUsize,
}
/// What stands before the word in an image's sealed pages, and nowhere else in them.
pub const BASE_MARK: [u8; BASE_AT] = *b"\xA7AzOS vDSO base\x5C";
/// The word's place behind the start of its mark.
pub const BASE_AT: usize = 16;
/// A mark starts at a multiple of this.
pub const BASE_STEP: usize = 32;
const _: () = assert!(core::mem::offset_of!(BaseWord, base) == BASE_AT && core::mem::align_of::<BaseWord>() == BASE_STEP);

// `used`: the value here is not the one the program runs with, so no load of it may be folded.
#[cfg_attr(target_os = "azos", allow(unsafe_code, reason = "the section names pages the loader seals; it holds plain data"))]
#[cfg_attr(target_os = "azos", used, link_section = ".data.rel.ro.azos_vdso")]
static BASE: BaseWord = BaseWord { mark: BASE_MARK, base: AtomicUsize::new(VDSO_USER_BASE) };

/// The kernel's part, for a host test.
#[cfg(not(any(target_os = "azos", target_os = "none")))]
pub fn set_base(base: usize) {
    BASE.base.store(base, Ordering::Relaxed);
}

/// Where this program keeps the base.
pub fn base_word() -> usize {
    core::ptr::from_ref(&BASE.base) as usize
}

/// Where this process has the vDSO data page.
#[inline(always)]
pub fn user_base() -> usize {
    BASE.base.load(Ordering::Relaxed)
}

/// The vDSO's extent: the data page and the code page, each up to the
/// largest granule (64 KiB). Every disjointness check below covers both, so
/// the per-board asserts that keep the data page out of a kernel 2 MiB slot
/// keep the code page out too.
const VDSO_SIZE: usize = VDSO_CODE_OFFSET + VDSO_GRANULE_MAX;
/// The largest page any ISA maps the vDSO with (aarch64 `AARCH64_PAGE_64K`).
const VDSO_GRANULE_MAX: usize = 0x1_0000;

/// True when `[a_base, a_base+a_size)` and `[b_base, b_base+b_size)` share
/// no 2 MiB (VPN\[1\]) window, at that window's granularity — NOT true byte
/// overlap.
///
/// This is the granularity `copy_kernel_entries_to_user` merges kernel
/// mappings into a fresh user page table at (see `crates/core/mm/src/vmm.rs`):
/// a kernel entry for ANY address inside a 2 MiB window claims the WHOLE
/// window for that merge, whether or not every byte in it is actually
/// device-backed, and a device whose mapped size crosses a 2 MiB boundary
/// (this project's PLIC, mapped 4 MiB) claims every window it touches, not
/// just the one its base address falls in — hence a range, not a point,
/// on both sides. A zero size or a range that wraps shares by definition
/// (fail closed): device-tree sizes feed it at run time.
pub const fn ranges_share_a_2mib_slot(
    a_base: usize, a_size: usize,
    b_base: usize, b_size: usize,
) -> bool {
    const SLOT_SHIFT: u32 = 21; // 2 MiB = 1 << 21
    let (Some(a_last), Some(b_last)) = (last_byte(a_base, a_size), last_byte(b_base, b_size)) else {
        return true;
    };
    let (a_last, b_last) = (a_last >> SLOT_SHIFT, b_last >> SLOT_SHIFT);
    let (a_first, b_first) = (a_base >> SLOT_SHIFT, b_base >> SLOT_SHIFT);
    a_first <= b_last && b_first <= a_last
}

/// The last byte of `[base, base + size)`; `None` for an empty range or one
/// that wraps past the top of the address space. A caller of the check above
/// asks "may this range be mapped", so a range it cannot place answers "shares".
const fn last_byte(base: usize, size: usize) -> Option<usize> {
    match size.checked_sub(1) {
        Some(last) => base.checked_add(last),
        None => None,
    }
}

/// `ranges_share_a_2mib_slot`, specialised to the vDSO's own page against a
/// single-address device whose full mapped size is `size` bytes.
pub const fn vdso_shares_a_2mib_slot_with(device_base: usize, device_size: usize) -> bool {
    ranges_share_a_2mib_slot(VDSO_USER_BASE, VDSO_SIZE, device_base, device_size)
}

/// True when the vDSO page sits entirely below `ram_base` — the same
/// threshold `crates/core/sched/src/process.rs`'s `VDSO_FITS_BELOW_USER_CEILING`
/// checks at runtime (there, against `USER_STACK_TOP`, which equals
/// `RAM_BASE` on every board this covers). A board's RAM is identity-mapped
/// as a contiguous run of megapages starting at `RAM_BASE` and growing
/// upward by however much RAM the DTB reports — a size this crate cannot
/// see at compile time — so "below `RAM_BASE`" is the only RAM check that
/// stays correct regardless of installed RAM size; a 2 MiB-slot check
/// (correct for a point device) would not be.
pub const fn vdso_is_below_ram(ram_base: usize) -> bool {
    VDSO_USER_BASE + VDSO_SIZE <= ram_base
}

// ---------------------------------------------------------------------------
// The code page: the native syscall entries
// ---------------------------------------------------------------------------
//
// The only place a native syscall instruction may sit (Kconfig
// SYSCALL_VDSO_ONLY). One entry per syscall number at a fixed stride: the
// entry for `nr` is the trap instruction and a return through the link
// register (riscv64 `ra`, aarch64 `x30`, x86_64 `r12`: no stack is touched).
// The caller loads the number and the arguments as for a raw trap and
// branches to [`syscall_entry`]`(nr)`. The kernel accepts a native trap only
// when its PC is exactly the trap of the entry for the number it carries
// ([`is_syscall_entry_trap`]): a jump into another number's entry, or a trap
// instruction anywhere else, is refused. The kernel maps the page user
// read-execute at exec, as a kernel-owned frame no task can write, remap or
// unmap.

/// Offset of the code page from [`VDSO_USER_BASE`]: past a data page of any
/// granule, inside the data page's 2 MiB slot (asserted below), below the
/// foreign runtime window (`foreign::RUNTIME_BASE`).
pub const VDSO_CODE_OFFSET: usize = 0x1_0000;
/// Where this kernel maps the code page.
pub const VDSO_CODE_VA: usize = VDSO_USER_BASE + VDSO_CODE_OFFSET;
/// Bytes per entry; a power of two, so the entry of `nr` is a shift away.
pub const VDSO_SYSCALL_STRIDE: usize = 8;
/// Entries in the page, numbers `0..VDSO_SYSCALL_ENTRIES`. A native number at
/// or past it has no entry and is refused under SYSCALL_VDSO_ONLY. What the page
/// holds past the entries is the kernel's and no part of this contract.
pub const VDSO_SYSCALL_ENTRIES: usize = 64;
/// Byte offset of the `flags` word (`u32`) in the data page.
pub const VDSO_FLAGS_OFFSET: usize = 12;
/// `VdsoData::flags` bit: the counter ring 3 reads (`rdtime`, `cntvct_el0`, `rdtsc`)
/// is the clock's, and reading it does not trap. The kernel may clear it while
/// programs run; the multiplier of the counter scale is then 0 too.
pub const VDSO_FLAG_RDTIME_NATIVE: u32 = 1 << 0;
/// `VdsoData::flags` bit: this kernel refuses a native trap that is not its
/// number's vDSO entry (Kconfig SYSCALL_VDSO_ONLY).
pub const VDSO_FLAG_SYSCALL_VDSO_ONLY: u32 = 1 << 1;

/// The address of syscall `nr`'s entry in this process ([`user_base`]).
#[inline(always)]
pub fn syscall_entry(nr: u64) -> usize {
    syscall_entry_at(user_base(), nr)
}

/// The address of syscall `nr`'s entry in a vDSO mapped at `base`. The add wraps:
/// this is on every system call, and a base the kernel did not write only faults.
#[inline(always)]
pub const fn syscall_entry_at(base: usize, nr: u64) -> usize {
    base.wrapping_add(VDSO_CODE_OFFSET + (nr as usize) * VDSO_SYSCALL_STRIDE)
}

/// Is a trap at `pc` carrying number `nr` the trap of `nr`'s own entry in a
/// vDSO whose data page is at `base` (the trapping process's)?
/// `trap_pc` is how far past the entry's first byte the ISA reports the PC
/// (`azos_arch_api::VdsoSyscallEntry::trap_pc`: riscv64 `sepc` is the `ecall`
/// itself, 0; aarch64 `ELR_EL1` and x86_64 `RCX` are past `svc #0` and
/// `syscall`, 4 and 2). A subtract, a shift and two compares; no load.
#[inline(always)]
pub const fn is_syscall_entry_trap(base: u64, pc: u64, nr: u64, trap_pc: u64) -> bool {
    let code = base.wrapping_add(VDSO_CODE_OFFSET as u64);
    if cfg!(feature = "vdso-entry-range-canary") {
        return pc.wrapping_sub(code) < (VDSO_SYSCALL_ENTRIES * VDSO_SYSCALL_STRIDE) as u64;
    }
    nr < VDSO_SYSCALL_ENTRIES as u64
        && pc.wrapping_sub(code.wrapping_add(trap_pc)) == nr << VDSO_SYSCALL_STRIDE.trailing_zeros()
}

// ---------------------------------------------------------------------------
// Where a moved vDSO may sit (Kconfig USER_ASLR)
// ---------------------------------------------------------------------------
//
// The kernel's identity maps claim user address space a whole 2 MiB slot at a
// time ([`ranges_share_a_2mib_slot`]), and which slots a board claims is known
// only once its devices are mapped. A moved vDSO takes one slot of a fixed
// window; a slot any device window touches is never drawn, and once a vDSO
// sits in a slot no device window may be mapped over it ([`VdsoSlots`]).

/// log2 of a slot.
pub const VDSO_SLOT_SHIFT: u32 = 21;
/// Slots in the window; the highest is [`VDSO_USER_BASE`]'s.
pub const VDSO_WINDOW_SLOTS: usize = 128;
/// The first byte of the window's lowest slot.
pub const VDSO_WINDOW_BASE: usize = VDSO_USER_BASE + (1 << VDSO_SLOT_SHIFT) - (VDSO_WINDOW_SLOTS << VDSO_SLOT_SHIFT);
const VDSO_WINDOW_END: usize = VDSO_WINDOW_BASE + (VDSO_WINDOW_SLOTS << VDSO_SLOT_SHIFT);

/// The base of window slot `i`, or of the highest slot for an `i` past the window.
pub const fn window_slot_base(i: usize) -> usize {
    let i = if i < VDSO_WINDOW_SLOTS { i } else { VDSO_WINDOW_SLOTS - 1 };
    VDSO_WINDOW_BASE + (i << VDSO_SLOT_SHIFT)
}

/// Is `base` where a vDSO may be: the fixed base or a slot of the window.
pub const fn is_vdso_base(base: usize) -> bool {
    base == VDSO_USER_BASE
        || (base >= VDSO_WINDOW_BASE && base < VDSO_WINDOW_END && base & ((1 << VDSO_SLOT_SHIFT) - 1) == 0)
}

/// The window slots `[base, base + size)` touches, bit `i` for slot `i`. Every
/// slot for an empty range or one that wraps: the caller asks whether it may map it.
pub const fn window_slots_of(base: usize, size: usize) -> u128 {
    let Some(last) = last_byte(base, size) else { return u128::MAX };
    if last < VDSO_WINDOW_BASE || base >= VDSO_WINDOW_END {
        return 0;
    }
    let first = if base < VDSO_WINDOW_BASE { 0 } else { (base - VDSO_WINDOW_BASE) >> VDSO_SLOT_SHIFT };
    let top = if last >= VDSO_WINDOW_END { VDSO_WINDOW_SLOTS - 1 } else { (last - VDSO_WINDOW_BASE) >> VDSO_SLOT_SHIFT };
    let n = top - first + 1;
    let run = if n >= VDSO_WINDOW_SLOTS { u128::MAX } else { (1u128 << n) - 1 };
    run << first
}

/// The board's free slots, learnt as its device windows are mapped, and the
/// slots a vDSO was placed in. One per kernel; both sets only grow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VdsoSlots {
    /// A device window touches the slot, or a page table showed it occupied: no vDSO is drawn there.
    pub taken: u128,
    /// A vDSO was placed in the slot: no device window may be mapped over it.
    pub used: u128,
}

impl VdsoSlots {
    /// Every slot free, none used.
    pub const fn new() -> Self {
        VdsoSlots { taken: 0, used: 0 }
    }

    /// Before the kernel maps the device window `[base, base + size)`: `false`
    /// refuses it (a vDSO is in one of its slots); otherwise its slots are taken.
    pub fn claim_device(&mut self, base: usize, size: usize) -> bool {
        let slots = window_slots_of(base, size);
        if slots & self.used != 0 && !cfg!(feature = "vdso-slot-claim-canary") {
            return false;
        }
        self.taken |= slots;
        true
    }

    /// Slots a vDSO may be drawn in.
    pub const fn free(&self) -> u128 {
        !self.taken
    }

    /// The slot for the keyed draw `word`: the `k`th free slot with `k` a
    /// multiply-shift of `word`, so every free slot is as likely. `None` when none is free.
    pub fn pick(&self, word: u64) -> Option<usize> {
        let mut free = self.free();
        let n = free.count_ones();
        if n == 0 {
            return None;
        }
        if cfg!(feature = "vdso-fixed-canary") {
            return Some(VDSO_WINDOW_SLOTS - 1);
        }
        let k = ((word as u128 * n as u128) >> 64) as u32;
        for _ in 0..k {
            free &= free - 1;
        }
        Some(free.trailing_zeros() as usize)
    }

    /// Slot `i` holds a vDSO from now on.
    pub fn place(&mut self, i: usize) {
        if i < VDSO_WINDOW_SLOTS {
            self.used |= 1 << i;
        }
    }

    /// Slot `i` was found occupied: it is not drawn again.
    pub fn refuse(&mut self, i: usize) {
        if i < VDSO_WINDOW_SLOTS {
            self.taken |= 1 << i;
        }
    }
}

const _: () = {
    assert!(VDSO_SYSCALL_STRIDE.is_power_of_two());
    assert!(VDSO_SYSCALL_ENTRIES * VDSO_SYSCALL_STRIDE <= 0x1000);
    assert!(VDSO_CODE_OFFSET >= VDSO_GRANULE_MAX && VDSO_CODE_OFFSET % VDSO_GRANULE_MAX == 0);
    assert!(crate::syscall_nr::SYS_NR_RESERVED_UPPER <= VDSO_SYSCALL_ENTRIES as u64);
    assert!(VDSO_CODE_VA >> 21 == VDSO_USER_BASE >> 21, "the code page leaves the data page's 2 MiB slot");
    assert!(VDSO_CODE_VA + VDSO_GRANULE_MAX <= crate::foreign::RUNTIME_BASE);
    assert!(VDSO_WINDOW_SLOTS == u128::BITS as usize);
    assert!(VDSO_WINDOW_BASE % (1 << VDSO_SLOT_SHIFT) == 0 && VDSO_USER_BASE % (1 << VDSO_SLOT_SHIFT) == 0);
    assert!(window_slot_base(VDSO_WINDOW_SLOTS - 1) == VDSO_USER_BASE);
    assert!(VDSO_CODE_OFFSET + VDSO_GRANULE_MAX <= 1 << VDSO_SLOT_SHIFT, "a moved vDSO leaves its slot");
};

// No `#[cfg(test)]` here: this crate builds under the workspace's `no_std`
// RV64 target (`.cargo/config.toml`), which has no `test` crate to link
// against — `cargo test` run directly in `crates/core/abi` fails before it
// reaches this file (confirmed; the workspace's OTHER `#[cfg(test)]` blocks
// in this crate, e.g. `cap.rs`, fail the same way). `tests/host/abi-tests` is
// the real host-side test crate for this code — see its `vdso_tests` module.

// ---------------------------------------------------------------------------
// The per-task vDSO page (DOMAIN_VDSO_MAP, 594): its layout is ABI
// ---------------------------------------------------------------------------

/// `magic` of the per-task vDSO page ("VTSK").
pub const VDSO_TASK_MAGIC: u32 = 0x5654_534B;
/// Byte offsets inside the per-task page, the one definition both sides
/// read: `crates/core/mm/src/vdso.rs` asserts its `VdsoTaskPage` against these
/// with `offset_of!` and `crates/core/libsys` reads the page by them, so a moved
/// field fails the kernel build instead of handing ring 3 the wrong bytes.
pub const VTP_MAGIC: usize = 0;
/// `u32`: the page seqlock; odd while the kernel writes.
pub const VTP_SEQ: usize = 8;
/// `u32`: the TID the page belongs to, the key a decision receipt is looked up with. It is reused, and no call takes it
/// as authority.
pub const VTP_OWNER_TID: usize = 12;
/// `u64`: timebase ticks charged to the task, sampled at timer interrupts.
pub const VTP_CPU_TIME: usize = 16;
/// `u64`: voluntary context switches.
pub const VTP_SW_VOLUNTARY: usize = 24;
/// `u64`: preemptions by the timer.
pub const VTP_SW_PREEMPTED: usize = 32;
/// `u32`: the `ready_site` tag of the task's last dispatch, for a person to read. Its values name places in one
/// kernel build and have no stable meaning.
pub const VTP_LAST_READY_SITE: usize = 40;
/// `u32`: bit `i` set while slot `i` is bound: from the `Sensor::bind_vdso` that named it to the first publication after
/// the capability it was made with is gone, which clears the bit and the slot.
pub const VTP_SENSOR_MASK: usize = 44;
/// `u64`: publications of the page.
pub const VTP_PUBLISHES: usize = 48;
/// `u64`: timebase counter at the last publication.
pub const VTP_LAST_SAMPLE: usize = 56;
/// First sensor slot.
pub const VTP_SENSORS: usize = 64;
/// One sensor slot: `seq u32, len u32, stamp u64, data [u8; 32], acq_ns u64`,
/// padded to 64.
pub const VTP_SENSOR_STRIDE: usize = 64;
/// Offset of the payload inside a slot.
pub const VTP_SENSOR_DATA: usize = 16;
/// Largest payload a slot carries.
pub const VTP_SENSOR_DATA_MAX: usize = 32;
/// Slots of this size at [`VTP_SENSORS`]. Slot `i` is sensor instance `i` (`sensor.<i>`); an instance past them is read
/// by `Sensor::read`, never here. The table does not grow in place: more slots are at [`VTP_SENSORS_EXT`].
pub const VTP_SENSOR_SLOTS: usize = 10;
/// `u64`, after the sensor slots: the receipt of the owner's last refusal
/// answered with one (0: none yet): the `Admission` counter-offer of an IPC
/// call or an `OP_CALL`, a `Motor` hold or commit the effect gate refused, a
/// pledge refusal. It is the owner's Domain's own count, from 1, never a
/// record's id. Only a holder of the record-read authority resolves it, with
/// [`VTP_OWNER_TID`], to the record (`Decisions::resolve`). Written outside
/// the seqlock, one atomic store.
pub const VTP_LAST_DECISION: usize = VTP_SENSORS + VTP_SENSOR_SLOTS * VTP_SENSOR_STRIDE;
/// `u32` at offset 4: the per-task page's layout version, [`VDSO_TASK`] as its
/// word.
pub const VTP_VERSION: usize = 4;
/// Minor 3 of the per-task page: the task's system call count at [`VTP_SYSCALLS`].
pub const VDSO_TASK_MINOR_SYSCALLS: u16 = 3;
/// Minor 4 of the per-task page: the Domain's label at [`VTP_DOMAIN_LABEL`]. Minor 2 is not served yet: its words
/// read 0.
pub const VDSO_TASK_MINOR_DOMAIN_LABEL: u16 = 4;
/// Minor 5: the slot count at [`VTP_SENSOR_COUNT`], and [`VTP_SENSOR_FLAGS`] and [`VTP_SENSOR_INSTANCE`] in each slot.
pub const VDSO_TASK_MINOR_SENSORS: u16 = 5;
/// The per-task page's layout version ([`crate::version`]): a reader takes any
/// minor of its major and reads the offsets it knows. A word of a minor this kernel skips reads 0.
pub const VDSO_TASK: crate::version::Version = crate::version::Version::new(1, VDSO_TASK_MINOR_VA_TOP);
/// `u64`: the label of the owner's Domain, one number for every thread of a process, kept across an exec and never
/// given to another Domain, nor after a restart while the device keeps count of its boots (0: none). It tells processes apart in a log or a file name. It is not
/// authority and no call takes it: a handle names a Domain.
pub const VTP_DOMAIN_LABEL: usize = VTP_SENSOR_COUNT + 32;
/// [`VDSO_TASK`] as the word the kernel writes at [`VTP_VERSION`].
pub const VDSO_TASK_VERSION: u32 = VDSO_TASK.to_word();
/// `u64` inside a slot: when the published value was ACQUIRED,
/// on the vDSO clock in nanoseconds (`azos_abi::sensor_sample`); 0 =
/// unknown. Written inside the page seqlock with the payload it stamps.
/// `stamp` (offset 8) stays the timebase counter at PUBLICATION.
pub const VTP_SENSOR_ACQ_NS: usize = 48;

// ── Hardware capabilities (`VdsoData::hwcap`, byte offset 40) ───────────────
//
// The AT_HWCAP analogue: what the CPU implements AND ring 3 may
// execute, detected at boot from the ID registers (aarch64), CPUID (x86_64)
// or the device tree's `riscv,isa` / `riscv,isa-extensions` of cpu@0
// (riscv64), never from build flags. A bit is set only when the extension's
// Kconfig policy allows it (`ExtPolicy::gate`: `n` clears it) AND the CPU has
// it AND, for an extension the OS must switch on for ring 3 (x86 FSGSBASE,
// PKU, CET, the YMM state; aarch64 PAuth, BTI, MTE, SVE), the kernel did:
// such a bit reads 0 until that enable is wired, never "present but traps".
// Written once before the first user task; 0 means "nothing beyond the base
// ISA" (or a kernel too old to publish it). Ring 3 reads it with
// `azos_libsys::vdso_hwcap()`.
//
// One word per ISA, as Linux's AT_HWCAP: each ISA numbers its own bits from
// 0 ([`HWCAP_A64_ALL`], [`HWCAP_RV_ALL`], [`HWCAP_X86_ALL`]), and the word
// means what the RUNNING ISA's table says. A binary runs on one ISA, so a
// bit never means two things to the program reading it. Adding a bit keeps
// the layout: a reader that does not know a bit ignores it. When an ISA's
// first word fills, its next bits go to [`VDSO_HWCAP2_OFFSET`] (AT_HWCAP2).

/// Byte offset of the page's seqlock (`u32`), odd while the kernel writes. It covers the uptime words, the CPU count and
/// the online mask.
pub const VDSO_SEQ_OFFSET: usize = 8;
/// Byte offset of the `hwcap` word in the vDSO page.
pub const VDSO_HWCAP_OFFSET: usize = 40;

// ── Counter scale (`VdsoData::counter_*`, byte offsets 48..72) ──────────────
//
// How ring 3 turns the counter it reads (`rdtime`, `cntvct_el0`, `rdtsc`) into
// the kernel clock's ticks, the same on every ISA; [`crate::time::CounterWords`]
// is the contract and [`crate::time::counter_ticks`] the one reader. A counter
// that is the clock publishes the multiplier 2^32
// ([`crate::time::COUNTER_MULT_ONE`]), never 0: 0 is "ask the kernel".

/// Byte offset of the counter value at the conversion's base.
pub const VDSO_COUNTER_BASE_OFFSET: usize = 48;
/// Byte offset of the clock tick count at the conversion's base.
pub const VDSO_TICKS_BASE_OFFSET: usize = 56;
/// Byte offset of the 32.32 fixed-point counter-to-tick multiplier; 0: ring 3 does not convert.
pub const VDSO_COUNTER_MULT_OFFSET: usize = 64;

// ── Second hwcap word and layout version (byte offsets 72..84) ──────────────

/// Byte offset of the `hwcap2` word (`u64`), the AT_HWCAP2 analogue: the
/// overflow word for when an ISA's first [`VDSO_HWCAP_OFFSET`] word fills,
/// numbered per ISA from 0 like the first. Reserved: no ISA defines a bit
/// in it yet, so the kernel leaves it 0.
pub const VDSO_HWCAP2_OFFSET: usize = 72;
/// Byte offset of the layout version (`u32`). Written once by the kernel at
/// boot, before the first user task, outside the seqlock (like `flags` and
/// `hwcap`).
pub const VDSO_LAYOUT_VERSION_OFFSET: usize = 80;
/// Minor 1 of the page: the generator generation and flags ([`VDSO_RNG_GEN_OFFSET`]). Every
/// published minor has a constant of this form, unique and in sequence; [`VDSO_LAYOUT`] takes the
/// last, so two changes cannot claim one minor.
pub const VDSO_LAYOUT_MINOR_RNG: u16 = 1;
/// Minor 2 of the page: the kernel page size word at [`VDSO_PAGE_SIZE_OFFSET`].
pub const VDSO_LAYOUT_MINOR_PAGE_SIZE: u16 = 2;
/// Minor 3 of the page: the second clock block at [`VDSO_CLOCK2_OFFSET`].
pub const VDSO_LAYOUT_MINOR_CLOCK: u16 = 3;
/// Minor 4 of the page: the CPU count and the online-CPU mask at [`VDSO_NCPU_OFFSET`].
pub const VDSO_LAYOUT_MINOR_NCPU: u16 = 4;
/// The page's layout version ([`crate::version`]): a reader takes any minor
/// of its major and reads the offsets it knows.
pub const VDSO_LAYOUT: crate::version::Version = crate::version::Version::new(1, VDSO_LAYOUT_MINOR_NCPU);
/// [`VDSO_LAYOUT`] as the word the kernel writes at
/// [`VDSO_LAYOUT_VERSION_OFFSET`].
pub const VDSO_LAYOUT_VERSION: u32 = VDSO_LAYOUT.to_word();
/// Byte offset of the ABI version (`u32`): [`crate::ABI_VERSION`], the
/// `major.minor` word of the native ABI this kernel implements. Written once
/// by the kernel at boot, before the first user task, outside the seqlock.
/// `libsys::abi_matches` asks it to serve the version the program was built
/// against.
pub const VDSO_ABI_VERSION_OFFSET: usize = 84;
/// Byte offset of the clock words ([`crate::time::ClockWords`], 32 bytes): the real, TAI and boot offsets that
/// `libsys::clock_now` adds to the monotonic clock, under their own
/// seqlock generation (not the page's `seq`).
pub const VDSO_CLOCK_WORDS_OFFSET: usize = 88;

/// Kernel generator generation (u64). A reseed or VM clone notice invalidates older keys.
pub const VDSO_RNG_GEN_OFFSET: usize = 120;
/// Generator flags (u32). Acquire-load these before acquire-loading the generation.
pub const VDSO_RNG_FLAGS_OFFSET: usize = 128;
/// Once set, the following generation load sees at least the first credited reseed.
pub const VDSO_RNG_READY: u32 = 1;
/// Byte offset of the kernel's page size (`u32`), in the padding after the generator flags (layout 1.2).
/// Written once at boot, outside the seqlock; the kernel never reads it back.
pub const VDSO_PAGE_SIZE_OFFSET: usize = 132;
/// Smallest page size of any kernel. Never the page size of the running one: that is the word.
pub const VDSO_PAGE_SIZE_MIN: usize = 4096;
/// Largest page size a program accepts from [`VDSO_PAGE_SIZE_OFFSET`].
pub const VDSO_PAGE_SIZE_MAX: usize = 65536;
/// Byte offset of the second clock block ([`crate::time::ClockRateWords`], 48 bytes, layout 1.3): the
/// rate REAL and TAI run at and the instant it holds from. Its own seqlock
/// generation (`u32` at +0) covers the clock words too.
pub const VDSO_CLOCK2_OFFSET: usize = 136;
/// [`VDSO_CLOCK2_OFFSET`] + 8: `u64` monotonic nanoseconds at the base.
pub const VDSO_CLOCK2_MONO_BASE: usize = VDSO_CLOCK2_OFFSET + 8;
/// [`VDSO_CLOCK2_OFFSET`] + 16: `u64` real-clock nanoseconds at the base.
pub const VDSO_CLOCK2_REAL_BASE: usize = VDSO_CLOCK2_OFFSET + 16;
/// [`VDSO_CLOCK2_OFFSET`] + 24: `i64` rate of the real clock against the
/// monotonic one, in parts per billion.
pub const VDSO_CLOCK2_RATE_PPB: usize = VDSO_CLOCK2_OFFSET + 24;
/// [`VDSO_CLOCK2_OFFSET`] + 32: `u64` count of steps (a jump, not a slew).
pub const VDSO_CLOCK2_STEP_GEN: usize = VDSO_CLOCK2_OFFSET + 32;
/// Bytes of the second clock block; the last 8 are reserved, zero.
pub const VDSO_CLOCK2_SIZE: usize = 48;
/// `u32`: the CPUs this kernel found and was built for, right behind the second clock block. Fixed before the first
/// user task.
pub const VDSO_NCPU_OFFSET: usize = VDSO_CLOCK2_OFFSET + VDSO_CLOCK2_SIZE;
/// `u32`: the byte offset of the online-CPU mask in the page.
pub const VDSO_ONLINE_MASK_AT_OFFSET: usize = VDSO_NCPU_OFFSET + 4;
/// `u32`: the length of the online-CPU mask in bytes, whole `u64` words, at most
/// [`VDSO_ONLINE_MASK_MAX`].
pub const VDSO_ONLINE_MASK_LEN_OFFSET: usize = VDSO_NCPU_OFFSET + 8;
/// Where the mask sits in this minor: the end of the fixed words, so a later
/// minor adds fixed words before it and moves only the word that names it.
pub const VDSO_ONLINE_MASK_AT: usize = VDSO_NCPU_OFFSET + 16;
/// The largest mask: 1024 CPUs.
pub const VDSO_ONLINE_MASK_MAX: usize = 128;
/// Extent of the published data, the mask at its largest included.
pub const VDSO_DATA_END: usize = VDSO_ONLINE_MASK_AT + VDSO_ONLINE_MASK_MAX;

/// Copy the online-CPU mask of a data page into `out`, CPU `i` as bit `i % 64` of word `i / 64`, and
/// answer how many words the kernel publishes: more than `out` holds means `out` is a prefix. Words of `out` past the
/// published ones are 0. 0 words: a layout without the mask. `u32_at` loads the page's word at an offset
/// inside its first 4096 bytes, volatile.
pub fn online_mask(u32_at: impl Fn(usize) -> u32, out: &mut [u64]) -> usize {
    use core::sync::atomic::{fence, Ordering};
    let layout = crate::version::Version::from_word(u32_at(VDSO_LAYOUT_VERSION_OFFSET));
    if layout.major != VDSO_LAYOUT.major || layout.minor < VDSO_LAYOUT_MINOR_NCPU {
        out.fill(0);
        return 0;
    }
    loop {
        let seq = u32_at(VDSO_SEQ_OFFSET);
        if seq & 1 == 0 {
            fence(Ordering::Acquire);
            let (at, len) = (u32_at(VDSO_ONLINE_MASK_AT_OFFSET) as usize, u32_at(VDSO_ONLINE_MASK_LEN_OFFSET) as usize);
            let sound = at % 8 == 0 && len % 8 == 0 && len <= VDSO_ONLINE_MASK_MAX && at <= 4096 - VDSO_ONLINE_MASK_MAX;
            let words = if sound { len / 8 } else { 0 };
            for (i, w) in out.iter_mut().enumerate() {
                *w = if i < words { u64::from(u32_at(at + i * 8)) | u64::from(u32_at(at + i * 8 + 4)) << 32 } else { 0 };
            }
            fence(Ordering::Acquire);
            if u32_at(VDSO_SEQ_OFFSET) == seq {
                return words;
            }
        }
        core::hint::spin_loop();
    }
}

/// Is `word` a page size a program runs on: a power of two from [`VDSO_PAGE_SIZE_MIN`] to [`VDSO_PAGE_SIZE_MAX`]?
pub const fn page_word_ok(word: u32) -> bool {
    let w = word as usize;
    w.is_power_of_two() && w >= VDSO_PAGE_SIZE_MIN && w <= VDSO_PAGE_SIZE_MAX
}

// ── aarch64 (ID registers, `arch/aarch64/src/features.rs`) ──────

/// aarch64 FEAT_CRC32: `crc32{b,h,w,x}` / `crc32c*` (ID_AA64ISAR0_EL1.CRC32 >= 1).
pub const HWCAP_A64_CRC32: u64 = 1 << 0;
/// aarch64 FEAT_AES: `aese`/`aesd`/`aesmc`/`aesimc` (ISAR0.AES >= 1).
pub const HWCAP_A64_AES: u64 = 1 << 1;
/// aarch64 FEAT_PMULL: 64x64 polynomial multiply (ISAR0.AES >= 2).
pub const HWCAP_A64_PMULL: u64 = 1 << 2;
/// aarch64 FEAT_SHA256: `sha256h`/`sha256h2`/`sha256su0`/`sha256su1` (ISAR0.SHA2 >= 1).
pub const HWCAP_A64_SHA2: u64 = 1 << 3;
/// aarch64 FEAT_LSE: the v8.1 atomics (ISAR0.Atomic >= 2).
pub const HWCAP_A64_ATOMICS: u64 = 1 << 4;

// aarch64, OS-enabled: the CPU having it is not enough.

/// aarch64 FEAT_PAuth (ISAR1.APA or API, or ISAR2.APA3 >= 1) with the EL0
/// instruction key enabled (SCTLR_EL1.EnIA). Without EnIA `pacia`/`autia`
/// are no-ops and the bit is 0.
pub const HWCAP_A64_PAUTH: u64 = 1 << 5;
/// aarch64 FEAT_BTI (PFR1.BT >= 1) with ring 3's text mapped as guarded
/// pages (the GP bit in its leaf descriptors). Without GP a `bti` pad is a
/// no-op and nothing is enforced: today the bit stays 0.
pub const HWCAP_A64_BTI: u64 = 1 << 6;
/// aarch64 FEAT_MTE (PFR1.MTE >= 1) with EL0 tag access (SCTLR_EL1.ATA0)
/// and a Normal-Tagged attribute in MAIR_EL1. Without them tag loads and
/// stores read 0 / are ignored: today the bit stays 0.
pub const HWCAP_A64_MTE: u64 = 1 << 7;
/// aarch64 MTE with tag checking (PFR1.MTE >= 2), so a synchronous
/// (precise) tag-check fault is available. Only with [`HWCAP_A64_MTE`].
pub const HWCAP_A64_MTE_SYNC: u64 = 1 << 8;
/// aarch64 FEAT_SVE (PFR0.SVE >= 1) with EL0 SVE untrapped (CPACR_EL1.ZEN
/// in the value ring 3 runs with). The kernel neither grants it nor saves
/// the SVE state: today the bit stays 0.
pub const HWCAP_A64_SVE: u64 = 1 << 9;
/// aarch64 PMUv3 cycle counter readable from EL0 (`mrs x, PMCCNTR_EL0`):
/// the probe found it live AND the kernel opened it (`PMUSERENR_EL0`, Kconfig
/// `PMU_USER`). Without the bit that read is an Undefined Instruction.
pub const HWCAP_A64_PMU_CYCLES: u64 = 1 << 10;
/// aarch64 PMUv3 retired-instruction counter readable from EL0
/// (`mrs x, PMEVCNTR0_EL0`, counting INST_RETIRED), as the cycle bit above.
/// Its width is 32 bits unless the PMU is v3p5.
pub const HWCAP_A64_PMU_INSTR: u64 = 1 << 11;

// ── riscv64 (cpu@0's device-tree ISA string) ────────────────────────────────

/// riscv64 Zbb: basic bit manipulation (`ror`, `rev8`, `clz`, ...).
pub const HWCAP_RV_ZBB: u64 = 1 << 0;
/// riscv64 Zbc: carry-less multiply (`clmul`, `clmulh`, `clmulr`).
pub const HWCAP_RV_ZBC: u64 = 1 << 1;
/// riscv64 V: the vector extension. Published only when the kernel also
/// lets ring 3 use it (it saves and restores the vector state).
pub const HWCAP_RV_V: u64 = 1 << 2;
/// riscv64 Zknh: SHA-2 instructions (`sha256sum0/1`, `sha256sig0/1`, ...).
pub const HWCAP_RV_ZKNH: u64 = 1 << 3;
/// riscv64 `rdcycle` readable from U-mode: the probe found it live AND the
/// kernel set `scounteren.CY` (Kconfig `PMU_USER`). Without the bit it traps.
pub const HWCAP_RV_PMU_CYCLES: u64 = 1 << 4;
/// riscv64 `rdinstret` readable from U-mode (`scounteren.IR`), as above.
pub const HWCAP_RV_PMU_INSTR: u64 = 1 << 5;
/// riscv64 F and D: the kernel gives a task the registers at its first use.
pub const HWCAP_RV_FD: u64 = 1 << 6;
/// riscv64 Zba: address generation (`sh1add`, `add.uw`, ...).
pub const HWCAP_RV_ZBA: u64 = 1 << 7;
/// riscv64 Zbs: single-bit operations (`bset`, `bext`, ...).
pub const HWCAP_RV_ZBS: u64 = 1 << 8;
/// riscv64 Zicond: `czero.eqz`, `czero.nez`.
pub const HWCAP_RV_ZICOND: u64 = 1 << 9;
/// riscv64 Zfa: additional floating-point instructions.
pub const HWCAP_RV_ZFA: u64 = 1 << 10;
/// riscv64 Zfhmin: half-precision loads, stores, moves and conversions. Not a promise of all of Zfh.
pub const HWCAP_RV_ZFH: u64 = 1 << 11;
/// riscv64 Zcb: additional compressed instructions.
pub const HWCAP_RV_ZCB: u64 = 1 << 12;
/// riscv64 Zawrs: `wrs.nto`, `wrs.sto`.
pub const HWCAP_RV_ZAWRS: u64 = 1 << 20;
/// riscv64 Zacas: `amocas.w`, `amocas.d`, `amocas.q`.
pub const HWCAP_RV_ZACAS: u64 = 1 << 21;
/// riscv64 Ztso: total store ordering. A property, not an instruction.
pub const HWCAP_RV_ZTSO: u64 = 1 << 22;

// Reserved numbers: the kernel sets neither yet.

/// riscv64 Zicboz: `cbo.zero` in U-mode, only with `senvcfg.CBZE` set.
pub const HWCAP_RV_ZICBOZ: u64 = 1 << 18;
/// riscv64 Zicbom: `cbo.clean` and `cbo.flush` in U-mode, only with `senvcfg.CBCFE` set.
pub const HWCAP_RV_ZICBOM: u64 = 1 << 19;

// ── x86_64 (CPUID, `arch/x86_64/src/features.rs`) ───────────────
//
// Each under its Kconfig `X86_<NAME>` policy.

/// x86_64 SSE4.2 (with SSE3/SSSE3/SSE4.1): `crc32`, `pcmpistri`, ...
pub const HWCAP_X86_SSE4_2: u64 = 1 << 0;
/// x86_64 POPCNT.
pub const HWCAP_X86_POPCNT: u64 = 1 << 1;
/// x86_64 AVX2, only with the YMM state enabled in XCR0 (the kernel saves
/// it per task; an XSAVE area too small for it clears the bit).
pub const HWCAP_X86_AVX2: u64 = 1 << 2;
/// x86_64 BMI1 (`andn`, `blsr`, `tzcnt`, ...).
pub const HWCAP_X86_BMI1: u64 = 1 << 3;
/// x86_64 BMI2 (`pdep`, `pext`, `mulx`, `shlx`, ...).
pub const HWCAP_X86_BMI2: u64 = 1 << 4;
/// x86_64 FMA3, only with the YMM state enabled in XCR0 (as AVX2).
pub const HWCAP_X86_FMA: u64 = 1 << 5;
/// x86_64 MOVBE.
pub const HWCAP_X86_MOVBE: u64 = 1 << 6;
/// x86_64 AES-NI (`aesenc`, `aesdec`, ...).
pub const HWCAP_X86_AES: u64 = 1 << 7;
/// x86_64 PCLMULQDQ: carry-less multiply.
pub const HWCAP_X86_PCLMULQDQ: u64 = 1 << 8;
/// x86_64 SHA-NI (`sha256rnds2`, `sha256msg1/2`, `sha1*`).
pub const HWCAP_X86_SHA_NI: u64 = 1 << 9;
/// x86_64 RDRAND.
pub const HWCAP_X86_RDRAND: u64 = 1 << 10;
/// x86_64 RDSEED.
pub const HWCAP_X86_RDSEED: u64 = 1 << 11;
/// x86_64 ADX (`adcx`, `adox`).
pub const HWCAP_X86_ADX: u64 = 1 << 12;
/// x86_64 FSGSBASE (`rdfsbase`, `wrgsbase`, ...), only with CR4.FSGSBASE
/// set: without it the instructions #UD. The bit also says the kernel keeps
/// both bases per thread, whoever wrote them. Today the kernel does not set
/// it, so the bit stays 0: the FS base is what `SYS_THREAD_CREATE` or
/// `DOMAIN_SET_THREAD_POINTER` installed, and the GS base is 0.
pub const HWCAP_X86_FSGSBASE: u64 = 1 << 13;
/// x86_64 protection keys (`rdpkru`/`wrpkru`), only with CR4.PKE set:
/// without it they #UD. Today the bit stays 0.
pub const HWCAP_X86_PKU: u64 = 1 << 14;
/// x86_64 CET indirect-branch tracking of ring 3: set only when the kernel
/// switches it on for an image that asks. That ring 0 has it (CR4.CET) or the
/// CPU does is not enough.
pub const HWCAP_X86_CET_IBT: u64 = 1 << 15;
/// x86_64 CET shadow stack of ring 3, on the same terms.
pub const HWCAP_X86_CET_SHSTK: u64 = 1 << 16;
/// x86_64 invariant TSC (CPUID.0x80000007:EDX\[8\]): `rdtsc` (and the vDSO
/// counter scale) keeps its rate across C/P-states. A property, not an
/// instruction: ring 3 may trust a TSC delta as time.
pub const HWCAP_X86_INVARIANT_TSC: u64 = 1 << 17;
/// x86_64 cycle counter readable from ring 3 with `rdpmc` (`CR4.PCE`, Kconfig
/// `PMU_USER`), the probe having found it live. The `rdpmc` index is
/// [`HWCAP_X86_PMU_FIXED`]'s.
pub const HWCAP_X86_PMU_CYCLES: u64 = 1 << 18;
/// x86_64 retired-instruction counter readable with `rdpmc`, as above.
pub const HWCAP_X86_PMU_INSTR: u64 = 1 << 19;
/// x86_64: the counters are Intel's fixed-function ones, so `rdpmc` takes
/// `(1 << 30) | 1` for cycles and `1 << 30` for instructions; clear (AMD),
/// they are core counters 0 (cycles) and 1 (instructions). Counters are 48
/// bits wide.
pub const HWCAP_X86_PMU_FIXED: u64 = 1 << 20;

// ── Per-ISA tables ──────────────────────────────────────────────────────────
//
// Each ISA's bits, listed once. `*_ALL` is their union; the asserts below
// prove every bit is a single bit and none repeats within its ISA (the union
// of N distinct single bits has N bits set). Across ISAs the numbers overlap
// by design.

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
const RV_BITS: [u64; 18] = [
    HWCAP_RV_ZBB, HWCAP_RV_ZBC, HWCAP_RV_V, HWCAP_RV_ZKNH, HWCAP_RV_PMU_CYCLES, HWCAP_RV_PMU_INSTR,
    HWCAP_RV_FD, HWCAP_RV_ZBA, HWCAP_RV_ZBS, HWCAP_RV_ZICOND, HWCAP_RV_ZFA, HWCAP_RV_ZFH, HWCAP_RV_ZCB,
    HWCAP_RV_ZICBOZ, HWCAP_RV_ZICBOM, HWCAP_RV_ZAWRS, HWCAP_RV_ZACAS, HWCAP_RV_ZTSO,
];
const X86_BITS: [u64; 21] = [
    HWCAP_X86_SSE4_2, HWCAP_X86_POPCNT, HWCAP_X86_AVX2, HWCAP_X86_BMI1, HWCAP_X86_BMI2,
    HWCAP_X86_FMA, HWCAP_X86_MOVBE, HWCAP_X86_AES, HWCAP_X86_PCLMULQDQ, HWCAP_X86_SHA_NI,
    HWCAP_X86_RDRAND, HWCAP_X86_RDSEED, HWCAP_X86_ADX, HWCAP_X86_FSGSBASE, HWCAP_X86_PKU,
    HWCAP_X86_CET_IBT, HWCAP_X86_CET_SHSTK, HWCAP_X86_INVARIANT_TSC,
    HWCAP_X86_PMU_CYCLES, HWCAP_X86_PMU_INSTR, HWCAP_X86_PMU_FIXED,
];

/// Every bit aarch64 defines in the `hwcap` word.
pub const HWCAP_A64_ALL: u64 = union(&A64_BITS);
/// Every bit riscv64 defines in the `hwcap` word.
pub const HWCAP_RV_ALL: u64 = union(&RV_BITS);
/// Every bit x86_64 defines in the `hwcap` word.
pub const HWCAP_X86_ALL: u64 = union(&X86_BITS);

const _: () = assert!(all_unique_single_bits(&A64_BITS));
const _: () = assert!(all_unique_single_bits(&RV_BITS));
const _: () = assert!(all_unique_single_bits(&X86_BITS));
const _: () = assert!(
    HWCAP_A64_ALL.count_ones() as usize == A64_BITS.len()
        && HWCAP_RV_ALL.count_ones() as usize == RV_BITS.len()
        && HWCAP_X86_ALL.count_ones() as usize == X86_BITS.len()
);

// ── The layout series ───────────────────────────────────────────────────────
//
// Both pages grow by whole words appended behind what is published, one step
// per landed card, each with its own minor constant: a word is never grown in
// place and never moved, so a reader of any minor of the major reads the
// offsets it knows. A step's offsets are fixed here, before its card lands;
// until then no kernel writes them. A minor may be skipped (a step the owner
// declines): the others keep their numbers.

/// Skipped per-task page minor; no words were assigned.
pub const VDSO_TASK_RESERVED_UNUSED: u16 = 1;
/// Per-task page minor of the run-time words.
pub const VDSO_TASK_RESERVED_RUNTIME: u16 = 2;
/// Per-task page minor of the address-space word.
pub const VDSO_TASK_MINOR_VA_TOP: u16 = 6;

/// Per-task page, [`VDSO_TASK_RESERVED_RUNTIME`]: `u64` nanoseconds the task has
/// run, behind [`VTP_LAST_DECISION`] and the sensor count.
pub const VTP_RUNTIME_NS: usize = VTP_SENSOR_COUNT + 8;
/// `u64`: the vDSO-clock nanosecond the task last went on a CPU.
pub const VTP_ON_CPU_SINCE: usize = VTP_SENSOR_COUNT + 16;
/// Per-task page, [`VDSO_TASK_MINOR_SYSCALLS`]: `u64` system calls the task has made, every number counted once as it
/// enters the kernel (a call the pledge mask refuses too), from the task's own start and never reset by an exec.
/// Published with the other counters, so it is as current as the last timer interrupt; 0 when the kernel counts no
/// entries (`DOMAIN_ENTRY_COUNTERS` off) or for a task with no Domain.
pub const VTP_SYSCALLS: usize = VTP_SENSOR_COUNT + 24;
/// Per-task page, [`VDSO_TASK_MINOR_VA_TOP`]: `u64`, one past the highest
/// address the kernel maps for the task's Domain, fixed for its life. The build,
/// the machine and the image decide it, not the ISA: an allocator that keeps
/// marks in the high bits of a pointer reads it instead of assuming a width.
pub const VTP_USER_VA_TOP: usize = VTP_SENSOR_COUNT + 40;

/// Per-task page, [`VDSO_TASK_MINOR_SENSORS`]: `u32`, one past the last slot
/// the task has bound (0: none). A slot below it whose `seq` is 0 holds nothing.
/// The reader walks the slots up to it: the first [`VTP_SENSOR_SLOTS`] at [`VTP_SENSORS`], any more from
/// [`VTP_SENSORS_EXT`], at most [`VTP_SENSOR_COUNT_MAX`].
pub const VTP_SENSOR_COUNT: usize = VTP_LAST_DECISION + 8;
/// Offset of the first slot past [`VTP_SENSOR_SLOTS`]: slot `i` is at
/// `VTP_SENSORS_EXT + (i - VTP_SENSOR_SLOTS) * VTP_SENSOR_STRIDE`.
pub const VTP_SENSORS_EXT: usize = 768;
/// The largest count that fits the smallest page.
pub const VTP_SENSOR_COUNT_MAX: usize = VTP_SENSOR_SLOTS + (4096 - VTP_SENSORS_EXT) / VTP_SENSOR_STRIDE;
/// Slot-relative `u32`, [`VDSO_TASK_MINOR_SENSORS`]: the published sample's
/// `azos_abi::sensor_sample::SENSOR_SAMPLE_FLAG_*`, under the page's sequence with the payload.
pub const VTP_SENSOR_FLAGS: usize = 56;
/// Slot-relative `u32`, [`VDSO_TASK_MINOR_SENSORS`]: the sensor instance the
/// slot publishes.
pub const VTP_SENSOR_INSTANCE: usize = 60;

const _: () = {
    assert!(VDSO_LAYOUT_MINOR_PAGE_SIZE < VDSO_LAYOUT_MINOR_CLOCK && VDSO_LAYOUT_MINOR_CLOCK < VDSO_LAYOUT_MINOR_NCPU);
    assert!(VDSO_TASK_RESERVED_RUNTIME < VDSO_TASK_MINOR_SYSCALLS && VDSO_TASK_MINOR_SYSCALLS < VDSO_TASK_MINOR_DOMAIN_LABEL);
    assert!(VDSO_TASK_MINOR_DOMAIN_LABEL < VDSO_TASK_MINOR_SENSORS && VDSO_TASK_MINOR_SENSORS < VDSO_TASK_MINOR_VA_TOP);
    assert!(VDSO_RNG_FLAGS_OFFSET + 8 <= VDSO_CLOCK2_OFFSET && VDSO_CLOCK2_OFFSET % 8 == 0);
    assert!(VDSO_CLOCK2_RATE_PPB + 8 <= VDSO_CLOCK2_STEP_GEN && VDSO_CLOCK2_STEP_GEN + 8 <= VDSO_CLOCK2_OFFSET + VDSO_CLOCK2_SIZE);
    assert!(VDSO_ONLINE_MASK_AT % 8 == 0 && VDSO_ONLINE_MASK_MAX % 8 == 0 && VDSO_DATA_END <= 0x1000);
    assert!(VTP_SENSOR_COUNT + 4 <= VTP_RUNTIME_NS && VTP_SYSCALLS + 8 <= VTP_DOMAIN_LABEL && VTP_DOMAIN_LABEL + 8 <= VTP_USER_VA_TOP && VTP_USER_VA_TOP + 8 <= VTP_SENSORS_EXT);
    assert!(VTP_SENSORS_EXT % VTP_SENSOR_STRIDE == 0 && VTP_SENSORS_EXT >= VTP_LAST_DECISION + 8);
    assert!(VTP_SENSOR_FLAGS == VTP_SENSOR_STRIDE - 8 && VTP_SENSOR_INSTANCE == VTP_SENSOR_FLAGS + 4);
};
