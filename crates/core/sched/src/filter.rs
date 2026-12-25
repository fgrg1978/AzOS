// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Seccomp whitelist and the creation-time parameters. No reference to the TCB.

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU8};
use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};

/// Maximum number of allowed syscalls per process. [`Self::allow`] drops entries past the bound in silence, and a dropped allow leaves the syscall denied.
pub const SYSCALL_FILTER_MAX: usize = azos_limits::SYSCALL_FILTER_MAX;

/// Numbers the membership bitmap covers. A real syscall sits below `SYS_NR_RESERVED_UPPER` and is answered from the bitmap. A number at or past this bound takes the list scan. The bound is a multiple of 32.
pub const SYSCALL_FILTER_BITMAP_BITS: usize = 672;

/// `u32` words in [`SyscallFilter::bits`]. `srlw` and `lsr w` take the shift mod 32, so the bit test needs no mask. The 2-byte fields stay where they are, with no padding before the words.
const BITMAP_WORDS: usize = SYSCALL_FILTER_BITMAP_BITS / 32;
const _: () = assert!(SYSCALL_FILTER_BITMAP_BITS % 32 == 0, "the bitmap is whole u32 words");

/// `allowed` is the list. `bits` is the same set, and the dispatcher reads that. [`Self::allow`] writes both in one step. Exec replaces the address space and leaves this field. Fork copies the whole struct.
#[repr(C)]
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub struct SyscallFilter {
    pub enabled: bool,
    pub allowed: [u16; SYSCALL_FILTER_MAX],
    pub count: u8,
    /// Unlisted syscalls are let through and recorded. Meaningless while `enabled` is false.
    pub audit: bool,
    /// Not `pub`: a writer outside this file could set `bits` and not `allowed`.
    pub(crate) bits: [u32; BITMAP_WORDS],
    /// Bit `k`: kernel-hosted endpoint with host key `k` (`azos_devif::key`, from 1), in word `k / 32`. The syscall list cannot name that once a device is an endpoint op.
    pub ifaces: [u32; IFACE_WORDS],
    /// Bit `c` of entry `k`: ops of class `c` on handles of kind `k`. The syscall list cannot name that once operations are `SYS_INVOKE` ops.
    pub ops: [u16; FILTER_OP_KINDS],
}

/// Kinds a filter's `ops` can hold (`azos_abi::invoke::OP_KINDS`).
pub const FILTER_OP_KINDS: usize = 16;

/// Host keys a filter's `ifaces` can hold (`azos_devif::key` is dense from 1).
pub const FILTER_IFACE_KEYS: u16 = 32 * IFACE_WORDS as u16;
const IFACE_WORDS: usize = 2;

// `Task` tripwires add `SYSCALL_FILTER_SIZE` to the frozen offset of `syscall_filter`. With 128 entries: count 258, audit 259, bits 260, size 384 (96 entries: 194/195/196/320).
pub const SYSCALL_FILTER_COUNT_OFFSET: usize = 2 + 2 * SYSCALL_FILTER_MAX;
pub const SYSCALL_FILTER_AUDIT_OFFSET: usize = SYSCALL_FILTER_COUNT_OFFSET + 1;
pub const SYSCALL_FILTER_BITS_OFFSET: usize = (SYSCALL_FILTER_AUDIT_OFFSET + 1 + 3) & !3;
pub const SYSCALL_FILTER_IFACES_OFFSET: usize = SYSCALL_FILTER_BITS_OFFSET + 4 * BITMAP_WORDS;
pub const SYSCALL_FILTER_OPS_OFFSET: usize = SYSCALL_FILTER_IFACES_OFFSET + 4 * IFACE_WORDS;
pub const SYSCALL_FILTER_SIZE: usize = SYSCALL_FILTER_OPS_OFFSET + 2 * FILTER_OP_KINDS;
const _: () = assert!(
    core::mem::size_of::<SyscallFilter>() == SYSCALL_FILTER_SIZE,
    "SyscallFilter changed size: every Task offset after syscall_filter moves",
);
const _: () = assert!(
    core::mem::offset_of!(SyscallFilter, count) == SYSCALL_FILTER_COUNT_OFFSET,
    "`count` follows the list",
);
const _: () = assert!(
    core::mem::offset_of!(SyscallFilter, audit) == SYSCALL_FILTER_AUDIT_OFFSET,
    "`audit` must sit in the byte after `count`",
);
const _: () = assert!(
    core::mem::offset_of!(SyscallFilter, bits) == SYSCALL_FILTER_BITS_OFFSET,
    "`bits` is appended after `audit`; the other fields must not move",
);
const _: () = assert!(
    core::mem::offset_of!(SyscallFilter, ifaces) == SYSCALL_FILTER_IFACES_OFFSET,
    "`ifaces` is appended after `bits`; the other fields must not move",
);
const _: () = assert!(
    core::mem::offset_of!(SyscallFilter, ops) == SYSCALL_FILTER_OPS_OFFSET,
    "`ops` is appended after `ifaces`; the other fields must not move",
);
// `count` is a `u8`: the list must stay addressable by it.
const _: () = assert!(SYSCALL_FILTER_MAX <= u8::MAX as usize);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FilterVerdict {
    Allow,
    Audit,
    Deny,
    /// Filter word 0: a non-native personality, or a foreign-mode trap to reflect. Only `scheduler::current_syscall_verdict` returns it, and only with `PERSONALITY_LINUX` or `PERSONALITY_FOREIGN`. [`SyscallFilter::verdict_for`] never does.
    Personality,
}

/// Full copies use the slot lock. A forced stop can tighten a running task's filter during an in-place verdict.
#[repr(C)]
pub struct SlotFilter {
    enabled: AtomicBool,
    allowed: [AtomicU16; SYSCALL_FILTER_MAX],
    count: AtomicU8,
    audit: AtomicBool,
    bits: [AtomicU32; BITMAP_WORDS],
    ifaces: [AtomicU32; IFACE_WORDS],
    ops: [AtomicU16; FILTER_OP_KINDS],
}

const _: () = assert!(core::mem::size_of::<SlotFilter>() == SYSCALL_FILTER_SIZE);

impl SlotFilter {
    #[cfg(test)]
    pub(crate) const fn disabled() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            allowed: [const { AtomicU16::new(0) }; SYSCALL_FILTER_MAX],
            count: AtomicU8::new(0),
            audit: AtomicBool::new(false),
            bits: [const { AtomicU32::new(0) }; BITMAP_WORDS],
            ifaces: [const { AtomicU32::new(0) }; IFACE_WORDS],
            ops: [const { AtomicU16::new(0) }; FILTER_OP_KINDS],
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.enabled.load(Acquire)
    }

    pub(crate) fn snapshot(&self) -> SyscallFilter {
        SyscallFilter {
            enabled: self.enabled(),
            allowed: core::array::from_fn(|i| self.allowed[i].load(Relaxed)),
            count: self.count.load(Relaxed),
            audit: self.audit.load(Relaxed),
            bits: core::array::from_fn(|i| self.bits[i].load(Relaxed)),
            ifaces: core::array::from_fn(|i| self.ifaces[i].load(Relaxed)),
            ops: core::array::from_fn(|i| self.ops[i].load(Relaxed)),
        }
    }

    pub(crate) fn store(&self, f: &SyscallFilter) {
        for (dst, &src) in self.allowed.iter().zip(&f.allowed) {
            dst.store(src, Relaxed);
        }
        for (dst, &src) in self.bits.iter().zip(&f.bits) {
            dst.store(src, Relaxed);
        }
        for (dst, &src) in self.ops.iter().zip(&f.ops) {
            dst.store(src, Relaxed);
        }
        self.count.store(f.count, Relaxed);
        self.audit.store(f.audit, Relaxed);
        for (dst, &src) in self.ifaces.iter().zip(&f.ifaces) {
            dst.store(src, Relaxed);
        }
        self.enabled.store(f.enabled, Release);
    }

    pub(crate) fn force_stop(&self) {
        self.count.store(0, Relaxed);
        self.audit.store(false, Relaxed);
        for word in &self.bits {
            word.store(0, Relaxed);
        }
        self.enabled.store(true, Release);
    }

    #[inline]
    pub(crate) fn verdict_for(&self, num: u64) -> FilterVerdict {
        if !self.enabled() {
            return FilterVerdict::Allow;
        }
        let listed = if num < SYSCALL_FILTER_BITMAP_BITS as u64 {
            self.bits[num as usize / 32].load(Relaxed) & (1 << (num & 31)) != 0
        } else if num > u16::MAX as u64 {
            return FilterVerdict::Deny;
        } else {
            let n = usize::from(self.count.load(Relaxed)).min(SYSCALL_FILTER_MAX);
            self.allowed[..n].iter().any(|a| u64::from(a.load(Relaxed)) == num)
        };
        self.verdict(listed)
    }

    #[inline]
    pub(crate) fn iface_verdict(&self, key: u16) -> FilterVerdict {
        if !self.enabled() {
            return FilterVerdict::Allow;
        }
        if key >= FILTER_IFACE_KEYS {
            return FilterVerdict::Deny;
        }
        self.verdict(self.ifaces[key as usize / 32].load(Relaxed) & (1 << (key & 31)) != 0)
    }

    #[inline]
    pub(crate) fn op_verdict(&self, kind: u8, class: u8) -> FilterVerdict {
        if !self.enabled() {
            return FilterVerdict::Allow;
        }
        let listed = self.ops.get(kind as usize).is_some_and(|w| w.load(Relaxed) & (1 << (class & 15)) != 0);
        self.verdict(listed)
    }

    #[inline]
    fn verdict(&self, listed: bool) -> FilterVerdict {
        if listed {
            FilterVerdict::Allow
        } else if self.audit.load(Relaxed) {
            FilterVerdict::Audit
        } else {
            FilterVerdict::Deny
        }
    }
}

impl SyscallFilter {
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            allowed: [0; SYSCALL_FILTER_MAX],
            count: 0,
            audit: false,
            bits: [0; BITMAP_WORDS],
            ifaces: [0; IFACE_WORDS],
            ops: [0; FILTER_OP_KINDS],
        }
    }

    #[inline]
    pub fn iface_verdict(&self, key: u16) -> FilterVerdict {
        if !self.enabled {
            return FilterVerdict::Allow;
        }
        if self.names_iface(key) {
            FilterVerdict::Allow
        } else if self.audit && key < FILTER_IFACE_KEYS {
            FilterVerdict::Audit
        } else {
            FilterVerdict::Deny
        }
    }

    #[inline]
    pub fn op_verdict(&self, kind: u8, class: u8) -> FilterVerdict {
        if !self.enabled {
            return FilterVerdict::Allow;
        }
        if (kind as usize) < FILTER_OP_KINDS && (self.ops[kind as usize] >> (class & 15)) & 1 != 0 {
            FilterVerdict::Allow
        } else if self.audit {
            FilterVerdict::Audit
        } else {
            FilterVerdict::Deny
        }
    }

    pub fn op_listed(&self, kind: u8, class: u8) -> bool {
        !self.enabled || ((kind as usize) < FILTER_OP_KINDS && (self.ops[kind as usize] >> (class & 15)) & 1 != 0)
    }

    pub fn allow_op(&mut self, op: u16) {
        let (kind, class) = (op >> 12, (op >> 8) & 15);
        if (kind as usize) < FILTER_OP_KINDS {
            self.ops[kind as usize] |= 1 << class;
        }
    }

    /// Seeding asks this, not [`Self::iface_verdict`]: a capability is not granted because the image is in audit mode.
    pub fn iface_listed(&self, key: u16) -> bool {
        !self.enabled || self.names_iface(key)
    }

    #[inline]
    fn names_iface(&self, key: u16) -> bool {
        self.ifaces.get(key as usize / 32).is_some_and(|w| w >> (key & 31) & 1 != 0)
    }

    pub fn allow_iface(&mut self, key: u16) {
        if key < FILTER_IFACE_KEYS {
            self.ifaces[key as usize / 32] |= 1u32 << (key & 31);
        }
    }

    #[inline]
    pub fn verdict(&self, syscall_num: u16) -> FilterVerdict {
        // A `u16` widened here never trips `verdict_for`'s `> u16::MAX` refusal.
        self.verdict_for(syscall_num as u64)
    }

    /// A number past `u16::MAX` is refused, audit included. Compared by its low 16 bits, `65536 + n` would pass as a listed `n`.
    #[inline]
    pub fn verdict_for(&self, num: u64) -> FilterVerdict {
        if !self.enabled {
            return FilterVerdict::Allow;
        }
        let listed = if num < SYSCALL_FILTER_BITMAP_BITS as u64 {
            // Written out because `overflow-checks = true` would otherwise check a shift that `& 31` already bounds.
            (self.bits[(num / 32) as usize] >> (num as u32 & 31)) & 1 != 0
        } else if num > u16::MAX as u64 {
            return FilterVerdict::Deny;
        } else {
            self.listed_past_bitmap(num)
        };
        if listed {
            FilterVerdict::Allow
        } else if self.audit {
            FilterVerdict::Audit
        } else {
            FilterVerdict::Deny
        }
    }

    /// `count` is clamped to the array: a corrupted `count` cannot read past `allowed`.
    #[inline(always)]
    fn listed_past_bitmap(&self, num: u64) -> bool {
        let n = (self.count as usize).min(SYSCALL_FILTER_MAX);
        self.allowed[..n].iter().any(|&listed| listed as u64 == num)
    }

    /// Reference the bitmap is checked against. Never compiled into the kernel.
    #[cfg(test)]
    pub fn verdict_for_linear_scan_reference(&self, num: u64) -> FilterVerdict {
        if !self.enabled {
            return FilterVerdict::Allow;
        }
        if num > u16::MAX as u64 {
            return FilterVerdict::Deny;
        }
        let n = (self.count as usize).min(SYSCALL_FILTER_MAX);
        for &listed in &self.allowed[..n] {
            if listed as u64 == num {
                return FilterVerdict::Allow;
            }
        }
        if self.audit { FilterVerdict::Audit } else { FilterVerdict::Deny }
    }

    /// Blind to `audit`: an unlisted call under an audit filter is `false` here and `Audit` from [`Self::verdict`].
    #[inline]
    pub fn is_allowed(&self, syscall_num: u16) -> bool {
        if !self.enabled { return true; }
        let n = syscall_num as usize;
        if n < SYSCALL_FILTER_BITMAP_BITS {
            (self.bits[n / 32] >> (n as u32 & 31)) & 1 != 0
        } else {
            self.listed_past_bitmap(n as u64)
        }
    }

    /// What `self` and `by` both list. A filter that is not enabled lists everything; one that only audits stays so only if both do.
    pub fn narrowed(&self, by: &Self) -> Self {
        if !by.enabled {
            return *self;
        }
        if !self.enabled {
            return *by;
        }
        let mut out = Self { enabled: true, audit: self.audit && by.audit, ..Self::disabled() };
        for &n in self.allowed[..(self.count as usize).min(SYSCALL_FILTER_MAX)].iter().filter(|&&n| by.is_allowed(n)) {
            out.allow(n);
        }
        for (o, (a, b)) in out.ifaces.iter_mut().zip(self.ifaces.iter().zip(&by.ifaces)) {
            *o = a & b;
        }
        for (o, (a, b)) in out.ops.iter_mut().zip(self.ops.iter().zip(&by.ops)) {
            *o = a & b;
        }
        out
    }

    /// The bit is set in the same capacity guard as the list entry, so a dropped entry is missing from both.
    pub fn allow(&mut self, syscall_num: u16) {
        if (self.count as usize) < SYSCALL_FILTER_MAX {
            self.allowed[self.count as usize] = syscall_num;
            self.count += 1;
            let n = syscall_num as usize;
            if n < SYSCALL_FILTER_BITMAP_BITS {
                self.bits[n / 32] |= 1u32 << (n as u32 & 31);
            }
        }
    }
}

/// `cpu_enqueue_locked` publishes the task and rings the doorbell before it returns. These fields are filled under the same `POOL_LOCK`, or the task runs with `SyscallFilter::disabled()`, which allows everything. `None` / `0` keeps the creation-time default.
#[derive(Clone, Copy, Default)]
pub struct TaskInit {
    pub syscall_filter: Option<SyscallFilter>,
    /// `None` means `DEFAULT_SCHED_CLASS_RAW`.
    pub class_raw: Option<u8>,
    /// `0` for none. Set under the same `POOL_LOCK`, after `exit_note::admits`.
    pub parent: u32,
    /// The ABI to install before first dispatch.
    pub abi: u8,
    /// `0` unless the task is a thread and shares its creator's.
    #[cfg(feature = "personality-state")]
    pub personality_state: u64,
    /// `None` for a task that is its own process.
    pub domain: Option<u32>,
}
