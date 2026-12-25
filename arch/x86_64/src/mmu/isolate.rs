// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring 3 on a root of its own (Kconfig `X86_ISOLATE_KERNEL`), so a core that reads past the privilege check finds no kernel memory to read.
//! The device windows of the user half stay, uncached, for every space.
//!
//! A user space's root is a pair of frames: the kernel's, with everything, and next to it (bit 12) the one ring 3 runs on. Below them the
//! user half is one set of tables. The kernel half of ring 3's holds what the CPU touches before the entry changes CR3, and nothing else ([`Stays`]).
//! With PCIDs the pair has two, apart by bit 11, and that needs INVPCID: `invlpg` reaches the live one only.

use super::{is_leaf, is_table, map, vpn, TableMem, WalkError, CR3_NOFLUSH, KERNEL_HALF_FIRST_SLOT, PAGE_SIZE, PT_ENTRIES};
use azos_arch_api::PagePerms;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

/// Is the code in this kernel at all?
pub const BUILT: bool = azos_arch_api::isa::x86_64::ISOLATE_KERNEL.allowed();

/// From the kernel's root to ring 3's.
pub const USER_ROOT: usize = PAGE_SIZE;
/// From the kernel's PCID of a space to ring 3's. No address-space tag has it.
pub const USER_PCID: u16 = 1 << 11;

static ON: AtomicBool = AtomicBool::new(false);
/// A root page with the kernel half every user root gets. 0 before [`publish`].
static TEMPLATE: AtomicUsize = AtomicUsize::new(0);

/// The boot CPU's decision, before the first page table is allocated.
pub fn decide(on: bool) {
    ON.store(BUILT && on, Ordering::Relaxed);
}

#[inline(always)]
pub fn on() -> bool {
    BUILT && ON.load(Ordering::Relaxed)
}

/// What the entry and the exit XOR into CR3. Bit 63 is clear in a CR3 read, so it is set on the way to either root: neither PCID is flushed.
pub const fn cr3_flip(pcid: bool) -> u64 {
    if pcid { USER_ROOT as u64 | USER_PCID as u64 | CR3_NOFLUSH } else { USER_ROOT as u64 }
}

/// Has an isolated kernel with PCIDs run on a CPU that has them? QEMU's own emulation has neither PCID nor INVPCID: it takes KVM or a PC
/// (gate row `x86_64: isolated kernel boots (PCID)`). Until one is green the slower way stands: each CR3 write drops the TLB.
pub const PCID_PROVEN: bool = false;

/// PCIDs without INVPCID would leave ring 3's entries of a page that is gone. `proven` is [`PCID_PROVEN`], or a run that is to prove it.
pub const fn pcid_usable(isolated: bool, invpcid: bool, proven: bool) -> bool {
    !isolated || invpcid && proven
}

/// The kernel's pages that stay mapped while ring 3 runs, and why none holds a secret.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stays {
    /// The entry and exit code. Instructions that are in every copy of the image.
    EntryText,
    /// The interrupt descriptor table: addresses of the entry code.
    Idt,
    /// One CPU's descriptor table, TSS and entry stacks. Addresses of itself, the ports open to the thread, and between two entries the
    /// RIP, RSP and RFLAGS that CPU last returned to ring 3 with. The general registers an entry or an exit saves here are cleared before it leaves, and no
    /// kernel stack and no address outside the image is ever here.
    CpuEntry,
}

impl Stays {
    pub const fn perms(self) -> PagePerms {
        match self {
            Stays::EntryText => PagePerms::KERNEL_RX,
            Stays::Idt => PagePerms::KERNEL_RO,
            Stays::CpuEntry => PagePerms::KERNEL_RW,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Span {
    pub what: Stays,
    pub va: usize,
    pub pa: usize,
    pub bytes: usize,
}

/// Maps `spans` and nothing else, in 4 KiB leaves. Whole pages only: a part of one would bring its neighbour with it.
pub fn build<M: TableMem>(mem: &mut M, levels: usize, spans: impl IntoIterator<Item = Span>) -> Result<usize, WalkError> {
    let root = mem.alloc_table().ok_or(WalkError::NoMemory)?;
    for s in spans {
        if (s.va | s.pa | s.bytes) & (PAGE_SIZE - 1) != 0 || vpn(s.va, levels - 1) < KERNEL_HALF_FIRST_SLOT {
            return Err(WalkError::Misaligned);
        }
        for off in (0..s.bytes).step_by(PAGE_SIZE) {
            map(mem, root, levels, s.va + off, s.pa + off, 0, s.what.perms(), false)?;
        }
    }
    Ok(root)
}

pub fn publish(template: usize) {
    TEMPLATE.store(template, Ordering::Release);
}

pub fn template() -> usize {
    TEMPLATE.load(Ordering::Acquire)
}

/// The two roots of a space, the kernel's words first.
pub type Pair = [AtomicU64; 2 * PT_ENTRIES];

/// The kernel half of a new pair's second root.
pub fn fill_kernel_half(pair: &Pair, template: &[AtomicU64; PT_ENTRIES]) {
    for (to, from) in pair[PT_ENTRIES..].iter().zip(template).skip(KERNEL_HALF_FIRST_SLOT) {
        to.store(from.load(Ordering::Relaxed), Ordering::Release);
    }
}

/// Ring 3 faulted under root slot `slot`: true when the kernel's root has a table there that ring 3's had not, and now has.
/// mm installs a table under a root once and takes none away before the space ends, so nothing is ever removed here.
pub fn follow(pair: &Pair, slot: usize, level: usize) -> bool {
    if slot >= KERNEL_HALF_FIRST_SLOT {
        return false;
    }
    let w = pair[slot].load(Ordering::Acquire);
    debug_assert!(!is_leaf(w, level));
    if !is_table(w, level) || super::phys_addr(pair[PT_ENTRIES + slot].load(Ordering::Relaxed)) == super::phys_addr(w) {
        return false;
    }
    pair[PT_ENTRIES + slot].store(w, Ordering::Release);
    true
}
