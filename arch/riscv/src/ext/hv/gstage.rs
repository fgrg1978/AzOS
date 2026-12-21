// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! G-stage (`hgatp`, privileged spec 1.12). The root is 16 KiB and 16 KiB aligned, so the low two bits of `hgatp.PPN` are zero. Sv39x4 covers 41 GPA bits, Sv48x4 covers 50.
//! Every access is a user access, so a leaf needs `U=1`. Non-leaf PTEs keep `U`, `A`, and `D` clear. `G` is reserved. Without Svadu a clear `A`, or a clear `D` on a write, faults, so leaves preset both.

pub const PTE_V: u64 = 1 << 0;
pub const PTE_R: u64 = 1 << 1;
pub const PTE_W: u64 = 1 << 2;
pub const PTE_X: u64 = 1 << 3;
pub const PTE_U: u64 = 1 << 4;
pub const PTE_G: u64 = 1 << 5;
pub const PTE_A: u64 = 1 << 6;
pub const PTE_D: u64 = 1 << 7;
const PTE_PPN_SHIFT: u32 = 10;
/// PPN is bits 53:10. Host physical addresses stop at 56 bits.
const PTE_PPN_MASK: u64 = ((1 << 44) - 1) << PTE_PPN_SHIFT;

pub const PA_LIMIT: u64 = 1 << 56;

const PAGE_SHIFT: u32 = 12;
const PAGE_BYTES: u64 = 1 << PAGE_SHIFT;
/// 2048 entries of 8 bytes, so four pages.
pub const ROOT_PAGES: usize = 4;
const ROOT_ENTRIES: usize = 2048;
const TABLE_ENTRIES: usize = 512;

/// `W` without `R` is reserved. An empty set would read as a table pointer. Neither can be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GPerms {
    r: bool,
    w: bool,
    x: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Fetch,
    Load,
    Store,
}

impl GPerms {
    pub const RO: GPerms = GPerms { r: true, w: false, x: false };
    pub const RW: GPerms = GPerms { r: true, w: true, x: false };
    pub const RX: GPerms = GPerms { r: true, w: false, x: true };
    pub const RWX: GPerms = GPerms { r: true, w: true, x: true };
    /// Execute-only is legal (`R=0`, `X=1`).
    pub const X: GPerms = GPerms { r: false, w: false, x: true };

    /// `None` for an empty set, or for write without read.
    pub const fn new(r: bool, w: bool, x: bool) -> Option<GPerms> {
        if (!r && !w && !x) || (w && !r) {
            None
        } else {
            Some(GPerms { r, w, x })
        }
    }

    pub const fn readable(self) -> bool { self.r }
    pub const fn writable(self) -> bool { self.w }
    pub const fn executable(self) -> bool { self.x }

    pub const fn allows(self, a: Access) -> bool {
        match a {
            Access::Fetch => self.x,
            Access::Load => self.r,
            Access::Store => self.w,
        }
    }

    const fn bits(self) -> u64 {
        (if self.r { PTE_R } else { 0 })
            | (if self.w { PTE_W | PTE_D } else { 0 })
            | (if self.x { PTE_X } else { 0 })
    }
}

/// `U` is set because G-stage accesses are user accesses. `A` is preset, and `D` when the page is writable.
pub const fn leaf_pte(hpa: u64, perms: GPerms) -> u64 {
    ((hpa >> PAGE_SHIFT) << PTE_PPN_SHIFT) | PTE_V | PTE_U | PTE_A | perms.bits()
}

/// `V` and the PPN. Every other bit stays zero, `U`, `A`, and `D` included.
pub const fn table_pte(table_pa: u64) -> u64 {
    ((table_pa >> PAGE_SHIFT) << PTE_PPN_SHIFT) | PTE_V
}

pub const fn pte_valid(pte: u64) -> bool {
    pte & PTE_V != 0
}


pub const fn pte_is_leaf(pte: u64) -> bool {
    pte & (PTE_R | PTE_W | PTE_X) != 0
}


pub const fn pte_pa(pte: u64) -> u64 {
    ((pte & PTE_PPN_MASK) >> PTE_PPN_SHIFT) << PAGE_SHIFT
}

/// `None` when R/W/X is a reserved combination.
pub const fn pte_perms(pte: u64) -> Option<GPerms> {
    GPerms::new(pte & PTE_R != 0, pte & PTE_W != 0, pte & PTE_X != 0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// 3 levels, 41-bit guest physical.
    Sv39x4,
    /// 4 levels, 50-bit guest physical.
    Sv48x4,
}

impl Mode {
    pub const fn hgatp_mode(self) -> u64 {
        match self {
            Mode::Sv39x4 => super::csr::HGATP_MODE_SV39X4,
            Mode::Sv48x4 => super::csr::HGATP_MODE_SV48X4,
        }
    }

    pub const fn from_hgatp_mode(m: u64) -> Option<Mode> {
        match m {
            super::csr::HGATP_MODE_SV39X4 => Some(Mode::Sv39x4),
            super::csr::HGATP_MODE_SV48X4 => Some(Mode::Sv48x4),
            _ => None,
        }
    }

    pub const fn root_level(self) -> u8 {
        match self {
            Mode::Sv39x4 => 2,
            Mode::Sv48x4 => 3,
        }
    }

    pub const fn gpa_bits(self) -> u32 {
        PAGE_SHIFT + 9 * (self.root_level() as u32) + 11
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PageSize {
    K4 = 0,
    M2 = 1,
    G1 = 2,
    G512 = 3,
}

impl PageSize {
    pub const fn level(self) -> u8 { self as u8 }
    pub const fn bytes(self) -> u64 { 1 << (PAGE_SHIFT + 9 * self as u32) }
    const ALL: [PageSize; 4] = [PageSize::G512, PageSize::G1, PageSize::M2, PageSize::K4];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    BadSize,
    Misaligned,
    /// GPA does not fit the mode, or the HPA is at or above 56 bits.
    OutOfRange,
    AlreadyMapped,
    /// A larger leaf already covers this GPA, or smaller pages sit under it.
    Overlap,
    NotMapped,
    NoMemory,
}

/// `alloc` returns zeroed memory, aligned to `pages * 4096`. [`ROOT_PAGES`] for a root, one page otherwise.
pub trait TableMem {
    fn alloc(&mut self, pages: usize) -> Option<u64>;
    fn free(&mut self, pa: u64, pages: usize);
    fn read(&self, table: u64, index: usize) -> u64;
    fn write(&mut self, table: u64, index: usize, pte: u64);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Translation {
    pub hpa: u64,
    pub perms: GPerms,
    pub size: PageSize,
}

/// Holds no memory of its own. Tables live in the [`TableMem`] [`GStage::destroy`] frees.
#[derive(Clone, Copy, Debug)]
pub struct GStage {
    root: u64,
    mode: Mode,
}

const fn index_of(gpa: u64, level: u8, mode: Mode) -> usize {
    let mask = if level == mode.root_level() { 0x7FF } else { 0x1FF };
    ((gpa >> (PAGE_SHIFT + 9 * level as u32)) & mask) as usize
}

const fn entries_at(level: u8, mode: Mode) -> usize {
    if level == mode.root_level() { ROOT_ENTRIES } else { TABLE_ENTRIES }
}

impl GStage {
    pub fn new<M: TableMem>(mem: &mut M, mode: Mode) -> Option<GStage> {
        let root = mem.alloc(ROOT_PAGES)?;
        if root % (ROOT_PAGES as u64 * PAGE_BYTES) != 0 || root >= PA_LIMIT {
            mem.free(root, ROOT_PAGES);
            return None;
        }
        Some(GStage { root, mode })
    }

    pub const fn root(&self) -> u64 { self.root }
    pub const fn mode(&self) -> Mode { self.mode }

    /// RV64 VMID is 14 bits.
    pub const fn hgatp(&self, vmid: u16) -> u64 {
        (self.mode.hgatp_mode() << super::csr::HGATP_MODE_SHIFT)
            | (((vmid as u64) << super::csr::HGATP_VMID_SHIFT) & super::csr::HGATP_VMID_MASK)
            | (self.root >> PAGE_SHIFT)
    }

    /// Does not fence. The caller issues [`hfence_gvma_page`].
    pub fn map<M: TableMem>(
        &self,
        mem: &mut M,
        gpa: u64,
        hpa: u64,
        size: PageSize,
        perms: GPerms,
    ) -> Result<(), MapError> {
        let leaf_level = size.level();
        if leaf_level > self.mode.root_level() {
            return Err(MapError::BadSize);
        }
        if gpa & (size.bytes() - 1) != 0 || hpa & (size.bytes() - 1) != 0 {
            return Err(MapError::Misaligned);
        }
        if gpa >> self.mode.gpa_bits() != 0 || hpa >= PA_LIMIT {
            return Err(MapError::OutOfRange);
        }
        let mut table = self.root;
        let mut level = self.mode.root_level();
        while level > leaf_level {
            let idx = index_of(gpa, level, self.mode);
            let pte = mem.read(table, idx);
            table = if !pte_valid(pte) {
                let next = mem.alloc(1).ok_or(MapError::NoMemory)?;
                mem.write(table, idx, table_pte(next));
                next
            } else if pte_is_leaf(pte) {
                return Err(MapError::Overlap);
            } else {
                pte_pa(pte)
            };
            level -= 1;
        }
        let idx = index_of(gpa, leaf_level, self.mode);
        let old = mem.read(table, idx);
        if pte_valid(old) {
            return Err(if pte_is_leaf(old) { MapError::AlreadyMapped } else { MapError::Overlap });
        }
        mem.write(table, idx, leaf_pte(hpa, perms));
        Ok(())
    }

    /// Largest leaves that alignment, remaining length, and `max` allow. On failure, pages already mapped stay.
    pub fn map_range<M: TableMem>(
        &self,
        mem: &mut M,
        mut gpa: u64,
        mut hpa: u64,
        mut len: u64,
        perms: GPerms,
        max: PageSize,
    ) -> Result<(), MapError> {
        if (gpa | hpa | len) & (PAGE_BYTES - 1) != 0 {
            return Err(MapError::Misaligned);
        }
        while len > 0 {
            let size = PageSize::ALL
                .into_iter()
                .find(|s| {
                    *s <= max
                        && s.level() <= self.mode.root_level()
                        && (gpa | hpa) & (s.bytes() - 1) == 0
                        && len >= s.bytes()
                })
                .unwrap_or(PageSize::K4);
            self.map(mem, gpa, hpa, size, perms)?;
            gpa += size.bytes();
            hpa += size.bytes();
            len -= size.bytes();
        }
        Ok(())
    }

    /// Interior tables stay until [`GStage::destroy`]. The caller issues `hfence.gvma`.
    pub fn unmap<M: TableMem>(&self, mem: &mut M, gpa: u64, size: PageSize) -> Result<u64, MapError> {
        if size.level() > self.mode.root_level() {
            return Err(MapError::BadSize);
        }
        if gpa & (size.bytes() - 1) != 0 {
            return Err(MapError::Misaligned);
        }
        if gpa >> self.mode.gpa_bits() != 0 {
            return Err(MapError::OutOfRange);
        }
        let mut table = self.root;
        let mut level = self.mode.root_level();
        loop {
            let idx = index_of(gpa, level, self.mode);
            let pte = mem.read(table, idx);
            if !pte_valid(pte) {
                return Err(MapError::NotMapped);
            }
            if level == size.level() {
                if !pte_is_leaf(pte) {
                    return Err(MapError::Overlap);
                }
                mem.write(table, idx, 0);
                return Ok(pte_pa(pte));
            }
            if pte_is_leaf(pte) {
                return Err(MapError::Overlap);
            }
            table = pte_pa(pte);
            level -= 1;
        }
    }

    /// `None` where hardware would fault: invalid, reserved permissions, or a misaligned superpage.
    pub fn walk<M: TableMem>(&self, mem: &M, gpa: u64) -> Option<Translation> {
        if gpa >> self.mode.gpa_bits() != 0 {
            return None;
        }
        let mut table = self.root;
        let mut level = self.mode.root_level();
        loop {
            let pte = mem.read(table, index_of(gpa, level, self.mode));
            if !pte_valid(pte) {
                return None;
            }
            if pte_is_leaf(pte) {
                let size = PageSize::ALL.into_iter().find(|s| s.level() == level)?;
                let base = pte_pa(pte);
                if base & (size.bytes() - 1) != 0 {
                    return None;
                }
                return Some(Translation {
                    hpa: base | (gpa & (size.bytes() - 1)),
                    perms: pte_perms(pte)?,
                    size,
                });
            }
            if level == 0 {
                return None;
            }
            table = pte_pa(pte);
            level -= 1;
        }
    }

    /// Leaf targets stay with the caller. Every hart using this VMID has stopped.
    pub fn destroy<M: TableMem>(self, mem: &mut M) {
        fn free_tree<M: TableMem>(mem: &mut M, table: u64, level: u8, mode: Mode) {
            if level > 0 {
                for i in 0..entries_at(level, mode) {
                    let pte = mem.read(table, i);
                    if pte_valid(pte) && !pte_is_leaf(pte) {
                        free_tree(mem, pte_pa(pte), level - 1, mode);
                    }
                }
            }
            mem.free(table, if level == mode.root_level() { ROOT_PAGES } else { 1 });
        }
        free_tree(mem, self.root, self.mode.root_level(), self.mode);
    }
}

// `hfence.gvma`, funct7 0110001. rs1 is guest-physical >> 2, rs2 is the VMID, x0 means all. Hand-encoded: the assembler has no `h` feature.

/// `hfence.gvma x0, x0`.
pub const HFENCE_GVMA: u32 = 0x6200_0073;
/// `hfence.vvma x0, x0`.
pub const HFENCE_VVMA: u32 = 0x2200_0073;


pub const fn hfence_gvma_word(rs1: u32, rs2: u32) -> u32 {
    HFENCE_GVMA | (rs2 << 20) | (rs1 << 15)
}

const A0: u32 = 10;
const A1: u32 = 11;


#[cfg(target_arch = "riscv64")]
pub fn hfence_gvma_all() {
    // SAFETY: a fence; no memory or register operand.
    unsafe { core::arch::asm!(".word {w}", w = const HFENCE_GVMA, options(nostack)) };
}


/// `hfence.vvma x0, x0` for the VMID currently in `hgatp`.
#[cfg(target_arch = "riscv64")]
pub fn hfence_vvma_all() {
    // SAFETY: a fence; no memory or register operand. H is usable when a guest runs.
    unsafe { core::arch::asm!(".word {w}", w = const HFENCE_VVMA, options(nostack)) };
}

#[cfg(target_arch = "riscv64")]
pub fn hfence_gvma_vmid(vmid: u16) {
    // SAFETY: a fence on a1 = VMID.
    unsafe {
        core::arch::asm!(".word {w}", w = const hfence_gvma_word(0, A1), in("a1") vmid as u64,
            options(nostack));
    }
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fence {
    Skip,
    Vmid(u16),
    All,
}

/// Largest VMID a VM holds: one past the last guest row.
pub const MAX_VMID: u16 = azos_limits::TOPOLOGY_MAX_GUESTS as u16;
const _: () = assert!(azos_limits::TOPOLOGY_MAX_GUESTS <= u16::MAX as usize);

/// Which `hfence.gvma` a hart with `bits` of VMID needs for `vmid`, when `wanted`.
/// If the VMIDs do not all fit they share tags, and fencing one tag misses the other VM. Fence everything then, wanted or not.
pub const fn fence_for(wanted: bool, vmid: u16, bits: u32, max_vmid: u16) -> Fence {
    let widest = if vmid > max_vmid { vmid } else { max_vmid };
    if bits < u16::BITS && widest >> bits != 0 {
        Fence::All
    } else if wanted {
        Fence::Vmid(vmid)
    } else {
        Fence::Skip
    }
}

#[cfg(target_arch = "riscv64")]
pub fn issue(f: Fence) {
    match f {
        Fence::Skip => {}
        Fence::Vmid(v) => hfence_gvma_vmid(v),
        Fence::All => hfence_gvma_all(),
    }
}

/// [`fence_for`] for this hart's VMID width, always wanted, then issued.
#[cfg(target_arch = "riscv64")]
pub fn hfence_gvma_tag(vmid: u16) {
    issue(fence_for(true, vmid, super::probe::vmid_bits_cached(), MAX_VMID));
}

#[cfg(target_arch = "riscv64")]
pub fn hfence_gvma_page(gpa: u64, vmid: u16) {
    // SAFETY: a fence on a0 = gpa >> 2, a1 = VMID.
    unsafe {
        core::arch::asm!(".word {w}", w = const hfence_gvma_word(A0, A1),
            in("a0") gpa >> 2, in("a1") vmid as u64, options(nostack));
    }
}

/// `hgatp.MODE` is WARL, so an unsupported write is ignored. Write the mode, read it back, then restore `hgatp`.
#[cfg(target_arch = "riscv64")]
pub fn mode_supported(mode: Mode) -> bool {
    let old: u64;
    let back: u64;
    // SAFETY: only `hgatp` is touched, and the host runs with V=0, so
    // nothing translates through it; the old value is restored.
    unsafe {
        core::arch::asm!("csrr {o}, {hgatp}", o = out(reg) old, hgatp = const super::csr::HGATP,
            options(nomem, nostack));
        core::arch::asm!(
            "csrw {hgatp}, {w}",
            "csrr {b}, {hgatp}",
            "csrw {hgatp}, {o}",
            w = in(reg) mode.hgatp_mode() << super::csr::HGATP_MODE_SHIFT,
            b = out(reg) back, o = in(reg) old,
            hgatp = const super::csr::HGATP, options(nomem, nostack));
    }
    back >> super::csr::HGATP_MODE_SHIFT == mode.hgatp_mode()
}
