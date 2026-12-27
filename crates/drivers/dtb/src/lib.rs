// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Early-boot FDT parser. Reads big-endian cells directly from the firmware blob without allocating.

// Host regression tests include this crate root as a module, where `no_std` does not apply.
#![cfg_attr(any(target_os = "none", target_os = "azos"), no_std)]

const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

/// Size of the FDT header in bytes (Devicetree Specification v0.4 §5.2).
/// Any blob claiming a `totalsize` below this cannot even contain its own
/// header, so it is rejected outright.
const FDT_HEADER_SIZE: usize = 40;

/// Firmware supplies `totalsize`, which bounds every walk. Reject implausibly large
/// extents before early boot follows an offset outside mapped RAM.
const MAX_DTB_SIZE: usize = 4 * 1024 * 1024;

/// Every ISA fact of [`DtbInfo`], its field and how a CPU node declares it.
macro_rules! cpu_isa_facts {
    ($m:ident) => {
        $m! {
            isa_sstc: |p, l| isa_prop_has_sstc(p, l),
            isa_zicboz: |p, l| isa_prop_has_zicboz(p, l),
            isa_zicbom: |p, l| isa_prop_has_token(p, l, b"zicbom"),
            isa_zbb: |p, l| isa_prop_has_token(p, l, b"zbb"),
            isa_zbc: |p, l| isa_prop_has_token(p, l, b"zbc"),
            isa_zknh: |p, l| isa_prop_has_token(p, l, b"zknh"),
            isa_v: |p, l| isa_prop_has_letter(p, l, b'v'),
            isa_zba: |p, l| isa_prop_has_token(p, l, b"zba"),
            isa_zbs: |p, l| isa_prop_has_token(p, l, b"zbs"),
            isa_svpbmt: |p, l| isa_prop_has_token(p, l, b"svpbmt"),
            isa_svnapot: |p, l| isa_prop_has_token(p, l, b"svnapot"),
            isa_svadu: |p, l| isa_prop_has_token(p, l, b"svadu"),
            isa_zawrs: |p, l| isa_prop_has_token(p, l, b"zawrs"),
            isa_zacas: |p, l| isa_prop_has_token(p, l, b"zacas"),
            isa_zihintpause: |p, l| isa_prop_has_token(p, l, b"zihintpause"),
            isa_zkr: |p, l| isa_prop_has_token(p, l, b"zkr"),
            isa_f: |p, l| isa_prop_has_letter(p, l, b'f'),
            isa_d: |p, l| isa_prop_has_letter(p, l, b'd'),
            isa_h: |p, l| isa_prop_has_letter(p, l, b'h'),
            isa_ssqosid: |p, l| isa_prop_has_token(p, l, b"ssqosid"),
            isa_sscofpmf: |p, l| isa_prop_has_token(p, l, b"sscofpmf"),
            isa_zicfiss: |p, l| isa_prop_has_token(p, l, b"zicfiss"),
            isa_zicfilp: |p, l| isa_prop_has_token(p, l, b"zicfilp"),
            isa_zicond: |p, l| isa_prop_has_token(p, l, b"zicond"),
            isa_zcb: |p, l| isa_prop_has_token(p, l, b"zcb"),
            isa_zfa: |p, l| isa_prop_has_token(p, l, b"zfa"),
            isa_zfhmin: |p, l| isa_prop_has_token(p, l, b"zfhmin") || isa_prop_has_token(p, l, b"zfh"),
            isa_ztso: |p, l| isa_prop_has_token(p, l, b"ztso"),
        }
    };
}

/// One bit per fact of [`cpu_isa_facts`], in its order.
fn isa_bits(prop: &[u8], list: bool) -> u32 {
    macro_rules! bits {
        ($($field:ident: |$p:ident, $l:ident| $test:expr,)*) => {{
            let (mut bits, mut n) = (0u32, 0u32);
            $(
                let ($p, $l) = (prop, list);
                if $test {
                    bits |= 1 << n;
                }
                n += 1;
            )*
            let _ = n;
            bits
        }};
    }
    cpu_isa_facts!(bits)
}

fn apply_isa(info: &mut DtbInfo, bits: u32) {
    macro_rules! apply {
        ($($field:ident: |$p:ident, $l:ident| $test:expr,)*) => {{
            let mut n = 0u32;
            $(
                info.$field = bits >> n & 1 != 0;
                n += 1;
            )*
            let _ = n;
        }};
    }
    cpu_isa_facts!(apply)
}

/// Information extracted from a parsed FDT blob.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct DtbInfo {
    /// The lowest address of RAM any `/memory` bank gives.
    pub mem_base: usize,
    /// Bytes from there to the end of the highest bank, holes included
    /// ([`dtb_mem_map`] has the banks). 0 when the tree names no RAM.
    pub mem_size: usize,
    /// `timebase-frequency` in Hz: `/cpus`, else the first cpu node that has one. 0 when none does.
    pub timer_freq: u64,
    /// A cpu node gives another `timebase-frequency`.
    pub timer_freq_differs: bool,
    /// Base address of the first UART / serial device.
    pub uart_base: usize,
    /// Base address of the PLIC: the `reg` of the first interrupt-controller
    /// node whose `compatible` names `riscv,plic0` or `sifive,plic-1.0.0`.
    /// 0 when there is none — as on `-machine virt,aia=aplic-imsic`, whose
    /// interrupt controllers are an APLIC pair and IMSIC groups (see
    /// [`Self::aplic_base`]).
    pub plic_base: usize,
    /// Number of cpu@N children under /cpus.
    pub num_cpus: usize,
    /// Compatible string from the root node (NUL-terminated, truncated).
    pub compatible: [u8; 64],
    /// Every enabled hart declares Sstc. S-mode access to `stimecmp` still depends on `menvcfg.STCE`.
    pub isa_sstc: bool,
    /// Every enabled hart declares Zicboz. The kernel probes `cbo.zero` before using it.
    pub isa_zicboz: bool,
    /// The smallest `riscv,cboz-block-size` over the enabled CPUs, in bytes. Zero: some CPU states none.
    pub cboz_block_size: u32,
    /// Every enabled hart declares Zicbom. The kernel probes cache-block management before use.
    pub isa_zicbom: bool,
    /// The smallest `riscv,cbom-block-size` over the enabled CPUs: the block size in bytes the
    /// cache-block management instructions operate on. `0`: absent or
    /// malformed, never to be guessed.
    pub cbom_block_size: u32,
    /// The vDSO hardware capabilities reflect extensions common to all enabled harts.
    pub isa_zbb: bool,
    pub isa_zbc: bool,
    pub isa_zknh: bool,
    pub isa_v: bool,
    /// Zba, Zbs, Svpbmt (exact tokens) and F, D (letters, as `isa_v`):
    /// the inputs of the boot's `[ISA]` line and its baseline check
    /// (config/arch/Kconfig.isa-riscv64 RISCV64_LEVEL, RV_*).
    pub isa_zba: bool,
    pub isa_zbs: bool,
    pub isa_svpbmt: bool,
    /// Svnapot (exact token): 64 KiB NAPOT leaves (RV_SVNAPOT).
    pub isa_svnapot: bool,
    /// Svadu (exact token): the hart can set the A and D bits itself (RV_SVADU).
    pub isa_svadu: bool,
    /// Some `cpu@` node lists Svade. Beside `isa_svadu`, the hardware update is off until S-mode asks the firmware for it.
    pub isa_svade: bool,
    /// Zawrs, Zacas (exact tokens): the spin-wait hint and the CAS of
    /// `SpinWait` (config/arch/Kconfig.isa-riscv64 RV_ZAWRS, RV_ZACAS).
    pub isa_zawrs: bool,
    pub isa_zacas: bool,
    /// Zihintpause: `SpinWait::cpu_relax`'s `pause` (RV_ZIHINTPAUSE).
    pub isa_zihintpause: bool,
    /// Every enabled hart declares Zkr. S-mode access to `seed` still depends on `mseccfg.SSEED`.
    pub isa_zkr: bool,
    pub isa_f: bool,
    pub isa_d: bool,
    /// The H (hypervisor) letter of the base segment, as `isa_v`: the first
    /// of the two steps `azos_arch::ext::hv::probe` takes (config/arch/Kconfig.isa-riscv64 RV_H).
    pub isa_h: bool,
    /// Ssqosid (exact token): the `srmcfg` partition tag (RV_SSQOSID); the
    /// first of the two steps `azos_arch::ext::ssqosid::select` takes.
    pub isa_ssqosid: bool,
    /// Sscofpmf (exact token): counter overflow and its interrupt
    /// (RV_SSCOFPMF); the first of the two steps
    /// `azos_arch::pmu::sscofpmf_select` takes.
    pub isa_sscofpmf: bool,
    /// Zicfiss (shadow stack) and Zicfilp (landing pads), exact tokens
    /// (RV_ZICFISS, RV_ZICFILP): reported, not enabled.
    pub isa_zicfiss: bool,
    pub isa_zicfilp: bool,
    /// Read for the profile levels and the vDSO hwcap word. Zfh includes Zfhmin.
    pub isa_zicond: bool,
    pub isa_zcb: bool,
    pub isa_zfa: bool,
    pub isa_zfhmin: bool,
    pub isa_ztso: bool,
    /// Base address of the S-domain APLIC, or 0 if
    /// none was found. `-machine virt,aia=aplic-imsic` has two
    /// `riscv,aplic` nodes: the M-domain root (has `riscv,children`,
    /// delegates to the child; firmware owns it) and the S-domain leaf
    /// (does not). This is the leaf. Telling them apart by that property
    /// needs no phandle table, which this parser does not keep.
    pub aplic_base: usize,
    /// `riscv,num-sources` from that same S-domain APLIC node.
    pub aplic_num_sources: u32,
    /// Base address of the S-level IMSIC group, or 0 if none was found.
    /// The same machine has two `riscv,imsics` nodes (M-level and
    /// S-level); this is the one whose own `interrupts-extended` names
    /// RISC-V cause 9 (Supervisor External) — the M-level one names 11.
    /// A single-node check, again with no phandle resolution.
    pub imsic_base: usize,
    /// `riscv,num-ids` from that same S-level IMSIC node.
    pub imsic_num_ids: u32,
    /// `riscv,guest-index-bits` from that node, 0 if absent (QEMU `virt`
    /// without guest interrupt files). It sets the per-hart file stride:
    /// `1 << (12 + guest_index_bits)`.
    pub imsic_guest_index_bits: u32,
}

impl DtbInfo {
    const fn zeroed() -> Self {
        Self {
            mem_base: 0,
            mem_size: 0,
            timer_freq: 0,
            timer_freq_differs: false,
            uart_base: 0,
            plic_base: 0,
            num_cpus: 0,
            compatible: [0u8; 64],
            isa_sstc: false,
            isa_zicboz: false,
            cboz_block_size: 0,
            isa_zicbom: false,
            cbom_block_size: 0,
            isa_zbb: false,
            isa_zbc: false,
            isa_zknh: false,
            isa_v: false,
            isa_zba: false,
            isa_zbs: false,
            isa_zawrs: false,
            isa_zacas: false,
            isa_zihintpause: false,
            isa_zkr: false,
            isa_svpbmt: false,
            isa_svnapot: false,
            isa_svadu: false,
            isa_svade: false,
            isa_f: false,
            isa_d: false,
            isa_h: false,
            isa_ssqosid: false,
            isa_sscofpmf: false,
            isa_zicfiss: false,
            isa_zicfilp: false,
            isa_zicond: false,
            isa_zcb: false,
            isa_zfa: false,
            isa_zfhmin: false,
            isa_ztso: false,
            aplic_base: 0,
            aplic_num_sources: 0,
            imsic_base: 0,
            imsic_num_ids: 0,
            imsic_guest_index_bits: 0,
        }
    }
}

/// Does `prop` — the bytes of an ISA property — name `token` as a whole
/// extension segment/entry?
///
/// `riscv,isa` (`isa_extensions == false`) is one string: a base such as
/// `rv64imafdc` followed by `_`-separated multi-letter extensions, so
/// `token` must be a whole segment after the first. `riscv,isa-extensions`
/// is a list of NUL-separated strings, one extension each, and `token` must
/// be a whole entry. A NUL ends a segment in both. Matching a prefix instead
/// would take `sstcx` for `sstc`, and a substring would take `ssstc`.
fn isa_prop_has_token(prop: &[u8], isa_extensions: bool, token: &[u8]) -> bool {
    let mut start = 0usize;
    let mut index = 0usize;
    for i in 0..=prop.len() {
        let at_end = i == prop.len();
        let sep = at_end || prop[i] == 0 || (!isa_extensions && prop[i] == b'_');
        if !sep {
            continue;
        }
        let segment = &prop[start..i];
        // In `riscv,isa` the first segment is the base ISA, never an extension.
        if (isa_extensions || index > 0) && segment == token {
            return true;
        }
        // A NUL ends the `riscv,isa` string: what follows is padding.
        if !at_end && prop[i] == 0 && !isa_extensions {
            return false;
        }
        start = i + 1;
        index += 1;
    }
    false
}

/// Does `prop` — the bytes of an ISA property — name the Sstc extension?
/// See [`isa_prop_has_token`] for the exact-token-match rules.
pub fn isa_prop_has_sstc(prop: &[u8], isa_extensions: bool) -> bool {
    isa_prop_has_token(prop, isa_extensions, b"sstc")
}

/// Does `prop` — the bytes of an ISA property — name the Zicboz extension?
/// See [`isa_prop_has_token`] for the exact-token-match rules.
pub fn isa_prop_has_zicboz(prop: &[u8], isa_extensions: bool) -> bool {
    isa_prop_has_token(prop, isa_extensions, b"zicboz")
}

/// Does `prop` name the single-letter extension `letter` (lower case)? In
/// `riscv,isa` single letters live in the base segment after `rv32`/`rv64`
/// (`rv64imafdcvh`: `v` yes, `h` yes); in `riscv,isa-extensions` the letter
/// is an entry of its own.
pub fn isa_prop_has_letter(prop: &[u8], isa_extensions: bool, letter: u8) -> bool {
    if isa_extensions {
        return isa_prop_has_token(prop, true, &[letter]);
    }
    let end = prop.iter().position(|&c| c == b'_' || c == 0).unwrap_or(prop.len());
    let base = &prop[..end];
    if base.len() < 4 || !(base.starts_with(b"rv32") || base.starts_with(b"rv64")) {
        return false;
    }
    base[4..].contains(&letter)
}

/// Does `prop` name the multi-letter extension `token`? Public face of
/// [`isa_prop_has_token`] for the hwcap extensions.
pub fn isa_prop_has_ext(prop: &[u8], isa_extensions: bool, token: &[u8]) -> bool {
    isa_prop_has_token(prop, isa_extensions, token)
}

/// Both `compatible` and `riscv,isa-extensions` are NUL-separated string lists.
fn compatible_has(prop: &[u8], token: &[u8]) -> bool {
    isa_prop_has_token(prop, true, token)
}

/// Align `v` up to a 4-byte boundary, or `None` on overflow.
///
/// The input is an untrusted `prop_len`/name length straight out of the
/// blob; `(v + 3)` on a near-`usize::MAX` value panics under
/// `overflow-checks = true`, so the add is checked and the caller aborts
/// the walk instead.
#[inline]
fn align4_checked(v: usize) -> Option<usize> {
    v.checked_add(3).map(|x| x & !3)
}

/// Internal state kept while walking the structure block.
struct Walker<'a> {
    c: TokCursor<'a>,
    /// The root opens at depth 1.
    depth: usize,
    info: DtbInfo,

    // These flags remain set in descendants. Match the depth to read a node's own properties.
    in_cpus: bool,
    in_cpu_child: bool,
    /// [`isa_bits`] of the ISA properties of the `cpu@` node being read.
    cpu_isa: Option<u32>,
    /// What every enabled `cpu@` node so far declares.
    cpus_isa: u32,
    cpus_isa_seen: bool,
    /// `cpu_isa` of each entry of `cpu_reg`.
    cpu_isas: [u32; MAX_CPU_REG],
    /// And its `cbo_blocks`.
    cpu_cbo_blocks: [[u32; 2]; MAX_CPU_REG],
    /// True when we are inside a node whose name starts with
    /// "serial" or "uart" at any depth.
    in_uart: bool,
    /// True when we are inside an interrupt-controller node.
    in_intc: bool,

    // A controller's `reg` may precede its `compatible`. Buffer both until the node closes.
    // One set of fields suffices because the APLIC and IMSIC nodes are siblings.
    /// 0 = not yet classified, 1 = `riscv,aplic`, 2 = `riscv,imsics`.
    aia_kind: u8,
    /// This node's `reg` (address portion only, via `read_addr` — same as
    /// `uart_base`/`plic_base`).
    aia_reg: usize,
    /// `riscv,num-sources` (APLIC) or `riscv,num-ids` (IMSIC).
    aia_num_field: u32,
    /// `riscv,children` present — marks the AIA M-domain ROOT (delegates
    /// down), never the S-domain leaf this kernel wants.
    aia_has_children: bool,
    /// This IMSIC node's `interrupts-extended` contains RISC-V cause 9
    /// (Supervisor External) for at least one hart — marks the S-LEVEL
    /// group, never the M-level one.
    aia_s_ext: bool,
    /// `riscv,guest-index-bits`, 0 if the property was absent.
    aia_guest_bits: u32,
    /// This interrupt controller's `compatible` names a PLIC
    /// (`riscv,plic0` / `sifive,plic-1.0.0`). Committed to `plic_base` at
    /// `handle_end_node`, like the AIA kinds above.
    intc_is_plic: bool,

    /// #address-cells in the current context (default 2 at root).
    /// Stack is indexed by `depth`; index 0 is the implicit pre-root default.
    /// `/cpus` typically declares `#address-cells=1, #size-cells=0`, which
    /// must NOT bleed into a sibling `/memory` reg parse — hence per-scope
    /// tracking.
    address_cells: u32,
    /// #size-cells in the current context (default 1 at root).
    size_cells: u32,
    /// Saved (address_cells, size_cells) per nesting depth, restored on
    /// FDT_END_NODE. Up to 8 levels deep is plenty for any realistic FDT.
    cells_stack: [(u32, u32); 8],

    /// Depth at which the current "interesting" node was entered,
    /// so we know when we leave it.
    uart_depth: usize,
    intc_depth: usize,

    /// Enabled CPUs' MPIDRs (aarch64) or hart IDs (RISC-V), in document order.
    cpu_reg: [u64; MAX_CPU_REG],
    /// Number of entries written into `cpu_reg` so far.
    cpu_reg_count: usize,
    /// The `cpu@N` node being read has a `status` other than `okay`/`ok`
    /// (Linux's `of_device_is_available`): it is no CPU of this boot. Acted
    /// on when the node ends, so the order of `status` and `reg` in it does
    /// not matter (the JH7110's S7 monitor core, hart 0, is `disabled`).
    cpu_disabled: bool,
    /// That node's `reg` went into `cpu_reg`.
    cpu_reg_taken: bool,
    /// `riscv,cboz-block-size` and `riscv,cbom-block-size` of the `cpu@` node being read.
    cbo_blocks: [u32; 2],
    /// The smallest over the CPUs read so far ([`smaller_blocks`]).
    cbo_shared: Option<[u32; 2]>,

    /// [`dtb_pci_host`]'s per-node scratch and result.
    pci: PciScratch,
    pci_host: Option<PciHost>,
}

/// Enabled CPUs beyond this many are counted, but their `reg` values are omitted.
pub const MAX_CPU_REG: usize = azos_limits::NR_CPUS;

/// The cache blocks `[cboz, cbom]` of the CPUs so far and of one more: the smallest, since a smaller step still covers a larger
/// block. One CPU that states none leaves 0, which is "do not use".
fn smaller_blocks(shared: Option<[u32; 2]>, hart: [u32; 2]) -> [u32; 2] {
    shared.map_or(hart, |s| [s[0].min(hart[0]), s[1].min(hart[1])])
}

impl<'a> Walker<'a> {
    fn new(c: TokCursor<'a>) -> Self {
        Self {
            c,
            depth: 0,
            info: DtbInfo::zeroed(),
            in_cpus: false,
            in_cpu_child: false,
            cpu_isa: None,
            cpus_isa: !0,
            cpus_isa_seen: false,
            cpu_isas: [0; MAX_CPU_REG],
            cpu_cbo_blocks: [[0; 2]; MAX_CPU_REG],
            in_uart: false,
            in_intc: false,
            aia_kind: 0,
            aia_reg: 0,
            aia_num_field: 0,
            aia_has_children: false,
            aia_s_ext: false,
            aia_guest_bits: 0,
            intc_is_plic: false,
            address_cells: 2,
            size_cells: 1,
            cells_stack: [(2, 1); 8],
            uart_depth: 0,
            intc_depth: 0,
            cpu_reg: [0u64; MAX_CPU_REG],
            cpu_reg_count: 0,
            cpu_disabled: false,
            cpu_reg_taken: false,
            cbo_blocks: [0; 2],
            cbo_shared: None,
            pci: PciScratch::NEW,
            pci_host: None,
        }
    }

    /// The `cpu@` node ends. A task may run on any CPU that runs at all, so the
    /// ISA reported is what they all declare, and one that declares none has none.
    fn commit_cpu_isa(&mut self) {
        if self.in_cpu_child && !self.cpu_disabled {
            let isa = self.cpu_isa.unwrap_or(0);
            self.cpus_isa &= isa;
            self.cpus_isa_seen = true;
            if self.cpu_reg_taken {
                self.cpu_isas[self.cpu_reg_count - 1] = isa;
            }
        }
        self.cpu_isa = None;
    }

    fn commit_cbo_blocks(&mut self) {
        if !self.in_cpu_child || self.cpu_disabled {
            return;
        }
        if self.cpu_reg_taken {
            self.cpu_cbo_blocks[self.cpu_reg_count - 1] = self.cbo_blocks;
        }
        let shared = smaller_blocks(self.cbo_shared, self.cbo_blocks);
        self.cbo_shared = Some(shared);
        [self.info.cboz_block_size, self.info.cbom_block_size] = shared;
    }

    /// Walk the structure block to its end or to where it is damaged, populating `self.info`.
    fn walk(&mut self) {
        while let Some(tok) = self.c.next() {
            match tok {
                Tok::Begin => self.handle_begin_node(),
                Tok::End => self.handle_end_node(),
                Tok::Prop(name, off, len) => self.handle_prop(name, off, len),
                Tok::Nop => {}
            }
        }
    }

    fn handle_begin_node(&mut self) {
        let name = self.c.node_name();
        self.depth += 1;

        // Push the parent's (address_cells, size_cells) so any override
        // in this child node can be popped on FDT_END_NODE without leaking
        // into siblings (e.g. /cpus declares 1/0, /memory must still see 2/2).
        if self.depth < self.cells_stack.len() {
            self.cells_stack[self.depth] = (self.address_cells, self.size_cells);
        }
        self.pci_begin();

        if self.depth == 2 && name == b"cpus" {
            self.in_cpus = true;
        }

        if self.depth == 3 && self.in_cpus {
            if name.starts_with(b"cpu@") {
                self.in_cpu_child = true;
                self.cbo_blocks = [0; 2];
                self.info.num_cpus += 1;
                self.cpu_disabled = false;
                self.cpu_reg_taken = false;
            }
        }

        // UART / serial can appear at any depth.
        if !self.in_uart {
            if name.starts_with(b"serial") || name.starts_with(b"uart") {
                self.in_uart = true;
                self.uart_depth = self.depth;
            }
        }

        if !self.in_intc {
            if name.starts_with(b"interrupt-controller") || name.starts_with(b"plic") {
                self.in_intc = true;
                self.intc_depth = self.depth;
                self.aia_kind = 0;
                self.aia_reg = 0;
                self.aia_num_field = 0;
                self.aia_has_children = false;
                self.aia_s_ext = false;
                self.aia_guest_bits = 0;
                self.intc_is_plic = false;
            }
        }
    }

    fn handle_end_node(&mut self) {
        self.pci_end();
        if self.depth == 2 {
            self.in_cpus = false;
        }
        if self.depth == 3 {
            self.commit_cpu_isa();
            self.commit_cbo_blocks();
            if self.in_cpu_child && self.cpu_disabled {
                // Not a CPU of this boot: out of the count and the `reg` list.
                self.info.num_cpus -= 1;
                if self.cpu_reg_taken {
                    self.cpu_reg_count -= 1;
                }
            }
            self.in_cpu_child = false;
        }
        if self.in_uart && self.depth == self.uart_depth {
            self.in_uart = false;
        }
        if self.in_intc && self.depth == self.intc_depth {
            // Keep the first matching controller of each kind.
            match self.aia_kind {
                1 if !self.aia_has_children && self.info.aplic_base == 0 => {
                    self.info.aplic_base = self.aia_reg;
                    self.info.aplic_num_sources = self.aia_num_field;
                }
                2 if self.aia_s_ext && self.info.imsic_base == 0 => {
                    self.info.imsic_base = self.aia_reg;
                    self.info.imsic_num_ids = self.aia_num_field;
                    self.info.imsic_guest_index_bits = self.aia_guest_bits;
                }
                _ => {}
            }
            if self.intc_is_plic && self.info.plic_base == 0 {
                self.info.plic_base = self.aia_reg;
            }
            self.in_intc = false;
        }
        if self.depth > 0 && self.depth < self.cells_stack.len() {
            let (ac, sc) = self.cells_stack[self.depth];
            self.address_cells = ac;
            self.size_cells    = sc;
        }
        if self.depth > 0 {
            self.depth -= 1;
        }
    }

    fn handle_prop(&mut self, nameoff: u32, data_off: usize, prop_len: usize) {
        let prop = self.c.bytes(data_off, prop_len);
        self.pci_prop(nameoff, data_off, prop_len);

        if self.depth == 1
            && !self.in_cpus
            && self.c.name_is(nameoff, b"compatible")
        {
            let copy_len = if prop_len < 64 { prop_len } else { 63 };
            self.info.compatible[..copy_len].copy_from_slice(&prop[..copy_len]);
            self.info.compatible[copy_len] = 0;
            return;
        }

        if self.c.name_is(nameoff, b"#address-cells") && prop_len == 4 {
            self.address_cells = self.c.be32(data_off, 0);
        }
        if self.c.name_is(nameoff, b"#size-cells") && prop_len == 4 {
            self.size_cells = self.c.be32(data_off, 0);
        }

        if ((self.depth == 2 && self.in_cpus) || (self.depth == 3 && self.in_cpu_child))
            && self.c.name_is(nameoff, b"timebase-frequency")
        {
            let hz = match prop_len {
                4 => u64::from(self.c.be32(data_off, 0)),
                8 => self.c.be64(data_off),
                _ => return,
            };
            // `/cpus` comes first: a node's properties precede its children.
            if self.info.timer_freq == 0 {
                self.info.timer_freq = hz;
            } else if hz != self.info.timer_freq {
                self.info.timer_freq_differs = true;
            }
            return;
        }

        if self.depth == 3 && self.in_cpu_child {
            let isa = self.c.name_is(nameoff, b"riscv,isa");
            let list = !isa && self.c.name_is(nameoff, b"riscv,isa-extensions");
            if isa || list {
                self.cpu_isa = Some(self.cpu_isa.unwrap_or(0) | isa_bits(prop, list));
                // One hart that starts with the update off is enough: never intersected.
                self.info.isa_svade |= isa_prop_has_token(prop, list, b"svade");
                return;
            }
        }
        if self.depth == 3 && self.in_cpu_child && prop_len == 4 {
            for (i, name) in [b"riscv,cboz-block-size", b"riscv,cbom-block-size"].into_iter().enumerate() {
                if self.c.name_is(nameoff, name) {
                    self.cbo_blocks[i] = self.c.be32(data_off, 0);
                    return;
                }
            }
        }

        if self.depth == 3 && self.in_cpu_child && self.c.name_is(nameoff, b"status") {
            let v = prop.split(|&b| b == 0).next().unwrap_or(&[]);
            if v != b"okay" && v != b"ok" {
                self.cpu_disabled = true;
            }
            return;
        }

        // CPU bindings specify one `reg` per node, so appending preserves document order.
        if self.depth == 3
            && self.in_cpu_child
            && self.cpu_reg_count < self.cpu_reg.len()
            && self.c.name_is(nameoff, b"reg")
        {
            let ac = self.address_cells;
            if matches!(ac, 1 | 2) {
                let cells = ac as usize;
                if prop_len >= cells * 4 {
                    let val = if cells >= 2 {
                        self.c.be64(data_off)
                    } else {
                        self.c.be32(data_off, 0) as u64
                    };
                    self.cpu_reg[self.cpu_reg_count] = val;
                    self.cpu_reg_count += 1;
                    self.cpu_reg_taken = true;
                }
            }
            return;
        }

        if self.in_uart
            && self.depth == self.uart_depth
            && self.info.uart_base == 0
            && self.c.name_is(nameoff, b"reg")
        {
            self.info.uart_base = self.read_addr(data_off, prop_len);
            return;
        }

        if self.in_intc
            && self.depth == self.intc_depth
            && self.c.name_is(nameoff, b"reg")
        {
            self.aia_reg = self.read_addr(data_off, prop_len);
            return;
        }

        if self.in_intc && self.depth == self.intc_depth {
            if self.c.name_is(nameoff, b"compatible") {
                if compatible_has(prop, b"riscv,aplic") {
                    self.aia_kind = 1;
                } else if compatible_has(prop, b"riscv,imsics") {
                    self.aia_kind = 2;
                }
                self.intc_is_plic = dt_interrupts::lists_any(prop, dt_interrupts::PLIC);
                return;
            }
            if self.c.name_is(nameoff, b"riscv,children") {
                self.aia_has_children = true;
                return;
            }
            if (self.c.name_is(nameoff, b"riscv,num-sources")
                || self.c.name_is(nameoff, b"riscv,num-ids"))
                && prop_len == 4
            {
                self.aia_num_field = self.c.be32(data_off, 0);
                return;
            }
            if self.c.name_is(nameoff, b"riscv,guest-index-bits") && prop_len == 4 {
                self.aia_guest_bits = self.c.be32(data_off, 0);
                return;
            }
            if self.c.name_is(nameoff, b"interrupts-extended") {
                // Pairs of (phandle, cause) cells, 8 bytes each — every
                // `riscv,cpu-intc` node this crate has ever seen declares
                // `#interrupt-cells = <1>`, so each entry is exactly one
                // phandle cell + one cause cell. Cause 9 is RISC-V's
                // Supervisor External code (privileged spec) — the S-level
                // IMSIC group raises it, the M-level one raises 11. This
                // reads every pair rather than only the first: nothing
                // requires every hart's entry to name the same cause.
                let mut off = 0usize;
                while off + 8 <= prop_len {
                    let cause = self.c.be32(data_off + off, 1);
                    if cause == 9 {
                        self.aia_s_ext = true;
                        break;
                    }
                    off += 8;
                }
                return;
            }
        }
    }

    /// Zero if the first address is truncated or its cell width is unsupported.
    fn read_addr(&self, data_off: usize, prop_len: usize) -> usize {
        let ac = self.address_cells;
        if !matches!(ac, 1 | 2) {
            return 0;
        }
        let min = ac as usize * 4;
        if prop_len < min {
            return 0;
        }
        if ac == 2 {
            self.c.be64(data_off) as usize
        } else {
            self.c.be32(data_off, 0) as usize
        }
    }

    // -- PCI host bridge ([`dtb_pci_host`]) --
    //
    // A node's properties all precede its first child, so the node is complete at its first child's
    // FDT_BEGIN_NODE or at its own FDT_END_NODE. `reg` is decoded with the
    // PARENT's cells (captured when the node opens, before the node's own
    // `#address-cells = <3>` can change `self.address_cells`); `ranges`
    // with the node's own `#address-cells`/`#size-cells` for the child side
    // and the parent's `#address-cells` for the CPU side.

    /// Called right after `depth` was incremented for a new node.
    fn pci_begin(&mut self) {
        self.pci_commit();
        self.pci = PciScratch {
            depth: self.depth,
            parent_ac: self.address_cells,
            parent_sc: self.size_cells,
            ..PciScratch::NEW
        };
    }

    /// Called at FDT_END_NODE, before `depth` is decremented.
    fn pci_end(&mut self) {
        if self.pci.depth == self.depth {
            self.pci_commit();
        }
    }

    fn pci_commit(&mut self) {
        let c = self.pci;
        self.pci = PciScratch::NEW;
        if c.depth == 0 || !c.is_ecam || self.pci_host.is_some() {
            return;
        }
        let reg = self.c.bytes(c.reg_off, c.reg_len);
        let Some((ecam_base, ecam_size)) = decode_reg_first(reg, c.parent_ac, c.parent_sc) else {
            return;
        };
        let ranges = self.c.bytes(c.ranges_off, c.ranges_len);
        let r = decode_pci_ranges(ranges, c.own_ac, c.parent_ac, c.own_sc);
        let dma = self.c.bytes(c.dma_ranges_off, c.dma_ranges_len);
        let dma_mask = dma_ranges_limit(dma, c.own_ac, c.parent_ac, c.own_sc);
        self.pci_host = Some(PciHost { ecam_base, ecam_size, io: r.io, mem32: r.mem32, mem64: r.mem64, dma_mask });
    }

    /// Record this property if [`dtb_pci_host`] needs it. Never consumes it.
    fn pci_prop(&mut self, nameoff: u32, data_off: usize, prop_len: usize) {
        if self.pci.depth != self.depth {
            return;
        }
        if self.c.name_is(nameoff, b"compatible") {
            let prop = self.c.bytes(data_off, prop_len);
            self.pci.is_ecam = compatible_has(prop, b"pci-host-ecam-generic");
        } else if self.c.name_is(nameoff, b"reg") {
            self.pci.reg_off = data_off;
            self.pci.reg_len = prop_len;
        } else if self.c.name_is(nameoff, b"ranges") {
            self.pci.ranges_off = data_off;
            self.pci.ranges_len = prop_len;
        } else if self.c.name_is(nameoff, b"dma-ranges") {
            self.pci.dma_ranges_off = data_off;
            self.pci.dma_ranges_len = prop_len;
        } else if self.c.name_is(nameoff, b"#address-cells") && prop_len == 4 {
            self.pci.own_ac = self.c.be32(data_off, 0);
        } else if self.c.name_is(nameoff, b"#size-cells") && prop_len == 4 {
            self.pci.own_sc = self.c.be32(data_off, 0);
        }
    }
}

/// Per-node scratch for [`dtb_pci_host`]. `depth == 0` means "no node".
#[derive(Clone, Copy)]
struct PciScratch {
    depth: usize,
    is_ecam: bool,
    /// The parent's `#address-cells`/`#size-cells`, for `reg` and the CPU
    /// side of `ranges`.
    parent_ac: u32,
    parent_sc: u32,
    /// The node's own `#address-cells`/`#size-cells` (PCI bus side).
    own_ac: u32,
    own_sc: u32,
    reg_off: usize,
    reg_len: usize,
    ranges_off: usize,
    ranges_len: usize,
    dma_ranges_off: usize,
    dma_ranges_len: usize,
}

impl PciScratch {
    const NEW: Self = Self {
        depth: 0, is_ecam: false, parent_ac: 2, parent_sc: 1, own_ac: 0, own_sc: 0,
        reg_off: 0, reg_len: 0, ranges_off: 0, ranges_len: 0, dma_ranges_off: 0, dma_ranges_len: 0,
    };
}

/// One `ranges` translation of a PCI host bridge: PCI bus addresses
/// `[bus_base, bus_base + size)` appear to the CPU at `cpu_base`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciWindow {
    pub cpu_base: u64,
    pub bus_base: u64,
    pub size: u64,
    /// `p` bit (bit 30) of the entry's `phys.hi` cell.
    pub prefetchable: bool,
}

/// The windows of one `ranges` property, first entry of each space wins.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciRanges {
    /// Space code `01`: I/O space.
    pub io: Option<PciWindow>,
    /// Space code `10`: 32-bit memory space.
    pub mem32: Option<PciWindow>,
    /// Space code `11`: 64-bit memory space.
    pub mem64: Option<PciWindow>,
}

/// A `pci-host-ecam-generic` host bridge as its DTB node describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciHost {
    /// ECAM window (`reg`, first entry, parent's cells).
    pub ecam_base: u64,
    pub ecam_size: u64,
    pub io: Option<PciWindow>,
    pub mem32: Option<PciWindow>,
    pub mem64: Option<PciWindow>,
    /// The highest CPU physical address (inclusive) the functions behind the
    /// bridge can DMA to, from its `dma-ranges` ([`dma_ranges_limit`]);
    /// `u64::MAX` when the node has none or it restricts nothing,
    /// [`DMA_UNREACHABLE`] when it translates or offsets the bus.
    pub dma_mask: u64,
}

/// Read `cells` (1 or 2) big-endian cells at `off` of `b` as one number.
fn cells_at(b: &[u8], off: usize, cells: u32) -> Option<u64> {
    let n = cells as usize * 4;
    let bytes = b.get(off..off.checked_add(n)?)?;
    match cells {
        1 => Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64),
        2 => Some(u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])),
        _ => None,
    }
}

/// First `(address, size)` pair of a `reg` value, or `None` if the cell
/// counts are not 1 or 2 or the value is shorter than one pair.
pub fn decode_reg_first(reg: &[u8], ac: u32, sc: u32) -> Option<(u64, u64)> {
    if !matches!(ac, 1 | 2) || !matches!(sc, 1 | 2) {
        return None;
    }
    let base = cells_at(reg, 0, ac)?;
    let size = cells_at(reg, ac as usize * 4, sc)?;
    Some((base, size))
}

/// Decode a PCI host bridge's `ranges` (PCI bus binding, IEEE 1275):
/// each entry is `phys.hi phys.mid phys.lo` (the node's `#address-cells`,
/// which must be 3), the CPU address (`parent_ac` cells, 1 or 2) and the
/// size (`child_sc` cells, 1 or 2). `phys.hi` bits 25:24 are the space code
/// (`00` configuration, `01` I/O, `10` 32-bit memory, `11` 64-bit memory),
/// bit 30 the prefetchable flag; `phys.mid:phys.lo` is the bus address.
///
/// Configuration-space entries and a trailing partial entry are ignored;
/// cell counts outside the binding decode as no windows at all.
pub fn decode_pci_ranges(ranges: &[u8], child_ac: u32, parent_ac: u32, child_sc: u32) -> PciRanges {
    let mut out = PciRanges::default();
    if child_ac != 3 || !matches!(parent_ac, 1 | 2) || !matches!(child_sc, 1 | 2) {
        return out;
    }
    let entry = (3 + parent_ac + child_sc) as usize * 4;
    let mut off = 0usize;
    while off + entry <= ranges.len() {
        let e = &ranges[off..off + entry];
        off += entry;
        let hi = u32::from_be_bytes([e[0], e[1], e[2], e[3]]);
        let (Some(bus_base), Some(cpu_base), Some(size)) = (
            cells_at(e, 4, 2),
            cells_at(e, 12, parent_ac),
            cells_at(e, 12 + parent_ac as usize * 4, child_sc),
        ) else {
            continue;
        };
        let w = PciWindow { cpu_base, bus_base, size, prefetchable: hi & (1 << 30) != 0 };
        let slot = match (hi >> 24) & 3 {
            1 => &mut out.io,
            2 => &mut out.mem32,
            3 => &mut out.mem64,
            _ => continue,
        };
        if slot.is_none() {
            *slot = Some(w);
        }
    }
    out
}

/// What [`dma_ranges_limit`] returns for a `dma-ranges` it cannot express as
/// "the device reaches everything at or below the mask": the mask under which
/// no block of any size lies. An allocation under it is refused, so the
/// device is not used rather than handed addresses it would resolve to the
/// wrong memory.
pub const DMA_UNREACHABLE: u64 = 0;

/// The highest CPU physical address (inclusive) a device behind a bus with
/// this `dma-ranges` can reach, for a bus that maps bus addresses to the same
/// CPU addresses ([`dma_ranges_window`] with no offset): the largest
/// `size - 1` of its entries. `u64::MAX` when the property restricts nothing,
/// [`DMA_UNREACHABLE`] when it translates (a PCI host bridge's inbound
/// windows are read this way: its devices are given CPU addresses).
pub fn dma_ranges_limit(ranges: &[u8], child_ac: u32, parent_ac: u32, size_cells: u32) -> u64 {
    match dma_ranges_window(ranges, child_ac, parent_ac, size_cells) {
        (limit, 0) => limit,
        _ => DMA_UNREACHABLE,
    }
}

/// What a device behind a bus with this `dma-ranges` can reach, as `(limit,
/// offset)`: `limit` the highest CPU physical address (inclusive), `offset`
/// what the bus adds to a CPU address to give the device's (bus address =
/// CPU address + offset, wrapping). Devicetree `dma-ranges`: `child-bus-address
/// parent-bus-address size` per entry, the child address in the node's own
/// `#address-cells`, the parent address in its parent's, the size in its
/// `#size-cells`; for a PCI host bridge the child address is the 3 cells of
/// PCI, whose high cell holds the space flags and is not an address.
///
/// `(u64::MAX, 0)` when the property restricts nothing: empty (the identity),
/// no complete entry, or cell counts outside the binding. A window must start
/// at CPU address 0 and every entry must move addresses by the same offset:
/// the Raspberry Pi's `<0xc0000000 0x0 0x3f000000>` (RAM seen by the
/// VideoCore bus at 0xc0000000) is `(0x3eff_ffff, 0xc000_0000)`. Anything
/// else (a window that starts above 0, so memory under it is out of reach;
/// two entries with different offsets) is `(DMA_UNREACHABLE, 0)`: the
/// refusal is explicit, not a window the domain would misapply.
pub fn dma_ranges_window(ranges: &[u8], child_ac: u32, parent_ac: u32, size_cells: u32) -> (u64, u64) {
    if !(1..=3).contains(&child_ac) || !(1..=2).contains(&parent_ac) || !(1..=2).contains(&size_cells) {
        return (u64::MAX, 0);
    }
    let entry = (child_ac + parent_ac + size_cells) as usize * 4;
    // A PCI child address is `phys.hi phys.mid phys.lo`: the address is the
    // last two cells.
    let (child_off, child_cells) = if child_ac == 3 { (4, 2) } else { (0, child_ac) };
    let mut window: Option<(u64, u64)> = None;
    for e in ranges.chunks_exact(entry) {
        let (Some(child), Some(parent), Some(size)) = (
            cells_at(e, child_off, child_cells),
            cells_at(e, child_ac as usize * 4, parent_ac),
            cells_at(e, (child_ac + parent_ac) as usize * 4, size_cells),
        ) else {
            continue;
        };
        if size == 0 {
            continue;
        }
        let offset = child.wrapping_sub(parent);
        if parent != 0 || window.is_some_and(|(_, o)| o != offset) {
            return (DMA_UNREACHABLE, 0);
        }
        let top = size - 1;
        window = Some((window.map_or(top, |(l, _)| l.max(top)), offset));
    }
    window.unwrap_or((u64::MAX, 0))
}

/// The first node whose `compatible` names `pci-host-ecam-generic` and whose
/// `reg` decodes, or `None` (invalid header, no such node). QEMU `virt`
/// carries one on both ISAs: `pci@30000000` under `/soc` on riscv64,
/// `pcie@10000000` at the root on aarch64 (whose ECAM `reg` sits above
/// 4 GiB with `highmem-ecam`).
///
/// A new function, not a [`DtbInfo`] field, for the reason [`dtb_cpu_regs`]
/// gives.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_pci_host(ptr: *const u8) -> Option<PciHost> {
    // SAFETY: the caller's precondition.
    let mut walker = Walker::new(unsafe { TokCursor::new(ptr) }?);
    walker.walk();
    // A walk that stopped inside the node still commits what it read in full.
    walker.pci_commit();
    walker.pci_host
}

/// A PL011's interrupt as its DTB node describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pl011Irq {
    /// The CPU's address of its registers.
    pub base: usize,
    /// GIC INTID: `32 + n` for the specifier `<GIC_SPI n flags>`.
    pub intid: u32,
    /// Edge-triggered (`flags & 0xf` is 1 or 2); level otherwise (4 or 8).
    pub edge: bool,
}

/// INTIDs from 1020 on are special.
pub(crate) const GIC_SPI_MAX: u32 = 987;

/// Decode one 3-cell GICv3 interrupt specifier (`arm,gic-v3` binding:
/// `<type number flags>`) into `(INTID, edge)`. Only SPIs (type 0) are
/// accepted: a PPI (type 1) is per-PE and routed through the redistributor,
/// which is not what a console line is. SPI numbers run 0..=987 (INTIDs
/// 32..=1019); 1020..=1023 are special INTIDs. The trigger nibble must be
/// one of the four values the binding defines.
pub fn decode_gic_spi(cells: Option<[u32; 3]>) -> Option<(u32, bool)> {
    let [ty, num, flags] = cells?;
    if ty != 0 || num > GIC_SPI_MAX {
        return None;
    }
    let edge = match flags & 0xf {
        1 | 2 => true,
        4 | 8 => false,
        _ => return None,
    };
    Some((32 + num, edge))
}

/// Decode the first 3-cell GIC specifier of a PMU node's `interrupts` into
/// its INTID, when it is a PPI (type 1, number 0..=15: INTID `16 + n`). The
/// PMU's overflow interrupt is per PE; a PMU wired to SPIs (one per CPU,
/// with `interrupt-affinity`) or to another controller (a 1- or 2-cell
/// specifier) is not decoded here. `len` is the property's length in bytes.
pub fn decode_gic_ppi(len: usize, cells: [u32; 3]) -> Option<u32> {
    let [ty, num, _flags] = cells;
    if len < 12 || len % 12 != 0 || ty != 1 || num > 15 {
        return None;
    }
    Some(16 + num)
}

/// A line each CPU has its own of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuLine {
    /// The PMU's overflow: `arm,armv8-pmuv3`, or an `arm,<core>-pmu` binding.
    Pmu,
    /// The EL1 virtual timer: `arm,armv8-timer`, `arm,armv7-timer`.
    VirtTimer,
}

/// Where a [`CpuLine`] is wired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineId {
    /// A GIC PPI, as its INTID.
    Ppi(u32),
    /// A source of the `brcm,bcm2836-l1-intc`, which has no INTIDs.
    Local(u32),
}

impl CpuLine {
    fn is(self, compatible: &[u8]) -> bool {
        match self {
            CpuLine::Pmu => is_arm_pmu(compatible),
            CpuLine::VirtTimer => compatible_has(compatible, b"arm,armv8-timer") || compatible_has(compatible, b"arm,armv7-timer"),
        }
    }

    /// The line in a node's `interrupts` of `cells` cells each. The timer's is the one `interrupt-names` calls `virt`, or
    /// the binding's third (`arm,arch_timer`: secure, non-secure, virtual, hypervisor).
    fn line(self, interrupts: &[u8], names: Option<&[u8]>, cells: usize) -> Option<LineId> {
        let entry = cells * 4;
        let i = match (self, names) {
            (CpuLine::Pmu, _) => 0,
            // A timer has five lines at most: more are the cells of another controller.
            (CpuLine::VirtTimer, _) if interrupts.len() > 5 * entry => return None,
            (CpuLine::VirtTimer, Some(n)) => n.split(|&b| b == 0).position(|s| s == b"virt")?,
            (CpuLine::VirtTimer, None) => 2,
        };
        let line = interrupts.get(i * entry..(i + 1) * entry).filter(|_| interrupts.len() % entry == 0)?;
        let cell = |k: usize| u32::from_be_bytes([line[4 * k], line[4 * k + 1], line[4 * k + 2], line[4 * k + 3]]);
        match cells {
            2 => Some(LineId::Local(cell(0))),
            3 => decode_gic_ppi(entry, [cell(0), cell(1), cell(2)]).map(LineId::Ppi),
            _ => None,
        }
    }
}

/// Where the tree wires `what`, from the first enabled node that says. `cells` is the `#interrupt-cells` of the controller
/// the boot drives: 3 for a GIC, 2 for the BCM2836's. `None`: no such node, a line that is no PPI, or one that goes to another
/// controller.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_cpu_line(ptr: *const u8, what: CpuLine, cells: usize) -> Option<LineId> {
    #[derive(Clone, Copy, Default)]
    struct Node {
        named: bool,
        disabled: bool,
        lines: (usize, usize),
        names: Option<(usize, usize)>,
        level: Level,
    }
    let chip = if cells == 2 { Chip::Bcm2836Local } else { Chip::Gic };
    // SAFETY: the caller's precondition.
    let blob = unsafe { blob_at(ptr) }?;
    let (controllers, mut c) = (Controllers::find(blob), TokCursor::open(blob)?);
    let mut st = [Node::default(); IRQ_SCAN_DEPTH];
    let mut depth = 0usize;
    loop {
        let at = c.cursor as u32;
        match c.next()? {
            Tok::Begin => {
                depth += 1;
                *st.get_mut(depth)? = Node { level: Level { at, ..Level::default() }, ..Node::default() };
            }
            Tok::End => {
                let n = st[depth];
                let parent = || parent_of(st[..=depth].iter().skip(1).map(|n| n.level));
                if n.named && !n.disabled && controllers.is(parent(), chip) {
                    let (lines, names) = (c.bytes(n.lines.0, n.lines.1), n.names.map(|(off, len)| c.bytes(off, len)));
                    let line = what.line(lines, names, cells);
                    if line.is_some() {
                        return line;
                    }
                }
                depth = depth.checked_sub(1)?;
            }
            Tok::Prop(name, off, len) => {
                let n = &mut st[depth];
                if c.name_is(name, b"compatible") {
                    n.named = what.is(c.bytes(off, len));
                } else if c.name_is(name, b"status") {
                    n.disabled = !compatible_has(c.bytes(off, len), b"okay");
                } else if c.name_is(name, b"interrupts") {
                    n.lines = (off, len);
                } else if c.name_is(name, b"interrupt-names") {
                    n.names = Some((off, len));
                } else if c.name_is(name, b"interrupt-parent") {
                    n.level.parent = Some(if len == 4 { c.be32(off, 0) } else { 0 });
                } else if c.name_is(name, b"#interrupt-cells") {
                    n.level.controls = true;
                }
            }
            Tok::Nop => {}
        }
    }
}

/// Does a `compatible` list name an Arm PMU binding: `arm,armv8-pmuv3`, or
/// a vendor-`arm` core's `arm,<core>-pmu`?
pub fn is_arm_pmu(prop: &[u8]) -> bool {
    prop.split(|&b| b == 0).any(|s| {
        s == b"arm,armv8-pmuv3" || (s.starts_with(b"arm,") && s.ends_with(b"-pmu") && s.len() > 8)
    })
}

/// The interrupt controller whose lines [`dtb_irq_triggers`] decodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrqController {
    /// The `arm,gic-v3` distributor: 3-cell specifiers `<type number flags>`;
    /// only SPIs (type 0, line = 32 + number) are recorded.
    GicV3,
    /// The `arm,gic-400` / `arm,cortex-a15-gic` distributor (GICv2): the same
    /// 3-cell specifiers as [`Self::GicV3`].
    GicV2,
    /// The S-domain `riscv,aplic` (the one without `riscv,children`):
    /// 2-cell specifiers `<source flags>`.
    AplicS,
}

/// Lines a DTB describes on one interrupt controller and their trigger, one
/// bit per line 0..1023. A line no `interrupts` property names is not
/// `described`, and its trigger is unknown ([`IrqTriggers::edge`] = `None`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqTriggers {
    /// Bit set: some node's `interrupts` names this line.
    pub described: [u32; 32],
    /// Bit set: that specifier's trigger nibble is edge (1 rising, 2
    /// falling); clear: level (4 high, 8 low).
    pub edge_bits: [u32; 32],
}

impl IrqTriggers {
    /// Nothing described.
    pub const EMPTY: Self = Self { described: [0; 32], edge_bits: [0; 32] };

    /// `Some(true)` edge, `Some(false)` level, `None` for a line the DTB does
    /// not describe on this controller (or outside 0..1023).
    pub const fn edge(&self, line: u32) -> Option<bool> {
        if line >= 1024 {
            return None;
        }
        let (w, b) = ((line / 32) as usize, 1u32 << (line % 32));
        if self.described[w] & b == 0 {
            None
        } else {
            Some(self.edge_bits[w] & b != 0)
        }
    }

    /// How many lines are described, and how many of those are edge.
    pub fn counts(&self) -> (u32, u32) {
        let d = self.described.iter().map(|w| w.count_ones()).sum();
        let e = self.edge_bits.iter().map(|w| w.count_ones()).sum();
        (d, e)
    }

    fn record(&mut self, line: u32, edge: bool) {
        if line >= 1024 {
            return;
        }
        let (w, b) = ((line / 32) as usize, 1u32 << (line % 32));
        self.described[w] |= b;
        if edge {
            self.edge_bits[w] |= b;
        } else {
            self.edge_bits[w] &= !b;
        }
    }
}

/// Decode a trigger nibble: `Some(edge)` for the four values the GIC and
/// APLIC bindings define (1/2 edge, 4/8 level), `None` otherwise.
pub const fn decode_trigger_flags(flags: u32) -> Option<bool> {
    match flags & 0xf {
        1 | 2 => Some(true),
        4 | 8 => Some(false),
        _ => None,
    }
}

/// Deepest node nesting [`dtb_irq_triggers`] follows; a deeper node ends the
/// scan with what was decoded so far.
const IRQ_SCAN_DEPTH: usize = 16;

/// The trigger type of every line `ctrl` receives, from the `interrupts`
/// properties of the nodes whose interrupt parent is that controller. `None` for a blob this cannot
/// read or one without that controller.
///
/// Two passes over the structure block. The first finds the controller: a
/// node with `interrupt-controller` whose `compatible` names it (for
/// [`IrqController::AplicS`], the `riscv,aplic` node without
/// `riscv,children`), its `phandle` and `#interrupt-cells` (3 for the GIC, 2
/// for the APLIC; anything else is refused). The second decodes. A node's
/// properties precede its subnodes in an FDT, so a child inherits its
/// parent's; within one node `interrupt-parent` may
/// follow `interrupts` (QEMU's riscv64 `virt` writes it after), so each
/// node's `interrupts` is decoded at its end. `interrupts-extended` is not
/// read. A specifier with an undefined trigger nibble is skipped.
///
/// A PLIC has no trigger configuration and its binding carries none
/// (`#interrupt-cells = 1`), so there is no PLIC variant.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_irq_triggers(ptr: *const u8, ctrl: IrqController) -> Option<IrqTriggers> {
    let mut c = unsafe { TokCursor::new(ptr) }?;

    // Pass 1: the controller's phandle and #interrupt-cells.
    let (want, not_if): (&[&[u8]], &[u8]) = match ctrl {
        IrqController::GicV3 => (dt_interrupts::GICV3, b""),
        IrqController::GicV2 => (dt_interrupts::GICV2, b""),
        IrqController::AplicS => (dt_interrupts::APLIC, b"riscv,children"),
    };
    let (mut phandle, mut cells, mut home) = (0u32, 0u32, 0u32);
    {
        // Per open node: (is controller, compatible matches, excluded, phandle, cells, offset).
        let mut st = [(false, false, false, 0u32, 0u32, 0u32); IRQ_SCAN_DEPTH];
        let mut depth = 0usize;
        loop {
            let at = c.cursor as u32;
            match c.next() {
                Some(Tok::Begin) => {
                    depth += 1;
                    if depth >= IRQ_SCAN_DEPTH {
                        break;
                    }
                    st[depth] = (false, false, false, 0, 0, at);
                }
                Some(Tok::End) => {
                    if depth == 0 {
                        break;
                    }
                    if depth < IRQ_SCAN_DEPTH {
                        let (ic, compat, excluded, ph, ce, at) = st[depth];
                        if ic && compat && !excluded && ph != 0 && phandle == 0 {
                            (phandle, cells, home) = (ph, ce, at);
                        }
                    }
                    depth -= 1;
                }
                Some(Tok::Prop(name, off, len)) => {
                    if depth == 0 || depth >= IRQ_SCAN_DEPTH {
                        continue;
                    }
                    let n = &mut st[depth];
                    if c.name_is(name, b"interrupt-controller") {
                        n.0 = true;
                    } else if c.name_is(name, b"compatible") {
                        n.1 = dt_interrupts::lists_any(c.bytes(off, len), want);
                    } else if !not_if.is_empty() && c.name_is(name, not_if) {
                        n.2 = true;
                    } else if len == 4 && (c.name_is(name, b"phandle") || c.name_is(name, b"linux,phandle")) {
                        n.3 = c.be32(off, 0);
                    } else if len == 4 && c.name_is(name, b"#interrupt-cells") {
                        n.4 = c.be32(off, 0);
                    }
                }
                Some(Tok::Nop) => {}
                None => break,
            }
        }
    }
    let expect_cells = match ctrl {
        IrqController::GicV3 | IrqController::GicV2 => 3,
        IrqController::AplicS => 2,
    };
    if phandle == 0 || cells != expect_cells {
        return None;
    }

    // Pass 2: decode every node whose interrupt parent is it.
    c.rewind();
    let mut out = IrqTriggers::EMPTY;
    // Per open node: what it says of its parent, and its own `interrupts`.
    let mut levels = [Level::default(); IRQ_SCAN_DEPTH];
    let mut irqs = [(0usize, 0usize); IRQ_SCAN_DEPTH];
    let mut depth = 0usize;
    loop {
        let at = c.cursor as u32;
        match c.next() {
            Some(Tok::Begin) => {
                depth += 1;
                if depth >= IRQ_SCAN_DEPTH {
                    break;
                }
                levels[depth] = Level { at, ..Level::default() };
                irqs[depth] = (0, 0);
            }
            Some(Tok::End) => {
                if depth == 0 {
                    break;
                }
                let (off, len) = irqs[depth];
                let stride = 4 * cells as usize;
                let ours = match parent_of(levels[1..=depth].iter().copied()) {
                    Parent::Phandle(p) => p == phandle,
                    Parent::Node(at) => at == home,
                    Parent::Unsaid => false,
                };
                if len != 0 && ours && len % stride == 0 {
                    for i in 0..len / stride {
                        let cell = |k: usize| c.be32(off, i * cells as usize + k);
                        let decoded = match ctrl {
                            IrqController::GicV3 | IrqController::GicV2 => match (cell(0), cell(1)) {
                                (0, num) if num <= GIC_SPI_MAX => {
                                    decode_trigger_flags(cell(2)).map(|e| (32 + num, e))
                                }
                                _ => None,
                            },
                            IrqController::AplicS => {
                                decode_trigger_flags(cell(1)).map(|e| (cell(0), e))
                            }
                        };
                        if let Some((line, edge)) = decoded {
                            out.record(line, edge);
                        }
                    }
                }
                depth -= 1;
            }
            Some(Tok::Prop(name, off, len)) => {
                if depth == 0 || depth >= IRQ_SCAN_DEPTH {
                    continue;
                }
                if c.name_is(name, b"interrupt-parent") {
                    levels[depth].parent = Some(if len == 4 { c.be32(off, 0) } else { 0 });
                } else if c.name_is(name, b"#interrupt-cells") {
                    levels[depth].controls = true;
                } else if c.name_is(name, b"interrupts") {
                    irqs[depth] = (off, len);
                }
            }
            Some(Tok::Nop) => {}
            None => break,
        }
    }
    Some(out)
}

/// Parse the Flattened Device Tree blob at `ptr` and return a [`DtbInfo`]
/// with the extracted hardware description.
///
/// Returns `None` if the magic number does not match or the header is
/// obviously invalid.
///
/// # Safety
/// `ptr` must point to a valid, complete FDT blob that remains readable
/// for its entire `totalsize`.  The pointer does **not** need to be
/// aligned.
///
/// **At least [`FDT_HEADER_SIZE`] bytes at `ptr` must be readable.** This
/// is the caller's guarantee and the one precondition this function cannot
/// check: `totalsize` — the bound every other read is validated against —
/// lives *inside* the header, so the header must be read before anything
/// is known about the blob's extent. Everything after that point is
/// defensive against a hostile or truncated blob; this first 40 bytes is
/// not, and cannot be.
pub unsafe fn dtb_parse(ptr: *const u8) -> Option<DtbInfo> {
    // SAFETY: the caller's precondition.
    let blob = unsafe { blob_at(ptr) }?;
    let mut walker = Walker::new(TokCursor::open(blob)?);
    walker.walk();
    // A walk that stopped inside a `cpu@` node still commits what it read.
    walker.commit_cpu_isa();
    walker.commit_cbo_blocks();
    let isa = if walker.cpus_isa_seen { walker.cpus_isa } else { 0 };
    apply_isa(&mut walker.info, isa);
    let (base, size) = dt_memory::ram_span(blob);
    (walker.info.mem_base, walker.info.mem_size) = (base as usize, size as usize);
    Some(walker.info)
}

/// Raw `reg` cell(s) of every `/cpus/cpu@N` node, in document order, into
/// `out` — capped at `out.len()`. Returns the total number of `cpu@` nodes
/// found (which may exceed `out.len()`, mirroring [`DtbInfo::num_cpus`]'s own
/// truncate-not-fail shape), or `None` if the blob's header is invalid.
///
/// On aarch64, `reg` is the MPIDR affinity bits (`Aff2:Aff1:Aff0` in one
/// cell, or with `Aff3` folded in when `#address-cells` is 2) — unpack with
/// [`crate`]-external `azos_arch_aarch64::mpidr::mpidr_affinity_key`, not
/// here (this crate has no ISA dependency). On RISC-V it is the hart id
/// directly.
///
/// # Safety
/// Same precondition as [`dtb_parse`]: at least [`FDT_HEADER_SIZE`] bytes at
/// `ptr` must be readable, extending to the blob's own `totalsize` once that
/// is known.
pub unsafe fn dtb_cpu_regs(ptr: *const u8, out: &mut [u64]) -> Option<usize> {
    // SAFETY: the caller's contract.
    let walker = unsafe { walk_cpus(ptr) }?;
    let n = walker.cpu_reg_count.min(out.len());
    out[..n].copy_from_slice(&walker.cpu_reg[..n]);
    Some(walker.cpu_reg_count)
}

/// Harts of the tree the boot leaves out ([`dtb_drop_harts`]), as raw `reg`.
pub struct DroppedHarts {
    regs: [u64; MAX_CPU_REG],
    n: usize,
}

impl DroppedHarts {
    pub const NONE: Self = DroppedHarts { regs: [0; MAX_CPU_REG], n: 0 };

    pub fn regs(&self) -> &[u64] {
        &self.regs[..self.n]
    }
}

/// Leave out of `info` every hart `usable` refuses. `usable` reads the `isa_*` fields of one hart. A refused hart is no longer counted,
/// and the extensions of `info` are those the kept harts share. `boot` is always kept, so `info` still shows what it lacks.
///
/// # Safety
/// Same precondition as [`dtb_parse`], and `info` is what it returned for `ptr`.
pub unsafe fn dtb_drop_harts(ptr: *const u8, info: &mut DtbInfo, boot: u64, usable: impl Fn(&DtbInfo) -> bool) -> DroppedHarts {
    let mut out = DroppedHarts::NONE;
    // SAFETY: the caller's contract.
    let Some(w) = (unsafe { walk_cpus(ptr) }) else { return out };
    let (mut shared, mut blocks) = (None, None);
    for ((&reg, &isa), &cbo) in w.cpu_reg.iter().zip(&w.cpu_isas).zip(&w.cpu_cbo_blocks).take(w.cpu_reg_count) {
        let mut hart = DtbInfo::zeroed();
        apply_isa(&mut hart, isa);
        if reg != boot && !usable(&hart) {
            out.regs[out.n] = reg;
            out.n += 1;
        } else {
            shared = Some(shared.unwrap_or(!0) & isa);
            blocks = Some(smaller_blocks(blocks, cbo));
        }
    }
    if out.n != 0 {
        apply_isa(info, shared.unwrap_or(0));
        [info.cboz_block_size, info.cbom_block_size] = blocks.unwrap_or([0; 2]);
        info.num_cpus -= out.n;
    }
    out
}

/// # Safety
/// Same precondition as [`dtb_parse`].
unsafe fn walk_cpus<'a>(ptr: *const u8) -> Option<Walker<'a>> {
    // SAFETY: the caller's precondition.
    let mut walker = Walker::new(unsafe { TokCursor::new(ptr) }?);
    walker.walk();
    // A walk that stopped inside a `cpu@` node still commits what it read.
    walker.commit_cpu_isa();
    Some(walker)
}

/// The first enabled `arm,pl011` whose interrupt is an SPI of the machine's GIC with a trigger [`decode_gic_spi`] knows.
///
/// Matched by `compatible`: QEMU `virt` names the node `pl011@9000000`, which the `serial`/`uart` name match behind
/// [`DtbInfo::uart_base`] never sees. The caller compares [`Pl011Irq::base`] with the UART it drives before wiring the line.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
#[cfg(not(target_arch = "riscv64"))]
pub unsafe fn dtb_pl011_irq(ptr: *const u8) -> Option<Pl011Irq> {
    let mut found = None;
    let mut look = |d: &DtDevice<'_>| {
        if found.is_none() && compatible_has(d.compatible, b"arm,pl011") {
            let spi = d.irq.checked_sub(32).and_then(|n| decode_gic_spi(Some([0, n, d.irq_flags])));
            found = spi.map(|(intid, edge)| Pl011Irq { base: d.base as usize, intid, edge });
        }
    };
    // SAFETY: the caller's precondition. The nodes before a damaged part count.
    let _ = unsafe { dtb_devices(ptr, &mut look) };
    found
}

/// `/chosen/bootargs`, the kernel command line, copied into `out` (cut to
/// its length; the terminating NUL is not copied). Returns the number of
/// bytes copied, or `None` for an invalid header, a malformed structure
/// block, or no such property. A walk of its own, not a [`DtbInfo`] field:
/// only `kernel_main` reads it, once.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_bootargs(ptr: *const u8, out: &mut [u8]) -> Option<usize> {
    // SAFETY: the caller's precondition.
    let line = trim_trailing_nuls(root_child_prop(unsafe { blob_at(ptr) }?, b"chosen", b"bootargs")?);
    let n = line.len().min(out.len());
    out[..n].copy_from_slice(&line[..n]);
    Some(n)
}

/// Copy the available prefix of `/chosen/rng-seed` and erase its entire value.
/// Zero bytes are returned when the copied prefix contains no seed material.
pub fn dtb_take_rng_seed(blob: &mut [u8], out: &mut [u8]) -> usize {
    if blob.len() < FDT_HEADER_SIZE {
        return 0;
    }
    let total = u32::from_be_bytes(blob[4..8].try_into().unwrap()) as usize;
    if total > blob.len() {
        return 0;
    }
    let Some((off, len)) = root_child_prop(blob, b"chosen", b"rng-seed").map(|v| (v.as_ptr() as usize - blob.as_ptr() as usize, v.len()))
    else {
        return 0;
    };
    let value = &mut blob[off..off + len];
    let n = len.min(out.len());
    let taken = if value[..n].iter().any(|&b| b != 0) {
        out[..n].copy_from_slice(&value[..n]);
        n
    } else {
        0
    };
    value.fill(0);
    taken
}

/// The value of property `prop` of the child of the root named `node`
/// (`chosen`, `aliases`), as a slice of the blob, untrimmed.
/// `None` for a null pointer, a malformed blob or no such property.
///
/// # Safety
/// Same precondition as [`dtb_parse`]; the slice borrows the blob for `'a`.
pub unsafe fn dtb_root_child_prop<'a>(ptr: *const u8, node: &[u8], prop: &[u8]) -> Option<&'a [u8]> {
    // SAFETY: the caller's precondition.
    root_child_prop(unsafe { blob_at(ptr) }?, node, prop)
}

fn root_child_prop<'a>(blob: &'a [u8], node: &[u8], prop: &[u8]) -> Option<&'a [u8]> {
    let mut c = TokCursor::open(blob)?;
    let (mut depth, mut inside) = (0usize, false);
    loop {
        match c.next()? {
            Tok::Begin => {
                depth += 1;
                if depth == 2 {
                    inside = c.node_name() == node;
                }
            }
            Tok::End => {
                inside &= depth != 2;
                depth = depth.checked_sub(1)?;
            }
            Tok::Prop(name, off, len) if depth == 2 && inside && c.name_is(name, prop) => return Some(c.bytes(off, len)),
            Tok::Prop(..) | Tok::Nop => {}
        }
    }
}

fn trim_trailing_nuls(value: &[u8]) -> &[u8] {
    let len = value.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    &value[..len]
}

/// The node `/chosen/stdout-path` names: the console the firmware chose.
/// Returns the node's offset in the structure block, the number
/// [`DtDevice::dt_node`] carries, so the caller finds the device among
/// [`dtb_devices`]'s.
///
/// The property is a full path (`/soc/serial@7e215040`) or the name of an
/// `/aliases` property holding one (`serial1`), either followed by `:` and
/// the line settings (`115200n8`), which are not read. `None` for a malformed
/// blob, no `stdout-path`, an alias `/aliases` does not define, or a path no
/// node of the tree has.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_stdout_node(ptr: *const u8) -> Option<u32> {
    // SAFETY: the caller's precondition.
    let blob = unsafe { blob_at(ptr) }?;
    let value = root_child_prop(blob, b"chosen", b"stdout-path")?;
    let spec = trim_trailing_nuls(value).split(|&b| b == b':').next()?;
    let path = match *spec.first()? {
        b'/' => spec,
        _ => trim_trailing_nuls(root_child_prop(blob, b"aliases", spec)?),
    };
    node_at_path(blob, path)
}

/// Property `prop` of the node whose `FDT_BEGIN_NODE` token is at structure
/// offset `node` (a [`DtDevice::dt_node`], 0 for the root): the node's own
/// properties, not its children's, as a slice of the blob. `None` for a
/// malformed blob, an offset that is not a node, or no such property.
///
/// # Safety
/// Same precondition as [`dtb_parse`]; the slice borrows the blob for `'a`.
pub unsafe fn dtb_node_prop<'a>(ptr: *const u8, node: u32, prop: &[u8]) -> Option<&'a [u8]> {
    // SAFETY: the caller's precondition.
    let mut c = unsafe { TokCursor::new(ptr) }?;
    c.cursor = node as usize;
    if !matches!(c.next()?, Tok::Begin) {
        return None;
    }
    loop {
        match c.next()? {
            Tok::Prop(name, off, len) if c.name_is(name, prop) => return Some(c.bytes(off, len)),
            Tok::Prop(..) | Tok::Nop => {}
            Tok::Begin | Tok::End => return None,
        }
    }
}

/// The first cell of property `prop` of the node at `node` ([`dtb_node_prop`]).
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_node_u32(ptr: *const u8, node: u32, prop: &[u8]) -> Option<u32> {
    let v = unsafe { dtb_node_prop(ptr, node, prop) }?;
    Some(u32::from_be_bytes(v.get(..4)?.try_into().ok()?))
}

/// Harts a [`PlicContexts`] can name.
pub const PLIC_HARTS: usize = 64;

/// RISC-V cause of the supervisor external interrupt: the S-mode line of a
/// PLIC context in `interrupts-extended`.
const CAUSE_S_EXT: u32 = 9;

/// A PLIC's sources and the supervisor context of every hart it serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlicContexts {
    /// `riscv,ndev`: the highest source number; 0 when the node has none.
    pub ndev: u32,
    /// `(hart id, context)` for every `interrupts-extended` entry whose
    /// controller is a CPU's and whose cause is the S-mode external line, in
    /// context order.
    pub s: [(u32, u16); PLIC_HARTS],
    pub n: u8,
}

impl PlicContexts {
    /// The S-mode context of `hart`, `None` when the PLIC serves it none (the
    /// JH7110's S7 monitor core, a hart past the controller).
    pub fn of(&self, hart: u32) -> Option<u16> {
        self.s[..self.n as usize].iter().find(|&&(h, _)| h == hart).map(|&(_, c)| c)
    }
}

/// The first PLIC's (`riscv,plic0`, `sifive,plic-1.0.0`) context map, from
/// its `interrupts-extended`: entry `i` is context `i`, and an entry naming a
/// CPU's interrupt controller (the `interrupt-controller` child of a
/// `/cpus/cpu@N` node, by `phandle`) with cause 9 is that hart's S-mode
/// context. Each entry is two cells: the CPU controllers' `#interrupt-cells`
/// is 1. `None` for a malformed blob or no PLIC.
///
/// Two passes: the CPUs' controller phandles, then the PLIC node, whose
/// properties are read at its end (their order is the writer's).
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_plic_contexts(ptr: *const u8) -> Option<PlicContexts> {
    let mut c = unsafe { TokCursor::new(ptr) }?;
    let (intc, n_intc) = cpu_controllers(&mut c)?;
    let intc = &intc[..n_intc];
    c.rewind();
    let mut depth = 0usize;
    let mut stack: [(bool, u32, usize, usize); 16] = [(false, 0, 0, 0); 16];
    loop {
        match c.next()? {
            Tok::Begin => {
                depth += 1;
                if let Some(e) = stack.get_mut(depth) {
                    *e = (false, 0, 0, 0);
                }
            }
            Tok::Prop(name, off, len) => {
                let Some(e) = stack.get_mut(depth) else { continue };
                if c.name_is(name, b"compatible") {
                    let v = c.bytes(off, len);
                    e.0 = dt_interrupts::lists_any(v, dt_interrupts::PLIC);
                } else if c.name_is(name, b"riscv,ndev") && len >= 4 {
                    e.1 = c.be32(off, 0);
                } else if c.name_is(name, b"interrupts-extended") {
                    (e.2, e.3) = (off, len);
                }
            }
            Tok::End => {
                if let Some(&(true, ndev, off, len)) = stack.get(depth) {
                    let mut out = PlicContexts { ndev, s: [(0, 0); PLIC_HARTS], n: 0 };
                    for i in 0..(len / 8).min(u16::MAX as usize) {
                        let (p, cause) = (c.be32(off, 2 * i), c.be32(off, 2 * i + 1));
                        let Some(&(_, h)) = intc.iter().find(|&&(q, _)| q == p) else { continue };
                        if cause == CAUSE_S_EXT && (out.n as usize) < PLIC_HARTS {
                            out.s[out.n as usize] = (h, i as u16);
                            out.n += 1;
                        }
                    }
                    return Some(out);
                }
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return None;
                }
            }
            Tok::Nop => {}
        }
    }
}

/// `riscv,group-index-bits` groups an IMSIC node's `reg` may list.
pub const IMSIC_GROUPS: usize = 8;

/// An `interrupts-extended` entry of [`ImsicFiles`] that is no hart's S-mode external line.
pub const IMSIC_NO_HART: u32 = u32::MAX;

/// The S-level `riscv,imsics` node as the AIA binding gives it. Its geometry
/// properties are raw: absent ones are `None` (or 0 for the group bits) and
/// the IMSIC driver applies the binding's defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImsicFiles {
    pub num_ids: u32,
    pub guest_index_bits: u32,
    pub hart_index_bits: Option<u32>,
    pub group_index_bits: u32,
    pub group_index_shift: Option<u32>,
    /// `reg`: `(base, size)` of each region, in order.
    pub regions: [(u64, u64); IMSIC_GROUPS],
    pub n_regions: u8,
    /// Entry `i` of `interrupts-extended` is file `i`: the hart id whose
    /// controller it names with cause 9, or [`IMSIC_NO_HART`].
    pub harts: [u32; MAX_CPU_REG],
    pub n: u16,
}

#[derive(Clone, Copy, Default)]
struct ImsicNode {
    imsic: bool,
    num_ids: u32,
    guest: u32,
    hart_bits: Option<u32>,
    group_bits: u32,
    group_shift: Option<u32>,
    reg: (usize, usize),
    lines: (usize, usize),
    /// `#address-cells`, `#size-cells` this node gives its children.
    cells: (u32, u32),
}

/// The first `riscv,imsics` node with an S-mode external entry (cause 9):
/// the supervisor files. `None` for a malformed blob or no such node.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_imsic_files(ptr: *const u8) -> Option<ImsicFiles> {
    let mut c = unsafe { TokCursor::new(ptr) }?;
    let (intc, n_intc) = cpu_controllers(&mut c)?;
    let intc = &intc[..n_intc];
    c.rewind();
    let mut depth = 0usize;
    let mut stack = [ImsicNode { cells: (2, 1), ..ImsicNode::default() }; 16];
    loop {
        match c.next()? {
            Tok::Begin => {
                depth += 1;
                if let Some(e) = stack.get_mut(depth) {
                    *e = ImsicNode { cells: (2, 1), ..ImsicNode::default() };
                }
            }
            Tok::Prop(name, off, len) => {
                let Some(e) = stack.get_mut(depth) else { continue };
                let one = |c: &TokCursor<'_>| (len == 4).then(|| c.be32(off, 0));
                if c.name_is(name, b"compatible") {
                    e.imsic = compatible_has(c.bytes(off, len), b"riscv,imsics");
                } else if c.name_is(name, b"reg") {
                    e.reg = (off, len);
                } else if c.name_is(name, b"interrupts-extended") {
                    e.lines = (off, len);
                } else if c.name_is(name, b"#address-cells") {
                    e.cells.0 = one(&c).unwrap_or(e.cells.0);
                } else if c.name_is(name, b"#size-cells") {
                    e.cells.1 = one(&c).unwrap_or(e.cells.1);
                } else if c.name_is(name, b"riscv,num-ids") {
                    e.num_ids = one(&c).unwrap_or(0);
                } else if c.name_is(name, b"riscv,guest-index-bits") {
                    e.guest = one(&c).unwrap_or(0);
                } else if c.name_is(name, b"riscv,hart-index-bits") {
                    e.hart_bits = one(&c);
                } else if c.name_is(name, b"riscv,group-index-bits") {
                    e.group_bits = one(&c).unwrap_or(0);
                } else if c.name_is(name, b"riscv,group-index-shift") {
                    e.group_shift = one(&c);
                }
            }
            Tok::End => {
                let up = depth.checked_sub(1)?;
                if let (Some(node), Some(parent)) = (stack.get(depth), stack.get(up)) {
                    let (loff, llen) = node.lines;
                    if node.imsic && (0..llen / 8).any(|i| c.be32(loff, 2 * i + 1) == CAUSE_S_EXT) {
                        return imsic_files(&c, node, parent.cells, intc);
                    }
                }
                depth = up;
                if depth == 0 {
                    return None;
                }
            }
            Tok::Nop => {}
        }
    }
}

fn imsic_files(c: &TokCursor<'_>, node: &ImsicNode, (ac, sc): (u32, u32), intc: &[(u32, u32)]) -> Option<ImsicFiles> {
    if !matches!(ac, 1 | 2) || !matches!(sc, 1 | 2) {
        return None;
    }
    let mut out = ImsicFiles {
        num_ids: node.num_ids,
        guest_index_bits: node.guest,
        hart_index_bits: node.hart_bits,
        group_index_bits: node.group_bits,
        group_index_shift: node.group_shift,
        regions: [(0, 0); IMSIC_GROUPS],
        n_regions: 0,
        harts: [IMSIC_NO_HART; MAX_CPU_REG],
        n: 0,
    };
    let cell = |off: usize, i: usize, n: u32| -> u64 {
        let hi = u64::from(c.be32(off, i));
        if n == 2 { (hi << 32) | u64::from(c.be32(off, i + 1)) } else { hi }
    };
    let (roff, rlen) = node.reg;
    let width = (ac + sc) as usize;
    let regions = rlen / (4 * width);
    if regions == 0 || regions > IMSIC_GROUPS || rlen % (4 * width) != 0 {
        return None;
    }
    for r in 0..regions {
        out.regions[r] = (cell(roff, r * width, ac), cell(roff, r * width + ac as usize, sc));
    }
    out.n_regions = regions as u8;
    let (loff, llen) = node.lines;
    let entries = (llen / 8).min(MAX_CPU_REG);
    for i in 0..entries {
        let (p, cause) = (c.be32(loff, 2 * i), c.be32(loff, 2 * i + 1));
        if cause == CAUSE_S_EXT {
            if let Some(&(_, h)) = intc.iter().find(|&&(q, _)| q == p) {
                out.harts[i] = h;
            }
        }
    }
    out.n = entries as u16;
    Some(out)
}

/// `(phandle, hart id)` of the `interrupt-controller` child of every
/// `/cpus/cpu@N` node, in document order.
fn cpu_controllers(c: &mut TokCursor<'_>) -> Option<([(u32, u32); MAX_CPU_REG], usize)> {
    let mut intc: [(u32, u32); MAX_CPU_REG] = [(0, 0); MAX_CPU_REG];
    let mut n_intc = 0usize;
    let (mut depth, mut cpus_depth, mut cpu_depth) = (0usize, 0usize, 0usize);
    let (mut hart, mut phandle, mut is_intc) = (None::<u32>, None::<u32>, false);
    loop {
        match c.next() {
            Some(Tok::Begin) => {
                depth += 1;
                let name = c.node_name();
                if depth == 2 && name == b"cpus" {
                    cpus_depth = depth;
                } else if cpus_depth != 0 && depth == cpus_depth + 1 && name.starts_with(b"cpu@") {
                    cpu_depth = depth;
                    hart = None;
                } else if cpu_depth != 0 && depth == cpu_depth + 1 {
                    phandle = None;
                    is_intc = false;
                }
            }
            Some(Tok::Prop(name, off, len)) => {
                if cpu_depth != 0 && depth == cpu_depth && c.name_is(name, b"reg") && len >= 4 {
                    hart = Some(c.be32(off, len / 4 - 1));
                } else if cpu_depth != 0 && depth == cpu_depth + 1 {
                    if c.name_is(name, b"phandle") && len == 4 {
                        phandle = Some(c.be32(off, 0));
                    } else if c.name_is(name, b"interrupt-controller") {
                        is_intc = true;
                    }
                }
            }
            Some(Tok::End) => {
                if cpu_depth != 0 && depth == cpu_depth + 1 {
                    if let (true, Some(p), Some(h)) = (is_intc, phandle, hart) {
                        if n_intc < intc.len() {
                            intc[n_intc] = (p, h);
                            n_intc += 1;
                        }
                    }
                } else if depth == cpu_depth {
                    cpu_depth = 0;
                } else if depth == cpus_depth {
                    cpus_depth = 0;
                }
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    break;
                }
            }
            Some(Tok::Nop) => {}
            None => return None,
        }
    }
    Some((intc, n_intc))
}

/// The structure-block offset of the node at `path` (`/a/b@1`), `None` when
/// the tree has none.
fn node_at_path(blob: &[u8], path: &[u8]) -> Option<u32> {
    let mut c = TokCursor::open(blob)?;
    let want: &[u8] = path.strip_prefix(b"/")?;
    // `matched` is how many leading components of `want` the open nodes
    // name: a node at depth d + 1 (the root is depth 1) is a match when the
    // d - 1 nodes above it were, and its name is the next component.
    let (mut depth, mut matched, mut rest) = (0usize, 0usize, want);
    let mut stack: [&[u8]; 16] = [&[]; 16];
    loop {
        let at = c.cursor as u32;
        match c.next()? {
            Tok::Begin => {
                depth += 1;
                if depth == 1 {
                    // The root: the path `/` itself.
                    if want.is_empty() {
                        return Some(at);
                    }
                } else if matched == depth - 2 && depth - 2 < stack.len() {
                    let (head, tail) = match rest.iter().position(|&b| b == b'/') {
                        Some(i) => (&rest[..i], &rest[i + 1..]),
                        None => (rest, &[][..]),
                    };
                    if c.node_name() == head {
                        stack[matched] = rest;
                        matched += 1;
                        rest = tail;
                        if rest.is_empty() {
                            return Some(at);
                        }
                    }
                }
            }
            Tok::End => {
                if depth >= 2 && matched == depth - 1 {
                    matched -= 1;
                    rest = stack[matched];
                }
                depth = depth.checked_sub(1)?;
            }
            Tok::Prop(..) | Tok::Nop => {}
        }
    }
}

/// One CPU a spin table starts (`enable-method = "spin-table"`): its `reg`
/// (the MPIDR affinity on aarch64, as [`dtb_cpu_regs`] reads it) and its
/// `cpu-release-addr`, the physical word the firmware's holding loop polls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct SpinCpu {
    pub reg: u64,
    pub release_addr: u64,
}

/// Every `/cpus/cpu@N` node whose `enable-method` is `"spin-table"` and that
/// has a `cpu-release-addr`, in document order, into `out` (capped at its
/// length). Returns how many there were, `None` for a malformed blob. A CPU
/// with another enable method (`psci`) or none is not listed: PSCI starts it,
/// or nothing does.
///
/// `cpu-release-addr` is a 64-bit value in two cells whatever the parent's
/// `#address-cells` (Linux `Documentation/arch/arm64/booting.rst`); `reg` is
/// read with `/cpus`' `#address-cells`.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_spin_table(ptr: *const u8, out: &mut [SpinCpu]) -> Option<usize> {
    // SAFETY: the caller's precondition.
    let mut c = unsafe { TokCursor::new(ptr) }?;
    let (mut depth, mut in_cpus, mut in_cpu, mut cpus_ac) = (0usize, false, false, 1usize);
    let (mut reg, mut spin, mut release) = (None, false, None);
    let mut found = 0usize;
    loop {
        match c.next() {
            Some(Tok::Begin) => {
                let name = c.node_name();
                depth += 1;
                if depth == 2 {
                    in_cpus = name == b"cpus";
                } else if depth == 3 && in_cpus {
                    in_cpu = name == b"cpu" || name.starts_with(b"cpu@");
                    (reg, spin, release) = (None, false, None);
                }
            }
            Some(Tok::End) => {
                if depth == 3 && in_cpu {
                    if let (Some(r), true, Some(a)) = (reg, spin, release) {
                        if let Some(slot) = out.get_mut(found) {
                            *slot = SpinCpu { reg: r, release_addr: a };
                        }
                        found += 1;
                    }
                    in_cpu = false;
                }
                if depth == 2 {
                    in_cpus = false;
                }
                depth = depth.checked_sub(1)?;
            }
            Some(Tok::Prop(name, off, len)) => {
                let is = |p: &[u8]| c.name_is(name, p);
                if depth == 2 && in_cpus && is(b"#address-cells") && len == 4 {
                    cpus_ac = c.be32(off, 0) as usize;
                } else if depth == 3 && in_cpu {
                    if is(b"reg") && (cpus_ac == 1 || cpus_ac == 2) && len >= 4 * cpus_ac {
                        reg = Some(if cpus_ac == 2 { c.be64(off) } else { c.be32(off, 0) as u64 });
                    } else if is(b"enable-method") {
                        spin = c.bytes(off, len).split(|&b| b == 0).next() == Some(&b"spin-table"[..]);
                    } else if is(b"cpu-release-addr") && len == 8 {
                        release = Some(c.be64(off));
                    }
                }
            }
            Some(Tok::Nop) => {}
            None => return c.whole.then_some(found),
        }
    }
}

/// Probe the firmware handoff without walking the structure block. Returns the magic
/// and declared size, or `None` for a null pointer or a magic mismatch.
///
/// # Safety
/// Same as [`dtb_parse`]: `ptr` must point to at least `FDT_HEADER_SIZE`
/// readable bytes.
pub unsafe fn dtb_probe(ptr: *const u8) -> Option<(u32, u32)> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: the caller's precondition.
    let header = unsafe { core::slice::from_raw_parts(ptr, FDT_HEADER_SIZE) };
    let magic = be32_at(header, 0).filter(|&m| m == FDT_MAGIC)?;
    Some((magic, be32_at(header, 4)?))
}

/// Return the compatible string from a [`DtbInfo`] as a byte slice
/// (up to the first NUL or end of buffer).
pub fn dtb_compatible_str(info: &DtbInfo) -> &[u8] {
    let mut len = 0usize;
    while len < info.compatible.len() && info.compatible[len] != 0 {
        len += 1;
    }
    &info.compatible[..len]
}

/// A `simple-framebuffer` node as the device tree describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimpleFb {
    /// `reg`: physical base and size in bytes.
    pub base: u64,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    /// Bytes per row.
    pub stride: u32,
    /// The `format` string ("a8r8g8b8", "r5g6b5", ...), NUL-padded.
    pub format: [u8; 16],
}

/// The first enabled node whose `compatible` names `simple-framebuffer` and
/// that carries `reg`, `width`, `height`, `stride` and `format`, or `None`
/// (invalid header, malformed blob, no such node). A `reg` is read with the
/// parent's `#address-cells`/`#size-cells` (default 2/1, the Linux default
/// for a node that does not set them).
///
/// A walk of its own, not a [`DtbInfo`] field, for the reason
/// [`dtb_bootargs`] gives: only the framebuffer's boot step reads it, once.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_simple_framebuffer(ptr: *const u8) -> Option<SimpleFb> {
    // SAFETY: the caller's precondition.
    let mut c = unsafe { TokCursor::new(ptr) }?;

    const DEPTH: usize = 16;
    // (address cells, size cells) a node's children are read with.
    let mut cells = [(2u32, 1u32); DEPTH];
    let mut depth = 0usize;
    // The node being read: compatible matched, and what it carries.
    let mut is_fb = false;
    let mut enabled = true;
    let mut reg: Option<(u64, u64)> = None;
    let (mut width, mut height, mut stride) = (None, None, None);
    let mut format = [0u8; 16];
    let mut has_format = false;
    loop {
        match c.next() {
            Some(Tok::Begin) => {
                depth += 1;
                if depth < DEPTH {
                    cells[depth] = (2, 1);
                }
                is_fb = false;
                enabled = true;
                reg = None;
                (width, height, stride) = (None, None, None);
                has_format = false;
            }
            Some(Tok::End) => {
                if is_fb && enabled {
                    if let (Some((base, size)), Some(width), Some(height), Some(stride), true) =
                        (reg, width, height, stride, has_format)
                    {
                        return Some(SimpleFb { base, size, width, height, stride, format });
                    }
                }
                is_fb = false;
                depth = depth.checked_sub(1)?;
            }
            Some(Tok::Prop(name, off, len)) => {
                if depth > 0 && depth < DEPTH {
                    let val = c.bytes(off, len);
                    let is = |n: &[u8]| c.name_is(name, n);
                    let u32_val = || if len == 4 { Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]])) } else { None };
                    if is(b"#address-cells") {
                        cells[depth].0 = u32_val().unwrap_or(2);
                    } else if is(b"#size-cells") {
                        cells[depth].1 = u32_val().unwrap_or(1);
                    } else if is(b"compatible") {
                        is_fb = compatible_has(val, b"simple-framebuffer");
                    } else if is(b"status") {
                        enabled = val.starts_with(b"okay\0") || val.starts_with(b"ok\0");
                    } else if is(b"width") {
                        width = u32_val();
                    } else if is(b"height") {
                        height = u32_val();
                    } else if is(b"stride") {
                        stride = u32_val();
                    } else if is(b"format") {
                        let n = len.min(format.len() - 1);
                        format = [0u8; 16];
                        format[..n].copy_from_slice(&val[..n]);
                        has_format = true;
                    } else if is(b"reg") {
                        let (ac, sc) = cells[depth - 1];
                        reg = match (cells_at(val, 0, ac), cells_at(val, ac as usize * 4, sc)) {
                            (Some(b), Some(z)) if (1..=2).contains(&ac) && (1..=2).contains(&sc) => Some((b, z)),
                            _ => None,
                        };
                    }
                }
            }
            Some(Tok::Nop) => {}
            None => return None,
        }
    }
}

/// `reg` entries [`Regs`] keeps of a node. A GIC-400 has four, a GICv3 one
/// more for each redistributor region.
pub const DT_REGS: usize = 8;

/// The `reg` of a node, each entry translated to the CPU's address space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Regs {
    /// `(base, size)` by entry number; size 0 for an entry past the last, and
    /// for one no `ranges` gives a CPU address.
    pub entries: [(u64, u64); DT_REGS],
    /// `false`: the node has more entries than [`DT_REGS`], and the rest are
    /// not here.
    pub whole: bool,
}

/// One enabled node that carries a `compatible` and a `reg`, as the hardware
/// bus sees it. The slices borrow the blob.
#[derive(Clone, Copy, Debug)]
pub struct DtDevice<'a> {
    /// The node name with its unit address (`uart@10000000`).
    pub name: &'a [u8],
    /// `compatible` as the tree stores it: NUL-separated strings, most
    /// specific first.
    pub compatible: &'a [u8],
    /// The first `reg` entry, read with the parent's `#address-cells` and
    /// `#size-cells`.
    pub base: u64,
    pub size: u64,
    /// The second `reg` entry, translated like the first: `(base, size)`,
    /// `None` when the node has one entry or the second does not translate.
    /// The ARM GIC (v2) puts its CPU interface here, the distributor first.
    pub reg2: Option<(u64, u64)>,
    /// Every `reg` entry, the two above included.
    pub regs: Regs,
    /// The first interrupt of the node as the kernel numbers it: a GIC INTID,
    /// a PLIC or APLIC source. 0: it has none, or the line belongs to a
    /// controller behind the machine's own (a bridge's, a GPIO bank's), where
    /// the same number is another device's.
    pub irq: u32,
    /// The specifier's trigger cell; 0 when it has none.
    pub irq_flags: u32,
    /// Depth of the node (the root is 1, a child of `/` is 2).
    pub depth: usize,
    /// The highest CPU physical address (inclusive) the node's DMA can reach,
    /// from the `dma-ranges` of its ancestors (a node's own `dma-ranges`
    /// describes its children, not itself; [`dma_ranges_limit`]);
    /// `u64::MAX` when none of them restricts it, [`DMA_UNREACHABLE`] when
    /// they translate in a way [`dma_ranges_window`] refuses, or two of them
    /// move the bus by different offsets.
    pub dma_mask: u64,
    /// What the bus adds to a CPU physical address to give the device's DMA
    /// address ([`dma_ranges_window`]): 0 on an identity bus, 0xc000_0000
    /// under a Raspberry Pi's `/soc`. The platform DMA domain applies it.
    pub dma_offset: u64,
    /// The node, or an ancestor, carries the `dma-coherent` property: the
    /// firmware declares its DMA cache-coherent with the CPU. `false` is
    /// "nothing declared", not "declared non-coherent".
    pub dma_coherent: bool,
    /// The node itself carries `dma-coherent` (not only an ancestor).
    pub dma_coherent_own: bool,
    /// The node, or an ancestor, carries `dma-noncoherent`: the firmware
    /// declares its DMA non-coherent, which says it does DMA.
    pub dma_noncoherent: bool,
    /// The node, or an ancestor, names an IOMMU for its DMA: it has `iommus`,
    /// or (a PCI host bridge) `iommu-map`.
    pub has_iommu: bool,
    /// `device_type` is `pci` or `pciex`: a host bridge whose functions do the
    /// DMA the bridge's `iommu-map` covers.
    pub pci_host: bool,
    /// The node's offset in the structure block (its `FDT_BEGIN_NODE` token):
    /// the number `azos_soc::NodeId` carries, so a driver finds the node's
    /// phandle properties (clocks, resets, supplies) from its `Device`.
    pub dt_node: u32,
}

/// What a node says it is by the properties the bindings require of it,
/// whatever its `compatible`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Marks {
    /// `interrupt-controller`.
    pub interrupts: bool,
    /// `msi-controller`.
    pub msi: bool,
    /// `#iommu-cells`.
    pub iommu: bool,
    /// `gpio-controller`: with `interrupts`, the pins' own cascade.
    pub gpio: bool,
    /// A GPIO controller another node takes an interrupt from.
    pub feeds: bool,
}

/// A block whose registers decide what reaches a CPU or a device's memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreBlock {
    Interrupts,
    Iommu,
}

impl Marks {
    /// The core block these properties name. A GPIO controller is none while
    /// the interrupts it controls are only its own pins': once another node
    /// takes one, its registers mask a line someone else owns.
    pub fn core(self) -> Option<CoreBlock> {
        if self.iommu {
            Some(CoreBlock::Iommu)
        } else if self.msi || (self.interrupts && (!self.gpio || self.feeds)) {
            Some(CoreBlock::Interrupts)
        } else {
            None
        }
    }
}

/// Call `f` with the `compatible` (empty when it has none), the registers and
/// the marks of every node that has a `reg`, whatever its `status` or its
/// ancestors': a disabled block still answers at its address. Return whether
/// that is all of them, `false` when the tree nests deeper than the walk
/// follows; `None` for a blob [`dtb_devices`] refuses.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_frames(ptr: *const u8, f: &mut dyn FnMut(&[u8], &Regs, Marks)) -> Option<bool> {
    // SAFETY: the caller's precondition.
    dtb_walk(unsafe { blob_at(ptr) }?, &mut |d, marks, _, _| f(d.compatible, &d.regs, marks))
}

/// Call `f` for every device node of the tree, in document order, and return
/// how many there were; `None` for an invalid header or a malformed blob (the
/// nodes read before the damage were still reported).
///
/// A device node is one with a `compatible`, a `reg` the parent's cells can
/// read, and a `status` that is absent or `okay` on the node and on every
/// ancestor. A node without a `reg` has no hardware window to enumerate
/// (clocks, CPU interrupt controllers) and is skipped, as is every node past
/// a depth of 16. A node is reported when its end is read, so a node's
/// children come before it.
///
/// `base` is a CPU physical address: the `reg` is translated through the
/// `ranges` of every ancestor below the root (an empty `ranges` is the
/// identity). A node whose window no entry of an ancestor's `ranges` covers,
/// or under an ancestor with no `ranges` at all (a bus whose children are not
/// memory-mapped: an I2C slave's address, say), has no CPU address and is
/// skipped.
///
/// A walk of its own, not a [`DtbInfo`] field, for the reason [`dtb_bootargs`]
/// gives: only the bus's boot step reads it, once.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_devices(ptr: *const u8, f: &mut dyn FnMut(&DtDevice<'_>)) -> Option<usize> {
    // SAFETY: the caller's precondition.
    unsafe { dtb_devices_with_regs(ptr, &mut |d, _| f(d)) }
}

/// The `n`th `reg` entry of a node, translated like the first. `None` past the last, or for one no `ranges` covers.
pub type RegAt<'r> = &'r dyn Fn(usize) -> Option<(u64, u64)>;

/// [`dtb_devices`] for a node that can have more than [`DT_REGS`] windows.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_devices_with_regs(ptr: *const u8, f: &mut dyn FnMut(&DtDevice<'_>, RegAt<'_>)) -> Option<usize> {
    let mut count = 0usize;
    // SAFETY: the caller's precondition.
    let walked = dtb_walk(unsafe { blob_at(ptr) }?, &mut |d, _, device, reg| {
        if device {
            f(d, reg);
            count += 1;
        }
    });
    walked.map(|_| count)
}

/// Whether a node of the tree names `phandle` as where an interrupt of its own
/// or of its children goes. Any cell of an `interrupts-extended` or
/// `interrupt-map` counts: a specifier that happens to equal it only makes the
/// answer stricter.
fn names_interrupt_parent(blob: &[u8], phandle: u32) -> bool {
    let Some(mut c) = TokCursor::open(blob) else { return true };
    while let Some(tok) = c.next() {
        let Tok::Prop(name, off, len) = tok else { continue };
        let names = c.name_is(name, b"interrupt-parent") || c.name_is(name, b"interrupts-extended") || c.name_is(name, b"interrupt-map");
        if names && (0..len / 4).any(|i| c.be32(off, i) == phandle) {
            return true;
        }
    }
    false
}

/// Every node with a `reg`, and whether it is a device node as [`dtb_devices`]
/// says. Whether the walk reached every node.
fn dtb_walk(blob: &[u8], f: &mut dyn FnMut(&DtDevice<'_>, Marks, bool, RegAt<'_>)) -> Option<bool> {
    let mut c = TokCursor::open(blob)?;

    const DEPTH: usize = 16;
    #[derive(Clone, Copy)]
    struct Node<'a> {
        name: &'a [u8],
        compatible: Option<&'a [u8]>,
        reg: Option<&'a [u8]>,
        enabled: bool,
        /// `(#address-cells, #size-cells)` this node's children are read with.
        cells: (u32, u32),
        /// The node's `ranges`: how its children's addresses map to its
        /// own parent's (empty: identity). `None`: the property is absent.
        ranges: Option<&'a [u8]>,
        /// The node's `dma-ranges`, read with the same cells as `ranges`.
        /// `None` (absent) and empty both mean "no limit".
        dma_ranges: Option<&'a [u8]>,
        /// The node has the `dma-coherent` property.
        dma_coherent: bool,
        /// The node has the `dma-noncoherent` property.
        dma_noncoherent: bool,
        /// The node has `iommus` or `iommu-map`.
        has_iommu: bool,
        /// `device_type = "pci"` (or `"pciex"`): its children's addresses
        /// are PCI addresses, matched by space ([`ranges_to_cpu`]).
        pci_bus: bool,
        marks: Marks,
        /// 0: the node has none.
        phandle: u32,
        interrupts: Option<&'a [u8]>,
        interrupts_extended: Option<&'a [u8]>,
        /// A node below has `interrupts` and inherits its parent from here.
        fed: bool,
        /// Its `at` is the node's `FDT_BEGIN_NODE` in the structure block.
        level: Level,
    }
    let blank = Node {
        name: &[], compatible: None, reg: None, enabled: true, cells: (2, 1), ranges: None,
        dma_ranges: None, dma_coherent: false, dma_noncoherent: false, has_iommu: false, pci_bus: false,
        marks: Marks { interrupts: false, msi: false, iommu: false, gpio: false, feeds: false }, phandle: 0, interrupts: None, interrupts_extended: None, fed: false,
        level: Level { at: 0, parent: None, controls: false },
    };
    let controllers = Controllers::find(blob);
    /// An address of `cells` cells at `off` of `v`: a 3-cell one is its
    /// first cell (the PCI `phys.hi`, or a flags cell) and a 64-bit address;
    /// a 1- or 2-cell one is the address alone.
    fn addr_at(v: &[u8], off: usize, cells: u32) -> Option<(Option<u32>, u64)> {
        if cells == 3 {
            let hi = cells_at(v, off, 1)? as u32;
            Some((Some(hi), cells_at(v, off + 4, 2)?))
        } else {
            Some((None, cells_at(v, off, cells)?))
        }
    }
    /// Translate the bus-local window `addr..addr + size` of a node whose
    /// ancestors are `path[1..]` (`path[1]` the root, the last the node's
    /// parent) into the CPU's address space, through the `ranges` of every
    /// ancestor below the root. `None` when an ancestor has no `ranges` or
    /// none of its entries covers the whole window.
    ///
    /// A bus with 3 address cells is crossed the way Linux crosses it
    /// (`drivers/of/address.c`): below a `device_type = "pci"` node an
    /// entry is taken only for the same space (memory or I/O, `phys.hi`
    /// bits 25:24, prefetch and 64-bit aside), below any other 3-cell bus
    /// only for the same first cell (the RP1's: `<1 0 0>`, "BAR 1"). That is
    /// how the Raspberry Pi 5's RP1 peripherals, a bus behind a PCIe
    /// function behind the PCIe bridge, reach a CPU address. The address
    /// it gives holds while the function's BAR sits at the PCI address the
    /// tree states.
    fn ranges_to_cpu(path: &[Node<'_>], mut addr: u64, size: u64) -> Option<u64> {
        // The first cell of `addr` while it is an address of a 3-cell bus.
        let mut hi: Option<u32> = None;
        // Parent first, up to the child of the root (the root's children
        // are already in the CPU's space).
        for k in (2..path.len()).rev() {
            let (ca, sc) = path[k].cells;
            let pa = path[k - 1].cells.0;
            let ranges = path[k].ranges?;
            if ranges.is_empty() {
                continue;
            }
            if !(1..=3).contains(&ca) || !(1..=3).contains(&pa) || !(1..=2).contains(&sc) || (ca == 3) != hi.is_some() {
                return None;
            }
            // PCI space code: 0 configuration, 1 I/O, 2 and 3 memory.
            let space = |h: u32| match (h >> 24) & 0x3 { 0 => 0, 1 => 1, _ => 2 };
            let entry = (ca + pa + sc) as usize * 4;
            let mut hit = None;
            for e in ranges.chunks_exact(entry) {
                let (child_hi, child) = addr_at(e, 0, ca)?;
                let (parent_hi, parent) = addr_at(e, ca as usize * 4, pa)?;
                let len = cells_at(e, (ca + pa) as usize * 4, sc)?;
                let same_space = match (hi, child_hi) {
                    (Some(a), Some(b)) if path[k].pci_bus => space(a) == space(b),
                    (Some(a), Some(b)) => a == b,
                    _ => true,
                };
                let covered = addr
                    .checked_sub(child)
                    .filter(|off| off.checked_add(size).is_some_and(|end| end <= len));
                if let (true, Some(off)) = (same_space, covered) {
                    hit = parent.checked_add(off).map(|a| (parent_hi, a));
                    break;
                }
            }
            (hi, addr) = hit?;
        }
        // The CPU's space has no first cell.
        hi.is_none().then_some(addr)
    }

    /// The entries of `reg`, a property of a child of the last of `path`, and whether there are no more. `None`: an entry past the
    /// last, or one with no CPU address.
    fn reg_entries(path: &[Node<'_>], reg: &[u8]) -> ([Option<(u64, u64)>; DT_REGS], bool) {
        let mut out = [None; DT_REGS];
        // The root has no parent: its own `reg` (none in practice) is read with the defaults.
        let (ac, sc) = if path.len() >= 2 { path[path.len() - 1].cells } else { (2, 1) };
        if !(1..=2).contains(&ac) || !(1..=2).contains(&sc) {
            return (out, true);
        }
        let entry_len = (ac + sc) as usize * 4;
        for (entry, at) in out.iter_mut().zip(reg.chunks_exact(entry_len)) {
            let window = cells_at(at, 0, ac).zip(cells_at(at, ac as usize * 4, sc));
            *entry = window.and_then(|(b, z)| ranges_to_cpu(path, b, z).map(|b| (b, z)));
        }
        (out, reg.len() / entry_len <= DT_REGS)
    }

    let mut stack = [blank; DEPTH];
    let mut depth = 0usize;
    let mut reached_all = true;
    loop {
        let at = c.cursor as u32;
        match c.next() {
            Some(Tok::Begin) => {
                depth += 1;
                reached_all &= depth < DEPTH;
                if depth < DEPTH {
                    stack[depth] = Node { name: c.node_name(), level: Level { at, ..Level::default() }, ..blank };
                }
            }
            Some(Tok::End) => {
                if depth == 0 {
                    return None;
                }
                if depth < DEPTH {
                    let mut n = stack[depth];
                    // An interrupt controller is its children's parent, so what is below it stops there.
                    if (n.interrupts.is_some() || (n.fed && !n.marks.interrupts)) && n.level.parent.is_none() {
                        stack[depth - 1].fed = true;
                    }
                    if n.marks.interrupts && n.marks.gpio {
                        n.marks.feeds = n.fed || (n.phandle != 0 && names_interrupt_parent(blob, n.phandle));
                    }
                    let enabled = stack[1..=depth].iter().all(|a| a.enabled);
                    if let Some(reg) = n.reg {
                        let (found, whole) = reg_entries(&stack[..depth], reg);
                        // A node whose first entry has no CPU address is no device of this bus.
                        let device = n.compatible.is_some() && found[0].is_some() && enabled;
                        let (compatible, (base, size)) = (n.compatible.unwrap_or(&[]), found[0].unwrap_or((0, 0)));
                        let (reg2, regs) = (found[1], Regs { entries: found.map(|w| w.unwrap_or((0, 0))), whole });
                        // A node's `dma-ranges` describes its CHILDREN's
                        // DMA, so only the ancestors' count, not the node's
                        // own; the tightest limit wins, and the one ancestor
                        // that moves the bus gives the offset (two that move it
                        // differently are not composed: unreachable).
                        let (mut dma_mask, mut dma_offset) = (u64::MAX, 0u64);
                        for k in 1..depth {
                            let (ca, sc) = stack[k].cells;
                            let Some(r) = stack[k].dma_ranges else { continue };
                            let (limit, offset) = dma_ranges_window(r, ca, stack[k - 1].cells.0, sc);
                            if offset != 0 && dma_offset != 0 && offset != dma_offset {
                                dma_mask = DMA_UNREACHABLE;
                            }
                            if offset != 0 {
                                dma_offset = offset;
                            }
                            dma_mask = dma_mask.min(limit);
                        }
                        // `dma-coherent` is inherited: a bus node that has it
                        // speaks for every device behind it.
                        let dma_coherent = stack[1..=depth].iter().any(|a| a.dma_coherent);
                        let dma_noncoherent = stack[1..=depth].iter().any(|a| a.dma_noncoherent);
                        // `iommus` of a bus node (a GENI wrapper's) names the IOMMU for the engines behind it.
                        let has_iommu = stack[1..=depth].iter().any(|a| a.has_iommu);
                        let parent = parent_of(stack[1..=depth].iter().map(|n| n.level));
                        let (irq, irq_flags) = controllers.first_line(parent, n.interrupts, n.interrupts_extended).unwrap_or((0, 0));
                        let nth = |i: usize| {
                            let (ac, sc) = if depth >= 2 { stack[depth - 1].cells } else { (2, 1) };
                            if !(1..=2).contains(&ac) || !(1..=2).contains(&sc) {
                                return None;
                            }
                            let (at, raw) = (i.checked_mul((ac + sc) as usize * 4)?, n.reg?);
                            let (b, z) = (cells_at(raw, at, ac)?, cells_at(raw, at.checked_add(ac as usize * 4)?, sc)?);
                            ranges_to_cpu(&stack[..depth], b, z).map(|b| (b, z))
                        };
                        f(&DtDevice { name: n.name, compatible, base, size, reg2, regs, irq, irq_flags, depth, dma_mask, dma_offset, dma_coherent, dma_coherent_own: n.dma_coherent, dma_noncoherent, has_iommu, pci_host: n.pci_bus, dt_node: n.level.at }, n.marks, device, &nth);
                    }
                }
                depth -= 1;
            }
            Some(Tok::Prop(name, off, len)) => {
                if depth > 0 && depth < DEPTH {
                    let val = c.bytes(off, len);
                    let is = |n: &[u8]| c.name_is(name, n);
                    let u32_val = || if len == 4 { Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]])) } else { None };
                    if is(b"#address-cells") {
                        stack[depth].cells.0 = u32_val().unwrap_or(2);
                    } else if is(b"#size-cells") {
                        stack[depth].cells.1 = u32_val().unwrap_or(1);
                    } else if is(b"compatible") {
                        stack[depth].compatible = Some(val);
                    } else if is(b"status") {
                        stack[depth].enabled = val.starts_with(b"okay\0") || val.starts_with(b"ok\0");
                    } else if is(b"reg") {
                        stack[depth].reg = Some(val);
                    } else if is(b"ranges") {
                        stack[depth].ranges = Some(val);
                    } else if is(b"dma-ranges") {
                        stack[depth].dma_ranges = Some(val);
                    } else if is(b"dma-coherent") {
                        stack[depth].dma_coherent = true;
                    } else if is(b"dma-noncoherent") {
                        stack[depth].dma_noncoherent = true;
                    } else if is(b"iommus") || is(b"iommu-map") {
                        stack[depth].has_iommu = true;
                    } else if is(b"interrupt-controller") {
                        stack[depth].marks.interrupts = true;
                    } else if is(b"msi-controller") {
                        stack[depth].marks.msi = true;
                    } else if is(b"#iommu-cells") {
                        stack[depth].marks.iommu = true;
                    } else if is(b"gpio-controller") {
                        stack[depth].marks.gpio = true;
                    } else if is(b"device_type") {
                        stack[depth].pci_bus = val.starts_with(b"pci\0") || val.starts_with(b"pciex\0");
                    } else if is(b"phandle") || is(b"linux,phandle") {
                        stack[depth].phandle = u32_val().unwrap_or(0);
                    } else if is(b"interrupt-parent") {
                        stack[depth].level.parent = Some(u32_val().unwrap_or(0));
                    } else if is(b"#interrupt-cells") {
                        stack[depth].level.controls = true;
                    } else if is(b"interrupts") {
                        stack[depth].interrupts = Some(val);
                    } else if is(b"interrupts-extended") {
                        stack[depth].interrupts_extended = Some(val);
                    }
                }
            }
            Some(Tok::Nop) => {}
            None => return (c.whole && depth == 0).then_some(reached_all),
        }
    }
}

/// Call `f` for every range of memory the tree names: each `reg` entry of each `memory` node, enabled or not, each region of
/// `/reserved-memory`, and the header's reservation block. `None` for a blob that does not read to its end, or a memory node
/// whose cells are not one or two wide: some range is then missing.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_memory(ptr: *const u8, f: &mut dyn FnMut(u64, u64)) -> Option<()> {
    #[derive(Clone, Copy, PartialEq)]
    enum Holds {
        Nothing,
        /// This node's `reg` is memory.
        Memory,
        /// Its children's are.
        Regions,
    }
    // SAFETY: the caller's precondition.
    let mut c = unsafe { TokCursor::new(ptr) }?;
    let mut entry = be32_at(c.blob, 16)? as usize;
    // A blob with no reservation block says so with a zero offset.
    while entry != 0 {
        let (base, size) = (be64_at(c.blob, entry)?, be64_at(c.blob, entry.checked_add(8)?)?);
        if (base, size) == (0, 0) {
            break;
        }
        f(base, size);
        entry += 16;
    }

    // The root is depth 1; a region sits at depth 3.
    let mut cells = [(2u32, 1u32); 4];
    let mut holds = [Holds::Nothing; 4];
    let mut depth = 0usize;
    loop {
        match c.next() {
            Some(Tok::Begin) => {
                depth += 1;
                if depth < cells.len() {
                    cells[depth] = (2, 1);
                    let name = c.node_name();
                    holds[depth] = match depth {
                        2 if name == b"memory" || name.starts_with(b"memory@") => Holds::Memory,
                        2 if name == b"reserved-memory" => Holds::Regions,
                        3 if holds[2] == Holds::Regions => Holds::Memory,
                        _ => Holds::Nothing,
                    };
                }
            }
            Some(Tok::End) => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(());
                }
            }
            Some(Tok::Prop(name, off, len)) if depth > 0 && depth < cells.len() => {
                if c.name_is(name, b"#address-cells") && len == 4 {
                    cells[depth].0 = c.be32(off, 0);
                } else if c.name_is(name, b"#size-cells") && len == 4 {
                    cells[depth].1 = c.be32(off, 0);
                } else if holds[depth] == Holds::Memory && c.name_is(name, b"reg") {
                    let (ac, sc) = cells[depth - 1];
                    if !(1..=2).contains(&ac) || !(1..=2).contains(&sc) {
                        return None;
                    }
                    for at in c.bytes(off, len).chunks_exact((ac + sc) as usize * 4) {
                        f(cells_at(at, 0, ac)?, cells_at(at, ac as usize * 4, sc)?);
                    }
                }
            }
            Some(Tok::Prop(..) | Tok::Nop) => {}
            None => return None,
        }
    }
}

/// Nodes whose `reg` lies in RAM by design: carve-outs of `/memory`, not
/// device windows.
const RAM_BACKED: [&[u8]; 4] =
    [b"shared-dma-pool", b"restricted-dma-pool", b"simple-framebuffer", b"ramoops"];

/// The device windows that overlap `[lo, hi)`, written to `out`: every
/// device node's `reg` (both entries) and the PCI host's ECAM and `ranges`
/// windows. Returns how many there were, which may exceed `out.len()` (the
/// rest were not stored); `None` for a blob [`dtb_devices`] refuses. Nodes
/// that describe RAM ([`RAM_BACKED`]) are not windows.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_mem_windows(ptr: *const u8, lo: u64, hi: u64, out: &mut [(u64, u64)]) -> Option<usize> {
    let mut n = 0usize;
    let mut note = |base: u64, size: u64| {
        if size != 0 && base < hi && base.saturating_add(size) > lo {
            if let Some(slot) = out.get_mut(n) {
                *slot = (base, size);
            }
            n += 1;
        }
    };
    let mut each = |d: &DtDevice<'_>| {
        if !d.compatible.split(|&b| b == 0).any(|c| RAM_BACKED.contains(&c)) {
            d.regs.entries.iter().for_each(|&(b, s)| note(b, s));
        }
    };
    // SAFETY: the caller's precondition.
    let walked = unsafe { dtb_devices(ptr, &mut each) };
    // SAFETY: as above.
    if let Some(h) = unsafe { dtb_pci_host(ptr) } {
        note(h.ecam_base, h.ecam_size);
        for w in [h.io, h.mem32, h.mem64].into_iter().flatten() {
            note(w.cpu_base, w.size);
        }
    }
    walked.map(|_| n)
}

/// A device on a SPI chip select, as the tree describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DtSpiSlave {
    /// The chip select: the first cell of the node's `reg`.
    pub cs: u32,
    /// `spi-max-frequency` in Hz; 0 when the node has none.
    pub max_hz: u32,
}

/// The first enabled node whose `compatible` lists `compatible`, read as a
/// device on a SPI chip select: `reg` is the chip select (the parent's
/// `#address-cells` wide, at most one cell here), `spi-max-frequency` the
/// bus clock the part allows. `None` when no node matches, a match has no
/// readable `reg`, a node or an ancestor is not `okay`, or the blob is
/// malformed.
///
/// A walk of its own because [`dtb_devices`] cannot report these nodes: a
/// SPI slave's `reg` is a chip select, not a memory window, so its parent has
/// no `ranges` and the device list skips it by design. Which controller (the
/// bus number) the node sits under is the SPI driver's numbering, not the
/// tree's, and is left to the caller.
///
/// # Safety
/// Same precondition as [`dtb_parse`].
pub unsafe fn dtb_spi_slave(ptr: *const u8, compatible: &[u8]) -> Option<DtSpiSlave> {
    // SAFETY: the caller's precondition.
    let mut c = unsafe { TokCursor::new(ptr) }?;

    const DEPTH: usize = 16;
    #[derive(Clone, Copy)]
    struct Node {
        matches: bool,
        cs: Option<u32>,
        hz: u32,
        enabled: bool,
        /// `#address-cells` this node's children are read with.
        addr_cells: u32,
    }
    let blank = Node { matches: false, cs: None, hz: 0, enabled: true, addr_cells: 2 };
    let mut stack = [blank; DEPTH];
    let mut depth = 0usize;
    loop {
        match c.next() {
            Some(Tok::Begin) => {
                depth += 1;
                if depth < DEPTH {
                    stack[depth] = blank;
                }
            }
            Some(Tok::End) => {
                if depth == 0 {
                    return None;
                }
                if depth < DEPTH {
                    let n = stack[depth];
                    if let (true, Some(cs), true) = (n.matches, n.cs, stack[1..=depth].iter().all(|a| a.enabled)) {
                        return Some(DtSpiSlave { cs, max_hz: n.hz });
                    }
                }
                depth -= 1;
            }
            Some(Tok::Prop(name, off, len)) => {
                if depth > 0 && depth < DEPTH {
                    let val = c.bytes(off, len);
                    let is = |n: &[u8]| c.name_is(name, n);
                    if is(b"#address-cells") && len == 4 {
                        stack[depth].addr_cells = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                    } else if is(b"compatible") {
                        stack[depth].matches = compatible_has(val, compatible);
                    } else if is(b"status") {
                        stack[depth].enabled = val.starts_with(b"okay\0") || val.starts_with(b"ok\0");
                    } else if is(b"reg") {
                        // The chip select is the low cell of the first address.
                        let ac = if depth >= 2 { stack[depth - 1].addr_cells } else { 2 };
                        stack[depth].cs = cells_at(val, 0, ac).and_then(|v| u32::try_from(v).ok());
                    } else if is(b"spi-max-frequency") && len == 4 {
                        stack[depth].hz = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                    }
                }
            }
            Some(Tok::Nop) => {}
            None => return None,
        }
    }
}

#[path = "cursor.rs"]
mod cursor;
pub use cursor::{dtb_blob, dtb_blob_mut, dtb_leaves_out};
use cursor::{be32_at, be64_at, blob_at, Tok, TokCursor};

#[path = "fdt.rs"]
pub mod fdt;

#[path = "check.rs"]
mod check;
pub use check::{check, Damage, Dtb};

#[path = "dt_energy.rs"]
mod dt_energy;
pub use dt_energy::*;
#[path = "dt_thermal.rs"]
mod dt_thermal;
pub use dt_thermal::*;
#[path = "dt_topology.rs"]
mod dt_topology;
pub use dt_topology::*;
#[path = "dt_dma.rs"]
mod dt_dma;
pub use dt_dma::*;
#[path = "dt_memory.rs"]
mod dt_memory;
pub use dt_memory::*;

#[path = "dt_image.rs"]
pub mod dt_image;

#[path = "dt_interrupts.rs"]
mod dt_interrupts;
use dt_interrupts::{parent_of, Chip, Controllers, Level, Parent};

#[path = "dt_numa.rs"]
mod dt_numa;
pub use dt_numa::*;
