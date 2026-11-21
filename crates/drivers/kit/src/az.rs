// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kit's import surface for a native driver module (`.az`,
//! `Documentation/design/az-modules.md`): the only symbols a module may leave
//! undefined, the grants a module asks for, and the note it carries.
//!
//! A driver written over the kit traits is compiled one of two ways. Linked
//! into the kernel, the traits are implemented by the kernel's own types and
//! monomorphised: nothing here is used. Built as a `.az`, the traits are
//! implemented over the `extern "C"` functions of [`SYMBOLS`] (feature
//! `az-module`, [`crate::module`]), which the ring-3 host resolves when it
//! loads the module. This table is a surface of its own, versioned
//! [`ABI_MAJOR`].[`ABI_MINOR`]: a symbol is only ever added, with the minor
//! that introduced it; a change to one is a new major.

/// The kit ABI major: a module built for another major is refused.
pub const ABI_MAJOR: u16 = 0;
/// The kit ABI minor: a module built for a later minor is refused, an
/// earlier one is served.
pub const ABI_MINOR: u16 = 1;

/// What a module asks its host for (the note's `caps`), one bit each. The
/// host grants a module only what its own topology row holds; a module asking
/// for more is refused before any of its code runs.
pub mod grant {
    /// One device on an I2C bus, by register-form transfers.
    pub const I2C: u32 = 1 << 0;
    /// A register window mapped into the host (reserved: no kit symbol yet).
    pub const MMIO: u32 = 1 << 1;
    /// An interrupt line's notification (reserved: no kit symbol yet).
    pub const IRQ: u32 = 1 << 2;
    /// A DMA buffer bound to the device (reserved: no kit symbol yet).
    pub const DMA: u32 = 1 << 3;
    /// Every grant a host of this kit minor can give.
    pub const SERVED: u32 = I2C;
}

/// One importable symbol: its name, the minor that added it, and the grant a
/// module must have declared to import it (0: none).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub name: &'static str,
    pub since: u16,
    pub needs: u32,
}

const fn sym(name: &'static str, since: u16, needs: u32) -> Symbol {
    Symbol { name, since, needs }
}

/// Every symbol a module may import. The C signatures:
///
/// | Symbol | Signature |
/// |---|---|
/// | `azk_i2c_write` | `(dev: u32, data: *const u8, len: usize) -> bool` |
/// | `azk_i2c_read` | `(dev: u32, reg: u8, buf: *mut u8, len: usize) -> bool` |
/// | `azk_now_us` | `() -> u64`, the host's monotonic clock |
/// | `azk_log` | `(msg: *const u8, len: usize)`, one line on the host's log |
/// | `azk_abort` | `(code: u32) -> !`, the module's panic: the host ends |
/// | `memcpy`, `memmove`, `memset`, `memcmp` | the C library's, which the compiler calls on its own |
///
/// `dev` is the handle the host passed in the module's grant ([`Grant`]).
pub const SYMBOLS: &[Symbol] = &[
    sym("azk_i2c_write", 1, grant::I2C),
    sym("azk_i2c_read", 1, grant::I2C),
    sym("azk_now_us", 1, 0),
    sym("azk_log", 1, 0),
    sym("azk_abort", 1, 0),
    sym("memcpy", 1, 0),
    sym("memmove", 1, 0),
    sym("memset", 1, 0),
    sym("memcmp", 1, 0),
];

/// The table entry named `name`, if a host of this minor serves it.
pub fn lookup(name: &[u8]) -> Option<&'static Symbol> {
    SYMBOLS.iter().find(|s| s.name.as_bytes() == name && s.since <= ABI_MINOR)
}

/// The symbol every module defines: `extern "C" fn(grants: *const Grant,
/// n: usize) -> i32`, called once after the text is executable; 0 is
/// success, anything else refuses the module and the host ends.
pub const ENTRY: &str = "azmod_entry";

/// One grant as the entry receives it: what it is ([`grant`]) and the
/// handle the module passes back to the kit functions for it.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub kind: u32,
    pub handle: u32,
}

/// The ELF note's section name, owner and type. The section is not
/// allocated: it is read at admission and never mapped.
pub const NOTE_SECTION: &str = ".note.azos.module";
pub const NOTE_OWNER: &[u8] = b"AzOS\0";
pub const NOTE_TYPE: u32 = 0x415a_0001;
/// What a driver's code is to the system, which decides where it may run.
pub mod class {
    /// Neither real-time nor needed early: any placement the note allows.
    pub const NORMAL: u8 = 0;
    /// On a real-time path: its latency budget decides between ring 0 and 3.
    pub const RT: u8 = 1;
    /// Needed before the ring-3 driver host runs (the boot console, the root
    /// volume): linked into the kernel only.
    pub const BEFORE_DEVHOST: u8 = 2;
    /// Read by a safety decision (`azos_safety_list`): linked into the
    /// kernel only, never loaded.
    pub const SAFETY_READ: u8 = 3;
}

/// The placements a module allows (the note's `placements`), one bit each.
pub mod place {
    /// Linked into the kernel (Kconfig `y`): no module file at all.
    pub const STATIC: u8 = 1 << 0;
    /// Loaded into the kernel, ring 0 (Kconfig `d`).
    pub const KERNEL: u8 = 1 << 1;
    /// Loaded into a ring-3 host (Kconfig `m`).
    pub const RING3: u8 = 1 << 2;
}

/// The build defences the object was compiled with (the note's `hardening`,
/// set by tools/build/az_module.py); a ring-0 host requires its kernel's.
pub mod hardening {
    /// aarch64 `bti c`, x86_64 `endbr64` at every indirect-branch target.
    pub const LANDING_PADS: u8 = 1 << 0;
    /// aarch64 `pac-ret`.
    pub const RETURN_SIGNED: u8 = 1 << 1;
    /// x86_64: every indirect branch through the object's own retpoline.
    pub const INDIRECT_THUNK: u8 = 1 << 2;
    pub const ALL: u8 = LANDING_PADS | RETURN_SIGNED | INDIRECT_THUNK;
}

/// Longest module name in the note.
pub const NAME_MAX: usize = 16;
/// Bytes of the note's descriptor (little-endian): kit major and minor
/// (u16 each), caps (u32), class (u8), placements (u8), hardening (u8), a zero byte, the
/// latency budget in microseconds, the interrupt rate in Hz and the ops per
/// budget period (u32 each), and the name, zero-padded.
pub const NOTE_DESC_LEN: usize = 24 + NAME_MAX;

/// What a module's note says about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Note {
    pub kit_major: u16,
    pub kit_minor: u16,
    pub caps: u32,
    pub class: u8,
    pub placements: u8,
    pub hardening: u8,
    pub latency_budget_us: u32,
    pub irq_rate_hz: u32,
    pub ops_per_period: u32,
    name: [u8; NAME_MAX],
}

fn le32(d: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]])
}

impl Note {
    /// The descriptor's fields, or `None` for one of the wrong length, an
    /// unknown class, placement or hardening bit, non-zero padding, or a name that is
    /// empty, not printable ASCII or not zero-padded.
    pub fn decode(desc: &[u8]) -> Option<Note> {
        if desc.len() != NOTE_DESC_LEN {
            return None;
        }
        let mut name = [0u8; NAME_MAX];
        name.copy_from_slice(&desc[24..]);
        let len = name.iter().position(|&b| b == 0).unwrap_or(NAME_MAX);
        let printable = |b: &u8| b.is_ascii_graphic();
        if len == 0 || !name[..len].iter().all(printable) || name[len..].iter().any(|&b| b != 0) {
            return None;
        }
        let all = place::STATIC | place::KERNEL | place::RING3;
        let known = if cfg!(feature = "hardening-bits-unchecked-canary") { u8::MAX } else { hardening::ALL };
        if desc[8] > class::SAFETY_READ || desc[9] & !all != 0 || desc[10] & !known != 0 || desc[11] != 0 {
            return None;
        }
        Some(Note {
            kit_major: u16::from_le_bytes([desc[0], desc[1]]),
            kit_minor: u16::from_le_bytes([desc[2], desc[3]]),
            caps: le32(desc, 4),
            class: desc[8],
            placements: desc[9],
            hardening: desc[10],
            latency_budget_us: le32(desc, 12),
            irq_rate_hz: le32(desc, 16),
            ops_per_period: le32(desc, 20),
            name,
        })
    }

    /// The module's name.
    pub fn name(&self) -> &[u8] {
        let len = self.name.iter().position(|&b| b == 0).unwrap_or(NAME_MAX);
        &self.name[..len]
    }

    /// May this module be loaded with `placement` ([`place`])? Only a bit
    /// the note sets, and never a load for a class that must be linked in.
    pub fn allows(&self, placement: u8) -> bool {
        let linked_only = self.class == class::SAFETY_READ || self.class == class::BEFORE_DEVHOST;
        self.placements & placement == placement && !(linked_only && placement != place::STATIC)
    }
}
