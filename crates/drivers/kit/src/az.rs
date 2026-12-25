// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A native module may leave only [`SYMBOLS`] undefined.
//! A new symbol bumps the minor. Changing one needs a new major.

/// Kit ABI major. A module built for a different major is refused.
pub const ABI_MAJOR: u16 = 0;
/// A later minor is refused. An earlier one is still served.
pub const ABI_MINOR: u16 = 2;

/// The host matches these bits to its topology row before any module code runs.
pub mod grant {
    pub const I2C: u32 = 1 << 0;
    /// Reserved: a register window in the host, no kit symbol yet.
    pub const MMIO: u32 = 1 << 1;
    /// Reserved: an interrupt notification, no kit symbol yet.
    pub const IRQ: u32 = 1 << 2;
    /// Reserved: a DMA buffer for the device, no kit symbol yet.
    pub const DMA: u32 = 1 << 3;
    pub const SERVED: u32 = I2C;
}

/// Name, the minor that introduced it, and the grant it needs. `0` means none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub name: &'static str,
    pub since: u16,
    pub needs: u32,
}

const fn sym(name: &'static str, since: u16, needs: u32) -> Symbol {
    Symbol { name, since, needs }
}

/// `azk_i2c_write(dev: u32, data: *const u8, len: usize) -> bool`, `azk_i2c_read(dev: u32, reg: u8, buf: *mut u8, len: usize) -> bool`,
/// `azk_now_us() -> u64`, `azk_log(msg: *const u8, len: usize)`, `azk_abort(code: u32) -> !`, `azk_i2c_row(dev: u32, out: *mut u32) -> bool` (three words, `azos_devif::i2c::Row`), plus C `memcpy`, `memmove`, `memset`, `memcmp`. `dev` is the [`Grant`] handle.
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
    sym("azk_i2c_row", 2, grant::I2C),
];

pub fn lookup(name: &[u8]) -> Option<&'static Symbol> {
    SYMBOLS.iter().find(|s| s.name.as_bytes() == name && s.since <= ABI_MINOR)
}

/// `extern "C" fn(grants: *const Grant, n: usize) -> i32`. Called once, after the text is executable. `0` succeeds; anything else ends the host.
pub const ENTRY: &str = "azmod_entry";

/// Kind and handle the host passes back into kit calls.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grant {
    pub kind: u32,
    pub handle: u32,
}

/// ELF note section, with the owner and type that follow. Read at admission, never mapped.
pub const NOTE_SECTION: &str = ".note.azos.module";
pub const NOTE_OWNER: &[u8] = b"AzOS\0";
pub const NOTE_TYPE: u32 = 0x415a_0001;
pub mod class {
    /// Not real-time, and not needed early. Any placement the note allows.
    pub const NORMAL: u8 = 0;
    /// Real-time path. The latency budget picks ring 0 or ring 3.
    pub const RT: u8 = 1;
    /// Needed before the ring-3 host runs. Kernel link only.
    pub const BEFORE_DEVHOST: u8 = 2;
    /// `azos_safety_list` reads it. Kernel link only, never loaded.
    pub const SAFETY_READ: u8 = 3;
}

pub mod place {
    /// Kconfig `y` links the driver into the kernel. There is no module file.
    pub const STATIC: u8 = 1 << 0;
    /// Kconfig `d` loads the module into the kernel, ring 0.
    pub const KERNEL: u8 = 1 << 1;
    /// Kconfig `m` loads the module into a ring-3 host.
    pub const RING3: u8 = 1 << 2;
}

/// Defences recorded in the note. A ring-0 host requires the kernel's set.
pub mod hardening {
    /// A landing pad on every indirect-branch target: aarch64 `bti c`, x86_64 `endbr64`.
    pub const LANDING_PADS: u8 = 1 << 0;
    /// aarch64 `pac-ret`.
    pub const RETURN_SIGNED: u8 = 1 << 1;
    /// x86_64: every indirect branch goes through this object's retpoline.
    pub const INDIRECT_THUNK: u8 = 1 << 2;
    pub const ALL: u8 = LANDING_PADS | RETURN_SIGNED | INDIRECT_THUNK;
}

/// Longest module name in the ELF note, in bytes.
pub const NAME_MAX: usize = 16;
/// Little-endian. Major and minor (`u16`), caps (`u32`), then class, placements, hardening, and a zero pad byte.
/// Then latency in µs, IRQ rate in Hz, and ops per budget period (`u32` each), then a zero-padded name.
pub const NOTE_DESC_LEN: usize = 24 + NAME_MAX;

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
    /// An unknown class, placement, or hardening value is rejected, and so is a nonzero pad.
    /// Accepted only when `desc` is NOTE_DESC_LEN bytes, and the name is nonempty printable ASCII with zero padding.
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

    pub fn name(&self) -> &[u8] {
        let len = self.name.iter().position(|&b| b == 0).unwrap_or(NAME_MAX);
        &self.name[..len]
    }

    /// Only a placement the note declared. A class that must be linked in cannot be loaded.
    pub fn allows(&self, placement: u8) -> bool {
        let linked_only = self.class == class::SAFETY_READ || self.class == class::BEFORE_DEVHOST;
        self.placements & placement == placement && !(linked_only && placement != place::STATIC)
    }
}
