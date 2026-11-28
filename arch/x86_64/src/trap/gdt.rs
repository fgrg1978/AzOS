// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Long mode ignores base and limit. `syscall`/`sysret` take the selector order from `IA32_STAR`.
//! No 32-bit user code: STAR[63:48] sits one slot below user data, so the `sysretl` target does not exist.

pub const KERNEL_CS: u16 = 0x08;
pub const KERNEL_DS: u16 = 0x10;
pub const USER_DS: u16 = 0x18 | 3;
pub const USER_CS: u16 = 0x20 | 3;
pub const TSS_SEL: u16 = 0x28;

pub const GDT_ENTRIES: usize = 7;

/// Kernel CS in bits 47:32. `sysret` base in 63:48 (SS = base + 8, CS = base + 16).
pub const STAR: u64 = ((KERNEL_CS as u64) << 32) | (((USER_DS - 8) as u64) << 48);

const _: () = assert!((USER_DS - 8) + 8 == USER_DS);
const _: () = assert!((USER_DS - 8) + 16 == USER_CS);
const _: () = assert!(KERNEL_CS + 8 == KERNEL_DS);

const ACC_PRESENT: u64 = 1 << 7;
const ACC_CODE_DATA: u64 = 1 << 4; // S: code/data, not system
const ACC_EXEC: u64 = 1 << 3;
const ACC_RW: u64 = 1 << 1; // readable code / writable data
/// Preset. Otherwise the CPU writes this bit into the GDT on the first load.
const ACC_ACCESSED: u64 = 1;
const FLAG_LONG: u64 = 1 << 1;
const FLAG_DB: u64 = 1 << 2;
const FLAG_GRAN: u64 = 1 << 3;

const TYPE_TSS_AVAILABLE: u64 = 0x9;
/// Set by `ltr` (type 0xB); `ltr` refuses a descriptor that has it.
pub const TSS_BUSY: u64 = 1 << 41;

/// Flat 0..4 GiB so a debugger reads a real limit. Same bits as Linux `GDT_ENTRY_INIT`.
pub const fn segment(exec: bool, dpl: u8) -> u64 {
    let mut access = ACC_PRESENT | ACC_CODE_DATA | ACC_RW | ACC_ACCESSED | (((dpl & 3) as u64) << 5);
    let flags = if exec {
        access |= ACC_EXEC;
        FLAG_GRAN | FLAG_LONG
    } else {
        FLAG_GRAN | FLAG_DB
    };
    let limit: u64 = 0xF_FFFF;
    (limit & 0xFFFF) | (access << 40) | (((limit >> 16) & 0xF) << 48) | (flags << 52)
}

pub const fn tss_descriptor(base: u64, limit: u32) -> [u64; 2] {
    let limit = limit as u64;
    let low = (limit & 0xFFFF)
        | ((base & 0xFF_FFFF) << 16)
        | ((ACC_PRESENT | TYPE_TSS_AVAILABLE) << 40)
        | (((limit >> 16) & 0xF) << 48)
        | (((base >> 24) & 0xFF) << 56);
    [low, base >> 32]
}

pub const fn table(tss_base: u64) -> [u64; GDT_ENTRIES] {
    let tss = tss_descriptor(tss_base, (core::mem::size_of::<Tss>() - 1) as u32);
    [0, segment(true, 0), segment(false, 0), segment(false, 3), segment(true, 3), tss[0], tss[1]]
}

pub const IST_SLOTS: usize = 7;

pub const IO_BITMAP_PORTS: usize = azos_arch_api::ioport::PORTS as usize;
pub const IO_BITMAP_BYTES: usize = IO_BITMAP_PORTS / 8;
/// Extra all-ones byte: the CPU reads two bitmap bytes per access (SDM Vol. 1 19.5.2). Padding inside the limit must not look open.
pub const IO_BITMAP_TSS_BYTES: usize =
    if IO_BITMAP_BYTES == 0 { 0 } else { (IO_BITMAP_BYTES + 1).next_multiple_of(4) };

pub const IO_BITMAP_OFFSET: u16 = 104;
/// Past the TSS limit, so every ring-3 port access #GPs until a thread opens ports.
pub const IO_BITMAP_OFF: u16 = core::mem::size_of::<Tss>() as u16;

/// `iomap_base` starts at [`IO_BITMAP_OFF`]. A clear bit opens that port.
#[repr(C, packed(4))]
#[derive(Clone, Copy, Debug)]
pub struct Tss {
    _reserved0: u32,
    pub rsp: [u64; 3],
    _reserved1: u64,
    pub ist: [u64; IST_SLOTS],
    _reserved2: u64,
    _reserved3: u16,
    pub iomap_base: u16,
    pub io_bitmap: [u8; IO_BITMAP_TSS_BYTES],
}

const _: () = assert!(core::mem::size_of::<Tss>() == 104 + IO_BITMAP_TSS_BYTES);
const _: () = assert!(core::mem::offset_of!(Tss, rsp) == 4);
const _: () = assert!(core::mem::offset_of!(Tss, ist) == 36);
const _: () = assert!(core::mem::offset_of!(Tss, iomap_base) == 102);
const _: () = assert!(core::mem::offset_of!(Tss, io_bitmap) == IO_BITMAP_OFFSET as usize);
const _: () = assert!(IO_BITMAP_PORTS % 8 == 0 && IO_BITMAP_PORTS <= 0x1_0000);

/// `trap_entry.S` stores the ring-0 stack here on every return to ring 3.
pub const TSS_RSP0: usize = core::mem::offset_of!(Tss, rsp);

impl Tss {
    pub const fn new() -> Self {
        Tss {
            _reserved0: 0,
            rsp: [0; 3],
            _reserved1: 0,
            ist: [0; IST_SLOTS],
            _reserved2: 0,
            _reserved3: 0,
            iomap_base: IO_BITMAP_OFF,
            io_bitmap: [0xFF; IO_BITMAP_TSS_BYTES],
        }
    }
}

impl Default for Tss {
    fn default() -> Self {
        Self::new()
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct DescriptorPointer {
    pub limit: u16,
    pub base: u64,
}

const _: () = assert!(core::mem::size_of::<DescriptorPointer>() == 10);
