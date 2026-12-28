// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One [`Board`], read once at boot and published before any driver binds.
//! What the firmware does not describe is a Kconfig symbol, never a constant here.

#![no_std]

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU8, Ordering};

pub mod dtb;

pub use dtb::Dtb;

/// Bytes of the board's name kept.
pub const NAME_LEN: usize = 64;

/// The harts whose PLIC context a [`Board`] carries.
pub const PLIC_HARTS: usize = azos_dtb::PLIC_HARTS;

/// One range of RAM.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemRange {
    pub base: u64,
    pub size: u64,
}

/// The register model of the console UART, from its node's `compatible`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleKind {
    /// A 16550 (`ns16550a`, `ns16550`, the K1's `intel,xscale-uart`).
    Ns16550,
    /// The Synopsys DesignWare APB UART (`snps,dw-apb-uart`): a 16550 whose LCR write is dropped while busy.
    DwApb,
    /// ARM PrimeCell PL011 (`arm,pl011`).
    Pl011,
    /// The BCM2835 mini UART (`brcm,bcm2835-aux-uart`).
    Bcm2835Aux,
}

/// The UART the firmware's `/chosen/stdout-path` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Console {
    /// The register window, a CPU physical address.
    pub base: u64,
    /// The interrupt line (its first specifier's number), 0 when none.
    pub irq: u32,
    /// `reg-shift`: register `n` is at `base + (n << reg_shift)`.
    pub reg_shift: u8,
    /// `reg-io-width` in bytes: 1 or 4.
    pub io_width: u8,
    pub kind: ConsoleKind,
}

/// Where a part the boot needs is: its console, its interrupt controller, its transports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice<T> {
    /// The one the firmware names.
    Found(T),
    /// Where the machine the build is configured for has it: nothing describes this one.
    Configured,
    /// Nowhere: no register is touched.
    Absent,
}

/// `found` is the part the firmware names and the kernel drives, `described` whether there is a description at all,
/// `configured` whether the build is for a machine whose layout is known without one.
pub fn choose<T>(found: Option<T>, described: bool, configured: bool) -> Choice<T> {
    match found {
        Some(c) => Choice::Found(c),
        None if configured && !described => Choice::Configured,
        None => Choice::Absent,
    }
}

/// Is the firmware's own console asked for (Kconfig `RV_DBCN`)? `no_uart`: no UART is driven.
pub const fn asks_firmware_console(always: bool, never: bool, no_uart: bool) -> bool {
    always || no_uart && !never
}

/// The RISC-V PLIC: where it is, how many sources it has, and each hart's supervisor context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plic {
    pub base: u64,
    /// `riscv,ndev`; 0 when the node does not say.
    pub ndev: u32,
    /// `(hart id, S-mode context)`, in context order.
    pub s_context: [(u32, u16); PLIC_HARTS],
    pub harts: u8,
}

impl Plic {
    /// The S-mode context of `hart`; `None` when the PLIC serves it none.
    pub fn context_of(&self, hart: u32) -> Option<u16> {
        self.s_context[..self.harts as usize].iter().find(|&&(h, _)| h == hart).map(|&(_, c)| c)
    }
}

/// What the firmware says about the machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Board {
    /// The root's `model`, else its first `compatible` string.
    pub name: [u8; NAME_LEN],
    pub name_len: u8,
    /// `/cpus/timebase-frequency`; 0 when the firmware does not give it.
    pub timebase_hz: u64,
    /// The first `/memory` range; zero when there is none.
    pub memory: MemRange,
    pub console: Option<Console>,
    pub plic: Option<Plic>,
}

impl Board {
    /// No firmware description: what [`board`] reads before [`publish`].
    pub const NONE: Board = Board {
        name: [0; NAME_LEN],
        name_len: 0,
        timebase_hz: 0,
        memory: MemRange { base: 0, size: 0 },
        console: None,
        plic: None,
    };

    pub fn name(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len as usize]).unwrap_or("?")
    }
}

/// Why a source gave no board.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoardError {
    /// No firmware table was handed over.
    Absent,
    /// The table is there but does not parse.
    Malformed,
}

/// A firmware format a [`Board`] is read from.
pub trait BoardSource {
    fn probe(&self) -> Result<Board, BoardError>;
}

const EMPTY: u8 = 0;
const WRITING: u8 = 1;
const PUBLISHED: u8 = 2;

struct Cell(UnsafeCell<MaybeUninit<Board>>);
// SAFETY: written once, by the one caller that moves STATE from EMPTY to
// WRITING, and read only after STATE is PUBLISHED (Release/Acquire).
unsafe impl Sync for Cell {}

/// Zeroed (no initialised image in the kernel's data) until [`publish`].
static BOARD: Cell = Cell(UnsafeCell::new(MaybeUninit::zeroed()));
static STATE: AtomicU8 = AtomicU8::new(EMPTY);

/// Publish once, on the boot CPU, before any driver binds; a second call is refused and the first board stays.
pub fn publish(b: Board) -> Result<&'static Board, Board> {
    if STATE.compare_exchange(EMPTY, WRITING, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return Err(b);
    }
    // SAFETY: this caller alone moved STATE out of EMPTY; no reader looks
    // before PUBLISHED.
    unsafe { (*BOARD.0.get()).write(b) };
    STATE.store(PUBLISHED, Ordering::Release);
    Ok(board())
}

/// The published board, [`Board::NONE`] before [`publish`].
#[inline]
pub fn board() -> &'static Board {
    if STATE.load(Ordering::Acquire) != PUBLISHED {
        return &Board::NONE;
    }
    // SAFETY: PUBLISHED: written once, initialised, and never again.
    unsafe { (*BOARD.0.get()).assume_init_ref() }
}
