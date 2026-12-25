// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `[irq_thread.CLASS]` rows: which kernel lines get a thread of their own, and on what CPU, priority and share.

use super::{MaybeStr, Topology};
use crate::deadline::{Booking, RT_BAND_THRESHOLD};
use crate::{AdmissionError, RowKind};

/// What a kernel line's device is. A driver states it when it registers the line, so a row names the device and never the line's number.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum IrqLineClass {
    /// A serial line or a console.
    Console = 0,
    /// Storage.
    Disk = 1,
    /// A network card.
    Net = 2,
    /// Keyboard, pointer, touch.
    Input = 3,
    /// Audio.
    Sound = 4,
    /// Display devices.
    Display = 5,
}

impl IrqLineClass {
    /// Every class, in the order of its number.
    pub const ALL: [IrqLineClass; 6] =
        [IrqLineClass::Console, IrqLineClass::Disk, IrqLineClass::Net, IrqLineClass::Input, IrqLineClass::Sound, IrqLineClass::Display];

    /// The word of `[irq_thread.CLASS]`.
    pub const fn as_str(self) -> &'static str {
        match self {
            IrqLineClass::Console => "console",
            IrqLineClass::Disk => "disk",
            IrqLineClass::Net => "net",
            IrqLineClass::Input => "input",
            IrqLineClass::Sound => "sound",
            IrqLineClass::Display => "display",
        }
    }

    /// The class `word` names in `[irq_thread.CLASS]`.
    pub fn parse(word: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str().as_bytes() == word)
    }
}

/// `[irq_thread.CLASS]` rows: the threads the kernel may have (Kconfig `IRQ_THREADS_MAX`) but the shared one.
pub const MAX_IRQ_THREADS: usize = azos_limits::IRQ_THREADS_MAX - 1;

/// The shortest and the longest period of an interrupt thread, in microseconds: the range of Kconfig `IRQ_THREAD_PERIOD_US`.
pub const IRQ_THREAD_PERIOD_RANGE_US: (u32, u32) = (200, 100_000);

/// One `[irq_thread.CLASS]` row: the kernel thread that serves the lines of the devices of one class, on its own hard reservation. The
/// lines of a class with no row share the thread Kconfig describes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IrqThreadSpec {
    /// Whose lines the thread serves.
    pub class: IrqLineClass,
    /// The CPU the thread is pinned to and its lines are routed to.
    pub cpu: u8,
    /// The level its reservation runs at, in the real-time band.
    pub priority: u8,
    /// CPU time of the thread in each period.
    pub runtime_us: u32,
    /// Period of the reservation.
    pub period_us: u32,
}

impl IrqThreadSpec {
    pub(super) const EMPTY: Self = Self { class: IrqLineClass::Console, cpu: 0, priority: 0, runtime_us: 0, period_us: 0 };

    pub(crate) fn new(class: MaybeStr<'_>) -> Option<Self> {
        Some(Self { class: IrqLineClass::parse(class.as_bytes())?, ..Self::EMPTY })
    }

    /// The share boot admission books before it places a row.
    pub fn booking(&self) -> Booking {
        Booking {
            cpu: self.cpu,
            runtime_us: self.runtime_us,
            period_us: self.period_us,
            level: u32::from(self.priority),
            band: self.priority < RT_BAND_THRESHOLD,
        }
    }
}

impl<'a> Topology<'a> {
    /// The declared `[irq_thread.CLASS]` rows, in file order: row `n` is the kernel's interrupt thread `n + 1`.
    pub fn irq_threads(&self) -> &[IrqThreadSpec] {
        self.irq_threads.as_slice()
    }

    /// The interrupt thread that serves the lines of `class`: its row's, or 0, the shared one.
    pub fn irq_thread_of(&self, class: IrqLineClass) -> usize {
        if cfg!(feature = "irq-thread-shared-canary") {
            return 0;
        }
        self.irq_threads().iter().position(|r| r.class == class).map_or(0, |n| n + 1)
    }

    /// Append an `[irq_thread.CLASS]` row. `Err(DuplicateRow(IrqThread))` for a class with a row, or more rows than `IRQ_THREADS_MAX`
    /// leaves; `Err(BadRow(IrqThread))` for a priority outside the real-time band (0 is the emergency level), a period outside
    /// [`IRQ_THREAD_PERIOD_RANGE_US`], or no runtime or more than the period.
    pub fn push_irq_thread(&mut self, spec: IrqThreadSpec) -> Result<(), AdmissionError> {
        let (shortest, longest) = IRQ_THREAD_PERIOD_RANGE_US;
        if spec.priority == 0
            || spec.priority >= RT_BAND_THRESHOLD
            || spec.period_us < shortest
            || spec.period_us > longest
            || spec.runtime_us == 0
            || spec.runtime_us > spec.period_us
        {
            return Err(AdmissionError::BadRow(RowKind::IrqThread));
        }
        if self.irq_threads().iter().any(|r| r.class == spec.class) || !self.irq_threads.push(spec) {
            return Err(AdmissionError::DuplicateRow(RowKind::IrqThread));
        }
        Ok(())
    }
}
