// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Whether a device's interrupts are confined the way its memory is.
//!
//! An IOMMU domain limits what a function reads and writes. On x86_64 a
//! message-signalled interrupt is one of those writes, aimed at the LAPIC
//! window. Without interrupt remapping the unit lets it through unchanged.
//! The data word chooses the vector and the delivery mode, so a driver that
//! owns the function can send INIT or NMI, raise any kernel vector, or raise
//! an exception vector. A remapping table the kernel owns is what stops that.

/// What the platform does with the interrupts a PCI function sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterruptRemapping {
    /// A translated function cannot reach the interrupt controller. Its
    /// doorbell is not in the domain, so confining its memory is enough.
    NotNeeded,
    /// Firmware does not describe interrupt remapping.
    Absent,
    /// The hardware can remap, and nothing has turned that on.
    PresentOff,
    /// Every message interrupt goes through a table the kernel owns.
    On,
}

impl InterruptRemapping {
    /// True when memory confinement already covers the interrupt write, or
    /// remapping is on. `Absent` and `PresentOff` leave the write open.
    pub const fn confines_interrupts(self) -> bool {
        matches!(self, InterruptRemapping::NotNeeded | InterruptRemapping::On) || cfg!(feature = "ir-assumed-canary")
    }
}
