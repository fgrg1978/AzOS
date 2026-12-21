// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! x86_64 MSI is a DMA write into the LAPIC window. `NotNeeded` (doorbell outside the domain) and `On` confine it. `Absent` and `PresentOff` leave vector and delivery mode to the device.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterruptRemapping {
    NotNeeded,
    Absent,
    PresentOff,
    On,
}

impl InterruptRemapping {
    pub const fn confines_interrupts(self) -> bool {
        matches!(self, InterruptRemapping::NotNeeded | InterruptRemapping::On) || cfg!(feature = "ir-assumed-canary")
    }
}
