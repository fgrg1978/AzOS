// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Device classes: what a device is good at, whichever backend provides it.

/// What kind of accelerator a device is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Class {
    Gpu = 1,
    Npu = 2,
    Tpu = 3,
    Dsp = 4,
}

impl Class {
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Gpu),
            2 => Some(Self::Npu),
            3 => Some(Self::Tpu),
            4 => Some(Self::Dsp),
            5 if cfg!(feature = "qpu-live-canary") => Some(Self::Dsp),
            _ => None,
        }
    }
}

/// Room for a quantum processing unit: not a [`Class`] while nothing serves
/// it. Its jobs are circuits and shot counts with deadlines, in the op range
/// from [`QPU_OP_BASE`]; calibration is device state the driver records.
pub mod reserved {
    /// The class tag of a quantum processing unit.
    pub const QPU: u8 = 5;
    /// The first op number set aside for quantum jobs.
    pub const QPU_OP_BASE: u32 = 0x1000;
}

/// Backend ids, the first field of an admission record.
pub mod backend_id {
    pub const SOFT: u32 = 1;
    pub const VENDOR_BASE: u32 = 0x100;
}
