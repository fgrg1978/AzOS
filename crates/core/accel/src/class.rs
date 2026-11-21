// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Device classes. The class says what the device is good at; the backend says
//! which silicon or software provides it.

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

/// Room kept for a quantum processing unit: not a [`Class`] until a device
/// and a backend exist, so that no value decodes to a class nothing serves.
/// Its jobs are circuits and shot counts with deadlines, in the op range
/// from [`QPU_OP_BASE`]; a decoder that must meet a real-time budget is
/// another job of the same ring, and the calibration the device reports is
/// device state the driver records, not a field of a job.
pub mod reserved {
    /// The class tag of a quantum processing unit.
    pub const QPU: u8 = 5;
    /// The first op number set aside for quantum jobs.
    pub const QPU_OP_BASE: u32 = 0x1000;
}

/// Backend ids, the first field of an admission record. Vendor backends take
/// ids from [`VENDOR_BASE`].
pub mod backend_id {
    /// The software backend: runs on the CPU, needs no hardware.
    pub const SOFT: u32 = 1;
    /// The first id of vendor backends.
    pub const VENDOR_BASE: u32 = 0x100;
}
