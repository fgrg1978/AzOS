// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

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

pub mod reserved {
    pub const QPU: u8 = 5;
    pub const QPU_OP_BASE: u32 = 0x1000;
}

pub mod backend_id {
    pub const SOFT: u32 = 1;
    pub const VENDOR_BASE: u32 = 0x100;
}
