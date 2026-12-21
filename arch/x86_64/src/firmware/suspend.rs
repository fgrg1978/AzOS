// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::acpi::{Fadt, FADT_HW_REDUCED};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemSuspendMissing {
    NoFadt,
    NoPm1Control,
    HardwareReduced,
    NoAml,
}

pub fn s3_available(fadt: Option<&Fadt>) -> Result<(), SystemSuspendMissing> {
    let Some(f) = fadt else { return Err(SystemSuspendMissing::NoFadt) };
    if f.flags & FADT_HW_REDUCED != 0 {
        return Err(SystemSuspendMissing::HardwareReduced);
    }
    if f.pm1a_cnt == 0 {
        return Err(SystemSuspendMissing::NoPm1Control);
    }
    // `\_S3` lives in the DSDT, which is AML, so there is nothing to read here.
    Err(SystemSuspendMissing::NoAml)
}
