// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_decision::{record_receipt, Rule, Verdict};

use crate::kind::Class;

pub fn admit_kind(kind: u8, class: Class, device: u32, tid: u32) -> Result<(), u64> {
    dry_kind(kind, class, device).map_err(|(_, n)| record_receipt(Rule::EffectUnserved, Verdict::Refuse, tid, n))
}

pub const VERDICT_REFUSE: u8 = Verdict::Refuse as u8;

pub fn dry_kind(kind: u8, class: Class, device: u32) -> Result<(), (u8, [u64; 3])> {
    if crate::providers::serves(kind) {
        return Ok(());
    }
    Err((Rule::EffectUnserved as u8, [(kind as u64) << 8 | class as u64, device as u64, 0]))
}
