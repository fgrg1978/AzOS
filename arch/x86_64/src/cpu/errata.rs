// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Parts whose documented behaviour a microcode revision restores.

use crate::cpu::features::{CpuIdent, Vendor};

/// Family 6 model and the first revision that has the fix. Below it `INVLPG` may leave a global entry in the TLB while CR4.PCIDE is set.
/// The list is `invlpg_miss_ids` in Linux `arch/x86/mm/init.c`: Alder Lake, Alder Lake-L, Gracemont, Raptor Lake, Raptor Lake-P, Raptor Lake-S.
const INVLPG_KEEPS_GLOBAL: [(u16, u32); 6] =
    [(0x97, 0x2E), (0x9A, 0x42C), (0xBE, 0x11), (0xB7, 0x118), (0xBA, 0x4117), (0xBF, 0x2E)];

/// Why PCID stays off: the revision this CPU runs and the one it needs. `revision` is asked only for a listed model.
pub fn pcid_refused(id: &CpuIdent, revision: impl FnOnce() -> u32) -> Option<(u32, u32)> {
    if id.vendor != Vendor::Intel || id.family != 6 {
        return None;
    }
    let &(_, fixed) = INVLPG_KEEPS_GLOBAL.iter().find(|&&(model, _)| model == id.model)?;
    let runs = revision();
    (runs < fixed).then_some((runs, fixed))
}
