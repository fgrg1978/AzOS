// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the boot does with the keystore root on a PCR binding.

use crate::root::Binding;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Gate {
    Admit,
    /// No external measurement: recorded, and the root is still read.
    Advisory,
    /// Strict, and no bound PCR the loader or firmware extended.
    Unmeasured,
    /// Strict, and no measured boot chain declared (Kconfig `KEYSTORE_TPM_CHAIN`).
    Unchained,
}

/// `strict` is Kconfig `KEYSTORE_TPM_NV_VACUOUS_REFUSE`; `chain` says a measured boot chain covers the kernel.
pub fn root_gate(binding: &Binding, strict: bool, chain: bool) -> Gate {
    if strict && !chain {
        Gate::Unchained
    } else if binding.admits(strict) {
        Gate::Admit
    } else if strict {
        Gate::Unmeasured
    } else {
        Gate::Advisory
    }
}
