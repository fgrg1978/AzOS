// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the boot does with the keystore root on a PCR binding.

use crate::root::Binding;
use crate::Error;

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

/// Does an index vouch for the stop state on the medium? `wanted`: Kconfig `STOP_STATE_TPM`. An image that declares no measured
/// chain has none: anybody could define it.
pub const fn stop_anchor_kept(wanted: bool, chain: bool) -> bool {
    wanted && chain
}

/// The floors never run on a vacuous binding, and (like the root) only where a measured chain covers the kernel.
pub fn floor_gate(binding: &Binding, chain: bool) -> Gate {
    root_gate(binding, true, chain)
}

/// How often a floor, or the count of the SSH key's changes, is read before it counts as lost.
pub const FLOOR_TRIES: u32 = 3;

/// `read`, [`FLOOR_TRIES`] times at most while it fails for a cause that may pass, with a `pause` between two. A device that is
/// gone by then leaves the error it had.
pub fn tried_again<R>(mut read: impl FnMut() -> Option<Result<R, Error>>, mut pause: impl FnMut()) -> Option<Result<R, Error>> {
    let mut last = read();
    for _ in 1..FLOOR_TRIES {
        if !matches!(&last, Some(Err(e)) if e.may_pass()) {
            break;
        }
        pause();
        let again = read();
        if again.is_none() {
            break;
        }
        last = again;
    }
    last
}

/// Why the security log's NV seal is not used this boot; the kernel maps each to a `seclog::Reason` of the same name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Why {
    /// The gate refused: no loader measurement in the bound PCRs, or no declared measured chain.
    Unmeasured,
    /// The indexes are ours, bound to PCR values this boot does not have.
    BindingChanged,
    /// Someone else defined the index, or its auth is refused.
    IndexUnusable,
    ReadFailed,
}

/// `rebound` says the failing index carries our shape under another PCR policy.
pub fn seclog_why(e: &Error, rebound: bool) -> Why {
    match e {
        Error::BadApproval => Why::Unmeasured,
        _ if rebound => Why::BindingChanged,
        Error::NvMismatch => Why::IndexUnusable,
        Error::Tpm(rc) if crate::tpm::rc_is_auth_refused(*rc) => Why::IndexUnusable,
        _ => Why::ReadFailed,
    }
}
