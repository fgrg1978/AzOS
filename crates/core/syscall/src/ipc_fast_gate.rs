// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which descriptor-form calls may be handed straight to a parked server (`fastpath::DescHop`).
//! A call goes that way only when a register-form accept could take it too: at most [`REG_WORDS`] words, no capability, no deadline of its own or inherited, no label bit of its own, and a lent priority.
//! Every other check of the call is the ordinary path's: the fast path runs the same body (`ipc_v2::call_v2_after`) and only the delivery differs.

use azos_abi::ipc_msg::MsgDesc;

/// Words of a register-form message (`azos_ipc::fastcall::WORDS`, asserted equal in `ipc_v2`).
pub const REG_WORDS: usize = 4;

/// Can the registers of a register-form accept hold the whole request? At most [`REG_WORDS`] words, one capability, no deadline (`eff`: the call's own or the ceiling it inherits), no label bit of its own (`label`: those this kernel serves) and no request number, which its answer could not carry.
#[inline(always)]
pub fn fits_regs(d: &MsgDesc, eff: u64, label: u32, request: u64) -> bool {
    usize::from(d.n_words) <= REG_WORDS && d.n_caps <= 1 && eff == 0 && label == 0 && request == 0
}

/// May the call be delivered to a parked server without the queue? `lend`: the call lends its priority (the descriptor form's canary `ipc-desc-no-lend-canary` does not, and the fast path always does). A capability moves before the call is published and must come back if the claim fails, so a call that carries one takes the ordinary path.
#[inline(always)]
pub fn fast_desc_eligible(d: &MsgDesc, eff: u64, label: u32, request: u64, lend: bool) -> bool {
    lend && d.n_caps == 0 && fits_regs(d, eff, label, request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use azos_abi::ipc_msg::{LABEL_KNOWN, MSG_VERSION};

    fn desc(n_words: u8, n_caps: u8) -> MsgDesc {
        MsgDesc { version: MSG_VERSION, n_words, n_caps, ..MsgDesc::default() }
    }

    /// Words 0..=8 by capabilities 0..=2: only up to four words and no capability go fast.
    #[test]
    fn eligible_by_words_and_caps() {
        for words in 0..=8u8 {
            for caps in 0..=2u8 {
                let want = words <= 4 && caps == 0;
                assert_eq!(
                    fast_desc_eligible(&desc(words, caps), 0, 0, 0, true),
                    want,
                    "words {words} caps {caps}",
                );
            }
        }
    }

    /// A deadline of the call, or one it inherits, needs the server's admission: ordinary path.
    #[test]
    fn a_deadline_is_never_eligible() {
        assert!(fast_desc_eligible(&desc(4, 0), 0, 0, 0, true));
        assert!(!fast_desc_eligible(&desc(4, 0), 1, 0, 0, true));
        assert!(!fast_desc_eligible(&desc(0, 0), u64::MAX, 0, 0, true));
    }

    /// A label of its own is what a register-form accept cannot carry; with the labels off the mask is 0 and nothing is withheld.
    #[test]
    fn own_label_is_not_eligible() {
        assert!(!fast_desc_eligible(&desc(2, 0), 0, 1, 0, true));
        assert!(fast_desc_eligible(&desc(2, 0), 0, 0, 0, true));
    }

    /// A register-form answer has no place for the number of the request.
    #[test]
    fn request_number_not_eligible() {
        assert!(!fast_desc_eligible(&desc(2, 0), 0, 0, 7, true));
    }

    /// Without a lent priority the call stays on the path that does what the canary says.
    #[test]
    fn no_lend_is_never_eligible() {
        assert!(!fast_desc_eligible(&desc(2, 0), 0, 0, 0, false));
    }

    /// What goes fast is a subset of what a register-form accept takes, over the whole grid.
    #[test]
    fn eligible_implies_fits_regs() {
        for words in 0..=8u8 {
            for caps in 0..=2u8 {
                for eff in [0u64, 7] {
                    for label in [0u32, 1, LABEL_KNOWN] {
                        for request in [0u64, 7] {
                            let d = desc(words, caps);
                            if fast_desc_eligible(&d, eff, label, request, true) {
                                assert!(fits_regs(&d, eff, label, request), "words {words} caps {caps} eff {eff} label {label}");
                            }
                        }
                    }
                }
            }
        }
    }
}
