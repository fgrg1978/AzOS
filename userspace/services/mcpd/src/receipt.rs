// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The receipt search over the host's decisions endpoint, one call at a time.

use crate::bridge::{Host, Minted, Receipts};
use azos_decisions::{DecisionsClient, ProvenanceRecord};
use azos_idl::{IdlError, MsgDesc, Transport};
use core::cell::RefCell;

struct Dec<'a, H: Host>(RefCell<&'a mut H>);

impl<H: Host> Transport for Dec<'_, H> {
    fn call(&self, msg: &mut MsgDesc) -> azos_idl::Result {
        self.0.borrow_mut().decisions(msg).map_err(|rc| IdlError::Transport(rc as isize))
    }
}

/// Take the decision total before the call.
pub fn mark<H: Host>(host: &mut H) -> Option<u64> {
    azos_rpc::endpoint::total(&DecisionsClient::new(Dec(RefCell::new(host))))
}

/// Newest after `mark` of the bridge's own decisions and the derive record of `minted`.
pub fn find<H: Host>(host: &mut H, r: &mut Receipts, mark: Option<u64>, minted: Option<Minted>) -> Option<ProvenanceRecord> {
    r.find(&DecisionsClient::new(Dec(RefCell::new(host))), mark, minted)
}
