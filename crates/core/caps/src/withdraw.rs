// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An end that takes back what the Domain lent. An ordinary end is a close of all it held: what was derived from it stays, under what
//! the Domain had it from. The end of a Domain under an order ([`domain::order_withdrawal`]) is a revoke of all it held.

use azos_sched::domain::{self, Withdrawal};

use super::{below, confirm};
use crate::cap::{sweep_epoch, CapTable};

/// How far an order to take back what was lent got.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Withdrawn {
    /// A Domain it reached lives, or what one lent is still ending.
    Pending,
    /// All ended, mappings, files, sockets and calls under way included.
    All,
    /// The same, but for what one of the Domains had handed on in a way that nothing takes back.
    LoansLeft,
}

/// When the live Domain `top` ends, and with `subtree` those beneath it, everything derived from what they hold ends too, and so for
/// the Domains they start meanwhile.
pub fn withdraw_at_end(top: u32, subtree: bool) {
    domain::order_withdrawal(top, subtree, &mut below::orders_meet);
}

/// The table of `key` ends. Its last member is still counted.
pub(super) fn wipe(key: u32, table: &CapTable, withdraw: bool) {
    below::table_ends(key, withdraw, || domain::order_on(key), |link| table.past_table(link), table.with_something_below());
    if table.wipe(withdraw) {
        domain::left_loans(key);
    }
}

/// How far the order given on `top` got. `None` when none was given in time, or another Domain has its place: nothing can be said then.
/// Waits as a revoke does. Task context, no lock held.
pub fn withdrawn(top: u32) -> Option<Withdrawn> {
    let (how, order) = domain::withdrawal(top)?;
    if how == Withdrawal::Open || !confirm(sweep_epoch(), below::order_name(order)) {
        return Some(Withdrawn::Pending);
    }
    Some(if how == Withdrawal::LoansLeft { Withdrawn::LoansLeft } else { Withdrawn::All })
}
