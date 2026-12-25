// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `[clock]` row as the kernel's view (`MemObj inspect.clock`) states it, all of it read through one mapping: a task maps a region once.

use crate::link;
use crate::masters::{self, Identity, Masters};
use azos_inspect_lib::{Inspector, Value};
use core::sync::atomic::AtomicU64;

pub struct Row {
    pub domain: u8,
    pub masters: Masters,
}

impl Row {
    /// `None` when the row declares no domain, or the view cannot be read.
    pub fn of(view: &[AtomicU64]) -> Option<Row> {
        let mut tree = Inspector::from_words(view, None).ok()?;
        let domain = link::domain_of(tree.read_u64("clock/ptp_domain").ok()?)?;
        Some(Row { domain, masters: read_masters(&mut tree) })
    }
}

/// `clock/masters` and `clock/trusted`. A list that is declared and cannot be read follows no grandmaster and trusts none.
fn read_masters(tree: &mut Inspector<'_>) -> Masters {
    let Some((listed, n)) = read_identities(tree, "clock/masters") else { return Masters::NONE };
    let (trusted, t) = read_identities(tree, "clock/trusted").unwrap_or(([[0; 8]; masters::MAX], 0));
    Masters::new(&listed[..n], &trusted[..t])
}

/// A list of grandmaster identities: empty when the row lists none, `None` when the node is there and holds no readable identity.
fn read_identities(tree: &mut Inspector<'_>, path: &str) -> Option<([Identity; masters::MAX], usize)> {
    let mut out = [[0u8; 8]; masters::MAX];
    match tree.read(path) {
        Ok(None) => Some((out, 0)),
        Ok(Some((_, Value::Str(s)))) => match masters::parse_list(s.as_bytes(), &mut out) {
            0 => None,
            n => Some((out, n)),
        },
        _ => None,
    }
}
