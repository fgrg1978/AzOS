// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use alloc::string::String;
use azos_idl::OpInfo;

/// `level` is the request header word.
#[derive(Clone, Copy, Debug)]
pub struct Iface {
    pub id: u32,
    pub level: u16,
    pub ops: &'static [OpInfo],
}

impl Iface {
    pub fn op(&self, name: &str) -> Option<&'static OpInfo> {
        self.ops.iter().find(|o| o.name == name)
    }
}

#[derive(Clone, Debug)]
pub struct Export {
    pub iface: &'static Iface,
    /// Pool index the host turns into a handle.
    pub endpoint: u32,
    pub key: String,
}

/// `None` when `key` is not a key expression (an empty chunk, a wildcard misplaced).
pub fn export(iface: &'static Iface, endpoint: u32, key: &str) -> Option<Export> {
    azos_zenoh::keyexpr::is_valid(key).then(|| Export { iface, endpoint, key: String::from(key) })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoRoute {
    /// The key has a wildcard, or is not a key expression.
    NotConcrete,
    /// No export's key includes it, or none of those has an op of that name.
    NoOp,
}

pub fn route<'a>(exports: &'a [Export], key: &str) -> Result<(&'a Export, &'static OpInfo), NoRoute> {
    if !azos_zenoh::keyexpr::is_valid(key) || key.bytes().any(|c| c == b'*' || c == b'$') {
        return Err(NoRoute::NotConcrete);
    }
    let op = key.rsplit('/').next().unwrap_or(key);
    exports
        .iter()
        .filter(|e| azos_zenoh::keyexpr::includes(&e.key, key))
        .find_map(|e| e.iface.op(op).map(|o| (e, o)))
        .ok_or(NoRoute::NoOp)
}

/// `held` is (pool index, rights bits). `lend` is the call right and the lend right.
/// `Ok` when exactly one holds them all. None means no receipts. More than one, and the gateway cannot tell the decisions from an effect.
pub fn sole_lendable(held: impl Iterator<Item = (u32, u16)>, lend: u16) -> Result<u32, usize> {
    let (mut found, mut n) = (0, 0);
    for (i, rights) in held {
        if rights & lend == lend {
            (found, n) = (i, n + 1);
        }
    }
    if n == 1 { Ok(found) } else { Err(n) }
}
