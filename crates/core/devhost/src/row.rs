// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A host writes this row next to its server ([`hosted!`]), so the dispatcher is compiled with the server it calls.

use azos_abi::ipc_msg::MsgDesc;

use crate::caller::Caller;

pub struct Hosted {
    pub key: u16,
    pub takes_caps: bool,
    pub ring: fn(badge: u32) -> bool,
    pub dispatch: fn(&Caller, &MsgDesc, &mut MsgDesc),
    /// Is op `op` declared `#[idempotent]` in the interface's IDL?
    pub idempotent: fn(op: u16) -> bool,
}

/// No op of the interface may run in a pass.
pub fn not_on_the_ring(_: u32) -> bool {
    false
}

/// [`Hosted`] for `$idl` at `$key`, served by `$server`. A `ring = f` row may run in a pass when `f` admits the badge.
#[macro_export]
macro_rules! hosted {
    (ring = $ring:expr; $key:expr, $idl:ty, $server:expr) => {
        $crate::row::Hosted { ring: $ring, ..$crate::hosted!($key, $idl, $server) }
    };
    ($key:expr, $idl:ty, $server:expr) => {
        $crate::row::Hosted {
            key: $key,
            takes_caps: <$idl>::TAKES_CAPS,
            ring: $crate::row::not_on_the_ring,
            idempotent: |op| <$idl>::OPS.iter().any(|o| o.op == op && o.idempotent()),
            dispatch: {
                // A named item, not a closure: compiled beside the server it calls.
                fn dispatch(
                    who: &$crate::caller::Caller,
                    req: &azos_abi::ipc_msg::MsgDesc,
                    rep: &mut azos_abi::ipc_msg::MsgDesc,
                ) {
                    let _ = <$idl>::dispatch(&mut $server(*who), req, rep);
                }
                dispatch
            },
        }
    };
}
