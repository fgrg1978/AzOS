// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The row a hosted interface takes in the kernel's endpoint table.
//!
//! A host writes its row next to its server ([`hosted!`]), so the IDL's
//! dispatcher is compiled with the server it calls; the dispatcher's table
//! (`azos_syscall::khost`) lists the rows and calls a row's `dispatch` through
//! its one function pointer.

use azos_abi::ipc_msg::MsgDesc;

use crate::caller::Caller;

/// One hosted interface: its host key, whether its requests may carry
/// capability entries (derived from the IDL: some op takes a `Cap` or a
/// `Lent`), whether an io_ring pass may serve a call through a capability of
/// a given badge, and the server dispatching a request for one caller.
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

/// The [`Hosted`] row of interface `$idl` with host key `$key`, served by
/// `$server(caller)`. A `ring = f;` row may be served from an io_ring pass
/// for a badge `f` admits.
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
                // A named item, not a closure: it is compiled in the crate that
                // writes the row, beside the server it calls.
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
