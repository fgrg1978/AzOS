// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `ipc_deadline::check` runs before a v2 call is queued. The sender's principal is added after it.

use super::harness::serial;
use crate::ipc_deadline::check;
use azos_abi::error::Status;
use azos_abi::ipc_msg::{MsgDesc, LABEL_AGENT, LABEL_KNOWN, LABEL_REMOTE, LABEL_SERVICE, LABEL_SYSTEM, LABEL_USER, MSG_VERSION};

const NOW: u64 = 2_000_000;

fn labelled(label: u32) -> MsgDesc {
    MsgDesc { version: MSG_VERSION, label, ..MsgDesc::default() }
}

// Canary: test `d.label != 0` in `ipc_deadline::check` and every combination but the empty one goes red.
#[test]
fn a_label_of_known_kinds_is_not_refused() {
    let _g = serial();
    for label in 0..=LABEL_KNOWN {
        assert_eq!(check(&labelled(label), NOW, 0xB4_1001), Ok(()), "label {label:#b}");
    }
    assert_eq!(LABEL_KNOWN, LABEL_SYSTEM | LABEL_SERVICE | LABEL_USER | LABEL_AGENT | LABEL_REMOTE);
}

// Canary: accept any label in `check` and all 28 go red.
#[test]
fn a_reserved_label_bit_is_refused_as_malformed() {
    let _g = serial();
    let before = azos_decision::total();
    for bit in 5..32 {
        assert_eq!(
            check(&labelled(LABEL_AGENT | 1 << bit), NOW, 0xB4_1002),
            Err(Status::Invalid.to_syscall_ret()),
            "bit {bit}"
        );
    }
    assert_eq!(azos_decision::total(), before, "a malformed label is not a decision");
}

#[test]
fn the_label_keeps_its_offset_in_the_descriptor() {
    assert_eq!(core::mem::size_of::<MsgDesc>(), 248);
    assert_eq!(core::mem::offset_of!(MsgDesc, label), 228);
    let mut d = MsgDesc::default();
    d.label = LABEL_AGENT;
    // SAFETY: `MsgDesc` is `repr(C)` plain data; bytes 228..232 are the label.
    let bytes: [u8; 248] = unsafe { core::mem::transmute(d) };
    assert_eq!(u32::from_ne_bytes([bytes[228], bytes[229], bytes[230], bytes[231]]), LABEL_AGENT);
}

// Canary: return `None` for every parent and a user's session starts system tasks.
#[test]
fn a_child_takes_the_most_restrictive_principal_of_its_spawner() {
    use azos_abi::ipc_msg::{inherited_principal, principal_bit};
    // The kinds are numbered like the label bits: System 0, Service 1, User 2, Agent 3.
    for (bits, want) in [
        (0, None),
        (LABEL_SYSTEM, None),
        (LABEL_SERVICE, Some(1)),
        (LABEL_USER, Some(2)),
        (LABEL_AGENT, Some(3)),
        (LABEL_SYSTEM | LABEL_USER, Some(2)),
        (LABEL_SERVICE | LABEL_USER, Some(2)),
        (LABEL_USER | LABEL_AGENT, Some(3)),
        (LABEL_KNOWN, Some(3)),
    ] {
        assert_eq!(inherited_principal(bits), want, "{bits:#b}");
    }
    for kind in 1..4u8 {
        assert_eq!(inherited_principal(principal_bit(kind)), Some(kind));
    }
}
