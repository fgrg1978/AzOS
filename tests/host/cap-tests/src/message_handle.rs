// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The handle that acknowledges a PCI function's message is a child of the function's.

use super::*;
use crate::cap::objref::IRQ_MESSAGE;
use crate::cap::targets::Mmio;
use crate::cap::CapError;
use azos_abi::cap::ty;

/// It reads and does not write, it names its binding and no other, and it goes when the function's handle is revoked.
/// When the numbers of the bindings come round, all go at once.
/// **Mutation.** Drop the `WRITE` or the `held` test of `mint_message_binding`, or keep the function's rights whole.
#[test]
fn message_handle_goes_with_device() {
    let _g = wguard();
    let a = wtask(44);
    let dev = |perms| cap_store::grant::<Mmio>(a.tid, perms, 5).expect("a free slot").raw();
    let mint = |h, device, resource| cap_store::with_table(a.tid, |t| t.mint_message_binding(h, device, resource)).unwrap();
    let peek = |h| cap_store::with_table(a.tid, |t| t.peek_raw(h)).unwrap();
    let binding = IRQ_MESSAGE | 3 << 16 | 9;
    let (full, read) = (dev(CapPerms::RW_DELEGATE), dev(CapPerms::READ));
    assert_eq!(mint(read, 5, binding), Err(CapError::MissingPerms));
    assert_eq!(mint(full, 6, binding), Err(CapError::Stale), "another function's");
    assert_eq!(mint(full, 5, 7), Err(CapError::Stale), "a line's number");
    let ack = mint(full, 5, binding).expect("minted");
    assert_eq!(peek(ack), Some((ty::IRQ, CapPerms::READ.union(CapPerms::DELEGATE), binding)));
    let swept = mint(full, 5, IRQ_MESSAGE | 1).expect("minted");
    cap_store::sweep_irq_line(crate::cap::objref::IRQ_MESSAGE_SWEEP);
    assert_eq!((peek(ack), peek(swept), peek(full).is_some()), (None, None, true), "every message's, and nothing else");
    let ack = mint(full, 5, binding).expect("minted again");
    cap_store::revoke_confirmed(a.tid, full).expect("confirmed");
    assert_eq!(peek(ack), None);
}
