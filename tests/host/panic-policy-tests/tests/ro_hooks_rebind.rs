// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Sealing is process-global, so this file holds a single test.

use azos_common::hook::{seal, Hook, SetError};

fn wake_a(x: u32) -> u32 { x + 1 }
fn wake_b(x: u32) -> u32 { x + 2 }

#[test]
fn rebind_restores_hook_refuses_stranger() {
    let boot: Hook<fn(u32) -> u32> = Hook::new("BOOT_HOOK");
    let unset: Hook<fn(u32) -> u32> = Hook::new("UNSET_HOOK");
    assert_eq!(boot.ensure(wake_a), Ok(()));
    seal();

    assert_eq!(boot.ensure(wake_a), Ok(()), "the same function again, after the seal, is a rebind");
    assert_eq!(boot.ensure(wake_b), Err(SetError::Sealed));
    assert_eq!(unset.ensure(wake_a), Err(SetError::Sealed));
    assert!(unset.get().is_none());
    assert!(boot.get().is_some_and(|f| f as usize == wake_a as fn(u32) -> u32 as usize), "the sealed value must not move");
}
