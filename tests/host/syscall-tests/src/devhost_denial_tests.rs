// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Host tests of `crates/core/devhost/src/denial.rs`, the sink a hosted op's
// capability refusal is recorded through (the boot installs the dispatcher's
// recorder there, `kernel/src/boot/seams.rs`).

use std::sync::Mutex;

use azos_abi::cap::ty;
use azos_caps::cap::CapError;

use crate::devhost_denial as sink;

/// Every refusal the test recorder was handed.
static SEEN: Mutex<Vec<(u32, u8, u32)>> = Mutex::new(Vec::new());

fn recorder(tid: u32, kind: azos_abi::cap::CapType, e: CapError) -> bool {
    SEEN.lock().unwrap().push((tid, kind.denial_code(), e.code()));
    tid != 99
}

/// **Before the boot installs a recorder a refusal leaves no record and says
/// so; once installed, every refusal reaches it with its task, kind and code,
/// and its answer is the caller's.** Canary `denial-sink-ignored-canary`: the
/// sink is never asked.
#[test]
fn the_sink_records_nothing_until_installed_then_hands_every_refusal_on() {
    sink::__clear_for_tests();
    SEEN.lock().unwrap().clear();
    assert!(!sink::recorded(7, ty::ENDPOINT, CapError::MissingPerms));
    assert!(SEEN.lock().unwrap().is_empty());

    sink::set_sink(recorder);
    assert!(sink::recorded(7, ty::ENDPOINT, CapError::MissingPerms));
    sink::note(8, ty::SHM, CapError::Contained);
    assert!(!sink::recorded(99, ty::ENDPOINT, CapError::Stale), "the recorder's answer is the caller's");
    assert_eq!(
        *SEEN.lock().unwrap(),
        vec![
            (7, ty::ENDPOINT.denial_code(), CapError::MissingPerms.code()),
            (8, ty::SHM.denial_code(), CapError::Contained.code()),
            (99, ty::ENDPOINT.denial_code(), CapError::Stale.code()),
        ]
    );
    sink::__clear_for_tests();
}

/// **With no recorder installed a hosted op's refusal still refuses**: the
/// real `Caller` over the real sink, never installed, answers `DENIED` for a
/// class its capability lacks and for an acting op while contained, records
/// nothing and does not panic; the untyped sink does the same.
#[test]
fn an_uninstalled_sink_still_refuses() {
    use crate::devhost_uninstalled::{caller::Caller, denial};
    use azos_abi::cap::CapPerms;
    assert!(!denial::installed());
    let reader = Caller { tid: 7, badge: 0, rights: CapPerms::READ, ep: 3 };
    assert_eq!(reader.gate::<()>(CapPerms::WRITE).err().map(|o| o.code), Some(azos_devif::outcome::DENIED));
    assert!(reader.gate::<()>(CapPerms::READ).is_ok());
    reader.deny_missing();
    assert!(!denial::recorded(7, ty::ENDPOINT, CapError::MissingPerms));
    denial::untyped(ty::ENDPOINT, 1, true);
    assert!(!denial::installed());
}
