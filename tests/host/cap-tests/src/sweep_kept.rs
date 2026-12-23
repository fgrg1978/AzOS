// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// What the sweep tells the swept hook: the rights its Domain still holds over the object by capabilities of its own.

use super::*;
use crate::cap::targets::Shm;
use crate::cap::CapHandle;
use crate::cap_store::CapXfer;

static HEARD: Mutex<Vec<(u32, u32, u8)>> = Mutex::new(Vec::new());

fn record(resource: u32, owner: u32, kept: CapPerms) {
    HEARD.lock().unwrap_or_else(|e| e.into_inner()).push((resource, owner, kept.bits()));
}

fn heard() -> Vec<(u32, u32, u8)> {
    HEARD.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// `a` shares a new object with `b`; `a` revokes. What the hook heard about `b`.
fn revoked_share(resource: u32, own: &[CapPerms]) -> (u32, Vec<(u32, u32, u8)>) {
    let (a, b) = (wtask(44), wtask(45));
    cap_store::set_swept_hook(record);
    HEARD.lock().unwrap_or_else(|e| e.into_inner()).clear();
    let fa: CapHandle = cap_store::grant::<Shm>(a.tid, CapPerms::RW_DELEGATE, resource).expect("a free slot").raw();
    let mut out = [azos_abi::cap::CAP_NULL; 1];
    assert_eq!(cap_store::move_caps(a.tid, b.tid, &[CapXfer::new(fa, true)], false, &mut out), Ok(1));
    for &perms in own {
        cap_store::grant::<Shm>(b.tid, perms, resource).expect("a free slot");
    }
    cap_store::revoke_confirmed(a.tid, fa).expect("confirmed");
    cap_store::__clear_swept_hook_for_tests();
    (cap_store::domain_key_of(b.tid), heard())
}

/// Canary `memobj-sweep-no-retain-canary`: the table is not asked, the hook hears nothing held.
#[test]
fn hook_hears_rights_still_held() {
    let _g = wguard();
    let own = CapPerms::READ.union(CapPerms::MAP);
    let (key, got) = revoked_share(81, &[own]);
    assert_eq!(got, vec![(81, key, own.bits())]);
}

#[test]
fn hook_hears_nothing_held() {
    let _g = wguard();
    let (key, got) = revoked_share(82, &[]);
    assert_eq!(got, vec![(82, key, 0)]);
}

/// Two capabilities that together name every right grant no writable mapping: a mapping is made through one of them.
#[test]
fn split_rights_grant_no_mapping() {
    let _g = wguard();
    let (read, write, map) = (CapPerms::READ, CapPerms::WRITE, CapPerms::MAP);
    let kept = |r, own: &[CapPerms]| CapPerms::from_bits_truncate(revoked_share(r, own).1[0].2);
    assert_eq!(kept(83, &[read.union(map), CapPerms::RW]), read.union(map));
    assert_eq!(kept(84, &[map, CapPerms::RW]), CapPerms::RW);
    assert_eq!(kept(85, &[CapPerms::RW, read.union(write).union(map)]), read.union(write).union(map));
}
