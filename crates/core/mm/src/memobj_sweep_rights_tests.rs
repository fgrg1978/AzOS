// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Included in `memobj::tests`: a share is revoked while its Domain holds the object by another, weaker capability.

/// `A` creates and maps an object and shares it with `B`, which takes a reference, maps through the share with
/// `access` and also holds a capability of its own with `own`. The object's reference.
fn weaker_scene(own: CapPerms, access: MapAccess) -> (Cap<Shm>, u32) {
    let (cap_a, r) = created_and_mapped_by_a(2);
    let shared = transfer(A, B, cap_a, true, None).expect("the share lands");
    acquire(B, shared).expect("B takes a reference");
    assert_eq!(memobj_note_mapping_ref(B, r, sp(ROOT_B), VA_B, 2, access), Ok(true));
    mint_with(B, r, own);
    UNMAPS.lock().unwrap().clear();
    (cap_a, r)
}

fn max_write(tid: u32, r: u32) -> bool {
    let key = holder_key(tid).expect("a holder");
    let regions = MEMOBJS.lock();
    let i = live_index(&regions, r).expect("a live object");
    regions[i].holders.iter().find(|h| h.refs > 0 && h.key == key).expect("a holder record").map_max_write
}

fn finish(r: u32) {
    release_all_holders(&[A, B, C], r);
}

/// **Canary** `memobj-sweep-rights-ignored-canary`: any capability left keeps the holder, and the writable
/// mapping stays under a read capability.
#[test]
fn weaker_cap_loses_writable_mapping() {
    let _g = setup();
    let _h = Hooks::install();
    let (cap_a, r) = weaker_scene(CapPerms::READ.union(CapPerms::MAP), MapAccess::RW);
    cap_store::revoke_derived(A, cap_a.raw()).expect("A revokes");
    assert_eq!(unmaps(), vec![(ROOT_B, VA_B, 2)], "B's writable mapping rests on the share that went");
    assert_eq!(memobj_has_mapping_ref(B, r), Ok(false));
    finish(r);
}

/// **Canary** `memobj-sweep-rights-ignored-canary`: a capability that cannot map keeps the mapping.
#[test]
fn cap_without_map_loses_mapping() {
    let _g = setup();
    let _h = Hooks::install();
    let (cap_a, r) = weaker_scene(CapPerms::RW, MapAccess::RO);
    cap_store::revoke_derived(A, cap_a.raw()).expect("A revokes");
    assert_eq!(unmaps(), vec![(ROOT_B, VA_B, 2)], "READ and WRITE are no window");
    assert_eq!(memobj_has_mapping_ref(B, r), Ok(false));
    finish(r);
}

/// **Canary** `memobj-sweep-max-write-kept-canary`: the read-only mapping keeps the write access it could be
/// raised to, and `protect` could make it writable through the read capability.
#[test]
fn read_mapping_cannot_be_raised() {
    let _g = setup();
    let _h = Hooks::install();
    let (cap_a, r) = weaker_scene(CapPerms::READ.union(CapPerms::MAP), MapAccess { write: false, max_write: true });
    assert!(max_write(B, r));
    cap_store::revoke_derived(A, cap_a.raw()).expect("A revokes");
    assert!(unmaps().is_empty(), "a read-only mapping the read capability covers stays");
    assert_eq!(memobj_has_mapping_ref(B, r), Ok(true));
    assert!(!max_write(B, r), "the write access the revoked share gave is gone");
    finish(r);
}

/// **Canary** `memobj-sweep-rights-ignored-canary`: the pass-on Domain's writable mapping stays under a read
/// capability.
#[test]
fn share_of_share_checks_rights() {
    let _g = setup();
    let _h = Hooks::install();
    let (cap_a, r) = created_and_mapped_by_a(2);
    let cap_b = shared_and_mapped(A, B, cap_a, ROOT_B, VA_B, 2);
    let cap_c = transfer(B, C, cap_b, true, None).expect("the pass-on lands");
    acquire(C, cap_c).expect("C takes a reference");
    assert_eq!(memobj_note_mapping_ref(C, r, sp(ROOT_C), VA_C, 2, MapAccess::RW), Ok(true));
    mint_with(C, r, CapPerms::READ.union(CapPerms::MAP));
    UNMAPS.lock().unwrap().clear();
    cap_store::revoke_derived(A, cap_a.raw()).expect("A revokes");
    let mut got = unmaps();
    got.sort();
    assert_eq!(got, vec![(ROOT_B, VA_B, 2), (ROOT_C, VA_C, 2)], "B holds nothing else; C's read capability covers no write");
    assert_eq!(memobj_has_mapping_ref(C, r), Ok(false));
    finish(r);
}

/// A capability that covers the mapping, writes included, keeps it (the control of the rows above).
#[test]
fn covering_cap_keeps_writable_mapping() {
    let _g = setup();
    let _h = Hooks::install();
    let (cap_a, r) = weaker_scene(CapPerms::RW.union(CapPerms::MAP), MapAccess::RW);
    cap_store::revoke_derived(A, cap_a.raw()).expect("A revokes");
    assert!(unmaps().is_empty());
    assert_eq!(memobj_has_mapping_ref(B, r), Ok(true));
    assert!(max_write(B, r));
    finish(r);
}
