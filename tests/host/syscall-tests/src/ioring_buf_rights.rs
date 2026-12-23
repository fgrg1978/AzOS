// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A revoke that reaches a map, and a registered buffer the kernel writes into, follow the authority a mapping stands on.

/// The kernel writes into a registered buffer only while the owner's mapping stands on write authority. A revoke took the
/// writable mapping; the owner maps the object again through a read capability and the buffer is no sink any more.
///
/// **Canary** `buf-sink-rights-ignored-canary`: any mapping is a sink, and the fixed read fills the buffer again.
#[test]
fn read_remap_is_no_sink() {
    if !azos_limits::IORING_REGBUFS { return; }
    use azos_caps::cap::targets::{File, Shm};
    let _g = serial();
    let (s, pt) = ring3();
    let _f = file_scene();
    let (cap, _va, ring) = create(pt);
    let rd = u32::try_from(grant::<File>(s.tid, CapPerms::READ, 3)).expect("handle fits ring field");
    let shm = crate::ipc_handlers::sys_shm_create_typed(1, 1, 0);
    assert!(shm > 0, "shm create returned {shm}");
    let shm = u32::try_from(shm).expect("handle fits ring field");
    let (r, _) = shm_refs(s.tid, shm);
    assert!(crate::ipc_handlers::sys_shm_map_typed(u64::from(shm), 0) > 0);
    let (_, c) = unsafe { submit(cap, ring, buf_entry(OP_BUF_REGISTER, shm, 0, 256, 0)) };
    assert_eq!(done(c), (0, 0));
    let fixed_read = SqEntry { flags: SQE_F_FIXED, reg: 0, ..sqe(OP_FILE_READ, rd, 0, 16) };
    let (_, c) = unsafe { submit(cap, ring, fixed_read) };
    assert_eq!(done(c), (16, 0), "a writable mapping is a sink");

    let weak = grant::<Shm>(s.tid, CapPerms::READ.union(CapPerms::MAP), r);
    let key = azos_caps::cap_store::domain_key_of(s.tid);
    azos_ipc::memobj::memobj_warrant_swept_keeping(r, key, CapPerms::READ.union(CapPerms::MAP));
    let busy = (Status::Busy.to_syscall_ret() as i32, CQE_F_REFUSED);
    let (_, c) = unsafe { submit(cap, ring, fixed_read) };
    assert_eq!(done(c), busy, "the revoke took the mapping");

    assert!(crate::ipc_handlers::sys_shm_map_typed(weak, 0) > 0, "the read capability maps again");
    let (_, c) = unsafe { submit(cap, ring, fixed_read) };
    assert_eq!(done(c), busy, "a mapping made through a read capability is no sink");
    let (_, c) = unsafe { submit(cap, ring, buf_entry(OP_BUF_UNREGISTER, 0, 0, 0, 0)) };
    assert_eq!(done(c), (0, 0));
    assert_eq!(sys_ioring_destroy_typed(cap), 0);
    azos_ipc::memobj::memobj_release_all(s.tid);
}

/// A revoke that clears the capability after a map resolved it and before the reference exists finds no holder to
/// unmap; the map must see the revoke on its own, release the reference and map nothing.
///
/// **Canary** `shm-map-no-recheck-canary`: the map goes through and the revoked share stays mapped.
#[test]
fn revoke_between_resolve_and_acquire() {
    use azos_caps::cap::targets::Shm;
    use azos_caps::cap::Cap;
    let _g = serial();
    let (s, _pt) = ring3();
    let shm = crate::ipc_handlers::sys_shm_create_typed(1, 1, 0);
    assert!(shm > 0, "shm create returned {shm}");
    let cap: Cap<Shm> = Cap::from_raw(table_handle(s.tid, shm as u64));
    let op = crate::invoke::class_op(azos_abi::cap::ty::SHM, azos_abi::invoke::CLASS_CTL);
    let grant = azos_caps::cap_store::with_table(s.tid, |t| azos_ipc::memobj::memobj_resolve_map(t, cap, op)).unwrap().expect("the capability resolves");
    let refs = |r: u32| azos_ipc::memobj::memobj_info(azos_caps::cap::objref::SHM.idx(r)).map(|(_, n, _)| n);
    let before = refs(grant.r);

    azos_caps::cap_store::revoke_derived(s.tid, cap.raw()).expect("the owner revokes");
    let mapped = crate::ipc_handlers::map_region_ref(s.tid, grant.r, grant.writable, grant.writable, Some((cap, op)));
    assert_eq!(mapped, Status::CapStale.to_syscall_ret(), "the map saw the revoke");
    assert_eq!(azos_ipc::memobj::memobj_mapping_of_ref(s.tid, grant.r), Ok(None), "nothing is mapped");
    assert_eq!(refs(grant.r), before, "the reference went back");
    azos_ipc::memobj::memobj_release_all(s.tid);
}
