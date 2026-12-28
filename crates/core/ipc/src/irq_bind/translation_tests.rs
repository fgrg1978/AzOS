// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[test]
fn binding_owns_translation() {
    static LIVE: std::sync::Mutex<Vec<(u32, u32)>> = std::sync::Mutex::new(Vec::new());
    let _g = setup();
    msi_ops_installed();
    function_table(|| true);
    LIVE.lock().unwrap().clear();
    set_msi_ops(MsiOps {
        message: |id, cpu, rid| {
            let mut live = LIVE.lock().unwrap();
            if !live.contains(&(rid, id)) {
                live.push((rid, id));
            }
            msi_message(id, cpu, rid)
        },
        unroute: |rid, id| {
            LIVE.lock().unwrap().retain(|&r| r != (rid, id));
            true
        },
        ..lines::msi_ops().unwrap()
    });
    let port = port::port_create_ref(OWNER as usize).unwrap();
    let bind = |r, k| irq_bind_port_plain(lines::function_slot(r, k).unwrap(), OWNER, port, 5, Route::Cpu(1)).unwrap();
    let slot = lines::function_slot(RID, 0).unwrap();
    let old = bind(RID, 0);
    let peer = bind(RID + 1, 0);
    let new = bind(RID, 0);
    assert!(crate::msi_bind::moved(slot, 1, old.serial).is_none());
    assert!(!irq_remove_generation(&CHIP, slot, OWNER, old.serial));
    let peer_route = (u32::from(RID + 1), peer.msi.unwrap().id);
    assert_eq!(*LIVE.lock().unwrap(), [peer_route, (u32::from(RID), new.msi.unwrap().id)]);
    crate::msi_bind::function_reset(&CHIP, RID);
    assert_eq!(*LIVE.lock().unwrap(), [peer_route]);
    irq_unbind_all(&CHIP, OWNER);
    assert!(LIVE.lock().unwrap().is_empty());
}

#[test]
fn failed_retirement_quarantines_identity() {
    let _g = setup();
    msi_ops_installed();
    function_table(|| true);
    set_msi_ops(MsiOps { unroute: |_, _| false, ..lines::msi_ops().unwrap() });
    let port = port::port_create_ref(OWNER as usize).unwrap();
    let slot = lines::function_slot(RID, 0).unwrap();
    let old = irq_bind_port_plain(slot, OWNER, port, 5, Route::Cpu(1)).unwrap();
    assert!(irq_remove_generation(&CHIP, slot, OWNER, old.serial));
    assert!(kept_for(slot).is_empty() && msi_given_back().is_empty());
    assert!(!irq_msi_dispatch(old.msi.unwrap().id));
}

#[test]
fn reset_keeps_new_binding() {
    let _g = setup();
    msi_ops_installed();
    function_table(|| true);
    let port = port::port_create_ref(OWNER as usize).unwrap();
    let bind = |k| irq_bind_port_plain(lines::function_slot(RID, k).unwrap(), OWNER, port, 5, Route::Cpu(1)).unwrap();
    let old = bind(0);
    let other = bind(1);
    let new = bind(0);
    assert!(new.serial > other.serial && other.serial > old.serial);
    crate::msi_bind::end_through(&CHIP, RID, Status::Revoked, other.serial);
    assert_eq!(irq_ack_message(other.gen), Err(StaleBinding));
    assert_eq!(irq_ack_message(new.gen), Ok(Ack::Unmask));
}

#[test]
fn last_ack_retires_route() {
    use crate::cap::{message_refs, targets, CapPerms};
    use crate::cap_store;
    static RETIRED: AtomicU32 = AtomicU32::new(0);
    let _g = setup();
    let child = OWNER + 1;
    for tid in [OWNER, child] {
        azos_sched::shim_bind(tid, tid as usize);
        cap_store::reset(tid);
    }
    message_refs::set_hooks(lines::message_handle_delta, crate::msi_bind::retire_unheld);
    msi_ops_installed();
    set_msi_ops(MsiOps {
        unroute: |_, id| { RETIRED.store(id, Ordering::Relaxed); true },
        ..lines::msi_ops().unwrap()
    });
    function_table(|| true);
    let port = port::port_create_ref(OWNER as usize).unwrap();
    let slot = lines::function_slot(RID, 0).unwrap();
    let bind = || irq_bind_port_plain(slot, OWNER, port, 5, Route::Cpu(1)).unwrap();
    let device = cap_store::grant::<targets::Mmio>(OWNER, CapPerms::RW_DELEGATE, 7).unwrap().raw();
    let mint = |b: Bound, seed| cap_store::with_table(OWNER, |t| t.mint_message_binding(seed, 7, binding_resource(slot, b.gen))).unwrap().unwrap();
    let bound = bind();
    let first = mint(bound, device);
    let second = cap_store::fork_copy(
        OWNER, first, child, binding_resource(slot, bound.gen), cap_store::ForkAt::SameHandle, || {},
    ).unwrap();
    RETIRED.store(0, Ordering::Relaxed);
    assert!(cap_store::delete_moved(OWNER, first));
    let _fresh = cap_store::revoke_confirmed(child, second).unwrap();
    assert_eq!(RETIRED.load(Ordering::Relaxed), 0);
    let device = cap_store::revoke_confirmed(OWNER, device).unwrap();
    assert_eq!(RETIRED.load(Ordering::Relaxed), bound.msi.unwrap().id);
    assert_eq!(irq_ack_message(bound.gen), Err(StaleBinding));
    let later = bind();
    let last = mint(later, device);
    cap_store::with_table(OWNER, |table| {
        assert!(table.delete_raw(last));
        assert_eq!(irq_ack_message(later.gen), Err(StaleBinding));
        assert!(matches!(lines::deliver_vector(later.msi.unwrap().id, false), lines::VectorDelivery::Nobody));
    }).unwrap();
    let later = bind();
    mint(later, device);
    RETIRED.store(0, Ordering::Relaxed);
    cap_store::reset(OWNER);
    assert_eq!(RETIRED.load(Ordering::Relaxed), later.msi.unwrap().id);
}
