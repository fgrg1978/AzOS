// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A block entry whose ring's owner ends while the entry is started; the scene is that of `queued_blocks`.

/// **An entry of an owner that ended is refused**: no request goes out, as the kernel's or as anybody's, and the buffer's bytes are given back.
///
/// **Canary (mutant `gone-owner-is-the-kernel`).** The write reaches the device as the kernel's.
#[test]
fn gone_owner_queues_nothing() {
    use super::queued_blocks::{bill, billed, device, done as end_scene, drain_layer, poll, scene, start, token, unbill, Ledger, OWNER, OWNER_DOMAIN};
    use azos_drv_block::blkdev::raw_queued;
    use azos_ipc::io_ring::BlockStart;
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let _g = serial();
    scene();
    let buf = [0x5Au8; 512];
    let t = token(start(true, 1, &buf));
    assert_eq!(raw_queued()[0].0, OWNER_DOMAIN, "a request is its owner's");
    drain_layer();
    assert_eq!(poll(t, &mut [0u8; 512]), Some(512));
    // The owner ends once its buffer is billed: the capability tables still answer for it.
    ipc_task_pool::shim_bind(OWNER, 59);
    let _l = Ledger;
    azos_caps::cap_store::set_kmem_hooks(bill, unbill);
    azos_caps::cap_store::set_kmem_atomic_hook(bill);
    azos_sched::shim_unbind_domain(OWNER);
    for write in [true, false] {
        assert_eq!(start(write, 1, &buf), BlockStart::Refused(Status::Refused.to_syscall_ret() as i32));
        assert_eq!(billed(), 0);
    }
    assert!(raw_queued().is_empty());
    assert_eq!(device().len(), 1);
    end_scene();
}
