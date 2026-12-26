// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// When the device must have started a queued block entry.

/// **A block entry goes to the device's queue with the ceiling of the call its ring's owner works
/// under**, as a nested call would. A deadline the owner only wrote in its page orders the queue with
/// Kconfig `IORING_BLOCK_OWN_DEADLINE` and not without it: an earlier start is taken from other
/// Domains.
///
/// **Canaries.** Queue with 0: the ceiling row. Take `sooner(asked, held)` whatever the option says
/// (`ioring-own-deadline-always-canary`): the last two rows, with the option off.
#[test]
fn block_due_is_the_warrants() {
    use super::queued_blocks::{done as end_scene, drain_layer, poll, scene, start_by, token, OWNER_DOMAIN};
    use azos_drv_block::blkdev::raw_start_by;
    host_needs!(azos_limits::IORING_ASYNC && azos_limits::IPC_DEADLINE_CHAIN, "CONFIG_IORING_ASYNC=y+CONFIG_IPC_DEADLINE_CHAIN=y");
    const MS: u64 = 1_000_000;
    let _g = serial();
    scene();
    let owner = 0x7c20_0101u32;
    azos_sched::shim_bind_domain(owner, OWNER_DOMAIN);
    azos_ipc::fastcall::shim_unhold_all();
    let own = azos_limits::IORING_BLOCK_OWN_DEADLINE;
    let due = |asked: u64| {
        let t = token(start_by(owner, false, 3, &[0u8; 512], asked));
        let w = raw_start_by();
        drain_layer();
        assert_eq!(poll(t, &mut [0u8; 512]), Some(512));
        w
    };
    assert_eq!(due(0), vec![0], "no deadline out of nowhere");
    assert_eq!(due(20 * MS), vec![if own { 20 * MS } else { 0 }], "the page's own word");
    azos_ipc::fastcall::shim_hold(owner as usize, owner, 50 * MS);
    assert_eq!(due(0), vec![50 * MS], "the warrant's ceiling");
    assert_eq!(due(90 * MS), vec![50 * MS], "asking for longer does not move it");
    assert_eq!(due(20 * MS), vec![if own { 20 * MS } else { 50 * MS }]);
    azos_ipc::fastcall::shim_unhold_all();
    azos_sched::shim_unbind_domain(owner);
    end_scene();
}

/// **A request the device did not start in time answers `Deadline`, not a disk error**, and one
/// already late is not queued.
///
/// **Canaries.** Answer `Io` for every failure (`blk-status-collapse-canary`): the first row. Drop the
/// `deadline_reached(due)` arm of `block_start`: the second is queued.
#[test]
fn late_block_entry_says_deadline() {
    use super::queued_blocks::{done as end_scene, drain_layer, poll, scene, start_by, token, FAILS, OWNER_DOMAIN};
    use azos_drv_api::block::BlockError;
    use azos_drv_block::blkdev::raw_queued;
    use azos_ipc::io_ring::BlockStart;
    host_needs!(azos_limits::IORING_ASYNC && azos_limits::IPC_DEADLINE_CHAIN, "CONFIG_IORING_ASYNC=y+CONFIG_IPC_DEADLINE_CHAIN=y");
    const MS: u64 = 1_000_000;
    let _g = serial();
    scene();
    let owner = 0x7c20_0102u32;
    azos_sched::shim_bind_domain(owner, OWNER_DOMAIN);
    azos_ipc::fastcall::shim_unhold_all();
    azos_ipc::fastcall::shim_hold(owner as usize, owner, 50 * MS);
    let late = Status::Deadline.to_syscall_ret() as i32;
    let t = token(start_by(owner, false, 3, &[0u8; 512], 0));
    azos_time::clint::set_time(azos_abi::time::ns_to_ticks_ceil(60 * MS, azos_time::TIMER_FREQ));
    *FAILS.lock().unwrap_or_else(|e| e.into_inner()) = Some(BlockError::Deadline);
    drain_layer();
    let answer = poll(t, &mut [0u8; 512]);
    let next = start_by(owner, false, 3, &[0u8; 512], 0);
    let queued = raw_queued();
    azos_time::clint::set_time(0);
    azos_ipc::fastcall::shim_unhold_all();
    azos_sched::shim_unbind_domain(owner);
    end_scene();
    assert_eq!(answer, Some(late));
    assert_eq!(next, BlockStart::Refused(late));
    assert!(queued.is_empty(), "a late request took a slot of the queue");
}
