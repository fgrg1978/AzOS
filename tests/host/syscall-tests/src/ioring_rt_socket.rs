// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A real-time ring owner's net entries; the scene helpers are those of `ioring_ops_guards`.

/// **A real-time ring owner, with or without a guarantee, gets every net
/// entry served as a task that is not real-time does: none completes with
/// `RtProxy` or is refused, none leaves a record, and a real-time thread
/// running an entry of its owner's process is served too.**
///
/// **Mutations.** Refuse in `net_send`, `net_recv` or `ring_socket`
/// (`rt-socket-open-canary`): that opcode's row goes red. Refuse the
/// submitting thread in `rt_ring_socket_open`: the thread row goes red.
#[test]
fn rt_net_entries_open() {
    use azos_abi::net::{ConnectReq, SockAddr, CONNECT_REQ_LEN};
    use azos_caps::cap::targets::Socket;
    struct Realtime(Vec<u32>);
    impl Drop for Realtime {
        fn drop(&mut self) {
            for &t in &self.0 {
                azos_sched::shim_set_realtime(t, false);
                azos_sched::shim_set_guarantee(t, false);
            }
            azos_sched::set_current_proc_tid(0);
            crate::handlers::__cap_deny_limiter_clear_for_tests();
        }
    }
    let records = |tid: u32| {
        let mut n = 0;
        azos_decision::for_each(|r| {
            n += usize::from(r.rule == azos_decision::Rule::CapDenial as u8 && r.subject == tid && r.n[1] == azos_decision::numbers::DenialWhy::RealtimeSocketWait.code());
        });
        n
    };
    let _g = serial();
    let (s, pt) = ring3();
    let _f = file_scene();
    let (cap, _va, ring) = create(pt);
    let mine = azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, s.tid);
    assert!(mine >= 0);
    let me = [10, 0, 2, 15];
    azos_net::shim_fwd::arm(azos_net::shim_fwd::Fwd { ip: me, mask: [255, 255, 255, 0], ..Default::default() });
    assert_eq!(azos_net::socket_bind(mine, &azos_net::SockAddr::v4([0; 4], 7774)), 0);
    assert_eq!(azos_net::socket::socket_connect(mine, &azos_net::SockAddr::v4(me, 7774), 0), 0);
    let rw = grant::<Socket>(s.tid, CapPerms::READ.union(CapPerms::WRITE), mine as u32);
    let len = CONNECT_REQ_LEN as u32;
    let req = ConnectReq::new(SockAddr::v4([10, 0, 0, 9], 9000), u64::MAX);
    unsafe { (&mut (*ring).data_buf)[..CONNECT_REQ_LEN].copy_from_slice(&req.to_bytes()) };
    crate::handlers::__cap_deny_limiter_clear_for_tests();
    let thread = 0x0B5E_0001;
    assert_ne!(thread, s.tid);
    let _rt = Realtime(vec![s.tid, thread]);
    let refusal = Status::RtProxy.to_syscall_ret() as i32;

    azos_net::shim_arm_net_poll(true);
    for guaranteed in [false, true] {
        azos_sched::shim_set_realtime(s.tid, true);
        azos_sched::shim_set_guarantee(s.tid, guaranteed);
        let before = records(s.tid);
        for e in [sqe(OP_NET_SEND, rw, 0, 4), sqe(OP_NET_RECV, rw, 0, 4), sqe(OP_NET_ACCEPT, rw, 0, 0)] {
            let (_, c) = unsafe { submit(cap, ring, e) };
            assert_ne!(done(c).0, refusal, "opcode {}, guaranteed={guaranteed}", e.opcode);
            assert_eq!(done(c).1 & CQE_F_REFUSED, 0, "opcode {} refused, guaranteed={guaranteed}", e.opcode);
            if e.opcode == OP_NET_SEND && !guaranteed {
                assert_eq!(done(c), (4, CQE_F_QUEUED), "the datagram of a real-time owner was queued");
            }
        }
        let (_, c) = unsafe { submit(cap, ring, sqe(OP_NET_CONNECT, rw, 0, len)) };
        assert_eq!(done(c), (0, 0), "a connect entry of a real-time owner, guaranteed={guaranteed}");
        assert_eq!(records(s.tid), before, "a ring entry never waits: no record");
    }
    azos_sched::shim_set_guarantee(s.tid, false);
    azos_net::shim_arm_net_poll(false);

    let mut buf = [0u8; 4];
    azos_sched::shim_set_realtime(thread, true);
    azos_sched::set_current_proc_tid(s.tid);
    azos_sched::set_current_task_tid(thread);
    azos_net::shim_arm_net_poll(true);
    assert_ne!((KERNEL_IORING_OPS.net_recv)(s.tid, rw.into(), buf.as_mut_slice().into(), &|_| {}), Err(refusal), "a real-time thread of the owner's process");
    azos_net::shim_arm_net_poll(false);
    assert_eq!(records(thread), 0);
    azos_sched::set_current_proc_tid(0);
    azos_sched::set_current_task_tid(s.tid);
    azos_net::socket_close(mine);
}
