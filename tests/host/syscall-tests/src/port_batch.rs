// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[test]
fn wait_drains_eight_events() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let r = resource_of::<Port>(a, port);
    let n = 8.min(azos_ipc::port::PORT_MAX_SOURCES);
    for key in 0..n {
        azos_ipc::port::port_queue_event_ref(r, event(key as u64)).unwrap();
    }
    let last = BUF + azos_arch::mmu::PAGE_SIZE - EVENT as usize;
    assert_eq!(sys_port_wait(port, last as u64, 0, 2), errno(Status::Fault));
    assert_eq!(sys_port_wait(port, BUF as u64, u64::MAX, 8), n as i64 * EVENT);
    for key in 0..n {
        let wire = take_event(BUF + key * EVENT as usize);
        assert_eq!(azos_abi::syscall_nr::port_event_decode(&wire).key, key as u64);
    }
    assert!(azos_sched::shim_take_blocks().is_empty());
    assert_eq!(sys_port_wait(port, BUF as u64, 0, 8), 0);
}

#[test]
fn wait_preserves_unused_records() {
    let _g = serial();
    let a = fresh_tid();
    let _s = Scene::new(&[a]);
    ring3(a, SLOT_A);
    let port = handle(sys_port_create_typed());
    let r = resource_of::<Port>(a, port);
    for key in [1, 2] {
        azos_ipc::port::port_queue_event_ref(r, event(key)).unwrap();
    }
    let guard = [0xA5; azos_abi::syscall_nr::PORT_WAIT_EVENT_BYTES];
    put(BUF + EVENT as usize, &guard);
    assert_eq!(sys_port_wait(port, BUF as u64, 0, 1), EVENT);
    assert_eq!(key_at_buf(), 1);
    assert_eq!(take_event(BUF + EVENT as usize), guard);
    assert_eq!(sys_port_wait(port, BUF as u64, 0, 2), EVENT);
    assert_eq!(key_at_buf(), 2);
}
