// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A contained owner's ring; the scene helpers are those of `ioring_ops_guards`.

#[test]
fn containment_refuses_the_pwm_entry_and_keeps_reads_running() {
    let _g = serial();
    let (s, pt) = ring3();
    let pwm = grant_ep(s.tid, azos_devif::key::PWM, FREE_CH, CapPerms::RW, 0);
    azos_robot::shim_set_encoder_acq(7);
    let enc = grant_ep(s.tid, azos_devif::key::SENSOR, board::ENCODER, CapPerms::READ, 0);
    set_pwm_probe(Some(pwm_probe));
    clear_pwm_calls();
    let (cap, _va, ring) = create(pt);
    let duty = {
        use azos_devif::PwmIdl as P;
        azos_idl::header(P::ID, P::LEVEL, P::OP_SET_DUTY_PCT)
    };

    azos_caps::cap::degraded_set(true);
    unsafe {
        queue_call(ring, pwm, 0, &[duty, 40], 1);
        queue_call(ring, enc, 64, &[sensor_read_hdr()], 2);
    }
    let c = unsafe { submit_queued(cap, ring) };
    assert_eq!(c.iter().map(|c| done(*c)).collect::<Vec<_>>(), vec![(0, 0), (0, 0)], "the ring refused while contained");
    assert_eq!(unsafe { window(ring, 0) }[1], azos_devif::outcome::DENIED as u64);
    assert!(pwm_calls().is_empty(), "a contained entry wrote {:?}", pwm_calls());
    assert_eq!(unsafe { window(ring, 64) }[1], azos_devif::outcome::OK as u64, "a read on the same ring");

    azos_caps::cap::degraded_set(false);
    unsafe { queue_call(ring, pwm, 0, &[duty, 40], 1) };
    let c = unsafe { submit_queued(cap, ring) };
    assert_eq!(done(c[0]), (0, 0));
    assert_ne!(unsafe { window(ring, 0) }[1], azos_devif::outcome::DENIED as u64, "released, the entry runs");
    assert_eq!(pwm_calls(), vec![(PwmOp::SetDutyPct, FREE_CH, 40)]);
}
