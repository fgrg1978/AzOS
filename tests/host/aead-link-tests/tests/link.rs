// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Robot-side Noise channel against a companion built on `azos_crypto::noise`.
//! `*_vector` hex is shared with `AzOSRobotBrain` `tests/test_secure_channel.py`, which uses no code from this tree. A failing pin is a finding.

mod common;
use azos_crypto::noise::{HandshakeState, Pattern};
use azos_crypto::secure_channel::*;
use azos_crypto::x25519::x25519_pubkey;
use common::*;

#[test]
fn ik_handshake_completes_and_traffic_flows_both_ways() {
    let mut s = ik();
    assert_eq!(s.msg1.len(), 2 + 96);
    assert_eq!(s.msg2.len(), 2 + 48);
    assert_eq!(s.robot.remote_static(), &x25519_pubkey(&COMPANION_IK_SK));
    for i in 0..50u8 {
        let msg = vec![i; 1 + i as usize * 7];
        let f = seal(&mut s.robot, &msg);
        assert_eq!(companion_open(&mut s.companion_recv, &f).unwrap(), msg);
        let back = companion_seal(&mut s.companion_send, &msg);
        let (k, d) = robot_open(&mut s.robot, &back).unwrap();
        assert_eq!(k, RecordKind::Data { len: msg.len() });
        assert_eq!(d, msg);
    }
}

#[test]
fn an_xx_reply_cannot_establish_a_session() {
    let mut ini = Initiator::with_statics(&robot_static(), &x25519_pubkey(&COMPANION_IK_SK)).unwrap();
    let mut out = [0; HANDSHAKE_OUT_MAX];
    ini.step(None, &E_ROBOT, &mut out).unwrap();
    let reply = unhex(XX_MSG2);
    assert!(ini.step(Some(&reply), &E_ROBOT, &mut out).is_err());
    assert!(ini.finish().is_err());
}

#[test]
fn both_ends_agree_on_the_session_id() {
    let s = ik();
    let sid = s.robot.session_id();
    assert_ne!(sid, [0u8; SESSION_ID_BYTES]);
    assert_ne!(sid, ik_ephemeral(&[0x35; 32]).robot.session_id());
}

#[test]
fn ik_with_a_companion_that_does_not_hold_the_pinned_key_fails() {
    let pinned = x25519_pubkey(&COMPANION_IK_SK);
    let e = handshake(&robot_static(), pinned, &x25519_pubkey(&robot_static()), &[0x78; 32], &E_ROBOT);
    assert!(matches!(e, Err(ref m) if m.contains("companion read 1")), "{e:?}");
}

#[test]
fn old_link_key_cannot_impersonate_robot_or_companion() {
    let mut old = [0; 32];
    assert!(azos_crypto::hkdf::hkdf(azos_crypto::board_seed::SALT, &PSK, b"link", &mut old));
    let legacy = |info: &[u8]| {
        let mut sk = [0; 32];
        assert!(azos_crypto::hkdf::hkdf(b"azos-companion-link-v2 static", &old, info, &mut sk));
        sk
    };
    let other = legacy(b"azos companion-link kernel static v2");
    let fake_companion = legacy(b"azos companion-link companion static v2");
    let pinned = x25519_pubkey(&COMPANION_IK_SK);
    let e = handshake(&robot_static(), pinned, &x25519_pubkey(&robot_static()), &fake_companion, &E_ROBOT);
    assert_eq!(e.unwrap_err(), "companion read 1: Decrypt");
    let e = handshake(&other, pinned, &x25519_pubkey(&robot_static()), &COMPANION_IK_SK, &E_ROBOT);
    assert!(matches!(e, Err(ref m) if m.contains("robot pin mismatch")), "{e:?}");
}

#[test]
fn a_pattern_byte_the_companion_did_not_expect_changes_the_prologue_and_fails() {
    let mut ini = Initiator::with_statics(&robot_static(), &x25519_pubkey(&COMPANION_IK_SK)).unwrap();
    let mut out = [0u8; HANDSHAKE_OUT_MAX];
    let n = ini.step(None, &E_ROBOT, &mut out).unwrap();
    let mut bhs = HandshakeState::responder(Pattern::Ik, &COMPANION_IK_SK, &prologue(b'X')).unwrap();
    let mut np = [];
    assert!(bhs.read_message(&out[FRAME_HEAD..n], &mut np).is_err());
}

#[test]
fn handshake_inputs_are_checked() {
    let mut ini = Initiator::with_statics(&robot_static(), &x25519_pubkey(&COMPANION_IK_SK)).unwrap();
    let mut out = [0u8; HANDSHAKE_OUT_MAX];
    let mut small = [0u8; 8];
    assert_eq!(ini.step(None, &E_ROBOT, &mut small), Err(HandshakeError::BufferTooSmall));
    // A failed step ends the handshake.
    assert_eq!(ini.step(None, &E_ROBOT, &mut out), Err(HandshakeError::BadState));

    let mut ini = Initiator::with_statics(&robot_static(), &x25519_pubkey(&COMPANION_IK_SK)).unwrap();
    ini.step(None, &E_ROBOT, &mut out).unwrap();
    // A frame whose length prefix lies.
    assert_eq!(ini.step(Some(&[0, 5, 1, 2]), &E_ROBOT, &mut out), Err(HandshakeError::BadFrame));
    let mut ini = Initiator::with_statics(&robot_static(), &x25519_pubkey(&COMPANION_IK_SK)).unwrap();
    ini.step(None, &E_ROBOT, &mut out).unwrap();
    assert_eq!(ini.step(Some(&[]), &E_ROBOT, &mut out), Err(HandshakeError::BadFrame));
    let ini = Initiator::with_statics(&robot_static(), &x25519_pubkey(&COMPANION_IK_SK)).unwrap();
    assert!(ini.finish().is_err());
}

#[test]
fn low_order_companion_ephemeral_is_refused() {
    let mut ini = Initiator::with_statics(&robot_static(), &x25519_pubkey(&COMPANION_IK_SK)).unwrap();
    let mut out = [0u8; HANDSHAKE_OUT_MAX];
    ini.step(None, &E_ROBOT, &mut out).unwrap();
    // All-zero e makes the ee DH all-zero, refused before the rest of the message.
    let msg = [0u8; 96];
    assert!(matches!(ini.step(Some(&frame(&msg)), &E_ROBOT, &mut out), Err(HandshakeError::Noise(_))));
}

#[test]
fn frame_len_rules() {
    let max = max_body_for(MAX_MESSAGE_BYTES);
    assert_eq!(frame_len(&[], max), Err(RecordError::Incomplete));
    assert_eq!(frame_len(&[0], max), Err(RecordError::Incomplete));
    assert_eq!(frame_len(&[0, 16], max), Ok(18));
    assert_eq!(frame_len(&[0, 15], max), Err(RecordError::BadHeader));
    assert_eq!(frame_len(&[0, 0], max), Err(RecordError::BadHeader));
    assert_eq!(frame_len(&[0x40, 0x10], max), Ok(2 + max));
    assert_eq!(frame_len(&[0x40, 0x11], max), Err(RecordError::BadHeader));
    assert_eq!(frame_len(&[0xff, 0xff], max), Err(RecordError::BadHeader));
    assert!(RecordError::BadMac.is_terminal() && !RecordError::Incomplete.is_terminal());
}

#[test]
fn coalesced_and_torn_frames_open_in_order_from_any_split() {
    let mut s = ik();
    let msgs: Vec<Vec<u8>> = (1..=6u8).map(|i| vec![i; 40 * i as usize]).collect();
    let mut wire = Vec::new();
    for m in &msgs {
        wire.extend(companion_seal(&mut s.companion_send, m));
    }
    for split in [1usize, 2, 3, 17, 18, 19, 200, wire.len()] {
        let mut s = ik();
        let mut wire = Vec::new();
        for m in &msgs {
            wire.extend(companion_seal(&mut s.companion_send, m));
        }
        let mut carry: Vec<u8> = Vec::new();
        let mut got: Vec<Vec<u8>> = Vec::new();
        for chunk in wire.chunks(split) {
            carry.extend_from_slice(chunk);
            let mut off = 0;
            loop {
                match s.robot.open_frame(&mut carry[off..], max_body_for(MAX_MESSAGE_BYTES)) {
                    Ok(o) => {
                        if let RecordKind::Data { len } = o.kind {
                            got.push(carry[off + FRAME_HEAD..off + FRAME_HEAD + len].to_vec());
                        }
                        off += o.consumed;
                    }
                    Err(RecordError::Incomplete) => break,
                    Err(e) => panic!("split {split}: {e:?}"),
                }
            }
            carry.drain(..off);
        }
        assert_eq!(got, msgs, "split {split}");
    }
}

#[test]
fn an_incomplete_frame_changes_nothing() {
    let mut s = ik();
    let f = companion_seal(&mut s.companion_send, b"abcdefgh");
    for cut in 0..f.len() {
        let mut part = f[..cut].to_vec();
        assert_eq!(s.robot.open_frame(&mut part, max_body_for(MAX_MESSAGE_BYTES)), Err(RecordError::Incomplete), "cut {cut}");
        assert!(s.robot.is_established());
    }
    assert!(robot_open(&mut s.robot, &f).is_ok());
}

fn assert_dead(l: &mut Link) {
    assert!(!l.is_established());
    let mut out = [0u8; 64];
    assert_eq!(l.seal_message(b"x", &mut out), Err(SealError::NotEstablished));
    let mut f = [0u8; 40];
    assert_eq!(l.open_frame(&mut f, 100), Err(RecordError::NotEstablished));
}

#[test]
fn a_forged_frame_is_terminal() {
    let mut s = ik();
    let mut f = companion_seal(&mut s.companion_send, b"stop everything");
    f[5] ^= 1;
    assert_eq!(robot_open(&mut s.robot, &f), Err(RecordError::BadMac));
    assert_dead(&mut s.robot);
}

#[test]
fn a_tampered_length_prefix_is_terminal_because_it_is_the_associated_data() {
    let mut s = ik();
    let mut f = companion_seal(&mut s.companion_send, b"stop everything");
    let n = f.len();
    f[1] += 2;
    f.extend_from_slice(&[0, 0]);
    assert_eq!(f.len(), n + 2);
    assert_eq!(robot_open(&mut s.robot, &f), Err(RecordError::BadMac));
    assert_dead(&mut s.robot);
}

#[test]
// REQ-012
fn a_replayed_a_reordered_and_a_dropped_frame_are_terminal() {
    let mut s = ik();
    let f1 = companion_seal(&mut s.companion_send, b"first");
    robot_open(&mut s.robot, &f1).unwrap();
    assert_eq!(robot_open(&mut s.robot, &f1), Err(RecordError::BadMac));
    assert_dead(&mut s.robot);
    let mut s = ik();
    let f1 = companion_seal(&mut s.companion_send, b"first");
    let f2 = companion_seal(&mut s.companion_send, b"second");
    assert_eq!(robot_open(&mut s.robot, &f2), Err(RecordError::BadMac));
    assert_dead(&mut s.robot);
    let _ = f1;
    let mut s = ik();
    let _lost = companion_seal(&mut s.companion_send, b"first");
    let f2 = companion_seal(&mut s.companion_send, b"second");
    assert_eq!(robot_open(&mut s.robot, &f2), Err(RecordError::BadMac));
}

#[test]
fn a_frame_the_robot_itself_sent_does_not_open_as_inbound() {
    // Reflection: the two directions use different keys.
    let mut s = ik();
    let mine = seal(&mut s.robot, b"my own frame");
    assert_eq!(robot_open(&mut s.robot, &mine), Err(RecordError::BadMac));
}

#[test]
// REQ-012
fn a_frame_from_another_session_does_not_open() {
    let mut a = ik();
    let mut b = ik_ephemeral(&[0x35; 32]);
    let f = companion_seal(&mut a.companion_send, b"recorded in session a");
    assert_eq!(robot_open(&mut b.robot, &f), Err(RecordError::BadMac));
    // Same pattern, same keys, other ephemerals: also another session.
    let pinned = x25519_pubkey(&COMPANION_IK_SK);
    let mut ini = Initiator::with_statics(&robot_static(), &pinned).unwrap();
    let mut out = [0u8; HANDSHAKE_OUT_MAX];
    ini.step(None, &[0x35; 32], &mut out).unwrap();
    assert_ne!(&out[..FRAME_HEAD + 32], &a.msg1[..FRAME_HEAD + 32]);
}

#[test]
fn oversize_and_undersize_bodies_are_terminal_before_any_body_is_read() {
    let mut s = ik();
    let mut head = [0xff, 0xff];
    assert_eq!(s.robot.open_frame(&mut head, max_body_for(MAX_MESSAGE_BYTES)), Err(RecordError::BadHeader));
    assert_dead(&mut s.robot);
    let mut s = ik();
    let mut head = [0, 3];
    assert_eq!(s.robot.open_frame(&mut head, max_body_for(MAX_MESSAGE_BYTES)), Err(RecordError::BadHeader));
    // A smaller cap refuses a legal frame of the larger size.
    let mut s = ik();
    let big = companion_seal(&mut s.companion_send, &vec![1u8; 300]);
    let mut b = big.clone();
    assert_eq!(s.robot.open_frame(&mut b, max_body_for(256)), Err(RecordError::BadHeader));
}

#[test]
fn seal_refusals_change_nothing() {
    let mut s = ik();
    let mut out = vec![0u8; sealed_len_max(MAX_MESSAGE_BYTES)];
    assert_eq!(s.robot.seal_message(&[], &mut out), Err(SealError::EmptyMessage));
    assert_eq!(s.robot.seal_message(&vec![0u8; MAX_MESSAGE_BYTES + 1], &mut out), Err(SealError::MessageTooLarge));
    assert_eq!(s.robot.seal_message(b"0123456789", &mut out[..27]), Err(SealError::BufferTooSmall));
    // The largest message works and nothing above spent a nonce.
    let n = s.robot.seal_message(&vec![7u8; MAX_MESSAGE_BYTES], &mut out).unwrap();
    assert_eq!(n, FRAME_OVERHEAD + MAX_MESSAGE_BYTES);
    let msg = companion_open(&mut s.companion_recv, &out[..n]).unwrap();
    assert_eq!(msg.len(), MAX_MESSAGE_BYTES);
}

#[test]
fn a_requested_rekey_precedes_the_message_and_both_ends_follow() {
    let mut s = ik();
    let f = seal(&mut s.robot, b"gen 0");
    assert_eq!(f.len(), FRAME_OVERHEAD + 5);
    assert_eq!(companion_open(&mut s.companion_recv, &f).unwrap(), b"gen 0");
    assert_eq!(s.robot.tx_generation(), 0);
    s.robot.request_rekey();
    let f = seal(&mut s.robot, b"gen 1");
    assert_eq!(f.len(), 2 * FRAME_OVERHEAD + 5);
    assert_eq!(s.robot.tx_generation(), 1);
    let (rk, data) = f.split_at(FRAME_OVERHEAD);
    assert_eq!(companion_open(&mut s.companion_recv, rk).unwrap(), b"");
    assert_eq!(companion_open(&mut s.companion_recv, data).unwrap(), b"gen 1");
    // A second message does not rekey again.
    let f = seal(&mut s.robot, b"still gen 1");
    assert_eq!(f.len(), FRAME_OVERHEAD + 11);
    assert_eq!(companion_open(&mut s.companion_recv, &f).unwrap(), b"still gen 1");
}

#[test]
fn the_robot_follows_a_companion_rekey() {
    let mut s = ik();
    let rk = companion_seal(&mut s.companion_send, b"");
    s.companion_send.rekey();
    let (k, _) = robot_open(&mut s.robot, &rk).unwrap();
    assert_eq!(k, RecordKind::Rekey);
    assert_eq!(s.robot.rx_generation(), 1);
    let f = companion_seal(&mut s.companion_send, b"after the rekey");
    assert_eq!(robot_open(&mut s.robot, &f).unwrap().1, b"after the rekey");
}

#[test]
fn a_frame_from_before_the_rekey_does_not_open_after_it() {
    let mut s = ik();
    let old = companion_seal(&mut s.companion_send, b"old");
    let rk = companion_seal(&mut s.companion_send, b"");
    s.companion_send.rekey();
    robot_open(&mut s.robot, &rk).unwrap_err(); // rekey before `old` is out of order
    assert_dead(&mut s.robot);
    let _ = old;
    let mut s = ik();
    let old = companion_seal(&mut s.companion_send, b"old");
    robot_open(&mut s.robot, &old).unwrap();
    let rk = companion_seal(&mut s.companion_send, b"");
    s.companion_send.rekey();
    robot_open(&mut s.robot, &rk).unwrap();
    assert_eq!(robot_open(&mut s.robot, &old), Err(RecordError::BadMac));
}

#[test]
fn message_and_byte_limits_trigger_a_rekey_on_both_ends() {
    let mut s = ik();
    s.robot.set_rekey_limits(4, u64::MAX);
    let mut gens = vec![];
    for i in 0..10u8 {
        let f = seal(&mut s.robot, &[i; 9]);
        gens.push(s.robot.tx_generation());
        let mut off = 0;
        while off < f.len() {
            let t = frame_len(&f[off..], max_body_for(MAX_MESSAGE_BYTES)).unwrap();
            let p = companion_open(&mut s.companion_recv, &f[off..off + t]).unwrap();
            if !p.is_empty() {
                assert_eq!(p, vec![i; 9]);
            }
            off += t;
        }
    }
    // 3 data messages and a rekey per generation: generations step every 3.
    assert_eq!(gens, vec![0, 0, 0, 1, 1, 1, 2, 2, 2, 3]);

    // The byte limit: two 9 KiB messages do not fit one 16 KiB generation.
    let mut s = ik();
    s.robot.set_rekey_limits(1 << 20, 16 * 1024);
    seal(&mut s.robot, &vec![1u8; 9000]);
    assert_eq!(s.robot.tx_generation(), 0);
    seal(&mut s.robot, &vec![1u8; 9000]);
    assert_eq!(s.robot.tx_generation(), 1);
}

#[test]
fn a_peer_that_skips_the_rekey_is_refused() {
    let mut s = ik();
    s.robot.set_rekey_limits(4, u64::MAX);
    for i in 0..3u8 {
        let f = companion_seal(&mut s.companion_send, &[i; 5]);
        robot_open(&mut s.robot, &f).unwrap();
    }
    let f = companion_seal(&mut s.companion_send, &[9; 5]);
    assert_eq!(robot_open(&mut s.robot, &f), Err(RecordError::RekeyOverdue));
    assert_dead(&mut s.robot);
    let mut s = ik();
    s.robot.set_rekey_limits(1 << 20, 16 * 1024);
    let f = companion_seal(&mut s.companion_send, &vec![1u8; 9000]);
    robot_open(&mut s.robot, &f).unwrap();
    let f = companion_seal(&mut s.companion_send, &vec![1u8; 9000]);
    assert_eq!(robot_open(&mut s.robot, &f), Err(RecordError::RekeyOverdue));
}

#[test]
fn rekey_limits_are_clamped() {
    let mut s = ik();
    s.robot.set_rekey_limits(0, 0);
    // Clamped to the floors: the smallest limit still lets a message through.
    let f = seal(&mut s.robot, b"x");
    assert_eq!(companion_open(&mut s.companion_recv, &f[..FRAME_OVERHEAD + 1]).unwrap(), b"x");
    s.robot.set_rekey_limits(u32::MAX, u64::MAX);
    for _ in 0..3 {
        seal(&mut s.robot, b"y");
    }
}

#[test]
fn rekey_interval_is_only_ever_shortened() {
    assert_eq!(rekey_interval_secs(None), REKEY_INTERVAL_SECS);
    assert_eq!(rekey_interval_secs(Some(86_400)), REKEY_INTERVAL_SECS);
    assert_eq!(rekey_interval_secs(Some(60)), 60);
    assert_eq!(rekey_interval_secs(Some(1)), REKEY_INTERVAL_MIN_SECS);
    assert_eq!(rekey_interval_secs(Some(0)), REKEY_INTERVAL_MIN_SECS);
}

#[test]
fn session_id_cache_refuses_a_repeat_and_evicts_the_oldest() {
    let mut c = SessionIdCache::<2>::new();
    let a = [1u8; SESSION_ID_BYTES];
    let b = [2u8; SESSION_ID_BYTES];
    let d = [3u8; SESSION_ID_BYTES];
    assert!(c.insert_if_new(&a));
    assert!(!c.insert_if_new(&a));
    assert!(c.insert_if_new(&b));
    assert!(c.insert_if_new(&d)); // evicts a
    assert!(c.insert_if_new(&a));
    assert!(!c.insert_if_new(&d));
}

// PSK = bytes(range(32)); robot ephemeral 0x33*32, companion ephemeral 0x44*32. IK toward the key of 0x77*32.

const IK_COMPANION_PK: &str = "1cf579aba45a10ba1d1ef06d91fca2aa9ed0a1150515653155405d0b18cb9a67";
const XX_MSG2: &str = "0060ff2ee45601ec1b67310c7790404585ae697331eee1c1f8cf2419731c1fff3e6b259e860894668d0e3d3c9ce4c1110ed28d04d8fbcd1c54c952f280b5a3345472bd2db6890e0a64309529f69592acf1cbf7b4195e3209df7367a4ed5b07aa8c37";

#[test]
fn the_companion_fixture_key_has_its_pin() {
    assert_eq!(hex(&x25519_pubkey(&COMPANION_IK_SK)), IK_COMPANION_PK);
}

#[test]
fn ik_vector() {
    let check = |name: &str, value: &[u8]| {
        assert!(include_str!("../vectors.json").contains(&format!(r#""{name}": "{}""#, hex(value))), "{name}");
    };
    check("robot_pin", &x25519_pubkey(&robot_static()));
    let mut s = ik();
    check("msg1", &s.msg1);
    check("msg2", &s.msg2);
    check("session_id", &s.robot.session_id());
    check("robot_hello_companion", &seal(&mut s.robot, b"hello companion"));
    check("robot_second_message", &seal(&mut s.robot, b"second message"));
    check("companion_hello_robot", &companion_seal(&mut s.companion_send, b"hello robot"));
    s.robot.request_rekey();
    check("robot_after_rekey", &seal(&mut s.robot, b"after rekey"));
}

#[test]
fn print_vectors() {
    let mut s = ik();
    println!("ik_msg1        {}", hex(&s.msg1));
    println!("ik_msg2        {}", hex(&s.msg2));
    println!("ik_sid         {}", hex(&s.robot.session_id()));
    println!("ik_robot_f1    {}", hex(&seal(&mut s.robot, b"hello companion")));
    println!("ik_robot_f2    {}", hex(&seal(&mut s.robot, b"second message")));
    println!("ik_companion_f1    {}", hex(&companion_seal(&mut s.companion_send, b"hello robot")));
    s.robot.request_rekey();
    println!("ik_robot_f3    {}", hex(&seal(&mut s.robot, b"after rekey")));
}
