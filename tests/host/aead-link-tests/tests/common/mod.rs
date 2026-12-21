// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The companion model and the helpers around it.
#![expect(dead_code, reason = "the integration tests share handshake fixtures across separate binaries")]

use azos_crypto::noise::{CipherState, HandshakeState, Pattern};
use azos_crypto::secure_channel::*;
use azos_crypto::x25519::x25519_pubkey;

/// Sequential fixture bytes: the board seed of the vectors.
pub const PSK: [u8; 32] = {
    let mut k = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        k[i] = i as u8;
        i += 1;
    }
    k
};
pub const E_ROBOT: [u8; 32] = [0x33; 32];
pub const E_COMPANION: [u8; 32] = [0x44; 32];
/// The operator's own companion key.
pub const COMPANION_IK_SK: [u8; 32] = [0x77; 32];

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

pub fn prologue(pb: u8) -> Vec<u8> {
    let mut p = PROLOGUE_LABEL.to_vec();
    p.push(pb);
    p
}

pub fn frame(body: &[u8]) -> Vec<u8> {
    let mut f = (body.len() as u16).to_be_bytes().to_vec();
    f.extend_from_slice(body);
    f
}

pub struct Session {
    pub robot: Link,
    pub companion_send: CipherState,
    pub companion_recv: CipherState,
    pub msg1: Vec<u8>,
    pub msg2: Vec<u8>,
}

pub fn handshake(robot_sk: &[u8; 32], pinned: [u8; 32], robot_pin: &[u8; 32], ik_sk: &[u8; 32], eph: &[u8; 32]) -> Result<Session, String> {
    let mut ini = Initiator::with_statics(robot_sk, &pinned).map_err(|e| format!("new: {e:?}"))?;
    let mut out = [0u8; HANDSHAKE_OUT_MAX];
    let n = ini.step(None, eph, &mut out).map_err(|e| format!("robot msg1: {e:?}"))?;
    let msg1 = out[..n].to_vec();
    let mut bhs = HandshakeState::responder(Pattern::Ik, ik_sk, &prologue(PATTERN_IK)).map_err(|e| format!("companion new: {e:?}"))?;
    assert_eq!(u16::from_be_bytes([msg1[0], msg1[1]]) as usize, msg1.len() - FRAME_HEAD);
    let mut nopayload = [];
    bhs.read_message(&msg1[FRAME_HEAD..], &mut nopayload).map_err(|e| format!("companion read 1: {e:?}"))?;
    if bhs.remote_static() != Some(robot_pin) {
        return Err("companion: robot pin mismatch".into());
    }
    let mut buf = [0u8; 256];
    let m = bhs.write_message(&E_COMPANION, &[], &mut buf).map_err(|e| format!("companion write 2: {e:?}"))?;
    let msg2 = frame(&buf[..m]);
    let n = ini.step(Some(&msg2), &E_ROBOT, &mut out).map_err(|e| format!("robot step 2: {e:?}"))?;
    assert_eq!(n, 0);
    assert!(ini.is_done() && bhs.is_finished());
    assert_eq!(ini.handshake_hash(), bhs.handshake_hash());
    let robot = ini.finish().map_err(|e| format!("finish: {e:?}"))?;
    let mut bt = bhs.finish().map_err(|e| format!("companion finish: {e:?}"))?;
    let companion_send = core::mem::replace(&mut bt.send, CipherState::empty());
    let companion_recv = core::mem::replace(&mut bt.recv, CipherState::empty());
    Ok(Session { robot, companion_send, companion_recv, msg1, msg2 })
}

pub fn robot_static() -> [u8; 32] {
    azos_crypto::board_seed::derive(&PSK, azos_crypto::board_seed::Use::RobotStatic).unwrap()
}

pub fn ik() -> Session {
    ik_ephemeral(&E_ROBOT)
}

pub fn ik_ephemeral(eph: &[u8; 32]) -> Session {
    let pinned = x25519_pubkey(&COMPANION_IK_SK);
    handshake(&robot_static(), pinned, &x25519_pubkey(&robot_static()), &COMPANION_IK_SK, eph).unwrap()
}

pub fn companion_seal(cs: &mut CipherState, plain: &[u8]) -> Vec<u8> {
    let head = ((plain.len() + 16) as u16).to_be_bytes();
    let mut body = plain.to_vec();
    let tag = cs.encrypt(&head, &mut body).unwrap();
    let mut f = head.to_vec();
    f.extend_from_slice(&body);
    f.extend_from_slice(&tag);
    f
}

/// Open a robot transport frame the way the companion does.
/// Empty plaintext is a rekey signal, and the companion rekeys.
pub fn companion_open(cs: &mut CipherState, f: &[u8]) -> Result<Vec<u8>, String> {
    let total = frame_len(f, max_body_for(MAX_MESSAGE_BYTES)).map_err(|e| format!("{e:?}"))?;
    assert_eq!(total, f.len());
    let (head, rest) = f.split_at(2);
    let (ct, tag) = rest.split_at(rest.len() - 16);
    let mut buf = ct.to_vec();
    let mut t = [0u8; 16];
    t.copy_from_slice(tag);
    cs.decrypt(head, &mut buf, &t).map_err(|e| format!("{e:?}"))?;
    if buf.is_empty() {
        cs.rekey();
    }
    Ok(buf)
}

pub fn robot_open(l: &mut Link, f: &[u8]) -> Result<(RecordKind, Vec<u8>), RecordError> {
    let mut b = f.to_vec();
    let o = l.open_frame(&mut b, max_body_for(MAX_MESSAGE_BYTES))?;
    assert_eq!(o.consumed, f.len());
    let data = match o.kind {
        RecordKind::Data { len } => b[FRAME_HEAD..FRAME_HEAD + len].to_vec(),
        RecordKind::Rekey => vec![],
    };
    Ok((o.kind, data))
}

pub fn seal(l: &mut Link, msg: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; sealed_len_max(msg.len())];
    let n = l.seal_message(msg, &mut out).unwrap();
    out.truncate(n);
    out
}


impl core::fmt::Debug for Session {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Session")
    }
}
