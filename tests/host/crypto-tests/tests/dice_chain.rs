// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_crypto::dice::{chain_replay, node_static_key, Cdi, ChainRole, LinkIdentity, MeasureEvent};

mod common;
use common::hex;

const SEED: [u8; 32] = [0x11; 32];
const SERVICE: &[u8] = b"SVC.ELF";
const EVENTS: [MeasureEvent; 3] = [
    MeasureEvent { stage: 1, digest: [0xa0; 32], how: 0 },
    MeasureEvent { stage: 2, digest: [0xb0; 32], how: 1 },
    MeasureEvent { stage: 3, digest: [0xc0; 32], how: 0 },
];

// Python reference for these fixed answers:
// from hmac import digest
// def kdf(salt, key, info):
//     return digest(digest(salt, key, "sha256"), info + b"\x01", "sha256")
// dice = kdf(b"azos board seed v1", bytes([0x11])*32, b"dice")
// cdi = kdf(b"", dice, b"azos-dice measured chain root v1")
// for stage, byte in enumerate((0xa0, 0xb0, 0xc0), 1):
//     cdi = kdf(bytes([byte])*32, cdi, b"azos-dice cdi v1" + bytes([stage]))
// attestation = kdf(b"SVC.ELF", cdi, b"azos-dice attestation key v1")
// sealing = kdf(b"SVC.ELF", cdi, b"azos-dice sealing key v1")
// link = kdf(b"SVC.ELF", dice, b"azos-dice node static key v2")
const CDIS: [&str; 4] = [
    "5bb84f27b769fd361fc3dee2b355beb9ad572d9ecf2baedfb35a502cf2a7c5d9",
    "24803ed72db72cd0af61e09b8e78a83cefd1d498d496747e10b942f9a457131a",
    "dcc4cf8bc8fc7c795308c7bd68a6b86c44bcd5130b07d24f92b27a92ad64e2ce",
    "5a8b616848af87ccabe3c4fdef6c778208ab6c3520313fcbe77d6b7674ac40a2",
];

#[test]
fn every_prefix_matches_vector() {
    let mut cdi = Cdi::chain_root(&SEED).unwrap();
    for (count, expected) in CDIS.iter().enumerate() {
        let replayed = chain_replay(&EVENTS[..count], &SEED).unwrap();
        assert_eq!(hex(cdi.as_bytes()), *expected);
        assert_eq!(replayed.as_bytes(), cdi.as_bytes());
        if let Some(event) = EVENTS.get(count) {
            cdi.extend(event).unwrap();
        }
    }
    assert_eq!(
        hex(&cdi.key_for(ChainRole::Attestation, SERVICE).unwrap()),
        "3611556aa6857c0a398d27f5dbe235c80663de5120f14b28ac6f19a4aae98b74"
    );
    assert_eq!(
        hex(&cdi.key_for(ChainRole::Sealing, SERVICE).unwrap()),
        "d6444c1eaeacad18975b98b500b0e213f692674c303ad7bfdfdddf186f24fc27"
    );
}

#[test]
fn link_identity_has_no_stage() {
    let identity = LinkIdentity::from_board_seed(&SEED).unwrap();
    let dice = azos_crypto::board_seed::derive(&SEED, azos_crypto::board_seed::Use::Dice).unwrap();
    assert_eq!(identity.node_static_key(SERVICE), node_static_key(&dice, SERVICE));
    assert_eq!(
        hex(&identity.node_static_key(SERVICE).unwrap()),
        "2813c43ed21e0277093a224cdc9c68a12dd9ba8b2adc2cf474a2a2e36f796697"
    );
    assert_eq!(identity.node_static_key(b""), None);
    assert_eq!(
        hex(&node_static_key(&SEED, SERVICE).unwrap()),
        "8dacd3b866b807fc98d272d6bbcb524c4f245d638a6d635b20ed3aa8e18cb863"
    );
}

#[test]
fn event_order_stage_ids_bound() {
    let replay = |events: &[MeasureEvent]| *chain_replay(events, &SEED).unwrap().as_bytes();
    let expected = replay(&EVENTS);
    let mut events = EVENTS;
    events.swap(0, 1);
    assert_ne!(replay(&events), expected);
    let mut events = EVENTS;
    events[0].stage = EVENTS[1].stage;
    assert_ne!(replay(&events), expected);
    let mut events = EVENTS;
    events[0].how ^= 1;
    assert_eq!(replay(&events), expected);
}

#[test]
fn one_bit_changes_every_descendant() {
    for changed in 0..EVENTS.len() {
        let mut events = EVENTS;
        events[changed].digest[31] ^= 1;
        for count in changed + 1..=events.len() {
            let cdi = chain_replay(&events[..count], &SEED).unwrap();
            assert_ne!(hex(cdi.as_bytes()), CDIS[count]);
        }
    }
}

#[test]
fn missing_input_cannot_advance_chain() {
    assert!(chain_replay(&[], &[0; 32]).is_none());
    let mut events = EVENTS;
    events[1].digest = [0; 32];
    assert!(chain_replay(&events, &SEED).is_none());
    let mut cdi = chain_replay(&events[..1], &SEED).unwrap();
    assert!(cdi.extend(&events[1]).is_none());
    assert!(cdi.key_for(ChainRole::Attestation, b"").is_none());
    assert_eq!(hex(cdi.as_bytes()), CDIS[1]);
}

#[test]
fn chain_never_equals_link_key() {
    let link = LinkIdentity::from_board_seed(&SEED).unwrap().node_static_key(SERVICE).unwrap();
    let mut chain = Cdi::chain_root(&SEED).unwrap();
    for layer in 0..=EVENTS.len() {
        for role in [ChainRole::Attestation, ChainRole::Sealing] {
            assert_ne!(chain.key_for(role, SERVICE), Some(link), "layer {layer} {role:?}");
        }
        assert_ne!(chain.key_for(ChainRole::Attestation, SERVICE), chain.key_for(ChainRole::Sealing, SERVICE));
        if let Some(event) = EVENTS.get(layer) {
            chain.extend(event).unwrap();
        }
    }
}

#[test]
fn kernel_stage_source_order() {
    use azos_crypto::dice::{kernel_measurement, HOW_BUILD_ID, HOW_IMAGE_ID, HOW_LIVE_TEXT};
    let (id, build, text) = ([1; 32], [2; 32], [3; 32]);
    assert_eq!(kernel_measurement(id, || panic!("build id read"), || panic!("text hashed")), (id, HOW_IMAGE_ID));
    assert_eq!(kernel_measurement([0; 32], || Some(build), || panic!("text hashed")), (build, HOW_BUILD_ID));
    assert_eq!(kernel_measurement([0; 32], || None, || text), (text, HOW_LIVE_TEXT));
}
