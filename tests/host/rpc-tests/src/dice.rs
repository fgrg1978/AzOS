// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! DICE-ID on the link: the node's static key is the kernel's DICE identity
//! of its service, reached only through a DH oracle (`azos_rpc::keys`,
//! `LinkKey::node_dh`). A peer running a different service than the one the
//! topology pinned is refused at the handshake, and no caller obtains the key.
//!
//! **Canary.** Make `chan::answer` skip the `ct_eq(rs, dialer_pk)` pin check:
//! the wrong-service test gets a session. Make `NodeDh::acquire` accept zeros:
//! the unmeasured test gets a key. Add a `node_key(`, `kernel_static(` or `link_dh(` call
//! to a caller's source: `callers_ask_only_for_dh` is red.
use azos_crypto::dice::node_static_key;
use azos_crypto::noise::StaticDh;
use azos_crypto::x25519::x25519_checked;
use azos_rpc::chan;
use azos_rpc::keys::{derive, dh_words, KeyError, NodeDh, Oracle};
use std::cell::Cell;

const SEED: [u8; 32] = [0x5e; 32];
const IMAGE_RPCSRV: [u8; 32] = [0xA1; 32];
const UPDATED_RPCSRV: [u8; 32] = [0xA2; 32];
const IMAGE_OTHER: [u8; 32] = [0xB2; 32];
const RPCSRV: &[u8] = b"RPCSRV.ELF";
const A: u32 = 1;
const B: u32 = 2;

/// The kernel's `node_dh`: the key is derived inside and only X25519 results come out.
struct Kernel<'a> {
    seed: [u8; 32],
    image: [u8; 32],
    calls: &'a Cell<u32>,
}

impl Oracle for Kernel<'_> {
    fn dh(&self, peer: &[u8; 32]) -> Result<[u8; 32], u32> {
        self.calls.set(self.calls.get() + 1);
        let service = match self.image {
            IMAGE_RPCSRV | UPDATED_RPCSRV => RPCSRV,
            IMAGE_OTHER => b"MCPD.ELF",
            _ => return Err(7),
        };
        let sk = node_static_key(&self.seed, service).ok_or(7u32)?;
        x25519_checked(&sk, peer).ok_or(22u32)
    }
}

fn words(k: &[u8; 32]) -> [u64; 4] {
    core::array::from_fn(|i| u64::from_le_bytes(k[i * 8..i * 8 + 8].try_into().unwrap()))
}

fn key_of<'a>(calls: &'a Cell<u32>, seed: [u8; 32], image: &[u8; 32]) -> NodeDh<Kernel<'a>> {
    NodeDh::acquire(Kernel { seed, image: *image, calls }).unwrap()
}

fn handshake<S: StaticDh>(dialer: S, pinned_pk: &[u8; 32], answerer: S, answerer_pk: &[u8; 32]) -> bool {
    let pro = chan::prologue(A, B, 3, 99);
    let mut hello = [0u8; 256];
    let Some((_hs, n)) = chan::dial(dialer, answerer_pk, &pro, &[0x21; 32], &[0u8], &mut hello) else {
        return false;
    };
    let (mut ack, mut payload) = ([0u8; 256], [0u8; 64]);
    chan::answer(answerer, pinned_pk, &pro, &hello[..n], &[0x22; 32], &[0u8], &mut ack, &mut payload).is_some()
}

#[test]
fn an_updated_service_gets_a_session_with_the_original_pin() {
    let c = Cell::new(0);
    let apk = key_of(&c, SEED, &IMAGE_RPCSRV).public();
    let (a, b) = (key_of(&c, SEED, &UPDATED_RPCSRV), key_of(&c, [0x77; 32], &IMAGE_RPCSRV));
    let bpk = b.public();
    c.set(0);
    assert!(handshake(a, &apk, b, &bpk));
    assert!(c.get() >= 2, "the handshake ran its static DH in the oracle");
}

#[test]
fn a_peer_running_a_different_service_is_refused_at_the_handshake() {
    let c = Cell::new(0);
    let pinned = key_of(&c, SEED, &IMAGE_RPCSRV).public();
    let b = key_of(&c, SEED, &IMAGE_RPCSRV);
    let intruder = key_of(&c, SEED, &IMAGE_OTHER);
    assert_ne!(intruder.public(), pinned);
    assert!(!handshake(intruder, &pinned, b, &pinned), "an unpinned service got a session");
}

#[test]
fn a_peer_on_another_board_is_refused() {
    let c = Cell::new(0);
    let a = key_of(&c, SEED, &IMAGE_RPCSRV);
    let apk = a.public();
    let intruder = key_of(&c, [0x77; 32], &IMAGE_RPCSRV);
    assert!(!handshake(intruder, &apk, key_of(&c, SEED, &IMAGE_RPCSRV), &apk));
}

#[test]
fn oracle_never_returns_the_key() {
    let c = Cell::new(0);
    let k = key_of(&c, SEED, &IMAGE_RPCSRV);
    let sk = node_static_key(&SEED, RPCSRV).unwrap();
    assert_eq!(k.public(), chan::static_public_key(&sk));
    let peer = chan::static_public_key(&[0x33; 32]);
    let shared = k.dh(&peer).unwrap();
    assert_ne!(shared, sk, "the oracle handed out the key");
    assert_eq!(shared, x25519_checked(&[0x33; 32], &chan::static_public_key(&sk)).unwrap());
    assert_eq!(k.dh(&[0; 32]), None, "a low-order peer gives no shared secret");
}

#[test]
fn what_the_kernel_refuses_is_no_identity() {
    let c = Cell::new(0);
    assert!(matches!(NodeDh::acquire(Kernel { seed: SEED, image: [0; 32], calls: &c }), Err(KeyError::Refused(7))));
    assert!(matches!(NodeDh::acquire(|_: &[u8; 32]| Err(2)), Err(KeyError::Refused(2))));
    assert!(matches!(NodeDh::acquire(|_: &[u8; 32]| Ok([0; 32])), Err(KeyError::Zero)));
}

#[test]
fn derived_secret_hides_the_key() {
    let c = Cell::new(0);
    let k = key_of(&c, SEED, &IMAGE_RPCSRV);
    let sk = node_static_key(&SEED, RPCSRV).unwrap();
    let (d1, d2) = (derive(&k, b"one").unwrap(), derive(&key_of(&c, SEED, &IMAGE_RPCSRV), b"one").unwrap());
    assert_eq!(d1, d2);
    assert_ne!(d1, derive(&k, b"two").unwrap());
    assert_ne!(d1, derive(&key_of(&c, SEED, &IMAGE_OTHER), b"one").unwrap());
    assert_ne!(d1, sk);
}

#[test]
fn dh_words_round_trip() {
    let peer = chan::static_public_key(&[0x44; 32]);
    let got = dh_words(&peer, |w| {
        assert_eq!(w, words(&peer));
        Ok(words(&[0x99; 32]))
    });
    assert_eq!(got, Ok([0x99; 32]));
    assert_eq!(dh_words(&peer, |_| Err(5)), Err(5));
}

/// The callers' sources name `node_dh` and no op that returns a key. After the op `node_key` left the interface this also holds the next caller to it.
#[test]
fn callers_ask_only_for_dh() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    for rel in [
        "userspace/services/rpcsrv/src/main.rs",
        "userspace/services/mcpd/src/main.rs",
        "userspace/services/zenohd/src/main.rs",
        "userspace/lib/rpc/src/keys.rs",
        "userspace/lib/rpc/src/stream/socket.rs",
    ] {
        let src = std::fs::read_to_string(root.join(rel)).unwrap();
        for raw in ["node_key(", "kernel_static(", "link_dh(", "NodeKey", "static_key("] {
            assert!(!src.contains(raw), "{rel} reaches a raw key through `{raw}`");
        }
    }
    for rel in ["userspace/services/rpcsrv/src/main.rs", "userspace/services/mcpd/src/main.rs", "userspace/lib/rpc/src/stream/socket.rs"] {
        assert!(std::fs::read_to_string(root.join(rel)).unwrap().contains(".node_dh("), "{rel} no longer asks for DH");
    }
}
