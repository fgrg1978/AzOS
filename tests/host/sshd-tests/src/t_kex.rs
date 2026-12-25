// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use crate::harness::*;
use crate::auth::{base64_nopad, fingerprint, key_of_blob};
use crate::server::{Config, Server};
use crate::wire::*;
use sha2::{Digest, Sha256};

#[test]
fn ed25519_signatures_of_rfc8032() {
    // RFC 8032 section 7.1, tests 1 and 2.
    let t1 = (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    let t2 = (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    );
    for (sk, pk, msg, sig) in [t1, t2] {
        let sk = hex32(sk);
        assert_eq!(azos_crypto::ed25519::public_from_seed(&sk).to_vec(), hex(pk));
        let got = azos_crypto::ed25519::sign_message(&sk, &hex(msg));
        assert_eq!(got.to_vec(), hex(sig));
        let pk: [u8; 32] = hex(pk).try_into().unwrap();
        assert!(azos_crypto::ed25519::sig_verify_message(&pk, &got, &hex(msg)));
        assert!(!azos_crypto::ed25519::sig_verify_message(&pk, &got, b"other"));
    }
    // Against the reference crate, on messages the RFC does not cover.
    use ed25519_dalek::Signer;
    for n in [1usize, 31, 32, 33, 200, 1000] {
        let m: Vec<u8> = (0..n).map(|i| i as u8 ^ 0x5a).collect();
        let r = ed25519_dalek::SigningKey::from_bytes(&other_seed()).sign(&m).to_bytes();
        assert_eq!(azos_crypto::ed25519::sign_message(&other_seed(), &m), r, "message of {n} bytes");
    }
}

#[test]
fn x25519_diffie_hellman_of_rfc7748() {
    // RFC 7748 section 6.1.
    let a_sk = hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let a_pk = hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let b_sk = hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let b_pk = hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let k = hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    use azos_crypto::x25519::{x25519, x25519_checked, BASEPOINT};
    assert_eq!(x25519(&a_sk, &BASEPOINT), a_pk);
    assert_eq!(x25519(&b_sk, &BASEPOINT), b_pk);
    assert_eq!(x25519(&a_sk, &b_pk), k);
    assert_eq!(x25519(&b_sk, &a_pk), k);
    // A small-order point gives an all-zero secret: refused (RFC 8731 section 3.1).
    assert_eq!(x25519_checked(&a_sk, &[0u8; 32]), None);
    let mut one = [0u8; 32];
    one[0] = 1;
    assert_eq!(x25519_checked(&a_sk, &one), None);
}

#[test]
fn sha256_agrees_with_the_reference_on_every_length_around_the_blocks() {
    for n in (0..200).chain([255, 256, 1000, 4096]) {
        let m: Vec<u8> = (0..n).map(|i| (i * 7) as u8).collect();
        let mut h = azos_crypto::sha256::Sha256::new();
        h.update(&m[..n / 2]);
        h.update(&m[n / 2..]);
        assert_eq!(h.finalize()[..], Sha256::digest(&m)[..], "{n} bytes");
    }
}

#[test]
fn the_fingerprint_is_openssh_s() {
    let pk = pubkey(&host_seed());
    let mut blob = Vec::new();
    blob.extend_from_slice(&11u32.to_be_bytes());
    blob.extend_from_slice(b"ssh-ed25519");
    blob.extend_from_slice(&32u32.to_be_bytes());
    blob.extend_from_slice(&pk);
    let digest = Sha256::digest(&blob);
    let mut want = b"SHA256:".to_vec();
    want.extend_from_slice(&base64_nopad(&digest));
    assert_eq!(fingerprint(&pk), want);
    // 32 bytes of hash are 43 base64 characters without padding.
    assert_eq!(want.len(), 7 + 43);
    assert_eq!(key_of_blob(&blob), Some(pk));
}

const CIPHER: &str = "chacha20-poly1305@openssh.com";

fn offer(kex: &[&str], host: &[&str], enc: &[&str], comp: &[&str]) -> Vec<u8> {
    client_kexinit(2, false, kex, host, enc, comp)
}

fn answered<'c>(cfg: &'c Config, env: &mut TestEnv, mut cl: Client) -> (Server<'c>, Client) {
    let mut srv = Server::new(cfg, env);
    exchange(&mut cl, &mut srv, env);
    (srv, cl)
}

/// The kernel's cookie, one algorithm of each kind, and strict key exchange.
#[test]
fn server_offers_one_of_each() {
    let cfg = config();
    let mut env = TestEnv::default();
    let mut srv = Server::new(&cfg, &mut env);
    let n = srv.backlog();
    srv.advance(n);
    let mut rx = crate::packet::Rx::new();
    rx.push(srv.pending());
    let p = rx.next().unwrap().unwrap();
    let mut r = Reader::new(&p);
    assert_eq!(r.u8(), Some(MSG_KEXINIT));
    assert_eq!(p[1..17], env.cookie.unwrap());
    r.skip(16).unwrap();
    let lists: Vec<Vec<u8>> = (0..10).map(|_| r.string().unwrap().to_vec()).collect();
    assert!(list_has(&lists[0], "curve25519-sha256"));
    assert!(list_has(&lists[0], "kex-strict-s-v00@openssh.com"));
    assert_eq!(lists[1], b"ssh-ed25519");
    assert_eq!(lists[2], CIPHER.as_bytes());
    assert_eq!(lists[3], CIPHER.as_bytes());
    assert_eq!(lists[6], b"none");
    assert_eq!(lists[7], b"none");
    assert_eq!(r.boolean(), Some(false));
    assert_eq!(r.u32(), Some(0));
    assert_eq!(r.remaining(), 0);
}

#[test]
fn common_algorithms_are_taken() {
    for ours in [
        // The libssh name of the same exchange.
        offer(&["curve25519-sha256@libssh.org"], &["ssh-ed25519"], &[CIPHER], &["none"]),
        // Many choices, ours among them, in OpenSSH's usual order.
        offer(
            &["sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "ecdh-sha2-nistp256"],
            &["ecdsa-sha2-nistp256", "ssh-ed25519", "rsa-sha2-512"],
            &["aes128-ctr", CIPHER],
            &["none", "zlib@openssh.com"],
        ),
    ] {
        let cfg = config();
        let mut env = TestEnv::default();
        let (srv, cl) = answered(&cfg, &mut env, Client::offering(false, ours));
        assert!(!srv.is_closed() && cl.session_id.is_some());
    }
}

#[test]
fn each_missing_algorithm_is_named() {
    for (ours, why) in [
        (offer(&["ecdh-sha2-nistp256"], &["ssh-ed25519"], &[CIPHER], &["none"]), "no common key exchange (curve25519-sha256 only)"),
        (offer(&["curve25519-sha256"], &["ssh-rsa", "rsa-sha2-512"], &[CIPHER], &["none"]), "no common host key algorithm (ssh-ed25519 only)"),
        (offer(&["curve25519-sha256"], &["ssh-ed25519"], &["aes128-ctr", "aes256-gcm@openssh.com"], &["none"]), "no common cipher (chacha20-poly1305@openssh.com only)"),
        (offer(&["curve25519-sha256"], &["ssh-ed25519"], &[CIPHER], &["zlib"]), "compression none is not offered"),
    ] {
        let cfg = config();
        let mut env = TestEnv::default();
        let (srv, cl) = answered(&cfg, &mut env, Client::offering(false, ours));
        assert!(srv.is_closed());
        assert_eq!(cl.disconnected, Some(DISCONNECT_KEY_EXCHANGE_FAILED), "{why}");
        assert_eq!(env.decisions.last().map(|d| d.why), Some(why));
    }
}

/// The byte before the last u32 says that a packet follows the KEXINIT.
fn follows(mut kexinit: Vec<u8>) -> Vec<u8> {
    let n = kexinit.len();
    kexinit[n - 5] = 1;
    kexinit
}

/// A client may send its ECDH_INIT behind its KEXINIT. Ours is not out yet.
/// **Canary.** Have `Runner::is_input_ready` ignore the KEXINIT we owe.
#[test]
fn right_guess_is_read() {
    for strict in [true, false] {
        let cfg = config();
        let mut env = TestEnv::default();
        let mut cl = Client::offering(strict, follows(good_kexinit(strict)));
        cl.guess();
        let (srv, cl) = answered(&cfg, &mut env, cl);
        assert!(!srv.is_closed() && cl.session_id.is_some(), "strict {strict}");
    }
}

#[test]
fn wrong_guess_is_dropped() {
    let ours = offer(&["ecdh-sha2-nistp256", "curve25519-sha256"], &["ssh-ed25519"], &[CIPHER], &["none"]);
    let cfg = config();
    let mut env = TestEnv::default();
    let mut cl = Client::offering(false, follows(ours));
    // A P-256 point is 65 bytes.
    let mut w = Writer::new(MSG_KEX_ECDH_INIT);
    w.string(&[4u8; 65]);
    cl.send(&w.buf);
    let (srv, cl) = answered(&cfg, &mut env, cl);
    assert!(!srv.is_closed() && cl.session_id.is_some());
}

#[test]
fn malformed_kexinit_ends_it() {
    let good = good_kexinit(false);
    for cut in [&good[..20], &good[..good.len() - 1]] {
        let cfg = config();
        let mut env = TestEnv::default();
        let (srv, cl) = answered(&cfg, &mut env, Client::offering(false, cut.to_vec()));
        assert!(srv.is_closed() && cl.session_id.is_none());
    }
}

/// The client hashes and derives with its own code. Over many secrets, some start with a high bit or a zero byte, where an mpint changes shape.
#[test]
fn many_exchanges_all_agree() {
    let cfg = config();
    let mut env = TestEnv::default();
    for _ in 0..300 {
        connected(&cfg, &mut env, true);
    }
}
