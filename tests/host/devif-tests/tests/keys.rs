// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Registry row, op table (`OP_MASK` and the register budget) and policy wire form of `Keys`.

use azos_devif::keys::{self, op, Credential, Policy, KEYS_ID, LOGIN_OPS, SIGNER_OPS};
use azos_devif::{by_key, by_name, key, parse_target, KeysIdl};
use azos_idl::{MsgDesc, Reader, Wire, Writer, MSG_VERSION};

/// **Canary.** Move the key, or give the row a resource: red.
#[test]
fn the_keys_row_is_registered_after_memctl_and_names_no_resource() {
    assert_eq!(key::KEYS, 25);
    assert_eq!(KEYS_ID.to_be_bytes(), *b"KEYS");
    let i = by_name("keys").expect("no row keys");
    assert_eq!((i.key, i.id), (key::KEYS, KEYS_ID));
    assert_eq!(by_key(key::KEYS).map(|x| x.name), Some("keys"));
    assert_eq!(parse_target("keys").map(|(i, b)| (i.name, b)), Some(("keys", 0)));
    assert!(parse_target("keys.0").is_none(), "one keystore per owner, the endpoint names no resource");
    assert_eq!(azos_devif::IFACES.iter().filter(|f| f.id == KEYS_ID).count(), 1);
}

/// **Canary.** Move a method in the trait without moving its constant: red.
#[test]
fn the_op_constants_are_the_traits_order() {
    let want = [
        ("generate", op::GENERATE),
        ("import", op::IMPORT),
        ("derive", op::DERIVE),
        ("public", op::PUBLIC),
        ("sign", op::SIGN),
        ("seal", op::SEAL),
        ("unseal", op::UNSEAL),
        ("wrap", op::WRAP),
        ("unwrap", op::UNWRAP),
        ("destroy", op::DESTROY),
        ("login", op::LOGIN),
        ("login_report", op::LOGIN_REPORT),
        ("login_grant", op::LOGIN_GRANT),
        ("login_drop", op::LOGIN_DROP),
        ("login_prove", op::LOGIN_PROVE),
        ("kex_cookie", op::KEX_COOKIE),
        ("sign_kex", op::SIGN_KEX),
        ("first_user", op::FIRST_USER),
        ("ssh_key", op::SSH_KEY),
        ("device_answer", op::DEVICE_ANSWER),
        ("login_confirm", op::LOGIN_CONFIRM),
    ];
    assert_eq!(KeysIdl::OPS.len(), want.len());
    for (name, n) in want {
        let o = KeysIdl::OPS.iter().find(|o| o.name == name).unwrap_or_else(|| panic!("no op {name}"));
        assert_eq!(u64::from(o.op), n, "{name}");
    }
}

/// **Canary.** Add an op to `SIGNER_OPS`: red.
#[test]
fn the_signer_mask_is_generate_public_and_sign() {
    let bit = |n: u64| 1u64 << n;
    assert_eq!(SIGNER_OPS, bit(op::GENERATE) | bit(op::PUBLIC) | bit(op::SIGN));
    assert_eq!(SIGNER_OPS.count_ones(), 3);
    for other in [op::IMPORT, op::DERIVE, op::SEAL, op::UNSEAL, op::WRAP, op::UNWRAP, op::DESTROY] {
        assert_eq!(SIGNER_OPS & bit(other), 0, "op {other}");
    }
}

/// Requests and replies fit eight words. The only capability entries are `sign`, `login_prove` and `sign_kex`, and each is the buffer.
/// **Canary.** Make `seal` take a second 32-byte block: the macro refuses the trait (it no longer fits), so this file does not build.
#[test]
fn only_buffer_ops_carry_caps() {
    for o in KeysIdl::OPS {
        assert!(o.req_words <= 8 && o.rep_words <= 8, "{}", o.name);
        assert_eq!(o.req_caps, u8::from(matches!(o.name, "sign" | "login_prove" | "sign_kex")).into(), "{}", o.name);
        assert_eq!(o.rep_caps, 0, "{}", o.name);
    }
    let by = |n: &str| KeysIdl::OPS.iter().find(|o| o.name == n).unwrap();
    // header + key + sealed block / status + outcome + sealed block.
    assert_eq!((by("unseal").req_words, by("seal").rep_words), (8, 8));
    assert_eq!((by("unwrap").req_words, by("wrap").rep_words), (8, 8));
}

/// `LOGIN_OPS` admits `login`, the making of the first user, the change of its SSH key, the answer about a device and the drop of a grant, and nothing else: it makes, uses, wraps and destroys no key.
/// **Canary.** Add an op to `LOGIN_OPS`: red.
#[test]
fn the_login_mask_is_login_alone() {
    assert_eq!(LOGIN_OPS, 1u64 << op::LOGIN | 1u64 << op::LOGIN_DROP | 1u64 << op::FIRST_USER | 1u64 << op::SSH_KEY | 1u64 << op::DEVICE_ANSWER);
    assert_eq!(LOGIN_OPS & SIGNER_OPS, 0, "the signer cannot log anyone in, the login service cannot sign");
    // header + the user's name (2 words) + the credential (4 words) = 7 words;
    // status + outcome + the root.
    let by = KeysIdl::OPS.iter().find(|o| o.name == "login").unwrap();
    assert_eq!((by.req_words, by.req_caps), (7, 0));
    let first = KeysIdl::OPS.iter().find(|o| o.name == "first_user").unwrap();
    assert_eq!((first.req_words, first.req_caps), (8, 0), "and the device's code");
}

/// The numbers kept for a program's secrets name no op, so a call with one ends `BadOp`, and no mask a topology grants holds them.
///
/// Mutants: `keys-secret-op-taken`, `keys-secret-op-granted`.
#[test]
fn kept_secret_ops_are_refused() {
    use azos_abi::reserved::secret_op::{FORGET, SAVE, USE};
    assert_eq!([SAVE, USE, FORGET], [op::DEVICE_ANSWER + 1, op::DEVICE_ANSWER + 2, op::DEVICE_ANSWER + 3]);
    for n in [SAVE, USE, FORGET] {
        assert!(KeysIdl::OPS.iter().all(|o| u64::from(o.op) != n), "op {n}");
        assert_eq!((LOGIN_OPS | SIGNER_OPS | keys::SSH_OPS) & 1 << n, 0, "op {n}");
    }
}

fn encode(p: &Policy) -> MsgDesc {
    let mut d = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
    let mut w = Writer::new(&mut d);
    p.put(&mut w);
    d.n_words = 2;
    d
}

#[test]
fn a_policy_round_trips() {
    let p = Policy {
        purpose: keys::purpose::WRAP,
        alg: 0xBEEF,
        envelope: keys::envelope::IMAGE,
        backend: keys::backend::VOLUME,
        wrappable: true,
        max_uses: 0xDEAD_BEEF,
        ttl_s: 0x1234_5678,
    };
    let d = encode(&p);
    let mut r = Reader::new(&d);
    assert_eq!(Policy::get(&mut r), p);
    assert!(r.finish().is_ok());
    // Each field alone moves one thing.
    for q in [
        Policy { purpose: 1, ..Policy::default() },
        Policy { alg: 1, ..Policy::default() },
        Policy { alg: 0x8000, ..Policy::default() },
        Policy { envelope: 1, ..Policy::default() },
        Policy { backend: 3, ..Policy::default() },
        Policy { wrappable: true, ..Policy::default() },
        Policy { max_uses: 1, ..Policy::default() },
        Policy { ttl_s: 1, ..Policy::default() },
    ] {
        let d = encode(&q);
        assert_eq!(Policy::get(&mut Reader::new(&d)), q);
        assert_ne!(d.words[..2], encode(&Policy::default()).words[..2]);
    }
}

#[test]
fn credential_round_trips_as_its_words() {
    let mut d = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
    let mut w = Writer::new(&mut d);
    Credential::take(&mut [1, 2, 3, 4]).put(&mut w);
    w.finish();
    assert_eq!((d.n_words, &d.words[..5]), (4, &[1, 2, 3, 4, 0][..]));
    assert_eq!(Credential::get(&mut Reader::new(&d)).words(), &[1, 2, 3, 4]);
}

/// Reads the bytes of a dropped value, which Miri rightly refuses: host runs only.
///
/// Mutants `credential-source-kept`, `credential-kept-on-drop`.
#[cfg(not(miri))]
#[test]
fn credential_leaves_no_copy() {
    let mut words = [0xa5a5; keys::BLOCK_WORDS];
    let mut c = std::mem::ManuallyDrop::new(Credential::take(&mut words));
    assert_eq!((words, c.words()), ([0; keys::BLOCK_WORDS], &[0xa5a5; keys::BLOCK_WORDS]));
    // SAFETY: dropped once; the bytes stay allocated in `c`, and every one of them is initialised.
    let left = unsafe {
        std::mem::ManuallyDrop::drop(&mut c);
        std::slice::from_raw_parts(&*c as *const Credential as *const u8, std::mem::size_of::<Credential>())
    };
    assert_eq!(left, [0; 8 * keys::BLOCK_WORDS]);
}

/// A reserved bit is malformed, not a policy the server would read as something else.
/// **Canary.** Stop failing the reader on the reserved bits: the cases below go green.
#[test]
fn reserved_bits_of_a_policy_are_malformed() {
    for (w0, w1) in [(1u64 << 25, 0u64), (1 << 31, 0), (0, 1 << 48), (0, 1 << 63), (0, u64::MAX)] {
        let mut d = MsgDesc { version: MSG_VERSION, n_words: 2, ..MsgDesc::default() };
        d.words[0] = w0;
        d.words[1] = w1;
        let mut r = Reader::new(&d);
        let _ = Policy::get(&mut r);
        assert!(r.finish().is_err(), "{w0:#x} {w1:#x}");
    }
}

/// The algorithm is bits 32..48 of the second word; a policy of the shape before it (those bits zero) reads as [`keys::alg::NONE`], which the server refuses.
/// Mutant: read the algorithm from bits 32..48 of the first word: the first assertion is red.
#[test]
fn the_algorithm_has_its_own_bits() {
    let mut d = MsgDesc { version: MSG_VERSION, n_words: 2, ..MsgDesc::default() };
    d.words[0] = u64::from(keys::purpose::SIGN) | 0x0001_0000_0000;
    d.words[1] = 7 | u64::from(keys::alg::ED25519) << 32;
    let mut r = Reader::new(&d);
    let p = Policy::get(&mut r);
    assert!(r.finish().is_ok());
    assert_eq!((p.alg, p.max_uses, p.ttl_s), (keys::alg::ED25519, 1, 7));
    d.words[1] = 7;
    assert_eq!(Policy::get(&mut Reader::new(&d)).alg, keys::alg::NONE);
}

/// Sizes follow the algorithm: a signature and a public key have their algorithm's lengths, and the buffers the longest served.
#[test]
fn sizes_follow_the_algorithm() {
    use keys::alg;
    assert_eq!((alg::sig_bytes(alg::ED25519), alg::public_bytes(alg::ED25519)), (64, 32));
    for id in [alg::NONE, alg::ML_DSA_65, alg::SLH_DSA_SHA2_128S, alg::SIV_CHACHA20_HMAC_SHA256, alg::HKDF_SHA256, 0xFFFF] {
        assert_eq!((alg::sig_bytes(id), alg::public_bytes(id)), (0, 0), "{id:#x}");
    }
    let most = |f: fn(u16) -> usize| alg::SERVED.into_iter().map(f).max().unwrap();
    assert_eq!((keys::SIG_MAX, keys::PUBLIC_MAX), (most(alg::sig_bytes), most(alg::public_bytes)));
    assert_eq!(keys::PUBLIC_WORDS * 8, keys::PUBLIC_MAX.next_multiple_of(8));
    assert!(keys::SIGN_BUF_MIN >= keys::SIG_MAX && keys::SIGN_BUF_MIN >= keys::SIGN_MSG_MAX);
    assert!(!alg::SERVED.contains(&alg::NONE) && !alg::SERVED.contains(&alg::ML_DSA_65));
}
