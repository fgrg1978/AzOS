// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! Host tests for `azos_crypto` and `azos_crng`.
//!
//! `Zeroable` is sealed: a type of a downstream crate cannot opt in to being wiped as all-zero bytes.
//!
//! ```compile_fail,E0277
//! #[derive(Clone, Copy)]
//! struct Own(u8);
//! unsafe impl azos_crng::Zeroable for Own {}
//! ```

#[cfg(test)]
#[macro_use]
#[path = "../../host_tool.rs"]
mod host_tool;

#[cfg(test)]
mod entropy_tests;

#[cfg(test)]
mod crng_tests;

#[cfg(test)]
mod rng_bench;

#[cfg(test)]
mod rng_tests;

#[cfg(test)]
mod seeded_word_tests;

#[cfg(test)]
mod sig_tests;

#[cfg(test)]
mod keyset_tests;

#[cfg(test)]
mod fuzz_entry;

#[cfg(test)]
mod keystore_tests;
#[cfg(test)]
mod hkdf_kat;

#[cfg(test)]
mod link_key_tests;

#[cfg(test)]
mod board_seed;

#[cfg(test)]
mod nic_mac;

#[cfg(test)]
mod placement;

#[cfg(test)]
mod breakglass_tests;

#[cfg(test)]
mod sha256_tests {
    use azos_crypto::sha256::{sha256, Sha256};

    fn hex_to_32(s: &str) -> [u8; 32] {
        assert_eq!(s.len(), 64, "expected 64 hex chars for 32 bytes");
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn nist_short_abc() {
        let want = hex_to_32(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        );
        assert_eq!(sha256(b"abc"), want);
    }

    #[test]
    fn empty_string() {
        let want = hex_to_32(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        );
        assert_eq!(sha256(b""), want);
    }

    // At 56 bytes the padding and length require a second block.
    #[test]
    fn nist_two_block_message() {
        let msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        let want = hex_to_32(
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        );
        assert_eq!(sha256(msg), want);
    }

    #[test]
    fn incremental_matches_one_shot() {
        let chunks: &[&[u8]] = &[b"the quick brown ", b"fox jumps over ", b"the lazy dog"];
        let mut h = Sha256::new();
        for c in chunks {
            h.update(c);
        }
        let incremental = h.finalize();

        let mut joined = Vec::new();
        for c in chunks {
            joined.extend_from_slice(c);
        }
        let one_shot = sha256(&joined);
        assert_eq!(incremental, one_shot);
    }

    #[test]
    fn one_megabyte_of_zeros() {
        let buf = vec![0u8; 1024 * 1024];
        let d = sha256(&buf);
        // Reference digest from OpenSSL.
        let want = hex_to_32(
            "30e14955ebf1352266dc2ff8067e68104607e750abb9d3b36582b8af909fcb58",
        );
        assert_eq!(d, want);
    }
}

#[cfg(test)]
mod aes128_tests {
    use azos_crypto::aes::{Aes128, AES_BLOCK_SIZE, AES_KEY_SIZE};

    fn hex_to_n<const N: usize>(s: &str) -> [u8; N] {
        assert_eq!(s.len(), N * 2);
        let mut out = [0u8; N];
        for i in 0..N {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn fips197_appendix_b_single_block() {
        let key:   [u8; AES_KEY_SIZE]   = hex_to_n("000102030405060708090a0b0c0d0e0f");
        let pt:    [u8; AES_BLOCK_SIZE] = hex_to_n("00112233445566778899aabbccddeeff");
        let want:  [u8; AES_BLOCK_SIZE] = hex_to_n("69c4e0d86a7b0430d8cdb78070b4c55a");
        let mut block = pt;
        Aes128::new(&key).encrypt_block(&mut block);
        assert_eq!(block, want);
    }

    #[test]
    fn ctr_round_trip_recovers_plaintext() {
        let key   = hex_to_n::<AES_KEY_SIZE>("2b7e151628aed2a6abf7158809cf4f3c");
        let nonce = hex_to_n::<12>("f0f1f2f3f4f5f6f7f8f9fafb");
        let plaintext = b"the quick brown fox jumps over the lazy dog \
                          which is exactly 64 bytes of test data here.";
        let mut buf = plaintext.to_vec();
        Aes128::new(&key).ctr_encrypt(&nonce, &mut buf).unwrap();
        assert_ne!(buf.as_slice(), plaintext);
        Aes128::new(&key).ctr_decrypt(&nonce, &mut buf).unwrap();
        assert_eq!(buf.as_slice(), plaintext);
    }

    #[test]
    fn ctr_self_inverse() {
        let key   = [0xAAu8; AES_KEY_SIZE];
        let nonce = [0x55u8; 12];
        let msg = [0xFFu8; 100];
        let mut buf = msg;
        let cipher = Aes128::new(&key);
        cipher.ctr_encrypt(&nonce, &mut buf).unwrap();
        cipher.ctr_encrypt(&nonce, &mut buf).unwrap();
        assert_eq!(buf, msg);
    }

    #[test]
    fn ctr_nonce_changes_keystream() {
        let key   = [0xAAu8; AES_KEY_SIZE];
        let nonce_a = [0x01u8; 12];
        let nonce_b = [0x02u8; 12];
        let cipher = Aes128::new(&key);
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        cipher.ctr_encrypt(&nonce_a, &mut a).unwrap();
        cipher.ctr_encrypt(&nonce_b, &mut b).unwrap();
        assert_ne!(a, b);
    }
}

#[cfg(test)]
mod x25519_tests {
    use azos_crypto::x25519::{x25519, x25519_pubkey, BASEPOINT};

    fn hex_to_32(s: &str) -> [u8; 32] {
        assert_eq!(s.len(), 64);
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn rfc7748_test_vector_1() {
        let scalar = hex_to_32(
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        );
        let u_in = hex_to_32(
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        );
        let want = hex_to_32(
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
        );
        assert_eq!(x25519(&scalar, &u_in), want);
    }

    #[test]
    fn rfc7748_test_vector_2() {
        let scalar = hex_to_32(
            "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
        );
        let u_in = hex_to_32(
            "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
        );
        let want = hex_to_32(
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
        );
        assert_eq!(x25519(&scalar, &u_in), want);
    }

    #[test]
    fn rfc7748_alice_keygen() {
        let alice_priv = hex_to_32(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        );
        let alice_pub_want = hex_to_32(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        );
        assert_eq!(x25519_pubkey(&alice_priv), alice_pub_want);
    }

    #[test]
    fn rfc7748_bob_keygen() {
        let bob_priv = hex_to_32(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        );
        let bob_pub_want = hex_to_32(
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
        );
        assert_eq!(x25519_pubkey(&bob_priv), bob_pub_want);
    }

    #[test]
    fn rfc7748_diffie_hellman_agreement() {
        let alice_priv = hex_to_32(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        );
        let bob_priv = hex_to_32(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        );
        let alice_pub = x25519_pubkey(&alice_priv);
        let bob_pub   = x25519_pubkey(&bob_priv);

        let shared_a = x25519(&alice_priv, &bob_pub);
        let shared_b = x25519(&bob_priv,   &alice_pub);
        assert_eq!(shared_a, shared_b);

        let shared_want = hex_to_32(
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
        );
        assert_eq!(shared_a, shared_want);
    }

    #[test]
    fn basepoint_is_nine_then_zeros() {
        assert_eq!(BASEPOINT[0], 9);
        assert_eq!(&BASEPOINT[1..], &[0u8; 31][..]);
    }
}

#[cfg(test)]
mod ed25519_tests {
    use azos_crypto::ed25519::{sig_verify, ED25519_PUBLIC_KEY_SIZE, ED25519_SIGNATURE_SIZE};

    fn hex_to<const N: usize>(s: &str) -> [u8; N] {
        assert_eq!(s.len(), N * 2);
        let mut out = [0u8; N];
        for i in 0..N {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    const RFC8032_TV1_PUBKEY: &str =
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const RFC8032_TV1_SIG: &str =
        "e5564300c360ac729086e2cc806e828a\
         84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46b\
         d25bf5f0595bbe24655141438e7a100b";

    const RFC8032_TV2_PUBKEY: &str =
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    const RFC8032_TV2_SIG: &str =
        "92a009a9f0d4cab8720e820b5f642540\
         a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c\
         387b2eaeb4302aeeb00d291612bb0c00";
    const RFC8032_TV2_MSG: u8 = 0x72;

    #[test]
    fn rfc8032_tv1_empty_message_verifies() {
        let pk:  [u8; ED25519_PUBLIC_KEY_SIZE] = hex_to(RFC8032_TV1_PUBKEY);
        let sig: [u8; ED25519_SIGNATURE_SIZE]  = hex_to(RFC8032_TV1_SIG);
        assert!(sig_verify(&pk, &sig, b""),
            "RFC 8032 §7.1 vector 1 must verify with the real Ed25519 \
             implementation. If this fails, sig_verify regressed to the \
             HMAC stub or ed25519-dalek was removed (#213).");
    }

    #[test]
    fn rfc8032_tv2_one_byte_message_verifies() {
        let pk:  [u8; ED25519_PUBLIC_KEY_SIZE] = hex_to(RFC8032_TV2_PUBKEY);
        let sig: [u8; ED25519_SIGNATURE_SIZE]  = hex_to(RFC8032_TV2_SIG);
        assert!(sig_verify(&pk, &sig, &[RFC8032_TV2_MSG]));
    }

    #[test]
    fn tampered_signature_rejected() {
        let pk:      [u8; ED25519_PUBLIC_KEY_SIZE] = hex_to(RFC8032_TV1_PUBKEY);
        let mut sig: [u8; ED25519_SIGNATURE_SIZE]  = hex_to(RFC8032_TV1_SIG);
        sig[0] ^= 1;
        assert!(!sig_verify(&pk, &sig, b""));
    }

    #[test]
    fn tampered_message_rejected() {
        let pk:  [u8; ED25519_PUBLIC_KEY_SIZE] = hex_to(RFC8032_TV2_PUBKEY);
        let sig: [u8; ED25519_SIGNATURE_SIZE]  = hex_to(RFC8032_TV2_SIG);
        assert!(!sig_verify(&pk, &sig, &[RFC8032_TV2_MSG ^ 1]));
    }

    #[test]
    fn tampered_pubkey_rejected() {
        let mut pk: [u8; ED25519_PUBLIC_KEY_SIZE] = hex_to(RFC8032_TV1_PUBKEY);
        let sig:    [u8; ED25519_SIGNATURE_SIZE]  = hex_to(RFC8032_TV1_SIG);
        pk[0] ^= 1;
        assert!(!sig_verify(&pk, &sig, b""));
    }

    #[test]
    fn oversized_firmware_rejected() {
        let pk = [0u8; ED25519_PUBLIC_KEY_SIZE];
        let sig = [0u8; ED25519_SIGNATURE_SIZE];
        // Firmware signatures cover the manifest tuple, so verification can bound the message size.
        let too_big = vec![0u8; azos_crypto::ed25519::MAX_VERIFY_MESSAGE_SIZE + 1];
        assert!(!sig_verify(&pk, &sig, &too_big));
    }

    #[test]
    fn malformed_pubkey_rejected() {
        let pk_zero = [0u8; ED25519_PUBLIC_KEY_SIZE];
        let sig:    [u8; ED25519_SIGNATURE_SIZE]  = hex_to(RFC8032_TV1_SIG);
        // A verifier may parse the zero encoding and still reject this signature.
        assert!(!sig_verify(&pk_zero, &sig, b""));
    }
}

#[cfg(test)]
mod dice;
