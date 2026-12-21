// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_crypto::aes as aes_src;
use azos_crypto::sha256 as sha256_src;

#[cfg(test)]
mod sha256_vectors {
    use super::sha256_src::sha256;

    /// FIPS 180-4.
    #[test]
    fn empty_input() {
        let d = sha256(b"");
        assert_eq!(format!("{:02x?}", d).replace(", ", "")[1..d.len()*2 + 1].to_string(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    #[test]
    fn abc_vector() {
        let d = sha256(b"abc");
        let hex: String = d.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn fips_two_block_vector() {
        let d = sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        let hex: String = d.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex,
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    }

    /// Long enough to exercise chunking.
    #[test]
    fn million_a_chars() {
        let big = vec![b'a'; 1_000_000];
        let d = sha256(&big);
        let hex: String = d.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex,
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }

    #[test]
    fn deterministic() {
        let a = sha256(b"deterministic check");
        let b = sha256(b"deterministic check");
        assert_eq!(a, b);
    }

    #[test]
    fn avalanche_one_bit() {
        let a = sha256(b"hello world");
        let b = sha256(b"hello world!");
        assert_ne!(a, b);
    }
}

#[cfg(test)]
mod aes_vectors {
    use super::aes_src;

    /// NIST FIPS-197 Appendix B, AES-128.
    #[test]
    fn aes128_fips_sample() {
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
            0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
        ];
        let pt: [u8; 16] = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d,
            0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34,
        ];
        let expected_ct: [u8; 16] = [
            0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb,
            0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a, 0x0b, 0x32,
        ];
        let mut block = pt;
        aes_src::Aes128::new(&key).encrypt_block(&mut block);
        assert_eq!(block, expected_ct, "FIPS-197 Appendix B AES-128 vector");
    }
}
