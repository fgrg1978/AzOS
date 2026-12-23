// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Entry of `tests/fuzz/crypto-fuzz` (`keyset_record`) and its replay in this suite: the key-set record
//! parser and chain replay (`azos_crypto::keyset`), run at every boot over the bytes the volume holds.

use azos_crypto::keyset::{wire_len, KeySet, RECORD_FIXED_LEN};

pub fn keyset_record(data: &[u8]) {
    if let Ok(n) = wire_len(data) {
        assert!(n >= RECORD_FIXED_LEN, "wire length {n}");
    }
    let Some((&mode, chain)) = data.split_first() else { return };
    let floor = u32::from(mode >> 4) << (mode & 15);
    let mut outcomes = 0usize;
    let r = KeySet::<4>::replay(&[7; 32], &[9; 32], chain, floor, |_| outcomes += 1);
    let applied = r.applied as usize;
    assert!(applied * RECORD_FIXED_LEN <= chain.len(), "more records applied than bytes");
    assert!(r.stopped.is_none_or(|(at, _)| at < chain.len()), "stopped past the chain");
    assert_eq!(outcomes, applied + usize::from(r.stopped.is_some()), "one outcome per record and per stop");
}

#[cfg(test)]
mod replay {
    use super::*;
    use azos_crypto::keyset::Refusal;

    const DIR: &str = env!("CARGO_MANIFEST_DIR");

    #[test]
    fn checked_in_records_replay_clean() {
        let n = azos_fuzz_replay::replay(DIR, "crypto", "keyset_record", keyset_record);
        assert!(n >= 6, "{n} inputs");
    }

    #[test]
    fn seeds_match_their_names() {
        let seeds = azos_fuzz_replay::inputs(DIR, "crypto", "keyset_record");
        let stop = |name: &str| {
            let b = &seeds.iter().find(|(p, _)| p.ends_with(name)).unwrap_or_else(|| panic!("no seed {name}")).1;
            KeySet::<4>::replay(&[7; 32], &[9; 32], &b[1..], 0, |_| {}).stopped.map(|(_, why)| why)
        };
        assert_eq!(stop("bad_magic"), Some(Refusal::Format));
        assert_eq!(stop("short_header"), Some(Refusal::Truncated));
        assert_eq!(stop("unknown_op"), Some(Refusal::Format));
        assert_eq!(stop("unknown_algorithm"), Some(Refusal::Algorithm));
        assert_eq!(stop("cut_signature"), Some(Refusal::Truncated));
        assert!(stop("add_unsigned").is_some(), "an unsigned record must stop the replay");
    }
}
