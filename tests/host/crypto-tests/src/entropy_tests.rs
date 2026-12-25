// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel entropy pool. `fill` writes nothing until credited bytes seed it.
//! Output moves on every fill, and a reseed changes what comes next.

use azos_crypto::hkdf::hmac_sha256;
use azos_crypto::entropy::{
    self, Pool, MAX_REQUEST_BYTES, RESEED_BYTES, SEED_BYTES,
    seed_file_encode, seed_file_decode, SEED_FILE_BYTES, SEED_FILE_SEED_BYTES,
    SeedLoad, SeedTail, seed_tail_check,
};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn seeded_pool(seed_byte: u8) -> Pool {
    let mut p = Pool::new();
    p.mix(&[seed_byte; SEED_BYTES], usize::MAX);
    assert!(p.seeded());
    p
}

/// RFC 4231 §4.2 and §4.3 (test cases 1 and 2), through the HMAC the DRBG shares with HKDF. Keys keep their natural length.
#[test]
fn hmac_matches_rfc4231() {
    assert_eq!(
        hmac_sha256(&[0x0b; 20], &[b"Hi There"]).to_vec(),
        hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
    assert_eq!(
        hmac_sha256(b"Jefe", &[b"what do ya ", b"want for nothing?"]).to_vec(),
        hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
}

/// HMAC_DRBG SHA-256, no reseed, no personalization, no additional input: entropy || nonce, then the second 1024-bit generate.
/// Bytes from an independent implementation of SP 800-90A §10.1.2.
#[test]
fn drbg_matches_an_independent_implementation() {
    let mut seed = hex("ca851911349384bffe89de1cbdc46e6831e44d34a4fb935ee285dd14b71a7488");
    seed.extend(hex("659ba96c601dc69fc902940805ec0ca8"));
    assert_eq!(seed.len(), SEED_BYTES);
    let mut p = Pool::new();
    p.mix(&seed, usize::MAX);
    let mut out = [0u8; 128];
    assert!(p.fill(&mut out));
    assert!(p.fill(&mut out));
    assert_eq!(out.to_vec(), hex(
        "e528e9abf2dece54d47c7e75e5fe302149f817ea9fb4bee6f4199697d04d5b89\
         d54fbb978a15b5c443c9ec21036d2460b6f73ebad0dc2aba6e624abf07745bc1\
         07694bb7547bb0995f70de25d6b29e2d3011bb19d27676c07162c8b5ccde0668\
         961df86803482cb37ed6d5c0bb8d50cf1f50d476aa0458bdaba806f48be9dcb8"));
}

/// Under `MixOnly` (the default of Kconfig `ENTROPY_RING3_FEED`) a feed leaves an unseeded pool unseeded. Under `Credit`, one seed's worth seeds it.
/// **Canary.** `ring3-feed-credit-canary` (every feed credited): the mix-only
/// pool is seeded.
#[test]
fn a_mix_only_feed_leaves_an_unseeded_pool_unseeded() {
    use azos_crypto::entropy::FeedCredit;
    let mut p = Pool::new();
    for _ in 0..64 {
        let feed = [0x5Au8; 64];
        p.mix(&feed, FeedCredit::MixOnly.credit(feed.len()));
    }
    assert!(!p.seeded(), "a mix-only feed seeded the pool");
    let mut q = Pool::new();
    let feed = [0x5Au8; SEED_BYTES];
    q.mix(&feed, FeedCredit::Credit.credit(feed.len()));
    assert!(q.seeded(), "a credited seed's worth did not seed the pool");
}

/// Uncredited input, or one credited byte short of a seed, leaves `fill` false and the buffer untouched.
#[test]
fn the_pool_is_unseeded_until_credited_bytes_are_mixed() {
    let mut p = Pool::new();
    let mut out = [0xAAu8; 32];
    assert!(!p.seeded());
    assert!(!p.fill(&mut out));
    p.mix(&[0x55; 4096], 0);
    assert!(!p.fill(&mut out), "uncredited input must not seed the pool");
    p.mix(&[0x11; SEED_BYTES - 1], usize::MAX);
    assert!(!p.fill(&mut out), "one credited byte short must not seed the pool");
    assert_eq!(out, [0xAAu8; 32], "an unseeded fill wrote into the buffer");
    p.mix(&[0x22], usize::MAX);
    assert!(p.fill(&mut out), "{SEED_BYTES} credited bytes, in two calls, must seed");
    assert_ne!(out, [0xAAu8; 32]);
}

/// Credit is a byte count, clamped to the input. Half of `2 * SEED_BYTES` (the Zkr ES16 rate) seeds. One byte short does not.
#[test]
fn a_partial_credit_counts_only_its_bytes() {
    let mut p = Pool::new();
    p.mix(&[0x33; 2 * SEED_BYTES], SEED_BYTES - 1);
    assert!(!p.seeded(), "{} credited bytes are short of a seed", SEED_BYTES - 1);
    p.mix(&[0x44; 2], 1);
    assert!(p.seeded(), "one more credited byte completes the seed");
    let mut q = Pool::new();
    q.mix(&[0x33; 2 * SEED_BYTES], SEED_BYTES);
    assert!(q.seeded());
}

/// The same rule on the kernel's global pool, the one consumers reach. The only test in this binary that touches it.
#[test]
fn the_global_pool_is_unseeded_until_mixed() {
    let mut out = [0u8; 16];
    assert!(!entropy::seeded());
    assert!(!entropy::fill(&mut out));
    assert_eq!(out, [0u8; 16]);
    let rotation = entropy::apply_persisted_seed(&record_with(7), true, |_| {
        assert!(!entropy::fill(&mut out), "the replacement is still being written");
        Err(())
    });
    assert_eq!(rotation.stored, Some(Err(())));
    assert!(!entropy::seeded());
    entropy::mix(&[0x42; SEED_BYTES], usize::MAX);
    assert!(entropy::seeded());
    assert!(entropy::fill(&mut out));
    assert_ne!(out, [0u8; 16]);
}

/// Consecutive fills differ, and so do pools seeded differently. A stuck generator would reuse the same DHCP xid and ephemeral key.
#[test]
fn fills_differ() {
    let mut p = seeded_pool(1);
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    assert!(p.fill(&mut a));
    assert!(p.fill(&mut b));
    assert_ne!(a, b, "two fills from one pool returned the same bytes");
    let mut q = seeded_pool(2);
    let mut c = [0u8; 32];
    assert!(q.fill(&mut c));
    let mut r = seeded_pool(1);
    let mut d = [0u8; 32];
    assert!(r.fill(&mut d));
    assert_ne!(a, c, "different seeds gave the same output");
    assert_eq!(a, d, "the same seed must give the same output (determinism)");
}

/// Credited input splits two pools that were in the same state. An uncredited mix splits them too, because it still enters the state.
#[test]
fn reseed_changes_output() {
    let (mut p, mut q) = (seeded_pool(7), seeded_pool(7));
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    assert!(p.fill(&mut a) && q.fill(&mut b));
    assert_eq!(a, b);
    q.mix(&[0x99; RESEED_BYTES], usize::MAX);
    assert!(p.fill(&mut a) && q.fill(&mut b));
    assert_ne!(a, b, "a credited reseed did not change the output");
    assert!(q.seeded());

    let (mut p, mut q) = (seeded_pool(8), seeded_pool(8));
    q.mix(b"mac 52:54:00:12:34:56", 0);
    assert!(p.fill(&mut a) && q.fill(&mut b));
    assert_ne!(a, b, "an uncredited mix did not change the output");
}

/// A fill longer than `MAX_REQUEST_BYTES` equals two consecutive generates from an identical pool, so the tail is new output, not leftover zeros.
#[test]
fn a_long_fill_is_split_into_requests() {
    let (mut p, mut q) = (seeded_pool(3), seeded_pool(3));
    let mut long = vec![0u8; MAX_REQUEST_BYTES + 100];
    let mut one = vec![0u8; MAX_REQUEST_BYTES];
    let mut next = [0u8; 100];
    assert!(p.fill(&mut long));
    assert!(q.fill(&mut one) && q.fill(&mut next));
    assert_eq!(&long[..MAX_REQUEST_BYTES], &one[..]);
    assert_eq!(&long[MAX_REQUEST_BYTES..], &next[..],
               "a long fill must be exactly consecutive generate requests");
    assert_ne!(&next[..], &one[..100], "the second request restarted the stream");
}

#[test]
fn seed_file_roundtrips() {
    let seed = [0x7Au8; SEED_FILE_SEED_BYTES];
    let mut buf = [0u8; SEED_FILE_BYTES];
    let n = seed_file_encode(&seed, &mut buf);
    assert_eq!(n, SEED_FILE_BYTES);
    assert_eq!(seed_file_decode(&buf), Some(seed));
}

#[test]
fn seed_file_survives_trailing_padding() {
    // On disk this is a 512-byte sector. Only the first SEED_FILE_BYTES count, so an exact-length decoder would reject a real read.
    let seed = [0x11u8; SEED_FILE_SEED_BYTES];
    let mut sector = [0xFFu8; 512];
    let n = seed_file_encode(&seed, &mut sector);
    assert_eq!(n, SEED_FILE_BYTES);
    assert_eq!(seed_file_decode(&sector), Some(seed));
}

/// A torn or absent write reads back as no seed, never as zero bytes credited as real entropy.
/// An all-zero sector, decoded with no tag check, would be a valid zero seed.
#[test]
fn an_unwritten_or_corrupt_sector_decodes_as_no_seed() {
    let erased = [0u8; 512];
    assert_eq!(seed_file_decode(&erased), None,
        "an erased sector must not decode as a valid (zero) seed");

    let seed = [0x22u8; SEED_FILE_SEED_BYTES];
    let mut buf = [0u8; SEED_FILE_BYTES];
    seed_file_encode(&seed, &mut buf);

    // Torn write: only the first half landed (power loss mid-sector-write).
    let mut torn = buf;
    torn[SEED_FILE_BYTES / 2..].fill(0);
    assert_eq!(seed_file_decode(&torn), None, "a torn write must not decode");

    // The tag covers the seed, not just magic and version.
    let mut flipped = buf;
    flipped[10] ^= 1;
    assert_eq!(seed_file_decode(&flipped), None,
        "the integrity tag must cover the seed bytes, not just the header");
}

#[test]
fn wrong_magic_or_version_is_rejected() {
    let seed = [0x33u8; SEED_FILE_SEED_BYTES];
    let mut buf = [0u8; SEED_FILE_BYTES];
    seed_file_encode(&seed, &mut buf);

    let mut bad_magic = buf;
    bad_magic[0] = b'X';
    assert_eq!(seed_file_decode(&bad_magic), None);

    let mut bad_version = buf;
    bad_version[4] = 2;
    assert_eq!(seed_file_decode(&bad_version), None);
}

fn record_with(seed_byte: u8) -> [u8; SEED_FILE_BYTES] {
    let mut rec = [0u8; SEED_FILE_BYTES];
    seed_file_encode(&[seed_byte; SEED_FILE_SEED_BYTES], &mut rec);
    rec
}

fn rotate(p: &mut Pool, sector: &[u8]) -> (SeedLoad, Option<[u8; SEED_FILE_BYTES]>) {
    let mut fresh = None;
    let r = p.apply_persisted_seed(sector, true, |record| {
        fresh = Some(record.try_into().unwrap());
        Ok(true)
    });
    (r.load, fresh)
}

#[test]
fn cloned_records_under_mix_only_seed_neither_boot() {
    let sector = record_with(7);
    for mut pool in [Pool::new(), Pool::new()] {
        let rotation = pool.apply_persisted_seed(&sector, false, |_| panic!("no eligible seed to write"));
        assert_eq!(rotation.load, SeedLoad::Stirred);
        assert!(!pool.seeded());
    }
}

#[test]
fn seed_credit_requires_a_confirmed_rewrite() {
    for stored in [Err(()), Ok(false), Ok(true)] {
        let mut pool = Pool::new();
        let seed = record_with(7);
        let rotation = pool.apply_persisted_seed(&seed, true, |replacement| {
            assert_ne!(replacement, &seed);
            stored
        });
        assert_eq!(rotation.stored, Some(stored));
        assert_eq!(pool.fill(&mut [0; 8]), stored == Ok(true));
    }
}

/// A persisted seed is wide enough to seed a pool by itself, which is why it is credited when it is the only source.
#[test]
fn a_persisted_seed_alone_seeds_an_unseeded_pool() {
    assert!(SEED_FILE_SEED_BYTES >= SEED_BYTES);
    let mut p = Pool::new();
    let mut sector = [0u8; 512];
    sector[..SEED_FILE_BYTES].copy_from_slice(&record_with(0x5A));
    let r = rotate(&mut p, &sector);
    assert_eq!(r.0, SeedLoad::Credited);
    assert!(p.seeded(), "the only source must be credited, or the pool never seeds");
    assert!(r.1.is_some());
}

/// Already seeded, the pool only stirs the file. Credit shows up only as the verdict and the seeded flag.
#[test]
fn a_seeded_pool_only_stirs_the_persisted_seed() {
    let mut p = seeded_pool(1);
    let mut sector = [0u8; 512];
    sector[..SEED_FILE_BYTES].copy_from_slice(&record_with(0x5A));
    let r = rotate(&mut p, &sector);
    assert_eq!(r.0, SeedLoad::Stirred);
    assert!(p.seeded());
}

#[test]
fn an_absent_or_corrupt_record_mixes_nothing_and_an_unseeded_pool_writes_nothing() {
    for sector in [[0u8; 512], [0xFFu8; 512]] {
        let mut p = Pool::new();
        let r = rotate(&mut p, &sector);
        assert_eq!(r.0, SeedLoad::Absent);
        assert!(!p.seeded(), "an erased sector must not seed the pool");
        assert!(r.1.is_none(), "an unseeded pool has nothing honest to write");
    }
    // A seeded pool with no file still writes a record. That is how the first boot provisions the volume.
    let mut p = seeded_pool(2);
    let r = rotate(&mut p, &[0u8; 512]);
    assert_eq!(r.0, SeedLoad::Absent);
    assert!(r.1.is_some());
}

/// Different seeds must change both the pool output and the replacement. A seed decoded but not mixed would leave them equal.
#[test]
fn the_persisted_seed_changes_the_pool_and_the_replacement() {
    let run = |b: u8| {
        let mut p = Pool::new();
        let mut sector = [0u8; 512];
        sector[..SEED_FILE_BYTES].copy_from_slice(&record_with(b));
        let r = rotate(&mut p, &sector);
        let mut out = [0u8; 32];
        assert!(p.fill(&mut out));
        (r.1.unwrap(), out)
    };
    let (rec_a, out_a) = run(0x01);
    let (rec_b, out_b) = run(0x02);
    assert_ne!(rec_a, rec_b);
    assert_ne!(out_a, out_b);
    let (rec_a2, out_a2) = run(0x01);
    assert_eq!((rec_a, out_a), (rec_a2, out_a2), "the same seed is deterministic");
}

#[test]
fn the_replacement_is_not_the_record_just_read_and_chains_forward() {
    let mut p = Pool::new();
    let first = record_with(0x77);
    let mut sector = [0u8; 512];
    sector[..SEED_FILE_BYTES].copy_from_slice(&first);
    let r1 = rotate(&mut p, &sector).1.unwrap();
    assert_ne!(r1, first);
    assert!(seed_file_decode(&r1).is_some(), "the replacement must be a valid record");

    let mut p2 = Pool::new();
    sector[..SEED_FILE_BYTES].copy_from_slice(&r1);
    let r2 = rotate(&mut p2, &sector).1.unwrap();
    assert_ne!(r2, r1);
    assert_ne!(r2, first);
}

#[test]
fn consumers_draw_something_other_than_the_stored_seed() {
    let mut p = Pool::new();
    let mut sector = [0u8; 512];
    sector[..SEED_FILE_BYTES].copy_from_slice(&record_with(0x31));
    let rec = rotate(&mut p, &sector).1.unwrap();
    let mut draw = [0u8; SEED_FILE_SEED_BYTES];
    assert!(p.fill(&mut draw));
    assert_ne!(&rec[5..5 + SEED_FILE_SEED_BYTES], &draw[..]);
}

fn fat32_sector0(tot32: u32) -> [u8; 512] {
    let mut s = [0u8; 512];
    s[11..13].copy_from_slice(&512u16.to_le_bytes());
    s[32..36].copy_from_slice(&tot32.to_le_bytes());
    s[510] = 0x55;
    s[511] = 0xAA;
    s
}

#[test]
fn tail_written_only_without_fs() {
    // The Makefile image: 65536-sector FAT32 volume + 8-sector tail.
    assert_eq!(seed_tail_check(65544, 8, 1, &[], &fat32_sector0(65536), &[]), SeedTail::Clear);
    // An image built without the headroom: the volume IS the whole medium.
    assert_eq!(seed_tail_check(65536, 8, 1, &[], &fat32_sector0(65536), &[]),
               SeedTail::FilesystemReaches);
    // One sector of overlap is still overlap.
    assert_eq!(seed_tail_check(65544, 8, 1, &[], &fat32_sector0(65537), &[]),
               SeedTail::FilesystemReaches);
    // Not a FAT32 boot sector and no table: no extent known.
    assert_eq!(seed_tail_check(65544, 8, 1, &[], &[0u8; 512], &[]), SeedTail::UnknownLayout);
    let mut fat16ish = fat32_sector0(65536);
    fat16ish[19..21].copy_from_slice(&100u16.to_le_bytes());
    assert_eq!(seed_tail_check(65544, 8, 1, &[], &fat16ish, &[]), SeedTail::UnknownLayout);
    // Partitioned medium: every partition must end before the tail.
    assert_eq!(seed_tail_check(100_000, 8, 1, &[(2048, 90_000)], &[], &[]), SeedTail::Clear);
    assert_eq!(seed_tail_check(100_000, 8, 1, &[(2048, 97_952)], &[], &[]),
               SeedTail::FilesystemReaches);
    assert_eq!(seed_tail_check(100_000, 8, 1, &[(2048, 1000), (50_000, 49_999)], &[], &[]),
               SeedTail::FilesystemReaches);
    assert_eq!(seed_tail_check(8, 8, 1, &[], &fat32_sector0(1), &[]), SeedTail::TooSmall);
}

/// A protective MBR: one `0xEE` entry covering the medium.
fn protective_mbr() -> [u8; 512] {
    let mut s = [0u8; 512];
    s[446 + 4] = 0xEE;
    s[510] = 0x55;
    s[511] = 0xAA;
    s
}

/// A primary GPT header naming `alternate` as its backup header's LBA.
fn gpt_header(alternate: u64) -> [u8; 512] {
    let mut s = [0u8; 512];
    s[0..8].copy_from_slice(b"EFI PART");
    s[24..32].copy_from_slice(&1u64.to_le_bytes());
    s[32..40].copy_from_slice(&alternate.to_le_bytes());
    s
}

/// A GPT laid out to the medium's end keeps its backup entry array and header in the last 33 sectors, past `LastUsableLBA`, so every partition ends before the tail and the extents alone say `Clear`.
/// The tail is usable only when that backup header sits below it.
/// **Canary.** Drop the protective-MBR arm of `seed_tail_check`: the first
/// assertion reads `Clear`.
#[test]
fn gpt_backup_keeps_tail_unwritten() {
    let cap = 100_000u64;
    // gdisk / Linux default: LastUsableLBA = cap - 34, backup header cap - 1.
    let parts = [(2048, cap - 34 - 2048 + 1)];
    assert_eq!(seed_tail_check(cap, 8, 1, &parts, &protective_mbr(), &gpt_header(cap - 1)),
               SeedTail::GptBackupReaches);
    // A GPT whose backup sits below the tail (a layout that leaves headroom).
    let parts = [(2048, 90_000)];
    assert_eq!(seed_tail_check(cap, 8, 1, &parts, &protective_mbr(), &gpt_header(cap - 9)),
               SeedTail::Clear);
    assert_eq!(seed_tail_check(cap, 8, 1, &parts, &protective_mbr(), &gpt_header(cap - 8)),
               SeedTail::GptBackupReaches);
    // A protective MBR without a readable header: no layout to trust.
    assert_eq!(seed_tail_check(cap, 8, 1, &parts, &protective_mbr(), &[]), SeedTail::UnknownLayout);
    assert_eq!(seed_tail_check(cap, 8, 1, &parts, &protective_mbr(), &[0u8; 512]), SeedTail::UnknownLayout);
    // An MBR medium is not looked at for a GPT header.
    let mut mbr = protective_mbr();
    mbr[446 + 4] = 0x0C;
    assert_eq!(seed_tail_check(cap, 8, 1, &parts, &mbr, &gpt_header(cap - 1)), SeedTail::Clear);
}

/// A disk of 4 KiB logical blocks: sectors stay 512 bytes, its GPT header counts blocks, and a bare volume says what it counts in.
///
/// **Canaries** (mutants `seed-tail-gpt-sectors`, `seed-tail-fat-sectors`): read as sectors, a backup table or a volume eight times
/// farther out looks clear of the tail.
#[test]
fn tail_check_on_4k_blocks() {
    let (cap, tail, block) = (800_000u64, 16u64, 8u64);
    let check = |parts: &[(u64, u64)], s0: &[u8], s1: &[u8]| seed_tail_check(cap, tail, block, parts, s0, s1);

    let parts = [(2048, 700_000)];
    assert_eq!(check(&parts, &protective_mbr(), &gpt_header(cap / block - 1)), SeedTail::GptBackupReaches);
    assert_eq!(check(&parts, &protective_mbr(), &gpt_header(cap / block - 2)), SeedTail::GptBackupReaches);
    assert_eq!(check(&parts, &protective_mbr(), &gpt_header(cap / block - 3)), SeedTail::Clear);
    // One sector into the tail, though not a whole block.
    assert_eq!(check(&[(2049, cap - tail - 2048)], &protective_mbr(), &gpt_header(90_000)), SeedTail::FilesystemReaches);

    let volume = |bytes: u16, total: u32| {
        let mut s = fat32_sector0(total);
        s[11..13].copy_from_slice(&bytes.to_le_bytes());
        s
    };
    let blocks = ((cap - tail) / block) as u32;
    assert_eq!(check(&[], &volume(4096, blocks), &[]), SeedTail::Clear);
    assert_eq!(check(&[], &volume(4096, blocks + 1), &[]), SeedTail::FilesystemReaches);
    assert_eq!(check(&[], &volume(512, (cap - tail) as u32), &[]), SeedTail::Clear);
    assert_eq!(check(&[], &volume(512, (cap - tail) as u32 + 1), &[]), SeedTail::FilesystemReaches);
    for odd in [0, 1, 511, 513, 1024, 2048] {
        assert_eq!(check(&[], &volume(odd, 1000), &[]), SeedTail::UnknownLayout, "{odd}");
    }
    // The same volume on a disk of 512-byte blocks.
    assert_eq!(seed_tail_check(cap, tail, 1, &[], &volume(4096, 1000), &[]), SeedTail::UnknownLayout);
}
