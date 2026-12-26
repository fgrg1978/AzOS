// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Expected values come from NVMe 1.4 field layouts, not the code under test.

#![cfg(test)]

use azos_nvme::*;


#[test]
fn cap_decode_fields() {
    // MQES=0x3ff, CQR=1, TO=20, DSTRD=3, CSS bit 0, MPSMIN=0, MPSMAX=4.
    let raw: u64 = 0x3ff | 1 << 16 | 20 << 24 | 3 << 32 | 1 << 37 | 4 << 52;
    let c = decode_cap(raw);
    assert_eq!(c.max_queue_entries, 0x400);
    assert!(c.contiguous_required);
    assert_eq!(c.ready_timeout_ms, 10_000);
    assert_eq!(c.dstrd, 3);
    assert!(c.nvm_command_set);
    assert_eq!((c.mps_min_shift, c.mps_max_shift), (12, 16));
    assert!(!c.weighted && decode_cap(raw | 1 << 17).weighted && !decode_cap(raw | 1 << 18).weighted, "AMS bit 17, not the vendor's 18");
}

#[test]
fn cap_zero_means_one_entry() {
    let c = decode_cap(0);
    assert_eq!(c.max_queue_entries, 1);
    assert!(!c.nvm_command_set);
    assert_eq!(c.ready_timeout_ms, 0);
}

#[test]
fn cc_and_aqa_values() {
    // EN | IOSQES=6 << 16 | IOCQES=4 << 20 (3.1.5)
    assert_eq!(cc_enable(), 0x0046_0001);
    // ASQS = 31, ACQS = 15 (3.1.8)
    assert_eq!(aqa(32, 16), 0x000f_001f);
    assert_eq!(aqa(2, 2), 0x0001_0001);
}

#[test]
fn doorbell_offsets_default_stride() {
    // 3.1.10 with DSTRD 0: 4 bytes apart, SQ then CQ per queue.
    assert_eq!(doorbell_offset(0, false, 0), 0x1000);
    assert_eq!(doorbell_offset(0, true, 0), 0x1004);
    assert_eq!(doorbell_offset(1, false, 0), 0x1008);
    assert_eq!(doorbell_offset(1, true, 0), 0x100c);
    assert_eq!(doorbell_offset(5, true, 0), 0x1000 + 11 * 4);
}

#[test]
fn doorbell_offsets_wide_stride() {
    // DSTRD 2: 16 bytes apart.
    assert_eq!(doorbell_offset(1, false, 2), 0x1000 + 2 * 16);
    assert_eq!(doorbell_offset(1, true, 2), 0x1000 + 3 * 16);
    assert_eq!(doorbell_offset(0, true, 5), 0x1000 + 128);
}


#[test]
fn ring_next_wraps() {
    assert_eq!(ring_next(0, 4), 1);
    assert_eq!(ring_next(2, 4), 3);
    assert_eq!(ring_next(3, 4), 0);
    assert_eq!(ring_next(0, 1), 0);
}

#[test]
fn sq_full_leaves_one_slot() {
    assert!(!sq_full(0, 0, 4), "empty is not full");
    assert!(!sq_full(0, 2, 4));
    assert!(sq_full(0, 3, 4), "3 queued of 4 slots is full");
    assert!(sq_full(2, 1, 4), "wrapped: tail 1 behind head 2");
    assert!(!sq_full(2, 0, 4));
}

#[test]
fn sq_used_counts_across_wrap() {
    assert_eq!(sq_used(0, 0, 8), 0);
    assert_eq!(sq_used(2, 5, 8), 3);
    assert_eq!(sq_used(6, 1, 8), 3);
}


/// Entries carry the controller’s lap phase; memory starts zeroed.
struct FakeCq {
    entries: Vec<Cqe>,
    post_at: u16,
    post_phase: bool,
}

impl FakeCq {
    fn new(depth: u16) -> Self {
        FakeCq { entries: vec![Cqe::default(); depth as usize], post_at: 0, post_phase: true }
    }
    fn post(&mut self, cid: u16, sq_head: u16) {
        let depth = self.entries.len() as u16;
        self.entries[self.post_at as usize] = Cqe {
            dw0: 0,
            dw1: 0,
            dw2: sq_head as u32 | 1 << 16,
            dw3: cid as u32 | (self.post_phase as u32) << 16,
        };
        self.post_at += 1;
        if self.post_at == depth {
            self.post_at = 0;
            self.post_phase = !self.post_phase;
        }
    }
}

fn reap(cq: &FakeCq, cur: &mut CqCursor, out: &mut Vec<u16>) {
    let depth = cq.entries.len() as u16;
    // At most one lap per call: a cursor that mistakes stale entries for new
    // ones must fail the test, not spin.
    for _ in 0..depth {
        if !cqe_is_new(&cq.entries[cur.head as usize], cur.phase) {
            break;
        }
        out.push(cq.entries[cur.head as usize].cid());
        cur.advance(depth);
    }
}

#[test]
fn zeroed_queue_no_new_entry() {
    let cq = FakeCq::new(4);
    let cur = CqCursor::new();
    assert!(!cqe_is_new(&cq.entries[0], cur.phase));
}

#[test]
fn cursor_phase_over_three_laps() {
    let depth = 4u16;
    let mut cq = FakeCq::new(depth);
    let mut cur = CqCursor::new();
    let mut seen = Vec::new();
    // Stale entries from the previous lap must not be read again.
    let mut cid = 100u16;
    for _ in 0..14 {
        cq.post(cid, 0);
        cid += 1;
        let mut got = Vec::new();
        reap(&cq, &mut cur, &mut got);
        assert_eq!(got.len(), 1, "exactly the one new entry at cid {cid}");
        seen.extend(got);
    }
    assert_eq!(seen, (100..114).collect::<Vec<u16>>());
    assert_eq!(cur.head, 14 % 4);
}

#[test]
fn cursor_reaps_burst_across_wrap() {
    let mut cq = FakeCq::new(4);
    let mut cur = CqCursor::new();
    let mut out = Vec::new();
    for c in 0..3 { cq.post(c, 0); }
    reap(&cq, &mut cur, &mut out);
    assert_eq!(out, vec![0, 1, 2]);
    for c in 3..6 { cq.post(c, 0); }
    reap(&cq, &mut cur, &mut out);
    assert_eq!(out, vec![0, 1, 2, 3, 4, 5]);
    assert_eq!(cur, CqCursor { head: 2, phase: false });
}


#[test]
fn cqe_fields() {
    // SC=0x02, SCT=1 -> status 0x102; DNR set; CID 0x1234; P=1 (4.6.1).
    let dw3 = 0x1234 | 1 << 16 | (0x102u32) << 17 | 1 << 31;
    let c = Cqe { dw0: 7, dw1: 0, dw2: 5 | 3 << 16, dw3 };
    assert_eq!(c.cid(), 0x1234);
    assert!(c.phase());
    assert_eq!(c.status(), 0x102);
    assert_eq!(status_type(c.status()), 1);
    assert_eq!(status_code(c.status()), 2);
    assert!(!c.is_success());
    assert!(c.do_not_retry());
    assert_eq!(c.sq_head(), 5);
    assert_eq!(c.sq_id(), 3);
}

#[test]
fn cqe_success() {
    let c = Cqe { dw3: 9 | 1 << 16, ..Cqe::default() };
    assert!(c.is_success());
    assert!(!c.do_not_retry());
}


#[test]
fn read_encoding() {
    let s = read_write(0x0102, 1, false, 0x1_2345_6789, 8, 0xaaaa_bbbb_cccc_d000, 0x1_0000_2000);
    let d = s.0;
    assert_eq!(d[0], 0x0102_0002, "opcode 2 (read), CID in 31:16, FUSE/PSDT 0");
    assert_eq!(d[1], 1);
    assert_eq!((d[6], d[7]), (0xcccc_d000, 0xaaaa_bbbb));
    assert_eq!((d[8], d[9]), (0x0000_2000, 1));
    assert_eq!((d[10], d[11]), (0x2345_6789, 1));
    assert_eq!(d[12], 7, "NLB is 0-based: 8 sectors -> 7");
    assert_eq!(s.opcode(), OP_NVM_READ);
    assert_eq!(s.cid(), 0x0102);
    assert_eq!(s.prp1(), 0xaaaa_bbbb_cccc_d000);
    assert_eq!(s.prp2(), 0x1_0000_2000);
    assert_eq!(s.slba(), 0x1_2345_6789);
    assert_eq!(s.nlb_field(), 7);
}

#[test]
fn write_encoding_and_max_count() {
    let s = read_write(3, 1, true, 0, 65536, 0x1000, 0);
    assert_eq!(s.opcode(), OP_NVM_WRITE);
    assert_eq!(s.0[12], 0xffff, "65536 sectors -> NLB 0xffff");
    let one = read_write(3, 1, true, 0, 1, 0x1000, 0);
    assert_eq!(one.0[12], 0, "one sector -> NLB 0");
}

#[test]
fn flush_encoding() {
    let s = flush(9, 1);
    assert_eq!(s.0[0], 9 << 16, "flush is opcode 0");
    assert_eq!(s.0[1], 1);
    assert!(s.0[2..].iter().all(|&d| d == 0));
}

/// FUA is CDW12 bit 30 and nothing else moves (the block count is below it).
#[test]
fn fua_sets_only_cdw12_bit30() {
    let w = read_write(3, 1, true, 0x1_0000_0002, 8, 0x1000, 0);
    let f = with_fua(w);
    assert_eq!(f.0[12], w.0[12] | 1 << 30);
    assert_eq!(f.0[12] & 0xffff, 7, "NLB intact");
    for i in (0..16).filter(|&i| i != 12) {
        assert_eq!(f.0[i], w.0[i], "dword {i}");
    }
}

#[test]
fn dataset_management_deallocate_encoding() {
    let s = dataset_management_deallocate(5, 1, 3, 0x8000_3000);
    assert_eq!(s.opcode(), OP_NVM_DSM);
    assert_eq!((s.cid(), s.nsid()), (5, 1));
    assert_eq!(s.prp1(), 0x8000_3000);
    assert_eq!(s.prp2(), 0);
    assert_eq!(s.0[10], 2, "NR is 0-based");
    assert_eq!(s.0[11], 4, "AD only");
    let r = dsm_range(0x1_0000_0010, 0x400);
    assert_eq!(&r[0..4], &[0, 0, 0, 0], "no context attributes");
    assert_eq!(u32::from_le_bytes([r[4], r[5], r[6], r[7]]), 0x400);
    assert_eq!(u64::from_le_bytes(r[8..16].try_into().unwrap()), 0x1_0000_0010);
}

#[test]
fn identify_encoding() {
    let s = identify(1, 0, CNS_CONTROLLER, 0x8000_1000);
    assert_eq!(s.0[0], 1 << 16 | 0x06);
    assert_eq!(s.0[10], 1);
    assert_eq!(s.prp1(), 0x8000_1000);
    let n = identify(2, 1, CNS_NAMESPACE, 0x8000_2000);
    assert_eq!((n.0[1], n.0[10]), (1, 0));
}

#[test]
fn queue_creation_encoding() {
    // 5.4: CDW10 = QSIZE (0-based) << 16 | QID; CDW11 CQ: IV << 16 | IEN << 1 | PC.
    let cq = create_io_cq(4, 1, 32, 0x9000, 1, true);
    assert_eq!(cq.0[0], 4 << 16 | 0x05);
    assert_eq!(cq.0[10], 31 << 16 | 1);
    assert_eq!(cq.0[11], 1 << 16 | 1 << 1 | 1);
    assert_eq!(cq.prp1(), 0x9000);
    let polled = create_io_cq(4, 1, 32, 0x9000, 0, false);
    assert_eq!(polled.0[11], 1, "polled: PC only");
    // 5.5: CDW11 SQ: CQID << 16 | QPRIO << 1 | PC.
    let sq = create_io_sq(5, 1, 32, 0xa000, 1);
    assert_eq!(sq.0[0], 5 << 16 | 0x01);
    assert_eq!(sq.0[10], 31 << 16 | 1);
    assert_eq!(sq.0[11], 1 << 16 | 1);
    assert_eq!(sq.prp1(), 0xa000);
    // QPRIO 2:1: 00b urgent, 10b medium. CC.AMS 13:11.
    assert_eq!((sq.at_priority(QueuePriority::Urgent), sq.at_priority(QueuePriority::Medium).0[11]), (sq, 1 << 16 | 0b10 << 1 | 1));
    assert_eq!(cc_enable() | CC_AMS_WEIGHTED, 0x0046_0801);
}

#[test]
fn delete_and_features_encoding() {
    assert_eq!(delete_io_sq(1, 1).0[0], 1 << 16);
    assert_eq!(delete_io_sq(1, 1).0[10], 1);
    assert_eq!(delete_io_cq(1, 1).0[0], 1 << 16 | 0x04);
    // 5.21.1.7: NCQR << 16 | NSQR, both 0-based.
    let f = set_number_of_queues(2, 4, 2);
    assert_eq!(f.0[0], 2 << 16 | 0x09);
    assert_eq!(f.0[10], 0x07);
    assert_eq!(f.0[11], 1 << 16 | 3);
}

#[test]
fn sqe_little_endian_dwords() {
    let s = read_write(0x0102, 1, false, 0x1122_3344_5566_7788, 1, 0xdead_beef_0000_1000, 0);
    let b = s.to_bytes();
    assert_eq!(&b[0..4], &[0x02, 0x00, 0x02, 0x01]);
    assert_eq!(&b[24..32], &0xdead_beef_0000_1000u64.to_le_bytes(), "PRP1 at bytes 24..32");
    assert_eq!(&b[40..48], &0x1122_3344_5566_7788u64.to_le_bytes(), "SLBA at bytes 40..48");
    assert_eq!(b.len(), SQE_BYTES);
}


fn pages(n: usize) -> Vec<u64> {
    // Deliberately scattered: PRP pages need not be contiguous.
    (0..n).map(|i| 0x8000_0000 + ((n - i) as u64) * 0x3000).collect()
}

#[test]
fn pages_spanned_cases() {
    assert_eq!(pages_spanned(0, 0), 0);
    assert_eq!(pages_spanned(0, 1), 1);
    assert_eq!(pages_spanned(0, 4096), 1);
    assert_eq!(pages_spanned(0, 4097), 2);
    assert_eq!(pages_spanned(0xe00, 0x400), 2);
    assert_eq!(pages_spanned(0xe00, 0x200), 1);
    assert_eq!(pages_spanned(0, 32 * 1024), 8);
}

#[test]
fn prp_one_page_no_prp2() {
    let p = pages(1);
    let mut list = [0u64; 8];
    assert_eq!(build_prps(&p, 0x200, 512, 0xdead000, &mut list), Ok((p[0] + 0x200, 0)));
    assert_eq!(list, [0; 8], "no list written");
}

#[test]
fn prp_two_pages_second_prp2() {
    let p = pages(2);
    let mut list = [0u64; 8];
    assert_eq!(build_prps(&p, 0xe00, 0x400, 0xdead000, &mut list), Ok((p[0] + 0xe00, p[1])));
    assert_eq!(list, [0; 8], "two pages need no list");
}

#[test]
fn prp_many_pages_use_list() {
    let p = pages(8);
    let mut list = [0u64; 16];
    let (prp1, prp2) = build_prps(&p, 0, 32 * 1024, 0xdead000, &mut list).unwrap();
    assert_eq!(prp1, p[0]);
    assert_eq!(prp2, 0xdead000, "PRP2 names the list, not a data page");
    assert_eq!(&list[..7], &p[1..8], "the list holds pages 1..8 in order");
    assert_eq!(list[7], 0);
}

#[test]
fn prp_partial_last_page_counts() {
    let p = pages(3);
    let mut list = [0u64; 4];
    let (_, prp2) = build_prps(&p, 0, 2 * 4096 + 1, 0xbeef000, &mut list).unwrap();
    assert_eq!(prp2, 0xbeef000);
    assert_eq!(&list[..2], &p[1..3]);
}

#[test]
fn prp_rejects_bad_shapes() {
    let p = pages(4);
    let mut list = [0u64; 2];
    assert_eq!(build_prps(&p, 0, 0, 0, &mut list), Err(PrpError::BadShape));
    assert_eq!(build_prps(&p, 4096, 16, 0, &mut list), Err(PrpError::BadShape));
    assert_eq!(build_prps(&p[..1], 0, 8192, 0, &mut list), Err(PrpError::BadShape));
    assert_eq!(build_prps(&p, 0, 4 * 4096, 0, &mut list), Err(PrpError::ListTooSmall));
    let mut bad = pages(3);
    bad[2] += 8;
    assert_eq!(build_prps(&bad, 0, 3 * 4096, 0, &mut [0u64; 4]), Err(PrpError::Unaligned));
    assert_eq!(prp_list_entries(1), 0);
    assert_eq!(prp_list_entries(2), 0);
    assert_eq!(prp_list_entries(8), 7);
}


#[test]
fn controller_decode() {
    let mut id = [0u8; 4096];
    id[516..520].copy_from_slice(&3u32.to_le_bytes());
    id[77] = 5;
    id[525] = 1;
    let c = decode_controller(&id);
    assert_eq!(c, Controller { namespaces: 3, mdts: 5, volatile_write_cache: true, dataset_management: false, rtd3e_us: 0, abort_limit: 0 });
    id[258] = 3;
    assert_eq!(decode_controller(&id).abort_limit, 3, "ACL is byte 258");
    id[88..92].copy_from_slice(&8_000_000u32.to_le_bytes());
    assert_eq!(decode_controller(&id).rtd3e_us, 8_000_000, "RTD3E is bytes 91:88, little-endian");
    id[520] = 1 << 2;
    assert!(decode_controller(&id).dataset_management, "ONCS bit 2");
    id[520] = !(1 << 2);
    assert!(!decode_controller(&id).dataset_management, "any other ONCS bit is not DSM");
    assert_eq!(mdts_max_sectors(5), 256, "8 sectors << 5 = 128 KiB");
    assert_eq!(mdts_max_sectors(0), u32::MAX);
    id[525] = 0;
    assert!(!decode_controller(&id).volatile_write_cache);
}

/// SN is bytes 23:04 of Identify Controller, NGUID 119:104 and EUI64 127:120 of Identify Namespace.
#[test]
fn disk_identity_fields() {
    let mut id = [0u8; 4096];
    id[3] = b'x';
    id[4..24].copy_from_slice(b"S5XX1234            ");
    id[24] = b'M';
    assert_eq!(&serial_number(&id), b"S5XX1234            ");
    let mut id = [0xFFu8; 4096];
    id[104..120].copy_from_slice(&[7; 16]);
    id[120..128].copy_from_slice(&[9; 8]);
    assert_eq!(namespace_ids(&id), ([7; 16], [9; 8]));
}

/// Mutants `nvme-identity-serial-alone`, `nvme-identity-any-serial`.
#[test]
fn identity_is_all_of_it() {
    let mut page = [0u8; 4096];
    page[0..8].copy_from_slice(&0x2_0000u64.to_le_bytes());
    page[128..132].copy_from_slice(&(9u32 << 16).to_le_bytes());
    page[132..136].copy_from_slice(&(12u32 << 16).to_le_bytes());
    let of = |serial: &[u8; 20], page: &[u8; 4096]| Identity::of(*serial, namespace_ids(page), decode_namespace(page));
    let was = of(b"S5XX1234            ", &page);
    assert_eq!(was, of(b"S5XX1234            ", &page));
    assert_ne!(was, of(b"S5XX1235            ", &page));
    // The size, the format, the NGUID and the EUI-64.
    for at in [0, 26, 104, 120] {
        let mut other = page;
        other[at] ^= 1;
        assert_ne!(was, of(b"S5XX1234            ", &other), "byte {at}");
    }
}

/// What a reset reads again is enough for the last of the 64 formats.
#[test]
fn identity_fits_its_bytes() {
    let mut page = [0u8; 4096];
    page[26] = 0b0110_1111;
    page[380..384].copy_from_slice(&(12u32 << 16).to_le_bytes());
    let head: [u8; IDENTITY_BYTES] = core::array::from_fn(|i| page[i]);
    assert_eq!(decode_namespace(&head), decode_namespace(&page));
    assert_eq!(decode_namespace(&head).lba_shift, 12);
}

/// Every field comes from one copy of the page: the controller can write the page again while it is decoded.
#[test]
fn identify_answer_is_a_copy() {
    let src = include_str!("../../../../crates/drivers/block/src/nvme.rs");
    let identify = &src[src.find("fn identify<").expect("identify")..src.find("fn same_disk(").expect("same_disk")];
    assert!(identify.contains("copy_nonoverlapping(va as *const u8, out.as_mut_ptr(), N)"));
    assert!(!identify.contains("&*("));
    assert_eq!(src.matches("proto::namespace_ids(").count(), 2, "once at bring-up, once after a reset");
    assert_eq!(src.matches("proto::decode_namespace(").count(), 2);
}

/// After a reset the disk is looked at before it has a queue for the commands that wait.
/// Mutant `nvme-reset-any-disk`.
#[test]
fn reset_looks_which_disk() {
    let src = include_str!("../../../../crates/drivers/block/src/nvme.rs");
    let again = &src[src.find("fn bring_up_again(").expect("the reset")..];
    let at = |what: &str| again.find(what).unwrap_or_else(|| panic!("no {what}"));
    assert!(at("wait_ready(a.bar, true,") < at("if !a.same_disk()? {") && at("if !a.same_disk()? {") < at("proto::create_io_cq("));
}

#[test]
fn namespace_uses_formatted_lbaf() {
    let mut id = [0u8; 4096];
    id[0..8].copy_from_slice(&0x2_0000u64.to_le_bytes());
    // Format 0: 512 B (LBADS 9); format 1: 4096 B + 8 B metadata. FLBAS selects 1.
    id[128..132].copy_from_slice(&(9u32 << 16).to_le_bytes());
    id[132..136].copy_from_slice(&(12u32 << 16 | 8).to_le_bytes());
    id[26] = 1;
    let n = decode_namespace(&id);
    assert_eq!(n, Namespace { blocks: 0x2_0000, lba_shift: 12, flbas: 1, metadata_bytes: 8 });
    id[26] = 0;
    assert_eq!(decode_namespace(&id).lba_shift, 9);
}

/// Capacity is counted in 512-byte sectors, and no word of the device overflows or panics.
#[test]
fn namespace_capacity_is_in_sectors_and_an_odd_format_is_refused() {
    let ns = |blocks, lba_shift, metadata_bytes| Namespace { blocks, lba_shift, flbas: 0, metadata_bytes }.sectors();
    assert_eq!(ns(100, 9, 0), Some(100));
    assert_eq!(ns(100, 12, 0), Some(800));
    assert_eq!(ns(100, 12, 8), None, "metadata");
    assert_eq!(ns(0, 12, 0), None, "empty");
    assert_eq!(ns(u64::MAX / 4, 12, 0), None, "more sectors than a u64");
    for shift in [0, 8, 13, 64, 255] {
        assert_eq!(ns(100, shift, 0), None, "2^{shift} B");
    }
}

/// Mutation: answer 1 whatever the list says.
#[test]
fn the_first_active_namespace_is_the_one_the_list_names() {
    let list = |ids: &[u32]| {
        let mut l = [0u8; 4096];
        for (i, id) in ids.iter().enumerate() {
            l[4 * i..4 * i + 4].copy_from_slice(&id.to_le_bytes());
        }
        l
    };
    assert_eq!(first_namespace(&list(&[3, 7]), 8), Some(3));
    assert_eq!(first_namespace(&list(&[1]), 1), Some(1));
    assert_eq!(first_namespace(&list(&[]), 8), None);
    assert_eq!(first_namespace(&list(&[9]), 8), None, "above NN");
    assert_eq!(first_namespace(&list(&[u32::MAX]), u32::MAX), None, "the broadcast ID");
    let s = identify(5, 0, CNS_ACTIVE_NAMESPACES, 0x8000_1000);
    assert_eq!((s.0[1], s.0[10]), (0, 2));
}

#[test]
fn granted_queues_zero_based() {
    assert_eq!(granted_queues(0x0001_0003), (4, 2));
    assert_eq!(granted_queues(0), (1, 1));
}


/// NVMe §7.6.2: write CC.SHN = 01b without changing other CC fields (including EN). Only CSTS.SHST = 10b completes shutdown.
/// Canary: use `CC_SHN_NORMAL = 0b10 << 14` or `CSTS_SHST_COMPLETE = 0b01 << 2` to fail this test.
#[test]
fn shutdown_notify_status_encodings() {
    let en = cc_enable();
    assert_eq!(cc_shutdown(en), en | 1 << 14);
    assert_eq!(cc_shutdown(en) & CC_EN, CC_EN, "the controller stays enabled");
    assert_eq!(cc_shutdown(en | 0b11 << 14), en | 1 << 14, "an earlier SHN value is replaced, not or-ed");
    assert!(shutdown_complete(0b10 << 2 | CSTS_RDY));
    assert!(!shutdown_complete(0b01 << 2), "processing occurring is not complete");
    assert!(!shutdown_complete(0));
    assert!(!shutdown_complete(0b11 << 2), "a reserved value is not complete");
}

/// A missing RTD3E uses the floor alone. A reported RTD3E can extend the wait up to the 60 s cap.
#[test]
fn shutdown_timeout_is_rtd3e_clamped() {
    assert_eq!(shutdown_timeout_ms(0, 5_000), 5_000, "no RTD3E: the floor");
    assert_eq!(shutdown_timeout_ms(1_000_000, 5_000), 5_000, "a shorter RTD3E: the floor");
    assert_eq!(shutdown_timeout_ms(8_000_000, 5_000), 8_000, "a longer RTD3E is honoured");
    assert_eq!(shutdown_timeout_ms(8_000_001, 5_000), 8_001, "rounded up to the millisecond");
    assert_eq!(shutdown_timeout_ms(u32::MAX, 5_000), RTD3E_CAP_MS, "never past the cap");
    assert_eq!(shutdown_timeout_ms(u32::MAX, 90_000), 90_000, "a floor above the cap stands");
}


/// **Discriminates.** NVME-L1. Canary: `canary-vwc-flush`.
#[test]
fn a_flush_answered_invalid_opcode_is_nothing_to_flush_only_without_a_volatile_cache() {
    assert!(!answers_none(CmdKind::Flush, STATUS_INVALID_OPCODE, true), "a cache that was declared must be flushed");
    assert!(answers_none(CmdKind::Flush, STATUS_INVALID_OPCODE, false));
    assert!(answers_none(CmdKind::Discard, STATUS_INVALID_OPCODE, true), "Dataset Management is optional");
    assert!(!answers_none(CmdKind::Data, STATUS_INVALID_OPCODE, false));
    assert!(!answers_none(CmdKind::Flush, 0x004, false), "another status is not the opcode answer");
}

/// Status code type 2h, NVMe base specification "Media and Data Integrity Errors".
/// Mutation: drop the type from the match (generic 0x81 then blames the medium).
#[test]
fn only_media_and_integrity_statuses_blame_the_data() {
    for st in [0x280, 0x281] {
        assert_eq!(data_fault(st), Some(DataFault::Medium), "{st:#x}");
    }
    for st in [0x282, 0x283, 0x284] {
        assert_eq!(data_fault(st), Some(DataFault::Integrity), "{st:#x}");
    }
    // Compare Failure, Access Denied, an unwritten block, and the same codes under other types.
    for st in [0, 0x285, 0x286, 0x287, 0x080, 0x081, 0x180, 0x182, 0x781] {
        assert_eq!(data_fault(st), None, "{st:#x}");
    }
}

/// A controller whose `RDY` drops after `after` polls.
struct Ctrl<'a> {
    rdy: &'a std::cell::Cell<bool>,
    polls: u32,
    after: u32,
    budget: u32,
}

impl Quiesce for Ctrl<'_> {
    fn disable(&mut self) {}
    fn stopped(&mut self) -> bool {
        for _ in 0..self.budget {
            self.polls += 1;
            if self.polls >= self.after {
                self.rdy.set(false);
            }
            if !self.rdy.get() {
                return true;
            }
        }
        false
    }
}

/// **Discriminates.** NVME-M1: pages stay allocated until `RDY` is 0. Canary: `canary-free-before-rdy`.
#[test]
fn pages_are_freed_only_after_rdy_dropped() {
    let rdy = std::cell::Cell::new(true);
    let mut c = Ctrl { rdy: &rdy, polls: 0, after: 5, budget: 10 };
    let mut freed_while_ready = None;
    let ok = quiesce_then_free(&mut c, || freed_while_ready = Some(rdy.get()));
    assert!(ok);
    assert_eq!(freed_while_ready, Some(false), "no free before RDY==0");

    let rdy = std::cell::Cell::new(true);
    let mut stuck = Ctrl { rdy: &rdy, polls: 0, after: 50, budget: 10 };
    let mut freed = false;
    assert!(!quiesce_then_free(&mut stuck, || freed = true));
    assert!(!freed, "a controller that did not confirm may still write the pages: leak them");
}

/// **Discriminates.** NVME-L3. Canary: `canary-copy-span`.
#[test]
fn a_copy_out_span_must_lie_inside_the_slot() {
    assert!(span_fits(0, 4096, 4096));
    assert!(span_fits(4096, 0, 8192));
    assert!(!span_fits(4096, 1, 4096));
    assert!(!span_fits(usize::MAX, 2, 4096), "off + len overflows");
}

/// **Discriminates.** NVME-L2. Canary: `canary-ring-while-resetting`.
#[test]
fn no_doorbell_is_rung_while_the_controller_is_being_reset() {
    assert!(may_ring(false, true));
    assert!(!may_ring(true, true));
    assert!(!may_ring(false, false));
}

/// **Discriminates.** Canary: `canary-dnr-ignored`.
#[test]
fn a_failure_is_retried_unless_the_controller_says_not_to() {
    let cqe = |status: u32, dnr: u32| Cqe { dw3: status << 17 | dnr << 31, ..Cqe::default() };
    assert!(cqe(0x281, 0).may_retry(), "an unrecovered read may pass");
    assert!(!cqe(0x281, 1).may_retry(), "Do Not Retry");
    assert!(!cqe(0, 0).may_retry(), "it did not fail");
    assert_eq!(cqe(0x281, 1).status(), 0x281, "DNR is not part of the status");
}

/// Identify Controller with `states` of `(non-operational, entry us, exit us)`.
fn sleeper(states: &[(bool, u32, u32)]) -> [u8; 4096] {
    let mut id = [0u8; 4096];
    (id[263], id[265]) = (states.len() as u8 - 1, 1);
    for (i, (idle, entry, exit)) in states.iter().enumerate() {
        let psd = &mut id[2048 + 32 * i..][..32];
        psd[3] = (*idle as u8) << 1;
        psd[4..8].copy_from_slice(&entry.to_le_bytes());
        psd[8..12].copy_from_slice(&exit.to_le_bytes());
    }
    id
}

/// From each state the controller goes to the next one down that wakes in time. Never to one that serves commands, nor to one that does not say how long it takes.
#[test]
fn only_states_within_the_ceiling() {
    let id = sleeper(&[(false, 0, 0), (false, 0, 0), (true, 2_000, 3_000), (true, 5_000, 45_000)]);
    let to = |state: u64, ms: u64| state << 3 | ms << 8;
    let deep = power_transitions(&id, 50_000).unwrap();
    assert_eq!(deep[..5], [to(2, 250), to(2, 250), to(3, 2_500), 0, 0]);
    let light = power_transitions(&id, 49_999).unwrap();
    assert_eq!(light[..5], [to(2, 250), to(2, 250), 0, 0, 0], "a wake-up of 50 ms under a ceiling of less");
    assert_eq!((power_transitions(&id, 4_999), power_transitions(&id, 0)), (None, None));
    assert_eq!(power_transitions(&sleeper(&[(false, 1, 1), (true, 0, 0), (true, 5, 0)]), 50_000), None, "a latency that is not reported");
    let mut no = id;
    no[265] = 0;
    assert_eq!(power_transitions(&no, 50_000), None, "the controller does not do it by itself");
    let mut long = id;
    long[263] = 0xFF;
    assert!(power_transitions(&long, 50_000).is_some(), "more states than there are entries");
    let s = set_power_transitions(3, 0x8000_1000);
    assert_eq!((s.0[10], s.0[11], s.prp1()), (0x0c, 1, 0x8000_1000));
}

/// CDW10 of Abort: the queue in 15:0, the command in 31:16. Mutation: swap them.
#[test]
fn an_abort_names_a_queue_and_a_command() {
    let s = abort(9, 3, 0xABCD);
    assert_eq!((s.cid(), s.nsid(), s.0[10]), (9, 0, 0xABCD_0003));
}

/// What erases one namespace and nothing else. `id` is Identify Controller.
/// Mutants `nvme-sanitize-others-erased`, `nvme-format-others-erased`, `nvme-unlisted-namespaces-ignored`.
#[test]
fn erase_reaches_one_namespace() {
    const BLOCKS: Option<OwnErase> = Some(OwnErase::Sanitize(SanitizeHow::Blocks));
    const KEY: Option<OwnErase> = Some(OwnErase::Sanitize(SanitizeHow::Key));
    const FORMAT: Option<OwnErase> = Some(OwnErase::Format);
    // CMIC, OACS, SANICAP, FNA.
    let set = |cmic, oacs, sanicap, fna| {
        let mut id = [0u8; 4096];
        (id[76], id[256], id[328], id[524]) = (cmic, oacs, sanicap, fna);
        decode_erase(&id)
    };
    // Alone in its subsystem, and with others beside it.
    let both = |s: EraseSet| (s.own_erase(true), s.own_erase(false));
    assert_eq!(both(set(0, 0b10, 0b111, 0)), (BLOCKS, FORMAT));
    assert_eq!(both(set(0, 0, 0b101, 0)), (KEY, None));
    assert_eq!(both(set(0, 0, 0b100, 0)), (None, None), "an overwrite");
    for fna in [0b01, 0b10, 0b11] {
        assert_eq!(both(set(0, 0b10, 0, fna)), (FORMAT, None), "a format of all of them");
    }
    assert_eq!(both(set(0, 0b10, 0, 0b100)), (FORMAT, FORMAT));

    let (plain, lists, shared) = (set(0, 0, 2, 0), set(0b10, 0b1000, 2, 0), set(0b10, 0, 2, 0));
    assert_eq!((plain.alone(true, None), plain.alone(false, None)), (true, false));
    assert_eq!((lists.alone(true, Some(true)), lists.alone(true, Some(false)), lists.alone(false, Some(true))), (true, false, false));
    assert!(!lists.alone(true, None), "the list that would say so did not read");
    assert!(!shared.alone(true, None), "another controller may have some");
    let mut list = [0u8; 4096];
    assert!(!lists_one(&list));
    list[0] = 7;
    assert!(lists_one(&list));
    list[5] = 1;
    assert!(!lists_one(&list));
}

/// The layouts of the four commands of an erase, and the log that says how far it is.
/// Mutants `nvme-sanitize-no-way-back`, `nvme-format-keeps-data`, `nvme-sanitize-failure-is-done`.
#[test]
fn erase_encoding() {
    let s = sanitize(5, SanitizeHow::Blocks);
    assert_eq!((s.opcode(), s.cid(), s.nsid(), s.0[10]), (0x84, 5, 0, 0b1010));
    assert_eq!((sanitize(5, SanitizeHow::Key).0[10], leave_sanitize_failure(5).0[10]), (0b1100, 1));
    // The format it has now: index 1, or 17 with its upper bits in FLBAS 6:5. User data erase in SES.
    let f = format_erase(6, 3, 0b0001);
    assert_eq!((f.opcode(), f.nsid(), f.0[10]), (0x80, 3, 1 << 9 | 1));
    assert_eq!(format_erase(6, 3, 0b0010_0001).0[10], 1 << 12 | 1 << 9 | 1);
    let l = get_log(7, LID_SANITIZE, SANITIZE_LOG_BYTES as u32, 0x9000_1000);
    assert_eq!((l.opcode(), l.nsid(), l.prp1(), l.0[10]), (0x02, u32::MAX, 0x9000_1000, 7 << 16 | 0x81));
    let state = |status: u8| {
        let mut log = [0u8; SANITIZE_LOG_BYTES];
        (log[0], log[1], log[2], log[3]) = (0x34, 0x12, status, 0xFF);
        sanitize_state(&log)
    };
    // Bits 7:3 count the passes of an overwrite.
    assert_eq!([0, 1, 2, 3, 4].map(|s| state(0xA8 | s).unwrap()),
        [SanitizeState::Never, SanitizeState::Done, SanitizeState::Running(0x1234), SanitizeState::Failed, SanitizeState::Done]);
    assert_eq!((state(5), state(7)), (None, None));
}

/// **Discriminates.** A device whose `CAP.DSTRD` or BAR size puts a doorbell past BAR 0 is refused. Canary: `canary-regs-past-bar`.
#[test]
fn doorbell_past_bar0_refused() {
    // QEMU's nvme: 16 KiB BAR, stride 4, eight I/O queues: the last doorbell ends at 0x1000 + 17 * 4 + 4.
    assert!(regs_fit(0x4000, 8, 0));
    assert!(regs_fit(0x1000 + 18 * 4, 8, 0));
    assert!(!regs_fit(0x1000 + 18 * 4 - 1, 8, 0));
    // A 4 KiB BAR ends where the admin submission doorbell starts.
    assert!(!regs_fit(0x1000, 0, 0));
    let cap = decode_cap(1 << 37 | 12 << 32);
    assert!(!regs_fit(0x4000, 0, cap.dstrd), "stride 16 KiB: the admin completion doorbell is at 0x5000");
    assert!(!regs_fit(u64::MAX, 0, 16), "DSTRD is a 4-bit field");
}

const ADMIN_LISTED: [&str; 8] = ["set_power_transitions", "abort", "identify", "set_number_of_queues", "create_io_cq", "create_io_sq", "delete_io_sq", "delete_io_cq"];

/// **Discriminates.** NVMe 1.4 admin opcodes 0x10 (Firmware Commit), 0x11 (Firmware Image Download) and the vendor range from 0xC0 are not the opcode of any admin constructor or constant.
#[test]
fn admin_set_has_no_firmware() {
    let admin = [
        identify(1, 0, CNS_CONTROLLER, 0).opcode(),
        set_number_of_queues(1, 1, 1).opcode(),
        create_io_cq(1, 1, 8, 0, 1, true).opcode(),
        create_io_sq(1, 1, 8, 0, 1).opcode(),
        delete_io_sq(1, 1).opcode(),
        delete_io_cq(1, 1).opcode(),
        abort(1, 1, 1).opcode(),
        set_power_transitions(1, 0).opcode(),
        get_log(1, LID_SANITIZE, 32, 0).opcode(),
        sanitize(1, SanitizeHow::Key).opcode(),
        leave_sanitize_failure(1).opcode(),
        format_erase(1, 1, 0).opcode(),
    ];
    assert_eq!(admin, [0x06, 0x09, 0x05, 0x01, 0x00, 0x04, 0x08, 0x09, 0x02, 0x84, 0x84, 0x80]);
    let consts = [
        OP_ADMIN_DELETE_SQ,
        OP_ADMIN_CREATE_SQ,
        OP_ADMIN_DELETE_CQ,
        OP_ADMIN_CREATE_CQ,
        OP_ADMIN_IDENTIFY,
        OP_ADMIN_SET_FEATURES,
        OP_ADMIN_ABORT,
        OP_ADMIN_GET_LOG,
        OP_ADMIN_FORMAT,
        OP_ADMIN_SANITIZE,
    ];
    for op in admin.into_iter().chain(consts) {
        assert!(op != 0x10 && op != 0x11 && op < 0xC0, "admin opcode {op:#x}");
    }
    let src = include_str!("../../../../crates/drivers/nvme/src/lib.rs");
    let ops: Vec<&str> = src.lines().filter_map(|l| l.trim().strip_prefix("pub const OP_ADMIN_")).collect();
    assert_eq!(ops.len(), consts.len(), "an admin opcode the test does not list: {ops:?}");
}

/// **Discriminates.** The driver's admin queue takes only the listed constructors, is private, and no raw submission entry is built outside the nvme crate.
#[test]
fn bring_up_uses_listed_admin() {
    let nvme = include_str!("../../../../crates/drivers/block/src/nvme.rs");
    let mut calls = 0;
    for part in nvme.split(".admin(|cid| proto::").skip(1) {
        let name = part.split('(').next().unwrap();
        assert!(ADMIN_LISTED.contains(&name), "admin command {name}");
        calls += 1;
    }
    assert!(calls >= 4, "the scan found {calls} admin calls");
    // What destroys data is sent from one place, for an installer's erase.
    let (before, own) = nvme.split_once("impl OwnErase for Nvme {").expect("the erase");
    let (own, after) = own.split_once("\n}\n").unwrap();
    for name in ["sanitize(", "format_erase(", "leave_sanitize_failure"] {
        assert_eq!(own.matches(&format!("proto::{name}")).count(), 1, "{name}");
        assert!(![before, after].iter().any(|s| s.contains(&format!("proto::{name}"))), "{name} outside the erase");
    }
    assert_eq!(nvme.matches("fn admin(").count(), 1);
    assert!(!nvme.contains("pub fn admin(") && !nvme.contains("pub(crate) fn admin("));
    for file in [nvme, include_str!("../../../../crates/drivers/block/src/nvme_boot.rs"), include_str!("../../../../crates/drivers/block/src/nvme_route.rs")] {
        assert!(!file.contains("proto::Sqe(") && !file.contains("Sqe([") && !file.contains("proto::Sqe::"), "a raw submission entry");
    }
}

/// **Discriminates.** A driver that leases an MSI route is disarmed before the route goes back, so a controller or device that failed late in
/// its bring-up does not match the interrupts of the next holder of its vectors. The Intel NICs are not listed: their claim needs the line
/// unmasked, and the failure path masks it.
///
/// Mutation: remove one `.disarmed_by(` call.
#[test]
fn leased_drivers_disarm_on_release() {
    let sources = [
        ("nvme", include_str!("../../../../crates/drivers/block/src/nvme.rs")),
        ("ahci", include_str!("../../../../crates/drivers/block/src/ahci_boot.rs")),
        ("virtio-snd", include_str!("../../../../crates/drivers/virtio/src/virtio/snd.rs")),
        ("virtio-net", include_str!("../../../../crates/drivers/virtio/src/virtio/net.rs")),
        ("virtio-blk", include_str!("../../../../crates/drivers/virtio/src/virtio/blk.rs")),
        ("virtio-gpu", include_str!("../../../../crates/drivers/virtio/src/virtio/gpu.rs")),
    ];
    for (name, src) in sources {
        let leases = src.matches("Lease::new(").count();
        assert!(leases >= 1, "{name}: the scan found no lease");
        assert_eq!(src.matches(".disarmed_by(").count(), leases, "{name}: a lease with nothing to disarm");
    }
}

/// Every disk driver that sleeps for an interrupt says when none comes. The AHCI driver's word is heard over its model
/// (`silent_disk_says_so_once`); the others make the same call after the same sleep.
///
/// Mutant `nvme-silent-disk-unsaid`.
#[test]
fn every_disk_driver_watches() {
    let sources = [
        ("nvme", include_str!("../../../../crates/drivers/block/src/nvme.rs")),
        ("ahci", include_str!("../../../../crates/drivers/block/src/ahci.rs")),
        ("mmc", include_str!("../../../../crates/drivers/block/src/mmc.rs")),
        ("dwmshc", include_str!("../../../../crates/drivers/block/src/dwmshc.rs")),
        ("virtio-blk", include_str!("../../../../crates/drivers/virtio/src/virtio/blk.rs")),
    ];
    for (name, src) in sources {
        let asked = src.find(".silent(").unwrap_or_else(|| panic!("{name}: nobody watches its interrupts"));
        let next = src[asked..].lines().nth(1).unwrap();
        assert!(next.contains("kwarn!(") && next.contains("SILENT_DISK"), "{name}: it knows and does not say: {next}");
    }
}
