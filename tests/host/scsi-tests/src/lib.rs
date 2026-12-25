// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The initiator builds what the target decodes, so a field moved on one side goes red here.

#[cfg(test)]
mod tests {
    use azos_scsi::bbb::{Cbw, Csw, CBW_DIR_IN, CBW_DIR_OUT, CBW_TOTAL_LEN, CSW_STATUS_FAIL, CSW_TOTAL_LEN};
    use azos_scsi::initiator::{
        parse_inquiry, parse_read_capacity_10, parse_read_capacity_16, parse_sense, Capacity, CapacityError, Cdb, INQUIRY_LEN, READ_CAPACITY_10_LEN,
        SENSE_LEN,
    };
    use azos_drv_api::block::{BlockDev, BlockError, BlockOp, BlockReq, Geometry};
    use azos_scsi::target::{
        execute_scsi, parse_scsi_command, ScsiCommand, ScsiResponse, Sense, BLOCK_SIZE,
        INQUIRY_PRODUCT_ID, INQUIRY_REVISION, INQUIRY_VENDOR_ID,
    };

    struct Disk {
        blocks: u32,
        sync_ok: bool,
    }

    impl BlockDev for Disk {
        fn geometry(&self) -> Geometry {
            Geometry { sectors: self.blocks as u64, fua: false }
        }
        fn submit(&mut self, req: BlockReq<'_>) -> Result<(), BlockError> {
            match req.op {
                BlockOp::Flush if !self.sync_ok => Err(BlockError::Io),
                _ => Ok(()),
            }
        }
    }

    fn answer(cdb: &Cdb, disk: &mut Disk, sense: &mut Sense) -> Vec<u8> {
        let cmd = parse_scsi_command(&cdb.bytes[..cdb.len as usize]).expect("the target decodes every CDB built");
        let mut buf = [0u8; 64];
        match execute_scsi(cmd, disk, &mut buf, sense) {
            ScsiResponse::Done { data_in_len } => buf[..data_in_len].to_vec(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn unit_list_is_bounded() {
        use azos_scsi::initiator::parse_luns;
        let cdb = Cdb::report_luns(136);
        assert_eq!((cdb.len, cdb.bytes[0], &cdb.bytes[6..10]), (12, 0xA0, &[0, 0, 0, 136][..]));
        let entry = |a: u8, b: u8, c: u8| [a, b, c, 0, 0, 0, 0, 0];
        let list = |len: u32, e: &[[u8; 8]]| [&len.to_be_bytes()[..], &[0; 4], &e.concat()].concat();
        let of = |d: &[u8]| {
            let mut out = [0xEE; 3];
            let n = parse_luns(d, &mut out);
            out[..n].to_vec()
        };
        // Peripheral and flat addressing. Not a unit of an array, one below another, or one Bulk-Only cannot name.
        let all = [entry(0, 0, 0), entry(0x40, 5, 0), entry(0x80, 1, 0), entry(0, 2, 1), entry(0, 16, 0), entry(0, 15, 0)];
        assert_eq!(of(&list(48, &all)), [0, 5, 15]);
        assert_eq!(of(&list(8, &all)), [0], "what follows the list is not read");
        assert_eq!(of(&list(u32::MAX, &all[..2])), [0, 5], "nor what was not sent");
        assert_eq!(of(&list(80, &[entry(0, 1, 0); 10])).len(), 3);
        assert!(of(&list(48, &[])).is_empty() && of(&[0, 0, 0]).is_empty());
    }

    #[test]
    fn attached_units_are_big_endian() {
        use azos_scsi::uas::{command_iu, parse_answer, Answer};
        let cdb = Cdb::read_10(0x0102_0304, 0x0506);
        let iu = command_iu(0x1234, 3, &cdb);
        assert_eq!((iu[0], &iu[2..4], iu[4], &iu[8..16], &iu[16..]), (1, &[0x12, 0x34][..], 0, &[0, 3, 0, 0, 0, 0, 0, 0][..], &cdb.bytes[..]));
        let mut sense = vec![3, 0, 0x12, 0x34, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 18];
        sense.extend([0x70, 0, 5, 0, 0, 0, 0, 10, 0, 0, 0, 0, 0x20, 0, 0, 0, 0, 0]);
        let of = |iu: &[u8]| parse_answer(iu);
        assert_eq!(of(&sense), Some(Answer::Status { tag: 0x1234, status: 2, sense: Some(Sense::INVALID_OPCODE) }));
        // It says more sense data follows than it sent, and then less than the fields take.
        sense[14..16].copy_from_slice(&[0xff, 0xff]);
        let key_only = Some(Answer::Status { tag: 0x1234, status: 2, sense: Some(Sense { key: 5, asc: 0, ascq: 0 }) });
        assert_eq!(of(&sense[..20]), key_only);
        sense[14..16].copy_from_slice(&[0, 4]);
        assert_eq!(of(&sense), key_only);
        sense[14..16].copy_from_slice(&[0, 2]);
        assert_eq!(of(&sense), Some(Answer::Status { tag: 0x1234, status: 2, sense: None }));
        assert_eq!(of(&[4, 0, 0, 7, 0, 0, 0, 9]), Some(Answer::Response { tag: 7, code: 9 }));
        assert_eq!([of(&sense[..15]), of(&[4, 0, 0, 7, 0, 0, 0]), of(&[6, 0, 0, 7]), of(&[])], [None; 4]);
    }

    #[test]
    fn every_cdb_is_decoded_by_the_target_as_built() {
        assert_eq!(parse_scsi_command(&Cdb::test_unit_ready().bytes[..6]), Some(ScsiCommand::TestUnitReady));
        assert_eq!(
            parse_scsi_command(&Cdb::request_sense(18).bytes[..6]),
            Some(ScsiCommand::RequestSense { allocation_length: 18 })
        );
        assert_eq!(
            parse_scsi_command(&Cdb::inquiry(36).bytes[..6]),
            Some(ScsiCommand::Inquiry { allocation_length: 36 })
        );
        assert_eq!(parse_scsi_command(&Cdb::read_capacity_10().bytes[..10]), Some(ScsiCommand::ReadCapacity10));
        // Distinct values in every byte of the address and of the count, so a swapped or truncated field cannot decode to the same command.
        assert_eq!(
            parse_scsi_command(&Cdb::read_10(0x0102_0304, 0x0506).bytes[..10]),
            Some(ScsiCommand::Read10 { lba: 0x0102_0304, blocks: 0x0506 })
        );
        assert_eq!(
            parse_scsi_command(&Cdb::write_10(0xA0B0_C0D0, 0x0708).bytes[..10]),
            Some(ScsiCommand::Write10 { lba: 0xA0B0_C0D0, blocks: 0x0708 })
        );
        assert_eq!(
            parse_scsi_command(&Cdb::synchronize_cache_10().bytes[..10]),
            Some(ScsiCommand::SynchronizeCache10)
        );
    }

    #[test]
    fn cdb_lengths_are_the_standards() {
        assert_eq!(Cdb::test_unit_ready().len, 6);
        assert_eq!(Cdb::request_sense(18).len, 6);
        assert_eq!(Cdb::inquiry(36).len, 6);
        assert_eq!(Cdb::read_capacity_10().len, 10);
        assert_eq!(Cdb::read_10(0, 1).len, 10);
        assert_eq!(Cdb::write_10(0, 1).len, 10);
        assert_eq!(Cdb::synchronize_cache_10().len, 10);
    }

    #[test]
    fn a_cbw_the_host_encodes_is_the_one_the_gadget_parses() {
        let cdb = Cdb::read_10(77, 8);
        let cbw = cdb.cbw(2, 0xDEAD_BEEF, 8 * BLOCK_SIZE as u32, true);
        let wire = cbw.encode();
        assert_eq!(wire.len(), CBW_TOTAL_LEN);
        assert_eq!(&wire[0..4], b"USBC");
        let back = Cbw::parse(&wire).expect("parses");
        assert_eq!(back, cbw);
        assert_eq!((back.flags, back.lun), (CBW_DIR_IN, 2));
        assert_eq!(back.tag, 0xDEAD_BEEF);
        assert_eq!(back.data_transfer_len, 4096);
        assert_eq!(back.cdb_len, 10);
        assert_eq!(&back.cdb[..10], &cdb.bytes[..10]);
    }

    #[test]
    fn a_cbw_without_data_is_data_out_with_length_zero() {
        // BBB §6.7: with no data stage the direction bit is "not meaningful". 0 is the form every device accepts.
        let cbw = Cdb::test_unit_ready().cbw(0, 1, 0, true);
        assert_eq!((cbw.flags, cbw.data_transfer_len), (CBW_DIR_OUT, 0));
        let cbw = Cdb::write_10(0, 1).cbw(0, 1, 512, false);
        assert_eq!((cbw.flags, cbw.data_transfer_len), (CBW_DIR_OUT, 512));
    }

    #[test]
    fn a_csw_the_gadget_encodes_is_the_one_the_host_parses() {
        let wire = Csw::new(0x1122_3344, 0x55, CSW_STATUS_FAIL).encode();
        assert_eq!(wire.len(), CSW_TOTAL_LEN);
        let csw = Csw::parse(&wire).expect("parses");
        assert_eq!((csw.tag, csw.data_residue, csw.status), (0x1122_3344, 0x55, CSW_STATUS_FAIL));
    }

    #[test]
    fn an_invalid_csw_is_refused() {
        let good = Csw::new(1, 0, 0).encode();
        assert!(Csw::parse(&good).is_some());
        assert!(Csw::parse(&good[..12]).is_none());
        let mut long = good.to_vec();
        long.push(0);
        assert!(Csw::parse(&long).is_none());
        for i in 0..4 {
            let mut bad = good;
            bad[i] ^= 1;
            assert!(Csw::parse(&bad).is_none(), "signature byte {i}");
        }
    }

    #[test]
    fn inquiry_data_from_the_gadget_parses() {
        let mut d = Disk { blocks: 8, sync_ok: true };
        let data = answer(&Cdb::inquiry(INQUIRY_LEN as u8), &mut d, &mut Sense::default());
        let i = parse_inquiry(&data).expect("36 bytes");
        assert_eq!(&i.vendor, INQUIRY_VENDOR_ID);
        assert_eq!(&i.product, INQUIRY_PRODUCT_ID);
        assert_eq!(&i.revision, INQUIRY_REVISION);
        assert!(i.removable);
        assert!(i.is_block_device());
    }

    #[test]
    fn inquiry_classifies_the_device_type() {
        let mut data = [0u8; INQUIRY_LEN];
        let mut kind = |first: u8| {
            data[0] = first;
            parse_inquiry(&data).unwrap().is_block_device()
        };
        assert!(kind(0x00), "direct access");
        assert!(kind(0x0E), "RBC");
        assert!(!kind(0x05), "CD-ROM");
        assert!(!kind(0x01), "tape");
        // Qualifier 1 (not connected) and 3 (no logical unit): type 0 on a unit that is not there.
        assert!(!kind(0x20), "qualifier 1");
        assert!(!kind(0x60), "qualifier 3");
        assert!(parse_inquiry(&data[..35]).is_none());
    }

    #[test]
    fn capacity_from_the_gadget_is_blocks_not_last_lba() {
        let mut d = Disk { blocks: 1000, sync_ok: true };
        let data = answer(&Cdb::read_capacity_10(), &mut d, &mut Sense::default());
        assert_eq!(data.len(), READ_CAPACITY_10_LEN);
        // The wire carries the last LBA (999). The parser says 1000 sectors.
        assert_eq!(parse_read_capacity_10(&data).unwrap().sectors, 1000);
    }

    #[test]
    fn capacity_the_block_layer_cannot_use_is_refused() {
        let mut d = [0u8; 8];
        d[0..4].copy_from_slice(&u32::MAX.to_be_bytes());
        d[4..8].copy_from_slice(&512u32.to_be_bytes());
        assert_eq!(parse_read_capacity_10(&d), Err(CapacityError::TooLarge));
        d[0..4].copy_from_slice(&0x00FF_FFFFu32.to_be_bytes());
        for len in [0u32, 256, 520, 4095, 8192, u32::MAX] {
            d[4..8].copy_from_slice(&len.to_be_bytes());
            assert_eq!(parse_read_capacity_10(&d), Err(CapacityError::BlockLen(len)));
        }
        d[4..8].copy_from_slice(&4096u32.to_be_bytes());
        assert_eq!(parse_read_capacity_10(&d), Ok(Capacity { sectors: 8 << 24, block_shift: 12 }));
        assert_eq!(parse_read_capacity_10(&d[..7]), Err(CapacityError::Short));
        // Largest medium a 10-byte CDB reports: last LBA 0xFFFFFFFE.
        d[0..4].copy_from_slice(&(u32::MAX - 1).to_be_bytes());
        d[4..8].copy_from_slice(&512u32.to_be_bytes());
        assert_eq!(parse_read_capacity_10(&d).unwrap().sectors, u32::MAX as u64);
    }

    #[test]
    fn a_sense_the_gadget_reports_is_the_one_the_host_reads() {
        let mut d = Disk { blocks: 8, sync_ok: false };
        let mut sense = Sense::WRITE_ERROR;
        let data = answer(&Cdb::request_sense(SENSE_LEN as u8), &mut d, &mut sense);
        assert_eq!(data.len(), SENSE_LEN);
        assert_eq!(parse_sense(&data), Some(Sense::WRITE_ERROR));
        // Reported, then cleared.
        assert_eq!(sense, Sense::NONE);
        let mut sense = Sense::INVALID_OPCODE;
        let data = answer(&Cdb::request_sense(SENSE_LEN as u8), &mut d, &mut sense);
        let got = parse_sense(&data).unwrap();
        assert!(got.is_invalid_opcode());
        assert!(!got.is_not_ready() && !got.is_unit_attention());
    }

    #[test]
    fn long_capacity_is_bounded() {
        let answer = |last: u64, len: u32| {
            let mut d = [0u8; 12];
            d[..8].copy_from_slice(&last.to_be_bytes());
            d[8..].copy_from_slice(&len.to_be_bytes());
            parse_read_capacity_16(&d)
        };
        assert_eq!(answer((1 << 33) - 1, 512), Ok(Capacity { sectors: 1 << 33, block_shift: 9 }));
        assert_eq!(answer((1 << 33) - 1, 4096), Ok(Capacity { sectors: 1 << 36, block_shift: 12 }));
        // One more than 64 bits count, in blocks and in bytes.
        assert_eq!(answer(u64::MAX, 512), Err(CapacityError::TooLarge));
        assert_eq!(answer((1 << 52) - 1, 4096), Err(CapacityError::TooLarge));
        assert!(answer((1 << 52) - 2, 4096).is_ok());
        assert_eq!(answer(7, 1024 + 1), Err(CapacityError::BlockLen(1025)));
        assert_eq!(parse_read_capacity_16(&[0; 11]), Err(CapacityError::Short));
    }

    #[test]
    fn long_cdb_past_32_bits() {
        assert_eq!(Cdb::read((1 << 32) - 8, 8), Cdb::read_10(u32::MAX - 7, 8));
        assert_eq!(Cdb::write(5, 1), Cdb::write_10(5, 1));
        let r = Cdb::read((1 << 32) - 7, 8);
        assert_eq!((r.len, r.bytes), (16, [0x88, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xF9, 0, 0, 0, 8, 0, 0]));
        assert_eq!(Cdb::write(1 << 40, 0x1234).bytes, [0x8A, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34, 0, 0]);
        assert_eq!(Cdb::read_capacity_16().bytes, [0x9E, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0]);
    }

    #[test]
    fn not_ready_causes_told_apart() {
        let not_ready = |asc, ascq| Sense { key: 2, asc, ascq };
        assert!(not_ready(4, 1).is_becoming_ready() && !not_ready(4, 1).needs_start());
        assert!(not_ready(4, 2).needs_start() && !not_ready(4, 2).is_becoming_ready());
        // Manual intervention, and no medium: waiting does not help.
        for s in [not_ready(4, 3), not_ready(0x3A, 0)] {
            assert!(s.is_not_ready() && !s.needs_start() && !s.is_becoming_ready());
        }
        assert!(Sense::READ_ERROR.is_medium_error() && !Sense::INVALID_OPCODE.is_medium_error());
        assert_eq!((Cdb::start_unit().len, &Cdb::start_unit().bytes[..6]), (6, &[0x1B, 1, 0, 0, 1, 0][..]));
    }

    #[test]
    fn sense_in_descriptor_format_is_read_too() {
        // Response code 0x72: key in byte 1, ASC and ASCQ in bytes 2 and 3.
        let d = [0x72, 0x02, 0x3A, 0x00, 0, 0, 0, 0];
        let s = parse_sense(&d).unwrap();
        assert!(s.is_not_ready());
        assert_eq!((s.asc, s.ascq), (0x3A, 0));
        // Unit attention, fixed format.
        let mut f = [0u8; 18];
        f[0] = 0xF0; // valid bit + 0x70
        f[2] = 0x06;
        f[7] = 10;
        f[12] = 0x29;
        assert!(parse_sense(&f).unwrap().is_unit_attention());
        // 29h is a reset, not a medium change; 28h is, and so is "no medium".
        assert!(!parse_sense(&f).unwrap().is_medium_change());
        f[12] = 0x28;
        assert!(parse_sense(&f).unwrap().is_medium_change());
        assert!(s.is_medium_change());
        assert_eq!(parse_sense(&f[..2]), None, "too short for the key");
        assert_eq!(parse_sense(&[0x00; 18]), None, "not a sense response code");
        assert_eq!(parse_sense(&[]), None);
    }

    /// **Mutant** `scsi-short-sense-drops-key`: a reply cut before its codes is no sense at all.
    #[test]
    fn cut_sense_keeps_its_key() {
        let fixed = |key: u8, asc: u8| {
            let mut f = [0u8; 18];
            (f[0], f[2], f[7], f[12]) = (0x70, key, 10, asc);
            f
        };
        let descriptor = [0x72, 0x06, 0x28, 0x00];
        for cut in [3, 8, 12] {
            assert_eq!(parse_sense(&fixed(6, 0x28)[..cut]), Some(Sense { key: 6, asc: 0, ascq: 0 }), "{cut}");
        }
        assert!(parse_sense(&fixed(6, 0x28)[..13]).unwrap().is_medium_change());
        assert_eq!(parse_sense(&descriptor[..2]), Some(Sense { key: 6, asc: 0, ascq: 0 }));
        assert_eq!(parse_sense(&descriptor[..1]), None);
        // Only an attention or an absent medium can hide a change, and only while it has no code.
        let unnamed = |key, asc| parse_sense(&fixed(key, asc)).unwrap().is_unnamed_change();
        assert!(unnamed(6, 0) && unnamed(2, 0));
        assert!(!unnamed(6, 0x29) && !unnamed(2, 0x04) && !unnamed(3, 0) && !unnamed(0, 0));
    }
}
