// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ACPI TPM2 table and the wire helpers.

use azos_tpm::acpi::*;
use azos_tpm::crb::StartMethod;
use azos_tpm::wire::{parse_response, session_params, Cmd, Reader, ST_NO_SESSIONS, ST_SESSIONS};
use azos_tpm::Error;

use azos_tpm::measurement::KernelSource;

#[test]
fn kernel_measurement_prefers_embedded_id() {
    // tools/sign/test_image_id.py's fixture ELF, stamped by image_id.py --embed.
    let id = crate::fake::h("a0 a8 8b af 5b 68 b7 3d ae 7a 35 e7 b3 77 44 55
                             fe b5 ee 8e fc 6a 09 3a 24 d9 15 c3 77 b7 96 c1").try_into().unwrap();
    let (digest, source) = KernelSource::select(id, || Some([0x42; 32]), || [0x73; 32]);
    assert_eq!((digest, source as u64), (id, 2));
    let (mut driver, rig) = crate::rig(crate::Kind::Direct, 0);
    let mut device = crate::model::Sim::new();
    rig.dev.borrow_mut().responder = Some(Box::new(move |cmd| device.respond(cmd)));
    assert_eq!(driver.unsealed(|s| source.extend(s, 8, &digest)), Ok(id));
    // Python hashlib.sha256(bytes(32) + id).digest()
    let expected = crate::fake::h("dc 3c 5f a5 67 8e cd e2 8c 68 e0 4f e2 6a 96 53
                                   86 42 aa 0e 1e 36 44 c3 86 2d ef 7c d1 fb e7 db");
    assert_eq!(driver.pcr_read(8).unwrap().as_slice(), expected);
    rig.assert_clean();
}

#[test]
fn unstamped_kernel_records_hash_source() {
    for (cached, expected, how) in [(Some([3; 32]), [3; 32], 0), (None, [4; 32], 1)] {
        let (id, source) = KernelSource::select([0; 32], || cached, || {
            assert!(cached.is_none());
            [4; 32]
        });
        assert_eq!((id, source as u64), (expected, how));
        let (mut driver, rig) = crate::rig(crate::Kind::Direct, 0);
        let mut device = crate::model::Sim::new();
        rig.dev.borrow_mut().responder = Some(Box::new(move |cmd| device.respond(cmd)));
        assert_eq!(driver.unsealed(|s| source.extend(s, 8, &id)), Ok(crate::model::h256(&[&id])));
        rig.assert_clean();
    }
    let mut id = [0; 32];
    id[31] = 1;
    assert_eq!(KernelSource::select(id, || panic!(), || panic!()), (id, KernelSource::ImageId));
}

fn table(start_method: u32, control_area: u64) -> Vec<u8> {
    let mut t = vec![0u8; 52];
    t[0..4].copy_from_slice(b"TPM2");
    t[4..8].copy_from_slice(&52u32.to_le_bytes());
    t[8] = 4;
    t[36..38].copy_from_slice(&1u16.to_le_bytes());
    t[40..48].copy_from_slice(&control_area.to_le_bytes());
    t[48..52].copy_from_slice(&start_method.to_le_bytes());
    let sum = t.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    t[9] = 0u8.wrapping_sub(sum);
    t
}

#[test]
fn tpm2_table_selects_the_interface() {
    let t = Tpm2Table::parse(&table(6, 0)).unwrap();
    assert_eq!(t.revision, 4);
    assert_eq!(t.platform_class, 1);
    assert_eq!(t.interface(), Interface::Tis { base: 0xFED4_0000 });
    let t = Tpm2Table::parse(&table(7, 0xFED4_0040)).unwrap();
    assert_eq!(t.interface(), Interface::Crb { control_area: 0xFED4_0040, start: StartMethod::Crb });
    let acpi = Interface::Crb { control_area: 0x10, start: StartMethod::Acpi };
    assert_eq!(Tpm2Table::parse(&table(8, 0x10)).unwrap().interface(), acpi);
    assert_eq!(Tpm2Table::parse(&table(2, 0x10)).unwrap().interface(), acpi, "2: the CRB with an ACPI start");
    assert_eq!(Tpm2Table::parse(&table(11, 0)).unwrap().interface(), Interface::Unsupported(11), "Arm SMC");
}

#[test]
fn log_area_needs_long_table() {
    let with_log = |len: usize, base: u64, bytes: u32| {
        let mut t = table(7, 0xFED4_0040);
        t.resize(len, 0);
        t[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        if len >= 76 {
            t[64..68].copy_from_slice(&bytes.to_le_bytes());
            t[68..76].copy_from_slice(&base.to_le_bytes());
        }
        t[9] = 0;
        t[9] = 0u8.wrapping_sub(t.iter().fold(0u8, |a, b| a.wrapping_add(*b)));
        Tpm2Table::parse(&t).unwrap().log
    };
    assert_eq!(with_log(76, 0x7FE0_0000, 0x1_0000), Some((0x7FE0_0000, 0x1_0000)));
    for (len, base, bytes) in [(52, 1, 1), (75, 1, 1), (76, 0, 0x1_0000), (76, 0x7FE0_0000, 0), (76, u64::MAX, 2)] {
        assert_eq!(with_log(len, base, bytes), None, "{len} {base:#x} {bytes}");
    }
}

#[test]
fn tpm2_table_rejects_bad_tables() {
    let good = table(6, 0);
    let mut sig = good.clone();
    sig[0] = b'X';
    assert_eq!(Tpm2Table::parse(&sig), Err(Tpm2Error::Signature));
    let mut sum = good.clone();
    sum[40] ^= 1;
    assert_eq!(Tpm2Table::parse(&sum), Err(Tpm2Error::Checksum));
    assert_eq!(Tpm2Table::parse(&good[..40]), Err(Tpm2Error::Short));
    let mut big = good.clone();
    big[4..8].copy_from_slice(&200u32.to_le_bytes());
    assert_eq!(Tpm2Table::parse(&big), Err(Tpm2Error::Short));
    let mut small = good.clone();
    small[4..8].copy_from_slice(&20u32.to_le_bytes());
    assert_eq!(Tpm2Table::parse(&small), Err(Tpm2Error::Short));
    // Trailing bytes past the length are not summed.
    let mut tail = good.clone();
    tail.extend_from_slice(&[0xFF; 8]);
    assert!(Tpm2Table::parse(&tail).is_ok());
}

#[test]
fn reader_stops_at_the_end() {
    let mut r = Reader::new(&[1, 2, 3]);
    assert_eq!(r.u32(), Err(Error::Malformed));
    assert_eq!(r.u16(), Ok(0x0102));
    assert_eq!(r.u16(), Err(Error::Malformed));
    assert_eq!(r.u8(), Ok(3));
    assert_eq!(r.u8(), Err(Error::Malformed));
    let mut r = Reader::new(&[0, 5, 1, 2]);
    assert_eq!(r.tpm2b(), Err(Error::Malformed));
}

#[test]
fn cmd_builder_patches_size_overflow() {
    let mut c = Cmd::new(ST_NO_SESSIONS, 0x144);
    c.u16(0);
    let c = c.finish().unwrap();
    assert_eq!(c.bytes_out(), &[0x80, 1, 0, 0, 0, 12, 0, 0, 1, 0x44, 0, 0]);
    let mut c = Cmd::new(ST_SESSIONS, 1);
    c.bytes(&[0u8; azos_tpm::tis::CMD_MAX - 9]);
    assert_eq!(c.finish().err(), Some(Error::BadCommand));
}

#[test]
fn response_checks() {
    let ok = [0x80, 1, 0, 0, 0, 10, 0, 0, 0, 0];
    assert_eq!(parse_response(&ok, ST_NO_SESSIONS), Ok(&[][..]));
    assert_eq!(parse_response(&ok, ST_SESSIONS), Err(Error::Malformed));
    assert_eq!(parse_response(&ok[..9], ST_NO_SESSIONS), Err(Error::BadResponseSize));
    let mut sz = ok;
    sz[5] = 11;
    assert_eq!(parse_response(&sz, ST_NO_SESSIONS), Err(Error::Malformed));
    let mut rc = ok;
    rc[9] = 5;
    assert_eq!(parse_response(&rc, ST_SESSIONS), Err(Error::Tpm(5)));
    assert_eq!(session_params(&[0, 0, 0, 2, 9, 9, 7]), Ok(&[9u8, 9][..]));
    assert_eq!(session_params(&[0, 0, 0, 9, 9, 9]), Err(Error::Malformed));
    assert_eq!(session_params(&[0, 0]), Err(Error::Malformed));
}

#[test]
fn release_policy_matches_wire_vectors() {
    use azos_tpm::policy::*;
    let image = core::array::from_fn(|i| i as u8);
    let key = key_name(&core::array::from_fn(|i| i as u8));
    let hex = |d: Digest| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(hex(approved(10, &image, None, &key).unwrap()), "fa366015d487588bd2c8f20d448ca9cf75c1222113e74defae13c4b0f72cfd74");
    let signed = approval_hash(&approved(10, &image, Some(3), &key).unwrap());
    assert_eq!(hex(signed), "e59b0aff1b88a1151fd56d449c63dab5a052642f9cb45ff28250513f6adcdbfe");
    assert_eq!(hex(root(Some(&key), 1 << 7, &[[0x42; 32]]).unwrap()), "5ad5e78ad575f46c4a40609467efa846c3400f8af0e562b207e365ed0788dd45");
    assert_eq!(root(Some(&key), 3, &[ZERO, [0xff; 32]]), Err(Error::BadArgument));
    assert_eq!(root(Some(&key), 3, &[[1; 32]]), Err(Error::BadArgument));
    assert_eq!(approved(24, &image, None, &key), Err(Error::BadArgument));
    assert_eq!(approved(10, &image, Some(65), &key), Err(Error::BadApproval));
}

#[test]
fn approval_requires_exact_record() {
    use azos_tpm::approval::*;
    let mut a = Approval::new(NO_EPOCH, [0x12; 32], &[[0x56; 32], [0x78; 32]]).unwrap();
    a.signature = [0x34; 64];
    let full = a.to_bytes();
    let bytes = &full[..a.wire_len()];
    assert_eq!(bytes.len(), HEAD_BYTES + 64);
    assert_eq!(&bytes[..12], b"TPOL\x02\0\x02\0\xff\xff\xff\xff");
    assert_eq!(&bytes[12..44], &a.image_id);
    assert_eq!(&bytes[44..108], &a.signature);
    assert_eq!(a.boot_code(), &[[0x56; 32], [0x78; 32]]);
    assert_eq!(Approval::parse(bytes), Ok(a));
    assert_eq!(a.floor_epoch(), None);
    let mut epoch = bytes.to_vec();
    epoch[8..12].copy_from_slice(&64u32.to_le_bytes());
    assert_eq!(Approval::parse(&epoch).unwrap().floor_epoch(), Some(64));
    epoch[8] += 1;
    assert_eq!(Approval::parse(&epoch), Err(Error::BadApproval));
    assert_eq!(Approval::parse(&full[..HEAD_BYTES + 32]), Err(Error::Malformed), "a count past the bytes");
    assert_eq!(Approval::parse(&full), Err(Error::Malformed), "a count short of the bytes");
    assert_eq!(Approval::parse(&[0; MAX_BYTES + 1]), Err(Error::Malformed));
    for field in [0, 4, 6] {
        let mut bad = bytes.to_vec();
        bad[field] ^= 1;
        assert_eq!(Approval::parse(&bad), Err(Error::Malformed));
    }
}

#[test]
fn device_tree_tis_mmio_node() {
    use azos_tpm::mmio::{dt_node, DtNode};
    // QEMU's tpm-tis-device on the virt machines: one compatible, five locality pages.
    assert_eq!(dt_node(b"tcg,tpm-tis-mmio\0", 0x0c00_0000, 0x5000), DtNode::Window(0x0c00_0000));
    assert_eq!(dt_node(b"vendor,tpm\0tcg,tpm-tis-mmio\0", 0x1000_0000, 0x1000), DtNode::Window(0x1000_0000));
    assert_eq!(dt_node(b"tcg,tpm_tis-spi\0", 0x0c00_0000, 0x5000), DtNode::Other);
    assert_eq!(dt_node(b"tcg,tpm-tis-mmio-x\0", 0x0c00_0000, 0x5000), DtNode::Other);
    assert_eq!(dt_node(b"tcg,tpm-tis-mmio\0", 0x0c00_0800, 0x5000), DtNode::Unusable);
    assert_eq!(dt_node(b"tcg,tpm-tis-mmio\0", 0x0c00_0000, 0xFFF), DtNode::Unusable);
    assert_eq!(dt_node(b"tcg,tpm-tis-mmio\0", u64::MAX & !0xFFF, 0x1000), DtNode::Unusable);
}
