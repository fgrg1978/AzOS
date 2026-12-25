// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Fuzz entry `usb_class`: every parser of a class driver that reads bytes a device sent, and the words of a ring-3 driver's window. Each parser reads the whole input.

use azos_scsi::bbb::Csw;
use azos_scsi::initiator::{parse_inquiry, parse_luns, parse_read_capacity_10, parse_sense};
use azos_scsi::uas::parse_answer;
use azos_usb::class::cdc::ntb::{Params, Rx16, Tx16, NTH16_LEN};
use azos_usb::class::cdc::{mac_from_string, parse_comm};
use azos_usb::class::smsc95xx::{frame_at, FCS_LEN};
use azos_usb::ring3::wire;
use azos_usb::MAX_PIPES;

/// Largest block built for a device, as a driver's transmit buffer.
const TX_CAP: usize = 2048;

/// What the walk accepted, so the seeds can show it ran.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Seen {
    pub datagrams: usize,
    pub sent: usize,
    pub frames: usize,
    pub csw: bool,
    pub transfers: usize,
}

pub fn usb_class(data: &[u8]) -> Seen {
    let mut seen = Seen { datagrams: ntb_rx(data).len(), sent: ntb_tx(data), frames: smsc_rx(data), ..Seen::default() };
    let _ = parse_comm(data, data.first().copied().unwrap_or(0));
    let _ = mac_from_string(data);
    seen.csw = scsi(data);
    seen.transfers = window(data);
    seen
}

/// Datagrams of a received NTB, each inside the block.
fn ntb_rx(data: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let Ok(mut r) = Rx16::open(data, data.len()) else { return out };
    while let Ok(Some((off, len))) = r.next(data) {
        assert!(len > 0 && off >= NTH16_LEN && off + len <= data.len(), "datagram {off}+{len} of {}", data.len());
        out.push((off, len));
        assert!(out.len() <= 2 * data.len(), "the walk does not end");
    }
    assert_eq!(r.next(data), Ok(None), "a block goes on after its end");
    out
}

/// A block built to the limits the device states holds what was put in it.
fn ntb_tx(data: &[u8]) -> usize {
    let Some(p) = Params::parse(data) else { return 0 };
    let limits = p.tx(TX_CAP);
    assert!(limits.max_size <= TX_CAP && limits.ndp_align.is_power_of_two());
    let mut block = vec![0xee; TX_CAP];
    let mut tx = Tx16::new(limits);
    let mut sent = Vec::new();
    for (i, &len) in data.iter().enumerate() {
        let frame = vec![i as u8; len as usize];
        if tx.add(&frame, &mut |off, b| block[off..off + b.len()].copy_from_slice(b)) {
            sent.push(frame);
        }
    }
    if sent.is_empty() {
        return 0;
    }
    let total = tx.finish(&mut |off, b| block[off..off + b.len()].copy_from_slice(b));
    assert!(total <= limits.max_size);
    let got: Vec<&[u8]> = ntb_rx(&block[..total]).into_iter().map(|(off, len)| &block[off..off + len]).collect();
    assert_eq!(got, sent);
    sent.len()
}

/// The frames of one receive transfer of a SMSC95xx.
fn smsc_rx(data: &[u8]) -> usize {
    let (mut at, mut n) = (0, 0);
    while let Some(sts) = data.get(at..at + 4) {
        let sts = u32::from_le_bytes([sts[0], sts[1], sts[2], sts[3]]);
        let Some((off, len, _, next)) = frame_at(sts, at, data.len()) else { break };
        assert!(off == at + 4 && off + len + FCS_LEN <= data.len(), "frame {off}+{len} of {}", data.len());
        assert!(next > at && next % 4 == 0);
        (at, n) = (next, n + 1);
    }
    n
}

fn scsi(data: &[u8]) -> bool {
    let _ = parse_inquiry(data).map(|i| i.is_block_device());
    if let Ok(c) = parse_read_capacity_10(data) {
        assert!(c.sectors != 0 && c.sectors <= u64::from(u32::MAX));
    }
    if let Some(s) = parse_sense(data) {
        assert!(s.key <= 0xf);
    }
    let mut luns = [0u8; 16];
    let n = parse_luns(data, &mut luns);
    assert!(n <= luns.len() && luns[..n].iter().all(|&l| l <= 15));
    if let Some(a) = parse_answer(data) {
        assert_eq!(a.tag().to_be_bytes(), data[2..4]);
    }
    let csw = Csw::parse(data);
    if let Some(c) = csw {
        assert_eq!(c.encode(), data, "not a status wrapper, or read wrong");
    }
    csw.is_some()
}

/// What a decoder takes, it takes whole: the encoder gives the same words back.
fn window(data: &[u8]) -> usize {
    let words: Vec<u64> = data.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect();
    for w in words.chunks_exact(2).map(|w| [w[0], w[1]]) {
        if let Some(r) = wire::Request::decode(w) {
            assert_eq!(r.encode(), w);
        }
        assert_eq!(wire::Reply::decode(w).encode(), w);
        if let Some((pipe, c)) = wire::decode_comp(w) {
            assert!((pipe as usize) < MAX_PIPES);
            assert_eq!(wire::decode_comp(wire::encode_comp(pipe, &c)), Some((pipe, c)));
        }
    }
    let mut transfers = 0;
    for w in words.chunks_exact(4).map(|w| [w[0], w[1], w[2], w[3]]) {
        if let Some(e) = wire::Event::decode(w) {
            assert_eq!(wire::Event::decode(e.encode()), Some(e));
        }
        if let Some((pipe, open, t)) = wire::decode_sub(w) {
            assert!((pipe as usize) < MAX_PIPES, "pipe {pipe}");
            assert_eq!(wire::encode_sub(pipe, open, &t), w);
            transfers += 1;
        }
    }
    transfers
}

#[cfg(test)]
mod replay {
    use super::*;

    #[test]
    fn class_seeds_replay_clean() {
        let n = azos_fuzz_replay::replay(env!("CARGO_MANIFEST_DIR"), "usb", "usb_class", |d| {
            usb_class(d);
        });
        assert!(n >= 14, "{n} inputs");
    }

    #[test]
    fn class_seeds_reach_their_parsers() {
        let seeds = azos_fuzz_replay::inputs(env!("CARGO_MANIFEST_DIR"), "usb", "usb_class");
        let get = |n: &str| usb_class(&seeds.iter().find(|(p, _)| p.ends_with(n)).expect(n).1);
        assert_eq!(get("ntb_two_datagrams").datagrams, 2);
        assert_eq!(get("ntb_datagram_outside").datagrams, 0);
        assert_eq!(get("ntb_chain_backwards").datagrams, 1);
        assert!(get("ncm_params").sent > 0);
        assert_eq!(get("smsc_two_frames").frames, 2);
        assert_eq!(get("smsc_past_end").frames, 0);
        assert!(get("csw_ok").csw && !get("csw_bad_signature").csw);
        assert_eq!((get("window_transfer").transfers, get("window_bad_pipe").transfers), (1, 0));
    }
}
