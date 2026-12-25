// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring versus socket frame cost (`nicq-cost-probe`, never in a shipped build).
//! Three timed runs, smallest kept, because a preemption only adds. Kernel entry and exit are not in the number.

use azos_abi::nic_queue::{self as nq, Desc};
use azos_records::kprintln;
use azos_ipc::memobj::{memobj_create_kernel, MemPerms, MemSpec};
use azos_net::nic_queue::Stamp;
use azos_rings::region::{BytesProducer, RingStep, SpscBytes};
use azos_syscall::nicq::{tx_frame, RxRing, TxRing, SLOT_BYTES};

const N: u32 = 256;
const SLOTS: u32 = 8;
const PORT: u16 = 47_123;
/// UDP payload bytes. With the headers this is an Ethernet frame of 60 bytes.
const PAYLOAD: usize = 18;

fn region() -> Option<(u32, usize, usize)> {
    let pages = nq::ring_bytes(SLOTS).div_ceil(azos_arch::PAGE_SIZE);
    let (r, phys) = memobj_create_kernel(pages, &MemSpec::contig(MemPerms::ReadWrite, false))?;
    Some((r, azos_mm::addr::phys_to_virt(phys), pages * azos_arch::PAGE_SIZE))
}

fn udp_frame(mac: [u8; 6], ip: [u8; 4]) -> [u8; 60] {
    let mut f = [0u8; 60];
    f[..6].copy_from_slice(&mac);
    f[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0x99, 0x99]);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let src = [10, 0, 2, 99];
    let ipl = (20 + 8 + PAYLOAD) as u16;
    let h = &mut f[14..34];
    h[0] = 0x45;
    h[2..4].copy_from_slice(&ipl.to_be_bytes());
    h[8] = 64;
    h[9] = 17;
    h[12..16].copy_from_slice(&src);
    h[16..20].copy_from_slice(&ip);
    let c = azos_net::ip::checksum(h);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    let u = &mut f[34..42];
    u[0..2].copy_from_slice(&9999u16.to_be_bytes());
    u[2..4].copy_from_slice(&PORT.to_be_bytes());
    u[4..6].copy_from_slice(&((8 + PAYLOAD) as u16).to_be_bytes());
    f
}

/// Smallest of three runs, in hundredths of a nanosecond per frame.
fn per_frame(mut lane: impl FnMut() -> bool) -> Option<u64> {
    let mut best = u64::MAX;
    for _ in 0..3 {
        let t = Stamp::of(None).ns;
        for _ in 0..N {
            if !lane() {
                return None;
            }
        }
        best = best.min(Stamp::of(None).ns - t);
    }
    Some(best * 100 / N as u64)
}

fn show(name: &str, v: Option<u64>) {
    match v {
        Some(v) => kprintln!("[NICQ-COST] {} {}.{:02} ns per frame (= instructions under -icount shift=0)", name, v / 100, v % 100),
        None => kprintln!("[NICQ-COST] {} FAILED: a step was refused, no number", name),
    }
}

pub(crate) fn nicq_cost_probe() {
    if !azos_drv_net::net_queue::is_ready() {
        kprintln!("[NICQ-COST] no NIC, no number");
        return;
    }
    let (mac, ip) = (azos_net::net_get_mac(), azos_net::net_get_ip());
    let (Some(rxr), Some(txr)) = (region(), region()) else {
        kprintln!("[NICQ-COST] no region for the rings, no number");
        return;
    };
    let (Some(mut rx), Some(tx)) = (RxRing::lay_out(rxr.0, rxr.2), TxRing::lay_out(txr.0, txr.2)) else {
        kprintln!("[NICQ-COST] the rings did not lay out, no number");
        return;
    };
    let (Some(rxv), Some(txv)) = (SpscBytes::from_header(rxr.1, rxr.2), SpscBytes::from_header(txr.1, txr.2)) else {
        return;
    };
    debug_assert_eq!(rxv.slot_bytes, SLOT_BYTES);
    let frame = udp_frame(mac, ip);
    let mut slot = [0u8; nq::SLOT_PAYLOAD];

    show("rx ring", per_frame(|| {
        let ok = rx.push(Desc { kind: nq::DESC_RX, flags: nq::STAMP_SW, ..Desc::default() }, &frame, Stamp::of(None).ns).is_ok();
        ok && rxv.try_pop(&mut slot).0 != RingStep::Blocked
    }));

    let fd = azos_net::socket_create(azos_abi::net::SocketKind::UDP4);
    let bound = fd >= 0 && azos_net::socket_bind(fd, &azos_net::SockAddr::v4([0; 4], PORT)) >= 0;
    if bound {
        let mut buf = [0u8; 64];
        show("rx socket", per_frame(|| {
            azos_net::ip::handle(&frame[14..], &mac, &ip);
            azos_net::socket_recv(fd, &mut buf) == PAYLOAD as i32
        }));
    } else {
        kprintln!("[NICQ-COST] rx socket FAILED: no kernel UDP socket, no number");
    }

    let mut bcast = [0xFFu8; 60];
    bcast[6..12].copy_from_slice(&mac);
    let mut item = [0u8; nq::DESC_BYTES + 60];
    item[..nq::DESC_BYTES].copy_from_slice(&Desc { kind: nq::DESC_TX, ..Desc::default() }.encode());
    item[nq::DESC_BYTES..].copy_from_slice(&bcast);
    // A NIC refusal (transmit ring full; QEMU drains on its own time) is counted, not failed. Both transmit lanes meet that NIC.
    let nic = azos_net::ip::iface_get(azos_net::PRIMARY_IF).map_or(0, |i| i.nic as usize);
    let mut prod = BytesProducer::new(txv);
    let mut refused = 0u32;
    let mut done = None;
    show("tx ring", per_frame(|| {
        prod.push(0, &item);
        let Ok((_, Some((at, info)))) = tx.advance(done, Some(&mut slot)) else { return false };
        done = Some(at);
        let Ok(f) = tx_frame(&slot, info.len, mac).1 else { return false };
        refused += azos_drv_net::net_queue::submit(nic, f).is_err() as u32;
        true
    }));
    kprintln!("[NICQ-COST] tx ring: {} of {} sends refused by the NIC", refused, 3 * N);

    if bound {
        let dst = azos_net::SockAddr::v4([255; 4], PORT);
        let mut refused = 0u32;
        show("tx socket", per_frame(|| {
            refused += (azos_net::socket::socket_sendto(fd, &[0x5A; PAYLOAD], &dst) != PAYLOAD as i32) as u32;
            true
        }));
        kprintln!("[NICQ-COST] tx socket: {} of {} sends refused", refused, 3 * N);
    }
    if fd >= 0 {
        azos_net::socket_close(fd);
    }
}
