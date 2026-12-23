// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot self-tests: hand-built frames to invented hosts, one ARP entry, and ports 7501, 7601, 7701 and 7777.
//! A normal image does not run them. Ring-3 programs may already be binding those ports.

use crate::*;

/// `nic_present`: the ARP learn and the broadcast and multicast sends run. Otherwise they are skipped.
/// The TCP cases need a listener, and the stack opens none before the entropy pool is seeded: its index has no key yet.
pub(crate) fn run(nic_present: bool) {
    let tcp_opens = azos_net::net_random_fill(&mut []);
    {
        use azos_net::ip;
        let src = [10u8, 0, 2, 15];
        let dst = [10u8, 0, 2, 99];
        let mut h = [0u8; ip::IP_HDR_MIN];
        ip::build_header(&mut h, ip::IP_PROTO_UDP, &src, &dst, 8);

        let mut bad = 0u64;
        // RFC 791 §3.1: version in the high 4 bits, IHL in 32-bit words. 0x45 is IPv4 with a 5-word header. 0x54 is the nibbles swapped.
        if h[0] != 0x45 { bad |= 1; }
        if h[9] != 17 { bad |= 2; }
        if u16::from_be_bytes([h[2], h[3]]) != 28 { bad |= 4; }
        if h[12..16] != src || h[16..20] != dst { bad |= 8; }
        // RFC 1071: a well-formed header sums to 0xFFFF including its own checksum, so the one's complement of that sum is 0.
        if ip::checksum(&h) != 0 { bad |= 16; }

        // RFC 894: ethertype is big-endian. IPv4 is 0x0800. Written reversed it is 0x0008.
        {
            use azos_net::ethernet;
            let dmac = [0xAAu8, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
            let smac = [0x52u8, 0x54, 0x00, 0x12, 0x34, 0x56];
            let mut f = [0u8; 64];
            let n = ethernet::build(&mut f, &dmac, &smac, ethernet::ETH_TYPE_IP, &[1, 2, 3, 4]);
            if f[0..6] != dmac { bad |= 32; }
            if f[6..12] != smac { bad |= 64; }
            if u16::from_be_bytes([f[12], f[13]]) != 0x0800 { bad |= 128; }
            if n != 14 + 4 { bad |= 256; }
        }

        // RFC 768: an all-zero checksum means the transmitter generated none. IPv4 allows it.
        {
            use azos_net::{ip, udp};
            let me = azos_net::net_get_ip();
            let my_mac = azos_net::net_get_mac();
            const P_DST: u16 = 7501;
            const P_SRC: u16 = 7502;
            let sock = udp::bind(P_DST);
            if sock < 0 {
                bad |= 512;
            } else {
                let payload = b"rfc768";
                let udp_len = 8 + payload.len();
                let total = ip::IP_HDR_MIN + udp_len;
                let mut pkt = [0u8; 64];
                // IPv4 header, by hand (RFC 791 §3.1). Checksum at 10..12 stays zero until it is computed.
                pkt[0] = 0x45;
                pkt[1] = 0;
                pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
                pkt[6..8].copy_from_slice(&0u16.to_be_bytes());
                pkt[8] = 64;
                pkt[9] = 17;
                pkt[12..16].copy_from_slice(&[10, 0, 2, 200]);
                pkt[16..20].copy_from_slice(&me);
                let ck = ip::checksum(&pkt[..ip::IP_HDR_MIN]);
                pkt[10..12].copy_from_slice(&ck.to_be_bytes());
                let u = ip::IP_HDR_MIN;
                pkt[u..u + 2].copy_from_slice(&P_SRC.to_be_bytes());
                pkt[u + 2..u + 4].copy_from_slice(&P_DST.to_be_bytes());
                pkt[u + 4..u + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
                pkt[u + 6..u + 8].copy_from_slice(&0u16.to_be_bytes());
                pkt[u + 8..u + 8 + payload.len()].copy_from_slice(payload);

                ip::handle(&pkt[..total], &my_mac, &me);

                let mut buf = [0u8; 32];
                let mut src_ip = [0u8; 4];
                let mut src_port = 0u16;
                let n = udp::recvfrom(sock, &mut buf, &mut src_ip, &mut src_port);
                if !azos_limits::NET_UDP_ZERO_CSUM_V4 {
                    if n != udp::RECV_EMPTY { bad |= 1024; }
                } else {
                    if n != payload.len() as i32 { bad |= 1024; }
                    else if &buf[..n as usize] != payload { bad |= 2048; }
                    if src_port != P_SRC { bad |= 4096; }
                    if src_ip != [10, 0, 2, 200] { bad |= 8192; }
                }
                udp::close(sock);
            }
        }

        // RFC 793: `data_off` is the high 4 bits of byte 12 and counts 32-bit words. The checksum covers the pseudo-header plus the segment.
        if tcp_opens {
            use azos_net::{ip, tcp};
            const P_LISTEN: u16 = 7601;
            const P_REMOTO: u16 = 7602;
            let me = azos_net::net_get_ip();
            let foreign = [10u8, 0, 2, 201];
            if let Some(l) = tcp::TcpHandle::listen(P_LISTEN) {
                let mut seg = [0u8; 20];
                seg[0..2].copy_from_slice(&P_REMOTO.to_be_bytes());
                seg[2..4].copy_from_slice(&P_LISTEN.to_be_bytes());
                seg[4..8].copy_from_slice(&0x0001_0000u32.to_be_bytes());
                seg[8..12].copy_from_slice(&0u32.to_be_bytes());
                seg[12] = 5 << 4;      // data offset = 5 words = 20 bytes
                seg[13] = 0x02;        // SYN
                seg[14..16].copy_from_slice(&8192u16.to_be_bytes());
                seg[18..20].copy_from_slice(&0u16.to_be_bytes());

                // Pseudo-header + segment, RFC 793 §3.1.
                let mut ps = [0u8; 12 + 20];
                ps[0..4].copy_from_slice(&foreign);
                ps[4..8].copy_from_slice(&me);
                ps[8] = 0;
                ps[9] = 6;
                ps[10..12].copy_from_slice(&20u16.to_be_bytes());
                ps[12..32].copy_from_slice(&seg);
                let ck = ip::checksum(&ps);
                seg[16..18].copy_from_slice(&ck.to_be_bytes());

                tcp::handle_checked(&foreign, &me, &seg);

                // RFC 793: the listener stays in `Listen`. The SYN creates a new connection, and `SynRcvd` is the sign the segment was taken.
                match tcp::TcpHandle::find(P_LISTEN, tcp::TcpState::SynRcvd) {
                    Some(c) => c.close(),
                    None => bad |= 1 << 15,
                }
                l.close();
            } else {
                bad |= 1 << 14;
            }
        }

        // RFC 793 §3.1. Unknown options are skipped by their length byte. Missing that falls through to the RFC 879 default of 536.
        if tcp_opens {
            use azos_net::{ip, tcp};
            let me = azos_net::net_get_ip();
            let foreign = [10u8, 0, 2, 203];
            const P_L: u16 = 7402;

            // NOP, unknown kind 250 len 4, then MSS. 1200 is not 1460: returning our own constant would pass against 1460.
            let probe = |opts: &[u8], port: u16| -> u16 {
                let hdr_words = (20 + opts.len()) / 4;
                let tlen = 20 + opts.len();
                let mut seg = [0u8; 40];
                seg[0..2].copy_from_slice(&port.to_be_bytes());
                seg[2..4].copy_from_slice(&P_L.to_be_bytes());
                seg[4..8].copy_from_slice(&0x0002_0000u32.to_be_bytes());
                seg[12] = (hdr_words as u8) << 4;
                seg[13] = 0x02;
                seg[14..16].copy_from_slice(&8192u16.to_be_bytes());
                seg[20..20 + opts.len()].copy_from_slice(opts);

                let mut ps = [0u8; 12 + 40];
                ps[0..4].copy_from_slice(&foreign);
                ps[4..8].copy_from_slice(&me);
                ps[9] = 6;
                ps[10..12].copy_from_slice(&(tlen as u16).to_be_bytes());
                ps[12..12 + tlen].copy_from_slice(&seg[..tlen]);
                let ck = ip::checksum(&ps[..12 + tlen]);
                seg[16..18].copy_from_slice(&ck.to_be_bytes());

                tcp::handle_checked(&foreign, &me, &seg[..tlen]);
                match tcp::TcpHandle::find(P_L, tcp::TcpState::SynRcvd) {
                    Some(c) => {
                        let m = c.remote_mss();
                        c.close();
                        m
                    }
                    None => 0,
                }
            };

            if let Some(l) = tcp::TcpHandle::listen(P_L) {
                if probe(&[1, 250, 4, 0, 0, 2, 4, 0x04, 0xB0, 1, 1, 1], 7501) != 1200 {
                    bad |= 1 << 18;
                }
                // No MSS option at all. RFC 879 default is 536, not our own 1460.
                if probe(&[1, 1, 1, 1], 7502) != 536 {
                    bad |= 1 << 17;
                }
                // An advertised MSS of 0 is floored. `send_data` sizes every segment by it. Same floor Linux applies as tcp_min_snd_mss.
                if probe(&[2, 4, 0, 0, 1, 1, 1, 1], 7503) != 64 {
                    bad |= 1 << 16;
                }
                l.close();
            } else {
                bad |= 1 << 19;
            }
        }

        // RFC 826: learn the sender even when the request is not for us. `hlen` and `plen` are single bytes.
        {
            use azos_net::arp;
            let me = azos_net::net_get_ip();
            let my_mac = azos_net::net_get_mac();
            let foreign_ip = [10u8, 0, 2, 202];
            let foreign_mac = [0x02u8, 0x11, 0x22, 0x33, 0x44, 0x55];

            let mut a = [0u8; 28];
            a[0..2].copy_from_slice(&1u16.to_be_bytes());
            a[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
            a[4] = 6;
            a[5] = 4;
            a[6..8].copy_from_slice(&1u16.to_be_bytes());
            a[8..14].copy_from_slice(&foreign_mac);
            a[14..18].copy_from_slice(&foreign_ip);
            a[18..24].copy_from_slice(&[0u8; 6]);
            a[24..28].copy_from_slice(&me);

            // The cache is per interface, found by our MAC. With no NIC there is nothing to learn on.
            if nic_present {
                arp::handle(&a, &my_mac, &me);
                match arp::lookup(&foreign_ip) {
                    Some(m) if m == foreign_mac => {}
                    _ => bad |= 1 << 32,
                }
                // Invented binding. A real host at that address must not be sent this MAC.
                arp::forget(&foreign_ip);
                if arp::lookup(&foreign_ip).is_some() { bad |= 1 << 37; }
            }
        }

        // A stack that ignores the checksum still accepts a good datagram. The corrupt one has to be dropped.
        {
            use azos_net::{ip, udp};
            let me = azos_net::net_get_ip();
            let my_mac = azos_net::net_get_mac();
            let foreign = [10u8, 0, 2, 203];
            const P_DST: u16 = 7701;
            const P_SRC: u16 = 7702;
            let sock = udp::bind(P_DST);
            if sock < 0 {
                bad |= 1 << 33;
            } else {
                let payload = b"ck";
                let udp_len = 8 + payload.len();
                let mut u = [0u8; 16];
                u[0..2].copy_from_slice(&P_SRC.to_be_bytes());
                u[2..4].copy_from_slice(&P_DST.to_be_bytes());
                u[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
                u[8..8 + payload.len()].copy_from_slice(payload);
                let mut ps = [0u8; 12 + 16];
                ps[0..4].copy_from_slice(&foreign);
                ps[4..8].copy_from_slice(&me);
                ps[9] = 17;
                ps[10..12].copy_from_slice(&(udp_len as u16).to_be_bytes());
                ps[12..12 + udp_len].copy_from_slice(&u[..udp_len]);
                let mut ck = ip::checksum(&ps[..12 + udp_len]);
                // RFC 768: a checksum that computes to zero is transmitted as 0xFFFF, because zero means "no checksum".
                if ck == 0 { ck = 0xFFFF; }
                u[6..8].copy_from_slice(&ck.to_be_bytes());

                let entregar = |udp_bytes: &[u8]| {
                    let total = ip::IP_HDR_MIN + udp_bytes.len();
                    let mut pkt = [0u8; 64];
                    pkt[0] = 0x45;
                    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                    pkt[8] = 64;
                    pkt[9] = 17;
                    pkt[12..16].copy_from_slice(&foreign);
                    pkt[16..20].copy_from_slice(&me);
                    let ick = ip::checksum(&pkt[..ip::IP_HDR_MIN]);
                    pkt[10..12].copy_from_slice(&ick.to_be_bytes());
                    pkt[ip::IP_HDR_MIN..total].copy_from_slice(udp_bytes);
                    ip::handle(&pkt[..total], &my_mac, &me);
                };

                entregar(&u[..udp_len]);
                let mut buf = [0u8; 16];
                if udp::recv(sock as usize, &mut buf) != payload.len() as i32 {
                    bad |= 1 << 34;
                }

                let mut roto = u;
                roto[8] ^= 0x01;
                entregar(&roto[..udp_len]);
                let mut b2 = [0u8; 16];
                if udp::recv(sock as usize, &mut b2) > 0 {
                    bad |= 1 << 35;
                }
                udp::close(sock);
            }
        }

        {
            use azos_net::ip;
            let me = azos_net::net_get_ip();
            let my_mac = azos_net::net_get_mac();
            let foreign = [10u8, 0, 2, 204];

            let mut icmp = [0u8; 12];
            icmp[0] = 8;
            icmp[1] = 0;
            icmp[4..6].copy_from_slice(&0xBEEFu16.to_be_bytes());
            icmp[6..8].copy_from_slice(&0x0007u16.to_be_bytes());
            icmp[8..12].copy_from_slice(b"ping");
            let ck = ip::checksum(&icmp);
            icmp[2..4].copy_from_slice(&ck.to_be_bytes());

            // The handler drops `checksum(data) != 0`. A bad construction here would look like a missing reply.
            if ip::checksum(&icmp) != 0 { bad |= 1 << 20; }

            let total = ip::IP_HDR_MIN + icmp.len();
            let mut pkt = [0u8; 64];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 1;
            pkt[12..16].copy_from_slice(&foreign);
            pkt[16..20].copy_from_slice(&me);
            let ick = ip::checksum(&pkt[..ip::IP_HDR_MIN]);
            pkt[10..12].copy_from_slice(&ick.to_be_bytes());
            pkt[ip::IP_HDR_MIN..total].copy_from_slice(&icmp);
            // The reply leaves via the NIC. A panic or a checksum drop is what shows from here.
            ip::handle(&pkt[..total], &my_mac, &me);
        }

        {
            use azos_net::ip;
            let me = azos_net::net_get_ip();
            let my_mac = azos_net::net_get_mac();
            // RFC 919: limited broadcast, never forwarded off the link.
            if nic_present
                && ip::send(&my_mac, &me, &[255, 255, 255, 255], ip::IP_PROTO_UDP, b"bcast") != 0 {
                bad |= 1 << 21;
            }
            // RFC 922: subnet broadcast, network | ~mask.
            let m = azos_net::net_get_mask();
            let mut subnet = [0u8; 4];
            for i in 0..4 { subnet[i] = (me[i] & m[i]) | !m[i]; }
            if nic_present && ip::send(&my_mac, &me, &subnet, ip::IP_PROTO_UDP, b"bcast") != 0 {
                bad |= 1 << 22;
            }
        }

        {
            use azos_net::{igmp, ip};
            let me = azos_net::net_get_ip();
            let my_mac = azos_net::net_get_mac();

            // RFC 1112 §6.4: only the low 23 bits travel, so 32 groups share one Ethernet address.
            if igmp::multicast_mac(&[224, 1, 2, 3]) != [0x01, 0x00, 0x5E, 0x01, 0x02, 0x03] {
                bad |= 1 << 23;
            }
            if igmp::multicast_mac(&[224, 128, 1, 1]) != igmp::multicast_mac(&[225, 0, 1, 1]) {
                bad |= 1 << 24;
            }

            // RFC 1112 §4: 224.0.0.0/4 and nothing else. 223.255.255.255 is the last unicast, 240.0.0.0 the first reserved.
            if !igmp::is_multicast(&[224, 0, 0, 1]) || !igmp::is_multicast(&[239, 255, 255, 255])
                || igmp::is_multicast(&[223, 255, 255, 255]) || igmp::is_multicast(&[240, 0, 0, 0]) {
                bad |= 1 << 25;
            }

            // RFC 1112 §6.1: every host is a permanent member of all-hosts. A group nobody joined stays out.
            if !igmp::is_joined(&igmp::ALL_HOSTS) || igmp::is_joined(&[239, 9, 9, 9]) {
                bad |= 1 << 26;
            }

            const GRP: [u8; 4] = [239, 1, 2, 3];
            if igmp::join(&GRP) != 0 || !igmp::is_joined(&GRP) { bad |= 1 << 27; }
            // A non-multicast join would put a unicast address in the group table.
            if igmp::join(&[10, 0, 2, 200]) != -1 { bad |= 1 << 28; }

            // RFC 2236 §2: type 0x16, max-resp 0, group in the message. RFC 1071: a correct message folds to 0.
            let rep = igmp::build_message(igmp::IGMP_V2_REPORT, 0, &GRP);
            if rep[0] != 0x16 || rep[1] != 0 || rep[4..8] != GRP || ip::checksum(&rep) != 0 {
                bad |= 1 << 29;
            }

            if nic_present && ip::send(&my_mac, &me, &GRP, ip::IP_PROTO_UDP, b"mcast") != 0 {
                bad |= 1 << 30;
            }

            let mut q = igmp::build_message(igmp::IGMP_MEMBERSHIP_QUERY, 100, &[0, 0, 0, 0]);
            q[3] ^= 0xFF;
            igmp::handle(&q);

            if igmp::leave(&GRP) != 0 || igmp::is_joined(&GRP) { bad |= 1 << 31; }
            if igmp::leave(&GRP) != -2 { bad |= 1 << 36; }
        }

        let mut bad2 = 0u32;
        {
            use azos_net::dns;
            const TX: u16 = 0x1234;

            // RFC 1035 §4.1.4: the answer NAME is a compression pointer. 0xC0 is not a label length.
            let mut r = [0u8; 64];
            r[0..2].copy_from_slice(&TX.to_be_bytes());
            r[2] = 0x81; r[3] = 0x80;
            r[5] = 1;
            r[7] = 1;
            r[12] = 2; r[13] = b'a'; r[14] = b'b'; r[15] = 0;
            r[17] = 1;
            r[19] = 1;
            r[20] = 0xC0; r[21] = 12;
            r[23] = 1;
            r[25] = 1;
            r[29] = 60;
            r[31] = 4;
            r[32] = 10; r[33] = 0; r[34] = 2; r[35] = 99;
            if dns::parse_response(&r[..36], TX) != Some([10, 0, 2, 99]) {
                bad2 |= 1 << 0;
            }

            if dns::parse_response(&r[..36], TX ^ 0xFFFF).is_some() { bad2 |= 1 << 1; }

            // QR=0 is a query, not a response.
            let mut q = r; q[2] = 0x01;
            if dns::parse_response(&q[..36], TX).is_some() { bad2 |= 1 << 2; }

            // NXDOMAIN (rcode 3) carries no address.
            let mut e = r; e[3] = 0x83;
            if dns::parse_response(&e[..36], TX).is_some() { bad2 |= 1 << 3; }

            // ancount 0. The header decides how many records exist.
            let mut z = r; z[7] = 0;
            if dns::parse_response(&z[..36], TX).is_some() { bad2 |= 1 << 4; }

            // RFC 1035 allows a pointer backward. This one aims at itself. `skip_name` has to bound the jumps or this hangs.
            let mut loopy = r;
            loopy[20] = 0xC0; loopy[21] = 20;
            if dns::parse_response(&loopy[..36], TX).is_some() { bad2 |= 1 << 5; }

            // No short length may panic, and a header-only response is not an answer.
            for n in 0..36usize {
                if dns::parse_response(&r[..n], TX).is_some() { bad2 |= 1 << 6; }
            }

            // RDLENGTH claims 200 bytes inside a 38-byte packet.
            let mut over = r; over[31] = 200;
            if dns::parse_response(&over[..36], TX).is_some() { bad2 |= 1 << 7; }
        }

        {
            use azos_net::ntp;
            let mut good = [0u8; 48];
            good[0] = 0x24;          // LI=0, VN=4, mode=4 (server)
            good[1] = 2;
            if !ntp::header_acceptable(&good) { bad2 |= 1 << 8; }

            // Mode 3 is a client packet. A peer that echoes our request could set the clock.
            let mut m = good; m[0] = 0x23;
            if ntp::header_acceptable(&m) { bad2 |= 1 << 9; }

            // LI=3: the server is not synchronised itself.
            let mut li = good; li[0] = 0xE4;
            if ntp::header_acceptable(&li) { bad2 |= 1 << 10; }

            // Stratum 0 is kiss-o'-death. The timestamp fields carry a four-character ASCII code, not a time.
            let mut k = good; k[1] = 0;
            if ntp::header_acceptable(&k) { bad2 |= 1 << 11; }

            let mut u = good; u[1] = 16;
            if ntp::header_acceptable(&u) { bad2 |= 1 << 12; }

            // A short packet is refused before any field is indexed.
            for n in 0..48usize {
                if ntp::header_acceptable(&good[..n]) { bad2 |= 1 << 13; }
            }
        }

        {
            use azos_net::ipv6;

            // RFC 8064 §3: the link-local is an RFC 7217 opaque identifier in fe80::/64, never the MAC's EUI-64.
            let mac = azos_net::net_get_mac();
            let ll = ipv6::ipv6_link_local();
            if ipv6::ipv6_ready()
                && (ll[..8] != ipv6::LINK_LOCAL_PREFIX || (ll[11..13] == [0xFF, 0xFE] && ll[13..] == mac[3..]))
            {
                bad2 |= 1 << 14;
            }
            let want_ll: [u8; 16] = [
                0xFE, 0x80, 0, 0, 0, 0, 0, 0,
                0x50, 0x54, 0x00, 0xFF, 0xFE, 0x12, 0x34, 0x56,
            ];

            // RFC 4291 §2.7.1: FF02::1:FFXX:XXXX over the low 24 bits. Neighbour Solicitations go here, not to all-nodes.
            let sn = ipv6::solicited_node(&want_ll);
            let want_sn: [u8; 16] = [
                0xFF, 0x02, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0x01, 0xFF, 0x12, 0x34, 0x56,
            ];
            if sn != want_sn { bad2 |= 1 << 15; }

            // Only the low 24 bits participate. Addresses that differ above byte 13 map to the same group.
            let mut other = want_ll; other[8] ^= 0xFF; other[12] ^= 0xFF;
            if ipv6::solicited_node(&other) != want_sn { bad2 |= 1 << 16; }

            // RFC 4291 §2.7: multicast is exactly FF00::/8, and all-nodes is FF02::1.
            if !ipv6::is_multicast(&want_sn) { bad2 |= 1 << 17; }
            if ipv6::is_multicast(&want_ll)  { bad2 |= 1 << 18; }
            let all_nodes: [u8; 16] = [0xFF, 0x02, 0,0,0,0,0,0, 0,0,0,0,0,0,0, 0x01];
            if !ipv6::is_all_nodes(&all_nodes) { bad2 |= 1 << 19; }
            if ipv6::is_all_nodes(&want_sn)    { bad2 |= 1 << 20; }

            // RFC 8200 §8.1: over IPv6 the UDP checksum is mandatory. A zero field is malformed.
            // Membership is the filter. A group we did not join must not arrive.
            let me6 = ipv6::ipv6_link_local();
            if ipv6::ipv6_ready() {
                use azos_net::udp;
                const P6: u16 = 7601;
                let sock = udp::bind6(P6);
                if sock < 0 {
                    bad2 |= 1 << 21;
                } else {
                    let si = sock as usize;
                    let mut seg = [0u8; 12];
                    seg[0..2].copy_from_slice(&7602u16.to_be_bytes());
                    seg[2..4].copy_from_slice(&P6.to_be_bytes());
                    seg[4..6].copy_from_slice(&12u16.to_be_bytes());
                    seg[8..12].copy_from_slice(b"v6ok");
                    let peer: [u8; 16] = [
                        0xFE, 0x80, 0, 0, 0, 0, 0, 0,
                        0x02, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55,
                    ];
                    let ck = ipv6::pseudo_checksum(&peer, &me6, ipv6::NEXTHDR_UDP, &seg);
                    seg[6..8].copy_from_slice(&ck.to_be_bytes());

                    let build = |dst: &[u8; 16], seg: &[u8; 12]| -> [u8; 52] {
                        let mut f = [0u8; 52];
                        f[0] = 0x60;
                        f[4..6].copy_from_slice(&12u16.to_be_bytes());
                        f[6] = ipv6::NEXTHDR_UDP;
                        f[7] = 64;
                        f[8..24].copy_from_slice(&peer);
                        f[24..40].copy_from_slice(dst);
                        f[40..52].copy_from_slice(seg);
                        f
                    };

                    let mut rx = [0u8; 16];

                    let never: [u8; 16] = [
                        0xFF, 0x02, 0,0,0,0,0,0, 0,0,0,0, 0xDE, 0xAD, 0xBE, 0xEF,
                    ];
                    ipv6::ipv6_rx(&build(&never, &seg), 52);
                    if udp::recv(si, &mut rx) > 0 { bad2 |= 1 << 22; }

                    let mut zck = seg; zck[6] = 0; zck[7] = 0;
                    ipv6::ipv6_rx(&build(&me6, &zck), 52);
                    if udp::recv(si, &mut rx) > 0 { bad2 |= 1 << 23; }

                    // Without a delivery that succeeds, the two refusals above would also pass on a stack that drops everything.
                    ipv6::ipv6_rx(&build(&me6, &seg), 52);
                    let n = udp::recv(si, &mut rx);
                    if n != 4 || &rx[..4] != b"v6ok" { bad2 |= 1 << 24; }

                    udp::close(sock);
                }
            }
        }

        if bad == 0 && bad2 == 0 && !tcp_opens {
            kprintln!("[NET]  RFC probe: TCP cases SKIPPED (entropy pool unseeded){} - the rest conformant",
                if nic_present { "" } else { ", broadcast/multicast wire sends and the ARP learn SKIPPED (no NIC)" });
        } else if bad == 0 && bad2 == 0 && !nic_present {
            kprintln!("[NET]  RFC probe: broadcast/multicast wire sends and the ARP learn SKIPPED (no NIC) - the rest conformant");
        } else if bad == 0 && bad2 == 0 {
            kprintln!("[NET]  RFC 791/894/768/792/793/826/879/919/922/1035/1112/2236/4291/5905 conformant - incl. rejection paths, TCP options, broadcast, multicast, DNS and NTP");
        } else {
            kprintln!("[NET]  RFC {} FAIL mask={:#x} mask2={:#x} - b0={:#x} b9={} len={} ck={:#x}",
                failed_rfcs(bad, bad2), bad, bad2,
                h[0], h[9], u16::from_be_bytes([h[2], h[3]]), ip::checksum(&h));
        }
    }

    // With `0.0.0.0`, `dst == our_ip` would hold for destination `0.0.0.0`, so loopback stays off.
    {
        let ip = azos_net::net_get_ip();
        if ip != [0, 0, 0, 0] {
            let mac = azos_net::net_get_mac();
            let probe = b"loopback-smoke";
            let rc = azos_net::ip::send(
                &mac, &ip, &ip, azos_net::ip::IP_PROTO_UDP, probe);
            if rc != 0 {
                azos_records::kerr!("[NET]  loopback FAIL rc={} - a local destination must not go to ARP", rc);
            } else {
                kprintln!("[NET]  loopback: local delivery OK (never reaches the wire)");

                use azos_net::socket::{self, SockAddr};
                const PUERTO: u16 = 7777;
                let rx = socket::socket_create(azos_abi::net::SocketKind::UDP4);
                let tx = socket::socket_create(azos_abi::net::SocketKind::UDP4);
                if rx >= 0 && tx >= 0 {
                    let dir = SockAddr::v4(ip, PUERTO);
                    let ok_bind = socket::socket_bind(rx, &dir) == 0;
                    let ok_conn = socket::socket_connect(tx, &dir, 0) == 0;
                    let sent = socket::socket_send(tx, b"udp-loopback");
                    let mut buf = [0u8; 32];
                    let got = socket::socket_recv(rx, &mut buf);
                    if ok_bind && ok_conn && sent > 0 && got == sent
                        && &buf[..got as usize] == b"udp-loopback"
                    {
                        kprintln!("[NET]  UDP loopback: round trip OK ({} bytes)", got);
                    } else {
                        kprintln!("[NET]  UDP loopback FAIL: bind={} conn={} sent={} recv={}",
                            ok_bind, ok_conn, sent, got);
                    }
                    socket::socket_close(rx);
                    socket::socket_close(tx);
                } else {
                    azos_records::kerr!("[NET]  UDP loopback: could not create sockets");
                }
            }
        } else {
            kprintln!("[NET]  loopback: no IP assigned yet, check skipped");
        }
    }
}

/// RFC for bit `bit` of the first mask, or of the second when `second`. 0 for a bit no check sets.
fn rfc_of(second: bool, bit: u32) -> u16 {
    match (second, bit) {
        (false, 0..=3) => 791,
        (false, 4) => 1071,
        (false, 5..=8) => 894,
        (false, 9..=13) | (false, 33..=35) => 768,
        (false, 14..=15) => 793,
        (false, 16..=19) => 879,
        (false, 20) => 792,
        (false, 21..=22) => 919,
        (false, 23..=31) | (false, 36) => 1112,
        (false, 32) | (false, 37) => 826,
        (true, 0..=7) => 1035,
        (true, 8..=13) => 5905,
        (true, 14..=20) => 4291,
        (true, 21..=24) => 8200,
        _ => 0,
    }
}

/// Failed RFCs, `/`-separated in bit order, each once (`768/826`). The shape `QEMU_FAIL_RE` (`RFC [0-9/]+ FAIL`) matches.
fn failed_rfcs(bad: u64, bad2: u32) -> alloc::string::String {
    use core::fmt::Write;
    let mut seen = [0u16; 16];
    let mut n = 0;
    let mut out = alloc::string::String::new();
    for (second, mask) in [(false, bad), (true, u64::from(bad2))] {
        for bit in 0..64 {
            if mask & (1u64 << bit) == 0 {
                continue;
            }
            let rfc = rfc_of(second, bit);
            if seen[..n].contains(&rfc) || n == seen.len() {
                continue;
            }
            seen[n] = rfc;
            n += 1;
            if !out.is_empty() {
                out.push('/');
            }
            let _ = write!(out, "{}", rfc);
        }
    }
    out
}
