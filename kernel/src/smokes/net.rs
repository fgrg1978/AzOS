// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The DHCP smoke and the two-node TCP smoke.

use crate::*;

/// QEMU user-mode DHCP. After `install_net`, before preemption: it busy-polls, not as a task.
/// Not RISC-V-specific.
#[cfg(feature = "dhcp-smoke")]
#[inline(always)]
pub(crate) fn run_dhcp_smoke() {
    // `dhcp_start` polls once per try, and nothing can be yielded to yet. 200 tries x 20k polls is about 1.7s here.
    fn dhcp_smoke_wait() {
        for _ in 0..20_000 { azos_net::net_poll(); }
    }

    // Start from a wrong address so a pass cannot be CONFIG.INI left untouched.
    azos_net::net_set_ip([0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0]);
    // virtio-pci IRQ mode reads RX only after an RX MSI. The counts bracket the exchange.
    azos_drv_virtio::virtio::net::print_msi_counts("before dhcp");

    if !azos_net::dhcp::dhcp_start(dhcp_smoke_wait) {
        kprintln!("[DHCPSMOKE] FAIL no-lease");
    } else {
        let ip = azos_net::net_get_ip();
        let gw = azos_net::net_get_gateway();
        if ip == [0, 0, 0, 0] {
            kprintln!("[DHCPSMOKE] FAIL bound-but-no-address");
        } else if ip[0] != 10 || ip[1] != 0 || ip[2] != 2 {
            // On QEMU user-mode, anything else is not the lease we were offered.
            kprintln!("[DHCPSMOKE] FAIL unexpected-subnet {}.{}.{}.{}",
                      ip[0], ip[1], ip[2], ip[3]);
        } else {
            kprintln!("[DHCPSMOKE] PASS ip={}.{}.{}.{} gw={}.{}.{}.{}",
                      ip[0], ip[1], ip[2], ip[3], gw[0], gw[1], gw[2], gw[3]);
        }
    }
    azos_drv_virtio::virtio::net::print_msi_counts("after dhcp");
}

/// Two-node TCP echo over a QEMU `socket` link (feature `net-smoke`).
#[cfg(feature = "net-smoke")]
#[inline(always)]
pub(crate) fn net_pair_smoke() {
    const PORT:     u16   = 9100;
    const LEN:      usize = 256;
    const SERVER:   [u8; 4] = [10, 0, 0, 1];
    /// Polls, not seconds. Recompute if this block moves. About 2.4M polls/s before the scheduler preempts, about 20k/s after `sched::start()`. 100M is about 40s.
    const POLLS:    u32   = 100_000_000;

    /// Position-dependent, so a short, duplicated, or reordered segment changes the bytes.
    fn pat(i: usize) -> u8 { (i as u8).wrapping_mul(31).wrapping_add(7) }

    /// Negotiated options. The byte check ignores them. `tools/gate/net_pair_smoke.sh` asserts this line.
    fn report_opts(fd: i32) {
        match azos_net::socket_tcp_conn(fd) {
            Some(h) => {
                let n = h.negotiated();
                match n.wscale {
                    Some((snd, rcv)) => kprintln!("[NETSMOKE] opts wscale={}/{} sack={} ts={} ecn={}",
                                                  snd, rcv, n.sack as u8, n.ts as u8, n.ecn as u8),
                    None => kprintln!("[NETSMOKE] opts wscale=none sack={} ts={} ecn={}",
                                      n.sack as u8, n.ts as u8, n.ecn as u8),
                }
            }
            None => kprintln!("[NETSMOKE] opts no-connection"),
        }
    }

    let mac  = azos_drv_virtio::virtio::net::get_mac();
    let is_server = mac[5] == 1;

    if is_server {
        let fd = azos_net::socket_create(azos_abi::net::SocketKind::TCP4);
        let a = azos_net::SockAddr::v4([0; 4], PORT);
        if fd < 0
            || azos_net::socket_bind(fd, &a) < 0
            || azos_net::socket_listen_bound(fd) < 0
        {
            kprintln!("[NETSMOKE] FAIL server-bind");
        } else {
            kprintln!("[NETSMOKE] server listening on {}", PORT);
            let mut cfd = -1;
            for _ in 0..POLLS {
                azos_net::net_poll();
                let r = azos_net::socket_accept(fd);
                if r >= 0 { cfd = r; break; }
            }
            if cfd < 0 {
                kprintln!("[NETSMOKE] FAIL no-client");
            } else {
                report_opts(cfd);
                let mut buf  = [0u8; LEN];
                let mut seen = 0usize;
                for _ in 0..POLLS {
                    azos_net::net_poll();
                    let n = azos_net::socket_recv(cfd, &mut buf[..LEN - seen]);
                    if n > 0 {
                        let n = n as usize;
                        if azos_net::socket_send(cfd, &buf[..n]) < 0 {
                            kprintln!("[NETSMOKE] FAIL server-send");
                            break;
                        }
                        seen += n;
                        if seen >= LEN { break; }
                    }
                }
                kprintln!("[NETSMOKE] server echoed {} bytes", seen);
                azos_net::socket_close(cfd);
            }
            azos_net::socket_close(fd);
        }
    } else {
        let fd = azos_net::socket_create(azos_abi::net::SocketKind::TCP4);
        let a = azos_net::SockAddr::v4(SERVER, PORT);
        // `tcp::connect` does no resolution. A cache miss drops the SYN and never retries, so ping until ARP hits and the peer has booted.
        let mut arp_ok = false;
        // 3000 x 20k polls is about 25s at this placement.
        for _ in 0..3_000 {
            if azos_net::net_ping(SERVER) == 0 { arp_ok = true; break; }
            for _ in 0..20_000 { azos_net::net_poll(); }
        }
        if arp_ok { kprintln!("[NETSMOKE] arp resolved, connecting"); }
        if !arp_ok {
            kprintln!("[NETSMOKE] FAIL arp");
        } else if azos_net::socket_connect(fd, &a, 40000) < 0 {
            // This only fails to start the connect (no free slot). The handshake finishes below.
            kprintln!("[NETSMOKE] FAIL connect-start");
        } else {
            let mut tx = [0u8; LEN];
            for i in 0..LEN { tx[i] = pat(i); }
            // `socket_send` refuses until the connection is up, so this retry waits out the handshake.
            let mut sent = false;
            // Poll count. Same rate dependence as `POLLS`.
            for _ in 0..20_000_000 {
                azos_net::net_poll();
                if azos_net::socket_send(fd, &tx) >= 0 { sent = true; break; }
            }
            if sent { kprintln!("[NETSMOKE] sent {} bytes, awaiting echo", LEN); }
            if sent { report_opts(fd); }
            if !sent {
                kprintln!("[NETSMOKE] FAIL client-send");
            } else {
                let mut rx  = [0u8; LEN];
                let mut got = 0usize;
                for _ in 0..POLLS {
                    azos_net::net_poll();
                    let n = azos_net::socket_recv(fd, &mut rx[got..]);
                    if n > 0 { got += n as usize; }
                    if got >= LEN { break; }
                }
                if got != LEN {
                    kprintln!("[NETSMOKE] FAIL short-echo got={} want={}", got, LEN);
                } else {
                    let mut bad = usize::MAX;
                    for i in 0..LEN {
                        if rx[i] != pat(i) { bad = i; break; }
                    }
                    if bad == usize::MAX {
                        kprintln!("[NETSMOKE] PASS {} bytes round-tripped", LEN);
                    } else {
                        kprintln!("[NETSMOKE] FAIL mismatch at {} got={} want={}",
                                  bad, rx[bad], pat(bad));
                    }
                }
            }
        }
        azos_net::socket_close(fd);
    }
}
