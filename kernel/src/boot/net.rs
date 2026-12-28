// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Network bring-up: CONFIG.INI network settings and the NIC/stack install.

use crate::*;

/// Before `azos_net::net_init`. That call caches the address into TCP, so a later `net_set_ip` leaves TCP on the old one.
#[inline(always)]
pub(crate) fn install_net_config() {
    let ip  = azos_config::unpack_ip(
        azos_config::CFG_NET_IP.load(Ordering::Relaxed));
    let gw  = azos_config::unpack_ip(
        azos_config::CFG_NET_GATEWAY.load(Ordering::Relaxed));
    let mask = azos_config::unpack_ip(
        azos_config::CFG_NET_MASK.load(Ordering::Relaxed));
    azos_net::dhcp::configured_address(ip, mask, gw, azos_config::cfg_net_ip_stands_in());
    azos_net::ntp::set_exchange_sink(azos_syscall::clock::ntp_exchange);
    kprintln!("[CFG] net: {}.{}.{}.{} gw {}.{}.{}.{}",
        ip[0], ip[1], ip[2], ip[3], gw[0], gw[1], gw[2], gw[3]);
}

/// SNTP (`NTP_CLIENT`) and the DHCP lease (`dhcp=1`), once. After the net-poll task, whose receive path these exchanges wait on. `false`: no room for the task.
pub(crate) fn start_net_clients() -> bool {
    static STARTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if !azos_limits::NTP_CLIENT && azos_config::CFG_NET_DHCP.load(Ordering::Relaxed) == 0 {
        return true;
    }
    super::start_once(&STARTED, "net-clients", net_clients_task, azos_sched::DEFAULT_PRIORITY, -1)
}

/// Installed only when a row can refuse something. An IPv6 `forward` row never matches: the stack does not route IPv6.
pub(crate) fn install_firewall() {
    use azos_net::filter::{self, FwRule, Hook, Verdict};
    use azos_topology::{FwAction, FwDir, FwProto};

    static FIREWALL: filter::Firewall = filter::Firewall::new();

    let rows = azos_topology::get().map_or(&[][..], |t| t.firewalls());
    let rules = rows.iter().map(|r| FwRule {
        hook: match r.dir {
            FwDir::In => Hook::Ingress,
            FwDir::Out => Hook::Egress,
            FwDir::Forward => Hook::Forward,
        },
        proto: match r.proto {
            FwProto::Any => 0,
            FwProto::Tcp => azos_net::ip::IP_PROTO_TCP,
            FwProto::Udp => azos_net::ip::IP_PROTO_UDP,
            FwProto::Icmp => azos_net::ip::IP_PROTO_ICMP,
        },
        port_lo: r.port_lo,
        port_hi: r.port_hi,
        net: r.addr.map_or([0; 16], |p| p.addr.bytes),
        net_len: r.addr.map_or(0, |p| p.len),
        net_v6: r.addr.is_some_and(|p| p.addr.v6),
        action: match r.action {
            FwAction::Allow => Verdict::Accept,
            FwAction::Drop => Verdict::Drop,
            FwAction::Reject => Verdict::Reject,
        },
    });

    let inbound = if azos_limits::FIREWALL_INBOUND_DROP { Verdict::Drop } else { Verdict::Accept };
    let Some(n) = FIREWALL.load(inbound, rules) else {
        azos_records::kerr!("[FW] more rules than the table holds: no firewall installed");
        return;
    };
    if FIREWALL.needed() {
        filter::set_filter(&FIREWALL);
    }
    kprintln!("[FW] {} rule(s), IPv4 and IPv6, inbound default {}, {} flow slots: {}",
        n, if inbound == Verdict::Drop { "drop" } else { "accept" }, filter::CT_SLOTS,
        if filter::active() { "installed" } else { "nothing to refuse, not installed" });
}

/// IPv6 rows are counted and left out. Egress is not routed yet.
pub(crate) fn install_static_routes() {
    let Some(topo) = azos_topology::get() else { return };
    let (mut added, mut v6) = (0usize, 0usize);
    for r in topo.routes() {
        if r.dest.addr.v6 {
            v6 += 1;
            continue;
        }
        let a = &r.dest.addr.bytes;
        let via = r.via.map_or([0u8; 4], |v| [v.bytes[0], v.bytes[1], v.bytes[2], v.bytes[3]]);
        match azos_net::net_route_add([a[0], a[1], a[2], a[3]], r.dest.len, via, r.dev.as_bytes(), r.metric) {
            Ok(()) => added += 1,
            Err(e) => kprintln!("[NET] route {} refused: {:?}", r.name.as_str(), e),
        }
    }
    if added != 0 || v6 != 0 {
        kprintln!("[NET] {} static route(s) installed, {} IPv6 row(s) not routed", added, v6);
    }
}

/// Number the NICs that came up after the stack did, and give each its interface.
#[cfg(feature = "pci")]
pub(super) fn join_late_nics() {
    use azos_drv_net::net_queue;
    net_queue::name_pci_stations(&super::network::fallback_station);
    for nic in net_queue::count()..net_queue::select() {
        azos_net::net_nic_added(nic);
    }
}

/// True when a NIC is up: virtio-mmio, virtio-pci, or Intel.
#[inline(always)]
pub(crate) fn install_net() -> bool {
    // A virtio-pci NIC came up in the PCI stage and already owns the interface.
    super::hwbus::bind(&["virtio-net"]);
    let virtio_up = azos_drv_virtio::virtio::net::is_ready();
    // Kconfig DRV_E1000E / DRV_IGC: an Intel NIC the PCI stage brought up is a NIC too. That stage runs before the disk, so
    // one with a blank NVM has waited for the board seed.
    azos_drv_net::net_queue::name_pci_stations(&super::network::fallback_station);
    let intel_up = azos_drv_net::net_queue::pci_nic_ready();
    let nic_present = virtio_up || intel_up;
    if virtio_up {
        kprintln!("[NET] VirtIO net OK");
        // Runtime canary: a doorbell per frame again (batching and the device's NO_NOTIFY ignored).
        if canary!("net-kick-per-frame") {
            azos_drv_net::net_queue::set_kick_every_frame(true);
            kprintln!("[CANARY] net-kick-per-frame: one doorbell per frame");
        }
        // Runtime canary: the end of a batch announces nothing.
        if canary!("net-no-end-ring") {
            azos_drv_net::net_queue::set_batch_end_silent(true);
            kprintln!("[CANARY] net-no-end-ring: a batch's end rings no doorbell");
        }
        // Runtime canary: two receive passes may run at once again.
        if canary!("net-rx-two-consumers") {
            azos_net::set_rx_owner_bypass(true);
            kprintln!("[CANARY] net-rx-two-consumers: every net_poll drains on its own");
        }
        // Runtime canary: a lock and a copy per received frame again.
        if canary!("net-rx-copy") {
            azos_net::set_rx_copy(true);
            kprintln!("[CANARY] net-rx-copy: one lock and one copy per received frame");
        }
        // Runtime canary: EVENT_IDX negotiated, interrupts switched by flags.
        if canary!("net-event-idx-flags") {
            azos_drv_virtio::virtio::net::set_event_idx_flags_canary(true);
            kprintln!("[CANARY] net-event-idx-flags: interrupts switched by avail.flags");
        }
        kprintln!("[NET] virtio-net EVENT_IDX: {}",
            if azos_drv_virtio::virtio::net::event_idx() { "on" } else { "off" });
        install_net_irq();
        if azos_limits::NET_TX_BATCH_SELFCHECK {
            net_tx_batch_selfcheck();
        }
    } else if !intel_up {
        kprintln!("[NET] VirtIO net not found (no NIC)");
    }
    nic_present
}

/// Three 0x88B5 broadcasts. Doorbell decisions are a ring or a skip for NO_NOTIFY. Inside the batch that count is `FRAMES / NET_TX_BATCH_MAX`, plus one at the flush when the remainder is nonzero.
/// Under `canary=net-kick-per-frame` every frame decides: FAIL.
#[inline(never)]
fn net_tx_batch_selfcheck() {
    use azos_drv_net::net_queue;
    use azos_drv_virtio::virtio::net as vnet;
    // `net_init` numbers the NICs later. `select` here uses the same numbers.
    net_queue::select();
    let Some(nic) = net_queue::virtio_nic() else { return };
    const FRAMES: u64 = 3;
    let mut f = [0u8; 60];
    f[0..6].copy_from_slice(&[0xff; 6]);
    f[6..12].copy_from_slice(&vnet::get_mac());
    f[12..14].copy_from_slice(&0x88B5u16.to_be_bytes());
    let decisions = |q: vnet::NetQueueStats| q.tx_doorbells + q.tx_skipped;
    let s0 = vnet::queue_stats();
    net_queue::batch_begin(nic);
    let mut sent = 0u64;
    for _ in 0..FRAMES {
        if net_queue::submit(nic, &f).is_ok() { sent += 1; }
    }
    let s1 = vnet::queue_stats();
    net_queue::batch_end(nic);
    let s2 = vnet::queue_stats();
    let inside = decisions(s1) - decisions(s0);
    let at_end = decisions(s2) - decisions(s1);
    // NET_TX_BATCH_MAX below FRAMES rings inside the batch by design.
    let max = azos_limits::NET_TX_BATCH_MAX as u64;
    let (want_inside, want_end) = (FRAMES / max, (FRAMES % max != 0) as u64);
    let ok = sent == FRAMES && s2.tx_frames - s0.tx_frames == FRAMES
        && inside == want_inside && at_end == want_end;
    kprintln!("[NET] TX batch self-check: {} frames, doorbell decisions in batch {}, at flush {}: {}",
        sent, inside, at_end, if ok { "PASS" } else { "FAIL" });
}

/// JH7110 `gmac0`. With `NET_RX_IRQ`, interrupt mode is on before `macirq` is unmasked.
#[cfg(feature = "starfive")]
pub(crate) fn install_dwmac() {
    let Some(dev) = super::hwbus::dt_device("dt:starfive,jh7110-dwmac", 0) else { return };
    if (dev.size as usize) < azos_drv_net::dwmac::reg::WINDOW {
        azos_records::kerr!("[NET] {}: a window of {:#x} bytes is not a dwmac core", dev.name.as_str(), dev.size);
        return;
    }
    let Ok(base) = super::hwbus::map_window(&dev) else { return };
    if let Err(e) = azos_drv_net::dwmac::board::init(base, azos_drv_net::dwmac::Config::JH7110_GMAC0, || {
        super::network::fallback_station(dev.name.as_str().as_bytes())
    }) {
        azos_records::kerr!("[NET] gmac0 (DesignWare QoS) init failed: {:?}", e);
        return;
    }
    if azos_limits::NET_RX_IRQ && dev.irq != 0 {
        let line = dev.irq;
        let hart = azos_arch::Cpu::hart_id(&azos_arch::ARCH);
        if !super::line_handlers::bind(line, super::line_handlers::net_line, azos_irq::desc::THREADABLE) {
            kprintln!("[NET] gmac0: line {} has no handler, polled", line);
            return;
        }
        if azos_drv_net::net_queue::enable_irq(line) {
            crate::boot_hooks::net_mmio_unmask(hart, line);
            kprintln!("[NET] gmac0 RX interrupt: line {} -> hart {}", line, hart);
            crate::irq_thread::register(line, azos_topology::IrqLineClass::Net);
        } else {
            super::line_handlers::unbind(line);
        }
    }
}

/// `NET_RX_IRQ`: IRQ mode before the line is unmasked, so the first interrupt finds its handler. A virtio-pci NIC has no MMIO slot and stays as it is.
#[inline(always)]
fn install_net_irq() {
    if !azos_limits::NET_RX_IRQ {
        return;
    }
    let Some((slot, _)) = azos_drv_virtio::virtio::net::mmio_slot() else {
        return;
    };
    let hart = azos_arch::Cpu::hart_id(&azos_arch::ARCH);
    let Some(line) = super::blk_irq::virtio_line(slot) else {
        kprintln!("[NET] virtio-net-mmio slot {}: no interrupt line here, polled", slot);
        return;
    };
    if !super::line_handlers::bind(line, super::line_handlers::net_line, azos_irq::desc::THREADABLE) {
        kprintln!("[NET] virtio-net-mmio slot {}: line {} has no handler, polled", slot, line);
        return;
    }
    if !azos_drv_virtio::virtio::net::enable_mmio_irq(line) {
        super::line_handlers::unbind(line);
        kprintln!("[NET] virtio-net-mmio slot {}: no interrupt mode, polled", slot);
        return;
    }
    crate::boot_hooks::net_mmio_unmask(hart, line);
    kprintln!("[NET] virtio-net-mmio slot {} RX interrupt: line {} -> hart {}", slot, line, hart);
    crate::irq_thread::register(line, azos_topology::IrqLineClass::Net);
}
