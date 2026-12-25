// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Network bring-up after the NIC probe and before any real-time task exists.

use crate::*;

/// The station address of an interface that brings none, for where it sits: the board's own from its seed, or a new one when no
/// seed can be read or Kconfig `NET_MAC_DEVICE` is off. After `recover_persistent_state`, which installs the seed's reader.
#[cfg(any(feature = "net", feature = "usb-smsc95xx"))]
pub(crate) fn fallback_station(selector: &[u8]) -> Option<[u8; 6]> {
    use azos_crypto::nic_mac::{station, Source};
    use azos_syscall::link_key::{seed_key, Use};
    let mut key = if azos_limits::NET_MAC_DEVICE { seed_key(Use::NicMac) } else { None };
    let got = station(key.as_ref(), selector, |mac| azos_crypto::rng::fill(mac));
    if let Some(k) = &mut key {
        azos_crypto::ct::secure_zero(k);
    }
    let (source, mac) = got?;
    kprintln!("[NET] no station address: using {}", match source {
        Source::BoardSeed => "one derived from the board seed",
        Source::Random => "a random one until the next boot",
    });
    Some(mac)
}

#[inline(always)]
pub(crate) fn start_network() {
    if !super::network_allowed() {
        kprintln!("[NET] off: entropy pool unseeded");
        return;
    }
    #[cfg(all(feature = "net", feature = "starfive"))]
    {
        // The board Ethernet is the Synopsys DesignWare QoS MAC (gmac0).
        install_dwmac();
        let bridge_rc = azos_drv_bus::uart_bridge::bridge_init();
        if bridge_rc == 0 {
            kprintln!("[NET] UART1 bridge for ESP32 WiFi OK");
        }
    }
    // Last MAC octet 1 is 10.0.0.1 and 2 is 10.0.0.2, so one image is both nodes. Before `net_init`, which caches the address into TCP: a later change leaves TCP on the old address.
    #[cfg(feature = "net-smoke")]
    {
        let mac  = azos_drv_virtio::virtio::net::get_mac();
        let node = if mac[5] == 1 { 1u8 } else { 2u8 };
        let ip   = [10, 0, 0, node];
        azos_net::net_set_ip(ip, [255, 255, 255, 0], [10, 0, 0, 1]);
        kprintln!("[NETSMOKE] node={} ip=10.0.0.{} mac_octet={}", node, node, mac[5]);
    }

    #[cfg(feature = "net")]
    azos_net::net_init();
    kprintln!();

    // Before the scheduler. Afterwards ~30 tasks starve `kernel_main` on a 1-hart QEMU, and 2000 polls that need 1.9ms of CPU took over 150 wall-seconds.
    #[cfg(feature = "net-smoke")]
    net_pair_smoke();

    #[cfg(feature = "dhcp-smoke")]
    run_dhcp_smoke();

    // Spawn before any RT task: once those run, late init on the boot CPU may never finish. The receiver writes the inactive slot.
    #[cfg(all(feature = "net", feature = "boot-slots"))]
    {
        let port = azos_config::CFG_OTA_AUTO_RECV_PORT.load(
            core::sync::atomic::Ordering::Relaxed);
        if port != 0 && port <= 65535 {
            // `TASK_OTA_RECV_PLACE` is `general`: outside the CPUs of the RT tasks.
            azos_sched::task_create_affinity(
                "ota-recv",
                azos_recovery::ota_recv_task_entry,
                port as usize,
                azos_sched::NET_POLL_PRIORITY,
                azos_sched::place::pin(azos_sched::place::OTA_RECV),
            );
            kprintln!("[OTA] Auto-recv task created on port {} (early)", port);
        }
    }

    kprintln!();
}
