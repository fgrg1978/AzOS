// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Entry of `tests/fuzz/usb-fuzz` (`usb_desc`) and its replay in this suite:
//! every USB descriptor parser of `azos_usb::usbcore::desc` over one byte
//! string, with the invariants the core relies on when it indexes the result.

use azos_usb::usbcore::desc::{
    bos_total_len, config_total_len, parse_bos, parse_config, parse_config_lenient, parse_device, parse_hub,
    string_ascii, MAX_ALT_EPS, MAX_EPS, MAX_IFACES,
};

pub fn usb_desc(data: &[u8]) {
    if let Ok(d) = parse_device(data) {
        assert!(matches!(d.ep0_mps(), 0 | 8 | 16 | 32 | 64 | 512), "ep0 mps {}", d.ep0_mps());
    }
    let _ = bos_total_len(data);
    let _ = parse_bos(data);
    if let Ok(h) = parse_hub(data) {
        let _ = (h.per_port_power(), h.tt_think_time());
    }
    let mut out = [0u8; 33];
    let keep = usize::from(data.first().copied().unwrap_or(0)) % out.len();
    let n = string_ascii(data, &mut out[..keep]);
    assert!(n <= keep && out[..n].iter().all(|&c| (0x20..0x7f).contains(&c)));

    let strict = parse_config(data);
    let (cfg, err) = parse_config_lenient(data);
    assert_eq!(strict.is_ok(), err.is_none() && cfg.is_some(), "strict and lenient disagree");
    if let Ok(total) = config_total_len(data) {
        if let Some(c) = &cfg {
            assert_eq!(c.total_len, total);
        }
    }
    let Some(c) = cfg else { return };
    assert!(c.interfaces().len() <= MAX_IFACES && c.alt_endpoints().len() <= MAX_ALT_EPS);
    for i in c.interfaces() {
        assert!(i.endpoints().len() <= MAX_EPS);
        for e in i.endpoints() {
            assert_ne!(e.number(), 0, "endpoint 0 kept as a data endpoint");
            // A repeated interface number makes the lookup name its first holder.
            if c.interfaces().iter().filter(|j| j.number == i.number).count() == 1 {
                assert_eq!(c.endpoint(i.number, 0, e.address).map(|f| f.address), Some(e.address));
            }
        }
    }
    for a in c.alt_endpoints() {
        assert_ne!(a.ep.number(), 0, "endpoint 0 kept as an alternate-setting endpoint");
        assert_ne!(a.alt, 0);
    }
}

#[cfg(test)]
mod replay {
    #[test]
    fn the_checked_in_usb_descriptors_replay_clean() {
        let n = azos_fuzz_replay::replay(env!("CARGO_MANIFEST_DIR"), "usb", "usb_desc", super::usb_desc);
        assert!(n >= 3, "{n} inputs");
    }

    /// The seeds are not noise: the endpoint-0 seed is refused its data
    /// endpoint 0 (the canary `canary-ep0-data-endpoint` keeps it, and the
    /// entry's invariant fires), and the lying-length seed ends the walk.
    #[test]
    fn the_seeds_hold_what_the_parsers_refuse() {
        use azos_usb::usbcore::desc::{parse_config, parse_config_lenient, parse_device, DescError};
        let seeds = azos_fuzz_replay::inputs(env!("CARGO_MANIFEST_DIR"), "usb", "usb_desc");
        let get = |n: &str| &seeds.iter().find(|(p, _)| p.ends_with(n)).expect(n).1;
        assert_eq!(parse_config(get("config_lying_len")), Err(DescError::Truncated));
        let (c, _) = parse_config_lenient(get("config_ep0"));
        assert_eq!(c.expect("config").dropped, 2);
        assert!(parse_config(get("config_msc")).is_ok());
        let d = parse_device(get("device_ss_ep0_exponent")).expect("device");
        assert_eq!(d.ep0_mps(), 0, "a SuperSpeed exponent other than 9 is not a size");
    }
}
