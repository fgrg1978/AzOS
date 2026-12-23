// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Fuzz entry `usb_desc` for every `azos_usb::usbcore::desc` parser and the UVC descriptor walk, and the invariants used when a config is indexed.

use azos_usb::class::uvc::{survey, Choice, Pixels, Want, MAX_ALTS};
use azos_usb::usbcore::desc::{
    bos_total_len, config_total_len, parse_bos, parse_config, parse_config_lenient, parse_device, parse_hub,
    string_ascii, MAX_ALT_EPS, MAX_EPS, MAX_IFACES,
};

/// Returns the UVC frame the walk chose, so the seeds can show it ran.
pub fn usb_desc(data: &[u8]) -> Option<Choice> {
    let best = uvc_desc(data);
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
    let Some(c) = cfg else { return best };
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
    best
}

/// Every limit open and no frame rate asked, so the walk reaches each size check and each interval the camera names.
fn uvc_desc(data: &[u8]) -> Option<Choice> {
    let want = Want { width: 640, height: 480, fps: 0, max_frame: usize::MAX, max_jpeg: usize::MAX };
    let s = survey(data.len(), &mut |off, out| out.copy_from_slice(&data[off..off + out.len()]), 1, &want);
    assert!(s.alts().len() <= MAX_ALTS);
    let c = s.best?;
    assert!(c.width != 0 && c.height != 0 && c.interval != 0);
    if c.pixels == Pixels::Yuyv {
        assert!(2 * u64::from(c.width) * u64::from(c.height) <= u64::from(u32::MAX), "raw frame past 32 bits");
    }
    Some(c)
}

#[cfg(test)]
mod replay {
    #[test]
    fn the_checked_in_usb_descriptors_replay_clean() {
        let n = azos_fuzz_replay::replay(env!("CARGO_MANIFEST_DIR"), "usb", "usb_desc", |d| {
            super::usb_desc(d);
        });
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

    /// A 65535 x 65535 raw frame needs more than 32 bits of bytes; an interval step past 32 bits rounds to the range's end.
    #[test]
    fn uvc_seeds_reach_the_survey() {
        let seeds = azos_fuzz_replay::inputs(env!("CARGO_MANIFEST_DIR"), "usb", "usb_desc");
        let get = |n: &str| &seeds.iter().find(|(p, _)| p.ends_with(n)).expect(n).1;
        assert_eq!(super::usb_desc(get("config_uvc_huge_yuyv")), None);
        let c = super::usb_desc(get("config_uvc_interval_step")).expect("frame");
        assert_eq!((c.width, c.height, c.interval), (160, 120, u32::MAX));
    }
}
