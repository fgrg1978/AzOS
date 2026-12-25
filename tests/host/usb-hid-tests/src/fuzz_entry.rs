// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Fuzz entry `hid_report`. The input is a report descriptor (its length first, 16 bits), then reports, each behind a length byte.

use azos_input_wire::event::*;
use azos_usb_hid::report::{Kind, Layout, ParseError, MAX_CONTROLS, MAX_IDS};
use azos_usb_hid::usage::PAGE_KEYBOARD;
use azos_usb_hid::Decoder;

/// How many events the reports made.
pub fn hid_report(data: &[u8]) -> Result<usize, ParseError> {
    let Some((head, rest)) = data.split_first_chunk::<2>() else { return Ok(0) };
    let (desc, mut reports) = rest.split_at((u16::from_le_bytes(*head) as usize).min(rest.len()));
    let l = Layout::parse(desc)?;
    check_layout(&l);

    let mut dec = Decoder::new();
    let mut events = 0;
    // Keys and buttons down, once per report ID that holds them.
    let mut down = [0usize; 0x120];
    let mut check = |ty: u16, code: u16, value: u32| {
        events += 1;
        match ty {
            EV_KEY => {
                assert!(l.keys || code >= BTN_MOUSE, "key {code} from a device without keys");
                let d = &mut down[code as usize];
                match value {
                    1 => *d += 1,
                    0 => *d = d.checked_sub(1).expect("released, never pressed"),
                    v => panic!("key value {v}"),
                }
                assert!(*d <= MAX_IDS);
            }
            EV_REL => assert!(matches!(code, REL_X | REL_Y | REL_WHEEL | REL_HWHEEL) && value != 0),
            EV_ABS => assert!(matches!(code, ABS_X | ABS_Y) && value <= ABS_MAX),
            _ => panic!("event type {ty}"),
        }
    };
    while let Some((&n, rest)) = reports.split_first() {
        let (report, next) = rest.split_at((n as usize).min(rest.len()));
        dec.report(&l, report, &mut check);
        reports = next;
    }
    dec.release_all(&mut check);
    assert!(down.iter().all(|&d| d == 0), "a key stays down");
    Ok(events)
}

fn check_layout(l: &Layout) {
    assert!(l.controls().len() <= MAX_CONTROLS && l.n_ids as usize <= MAX_IDS);
    let _ = l.max_report_bytes();
    for c in l.controls() {
        assert!(c.id < l.n_ids && (1..=32).contains(&c.size));
        assert!(c.off as usize + c.size as usize * c.count as usize <= l.bits[c.id as usize] as usize);
    }
    let types = l.controls().iter().any(|c| c.kind == Kind::Array || c.kind == Kind::Bits && c.page == PAGE_KEYBOARD);
    assert_eq!(l.keys, types, "the layout is wrong about having keys");
}

#[cfg(test)]
mod replay {
    use super::*;

    #[test]
    fn hid_seeds_replay_clean() {
        let n = azos_fuzz_replay::replay(env!("CARGO_MANIFEST_DIR"), "usb", "hid_report", |d| {
            let _ = hid_report(d);
        });
        assert!(n >= 8, "{n} inputs");
    }

    #[test]
    fn hid_seeds_reach_their_checks() {
        let seeds = azos_fuzz_replay::inputs(env!("CARGO_MANIFEST_DIR"), "usb", "hid_report");
        let get = |n: &str| hid_report(&seeds.iter().find(|(p, _)| p.ends_with(n)).expect(n).1);
        assert_eq!(get("keyboard"), Ok(4));
        assert_eq!(get("keyboard_unplugged_held"), Ok(4));
        assert_eq!(get("two_ids_one_key"), Ok(4));
        assert_eq!(get("mouse_negative"), Ok(4));
        assert_eq!(get("too_many_controls"), Err(ParseError::TooManyControls));
        assert_eq!(get("push_past_the_stack"), Err(ParseError::Unbalanced));
        assert_eq!(get("nested_too_deep"), Err(ParseError::Unbalanced));
        assert_eq!(get("cut_item"), Err(ParseError::Truncated));
    }
}
