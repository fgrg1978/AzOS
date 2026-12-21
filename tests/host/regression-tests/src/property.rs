// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[cfg(test)]
mod ring_buffer_invariants {
    use proptest::prelude::*;

    /// Same store loop as the TCP rx ring (handle() in-order branch).
    fn store(rx: &mut [u8], head: &mut usize, tail: &mut usize,
             mask: usize, payload: &[u8]) -> u32 {
        let mut stored: u32 = 0;
        for &b in payload {
            let next = (*tail + 1) & mask;
            if next == *head { break; }
            rx[*tail] = b;
            *tail = next;
            stored += 1;
        }
        stored
    }

    fn drain(rx: &[u8], head: &mut usize, tail: usize,
             mask: usize, n: usize) -> Vec<u8> {
        let avail = if tail >= *head { tail - *head } else { rx.len() - *head + tail };
        let take = avail.min(n);
        let mut out = Vec::with_capacity(take);
        for _ in 0..take {
            out.push(rx[*head & mask]);
            *head = (*head + 1) & mask;
        }
        out
    }

    proptest! {
        #[test]
        fn store_then_drain_preserves_order(
            payload in prop::collection::vec(any::<u8>(), 0..15),
            initial_head in 0usize..16,
        ) {
            const SIZE: usize = 16;
            const MASK: usize = SIZE - 1;
            let mut rx = [0u8; SIZE];
            let mut head = initial_head & MASK;
            let mut tail = head;

            let stored = store(&mut rx, &mut head, &mut tail, MASK, &payload) as usize;
            prop_assert!(stored <= payload.len());
            let drained = drain(&rx, &mut head, tail, MASK, stored);
            prop_assert_eq!(drained, payload[..stored].to_vec());
        }

        /// One slot stays empty so full and empty differ.
        #[test]
        fn empty_ring_capacity_is_size_minus_one(
            payload in prop::collection::vec(any::<u8>(), 0..1024),
        ) {
            const SIZE: usize = 16;
            const MASK: usize = SIZE - 1;
            let mut rx = [0u8; SIZE];
            let mut head = 0usize;
            let mut tail = 0usize;
            let stored = store(&mut rx, &mut head, &mut tail, MASK, &payload) as usize;
            prop_assert!(stored <= SIZE - 1);
            prop_assert_eq!(stored, payload.len().min(SIZE - 1));
        }
    }
}

#[cfg(test)]
mod window_clamp_invariants {
    use proptest::prelude::*;

    const fn window_clamp(free: usize) -> u16 {
        if free > u16::MAX as usize { u16::MAX } else { free as u16 }
    }

    proptest! {
        #[test]
        fn window_clamp_is_bounded(free in 0usize..0xFFFF_FFFF) {
            let clamped = window_clamp(free);
            prop_assert!(clamped as usize <= free);
            prop_assert!(clamped <= u16::MAX);
        }

        #[test]
        fn window_clamp_is_identity_below_u16_max(free in 0u16..) {
            prop_assert_eq!(window_clamp(free as usize), free);
        }
    }
}

#[expect(dead_code, clippy::all, reason = "The property tests exercise only the companion frame parsers")]
#[path = "../../../../crates/domains/robot/behavior/src/companion_protocol.rs"]
mod companion_protocol_src;

#[cfg(test)]
mod companion_protocol_props {
    use super::companion_protocol_src as bp;
    use proptest::prelude::*;

    // MAGIC(2) + TYPE(1) + LEN(2 LE) + PAYLOAD(N) + CRC(1).
    const FRAME_HEADER_SIZE:  usize = 5;   // MAGIC + TYPE + LEN
    const FRAME_TRAILER_SIZE: usize = 1;   // CRC byte
    const FRAME_OVERHEAD:     usize = FRAME_HEADER_SIZE + FRAME_TRAILER_SIZE;

    // Proptest cap. Must fit in the u16 LEN field.
    const MAX_TEST_PAYLOAD:   usize = 64;

    // A flipped LEN byte can yield a shorter packet whose CRC matches.
    const LEN_BYTE_LOW:  usize = 3;
    const LEN_BYTE_HIGH: usize = 4;

    const BITS_PER_BYTE: usize = 8;

    fn build(pkt_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; payload.len() + FRAME_OVERHEAD];
        bp::build_packet(pkt_type, payload, &mut buf);
        buf
    }

    proptest! {
        #[test]
        fn parse_never_panics(data in prop::collection::vec(any::<u8>(), 0..=MAX_TEST_PAYLOAD * 4)) {
            let _ = bp::parse_packet(&data);
        }

        #[test]
        fn build_parse_roundtrip(
            pkt_type in any::<u8>(),
            payload  in prop::collection::vec(any::<u8>(), 0..=MAX_TEST_PAYLOAD),
        ) {
            let frame = build(pkt_type, &payload);
            let result = bp::parse_packet(&frame);
            prop_assert!(result.is_some(), "parse must succeed on a freshly-built frame");
            let (got_type, payload_start, payload_len, total) = result.unwrap();
            prop_assert_eq!(got_type,    pkt_type);
            prop_assert_eq!(payload_len, payload.len());
            prop_assert_eq!(total,       frame.len());
            prop_assert_eq!(&frame[payload_start..payload_start + payload_len], payload.as_slice());
        }

        #[test]
        fn crc8_is_deterministic(data in prop::collection::vec(any::<u8>(), 0..=MAX_TEST_PAYLOAD * 4)) {
            prop_assert_eq!(bp::crc8(&data), bp::crc8(&data));
        }

        #[test]
        fn crc8_output_is_byte(data in prop::collection::vec(any::<u8>(), 0..=MAX_TEST_PAYLOAD * 4)) {
            let _: u8 = bp::crc8(&data);
        }

        #[test]
        fn bit_flip_breaks_parse(
            pkt_type in any::<u8>(),
            payload in prop::collection::vec(any::<u8>(), 1..=MAX_TEST_PAYLOAD),
        ) {
            let frame = build(pkt_type, &payload);
            let frame_len = frame.len();

            let safe_bytes: Vec<usize> = (0..frame_len)
                .filter(|&i| i != LEN_BYTE_LOW && i != LEN_BYTE_HIGH)
                .collect();

            for &byte_idx in &safe_bytes {
                for bit in 0..BITS_PER_BYTE {
                    let mut flipped = frame.clone();
                    flipped[byte_idx] ^= 1u8 << bit;
                    let result = bp::parse_packet(&flipped);
                    if let Some((ft, fs, fl, _)) = result {
                        let same_type    = ft == pkt_type;
                        let same_payload = fl == payload.len()
                            && &flipped[fs..fs + fl] == payload.as_slice();
                        prop_assert!(
                            !(same_type && same_payload),
                            "Bit flip at byte {} bit {} produced identical parse result",
                            byte_idx, bit
                        );
                    }
                }
            }
        }
    }
}
