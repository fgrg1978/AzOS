// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_linux_abi::errno::{EAGAIN, EFAULT, EINVAL};
use azos_linux_abi::random::*;

const PAGE: usize = 4096;

fn no_copy(_: u64, _: &[u8]) -> bool {
    panic!("a refused or empty read touched user memory")
}

#[test]
fn flags_checked_before_any_access() {
    for flags in [6, 7, 8, 1 << 31, u32::MAX] {
        assert_eq!(
            getrandom::<PAGE>(0, 0, flags, false, Some(|_: &mut [u8]| panic!()), no_copy),
            -EINVAL
        );
    }
    for flags in [0, 1, 2, 3, 4, 5] {
        assert!(getrandom_flags_ok(flags));
        assert_eq!(
            getrandom::<PAGE>(0, 0, flags, false, None::<fn(&mut [u8]) -> bool>, no_copy),
            -EAGAIN
        );
    }
}

#[test]
fn weak_read_needs_explicit_policy() {
    for fail_closed in [false, true] {
        for flags in [
            0,
            GRND_NONBLOCK,
            GRND_RANDOM,
            GRND_RANDOM | GRND_NONBLOCK,
            GRND_INSECURE,
            GRND_INSECURE | GRND_NONBLOCK,
        ] {
            let weak_ok = !fail_closed && flags & GRND_INSECURE != 0;
            let mut draws = Vec::new();
            let mut out = [0; 8];
            let rc = getrandom::<PAGE>(
                16,
                5,
                flags,
                fail_closed,
                Some(|b: &mut [u8]| {
                    draws.push(b.len());
                    b.fill(0x5a);
                    false
                }),
                |ptr, b| {
                    assert_eq!(ptr, 16);
                    out[..b.len()].copy_from_slice(b);
                    true
                },
            );
            assert_eq!(rc, if weak_ok { 5 } else { -EAGAIN });
            assert_eq!(draws, [if weak_ok { 5 } else { 0 }]);
            assert_eq!(
                out,
                if weak_ok {
                    [0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0, 0, 0]
                } else {
                    [0; 8]
                }
            );
        }
    }
}

#[test]
fn probe_cannot_vouch_weak_draw() {
    let fill = |b: &mut [u8]| {
        b.fill(0x55);
        b.is_empty()
    };
    assert_eq!(
        getrandom::<PAGE>(0, 32, 0, false, Some(fill), no_copy),
        -EAGAIN
    );
}

#[test]
fn empty_read_never_touches_pointer() {
    for seeded in [true, false] {
        let fill = |b: &mut [u8]| {
            assert!(b.is_empty());
            seeded
        };
        assert_eq!(
            getrandom::<PAGE>(u64::MAX, 0, 0, false, Some(fill), no_copy),
            if seeded { 0 } else { -EAGAIN }
        );
    }
    assert_eq!(
        getrandom::<PAGE>(
            0,
            0,
            GRND_INSECURE,
            false,
            Some(|_: &mut [u8]| panic!()),
            no_copy
        ),
        0
    );
}

#[test]
fn bounded_draw_returns_bytes_copied() {
    assert_eq!(
        (
            azos_linux_abi::nr::GETRANDOM,
            azos_linux_abi::x86_64::nr::GETRANDOM
        ),
        (278, 318)
    );
    for len in [1, 32, 256, 257, u64::MAX] {
        let addr = PAGE as u64 - 17;
        let n = len.min(256) as usize;
        for writable_pages in 0..=2 {
            let mut draws = Vec::new();
            let mut out = Vec::new();
            let rc = getrandom::<PAGE>(
                addr,
                len,
                GRND_RANDOM,
                true,
                Some(|b: &mut [u8]| {
                    draws.push(b.len());
                    for (i, v) in b.iter_mut().enumerate() {
                        *v = i as u8;
                    }
                    true
                }),
                |at, bytes| {
                    assert_eq!(at, addr + out.len() as u64);
                    assert!(at as usize % PAGE + bytes.len() <= PAGE);
                    if at / PAGE as u64 >= writable_pages {
                        return false;
                    }
                    out.extend_from_slice(bytes);
                    true
                },
            );
            let expected = match writable_pages {
                0 => 0,
                1 => n.min(17),
                _ => n,
            };
            assert_eq!(
                rc,
                if expected == 0 {
                    -EFAULT
                } else {
                    expected as i64
                }
            );
            assert_eq!(out, (0..expected).map(|i| i as u8).collect::<Vec<_>>());
            assert_eq!(draws, [0, n]);
        }
    }
}
