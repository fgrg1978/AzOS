// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[cfg(test)]
mod prof;

#[cfg(test)]
#[path = "../../../../userspace/services/tracectl/src/capture.rs"]
mod capture;

#[cfg(test)]
mod capture_tests {
    use super::capture::*;

    #[test]
    fn capture_preserves_controller_mask_change() {
        let mut mask = 1;
        restore_mask(mask, 1, || mask = 3);
        assert_eq!(mask, 3);
        mask = 0;
        restore_mask(mask, 1, || mask = 3);
        assert_eq!(mask, 0);
    }

    #[test]
    fn count_limit_accounts_unprinted_records() {
        let popped = [2, 3];
        let emitted = [0, 1];
        assert_eq!(unprinted(&popped, &emitted), 4);
        assert_eq!(unprinted(&popped, &popped), 0);
    }

    #[test]
    fn failed_capture_write_returns_failure() {
        let mut first = true;
        let result = write_file(b"trace", |suffix| {
            if core::mem::take(&mut first) {
                assert_eq!(suffix, b"trace");
                Ok(2)
            } else {
                assert_eq!(suffix, b"ace");
                Err(-42)
            }
        });
        assert_ne!(output_exit(result, |code| {
            assert_eq!(code, -42);
            1
        }), 0);
        assert!(write_file(b"trace", |_| Ok(0)).is_err());
    }
}
