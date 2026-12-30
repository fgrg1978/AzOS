// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The test harness of user code: `azos_ktest`'s registry in ring 3.
//!
//! A test is `#[azos::test] fn name()`, or one that returns `Result<(), &'static str>`. `main` answers with
//! `std::process::ExitCode::from(azos_libsys::utest::run())`. A test that panics ends the process: the
//! `# running NAME` line before it names it.

pub use azos_ktest::{all, KTest, TestFn, EARLY, LATE};

/// Run every test in name order, as TAP on the console. The number that failed, at most 255: an exit status.
pub fn run() -> u8 {
    let failed = azos_ktest::tap::run(
        all(),
        &mut |line| {
            let _ = crate::console_write(crate::STDOUT, line.as_bytes());
        },
        |t| (t.run)(),
    );
    failed.min(255) as u8
}
