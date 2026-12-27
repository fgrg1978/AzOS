// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What each builtin takes. A word a builtin has no use for is refused with its usage, never ignored.

/// Status of a builtin asked wrongly: POSIX gives a usage error a status above 1.
pub const MISUSE: i32 = 2;

/// The usage of builtin `name` when `args`, the words after it, are not a use it has; `None` when they are.
pub fn misuse(name: &[u8], args: &[&[u8]]) -> Option<&'static [u8]> {
    let (fits, usage): (bool, &'static [u8]) = match name {
        b"help" => (args.is_empty(), b"usage: help"),
        b"history" => (args.is_empty(), b"usage: history"),
        b"jobs" => (args.is_empty(), b"usage: jobs"),
        b"pwd" => (args.iter().all(|o| crate::path::asks_the_path(o)), b"usage: pwd [-L|-P]"),
        b"cd" => (args.len() <= 1, b"usage: cd [DIR]"),
        b"exit" => (
            match args {
                [] => true,
                [code] => exit_code(code).is_some(),
                _ => false,
            },
            b"usage: exit [0-255]",
        ),
        b"wait" => (args.iter().all(|a| is_job_word(a)), b"usage: wait [%JOB...]"),
        b"type" => (!args.is_empty(), b"usage: type NAME..."),
        b"kill" => (kill_targets(args).is_some(), b"usage: kill [-9|-KILL] TID|%JOB..."),
        _ => (true, b""),
    };
    (!fits).then_some(usage)
}

/// The status `exit WORD` ends the shell with: a decimal number from 0 to 255.
pub fn exit_code(word: &[u8]) -> Option<i32> {
    if word.is_empty() || word.len() > 3 || !word.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let v = word.iter().fold(0i32, |v, &c| v * 10 + i32::from(c - b'0'));
    (v <= 255).then_some(v)
}

/// The words of `kill` that name what it stops, and whether it forces them; `None` when it names nothing or gives a
/// signal it does not know.
pub fn kill_targets<'a, 'w>(args: &'a [&'w [u8]]) -> Option<(bool, &'a [&'w [u8]])> {
    let (force, targets) = match args.split_first() {
        Some((o, rest)) if matches!(*o, b"-9" | b"-KILL") => (true, rest),
        _ => (false, args),
    };
    (!targets.is_empty() && !targets.iter().any(|t| t.starts_with(b"-"))).then_some((force, targets))
}

fn is_job_word(a: &[u8]) -> bool {
    a.strip_prefix(b"%").is_some_and(|n| !n.is_empty() && n.iter().all(u8::is_ascii_digit))
}
