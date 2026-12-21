// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Prints the 64 hex digits of a `[login.NAME]` row's `ssh_key`. Derivation is `azos_crypto::keystore::login_public`, the credential `azos_login::credential`, so this is what the `login` op of `keys` compares.
//! `--seed` is the board's 32-byte link key (reserved tail sector 0, the 8th sector from the end). `--owner` is that row's place in the signed topology plus one (the first row is 1).

use std::process::ExitCode;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(s.as_bytes().chunks_exact(2)) {
        *o = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (mut seed, mut user, mut owner, mut pass) = (None, None, None, None);
    while let Some(a) = args.next() {
        let v = args.next();
        match a.as_str() {
            "--seed" => seed = v,
            "--user" => user = v,
            "--owner" => owner = v,
            "--passphrase" => pass = v,
            _ => {
                eprintln!("login_enroll: unknown argument {a}");
                return ExitCode::from(2);
            }
        }
    }
    let (Some(seed), Some(user), Some(owner), Some(pass)) = (seed, user, owner, pass) else {
        eprintln!("usage: login_enroll --seed <64 hex> --user NAME --owner N --passphrase TEXT");
        return ExitCode::from(2);
    };
    let Some(seed) = unhex(&seed) else {
        eprintln!("login_enroll: --seed is 64 hex digits");
        return ExitCode::from(2);
    };
    let Ok(owner) = owner.parse::<u32>() else {
        eprintln!("login_enroll: --owner is a number");
        return ExitCode::from(2);
    };
    if owner == 0 || user.len() > azos_login::NAME_MAX || user.is_empty() || pass.len() > azos_login::PASSPHRASE_MAX {
        eprintln!("login_enroll: --owner starts at 1, the name is 1..=16 bytes, the passphrase at most 128");
        return ExitCode::from(2);
    }
    let mut name = [0u8; azos_login::NAME_MAX];
    name[..user.len()].copy_from_slice(user.as_bytes());
    match azos_logind_tests::enroll::verifier(&seed, owner, &name, user.as_bytes(), pass.as_bytes()) {
        Some(p) => {
            println!("{}", hex(&p));
            ExitCode::SUCCESS
        }
        None => {
            eprintln!("login_enroll: the seed is all zeros: the board derives nothing");
            ExitCode::from(1)
        }
    }
}
