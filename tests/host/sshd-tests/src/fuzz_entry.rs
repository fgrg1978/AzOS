// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The server on what a client sends, fed in pieces (a byte whose low six bits are the length,
//! then that many bytes): version line, binary packets, key
//! exchange. The host key signs only this server's own exchange, and nothing reaches a login.

use crate::auth::AuthKey;
use crate::server::{Config, Decision, Env, Event, Rule, Server, Verdict};
use crate::wire::{Reader, MSG_KEXINIT};

const HOST: [u8; 32] = [0x9d; 32];
const USER: [u8; 32] = [0x4c; 32];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub version_sent: bool,
    pub kex_signed: usize,
    pub closed: bool,
}

#[derive(Default)]
struct FuzzEnv {
    ctr: u8,
    cookie: Option<[u8; 16]>,
    signed: usize,
}

impl Env for FuzzEnv {
    fn kex_cookie(&mut self) -> Option<[u8; 16]> {
        self.ctr = self.ctr.wrapping_add(1);
        self.cookie = Some([self.ctr; 16]);
        self.cookie
    }

    fn sign_kex(&mut self, input: &[u8]) -> Option<[u8; 64]> {
        let cookie = self.cookie.take().expect("the host key was asked to sign twice for one cookie");
        let mut fields = Reader::new(input);
        for _ in 0..3 {
            fields.string().expect("V_C, V_S, I_C");
        }
        let i_s = fields.string().expect("I_S");
        for _ in 0..4 {
            fields.string().expect("K_S, Q_C, Q_S, K");
        }
        assert_eq!(fields.remaining(), 0, "the signed input carries more than the exchange");
        assert!(i_s.first() == Some(&MSG_KEXINIT) && i_s[1..].starts_with(&cookie), "the host key signed another server's exchange");
        self.signed += 1;
        Some(azos_crypto::ed25519::sign_message(&HOST, input))
    }

    fn sign_host(&mut self, msg: &[u8]) -> Option<[u8; 64]> {
        Some(azos_crypto::ed25519::sign_message(&HOST, msg))
    }

    fn decision(&mut self, d: Decision) {
        assert!(!(d.rule == Rule::Login && d.verdict == Verdict::Admit), "a login was admitted");
    }

    fn admit(&mut self, _d: &Decision) -> Result<(), &'static str> {
        panic!("a login reached admission");
    }

    fn end_login(&mut self) {}

    fn probe_refused(&mut self, _user: &[u8], _key: [u8; 32]) {}
}

pub fn ssh_client(data: &[u8]) -> Outcome {
    let cfg = Config::new(azos_crypto::ed25519::public_from_seed(&HOST), vec![AuthKey {
        user: b"root".to_vec(),
        key: azos_crypto::ed25519::public_from_seed(&USER),
    }]);
    let mut env = FuzzEnv::default();
    let mut srv = Server::new(&cfg, &mut env);
    let mut sent = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let n = usize::from(rest[0] & 0x3F).min(rest.len() - 1);
        let (piece, next) = rest[1..].split_at(n);
        rest = next;
        srv.feed(&mut env, piece);
        let out = srv.pending().to_vec();
        srv.advance(out.len());
        sent.extend_from_slice(&out);
        while let Some(e) = srv.pop_event() {
            assert!(!matches!(e, Event::Authenticated { .. }), "random bytes logged in");
        }
        #[cfg(test)]
        assert!(!srv.is_authenticated(), "random bytes logged in");
        if srv.is_closed() {
            break;
        }
    }
    Outcome { version_sent: sent.starts_with(b"SSH-2.0-"), kex_signed: env.signed, closed: srv.is_closed() }
}

#[cfg(test)]
mod replay {
    use super::*;

    const DIR: &str = env!("CARGO_MANIFEST_DIR");

    fn seed(n: &str) -> Vec<u8> {
        let all = azos_fuzz_replay::inputs(DIR, "sshd", "ssh_client");
        all.into_iter().find(|(p, _)| p.ends_with(n)).unwrap_or_else(|| panic!("no seed {n}")).1
    }

    #[test]
    fn ssh_corpus_replays_clean() {
        let n = azos_fuzz_replay::replay(DIR, "sshd", "ssh_client", |b| {
            ssh_client(b);
        });
        assert!(n >= 4, "{n} inputs");
    }

    #[test]
    fn ssh_seeds_reach_their_names() {
        assert!(ssh_client(&seed("version_line")).version_sent);
        assert_eq!(ssh_client(&seed("full_kex")).kex_signed, 1, "the key exchange seed reaches the host key");
    }

    #[test]
    fn ssh_mutations_keep_invariants() {
        assert_eq!(azos_fuzz_replay::bounded(DIR, "sshd", "ssh_client", 3_000, |b| { ssh_client(b); }), 3_000);
    }
}
