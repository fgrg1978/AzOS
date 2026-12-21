// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_crng::user::{Env, Error, Rekey, StartSeed, State, SEED_BYTES};
use azos_crng::KEY_BYTES;
use std::collections::HashSet;
use std::sync::Barrier;

struct Host {
    generation: u64,
    seed: Option<StartSeed>,
    reply: Result<u8, Rekey>,
    calls: usize,
}

impl Host {
    fn new(seed: Option<StartSeed>) -> Self {
        Self {
            generation: 1,
            seed,
            reply: Err(Rekey::Unavailable),
            calls: 0,
        }
    }
}

impl Env for Host {
    fn generation(&self) -> u64 {
        self.generation
    }

    fn start_seed(&mut self) -> Option<StartSeed> {
        self.seed.take()
    }

    fn rekey(&mut self, key: &mut [u8; KEY_BYTES]) -> Result<(), Rekey> {
        self.calls += 1;
        self.reply.map(|byte| key.fill(byte))
    }
}

#[test]
fn strict_draw_requires_strong_seed() {
    let state = State::new();
    let mut host = Host::new(Some(StartSeed {
        seed: [3; SEED_BYTES],
        strong: false,
    }));
    host.reply = Err(Rekey::NotReady);
    let mut out = [0xa5; 64];
    assert_eq!(state.fill(&mut host, &mut out, true), Err(Error::NotSeeded));
    assert_eq!(out, [0xa5; 64]);
    assert_eq!(state.fill(&mut host, &mut out, false), Ok(false));
    assert_ne!(out, [0xa5; 64]);
    assert_eq!(host.calls, 1);

    host.generation += 1;
    host.reply = Ok(7);
    assert_eq!(state.fill(&mut host, &mut out, true), Ok(true));
    assert_eq!(host.calls, 2);
}

#[test]
fn first_strict_request_can_upgrade() {
    let state = State::new();
    let mut host = Host::new(Some(StartSeed { seed: [3; SEED_BYTES], strong: false }));
    let mut out = [0; 32];
    assert_eq!(state.fill(&mut host, &mut out, false), Ok(false));
    host.reply = Ok(7);
    assert_eq!(state.fill(&mut host, &mut out, true), Ok(true));
    assert_eq!(host.calls, 2);
}

#[test]
fn steady_generation_skips_ipc() {
    let state = State::new();
    let mut host = Host::new(Some(StartSeed {
        seed: [4; SEED_BYTES],
        strong: true,
    }));
    let mut first = [0; 32];
    assert_eq!(state.fill(&mut host, &mut first, true), Ok(true));
    let mut next = first;
    assert_eq!(state.fill(&mut host, &mut next, true), Ok(true));
    assert_ne!(next, first);
    assert_eq!(host.calls, 0);
}

#[test]
fn stale_state_requires_rekey() {
    let state = State::new();
    let mut host = Host::new(None);
    let mut out = [0; 32];
    host.reply = Ok(1);
    assert_eq!(state.fill(&mut host, &mut out, true), Ok(true));
    let old = out;
    host.generation += 1;
    for (reply, error) in [(Rekey::NotReady, Error::NotSeeded), (Rekey::Unavailable, Error::NoKey)] {
        host.reply = Err(reply);
        assert_eq!(state.fill(&mut host, &mut out, true), Err(error));
        assert_eq!(out, old);
    }
    host.reply = Ok(2);
    assert_eq!(state.fill(&mut host, &mut out, true), Ok(true));
    let mut fresh = [0; 32];
    State::new().fill(&mut host, &mut fresh, true).unwrap();
    assert_eq!(out, fresh);
    assert_ne!(out, old);
}

#[test]
fn shared_draws_are_distinct() {
    let state = State::new();
    let start = Barrier::new(4);
    let worker = || {
        let mut host = Host::new(None);
        host.reply = Ok(6);
        start.wait();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut draws = Vec::new();
        while draws.len() < 128 {
            let mut out = [0; 32];
            match state.fill(&mut host, &mut out, true) {
                Ok(true) => draws.push(out),
                Err(Error::Busy) if std::time::Instant::now() < deadline => std::thread::yield_now(),
                result => panic!("unexpected draw result {result:?}"),
            }
        }
        (draws, host.calls)
    };
    let mut seen = HashSet::new();
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..4).map(|_| scope.spawn(worker)).collect();
        let mut rekeys = 0;
        for thread in threads {
            let (draws, calls) = thread.join().unwrap();
            rekeys += calls;
            for draw in draws {
                assert!(seen.insert(draw));
            }
        }
        assert_eq!(rekeys, 1);
    });
}
