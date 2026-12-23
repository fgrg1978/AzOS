// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The std build cannot use the IDL proc macro. The generated Entropy
//! dispatcher checks the handwritten client's wire format.

use azos_abi::error::Status;
use azos_devif::entropy::{Entropy, EntropyIdl, DRAW_WORDS};
use azos_devif::outcome::{Out, NOT_READY, NO_SERVER, OK};
use azos_idl::MsgDesc;
use azos_stdrt::entropy::hash_keys;

struct Pool {
    next: u64,
    ready: bool,
    calls: usize,
}

impl Entropy for Pool {
    fn draw(&mut self, words: u32) -> Out<[u64; DRAW_WORDS]> {
        self.calls += 1;
        if !self.ready {
            return Out::err(NOT_READY);
        }
        let mut v = [0u64; DRAW_WORDS];
        for w in v.iter_mut().take(words as usize) {
            *w = self.next;
            self.next += 1;
        }
        Out::new(OK, v)
    }
    fn feed(&mut self, _words: [u64; azos_devif::entropy::FEED_WORDS], _n: u32) -> Out<()> {
        Out::new(OK, ())
    }
}

fn through(pool: &mut Pool) -> impl FnMut(&mut MsgDesc) -> Result<(), Status> + '_ {
    move |m: &mut MsgDesc| {
        let req = *m;
        let mut reply = MsgDesc::default();
        EntropyIdl::dispatch(pool, &req, &mut reply).unwrap();
        *m = reply;
        Ok(())
    }
}

#[test]
fn ids_are_the_generated_ones() {
    assert_eq!(azos_stdrt::entropy::ENTROPY_ID, azos_devif::ENTROPY_ID);
    assert_eq!(azos_stdrt::entropy::ENTROPY_KEY, azos_devif::key::ENTROPY);
    assert_eq!(azos_stdrt::entropy::DRAW_WORDS, DRAW_WORDS);
    assert_eq!(azos_stdrt::entropy::NOT_READY, NOT_READY);
    assert_eq!(azos_stdrt::entropy::NO_SERVER, NO_SERVER);
}

#[test]
fn fills_from_the_pool_in_order() {
    for len in [0usize, 1, 7, 8, 9, 48, 49, 100] {
        let mut pool = Pool { next: 0x0102_0304_0506_0708, ready: true, calls: 0 };
        let mut buf = vec![0u8; len];
        assert_eq!(azos_stdrt::entropy::fill(&mut through(&mut pool), &mut buf), Ok(()), "len {len}");
        let mut want = Vec::new();
        for i in 0..len.div_ceil(8) {
            want.extend_from_slice(&(0x0102_0304_0506_0708u64 + i as u64).to_le_bytes());
        }
        want.truncate(len);
        assert_eq!(buf, want, "len {len}");
        assert_eq!(pool.calls, len.div_ceil(DRAW_WORDS * 8), "len {len}");
    }
}

/// **Canary.** An unseeded pool is a refusal with the pool's own code, not zeros: the buffer stays untouched.
#[test]
fn an_unseeded_pool_is_refused() {
    let mut pool = Pool { next: 1, ready: false, calls: 0 };
    let mut buf = [0xAAu8; 16];
    assert_eq!(azos_stdrt::entropy::fill(&mut through(&mut pool), &mut buf), Err(NOT_READY));
    assert_eq!(buf, [0xAA; 16]);
}

#[test]
fn a_failed_call_is_refused() {
    let mut buf = [0u8; 8];
    assert_eq!(azos_stdrt::entropy::fill(&mut |_m: &mut MsgDesc| Err(Status::Refused), &mut buf), Err(NO_SERVER));
}

#[test]
fn a_bad_status_is_refused() {
    let mut buf = [0u8; 8];
    let mut bad = |m: &mut MsgDesc| {
        m.words[0] = 2;
        Ok(())
    };
    assert_eq!(azos_stdrt::entropy::fill(&mut bad, &mut buf), Err(NO_SERVER));
}

#[test]
fn short_read_installs_no_key() {
    let mut buf = [0xaa; azos_crng::KEY_BYTES];
    let mut truncated = |m: &mut MsgDesc| {
        m.words = [0; azos_abi::ipc_msg::MSG_WORDS_MAX];
        m.n_words = 2;
        Ok(())
    };
    assert_eq!(azos_stdrt::entropy::fill(&mut truncated, &mut buf), Err(NO_SERVER));
    assert_eq!(buf, [0xaa; azos_crng::KEY_BYTES]);
}

use azos_crng::user::{Env, Error, Rekey, StartSeed, State, SEED_BYTES};

struct Process {
    generation: u64,
    seed: Option<StartSeed>,
    pool: Pool,
}

impl Env for Process {
    fn generation(&self) -> u64 { self.generation }
    fn start_seed(&mut self) -> Option<StartSeed> { self.seed.take() }
    fn rekey(&mut self, key: &mut [u8; azos_crng::KEY_BYTES]) -> Result<(), Rekey> {
        azos_stdrt::entropy::fill(&mut through(&mut self.pool), key)
            .map_err(|code| if code == NOT_READY { Rekey::NotReady } else { Rekey::Unavailable })
    }
}


fn process(seed: Option<StartSeed>, ready: bool) -> Process {
    Process { generation: 1, seed, pool: Pool { next: 1, ready, calls: 0 } }
}

const MS: u64 = 1_000_000;

/// What `azos_libsys::rand::draw` does around the state: a strict draw needs a ready pool.
fn draw(state: &State, p: &mut Process, out: &mut [u8], strict: bool) -> Result<bool, Error> {
    if strict && !p.pool.ready {
        return Err(Error::NotSeeded);
    }
    state.fill(p, out, strict)
}

/// Fake clock: every read is one millisecond later.
fn ticking() -> impl FnMut() -> Option<u64> {
    let mut t = 0;
    move || {
        t += MS;
        Some(t)
    }
}

#[test]
fn strong_seed_serves() {
    let state = State::new();
    let mut p = process(Some(StartSeed { seed: [7; SEED_BYTES], strong: true }), true);
    let mut keys = || hash_keys(0, |out, strict| draw(&state, &mut p, out, strict), || unreachable!(), ticking(), || unreachable!());
    let first = keys().unwrap();
    assert_ne!(first, (0, 0));
    assert_ne!(keys().unwrap(), first);
    assert_eq!(p.pool.calls, 0);
}

/// **Canary.** A weak startup seed never makes HashMap keys: the draw is strict, so it waits for the pool.
#[test]
fn weak_seed_is_refused() {
    let state = State::new();
    let mut p = process(Some(StartSeed { seed: [3; SEED_BYTES], strong: false }), false);
    let keys = hash_keys(0, |out, strict| draw(&state, &mut p, out, strict), || unreachable!(), ticking(), || unreachable!());
    assert_eq!(keys, Err(Error::NotSeeded));

    let state = State::new();
    let mut p = process(Some(StartSeed { seed: [3; SEED_BYTES], strong: false }), false);
    let waits = std::cell::Cell::new(0);
    let keys = hash_keys(
        50 * MS,
        |out, strict| {
            if waits.get() == 3 {
                p.pool.ready = true;
            }
            draw(&state, &mut p, out, strict)
        },
        || waits.set(waits.get() + 1),
        ticking(),
        || {},
    );
    assert_ne!(keys.unwrap(), (0, 0));
    assert_eq!(p.pool.calls, 1);
}

/// **Canary.** The wait ends at the deadline with a refusal, never a fixed key.
#[test]
fn wait_is_bounded() {
    let mut waits = 0;
    let mut notes = 0;
    let keys = hash_keys(
        5 * MS,
        |_, _| Err(Error::NotSeeded),
        || {
            waits += 1;
            assert!(waits < 100, "the wait never ends");
        },
        ticking(),
        || notes += 1,
    );
    assert_eq!(keys, Err(Error::NotSeeded));
    assert_eq!((waits >= 1, notes), (true, 1));
}

#[test]
fn zero_or_clockless_never_waits() {
    for (wait, clock) in [(0, true), (5 * MS, false)] {
        let mut now = ticking();
        let keys = hash_keys(wait, |_, _| Err(Error::NotSeeded), || panic!("waited"), || clock.then(|| now()).flatten(), || panic!());
        assert_eq!(keys, Err(Error::NotSeeded), "wait {wait} clock {clock}");
    }
}

#[test]
fn no_grant_refused_not_fixed() {
    let keys = hash_keys(50 * MS, |_, _| Err(Error::NoKey), || panic!("waits on a missing grant"), ticking(), || panic!());
    assert_eq!(keys, Err(Error::NoKey));
}
