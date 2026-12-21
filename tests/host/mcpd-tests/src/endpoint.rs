// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `Endpoints::call_derived` over a model of the kernel's calls: the derived copy is closed after every call that was made.
use azos_idl::MsgDesc;
use azos_rpc::endpoint::{Calls, Endpoints, Invoked, Minted, Warrant};

const NOW: u64 = 5_000;
const POOL: u32 = 3;
const HANDLE: isize = 40;
const DERIVED: isize = 41;

#[derive(Default)]
struct Model {
    no_endpoint: bool,
    call_rc: isize,
    lookups: Vec<u32>,
    called: Vec<(u32, u64)>,
    closed: Vec<u32>,
}

impl Calls for &mut Model {
    fn lookup(&mut self, index: u32) -> isize {
        self.lookups.push(index);
        if self.no_endpoint { -2 } else { HANDLE }
    }

    fn now_ns(&mut self) -> u64 {
        NOW
    }

    fn call(&mut self, handle: u32, msg: &mut MsgDesc) -> isize {
        assert_eq!(self.closed.len(), self.called.len(), "only previous calls have been closed");
        self.called.push((handle, msg.deadline));
        self.call_rc
    }

    fn close(&mut self, handle: u32) {
        self.closed.push(handle);
    }
}

fn warrant(deadline_ns: u64, expiry_ns: u64) -> Warrant {
    Warrant { badge: 9, expiry_ns, deadline_ns }
}

fn run(m: &mut Model, derive_rc: isize) -> Invoked {
    Endpoints::new(m).call_derived(POOL, &mut MsgDesc::default(), &warrant(700, 0), |h| {
        assert_eq!(h, HANDLE as u32, "derive runs on the looked-up handle");
        derive_rc
    })
}

fn made(result: Result<(), i64>) -> Invoked {
    Invoked { result, minted: Some(Minted::of(DERIVED as u32, 0)) }
}

#[test]
fn derived_copy_closed_after_serve() {
    let mut m = Model::default();
    assert_eq!(run(&mut m, DERIVED), made(Ok(())));
    assert_eq!(m.called, [(DERIVED as u32, NOW + 700)]);
    assert_eq!(m.closed, [DERIVED as u32]);
}

#[test]
fn derived_copy_closed_after_failure() {
    let mut m = Model { call_rc: -7, ..Model::default() };
    assert_eq!(run(&mut m, DERIVED), made(Err(-7)));
    assert_eq!(m.called.len(), 1);
    assert_eq!(m.closed, [DERIVED as u32]);
}

#[test]
fn no_call_close_without_copy() {
    let mut m = Model { no_endpoint: true, ..Model::default() };
    let none = Endpoints::new(&mut m).call_derived(POOL, &mut MsgDesc::default(), &warrant(1, u64::MAX), |_| panic!("no handle to derive from"));
    assert_eq!(none, Invoked { result: Err(-1), minted: None });
    for (derive_rc, error) in [(-13, -13), (0, azos_abi::error::Status::Refused.to_syscall_ret())] {
        let mut m = Model::default();
        assert_eq!(run(&mut m, derive_rc), Invoked { result: Err(error), minted: None });
        assert!(m.called.is_empty() && m.closed.is_empty(), "no call through a copy that was not made");
    }
    assert!(m.called.is_empty() && m.closed.is_empty());
}

#[test]
fn handle_looked_up_once() {
    let mut m = Model::default();
    let mut ep = Endpoints::new(&mut m);
    for _ in 0..2 {
        let inv = ep.call_derived(POOL, &mut MsgDesc::default(), &warrant(700, NOW + 100), |_| DERIVED);
        assert_eq!(inv, Invoked { result: Ok(()), minted: Some(Minted::of(DERIVED as u32, NOW + 100)) });
    }
    drop(ep);
    assert_eq!(m.lookups, [POOL]);
    assert_eq!(m.called, [(DERIVED as u32, NOW + 100); 2], "the IPC deadline is bounded by the warrant expiry");
    assert_eq!(m.closed, [DERIVED as u32; 2]);
}

#[test]
fn expired_warrant_refused() {
    assert_eq!(Warrant::at(5, 1_000, 0, 1_000), None);
    assert_eq!(Warrant::at(5, 1_000, 0, 1_001), None);
    assert_eq!(Warrant::at(5, 1_000, 0, 400), Some(Warrant { badge: 5, expiry_ns: 1_000, deadline_ns: 600 }));
    assert_eq!(Warrant::at(5, 1_000, 50, 400).unwrap().deadline_ns, 50, "the op's own deadline when shorter");
}
