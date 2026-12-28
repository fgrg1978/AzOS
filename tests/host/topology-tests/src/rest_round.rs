// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The requests of the memory sentinel (`kernel/src/smokes/image_rest.rs`), and what it says of a service that keeps memory.

#[path = "../../../../kernel/src/smokes/rest_round.rs"]
mod round;

use std::cell::Cell;

use azos_devif::{IdlResult, MsgDesc, Transport};
use azos_devif::input::{InputCall, InputClient};
use azos_compositor::{CompositorCall, CompositorClient};
use azos_packages::{PackagesCall, PackagesClient};
use round::{Round, REQUESTS, SERVICES, SLACK};

/// Keeps the last request and answers nothing.
struct Seen<'a>(&'a Cell<MsgDesc>);

impl Transport for Seen<'_> {
    fn call(&self, msg: &mut MsgDesc) -> IdlResult {
        self.0.set(*msg);
        Err(azos_devif::IdlError::Malformed)
    }
}

fn sent(call: impl FnOnce(Seen<'_>)) -> (Vec<u64>, u8) {
    let seen = Cell::new(MsgDesc::default());
    call(Seen(&seen));
    let msg = seen.get();
    (msg.words[..msg.n_words as usize].to_vec(), msg.n_caps)
}

#[test]
fn requests_match_their_interfaces() {
    let clients = [
        sent(|t| { let _ = PackagesClient::new(t).installed(0); }),
        sent(|t| { let _ = CompositorClient::new(t).status(); }),
        sent(|t| { let _ = InputClient::new(t).status(); }),
    ];
    for (service, client) in SERVICES.iter().zip(clients) {
        let msg = service.request(7);
        assert_eq!((msg.words[..msg.n_words as usize].to_vec(), msg.n_caps), client, "{:?} of {:?}", service.endpoint, service.image);
        assert_eq!(msg.deadline, 7);
    }
}

/// The verdict on a service that holds `pages` after its `n`-th request.
fn judged(pages: impl Fn(u32) -> u32) -> &'static str {
    let n = Cell::new(0);
    Round::run(|| { n.set(n.get() + 1); true }, || pages(n.get())).verdict()
}

#[test]
fn kept_pages_are_told() {
    assert_eq!(judged(|n| 40 + n), "KEPT");
    assert_eq!(judged(|n| 40 + n / 200), "KEPT", "one page in 200 requests");
}

#[test]
fn first_touches_are_no_leak() {
    assert_eq!(judged(|n| 40 + n.min(30)), "ok");
    assert_eq!(judged(|n| if n > 900 { 40 + SLACK } else { 40 }), "ok");
    assert_eq!(judged(|n| 80 - n / 100), "ok", "a service that gives pages back");
}

#[test]
fn silent_service_is_told() {
    let n = Cell::new(0);
    let round = Round::run(|| { n.set(n.get() + 1); n.get() < 500 }, || 40);
    assert!(round.answered < REQUESTS);
    assert_eq!(round.verdict(), "UNANSWERED");
}

#[test]
fn restarted_service_is_told() {
    assert_eq!(judged(|n| if n > 100 { 0 } else { 40 }), "GONE");
}
