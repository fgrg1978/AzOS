// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a stop did crosses as one word, and a word that names nothing is no answer.

use azos_abi::ipc_msg::{MsgDesc, MSG_VERSION};
use azos_devif::{Out, Reader, StopTaken, Wire, Writer};

fn crossed(word: Option<u64>, sent: Out<StopTaken>) -> Option<Out<StopTaken>> {
    let mut m = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
    let mut w = Writer::new(&mut m);
    sent.put(&mut w);
    w.finish();
    if let Some(word) = word {
        m.words[1] = word;
    }
    let mut r = Reader::new(&m);
    let got = <Out<StopTaken> as Wire>::get(&mut r);
    r.finish().is_ok().then_some(got)
}

/// Mutant `landing-worded-as-stopped`.
#[test]
fn landing_is_told_from_stopped() {
    assert_eq!((StopTaken::of(true), StopTaken::of(false)), (StopTaken::Landing, StopTaken::Stopped));
    for did in [StopTaken::NotTaken, StopTaken::Stopped, StopTaken::Landing] {
        assert_eq!(crossed(None, Out::ok(did)), Some(Out::ok(did)));
    }
    assert_eq!(Out::<StopTaken>::err(4).value, StopTaken::NotTaken, "a refused call reads as a stop");
}

/// Mutant `stop-answer-guessed`.
#[test]
fn unknown_answer_is_malformed() {
    for word in [3, (1 << 32) | 1, u64::MAX] {
        assert_eq!(crossed(Some(word), Out::ok(StopTaken::Stopped)), None, "{word:#x}");
    }
}
