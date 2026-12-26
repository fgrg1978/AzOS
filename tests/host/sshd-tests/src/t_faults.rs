// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One test for each fault our patch of the crate closes (`third_party/patches/sunset/README.md`), and clients that send anything.

use crate::harness::*;
use crate::packet::Rx;
use crate::server::*;
use crate::wire::*;
use sunset::packets::Ed25519PubKey;
use sunset::sshwire::Blob;
use sunset::{OwnedSig, PubKey, Runner, ServEvent, SignKey};

/// The crate without our server.
type Bare<'a> = Runner<'a, sunset::Server>;

fn agent_key() -> SignKey {
    SignKey::from_agent_pubkey(&PubKey::Ed25519(Ed25519PubKey { key: Blob(pubkey(&host_seed())) })).unwrap()
}

/// All the output, then one packet of input.
fn bare_io(ssh: &mut Bare<'_>, cl: &mut Client) {
    let b = ssh.output_buf().to_vec();
    ssh.consume_output(b.len());
    cl.feed(&b);
    let n = ssh.input(&cl.out).unwrap();
    cl.out.drain(..n);
}

/// One `progress()`, with yes to every question. `true`: the client just logged in.
fn bare_step(ssh: &mut Bare<'_>) -> bool {
    match ssh.progress().unwrap() {
        sunset::Event::Serv(ServEvent::Hostkeys(ask)) => {
            let key = agent_key();
            ask.hostkeys_agent(&[&key], &mut |k| Some(OwnedSig::Ed25519(azos_crypto::ed25519::sign_message(&host_seed(), k.hash)))).unwrap();
        }
        sunset::Event::Serv(ServEvent::PubkeyAuth(ask)) => ask.allow().unwrap(),
        sunset::Event::Serv(ServEvent::Authenticated) => return true,
        _ => {}
    }
    false
}

/// **Canary.** Copy the output over the whole buffer in `Runner::output`.
#[test]
fn output_fits_a_larger_buffer() {
    let mut ssh: Bare = Runner::new_server_owned();
    assert!(ssh.progress().is_ok());
    let mut buf = [0xaau8; 4096];
    let n = ssh.output(&mut buf);
    assert_eq!(&buf[..n], b"SSH-2.0-AzOS_1\r\n");
    assert!(buf[n..].iter().all(|&b| b == 0xaa));
}

/// The packet comes in between the event and the next `progress()`.
/// **Canary.** Use `is_event` for `holds_payload` in `Runner::progress`.
#[test]
fn packet_after_an_event_stays() {
    let mut ssh: Bare = Runner::new_server_owned();
    let mut cl = Client::new(true);
    let mut asked = false;
    let mut turns = 0;
    while !bare_step(&mut ssh) {
        bare_io(&mut ssh, &mut cl);
        if !asked && cl.session_id.is_some() && cl.kex.is_none() {
            cl.service_request();
            cl.auth_publickey(b"root", &user_seed(), true);
            asked = true;
        }
        turns += 1;
        assert!(turns < 64, "the client did not get in");
    }
    cl.open_session(5, 1000, 1000);
    bare_io(&mut ssh, &mut cl);
    assert!(matches!(ssh.progress(), Ok(sunset::Event::Serv(ServEvent::OpenSession(_)))));
}

/// Whether the password of a client's second login request is in the packet buffer. `answered`: once the crate is done with it.
fn password_stays(user: &[u8], answered: bool) -> bool {
    let (mut inbuf, mut outbuf) = (vec![0u8; 35000], vec![0u8; 35000]);
    let mut ssh: Bare = Runner::new_server(&mut inbuf, &mut outbuf);
    ssh.set_auth_methods(false, true).unwrap();
    let mut cl = Client::new(true);
    let mut asked = false;
    let mut turns = 0;
    while !asked || !cl.out.is_empty() {
        bare_step(&mut ssh);
        bare_io(&mut ssh, &mut cl);
        if !asked && cl.session_id.is_some() && cl.kex.is_none() {
            cl.service_request();
            cl.auth_none(b"root");
            cl.auth_password(user);
            asked = true;
        }
        turns += 1;
        assert!(turns < 64, "the password was never taken");
    }
    assert!(ssh.has_packet());
    if answered {
        let ended = ssh.progress().is_err();
        assert_eq!(ended, user != b"root", "only another user name ends the connection");
        assert!(!ssh.has_packet());
    }
    // Its drop would wipe the whole buffer.
    std::mem::forget(ssh);
    inbuf.windows(7).any(|w| w == b"hunter2")
}

/// **Canary.** Drop the wipe in `TrafIn::done_payload`, or its call on the error path of `Runner::progress`.
#[test]
fn refused_password_is_wiped() {
    assert!(password_stays(b"root", false), "the test does not see the password where it is");
    assert!(!password_stays(b"root", true), "refused, and still in the buffer");
    assert!(!password_stays(b"admin", true), "it ended the connection, and is still in the buffer");
}

/// The key's secret is not in the crate, and nobody gave it a signer.
#[test]
fn agent_key_alone_signs_nothing() {
    let mut ssh: Bare = Runner::new_server_owned();
    let mut cl = Client::new(true);
    for _ in 0..16 {
        if let sunset::Event::Serv(ServEvent::Hostkeys(ask)) = ssh.progress().unwrap() {
            let key = agent_key();
            assert!(ask.hostkeys(&[&key]).is_err());
            return;
        }
        bare_io(&mut ssh, &mut cl);
    }
    panic!("the host key was never asked for");
}

fn on_channel(t: u8) -> Vec<u8> {
    let mut w = Writer::new(t);
    w.u32(0);
    w.buf
}

/// A client that asks `n` things before it sees the KEXINIT the server just sent, and that KEXINIT.
fn asks_during_our_rekey<'c>(cfg: &'c Config, env: &mut TestEnv, n: usize) -> (Server<'c>, Client, Vec<u8>) {
    let (mut srv, mut cl) = with_channel(cfg, env, true);
    srv.rekey(env);
    let kexinit = srv.pending().to_vec();
    assert!(!kexinit.is_empty(), "the server started no key exchange");
    srv.advance(kexinit.len());
    for _ in 0..n {
        cl.channel_request(0, b"keepalive@openssh.com", true, b"");
    }
    srv.feed(env, &std::mem::take(&mut cl.out));
    (srv, cl, kexinit)
}

/// No reply may go out between our KEXINIT and our NEWKEYS (RFC 4253 section 7.1), and the client's KEXINIT comes behind its requests.
/// **Canary.** `DEFER_COUNT` back to 10.
#[test]
fn replies_wait_for_our_rekey() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl, kexinit) = asks_during_our_rekey(&cfg, &mut env, 500);
    assert!(!srv.is_closed());
    assert!(srv.pending().is_empty(), "nothing but the key exchange may go out now");
    cl.rekey();
    cl.feed(&kexinit);
    exchange(&mut cl, &mut srv, &mut env);
    assert!(cl.kex.is_none() && !srv.is_closed(), "the rekey finished");
    for _ in 0..500 {
        cl.take_type(MSG_CHANNEL_FAILURE);
    }
    assert!(cl.got.is_empty());
}

/// A client that never answers our KEXINIT does not fill the memory.
/// **Canary.** Drop the `DEFER_COUNT` check of `TrafOut::send_packet`.
#[test]
fn replies_held_are_bounded() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (srv, ..) = asks_during_our_rekey(&cfg, &mut env, 600);
    assert!(srv.is_closed());
}

/// `ssh host cmd < file`: the input ends long before the output does.
#[test]
fn output_continues_after_eof() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = with_channel(&cfg, &mut env, true);
    cl.send(&on_channel(MSG_CHANNEL_EOF));
    exchange(&mut cl, &mut srv, &mut env);
    assert!(cl.got.is_empty(), "the server answered the client's EOF");
    assert_eq!(srv.write(b"late"), 4);
    srv.finish(0);
    exchange(&mut cl, &mut srv, &mut env);
    for t in [MSG_CHANNEL_DATA, MSG_CHANNEL_REQUEST, MSG_CHANNEL_EOF, MSG_CHANNEL_CLOSE] {
        cl.take_type(t);
    }
    assert!(cl.got.is_empty());
}

/// Nothing but the exchange may go out between a KEXINIT and its NEWKEYS.
#[test]
fn exit_status_waits_for_keys() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = with_channel(&cfg, &mut env, true);
    cl.rekey();
    let b = std::mem::take(&mut cl.out);
    srv.feed(&mut env, &b);
    srv.finish(3);
    exchange(&mut cl, &mut srv, &mut env);
    assert!(cl.kex.is_none());
    let p = cl.take_type(MSG_CHANNEL_REQUEST);
    assert_eq!(p[p.len() - 4..], 3u32.to_be_bytes());
    cl.take_type(MSG_CHANNEL_EOF);
    cl.take_type(MSG_CHANNEL_CLOSE);
}

/// More sessions, one after the other, than the crate has channels.
#[test]
fn closed_channels_free_their_number() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = with_channel(&cfg, &mut env, true);
    for id in 0..12 {
        cl.send(&on_channel(MSG_CHANNEL_CLOSE));
        exchange(&mut cl, &mut srv, &mut env);
        cl.take_type(MSG_CHANNEL_CLOSE);
        cl.open_session(id, 1000, 1000);
        exchange(&mut cl, &mut srv, &mut env);
        let p = cl.take_type(MSG_CHANNEL_OPEN_CONFIRMATION);
        assert_eq!((&p[1..5], &p[5..9]), (&id.to_be_bytes()[..], &[0u8; 4][..]));
    }
}

/// Credit for more than the data would let the client's window grow for ever.
#[test]
fn credit_counts_only_the_data() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = with_channel(&cfg, &mut env, true);
    let (mut sent, mut credit) = (0u64, 0u64);
    for _ in 0..400 {
        cl.data(0, &[b'x'; 1000]);
        sent += 1000;
        exchange(&mut cl, &mut srv, &mut env);
        while srv.pop_event().is_some() {}
        while let Some(p) = cl.got.pop_front() {
            assert_eq!(p[0], MSG_CHANNEL_WINDOW_ADJUST);
            credit += u32::from_be_bytes(p[5..9].try_into().unwrap()) as u64;
        }
        assert!(credit <= sent, "{credit} bytes given back for {sent}");
    }
    assert!(credit > sent / 2);
}

/// The command does not read. The client gets no window back, and the socket is still read, so its end is seen.
#[test]
fn unread_data_holds_the_window() {
    const WINDOW: usize = 64 * 1024;
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = with_channel(&cfg, &mut env, true);
    srv.pop_event();
    let mut sent = Vec::new();
    while sent.len() + 1024 <= WINDOW {
        let chunk = [(sent.len() / 1024) as u8; 1024];
        cl.data(0, &chunk);
        sent.extend_from_slice(&chunk);
        exchange(&mut cl, &mut srv, &mut env);
    }
    assert!(cl.got.is_empty(), "window given back for data nobody took");
    assert!(srv.wants_input());
    let mut got = Vec::new();
    while srv.has_data() {
        let Some(Event::Data(d)) = srv.pop_event() else { panic!("not data") };
        got.extend_from_slice(&d);
    }
    assert!(got == sent, "{} bytes of {}", got.len(), sent.len());
    exchange(&mut cl, &mut srv, &mut env);
    cl.take_type(MSG_CHANNEL_WINDOW_ADJUST);
}

/// Size changes cost no window, so behind unread data only the count stops them.
#[test]
fn waiting_events_are_bounded() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = with_channel(&cfg, &mut env, true);
    srv.pop_event();
    cl.data(0, b"never read");
    let mut size = Writer::default();
    size.u32(80).u32(24).u32(0).u32(0);
    let mut sent = 0;
    while srv.wants_input() && sent < 4 * MAX_EVENTS {
        cl.channel_request(0, b"window-change", false, &size.buf);
        srv.feed(&mut env, &std::mem::take(&mut cl.out));
        sent += 1;
    }
    assert!(!srv.wants_input(), "{sent} events queued, and the server still reads");
    while srv.pop_event().is_some() {}
    assert!(srv.wants_input());
}

/// Mutants `ssh-caught-up-inbox`, `ssh-caught-up-events`.
#[test]
fn caught_up_is_with_nothing_left_to_take() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = with_channel(&cfg, &mut env, true);
    while srv.pop_event().is_some() {}
    assert!(srv.is_caught_up());
    let mut size = Writer::default();
    size.u32(80).u32(24).u32(0).u32(0);
    for _ in 0..2 * MAX_EVENTS {
        cl.channel_request(0, b"window-change", false, &size.buf);
    }
    srv.feed(&mut env, &std::mem::take(&mut cl.out));
    while srv.pop_event().is_some() {}
    assert!(!srv.is_caught_up(), "the packets past the limit of events");
    while srv.has_input() {
        srv.feed(&mut env, &[]);
        while srv.pop_event().is_some() {}
    }
    assert!(srv.is_caught_up());
    cl.data(0, b"x");
    srv.feed(&mut env, &std::mem::take(&mut cl.out));
    assert!(!srv.is_caught_up(), "data nobody took");
}

/// Data the command never read does not hide the close from the host.
#[test]
fn close_passes_unread_data() {
    let cfg = config();
    let mut env = TestEnv::default();
    let (mut srv, mut cl) = with_channel(&cfg, &mut env, true);
    srv.pop_event();
    cl.data(0, b"never read");
    cl.send(&on_channel(MSG_CHANNEL_CLOSE));
    exchange(&mut cl, &mut srv, &mut env);
    assert_eq!(srv.pop_event(), Some(Event::Closed));
}

/// One good message of each kind a client sends.
fn samples(sid: [u8; 32]) -> Vec<Vec<u8>> {
    let mut cl = Client::silent(true);
    cl.session_id = Some(sid);
    cl.service_request();
    cl.auth_none(b"root");
    cl.auth_password(b"root");
    cl.auth_publickey(b"root", &user_seed(), false);
    cl.auth_publickey(b"root", &user_seed(), true);
    cl.open_session(5, 1000, 1000);
    cl.pty_req(0, 80, 24);
    cl.shell(0);
    cl.exec(0, b"ls");
    let mut env = Writer::default();
    env.string(b"LANG").string(b"C");
    cl.channel_request(0, b"env", true, &env.buf);
    let mut size = Writer::default();
    size.u32(80).u32(24).u32(0).u32(0);
    cl.channel_request(0, b"window-change", false, &size.buf);
    cl.data(0, b"typed");
    let mut w = Writer::new(MSG_CHANNEL_EXTENDED_DATA);
    w.u32(0).u32(1).string(b"typed");
    cl.send(&w.buf);
    let mut w = Writer::new(MSG_CHANNEL_WINDOW_ADJUST);
    w.u32(0).u32(1);
    cl.send(&w.buf);
    cl.send(&on_channel(MSG_CHANNEL_EOF));
    cl.send(&on_channel(MSG_CHANNEL_CLOSE));
    let mut w = Writer::new(MSG_GLOBAL_REQUEST);
    w.string(b"keepalive@openssh.com").boolean(true);
    cl.send(&w.buf);
    let mut w = Writer::new(MSG_DISCONNECT);
    w.u32(11).string(b"bye").string(b"");
    cl.send(&w.buf);
    let mut w = Writer::new(MSG_KEX_ECDH_INIT);
    w.string(&[9; 32]);
    cl.send(&w.buf);
    cl.send(&good_kexinit(true));
    cl.send(&[MSG_NEWKEYS]);
    let mut rx = Rx::new();
    rx.push(&cl.out);
    std::iter::from_fn(|| rx.next().unwrap()).collect()
}

/// The three places a client can be in, by turns.
fn hostile<'c>(cfg: &'c Config, env: &mut TestEnv, turn: usize) -> (Server<'c>, Client) {
    match turn % 3 {
        0 => connected(cfg, env, true),
        1 => logged_in(cfg, env, true),
        _ => with_channel(cfg, env, true),
    }
}

/// Send it, let the server answer and take its events, as `main.rs` does.
fn throw(srv: &mut Server, cl: &mut Client, env: &mut TestEnv, payload: &[u8]) {
    cl.send(payload);
    let b = std::mem::take(&mut cl.out);
    srv.feed(env, &b);
    for _ in 0..8 {
        let n = srv.backlog();
        assert!(n <= MAX_BACKLOG + 1024);
        srv.advance(n);
        while srv.pop_event().is_some() {}
        if srv.has_input() {
            srv.feed(env, &[]);
        }
    }
    assert!(srv.is_closed() || srv.wants_input(), "the server neither reads nor ends");
}

/// Every message, cut short at each length.
#[test]
fn cut_messages_never_panic() {
    let cfg = config();
    let mut env = TestEnv::default();
    for turn in 0..3 {
        let (mut srv, mut cl) = hostile(&cfg, &mut env, turn);
        for whole in samples([7; 32]) {
            for len in 1..=whole.len() {
                if srv.is_closed() {
                    (srv, cl) = hostile(&cfg, &mut env, turn);
                }
                throw(&mut srv, &mut cl, &mut env, &whole[..len]);
            }
        }
    }
}

/// Good messages with bytes changed, and noise. The numbers repeat, so a failure does too.
#[test]
fn changed_messages_never_panic() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut any = |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 16) as usize % below
    };
    let cfg = config();
    let mut env = TestEnv::default();
    let good = samples([7; 32]);
    let (mut srv, mut cl) = hostile(&cfg, &mut env, 0);
    for turn in 0..6000 {
        if srv.is_closed() {
            (srv, cl) = hostile(&cfg, &mut env, turn);
        }
        let mut p = good[any(good.len())].clone();
        if any(8) == 0 {
            p = (0..1 + any(200)).map(|_| any(256) as u8).collect();
        }
        for _ in 0..1 + any(3) {
            let at = any(p.len());
            p[at] = [0, 1, 0x7f, 0x80, 0xff, any(256) as u8][any(6)];
        }
        throw(&mut srv, &mut cl, &mut env, &p);
    }
}

/// Before the key exchange there is no tag to stop anything.
#[test]
fn first_bytes_never_panic() {
    let cfg = config();
    let mut env = TestEnv::default();
    let cl = Client::new(true);
    for at in 0..cl.out.len() {
        for v in [0, 1, 0x7f, 0x80, 0xff] {
            let mut b = cl.out.clone();
            b[at] = v;
            let mut srv = Server::new(&cfg, &mut env);
            for _ in 0..4 {
                srv.feed(&mut env, &b);
                let n = srv.backlog();
                srv.advance(n);
            }
            assert!(!srv.is_authenticated());
        }
    }
}
