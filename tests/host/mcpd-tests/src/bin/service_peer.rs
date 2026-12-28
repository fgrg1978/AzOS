// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A peer on the host for a booted `MCPD.ELF` and `ZENOHD.ELF`: the node their signed topology pins.
//!
//! ```text
//! service_peer --print-pin                              the public key the signed topology pins
//! service_peer <mcp port> <zenoh port> [--stranger]     wait for both services; a stranger holds another key
//! ```
//! `PASS` and exit 0 once both services proved a key each and spoke their protocol under it.

use azos_crypto::x25519::x25519_pubkey;
use azos_mcpd_tests::service_peer::Session;
use azos_rpc::stream::{MCP, ZENOH};
use std::io::Read;
use std::net::TcpListener;
use std::time::{Duration, Instant};

/// A test fixture: no shipped image pins it.
const SECRET: [u8; 32] = [0x6d; 32];
const STRANGER: [u8; 32] = [0x6e; 32];
const WAIT: Duration = Duration::from_secs(240);
const READ: Duration = Duration::from_secs(20);

/// The key `service` proved. A failed meeting is told, and the next dial is taken.
fn meet(at: &TcpListener, secret: &[u8; 32], name: &str, service: &[u8], until: Instant) -> Option<[u8; 32]> {
    while Instant::now() < until {
        let Ok((io, _)) = at.accept() else {
            std::thread::sleep(Duration::from_millis(20));
            continue;
        };
        let mut eph = [0; 32];
        std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut eph)).ok()?;
        io.set_nonblocking(false).and_then(|()| io.set_read_timeout(Some(READ))).ok()?;
        let met = Session::accept(io, secret, service, &eph).and_then(|mut s| s.speaks(service).map(|()| s.service_key));
        match met {
            Ok(key) => {
                println!("[service-peer] {name}: met");
                return Some(key);
            }
            Err(why) => println!("[service-peer] {name}: {why}"),
        }
    }
    None
}

fn listener(port: &str) -> Option<TcpListener> {
    let at = TcpListener::bind(("127.0.0.1", port.parse().ok()?)).ok()?;
    at.set_nonblocking(true).ok()?;
    Some(at)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--print-pin"] {
        println!("{}", x25519_pubkey(&SECRET).iter().map(|b| format!("{b:02x}")).collect::<String>());
        return;
    }
    let fail = |why: &str| -> ! {
        println!("[service-peer] FAIL {why}");
        std::process::exit(1)
    };
    let (Some(mcp), Some(zenoh)) = (args.first().and_then(|p| listener(p)), args.get(1).and_then(|p| listener(p))) else {
        fail("a port is missing or taken")
    };
    let secret = if args.iter().any(|a| a == "--stranger") { STRANGER } else { SECRET };
    println!("[service-peer] listening");
    let until = Instant::now() + WAIT;
    let (a, b) = std::thread::scope(|s| {
        let a = s.spawn(|| meet(&mcp, &secret, "mcp", MCP, until));
        let b = meet(&zenoh, &secret, "zenoh", ZENOH, until);
        (a.join().ok().flatten(), b)
    });
    match (a, b) {
        (Some(a), Some(b)) if a != b => println!("[service-peer] PASS"),
        (Some(_), Some(_)) => fail("both services proved one key"),
        _ => fail("a service was never met"),
    }
}
