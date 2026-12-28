// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The far end of the streams `MCPD.ELF` and `ZENOHD.ELF` dial: the answering side of `azos_rpc::stream` over TCP.

use azos_crypto::noise::{HandshakeState, Pattern, Transport};
use azos_rpc::stream::{BLOCK, MCP, ZENOH};
use std::io::{Read, Write};

const TAG: usize = 16;
const PING: &[u8] = b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n";
const PONG: &[u8] = b"\"id\":7";
/// Zenoh message ids are the low five bits of the header.
const ZENOH_INIT: u8 = 0x01;

/// The hello was made for another key or another service.
pub const NOT_FOR_US: &str = "the hello does not open under this key";

pub struct Session<S> {
    io: S,
    keys: Transport,
    /// The static key the service proved.
    pub service_key: [u8; 32],
}

impl<S: Read + Write> Session<S> {
    pub fn accept(mut io: S, secret: &[u8; 32], service: &[u8], eph: &[u8; 32]) -> Result<Self, &'static str> {
        let mut hello = [0; 96];
        io.read_exact(&mut hello).map_err(|_| "the link ended before the hello")?;
        let mut hs = HandshakeState::responder(Pattern::Ik, secret, service).map_err(|_| "no responder")?;
        hs.read_message(&hello, &mut []).map_err(|_| NOT_FOR_US)?;
        let service_key = *hs.remote_static().ok_or(NOT_FOR_US)?;
        let mut answer = [0; 48];
        hs.write_message(eph, &[], &mut answer).map_err(|_| "no answer to the hello")?;
        io.write_all(&answer).map_err(|_| "the link ended at the answer")?;
        let keys = hs.finish().map_err(|_| "the handshake did not end")?;
        Ok(Self { io, keys, service_key })
    }

    pub fn send(&mut self, data: &[u8]) -> Result<(), &'static str> {
        for chunk in data.chunks(BLOCK) {
            let header = ((chunk.len() + TAG) as u16).to_be_bytes();
            let mut body = chunk.to_vec();
            let tag = self.keys.send.encrypt(&header, &mut body).map_err(|_| "a record was not sealed")?;
            self.io.write_all(&[&header[..], &body, &tag].concat()).map_err(|_| "the link ended at a record")?;
        }
        Ok(())
    }

    pub fn recv(&mut self) -> Result<Vec<u8>, &'static str> {
        let mut header = [0; 2];
        self.io.read_exact(&mut header).map_err(|_| "no record came")?;
        let len = usize::from(u16::from_be_bytes(header)).checked_sub(TAG).ok_or("a record shorter than its tag")?;
        let (mut body, mut tag) = (vec![0; len], [0; TAG]);
        self.io.read_exact(&mut body).and_then(|()| self.io.read_exact(&mut tag)).map_err(|_| "a record was cut")?;
        self.keys.recv.decrypt(&header, &mut body, &tag).map_err(|_| "a record does not open")?;
        Ok(body)
    }

    /// One exchange of the protocol inside the stream: an answered `ping` of the MCP bridge, the INIT the Zenoh gateway opens with.
    pub fn speaks(&mut self, service: &[u8]) -> Result<(), &'static str> {
        if service == MCP {
            self.send(PING)?;
            let mut line = Vec::new();
            while line.last() != Some(&b'\n') {
                line.extend(self.recv()?);
            }
            let has = |want: &[u8]| line.windows(want.len()).any(|w| w == want);
            return if has(PONG) && has(b"\"result\"") { Ok(()) } else { Err("the ping has no result") };
        }
        assert_eq!(service, ZENOH);
        let mut batch = self.recv()?;
        while batch.len() < 3 {
            batch.extend(self.recv()?);
        }
        if batch[2] & 0x1f == ZENOH_INIT { Ok(()) } else { Err("the gateway did not open with INIT") }
    }
}
