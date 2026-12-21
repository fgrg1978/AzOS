// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A handshake message may not straddle a change of packet number space: the adaptor tells rustls which space each CRYPTO read comes from.

use azos_quic::crypto::incoming_space;
use azos_quic::identity::{client_crypto_with, server_crypto_with, Identity, SERVER_NAME};
use azos_quic::suite;
use quinn_proto::crypto::Session;
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::Side;
use rustls::quic::Space;

const V1: u32 = 1;

/// A client that sent its ClientHello, the server's ServerHello and the rest of its flight, EncryptedExtensions to Finished, none of them read yet.
fn client_and_server_messages() -> (Box<dyn Session>, Vec<u8>, Vec<u8>) {
    let provider = suite::provider();
    let params = TransportParameters::read(Side::Client, &mut std::io::Cursor::new(&[][..])).expect("no parameters is the defaults");
    let mut client = client_crypto_with(provider.clone()).unwrap().start_session(V1, SERVER_NAME, &params).unwrap();
    let mut server = server_crypto_with(provider, &Identity::from_seed(&[7; 32]).unwrap()).unwrap().start_session(V1, &params);

    let mut hello = Vec::new();
    assert!(client.write_handshake(&mut hello).is_none(), "the ClientHello needs no new keys");
    server.read_handshake(&hello).unwrap();
    let mut server_hello = Vec::new();
    assert!(server.write_handshake(&mut server_hello).is_some(), "the ServerHello brings the Handshake keys");
    let mut flight = Vec::new();
    while server.write_handshake(&mut flight).is_some() {}
    assert!(!flight.is_empty(), "the server went on to its Handshake flight");
    (client, server_hello, flight)
}

/// A client that has read the ServerHello (Initial space) and holds the Handshake keys, the flight not yet read.
fn client_and_server_flight() -> (Box<dyn Session>, Vec<u8>) {
    let (mut client, server_hello, flight) = client_and_server_messages();
    client.read_handshake(&server_hello).unwrap();
    let mut out = Vec::new();
    assert!(client.write_handshake(&mut out).is_some(), "the client now holds the Handshake keys");
    (client, flight)
}

#[test]
fn cut_at_key_change_refused() {
    let (mut client, mut flight) = client_and_server_flight();
    // The start of a further handshake message (type and half a length) rides behind the Finished.
    flight.extend_from_slice(&[0x04, 0x00]);
    client.read_handshake(&flight).expect_err("a message left open when the keys change");
}

#[test]
fn uncut_flight_opens_next_space() {
    let (mut client, flight) = client_and_server_flight();
    client.read_handshake(&flight).expect("the flight itself is valid");
    assert!(!client.is_handshaking());
    client.read_handshake(&[]).expect("nothing is pending, so the next space is accepted");
}

/// **Canary `canary-flat-space`** (also the `read_hs` revert): the message begun before the Handshake keys must not go on after them.
#[test]
fn message_may_not_span_spaces() {
    let (mut client, server_hello, flight) = client_and_server_messages();
    client.read_handshake(&server_hello).unwrap();
    client.read_handshake(&flight[..6]).expect("half of EncryptedExtensions, read before the client wrote its Handshake keys");
    let mut out = Vec::new();
    assert!(client.write_handshake(&mut out).is_some(), "the client now holds the Handshake keys");
    let err = client.read_handshake(&flight[6..]).expect_err("the rest arrives in the Handshake space");
    assert!(err.reason.contains("KeyEpochWithPendingFragment"), "refused for the alignment, not another reason: {}", err.reason);
}

/// **Canary `canary-flat-space`:** every read claims the Initial space and the table fails.
#[test]
fn each_read_names_its_space() {
    assert_eq!(incoming_space(false, true), Space::Initial, "before any handshake key");
    assert_eq!(incoming_space(true, true), Space::Handshake, "with the handshake keys, until the handshake ends");
    assert_eq!(incoming_space(true, false), Space::ApplicationData, "after the handshake");
    assert_eq!(incoming_space(false, false), Space::ApplicationData, "a finished session never reads an earlier space");
}
