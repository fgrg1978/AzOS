# sunset 0.6.0

The sans-IO SSH library (https://github.com/mkj/sunset, 0BSD), the `src/` tree of the
published crate (sha256 `3b52312b804ac95f10d3963f6ef5889117ad678bd6ce977be4aa4cf491bad78f`).
Its examples, tests and upstream project files are left out. Used through
`[patch.crates-io]` in `userspace/services/sshd/Cargo.toml` and
`tests/host/sshd-tests/Cargo.toml`.

Built with the feature `alloc` alone, which here no longer names the optional crate
`ssh-key`: cargo would put it in every lockfile. Our host tests add `testing`, for
`need_rekey()`: it starts the key exchange that comes after 32 GiB. Our changes:

Faults
- `Runner::output()` panicked when the buffer was larger than the output.
- A packet that arrived right after an event with no packet of its own was dropped
  (upstream issue 98).
- An X25519 public key that gives an all-zero secret is refused (RFC 8731 section 3).
- A key whose secret lives elsewhere (`SignKey::Agent*`) is an error in `sign()`, not a panic.
- Channel data over the window or the packet size ends the connection, and the window
  gives back the data that was read, not that plus its header.
- A server no longer answers the client's EOF with its own: the command may still write.
- A closed channel that the application is done with frees its number.
- A packet sent right behind the client's KexInit waits until our KexInit is out.
- A server drops a client whose first bytes are not `SSH-2.0-`, without waiting for a line end.
- A strict first key exchange lasts until the client's NewKeys, not until ours, and an
  unknown packet during it ends the connection, as an Ignore does.
- A login request after the login succeeded is ignored.
- A request to change a password is refused like any other login, not a broken packet that ends the connection.
- Every login request is wiped from the packet buffer when it is done with, refused or not.
- Up to 512 replies wait on the heap for the end of a key exchange, not 10: those to what the
  client sent before it saw our KexInit. One more reply ends the connection; a window adjustment waits.
- The packet buffers are made on the heap, not built on the stack.

What our server needs
- `set_kex_cookie()`, `ServHostkeys::hostkeys_agent()` and `KexToSign`: the kernel gives
  the first cookie and signs the exchange from everything its hash covers.
- `ServPubkeyAuth::{signature, session_id}`: the proof of a login.
- `take_refusal()`: what was refused without an event, for the login records.
- `Runner::set_auth_methods()` is public.
- `credit_channel()`: the client's window opens when the session took the data, not when it
  was read from the packet.
- `has_packet()`: a packet is still in hand, so `progress()` has more to do.
- `client_version()`, `ServHostkeys::is_strict()`, `ServPtyRequest::request()` and the
  `WindowChange` event.
- `end_session()`, `disconnect()` and `send_ignore()`, and `Defunct` when the peer disconnects.
- One cipher, `chacha20-poly1305@openssh.com`, a window of 64 KiB and the version line
  `SSH-2.0-AzOS_1`.
