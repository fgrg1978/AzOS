// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A-record lookup over UDP. One query to the configured server, one cached answer.

use super::udp;
use core::sync::atomic::{AtomicU32, Ordering};
use azos_rings::{Log, Writer};
use azos_sync::SpinLock;

const DNS_SERVER_PORT: u16 = 53;

const DNS_MAX_RESPONSE: usize = 512;

const DNS_TYPE_A: u16 = 1;

/// AAAA (RFC 3596). Sixteen bytes of rdata.
const DNS_TYPE_AAAA: u16 = 28;

const DNS_TYPE_CNAME: u16 = 5;

/// Aliases followed before a longer chain, or a loop, is given up on.
pub const DNS_MAX_CNAME_HOPS: usize = 8;

const DNS_CLASS_IN: u16 = 1;

/// Longest hostname in presentation form. Wire names are 255 octets, less the first length octet and the root (RFC 1035 §2.3.4).
const DNS_MAX_NAME_LEN: usize = 253;

/// Longest label (RFC 1035 §2.3.4).
const DNS_MAX_LABEL_LEN: usize = 63;

const DNS_HDR_SIZE: usize = 12;

const DNS_CACHE_SIZE: usize = azos_limits::DNS_CACHE_SIZE;

/// Encoded question kept for the echo check: a name is `len + 2` label bytes, plus 4 of QTYPE and QCLASS.
const DNS_QUESTION_MAX: usize = DNS_MAX_NAME_LEN + 2 + 4;

const DNS_QUERY_MAX: usize = DNS_HDR_SIZE + DNS_QUESTION_MAX;

/// FNV-1a for the transaction-ID mixer.
const FNV_OFFSET_BASIS: u32 = 0x811C_9DC5;
const FNV_PRIME:        u32 = 0x0100_0193;

const DNS_CACHE_MAX_TTL_SECS: u64 = azos_limits::DNS_CACHE_MAX_TTL as u64;

/// QR bit. Set, this message is a response.
const DNS_FLAG_QR: u16 = 1 << 15;
/// RD bit. Recursion desired.
const DNS_FLAG_RD: u16 = 1 << 8;

/// Latest server address, a `Log` of one slot. The default is 8.8.8.8.
static DNS_SERVER: Log<[u8; 4], 1> = Log::new([8, 8, 8, 8]);
/// The one writer, taken on the first set. Orders the setters and masks preemption for the store.
static DNS_SERVER_TX: SpinLock<Option<Writer<'static, [u8; 4], 1>>> = SpinLock::new(None);

struct DnsCacheEntry {
    name: [u8; DNS_MAX_NAME_LEN],
    name_len: u8,
    /// A or AAAA. A name has one entry per type.
    qtype: u16,
    /// An A record's four bytes in the first four, or all 16 of an AAAA record.
    ip: [u8; 16],
    /// Tick the answer stops being served: learned time plus TTL.
    expires: u64,
    valid: bool,
}

impl DnsCacheEntry {
    const fn empty() -> Self {
        Self {
            name: [0; DNS_MAX_NAME_LEN],
            name_len: 0,
            qtype: 0,
            ip: [0; 16],
            expires: 0,
            valid: false,
        }
    }
}

static DNS_CACHE: SpinLock<[DnsCacheEntry; DNS_CACHE_SIZE]> = SpinLock::new({
    const EMPTY: DnsCacheEntry = DnsCacheEntry::empty();
    [EMPTY; DNS_CACHE_SIZE]
});

/// The one in-flight query. A datagram counts only as the answer to the question that was asked.
struct DnsQuery {
    /// Set from the send until the answer is finished with. Anything outside that window is discarded.
    active:         bool,
    tx_id:          u16,
    /// Server the query went to. A response from anyone else is not ours.
    server_ip:      [u8; 4],
    /// Port the query went to. The reply has to come back from it.
    server_port:    u16,
    /// Source port of this query. The reply has to be addressed to it.
    client_port:    u16,
    /// Question as transmitted, so the echo is compared byte for byte. Stops one name's answer being taken for another's.
    question:       [u8; DNS_QUESTION_MAX],
    question_len:   usize,
    qtype:          u16,
    response:       [u8; DNS_MAX_RESPONSE],
    response_len:   usize,
    response_ready: bool,
}

impl DnsQuery {
    const fn new() -> Self {
        Self {
            active:         false,
            tx_id:          0,
            server_ip:      [0; 4],
            server_port:    0,
            client_port:    0,
            question:       [0; DNS_QUESTION_MAX],
            question_len:   0,
            qtype:          0,
            response:       [0; DNS_MAX_RESPONSE],
            response_len:   0,
            response_ready: false,
        }
    }
}

static DNS_QUERY: SpinLock<DnsQuery> = SpinLock::new(DnsQuery::new());

/// Source port of the outstanding query, 0 if none. `udp::dispatch` reads it on every datagram, so it is not behind `DNS_QUERY`.
static DNS_ACTIVE_PORT: core::sync::atomic::AtomicU16 = core::sync::atomic::AtomicU16::new(0);

/// Port `udp::dispatch` hands to [`handle_response`], or 0 when none is outstanding.
pub fn active_port() -> u16 {
    DNS_ACTIVE_PORT.load(Ordering::Acquire)
}

/// RFC 5452 §9.2 asks for 53 or 1024 and above. 53 stays out: a query from the server port looks like an answer.
const DNS_SOURCE_PORT_MIN: u16 = 1024;
/// Ports a masqueraded reply could arrive on, as `(first, count)` inside `DNS_SOURCE_PORT_MIN..`.
/// A reply to one of them would match a mapping and be forwarded to the LAN host. None when Kconfig `NET_NAT` is off.
pub(crate) const fn nat_held(nat: bool, nat_min: u32, nat_max: u32) -> (u32, u32) {
    let first = if nat_min > DNS_SOURCE_PORT_MIN as u32 { nat_min } else { DNS_SOURCE_PORT_MIN as u32 };
    if nat && nat_max >= first { (first, nat_max - first + 1) } else { (0, 0) }
}
const NAT_HELD: (u32, u32) =
    nat_held(azos_limits::NET_NAT, azos_limits::NAT_PORT_MIN as u32, azos_limits::NAT_PORT_MAX as u32);
pub(crate) const fn source_port_span(held: (u32, u32)) -> u64 {
    65536 - DNS_SOURCE_PORT_MIN as u64 - held.1 as u64
}
pub(crate) const DNS_SOURCE_PORT_SPAN: u64 = source_port_span(NAT_HELD);
const _: () = assert!(
    DNS_SOURCE_PORT_SPAN >= 1024,
    "NAT_PORT_MIN..NAT_PORT_MAX leaves the resolver fewer than 1024 source ports"
);

/// The `off`th source port outside `held`, counting from `DNS_SOURCE_PORT_MIN`.
pub(crate) const fn port_at(off: u64, held: (u32, u32)) -> u16 {
    let port = DNS_SOURCE_PORT_MIN as u32 + off as u32;
    (if held.1 > 0 && port >= held.0 && !cfg!(feature = "dns-port-in-nat-canary") { port + held.1 } else { port }) as u16
}

pub(crate) fn source_port_at(off: u64) -> u16 {
    port_at(off, NAT_HELD)
}

/// mDNS (RFC 6762). A query never leaves from this port.
const MDNS_PORT: u16 = 5353;
/// Draws before giving up. At most `UDP_MAX_SOCKETS` + 2 ports are ever refused.
const DNS_SOURCE_PORT_DRAWS: usize = 8;

/// Per-boot counter so two IDs minted in the same tick differ.
static DNS_TX_SEQ: AtomicU32 = AtomicU32::new(0);

/// Transaction ID. The pool when it is seeded, otherwise avalanched counters, not a TRNG (RFC 5452).
fn new_tx_id() -> u16 {
    let h = runtime_entropy();
    // Fold both halves so the 16-bit result keeps the whole avalanche.
    ((h >> 16) ^ h) as u16
}

/// Source port for one query (RFC 5452 §9.2), drawn from `runtime_entropy`.
/// On the counter path it is only as unpredictable as `rdcycle` and `mtime`.
fn new_source_port() -> Option<u16> {
    for _ in 0..DNS_SOURCE_PORT_DRAWS {
        // Multiply-shift onto the span rather than `%`, which would favour the low ports.
        let off = (runtime_entropy() as u64 * DNS_SOURCE_PORT_SPAN) >> 32;
        let port = source_port_at(off);
        if port != MDNS_PORT && port != udp::NTP_CLIENT_PORT && !udp::port_bound(port) {
            return Some(port);
        }
    }
    None
}

/// 32 bits from the entropy pool, or avalanched `rdcycle`, `mtime` and a per-boot sequence.
fn runtime_entropy() -> u32 {
    let mut pool = [0u8; 4];
    if crate::net_random_fill(&mut pool) {
        return u32::from_le_bytes(pool);
    }
    let cycles = azos_wcet::read_cycles();
    let mtime  = azos_time::now();
    let seq    = DNS_TX_SEQ.fetch_add(1, Ordering::Relaxed);

    // Wrapping throughout. Release builds keep overflow checks, and a panic here resets the board.
    let mut h = FNV_OFFSET_BASIS;
    for b in cycles.to_le_bytes().iter()
        .chain(mtime.to_le_bytes().iter())
        .chain(seq.to_le_bytes().iter())
    {
        h ^= *b as u32;
        h = h.wrapping_mul(FNV_PRIME);
    }
    h ^= h >> 16;
    h  = h.wrapping_mul(0x7FEB_352D);
    h ^= h >> 15;
    h  = h.wrapping_mul(0x846C_A68B);
    h ^= h >> 16;
    h
}

pub fn set_dns_server(ip: [u8; 4]) {
    DNS_SERVER_TX
        .lock()
        .get_or_insert_with(|| DNS_SERVER.writer().expect("DNS_SERVER: second writer"))
        .publish(ip);
}

pub fn get_dns_server() -> [u8; 4] {
    DNS_SERVER.latest().1
}

/// Resolve `hostname` to an IPv4 address, calling `yield_fn` each poll. `None` on failure or timeout.
/// One query is in flight at a time. A second caller waits, through `yield_fn`, for at most the query timeout.
pub fn resolve_with_yield(hostname: &str, yield_fn: fn()) -> Option<[u8; 4]> {
    let ip = resolve_type(hostname, DNS_TYPE_A, yield_fn)?;
    Some([ip[0], ip[1], ip[2], ip[3]])
}

/// Resolve `hostname` to an IPv6 address, waiting as [`resolve_with_yield`] does.
/// The query goes to the configured server over IPv4. The record type differs, not the transport.
pub fn resolve_aaaa_with_yield(hostname: &str, yield_fn: fn()) -> Option<[u8; 16]> {
    resolve_type(hostname, DNS_TYPE_AAAA, yield_fn)
}

fn cached(hostname: &str, qtype: u16, now: u64) -> Option<[u8; 16]> {
    let cache = DNS_CACHE.lock();
    cache.iter().find(|e| {
        e.valid
            && e.name_len as usize == hostname.len()
            && &e.name[..e.name_len as usize] == hostname.as_bytes()
            && e.qtype == qtype
            && now < e.expires
    }).map(|e| e.ip)
}

/// Held from before the pending record is armed until after it is disarmed, so two callers cannot overwrite one question.
static DNS_GATE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The right to run the one resolution. Dropped on every path.
struct DnsGate;

impl DnsGate {
    fn take() -> Option<DnsGate> {
        DNS_GATE
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| DnsGate)
    }
}

impl Drop for DnsGate {
    fn drop(&mut self) {
        DNS_GATE.store(false, Ordering::Release);
    }
}

/// One query of `qtype`. An A result sits in the first four bytes, an AAAA result in all sixteen.
fn resolve_type(hostname: &str, qtype: u16, yield_fn: fn()) -> Option<[u8; 16]> {
    let name_cap = if cfg!(feature = "dns-name-cap-63-canary") { DNS_MAX_LABEL_LEN } else { DNS_MAX_NAME_LEN };
    if hostname.is_empty() || hostname.len() > name_cap {
        return None;
    }

    let timeout_ticks = azos_limits::NET_DNS_TIMEOUT_MS as u64
        * azos_time::TIMER_FREQ / 1000;

    if let Some(ip) = cached(hostname, qtype, azos_time::now()) {
        return Some(ip);
    }

    // `DNS_QUERY` is one slot. A caller that finds it taken waits as long as a query of its own would.
    let mut yield_fn = yield_fn;
    let gate_deadline = azos_time::now() + timeout_ticks;
    let _gate = loop {
        if let Some(g) = DnsGate::take() { break g; }
        if azos_time::now() >= gate_deadline { return None; }
        yield_fn();
    };

    // The caller ahead may have asked the same question.
    let now = azos_time::now();
    if let Some(ip) = cached(hostname, qtype, now) {
        return Some(ip);
    }

    let tx_id = new_tx_id();
    let mut query_buf = [0u8; DNS_QUERY_MAX];
    let query_len = build_query(&mut query_buf, tx_id, hostname, qtype)?;
    let question_len = query_len - DNS_HDR_SIZE;
    if question_len > DNS_QUESTION_MAX { return None; }

    // Drawn before the record is armed. `DNS_QUERY` is never held across the socket-table lock.
    let client_port = new_source_port()?;

    let server_ip = DNS_SERVER.latest().1;
    let (mac, our_ip) = (super::net_get_mac(), super::net_get_ip());

    // Arm before transmitting. The reply can land inside the first `net_poll()` below.
    {
        let mut q = DNS_QUERY.lock();
        q.tx_id          = tx_id;
        q.server_ip      = server_ip;
        q.server_port    = DNS_SERVER_PORT;
        q.client_port    = client_port;
        q.question[..question_len]
            .copy_from_slice(&query_buf[DNS_HDR_SIZE..query_len]);
        q.question_len   = question_len;
        q.qtype          = qtype;
        q.response_len   = 0;
        q.response_ready = false;
        q.active         = true;
    }
    // Publish the port only once the record it is checked against exists.
    DNS_ACTIVE_PORT.store(client_port, Ordering::Release);

    udp::send_raw(&mac, &our_ip, &server_ip,
                   client_port, DNS_SERVER_PORT,
                   &query_buf[..query_len]);

    // `DNS_QUERY` is never held across `net_poll()`. That path takes the same non-reentrant lock.
    let deadline = now + timeout_ticks;
    let mut answered = false;
    let mut result: Option<([u8; 16], u32)> = None;
    let armed = crate::wait::DNS_WAITERS.arm();
    while azos_time::now() < deadline {
        super::net_poll();
        {
            // Under the lock: parsing cannot re-enter, and it avoids copying 512 bytes onto the kernel stack.
            let q = DNS_QUERY.lock();
            if q.response_ready {
                answered = true;
                // The ID is checked again inside the parser, so the parser stands on its own.
                result = parse_answer_ttl(&q.response[..q.response_len], tx_id, qtype);
            }
        }
        if answered { break; }
        armed.wait(deadline, &mut yield_fn);
    }

    // From here nothing is routed here, and nothing may latch a response against this query.
    DNS_ACTIVE_PORT.store(0, Ordering::Release);
    { DNS_QUERY.lock().active = false; }

    let (ip, ttl) = result?;
    cache_result(hostname, qtype, ip, now, ttl);
    Some(ip)
}

/// Latch a datagram only as the answer to the outstanding query: its port, its server, its ID, its question.
/// The destination port alone identifies nothing. The source comes from `udp::dispatch`.
pub fn handle_response(src_ip: &[u8; 4], src_port: u16, dst_port: u16, data: &[u8]) {
    if data.len() < DNS_HDR_SIZE || data.len() > DNS_MAX_RESPONSE {
        return;
    }

    let mut q = DNS_QUERY.lock();

    if !q.active { return; }
    // A later datagram must not overwrite the first before `resolve` reads it.
    if q.response_ready { return; }

    // `dispatch` read `DNS_ACTIVE_PORT` without this lock, so the port is checked again here.
    if dst_port != q.client_port { return; }

    if src_ip != &q.server_ip || src_port != q.server_port { return; }

    if u16::from_be_bytes([data[0], data[1]]) != q.tx_id { return; }

    let flags = u16::from_be_bytes([data[2], data[3]]);
    if flags & DNS_FLAG_QR == 0 { return; }
    if u16::from_be_bytes([data[4], data[5]]) != 1 { return; } // QDCOUNT != 1

    let q_end = DNS_HDR_SIZE + q.question_len;
    if data.len() < q_end { return; }
    if data[DNS_HDR_SIZE..q_end] != q.question[..q.question_len] { return; }

    let n = data.len();
    q.response[..n].copy_from_slice(data);
    q.response_len   = n;
    q.response_ready = true;
    drop(q);
    // Wake with the lock released.
    crate::wait::DNS_WAITERS.notify();
}

fn build_query(buf: &mut [u8; DNS_QUERY_MAX], tx_id: u16, hostname: &str, qtype: u16) -> Option<usize> {
    buf[0..2].copy_from_slice(&tx_id.to_be_bytes());
    buf[2..4].copy_from_slice(&DNS_FLAG_RD.to_be_bytes());
    buf[4..6].copy_from_slice(&1u16.to_be_bytes());
    // ANCOUNT, NSCOUNT and ARCOUNT stay zero.

    let mut pos = DNS_HDR_SIZE;
    for label in hostname.split('.') {
        // Room for this label, the root byte, and QTYPE plus QCLASS.
        if label.is_empty() || label.len() > DNS_MAX_LABEL_LEN || pos + 1 + label.len() + 1 + 4 > DNS_QUERY_MAX {
            return None;
        }
        buf[pos] = label.len() as u8;
        pos += 1;
        buf[pos..pos + label.len()].copy_from_slice(label.as_bytes());
        pos += label.len();
    }
    buf[pos] = 0;
    pos += 1;

    buf[pos..pos + 2].copy_from_slice(&qtype.to_be_bytes());
    pos += 2;
    buf[pos..pos + 2].copy_from_slice(&DNS_CLASS_IN.to_be_bytes());
    pos += 2;

    Some(pos)
}

/// The first A record that answers the question (see [`parse_answer`]), or `None`.
pub fn parse_response(data: &[u8], expected_tx_id: u16) -> Option<[u8; 4]> {
    let ip = parse_answer(data, expected_tx_id, DNS_TYPE_A)?;
    Some([ip[0], ip[1], ip[2], ip[3]])
}

/// The first AAAA record that answers the question. Its rdata is 16 bytes and lies inside the message.
pub fn parse_response_aaaa(data: &[u8], expected_tx_id: u16) -> Option<[u8; 16]> {
    parse_answer(data, expected_tx_id, DNS_TYPE_AAAA)
}

/// First address of `qtype` for the question name, then each CNAME target, up to [`DNS_MAX_CNAME_HOPS`].
/// Another owner, or the right type with the wrong rdata length, is skipped (RFC 4343).
fn parse_answer(data: &[u8], expected_tx_id: u16, qtype: u16) -> Option<[u8; 16]> {
    parse_answer_ttl(data, expected_tx_id, qtype).map(|(ip, _)| ip)
}

/// [`parse_answer`] plus the TTL it may be kept: the least along the chain, aliases included (RFC 2181 §5.2).
pub(crate) fn parse_answer_ttl(data: &[u8], expected_tx_id: u16, qtype: u16) -> Option<([u8; 16], u32)> {
    if data.len() < DNS_HDR_SIZE { return None; }

    let tx_id = u16::from_be_bytes([data[0], data[1]]);
    if tx_id != expected_tx_id { return None; }

    let flags = u16::from_be_bytes([data[2], data[3]]);
    if flags & DNS_FLAG_QR == 0 { return None; }
    let rcode = flags & 0x000F;
    if rcode != 0 { return None; }

    // The walk skips exactly one question. A count that says otherwise puts the answers elsewhere.
    if u16::from_be_bytes([data[4], data[5]]) != 1 { return None; }
    let ancount = u16::from_be_bytes([data[6], data[7]]);
    if ancount == 0 { return None; }

    // The question name is what the answers have to be about.
    let mut want = Name::new();
    let mut pos = read_name(data, DNS_HDR_SIZE, &mut want)?;
    if pos + 4 > data.len() { return None; }
    pos += 4;

    // One pass per name. A chain's records need not come in order.
    let mut hops = 0;
    let mut least_ttl = u32::MAX;
    loop {
        match scan_answers(data, pos, ancount, &want, qtype)? {
            Found::Address(ip, ttl) => return Some((ip, least_ttl.min(ttl))),
            Found::Alias(target, ttl) => {
                hops += 1;
                if hops > DNS_MAX_CNAME_HOPS { return None; }
                least_ttl = least_ttl.min(ttl);
                want = target;
            }
            Found::Nothing => return None,
        }
    }
}

enum Found {
    Address([u8; 16], u32),
    Alias(Name, u32),
    Nothing,
}

/// One pass for records owned by `want`: the first address of `qtype`, else the first alias.
/// `None` when the section is malformed. A record is at least 11 octets, so ANCOUNT cannot outrun the message.
fn scan_answers(data: &[u8], mut pos: usize, ancount: u16, want: &Name, qtype: u16) -> Option<Found> {
    let want_len = if qtype == DNS_TYPE_AAAA { 16 } else { 4 };
    let mut alias: Option<(Name, u32)> = None;
    let mut owner = Name::new();
    for _ in 0..ancount {
        pos = read_name(data, pos, &mut owner)?;
        // TYPE(2) CLASS(2) TTL(4) RDLENGTH(2), then the rdata.
        if pos + 10 > data.len() { return None; }
        let rtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let rclass = u16::from_be_bytes([data[pos + 2], data[pos + 3]]);
        let ttl = u32::from_be_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]);
        let rdlength = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
        pos += 10;
        // Past the end of the message ends the walk. It does not skip.
        if rdlength > data.len() - pos { return None; }
        if rclass == DNS_CLASS_IN && owner == *want {
            if rtype == qtype && rdlength == want_len {
                let mut ip = [0u8; 16];
                ip[..want_len].copy_from_slice(&data[pos..pos + want_len]);
                // Unspecified, loopback, multicast or broadcast is skipped. A later good record still counts.
                if address_is_usable(&ip[..want_len]) { return Some(Found::Address(ip, ttl)); }
            } else if rtype == DNS_TYPE_CNAME && alias.is_none() {
                // The target is a name inside the rdata, and it has to end there.
                let mut target = Name::new();
                if read_name(data, pos, &mut target)? <= pos + rdlength {
                    alias = Some((target, ttl));
                }
            }
        }
        pos += rdlength;
    }
    Some(alias.map_or(Found::Nothing, |(target, ttl)| Found::Alias(target, ttl)))
}

/// Wire labels without the root, ASCII-lowercased. A length octet is at most 63, so lowercasing the buffer cannot change one.
#[derive(Clone)]
struct Name {
    buf: [u8; 255],
    len: usize,
}

impl Name {
    const fn new() -> Self {
        Name { buf: [0; 255], len: 0 }
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Name) -> bool {
        self.buf[..self.len] == other.buf[..other.len]
    }
}

/// Name at `pos`, and the offset just past it in its record (RFC 1035 §3.1, §4.1.4).
/// A pointer aims strictly backwards, past the header. The walk stops at 255 octets (RFC 1035 §2.3.4). Types `01` and `10` are refused, and the offset stops at the first pointer.
fn read_name(data: &[u8], pos: usize, out: &mut Name) -> Option<usize> {
    out.len = 0;
    let mut p = pos;
    let mut end = None;
    loop {
        let b = *data.get(p)?;
        match b & 0xC0 {
            0x00 => {
                if b == 0 { return Some(end.unwrap_or(p + 1)); }
                let len = b as usize;
                if p + 1 + len > data.len() || out.len + 1 + len > out.buf.len() { return None; }
                out.buf[out.len] = b;
                for (d, s) in out.buf[out.len + 1..out.len + 1 + len].iter_mut().zip(&data[p + 1..p + 1 + len]) {
                    *d = s.to_ascii_lowercase();
                }
                out.len += 1 + len;
                p += 1 + len;
            }
            0xC0 => {
                let lo = *data.get(p + 1)?;
                let target = (((b & 0x3F) as usize) << 8) | lo as usize;
                if target < DNS_HDR_SIZE || target >= p { return None; }
                if end.is_none() { end = Some(p + 2); }
                p = target;
            }
            _ => return None, // reserved label types
        }
    }
}

/// An address a resolver may hand out: not 0.0.0.0/8 or ::/8, not loopback, not multicast, and for IPv4 not the reserved range.
/// A name that resolves to one of those is a rebinding trick.
fn address_is_usable(a: &[u8]) -> bool {
    match a.len() {
        4 => a[0] != 0 && a[0] != 127 && a[0] < 224,
        16 => {
            a[0] != 0x00 && a[0] != 0xFF
        }
        _ => false,
    }
}

/// Ticks an answer is kept. The TTL, capped at `DNS_CACHE_MAX_TTL`. Zero when the TTL is 0 or its top bit is set (RFC 2181 §8).
pub(crate) fn cache_ticks(ttl: u32) -> u64 {
    if cfg!(feature = "dns-ttl-ignored-canary") { return DNS_CACHE_MAX_TTL_SECS * azos_time::TIMER_FREQ; }
    if ttl > i32::MAX as u32 { return 0; }
    (ttl as u64).min(DNS_CACHE_MAX_TTL_SECS) * azos_time::TIMER_FREQ
}

fn cache_result(hostname: &str, qtype: u16, ip: [u8; 16], now: u64, ttl: u32) {
    let keep = cache_ticks(ttl);
    if keep == 0 { return; }
    let mut cache = DNS_CACHE.lock();
    let mut oldest_idx = 0;
    let mut oldest_ts = u64::MAX;
    for i in 0..DNS_CACHE_SIZE {
        if !cache[i].valid {
            oldest_idx = i;
            break;
        }
        if cache[i].expires < oldest_ts {
            oldest_ts = cache[i].expires;
            oldest_idx = i;
        }
    }
    let entry = &mut cache[oldest_idx];
    let name_len = hostname.len().min(DNS_MAX_NAME_LEN);
    entry.name[..name_len].copy_from_slice(&hostname.as_bytes()[..name_len]);
    entry.name_len = name_len as u8;
    entry.qtype = qtype;
    entry.ip = ip;
    entry.expires = now + keep;
    entry.valid = true;
}
