// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! DHCP client (RFC 2131). Renews with its server at T1, rebinds with any server at T2, and gives the lease up at the end.

use crate::udp;
use azos_sync::SpinLock;

const DHCP_CLIENT_PORT: u16 = 68;
const DHCP_SERVER_PORT: u16 = 67;

const DHCP_DISCOVER: u8 = 1;
const DHCP_OFFER:    u8 = 2;
const DHCP_REQUEST:  u8 = 3;
const DHCP_ACK:      u8 = 5;
const DHCP_NAK:      u8 = 6;

const OPT_SUBNET_MASK:  u8 = 1;
const OPT_ROUTER:       u8 = 3;
const OPT_DNS:          u8 = 6;
const OPT_NTP:          u8 = 42;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_LEASE_TIME:   u8 = 51;
const OPT_MSG_TYPE:     u8 = 53;
const OPT_PARAM_REQ:    u8 = 55;
const OPT_SERVER_ID:    u8 = 54;
const OPT_RENEWAL_T1:   u8 = 58;
const OPT_REBINDING_T2: u8 = 59;
const OPT_END:          u8 = 255;

/// A lease time of all ones is infinite (RFC 2132 §9.2).
const LEASE_INFINITE: u32 = 0xFFFF_FFFF;

/// Floor, in seconds, on retrying an unanswered REQUEST (RFC 2131 §4.4.5).
pub const RETRY_MIN_S: u64 = 60;
/// Least time from an ACK to the next REQUEST, whatever lease the server grants.
const ASK_GAP_S: u64 = 10;

const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

const DHCP_MSG_SIZE: usize = 300;

/// Second stop on the option walk. An all-pad frame must not run unbounded on the RX path.
const MAX_OPTIONS: usize = 64;

/// Wait for an OFFER, then again for an ACK. A yield count is not a duration. RFC 2131 §4.4.1 leaves the interval to the client.
const DHCP_PHASE_TIMEOUT_TICKS: u64 = 10 * azos_time::TIMER_FREQ;

const UDP_HDR_SIZE: usize = 8;

const OFF_OP:     usize = 0;
const OFF_HTYPE:  usize = 1;
const OFF_HLEN:   usize = 2;
const OFF_HOPS:   usize = 3;
const OFF_XID:    usize = 4;
const OFF_SECS:   usize = 8;
const OFF_FLAGS:  usize = 10;
const OFF_CIADDR: usize = 12;
const OFF_YIADDR: usize = 16;
const OFF_SIADDR: usize = 20;
const OFF_GIADDR: usize = 24;
const OFF_CHADDR: usize = 28;
const OFF_SNAME:  usize = 44;
const OFF_FILE:   usize = 108;
const OFF_COOKIE: usize = 236;
const OFF_OPTS:   usize = 240;

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

/// XID of the exchange in flight, valid only while `XID_VALID` is set.
/// A fixed value lets an off-path attacker forge an OFFER or ACK.
static CUR_XID: AtomicU32 = AtomicU32::new(0);

/// Set once `CUR_XID` is real. Before that, `xid == 0` matches nothing.
static XID_VALID: AtomicBool = AtomicBool::new(false);

fn new_xid() -> u32 {
    let mut bytes = [0; 4];
    crate::net_random_fill(&mut bytes);
    let xid = u32::from_le_bytes(bytes);
    CUR_XID.store(xid, Ordering::Release);
    XID_VALID.store(true, Ordering::Release);
    xid
}

fn cur_xid() -> Option<u32> {
    if XID_VALID.load(Ordering::Acquire) {
        Some(CUR_XID.load(Ordering::Acquire))
    } else {
        None
    }
}

/// Server-id of the accepted OFFER, big-endian, valid while `SERVER_ID_VALID` is set.
/// Without it a server that lost the OFFER race can still race an ACK.
static ACCEPTED_SERVER_ID: AtomicU32 = AtomicU32::new(0);

/// Set once an OFFER's server-id is accepted.
static SERVER_ID_VALID: AtomicBool = AtomicBool::new(false);

fn clear_server_id() { SERVER_ID_VALID.store(false, Ordering::Release); }

/// No XID in flight, so a late OFFER or ACK cannot match a stale one.
fn end_transaction() {
    XID_VALID.store(false, Ordering::Release);
    clear_server_id();
}

fn set_server_id(id: &[u8; 4]) {
    ACCEPTED_SERVER_ID.store(u32::from_be_bytes(*id), Ordering::Release);
    SERVER_ID_VALID.store(true, Ordering::Release);
}

fn accepted_server_id() -> Option<[u8; 4]> {
    if SERVER_ID_VALID.load(Ordering::Acquire) {
        Some(ACCEPTED_SERVER_ID.load(Ordering::Acquire).to_be_bytes())
    } else {
        None
    }
}

#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum DhcpState {
    Idle        = 0,
    Discovering = 1,
    Requesting  = 2,
    Bound       = 3,
    /// Past T1, asking the lease's server to extend it.
    Renewing    = 4,
    /// Past T2, asking any server.
    Rebinding   = 5,
}

static DHCP_STATE: AtomicU8 = AtomicU8::new(DhcpState::Idle as u8);

fn set_dhcp_state(s: DhcpState) { DHCP_STATE.store(s as u8, Ordering::Release); }

fn get_dhcp_state() -> DhcpState {
    match DHCP_STATE.load(Ordering::Acquire) {
        1 => DhcpState::Discovering,
        2 => DhcpState::Requesting,
        3 => DhcpState::Bound,
        4 => DhcpState::Renewing,
        5 => DhcpState::Rebinding,
        _ => DhcpState::Idle,
    }
}

struct DhcpInfo {
    offered_ip: [u8; 4],
    server_ip:  [u8; 4],
    /// Option 54 itself. `server_ip` may fall back to `siaddr`, which a rogue server can leave zero.
    server_id:  [u8; 4],
    /// RFC 2131 §4.3.1 and §4.3.2 require option 54 in OFFER and ACK. Missing is a reject.
    has_server_id: bool,
    subnet:     [u8; 4],
    gateway:    [u8; 4],
    dns:        [u8; 4],
    /// Option 42, the first NTP server, or 0.0.0.0.
    ntp:        [u8; 4],
    /// Options 51, 58 and 59, seconds (RFC 2132 §9.2, §9.11, §9.12).
    lease_s:    Option<u32>,
    t1_s:       Option<u32>,
    t2_s:       Option<u32>,
    msg_type:   u8,
}

impl DhcpInfo {
    const fn new() -> Self {
        DhcpInfo {
            offered_ip: [0; 4],
            server_ip:  [0; 4],
            server_id:  [0; 4],
            has_server_id: false,
            subnet:     [255, 255, 255, 0],
            gateway:    [0; 4],
            dns:        [0; 4],
            ntp:        [0; 4],
            lease_s:    None,
            t1_s:       None,
            t2_s:       None,
            msg_type:   0,
        }
    }
}

/// `xid` is the exchange in flight. REQUEST reuses the DISCOVER's value (RFC 2131 §3.1).
/// `ciaddr` is a lease being renewed or rebound (Table 5). With one, the broadcast flag stays clear (§4.1).
fn build_base_msg(buf: &mut [u8; DHCP_MSG_SIZE], mac: &[u8; 6], xid: u32, ciaddr: Option<[u8; 4]>) {
    let mut i = 0;
    while i < DHCP_MSG_SIZE { buf[i] = 0; i += 1; }

    buf[OFF_OP]    = 1;   // BOOTREQUEST
    buf[OFF_HTYPE] = 1;   // Ethernet
    buf[OFF_HLEN]  = 6;   // MAC length
    buf[OFF_HOPS]  = 0;
    buf[OFF_XID..OFF_XID + 4].copy_from_slice(&xid.to_be_bytes());
    buf[OFF_SECS]  = 0;
    buf[OFF_SECS + 1] = 0;
    // Broadcast flag (0x8000) while we have no address.
    buf[OFF_FLAGS]     = if ciaddr.is_some() { 0x00 } else { 0x80 };
    buf[OFF_FLAGS + 1] = 0x00;
    if let Some(a) = ciaddr {
        buf[OFF_CIADDR..OFF_CIADDR + 4].copy_from_slice(&a);
    }
    buf[OFF_CHADDR..OFF_CHADDR + 6].copy_from_slice(mac);
    buf[OFF_COOKIE..OFF_COOKIE + 4].copy_from_slice(&MAGIC_COOKIE);
}

/// Option 55 (RFC 2132 §9.8). A server sends these only when asked, NTP (42) included. Octets written.
fn put_param_request_list(buf: &mut [u8]) -> usize {
    const WANTED: [u8; 4] = [OPT_SUBNET_MASK, OPT_ROUTER, OPT_DNS, OPT_NTP];
    buf[0] = OPT_PARAM_REQ;
    buf[1] = WANTED.len() as u8;
    buf[2..2 + WANTED.len()].copy_from_slice(&WANTED);
    2 + WANTED.len()
}

/// `false` when no NIC took the frame: its link may still be coming up.
pub fn dhcp_discover() -> bool {
    let mac = crate::net_get_mac();
    // Fresh XID, and drop the previous server. The OFFER for this DISCOVER picks the server.
    let xid = new_xid();
    clear_server_id();
    ASKED_AT_DISCOVER.store(ASKED.load(Ordering::Acquire), Ordering::Release);
    let mut msg = [0u8; DHCP_MSG_SIZE];
    build_base_msg(&mut msg, &mac, xid, None);

    let mut o = OFF_OPTS;
    msg[o] = OPT_MSG_TYPE; msg[o + 1] = 1; msg[o + 2] = DHCP_DISCOVER; o += 3;
    o += put_param_request_list(&mut msg[o..]);
    msg[o] = OPT_END;

    let sent = send_broadcast(&mac, &[0; 4], &msg);
    set_dhcp_state(DhcpState::Discovering);
    if sent {
        azos_records::kprintln!("[DHCP] DISCOVER sent");
    }
    sent
}

/// Raw frame from `src_ip`:68 to 255.255.255.255:67. No address means no route and no ARP.
/// `src_ip` is 0.0.0.0 before a lease, and the lease's address when rebinding.
fn send_broadcast(mac: &[u8; 6], src_ip: &[u8; 4], msg: &[u8; DHCP_MSG_SIZE]) -> bool {
    use super::ethernet;
    use super::ip;
    let dst_ip  = [255u8; 4];
    let dst_mac = [0xFFu8; 6];
    let udp_len = UDP_HDR_SIZE + DHCP_MSG_SIZE;
    let ip_total = ip::IP_HDR_MIN + udp_len;
    let frame_len = ethernet::EthHdr::SIZE + ip_total;

    let mut frame = [0u8; ethernet::ETH_FRAME_MAX];
    if frame_len > frame.len() { return false; }

    let mut ip_hdr = [0u8; ip::IP_HDR_MIN];
    ip::build_header(&mut ip_hdr, ip::IP_PROTO_UDP, src_ip, &dst_ip, udp_len as u16);

    let mut udp_buf = [0u8; UDP_HDR_SIZE];
    udp_buf[0..2].copy_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());
    udp_buf[2..4].copy_from_slice(&DHCP_SERVER_PORT.to_be_bytes());
    udp_buf[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp_buf[6..8].copy_from_slice(&[0, 0]); // IPv4 UDP checksum is optional.

    let mut ip_payload = [0u8; ip::ETH_MTU];
    ip_payload[..ip::IP_HDR_MIN].copy_from_slice(&ip_hdr);
    ip_payload[ip::IP_HDR_MIN..ip::IP_HDR_MIN + UDP_HDR_SIZE].copy_from_slice(&udp_buf);
    ip_payload[ip::IP_HDR_MIN + UDP_HDR_SIZE..ip::IP_HDR_MIN + UDP_HDR_SIZE + DHCP_MSG_SIZE].copy_from_slice(msg);

    ethernet::build(&mut frame[..frame_len], &dst_mac, mac,
                    ethernet::ETH_TYPE_IP, &ip_payload[..ip_total]);

    super::net_raw_send(&frame[..frame_len]) >= 0
}

fn parse_response(data: &[u8]) -> Option<DhcpInfo> {
    if data.len() < OFF_OPTS + 4 { return None; }
    // op = 2 is BOOTREPLY.
    if data[OFF_OP] != 2 { return None; }
    if data[OFF_COOKIE..OFF_COOKIE + 4] != MAGIC_COOKIE { return None; }
    // No exchange in flight matches nothing.
    let expected = cur_xid()?;
    let xid = u32::from_be_bytes([data[OFF_XID], data[OFF_XID+1], data[OFF_XID+2], data[OFF_XID+3]]);
    if xid != expected { return None; }

    let mut info = DhcpInfo::new();
    info.offered_ip.copy_from_slice(&data[OFF_YIADDR..OFF_YIADDR + 4]);
    info.server_ip.copy_from_slice(&data[OFF_SIADDR..OFF_SIADDR + 4]);

    // Attacker-controlled TLV. A panic resets the board, so every index is checked.
    // `len` is a u8 and the caller passes at most an `ETH_MTU` slice. A 32-bit target would need `o + 2 + len` re-derived.
    let mut o = OFF_OPTS;
    let mut seen = 0usize;
    // A known option twice is ambiguous (RFC 2131 §4.1) and refuses the message. END is optional (RFC 1542 §2.1).
    let mut taken = 0u16;
    while o < data.len() {
        let opt = data[o];
        if opt == OPT_END { break; }
        if opt == 0 { o += 1; continue; } // padding: 1 byte, no length field

        // Past `MAX_OPTIONS` the fields already read are not a lease. Pads are not counted.
        seen += 1;
        if seen > MAX_OPTIONS { return None; }

        if o + 1 >= data.len() { break; }
        let len = data[o + 1] as usize;
        // A short read would splice the next option into a field. What was whole stands (RFC 1542 §2.1).
        if o + 2 + len > data.len() { break; }
        let val = &data[o + 2..o + 2 + len];
        let bit = match opt {
            OPT_MSG_TYPE     => 1u16 << 0,
            OPT_SUBNET_MASK  => 1 << 1,
            OPT_ROUTER       => 1 << 2,
            OPT_DNS          => 1 << 3,
            OPT_SERVER_ID    => 1 << 4,
            OPT_NTP          => 1 << 5,
            OPT_LEASE_TIME   => 1 << 6,
            OPT_RENEWAL_T1   => 1 << 7,
            OPT_REBINDING_T2 => 1 << 8,
            _ => 0,
        };
        if taken & bit != 0 { return None; }
        taken |= bit;
        // Fixed shapes (RFC 2132). A wrong length is not the first bytes of the value.
        match opt {
            OPT_MSG_TYPE    => { if len != 1 { return None; } info.msg_type = val[0]; }
            OPT_SUBNET_MASK => { if len != 4 { return None; } info.subnet.copy_from_slice(val); }
            OPT_ROUTER      => {
                if len == 0 || len % 4 != 0 { return None; }
                info.gateway.copy_from_slice(&val[..4]);
            }
            OPT_DNS         => {
                if len == 0 || len % 4 != 0 { return None; }
                info.dns.copy_from_slice(&val[..4]);
            }
            // Option 42 (RFC 2132 §8.3): addresses in preference order. The first is used.
            OPT_NTP         => {
                if len == 0 || len % 4 != 0 { return None; }
                info.ntp.copy_from_slice(&val[..4]);
            }
            OPT_SERVER_ID   => {
                if len != 4 { return None; }
                info.server_id.copy_from_slice(val);
                info.has_server_id = true;
                info.server_ip.copy_from_slice(val);
            }
            // Options 51, 58, 59: seconds, 4 octets.
            OPT_LEASE_TIME | OPT_RENEWAL_T1 | OPT_REBINDING_T2 => {
                if len != 4 { return None; }
                let v = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
                match opt {
                    OPT_LEASE_TIME => info.lease_s = v,
                    OPT_RENEWAL_T1 => info.t1_s = v,
                    _              => info.t2_s = v,
                }
            }
            _ => {}
        }
        // `len == 0` still advances by 2, so the loop cannot sit still.
        o += 2 + len;
    }
    if (info.msg_type == DHCP_OFFER || info.msg_type == DHCP_ACK) && !lease_is_sane(&info) {
        return None;
    }
    Some(info)
}

/// Not 0.0.0.0/8, not loopback, not 224.0.0.0 and up.
fn is_unicast_v4(a: &[u8; 4]) -> bool {
    a[0] != 0 && a[0] != 127 && a[0] < 224
}

/// `net_set_ip` applies these unchecked, so a nonsense lease is refused here.
fn lease_is_sane(info: &DhcpInfo) -> bool {
    if !is_unicast_v4(&info.offered_ip) { return false; }
    if info.has_server_id && !is_unicast_v4(&info.server_id) { return false; }
    if info.gateway != [0u8; 4] && !is_unicast_v4(&info.gateway) { return false; }
    if info.dns != [0u8; 4] && !is_unicast_v4(&info.dns) { return false; }
    if info.ntp != [0u8; 4] && !is_unicast_v4(&info.ntp) { return false; }
    let mask = u32::from_be_bytes(info.subnet);
    // Contiguous ones from the top: `!mask + 1` shares no bit with `!mask`.
    if mask == 0 || (!mask).wrapping_add(1) & !mask != 0 { return false; }
    // A /31 or /32 has no network or broadcast host to exclude.
    if mask <= 0xFFFF_FFFC {
        let host = u32::from_be_bytes(info.offered_ip) & !mask;
        if host == 0 || host == !mask { return false; }
    }
    true
}

pub fn dhcp_handle_offer(data: &[u8]) -> Option<([u8; 4], [u8; 4])> {
    let info = parse_response(data)?;
    if info.msg_type != DHCP_OFFER { return None; }
    // RFC 2131 §4.3.1: option 54 is mandatory. Without it the ACK cannot be bound.
    if !info.has_server_id {
        azos_records::kwarn!("[DHCP] OFFER rejected: no server identifier (opt 54)");
        return None;
    }
    set_server_id(&info.server_id);
    azos_records::kprintln!(
        "[DHCP] OFFER: {}.{}.{}.{} from server {}.{}.{}.{}",
        info.offered_ip[0], info.offered_ip[1], info.offered_ip[2], info.offered_ip[3],
        info.server_id[0], info.server_id[1], info.server_id[2], info.server_id[3],
    );
    Some((info.offered_ip, info.server_id))
}

pub fn dhcp_request(offered_ip: [u8; 4], server_ip: [u8; 4]) {
    let mac = crate::net_get_mac();
    // Same XID as the DISCOVER (RFC 2131 §3.1).
    let xid = match cur_xid() {
        Some(x) => x,
        None    => return, // no exchange in flight
    };
    let mut msg = [0u8; DHCP_MSG_SIZE];
    build_base_msg(&mut msg, &mac, xid, None);

    let mut o = OFF_OPTS;
    msg[o] = OPT_MSG_TYPE; msg[o + 1] = 1; msg[o + 2] = DHCP_REQUEST; o += 3;
    msg[o] = OPT_REQUESTED_IP; msg[o + 1] = 4;
    msg[o + 2..o + 6].copy_from_slice(&offered_ip); o += 6;
    msg[o] = OPT_SERVER_ID; msg[o + 1] = 4;
    msg[o + 2..o + 6].copy_from_slice(&server_ip); o += 6;
    o += put_param_request_list(&mut msg[o..]);
    msg[o] = OPT_END;

    send_broadcast(&mac, &[0; 4], &msg);
    set_dhcp_state(DhcpState::Requesting);
    azos_records::kprintln!("[DHCP] REQUEST sent");
}

/// Apply the lease. True when this ACK was accepted.
pub fn dhcp_handle_ack(data: &[u8]) -> bool {
    let info = match parse_response(data) {
        Some(i) => i,
        None    => return false,
    };
    if info.msg_type != DHCP_ACK { return false; }

    // Same server as the OFFER (RFC 2131 §4.3.1). In REBINDING any server may answer (§4.4.5).
    let bound = match accepted_server_id() {
        Some(id) => id,
        None if get_dhcp_state() == DhcpState::Rebinding && info.has_server_id => info.server_id,
        None => {
            azos_records::kwarn!("[DHCP] ACK rejected: no accepted OFFER to match");
            return false;
        }
    };
    if !info.has_server_id || info.server_id != bound {
        azos_records::kwarn!(
            "[DHCP] ACK rejected: server id {}.{}.{}.{} != accepted {}.{}.{}.{}",
            info.server_id[0], info.server_id[1], info.server_id[2], info.server_id[3],
            bound[0], bound[1], bound[2], bound[3],
        );
        return false;
    }

    // Refused: a lease in hand runs on and is renewed. With none, the address is asked for again.
    if !crate::net_set_ip(info.offered_ip, info.subnet, info.gateway) {
        if LEASE.lock().is_none() { ask(); }
        azos_records::kwarn!("[DHCP] {}.{}.{}.{} not taken: asked for again after the next stop",
            info.offered_ip[0], info.offered_ip[1], info.offered_ip[2], info.offered_ip[3]);
        return false;
    }
    ANSWERED.store(ASKED_AT_DISCOVER.load(Ordering::Acquire), Ordering::Release);
    if info.dns != [0, 0, 0, 0] {
        crate::dns::set_dns_server(info.dns);
        azos_records::kprintln!(
            "[DHCP] DNS server: {}.{}.{}.{}",
            info.dns[0], info.dns[1], info.dns[2], info.dns[3],
        );
    }
    // Option 42 replaces the leased NTP server. A lease that names none clears the previous one.
    crate::ntp::set_leased_server((info.ntp != [0, 0, 0, 0]).then_some(info.ntp));
    if info.ntp != [0, 0, 0, 0] {
        azos_records::kprintln!(
            "[DHCP] NTP server: {}.{}.{}.{}",
            info.ntp[0], info.ntp[1], info.ntp[2], info.ntp[3],
        );
    }
    let lease = Lease::from_ack(&info, azos_time::now());
    *LEASE.lock() = Some(lease);
    *RETRY.lock() = (0, 0);
    set_dhcp_state(DhcpState::Bound);
    azos_records::kprintln!(
        "[DHCP] ACK: bound to {}.{}.{}.{}  mask {}.{}.{}.{}  gw {}.{}.{}.{}",
        info.offered_ip[0], info.offered_ip[1], info.offered_ip[2], info.offered_ip[3],
        info.subnet[0], info.subnet[1], info.subnet[2], info.subnet[3],
        info.gateway[0], info.gateway[1], info.gateway[2], info.gateway[3],
    );
    match lease.secs {
        Some((l, t1, t2)) =>
            azos_records::kprintln!("[DHCP] lease {} s: renew at {} s, rebind at {} s", l, t1, t2),
        None => azos_records::kprintln!("[DHCP] lease without end: never renewed"),
    }
    true
}

/// A NAK for this exchange, from the bound server, or from any server while rebinding.
fn dhcp_handle_nak(data: &[u8]) -> bool {
    let Some(info) = parse_response(data) else { return false };
    if info.msg_type != DHCP_NAK || !info.has_server_id { return false; }
    match accepted_server_id() {
        Some(id) => id == info.server_id,
        None => get_dhcp_state() == DhcpState::Rebinding,
    }
}

/// The ACK's lease (RFC 2131 §4.4.5), and when the next step is due, in ticks.
#[derive(Clone, Copy)]
struct Lease {
    ip:     [u8; 4],
    mask:   [u8; 4],
    server: [u8; 4],
    /// (lease, T1, T2) in seconds as taken; `None` for an infinite lease.
    secs:   Option<(u32, u32, u32)>,
    t2:     u64,
    end:    u64,
    /// When `dhcp_maintain` next has work: T1, a retransmission, T2, the end.
    next:   u64,
}

impl Lease {
    /// Options 58 and 59, else 0.5 and 0.875 of the lease (RFC 2131 §4.4.5). Out of order (T1 <= T2 <= lease) uses the defaults. All-ones, or none, does not end.
    fn from_ack(info: &DhcpInfo, now: u64) -> Lease {
        let f = azos_time::TIMER_FREQ;
        let at = |s: u32| now.saturating_add((s as u64).saturating_mul(f));
        let secs = match info.lease_s {
            None | Some(LEASE_INFINITE) => None,
            Some(l) => {
                let (d1, d2) = (l / 2, (l as u64 * 7 / 8) as u32);
                Some(match (info.t1_s, info.t2_s) {
                    (Some(t1), Some(t2)) if t1 <= t2 && t2 <= l => (l, t1, t2),
                    (Some(t1), None) if t1 <= d2 => (l, t1, d2),
                    (None, Some(t2)) if d1 <= t2 && t2 <= l => (l, d1, t2),
                    _ => (l, d1, d2),
                })
            }
        };
        let (next, t2, end) = match secs {
            // A lease of no time, which any host on the link can grant, is not renewed without a pause.
            Some((l, t1, t2)) => (at(t1).max(now.saturating_add(ASK_GAP_S * f)), at(t2), at(l)),
            None => (u64::MAX, u64::MAX, u64::MAX),
        };
        Lease { ip: info.offered_ip, mask: info.subnet, server: info.server_id, secs, t2, end, next }
    }
}

static LEASE: SpinLock<Option<Lease>> = SpinLock::new(None);

/// First wait after an exchange nobody answered; it doubles up to [`RETRY_MIN_S`].
const DISCOVER_RETRY_S: u64 = 4;

/// The tick from which a wanted lease is asked for again, and the wait in seconds that led to it. A lease and [`ask`] clear both.
static RETRY: SpinLock<(u64, u64)> = SpinLock::new((0, 0));

/// Next tick [`dhcp_maintain`] has work, with or without a lease. `u64::MAX` for a lease that does not end, and with none while a live machine keeps its address.
pub fn maintain_due() -> u64 {
    let lease = lease_deadline().unwrap_or(u64::MAX);
    if !wanted() || crate::net_address_held() {
        return lease;
    }
    RETRY.lock().0.min(lease)
}

/// The whole exchange, and when to try again if nobody answers.
fn discover(yield_fn: fn()) -> bool {
    if dhcp_start(yield_fn) {
        return true;
    }
    if !cfg!(feature = "dhcp-no-retry-canary") {
        let mut r = RETRY.lock();
        r.1 = (r.1 * 2).clamp(DISCOVER_RETRY_S, RETRY_MIN_S);
        r.0 = azos_time::now() + r.1 * azos_time::TIMER_FREQ;
    }
    false
}

/// Times a DISCOVER was asked for. [`dhcp_maintain`] sends one until an ACK answers the last, so a NIC that comes during an exchange is asked for too.
static ASKED: AtomicU32 = AtomicU32::new(0);
/// [`ASKED`] at the last DISCOVER, and at the last one an ACK answered.
static ASKED_AT_DISCOVER: AtomicU32 = AtomicU32::new(0);
static ANSWERED: AtomicU32 = AtomicU32::new(0);

/// A lease is wanted now: at the boot, for a NIC that came, or after a refusal or the end of the last one. A live machine that has an address keeps it, and the DISCOVER waits for its stop.
pub fn ask() {
    *RETRY.lock() = (0, 0);
    ASKED.fetch_add(1, Ordering::AcqRel);
}

fn wanted() -> bool {
    ASKED.load(Ordering::Acquire) != ANSWERED.load(Ordering::Acquire)
}

/// Set the configured address, `stands_in` when it is only there until a lease. A lease in hand stays: the configuration does not know its address.
pub fn configured_address(ip: [u8; 4], mask: [u8; 4], gw: [u8; 4], stands_in: bool) {
    let leased = LEASE.lock().is_some();
    if !leased && crate::net_set_ip(ip, mask, gw) && stands_in {
        super::ip::iface_assume(super::ip::PRIMARY_IF);
    }
}

/// DHCP was switched off: nothing is asked, and the lease in hand is nobody's.
pub fn forget() {
    *LEASE.lock() = None;
    ANSWERED.store(ASKED.load(Ordering::Acquire), Ordering::Release);
    set_dhcp_state(DhcpState::Idle);
}

/// Next tick [`dhcp_maintain`] has work. `None` with no lease, or one that does not end.
pub fn lease_deadline() -> Option<u64> {
    LEASE.lock().map(|l| l.next).filter(|&n| n != u64::MAX)
}

enum Reply { Ack, Nak, Nothing }

/// RFC 2131 Table 5: REQUEST with `ciaddr`, no option 50 or 54. Unicast to the server, or broadcast when rebinding.
fn lease_exchange(l: &Lease, rebinding: bool, yield_fn: fn()) -> Reply {
    let sock = udp::bind(DHCP_CLIENT_PORT);
    if sock < 0 { return Reply::Nothing; }
    let mac = crate::net_get_mac();
    let xid = new_xid();
    if rebinding { clear_server_id(); } else { set_server_id(&l.server); }
    let mut msg = [0u8; DHCP_MSG_SIZE];
    build_base_msg(&mut msg, &mac, xid, Some(l.ip));
    let mut o = OFF_OPTS;
    msg[o] = OPT_MSG_TYPE; msg[o + 1] = 1; msg[o + 2] = DHCP_REQUEST; o += 3;
    o += put_param_request_list(&mut msg[o..]);
    msg[o] = OPT_END;
    if rebinding {
        send_broadcast(&mac, &l.ip, &msg);
    } else {
        let _ = udp::sendto(sock, &l.server, DHCP_SERVER_PORT, &msg);
    }
    azos_records::kprintln!("[DHCP] {} REQUEST sent", if rebinding { "REBINDING" } else { "RENEWING" });

    let mut buf = [0u8; super::ip::ETH_MTU];
    let (mut src_ip, mut src_port) = ([0u8; 4], 0u16);
    let mut reply = Reply::Nothing;
    let deadline = azos_time::now() + DHCP_PHASE_TIMEOUT_TICKS;
    while azos_time::now() < deadline {
        yield_fn();
        crate::net_poll();
        let n = udp::recvfrom(sock, &mut buf, &mut src_ip, &mut src_port);
        if n <= 0 { continue; }
        let d = &buf[..n as usize];
        if dhcp_handle_ack(d) { reply = Reply::Ack; break; }
        if dhcp_handle_nak(d) { reply = Reply::Nak; break; }
    }
    udp::close(sock);
    end_transaction();
    reply
}

/// The image takes a person's stop by UDP, so silence alone never takes the address that stop comes in by.
const STOP_BY_UDP: bool = cfg!(feature = "estop-ingress-udp");

/// The lease is over and the address stays. It is looked at again after [`RETRY_MIN_S`].
fn keep_address(l: &Lease, why: &str) {
    let now = azos_time::now();
    *LEASE.lock() = Some(Lease { end: l.end.min(now), next: now.saturating_add(RETRY_MIN_S * azos_time::TIMER_FREQ), ..*l });
    azos_records::kwarn!("[DHCP] lease of {}.{}.{}.{} {}: address kept, and asked for each {} s",
                         l.ip[0], l.ip[1], l.ip[2], l.ip[3], why, RETRY_MIN_S);
}

/// Past the end of `l`. A live machine keeps the address, and so does any whose stop comes in by UDP: another server may lease the same one again, or another with this one still in place.
fn lease_ended(l: &Lease, stop_by_udp: bool, yield_fn: fn()) {
    let held = crate::net_address_held();
    if !held && !stop_by_udp {
        lease_lost(l, "expired", yield_fn);
        return;
    }
    keep_address(l, "expired");
    set_dhcp_state(DhcpState::Rebinding);
    match lease_exchange(l, true, yield_fn) {
        Reply::Nak if !held => lease_lost(l, "refused (NAK)", yield_fn),
        Reply::Nothing if !held => { let _ = dhcp_start(yield_fn); }
        _ => {}
    }
}

/// Stop using the address (RFC 2131 §4.4.5) and discover again. A live machine keeps it.
fn lease_lost(l: &Lease, why: &str, yield_fn: fn()) {
    if !crate::net_set_ip([0; 4], l.mask, [0; 4]) {
        keep_address(l, why);
        return;
    }
    *LEASE.lock() = None;
    set_dhcp_state(DhcpState::Idle);
    azos_records::kwarn!("[DHCP] lease of {}.{}.{}.{} {}: address dropped, discovering again",
                         l.ip[0], l.ip[1], l.ip[2], l.ip[3], why);
    ask();
    let _ = discover(yield_fn);
}

/// Discover the lease that is wanted, at once and then as [`maintain_due`] says. At T1 ask the lease's server, at T2 any server, at the end start over (RFC 2131 §4.4.5).
/// An unanswered REQUEST waits half the time left, at least [`RETRY_MIN_S`]. `yield_fn` runs while an exchange waits.
pub fn dhcp_maintain(yield_fn: fn()) {
    maintain(STOP_BY_UDP, yield_fn)
}

pub(crate) fn maintain(stop_by_udp: bool, yield_fn: fn()) {
    let retry = RETRY.lock().0;
    if wanted() && !crate::net_address_held() && azos_time::now() >= retry && discover(yield_fn) {
        return;
    }
    let now = azos_time::now();
    let lease = *LEASE.lock();
    let Some(l) = lease else { return };
    if now < l.next { return; }
    if now >= l.end {
        lease_ended(&l, stop_by_udp, yield_fn);
        return;
    }
    let rebinding = now >= l.t2;
    set_dhcp_state(if rebinding { DhcpState::Rebinding } else { DhcpState::Renewing });
    match lease_exchange(&l, rebinding, yield_fn) {
        // `dhcp_handle_ack` took the new lease and is Bound again.
        Reply::Ack => {}
        Reply::Nak => lease_lost(&l, "refused (NAK)", yield_fn),
        Reply::Nothing => {
            let now = azos_time::now();
            let limit = if rebinding { l.end } else { l.t2 };
            let wait = (limit.saturating_sub(now) / 2)
                .max(RETRY_MIN_S * azos_time::TIMER_FREQ);
            if let Some(cur) = LEASE.lock().as_mut() {
                cur.next = now.saturating_add(wait).min(limit);
            }
        }
    }
}

/// DISCOVER, OFFER, REQUEST, ACK. `yield_fn` runs while waiting so `net_poll` can run.
pub fn dhcp_start(yield_fn: fn()) -> bool {
    let sock = udp::bind(DHCP_CLIENT_PORT);
    if sock < 0 {
        azos_records::kerr!("[DHCP] ERROR: cannot bind port 68");
        return false;
    }

    let mut sent = dhcp_discover();

    use super::ip;
    let mut buf = [0u8; ip::ETH_MTU];
    let mut src_ip   = [0u8; 4];
    let mut src_port = 0u16;
    let mut got_offer = false;
    let mut offered_ip = [0u8; 4];
    let mut server_ip  = [0u8; 4];

    let deadline = azos_time::now() + DHCP_PHASE_TIMEOUT_TICKS;
    while azos_time::now() < deadline {
        yield_fn();
        crate::net_poll();
        if !sent && !cfg!(feature = "link-refused-forgotten-canary") {
            sent = dhcp_discover();
        }
        let n = udp::recvfrom(sock, &mut buf, &mut src_ip, &mut src_port);
        if n > 0 {
            if let Some((oip, sip)) = dhcp_handle_offer(&buf[..n as usize]) {
                offered_ip = oip;
                server_ip  = sip;
                got_offer  = true;
                break;
            }
        }
    }

    if !got_offer {
        azos_records::kwarn!("[DHCP] TIMEOUT: no OFFER received");
        udp::close(sock);
        end_transaction();
        return false;
    }

    dhcp_request(offered_ip, server_ip);

    let mut got_ack = false;
    let deadline = azos_time::now() + DHCP_PHASE_TIMEOUT_TICKS;
    while azos_time::now() < deadline {
        yield_fn();
        crate::net_poll();
        let n = udp::recvfrom(sock, &mut buf, &mut src_ip, &mut src_port);
        if n > 0 {
            if dhcp_handle_ack(&buf[..n as usize]) {
                got_ack = true;
                break;
            }
        }
    }

    udp::close(sock);
    end_transaction();

    if !got_ack {
        azos_records::kwarn!("[DHCP] TIMEOUT: no ACK received");
        return false;
    }

    azos_records::kprintln!("[DHCP] Configuration complete");
    true
}

pub fn dhcp_state() -> DhcpState {
    get_dhcp_state()
}
