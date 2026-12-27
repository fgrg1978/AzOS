# Network

The network stack is the `azos_net` crate (`crates/net/stack`). It is `no_std`,
polling-driven, and sits between the NIC drivers (`azos_drv_net`) and the
socket calls. Ring 3 reaches it through capability-typed socket operations;
the heavier protocols (TLS, QUIC) run in ring 3 on top of those sockets.

Related documents: [security.md](security.md) for the authority model the
socket capabilities belong to, [observability.md](observability.md) for the
decision records and counters the stack produces, [update.md](update.md) for
the OTA listener that uses the stack.

| Layer | Where it lives |
|-------|----------------|
| Ethernet, ARP | `crates/net/stack/src/ethernet.rs`, `crates/net/stack/src/arp.rs` |
| IPv4, ICMP, routing, forwarding | `crates/net/stack/src/ip.rs` |
| Packet filter seam, built-in firewall | `crates/net/stack/src/filter.rs` |
| NAT (NAPT) | `crates/net/stack/src/nat.rs` |
| IPv6, ICMPv6, neighbour discovery | `crates/net/stack/src/ipv6.rs` |
| UDP, TCP | `crates/net/stack/src/udp.rs`, `crates/net/stack/src/tcp.rs` |
| Sockets (kernel side) | `crates/net/stack/src/socket.rs` |
| DHCP, DNS, SNTP, IGMP | `crates/net/stack/src/dhcp.rs`, `dns.rs`, `ntp.rs`, `igmp.rs` |
| Socket syscalls | `crates/core/syscall/src/handlers.rs`, `crates/core/syscall/src/invoke.rs` |
| TLS, QUIC | `userspace/lib/tls`, `userspace/lib/quic` |

## NIC queue pairs

Source: `crates/drivers/api/src/net.rs`, `crates/drivers/net/src/net_queue.rs`.

Every NIC is one queue pair, `NetQueue`: a submission ring the stack posts
frames to and a completion ring it reaps received frames from, with the doorbell
a separate call.

- `post(frame)` publishes a frame on the submission ring and announces nothing;
  a full ring is `QueueFull`.
- `ring()` is the doorbell: it announces everything posted and the receive
  buffers re-posted by the last reap.
- `reap_rx(max, f)` hands up to `max` received frames to `f`, in place in the
  NIC's own buffers (virtio-net, the DesignWare MAC, the Intel NICs) or, where
  they cannot be lent (USB), with one copy per frame.
- `reap_tx()` takes back what the device sent and looks at the ring's budget
  (Kconfig `NET_TX_TIMEOUT_MS`).

When the doorbell rings is decided once, for every NIC, by the table
(`net_queue::submit`, one `TxDoorbell` per NIC): at once for a frame outside a
batch, at the end of a batch or after `NET_TX_BATCH_MAX` frames inside one, and
when the ring is full. The stack brackets a receive pass and a TCP send loop as
a batch; a taken NIC queue brackets a kick, and flushes a frame that asked for a
departure stamp. Ring depths are Kconfig: `NET_VIRTIO_RXQ_SIZE` and
`NET_VIRTIO_TXQ_SIZE`, `E1000E_RX_DESCS`/`E1000E_TX_DESCS`,
`IGC_RX_DESCS`/`IGC_TX_DESCS`, `DWMAC_RX_DESCS`/`DWMAC_TX_DESCS`,
`USB_CDC_BUFS`.

The table holds `NET_MAX_NICS` controllers (Kconfig), several of one driver included; a number, once given, does
not move. A controller past the limit is left unused and the console says so.

To the stack and to a ring-3 program each NIC is one queue pair (`QUEUES_PER_NIC`
is a const, so taking its queue takes the NIC), with one submission ring. Its
received frames may be in several queues: `reap_rx_on(queue, ..)` reaps one of
the `queues()` a driver has, and `join(queue, key)` tells the driver that the
queue has a consumer. Out of scope: multi-queue virtio-net (the MQ feature and its control
queue).

The vsbench network lanes that reach a driver (`nic-egress`, `net-pps-64`,
`net-pps-1500`, `tcp-bulk-tx`, `tcp-bulk-rx`, and through a ring-3 queue `nicq-tx-pps`, `nicq-rx-pps`; `udp-roundtrip` is loopback and never does) have a gate row per
ISA that holds them to a recorded baseline (`tools/bench/net_lane_gate.py`; the
TCP lanes have a wider tolerance, the host peer runs beside the guest). A lane with no recorded
baseline fails. A baseline recorded after a change makes what the change costs
the reference.
riscv64 (`vsbench_compare.sh`) and aarch64 (`vsbench_aarch64.sh`) run the UDP and TCP lanes against Linux; x86_64 has no
network lane yet (its microvm line has no NIC). The gate runs `PTPD.ELF` on an igb's
queue against a grandmaster on the host (`tools/gate/ptp_l2_peer.py`).

## Receive path

Source: `crates/net/stack/src/lib.rs`, `crates/net/stack/src/rx_owner.rs`,
`crates/net/stack/src/wait.rs`.

The stack has no interrupt-driven protocol processing of its own. `net_poll`
runs one receive pass:

1. Every attached interface is drained in turn, each with the full budget
   (Kconfig `NET_RX_DRAIN_PER_POLL`), so a flood on one link cannot starve the
   others.
2. Each frame is first offered to the packet sockets (`socket::packet_rx`),
   then dispatched by EtherType: ARP, IPv4 or IPv6 (IPv6 is handled for the
   primary interface only).
3. The pass is one transmit batch (`net_tx_batch_begin` / `net_tx_batch_end`):
   replies and re-posted receive buffers are announced to the NIC once, at the
   end. Delayed TCP acknowledgements held during the pass are flushed at the
   end of it (Kconfig `TCP_DELACK_PASS_FLUSH`, default on).

`net_poll` returns `true` when the budget ran out, which tells the caller to
run another pass soon.

The `net-poll` task (`kernel/src/tasks/net_poll.rs`) runs the passes and
sleeps until the nearest TCP deadline. A NIC whose receive interrupt reaches
it (virtio-pci, e1000e and igc with MSI, and with Kconfig `NET_RX_IRQ`,
default on, the virtio-mmio line and the VisionFive 2 MAC) and the USB NIC,
whose bus another task reaps, wake it on traffic; with no deadline it then sleeps at most
`NET_IRQ_IDLE_CEILING_MS`. Only while a NIC is present that does neither does
it run every `NET_POLL_PERIOD_US`: it asks at every pass, so a NIC that leaves
takes its period with it. The NIC drivers themselves (virtio-net, e1000e, igc,
the DesignWare MAC, USB CDC-ECM/NCM) and their DMA are described
in [drivers.md](drivers.md).

A NIC that brings no station address (a blank NVM, firmware that leaves none, a
USB chip without an EEPROM) gets a locally administered one from
`azos_crypto::nic_mac`. With Kconfig `NET_MAC_DEVICE` (default on) it is an HMAC
of where the NIC sits (its device-tree node, PCI function or USB chip) under the
board seed's `nic-mac` key: this board's own, and the same at every boot.
Without a seed, or with the option off, it is drawn from the entropy pool at
each boot. With neither a seed nor entropy the NIC is not used. A PCI NIC comes up
before the disk that holds the seed, so one without an address waits with its
engines off until the seed can be read.

Under `IRQ_MODERATION` the virtio NIC's receive interrupts are moderated. One
controller (`azos_irq::moderation`) measures the frame rate over 5 ms windows and
picks how many frames the device collects before it interrupts (1 to 32, armed
through `used_event`): the count that arrives within `IRQ_MODERATION_US`. While it
is above 1 the poller also looks after that time, so no frame waits longer, and a
quiet NIC is back to an interrupt per frame within two windows per step. It needs
`VIRTIO_F_EVENT_IDX`, and never runs in a boot whose signed topology has real-time
rows.

Only one pass of a queue runs at a time (`rx_owner::PassOwner`), so the
segments of a connection are handled in order. A caller that finds a
pass in progress leaves a request and returns; the owner runs one more pass
for it.

Tasks that wait for a network event (a handshake, an ARP reply, a DNS answer,
a send window) register in a `wait::WaitQueue` slot before testing their
condition and block until their deadline. The code that makes the condition
true calls `WaitQueue::notify` after dropping its lock. The crate does not
link the scheduler; it waits on the `azos_sync::wait_seam` the kernel installs,
and `wait::enable` opens it. With the seam off, the caller's own yield function is
the wait.

## Rates, interrupts and frame sizes

What the network path promises under load, and what it does not. Each line
is a property of the code named above, not a target.

- **A receive context a queue.** The receive pass of queue 0 of every NIC is
  one task, `net-poll`, at fair class on one hart. With Kconfig `IGC_RX_QUEUES` above 1 an
  igc or igb controller hashes the addresses and TCP ports of a frame (UDP: the
  addresses) with a secret drawn at boot, keeps each flow in one queue, and
  queue N is drained by its own task on CPU N, side by side with the others. A
  queue gets flows from the moment its task runs. A real-time CPU gets no
  queue. The other NICs have one queue, no flow is steered to the hart that
  reads it, and every NIC sends on one queue. The measured lanes (`nic-egress`,
  `tcp-bulk-tx`, `tcp-bulk-rx`) are the figures of that one context.
- **Bounded passes.** A pass reads at most `NET_RX_DRAIN_PER_POLL` frames from
  each interface and answers `true` when the budget ran out, so a flood on one
  link delays the others by one budget, not by the flood.
- **A full transmit ring is back-pressure.** The send that finds it full is
  refused and wakes `net-poll` once. A NIC that can tell (`NetQueue::tx_room`:
  e1000e, igc, virtio-net) then interrupts on the next descriptor written back, with that
  interrupt masked again as soon as it comes; one that cannot is tried again
  after a millisecond. With a quarter of the ring free the poller wakes the
  tasks waiting to send on a TCP connection. Until then a TCP send answers
  "nothing taken", as with a full window, and keeps its bytes. A datagram send,
  which never waits, answers `Again`: the frame did not leave and may be tried
  again. A NIC that is down is still an error (-1).
- **Interrupts only wake.** A receive interrupt (virtio-pci with MSI, e1000e
  with MSI, the virtio-mmio line and the VisionFive 2 MAC with `NET_RX_IRQ`)
  wakes `net-poll` and does no protocol work. The Intel drivers mask receive
  interrupts from the first one until a pass finds the ring empty, and space
  them by `E1000E_ITR_US` / `IGC_EITR_US`; the other drivers program no
  moderation, so a burst costs a wake-up per interrupt the device raises. The
  vector of an igc receive queue goes to the queue's CPU on riscv64 and x86_64
  and stays there; on aarch64 the boot CPU takes it and wakes the queue's task. A NIC with no interrupt that
  reaches the task is polled every `NET_POLL_PERIOD_US`. There is no busy-poll
  mode.
- **A ring-3 queue owns its rate.** A taken NIC queue (below) moves frames
  between the NIC and two rings with no call per received frame; the kernel
  pays one wake-up per pass and one kick per transmit batch. Mapping a
  queue's interrupt to a ring-3 slot (an interrupt-remapping entry or an
  ITS translation per program) and mediating legacy INTx for a program are
  not provided.
- **Frame sizes.** The stack's MTU is 1,500 bytes (`ip::ETH_MTU`), a frame
  of a driver and one on a ring-3 queue at most 1,518 (`ETH_FRAME_MAX`, `nic_queue::FRAME_MAX`,
  a VLAN tag included) in a 1,544-byte slot. Jumbo frames are not carried
  anywhere: the kernel lays rings out with one slot size, and
  `nic_queue::ring_bytes` sizes a program's regions by it. Each ring header
  records its slot size and the attach reply states the longest frame and the
  slot stride, so a program that reads them needs no change for a larger slot.
- **Measurement.** The lanes above have a baseline and a threshold per ISA
  where the gate has a NIC for the ISA (x86_64 has none yet), and the TCP lanes
  run beside a host peer, so they carry a wider tolerance.

## Interfaces and routes

Source: `crates/net/stack/src/ip.rs` (section "Interfaces and routes"),
`crates/net/stack/src/lib.rs`, `kernel/src/boot/net.rs`.

Every NIC the driver layer reports ready becomes an interface (`Iface`).

- Interfaces are numbered from 1 (`IfIndex`, 0 means none) in the order they
  come up and named `eth0`, `eth1`, and so on (`ip::iface_name`).
- Each carries its own MAC, MTU, IPv4 address, mask, configured gateway and
  IPv6 link-local address.
- Interface 1 is the primary interface (`PRIMARY_IF`). The single-address
  consumers read it through `net_get_ip` and related functions: TCP's source
  address, DHCP, DNS, SNTP, IGMP and the IPv6 stack.
- The registry holds `MAX_IFS` entries (Kconfig `NET_MAX_INTERFACES`). Further
  NICs are left unused and the stack says so on the console.
- A NIC that appears after boot (a USB network function) gets an interface
  through `net_nic_added`; a function plugged in again keeps its interface
  number, and frames sent while it is gone fail.

A destination leaves by the best route, chosen by longest prefix, then lowest
metric, then route kind, then lowest interface number (`ip::route`, returning
an `Egress`). There are three kinds of route, in this order of preference
at equal prefix and metric:

| Kind | Source |
|------|--------|
| Connected | Derived from each configured interface's own address and mask. Never stored, so it cannot go stale when the address changes. |
| Static | `[route.NAME]` rows of the signed topology, installed by `kernel/src/boot/net.rs` through `net_route_add` (`ip::route_add`). Capacity is `MAX_STATIC_ROUTES` (Kconfig `TOPOLOGY_MAX_ROUTES`). |
| Lease | `0.0.0.0/0` through the interface's configured gateway (a DHCP lease or the configuration file), at metric `LEASE_METRIC`. A static default route has metric 0 unless its row says otherwise, so it wins. |

A `[route.NAME]` row has the fields `dest` (a prefix), `via` (gateway, optional),
`dev` (an interface name such as `eth0`) and `metric` (default 0); the parser
is `RouteSpec` in `crates/core/topology/src/types.rs`. `route_add` refuses a
prefix longer than 32 bits, an unknown interface, a duplicate destination and
metric, and a full table (`RouteError`). A row for an interface that does not
exist is refused and reported. IPv6 route rows are counted and not installed:
the IPv6 stack is single-interface.

With no matching route, a send fails; the stack does not ARP an off-link
destination directly when it has no gateway.

`net_set_ip` changes the primary interface's address and mask (it refuses a
mask with a hole in it), updates the address TCP uses for its checksums, and
pre-resolves the gateway with an ARP request so the first binding is a
solicited one. On a machine that is live (see [effects](effects.md)) an interface that has an
address keeps it, with its mask and gateway: a signed stop comes in by it.
`ip::iface_configure` refuses another, or none, and the refusal is a `safety-line` record. The
same setting again is accepted, and so is the first address of an interface that has none.
One rule decides (`Iface::held`), for the table, the DHCP client and the console. The
built-in address (`azos_config::NET_IP_BUILT_IN`, 10.0.2.15) with `dhcp=1` counts as none
(`Iface::assumed`): it stands in until the lease and nobody was told of it, so a machine that moved
before its first DHCP answer still takes that answer.

An address that was given is defended (RFC 5227 sections 2.4 and 2.5). A host that asks whether it is free,
an ARP request with sender 0.0.0.0, gets a reply. When another host claims it, the
stack broadcasts one ARP announcement for each 10 s of claims and warns. Neither is learned. A NIC attached
while the system runs is announced too, since a USB adapter may come back with another MAC.

## IPv4

Source: `crates/net/stack/src/ip.rs`, `crates/net/stack/src/arp.rs`,
`crates/net/stack/src/igmp.rs`.

On receive, `ip::handle` checks length, version, header checksum and rejects
fragments. **The stack performs no reassembly and no fragmentation**: a
fragment is dropped, and a forwarded packet longer than the egress MTU draws
ICMP "fragmentation needed" whether or not DF is set. TCP segments leave with
Don't Fragment set.

This departs from RFC 1122 section 3.3.2, which asks a host to reassemble, on
purpose: a reassembly buffer is memory an off-path sender can fill and a
cache a forged fragment can poison, and a fragment parsed without its
siblings would be read as a fresh transport header. The consequences are the
contract. A UDP datagram that does not fit the link MTU after the IP and UDP
headers (1,472 bytes at an MTU of 1,500) is refused at the send
(`MessageTooLong`), never fragmented. A peer's datagram that arrives in fragments
is dropped whole, first fragment included, and is not
counted apart from other dropped packets. A
service that needs messages larger than the path allows runs over TCP.

A packet is accepted for local delivery when its destination is the
interface's unicast address, the limited broadcast, the subnet's directed
broadcast, a multicast group the host has joined (checked at the IP level,
not left to the NIC), or any address while the host is unconfigured (so a
DHCP client can hear its server). TCP is unicast only: a segment to a
broadcast or multicast destination is dropped (RFC 1122 section 4.2.3.10).

A port bound to a loopback address (`127.x.y.z` or `::1`) is closed to the
wire: a SYN is answered with a reset and a datagram is dropped. A TCP connection
or a datagram to `127.0.0.0/8` is delivered inside the node, whether or not it has
an address, and carries the address that was dialled as its source. An IPv6 port
bound to `::1` is reached by nobody: a dial to `::1`, or to an IPv4 address in its
IPv6 form (`::ffff:0:0/96`), is refused with `Unsupported` and nothing is sent. A bind to one of the node's addresses does
not narrow a port, and one to another host's address is refused.

A frame reaches ARP, IP and IPv6 only when its destination is the interface's
own address, broadcast or a group address: what a NIC lets through is not the
check. Packet sockets see every frame.

Each NIC is asked for the groups the host belongs to (`rx_filter.rs`): the IPv4
groups joined, all-hosts, which every host belongs to and the join table does
not list, and on the primary interface the IPv6 all-nodes group and the
solicited-node group of its addresses. The set is written again at each first
join and last leave. A NIC receives every group while a ring-3 program holds its
queue, while a packet socket is open, or with `ESTOP_INGRESS_ETH`, because nobody
says which groups those need. The e1000e and igc drivers filter by a 4096-bit
hash table, which groups can share, and write it again after a reset. The
virtio, DesignWare and USB NICs do not filter: every group comes up.

A frame from the wire is dropped when its source address cannot be a peer
(RFC 1122 section 3.2.1.3): loopback, multicast, class E, the limited or the
subnet broadcast, an address of one of our interfaces, or `0.0.0.0` (except UDP
to port 67, the DHCP server's, and IGMP, whose proxy queries a snooping switch
sends from `0.0.0.0`, RFC 4541 section 2.1.1). An IPv6 source of `::1`, or one of ours, is dropped too, and so is a packet to `127.0.0.0/8`.
`ip::handle_wire` makes the check, not `ip::handle`, because loopback delivery
re-enters `ip::handle` with our own address as source. `ip::martian_drops`
counts the drops.

ARP keeps one cache per interface, so an answer on one link says nothing
about another and a flood on one cannot evict another link's gateway. When a
cache is full, a trusted insert evicts the oldest unsolicited entry first,
then the oldest entry. A packet waiting for ARP resolution is held
in a small bounded queue (`ip::ARP_TXQ_SIZE`) until the answer arrives or the
entry expires.

Each entry is marked solicited (the answer to a question the stack asked, or
written by the kernel through `arp::insert`) or unsolicited (picked up from
someone else's request). An unsolicited binding (`ArpCache::learn_unsolicited`)
only fills a free slot and never displaces an entry; a different MAC for an
address already cached is refused as a conflict and the stack asks the
question itself, so a forger has to win a race against the genuine answer.
Callers that need a trustworthy binding use the solicited lookup
(`ArpCache::get_solicited`), and a solicited entry older than the reachable
time is re-verified in the background while still being used.

IGMP (`igmp.rs`) implements group membership for UDP sockets and reports
immediately rather than after a random delay. Joining and leaving are the
socket operations `NODE_MCAST_JOIN` and `NODE_MCAST_LEAVE`. A join sends a
report to the group, so it is held to the egress envelopes of the socket's owner
and of its caller, as a datagram to the group is, and a refusal answers
`Denied`. A leave always gives the membership back; the Leave message goes out
only if those envelopes reach the group, and otherwise the router lets the
membership lapse.

### Forwarding

When Kconfig `NET_IP_FORWARD` is on, a unicast packet addressed to an address
no interface holds is routed instead of dropped, provided the frame was
addressed to the receiving interface's MAC (a broadcast, multicast or flooded
foreign frame is dropped and counted by `ip::foreign_l2_drops`). Forwarded packets skip the
ingress and egress filter hooks and meet the forward hook, in this order:

1. Checks: multicast is dropped silently; with the masquerade on, a packet
   arriving on the uplink that answers no mapping is refused; a source or
   destination that is not a unicast address, a directed broadcast of an
   interface, and a packet for one of this host's own addresses are refused;
   TTL must be above 1 (else ICMP "time exceeded").
2. An answer to a masqueraded flow is translated back.
3. The route lookup (else ICMP "network unreachable"). A packet that would
   leave by the interface it arrived on is refused: no hairpin, no redirect.
4. TTL is decremented and the header checksum rewritten.
5. The filter's forward hook, with the NAT's view of the flow.
6. A packet leaving by the uplink is masqueraded.
7. The packet is put on the link, queued for ARP if needed.

ICMP errors a router sends are rate-limited. Refusals made by the stack itself
go through `filter::refuse`, so they are counted and recorded like a filter's.

## IPv6

Source: `crates/net/stack/src/ipv6.rs`, `crates/net/stack/src/socket.rs`.

| Feature | State in the tree |
|---------|-------------------|
| Link-local address | Yes; RFC 7217 stable opaque interface identifier (RFC 8064 §3), never the MAC |
| Neighbour solicitation and advertisement | Yes |
| Router solicitation (sent once at init) and router advertisement (SLAAC prefix, default router) | Yes; one global `/64` address, RFC 7217 opaque interface identifier, a different one for each prefix |
| ICMPv6 echo | Yes |
| UDP over IPv6 | `ipv6::udpv6_send` and the kernel's own ICMPv6; no UDP socket type over IPv6 |
| TCP over IPv6 | Yes: `AF_INET6` stream sockets listen, accept and connect over IPv6 only. From ring 3 such a socket can be bound (port only), listen and accept; the connect op reads a 16-byte IPv4 address and refuses it |
| Duplicate address detection | The global address: one probe (RFC 4862 §5.4); a duplicate moves to the next RFC 7217 `DAD_Counter`, up to `IDGEN_RETRIES` (3) more identifiers. Not the link-local |
| Neighbour cache, DHCPv6 | No |

The RFC 7217 identifier is the first 64 bits of HMAC-SHA256 over the prefix,
the interface's MAC, an empty Network_ID and the `DAD_Counter`, keyed by a
secret drawn once from the seeded entropy pool and held in RAM. Reserved
identifiers (RFC 5453) are skipped like a duplicate. The stack has no
persistent store, so the identifiers are stable while the system runs, across
a restart of the stack, and change at each boot. Until the pool is seeded no
IPv6 address is formed and no Router Solicitation is sent; the stack tries
again each second.

A live machine keeps its global address past the valid lifetime, a minute at a time and each
recorded; once it stops the address goes and a Router Solicitation asks for the next.

The IPv6 stack is one global address on the primary interface. A frame
arriving on another interface is not handed to it. With no neighbour cache, a
unicast datagram to an on-link host leaves as an Ethernet broadcast; one for
an off-link host goes to the router the last advertisement named. Neighbour
discovery messages (ICMPv6 133 to 137) are accepted only with hop limit 255.

The packet filter's ingress and egress hooks and the built-in firewall cover
IPv6 as they cover IPv4 (see below); the NAT and the forward hook are IPv4
only, as the stack does not route IPv6.

The socket ops read a 16-byte IPv4 socket address, so the ring-3
standard-library port's `std::net` is IPv4 only
(`sdk/std/sys/net/connection/azos.rs` documents what it serves and what
answers `Unsupported`).

## TCP and UDP

Source: `crates/net/stack/src/tcp.rs`, `crates/net/stack/src/udp.rs`.

The TCP implementation provisions a contiguous, zeroed connection table at
boot, charged to the kernel heap. With `TCP_SIZING` enabled, its capacity `n`
is computed from detected RAM using `TCP_SIZING_PER_ISQRT` times the integer
square root of RAM in MiB, capped by `TCP_SIZING_RAM_SHARE`, with a floor of
four (or the configured ceiling if smaller). Otherwise `n = TCP_MAX_CONNS`.
The capacity is fixed before the first TCP lock. Provisioning failure halts
boot. Every scan is bounded by `n <= TCP_MAX_CONNS`; WCET analysis uses
`TCP_MAX_CONNS`. The stack provides:

- initial sequence numbers (RFC 6528): HMAC-SHA256 of the 4-tuple under a
  256-bit kernel generator draw, plus the clock. A weak boot key is replaced
  on the first handshake after seeding. SYN cookies require a seeded key;
- a send queue that holds every unacknowledged byte once, several segments in
  flight, retransmission with RFC 6298 timers;
- congestion control (RFC 5681) with NewReno recovery (RFC 6582), or
  SACK-based loss recovery (RFC 6675) when the peer negotiated SACK, from an
  initial window of ten segments (RFC 6928; one after a lost SYN or SYN-ACK);
- MSS negotiation, window scaling (RFC 7323) when both SYNs carry the option,
  SACK (RFC 2018) with a scoreboard so retransmissions skip held blocks;
- Timestamps (RFC 7323, Kconfig `TCP_TIMESTAMPS`): every ACK of new data is an
  RTT sample and PAWS refuses old duplicates; the option's 12 octets come out
  of each segment's payload;
- ECN (RFC 3168, Kconfig `TCP_ECN`): asked for on our SYNs and agreed to on
  the peer's; new data leaves ECT(0), a CE mark is echoed until CWR, and an
  echo halves the window once per window of data;
- path MTU discovery from ICMP "fragmentation needed" (RFC 1191, validated per
  RFC 5927, reports below 576 ignored) and a black-hole fallback that halves
  the MSS after three timeouts of a full segment;
- delayed acknowledgements (`TCP_DELACK_MS`, `TCP_DELACK_SEGS`);
- sequence-number validation, a reset accepted only at exactly `RCV.NXT`
  (RFC 5961 section 3.2; no challenge ACK), keep-alive probes, simultaneous
  open;
- a backlog per listener: established connections nobody has accepted are held
  to the backlog the application named at `NODE_LISTEN` (0 is Kconfig
  `TCP_ACCEPT_BACKLOG`), lowered to Kconfig `TCP_LISTEN_BACKLOG_MAX` and to the
  table less `TCP_OUTBOUND_RESERVE`; a SYN past it is dropped and counted, and
  the peer retries. A listener is a connection slot, and the receive and send
  buffers of that slot are not used by it: a listening port costs the memory of
  one connection, not of a smaller object;
- a cap of `n / 2` half-open connections per listener; beyond it,
  or with the table full, a SYN is answered with a cookie (RFC 4987, Kconfig
  `TCP_SYNCOOKIES`), and without cookies it takes the slot of the oldest
  half-open one;
- a connection address that is IPv4 or IPv6 (`tcp::IpAddr`); the state machine
  does not look at the family.

A segment finds its connection, and a SYN its listener, through an index made
with the table (`tcp/index.rs`): at least twice `TCP_MAX_CONNS` entries in
buckets of 16, two buckets per key, so a lookup reads at most 32 entries
whatever the table size, and an open whose two buckets are full is refused.
The buckets come from SipHash-2-4 of the 4-tuple (or of the listening port and
family) under a 128-bit key drawn once from the kernel generator before the
first entry, so a peer cannot aim its tuples at one bucket. The key waits for a
seeded entropy pool: until then every listen and connect is refused.

Sequence arithmetic is in `crates/net/stack/src/seq.rs` so a host test suite can
reach it.

UDP has a fixed table of `UDP_MAX_SOCKETS` bound ports (Kconfig: 8 on a
board, 16 on a desktop, 32 on a server), each with a receive ring of
`UDP_RX_SLOTS` datagrams, each slot sized for a full-MTU datagram. The
kernel's own clients (DHCP, DNS, NTP, TFTP, PTP) bind from it too. This table
is separate from the socket table (`MAX_SOCKETS`).

A receive answers one of: the bytes copied (0 for an empty datagram), `Again`
when nothing is queued, or `MessageTooLong` when the next datagram is longer
than the caller's buffer. In that last case the datagram is consumed, nothing
of it is copied, and `rx_drop_stats` counts it: a cut-short copy is never
handed over as if it were whole, and the socket is not left blocked behind a
datagram the caller can never read. A buffer of the datagram's size always
fits it, and the stack never queues one longer than a full-MTU datagram
(longer ones are counted as oversize and dropped). The ring drops its oldest
datagram when full and counts that too.

The UDP checksum is mandatory over IPv6 (RFC 8200 section 8.1): a zero field
is dropped, and so is a datagram that does not sum, whatever the build. Over
IPv4 a zero field means the sender computed none (RFC 768), and RFC 1122
section 4.1.3.4 lets a receiver discard such datagrams, so Kconfig
`NET_UDP_ZERO_CSUM_V4` decides: on by default, so a DHCP or TFTP server that
leaves the sum to hardware is heard, and off by default on a gateway, which
takes traffic from segments it does not control. A nonzero IPv4 checksum that
does not sum is always dropped. The stack's own IPv4 datagrams carry their
checksum (RFC 1122 section 4.1.3.4), so a peer on the strict posture takes them.

DHCP (`dhcp.rs`) is a client with a bounded wait per phase and a bounded option
walk. On a lease it sets the interface address, the DNS server (option 6) and
the NTP server (option 42); the request carries a parameter request list for
those options and the mask and router, since a server sends option 42 only when
asked. The `net-clients` task is the only one that asks, whichever NIC the machine has: at the boot,
and when a USB adapter comes (`dhcp::ask`), until a server answers. It keeps the lease (RFC 2131 §4.4.5,
`dhcp::dhcp_maintain`): at T1 (option 58, or half the lease) a REQUEST is
unicast to the lease's server, at T2 (option 59, or 7/8) broadcast to any, and
at the lease's end, or on a NAK, the address is dropped and the client starts
over with a DISCOVER, again after 4 s, doubling to 60 s, while no server answers. A live machine keeps
its address past the end of the lease or a NAK. Each minute it asks any server to lease the same address again, so
a server that was away for a while does not give it to another host, and
the first look after the machine stops drops an address still without a lease and asks for another. An image
that takes the signed stop by UDP (Kconfig `ESTOP_INGRESS_UDP`) never drops an address because no server
answers, live or not: each minute it asks for the same one and then sends a DISCOVER with it in place, and
only another lease or a NAK takes it away. Whatever lease a server grants, the next REQUEST waits at least 10 s
(`ASK_GAP_S`). A
setting changed at run time does not write the configured address over a lease. A lease with
another setting is refused in the same way and asked for again after the stop; the lease in
hand runs on. SNTP (`ntp.rs`) sends a unicast request and hands the four timestamps of
each exchange to the clock discipline through `ntp::set_exchange_sink`; the
`net-clients` task starts the exchanges (see [SNTP](time.md#sntp)).

## Sockets as capabilities

Source: `crates/core/abi/src/invoke.rs`, `crates/core/abi/src/cap.rs`,
`crates/core/syscall/src/handlers.rs`, `crates/core/syscall/src/invoke.rs`,
`crates/core/syscall/src/ioring_ops.rs`, `crates/net/stack/src/socket.rs`.

A ring-3 socket is a capability. `DOMAIN_SOCKET` (domain, type, protocol),
invoked on the caller's own domain handle, creates a socket and returns a
`ty::SOCKET` handle (kind `Node`, class 2) with `READ | WRITE | DUP | TRANSFER`
(`CapPerms::RW_DELEGATE`). If the capability table is full, the socket is
closed again so no slot leaks.

With `NET_CAP_REQUIRED` disabled, the caller's own Domain handle and the
profile's `CLASS_NET` admit this provisional operation. With it enabled,
`DOMAIN_SOCKET` is refused and the topology grants kind 11, `Net`, with rights
for each role (connect, listen, datagram, raw). Its role-specific objects serve
the network ([abi.md](abi.md#allocation-table)).

Operations on the handle (`SYS_INVOKE` with the handle and an op from
`azos_abi::invoke`):

| Op | Needs | Effect |
|----|-------|--------|
| `NODE_BIND` | `WRITE` | Bind to the local `sockaddr` |
| `NODE_CONNECT` | `WRITE` | Connect; for TCP waits for the handshake, sleeping between polls |
| `NODE_SEND` | `WRITE` | Send on a connected socket; on a stream the stack cut, `PeerReset` after a reset it took and `PeerLost` once its retransmissions, keep-alive or window probes went unanswered |
| `NODE_SENDTO` | `WRITE` | Send to an explicit address (unconnected UDP); address 0 means the connected peer |
| `NODE_RECV` | `READ` | Receive without blocking: a stream answers 0 when nothing is queued and `Eof` once it ended; a datagram socket answers `Again` when nothing is queued, 0 for an empty datagram and `MessageTooLong` for one longer than the buffer (consumed, not copied) |
| `NODE_RECVFROM` | `READ` | Receive and report the sender's address |
| `NODE_MCAST_JOIN` | `WRITE` | Join an IPv4 group on a UDP socket |
| `NODE_MCAST_LEAVE` | a live handle | Leave a group; containment does not keep a group joined |
| `NODE_LISTEN` | `WRITE` | Listen on the TCP port `NODE_BIND` gave the socket, holding the backlog in `w0` (0: `TCP_ACCEPT_BACKLOG`; more than `TCP_LISTEN_BACKLOG_MAX` is lowered to it); -1 for no port, a port taken or no connection slot |
| `NODE_ACCEPT` | `READ` | Take one established connection without blocking (`Again`: none waiting) as a new `ty::SOCKET` handle with `READ \| WRITE \| DUP \| TRANSFER`, owned by the caller; `TableFull` when the capability table is full (connection closed) or the caller holds its share of sockets (connection still waiting) |

Choosing where a socket talks to counts as a write. While degraded-mode
containment is armed, the operations that need `WRITE`, and `NODE_ACCEPT`,
answer `Again`.

A capability refusal of a typed call (anything but containment) is recorded
as a capability denial (`Rule::CapDenial`), and the status distinguishes a
stale handle (`CapStale`), a handle of the wrong kind (`CapKind`) and missing
rights (`CapPerms`). An owner-stamp refusal (below) answers a bare -1 and is
not recorded on the typed call path; the io_ring path records it.

A `connect`, and an unconnected `sendto` each time its destination changes,
asks the effect gate (`KIND_NET_EGRESS`, the Domain's `egress` envelope row;
see [effects.md](effects.md#storage-and-network-envelopes)) before a socket
talks to a destination off the node; a refusal answers `Denied`. Loopback,
the node's own addresses and kernel-owned sockets are not asked about, and
with no gate installed every destination is admitted, and the first one of each
socket leaves a record that says so (`envelope-egress`, verdict `Admit`).

IPv4 delivers local packets inside the send call. Replies generated during
delivery enter a bounded queue, each tagged with the CPU whose delivery made
it. The stack drains that CPU's replies after the handler returns, and never
another CPU's. The CPUs share the queue capacity, so one CPU can fill it
and cause another CPU's reply to be dropped. Exhausting the drain budget
drops only the remaining replies from the draining CPU. TCP replies from
the local destination address, using the primary address for broadcasts.
When the handshake with a local listener finishes in the call, `OP_NET_CONNECT` completes in the
same ring pass. A local TCP reset can also complete the request in that pass.

A connection belongs to the listener that received it. `NODE_ACCEPT` hands out
only those: not a connection some program dialled from the same port, not
another listener's, and nothing on a socket that is bound but does not listen.
A listener may share its port number with a dialled connection; the 4-tuple
keeps their segments apart. When a listener closes or its Domain ends, the
connections it received and nobody accepted are reset, so the next listener on
the port starts empty. An accepted connection outlives its listener, and counts
against `MAX_SOCKETS_PER_TASK` as a socket the program made.

A socket holds one port from its bind to its close: a second bind of a
datagram socket, and a second listen of a listening one, answer -1. Each bind
of a UDP table entry has its own generation, so an operation that was running
when its socket closed cannot send from, read from or release the port bound
there next.

A connect claims its socket before the SYN leaves, and the connection is
handed to the socket only while that claim still holds it: a close, or a new
socket on the same index, in the meantime gives the connection up. A parked
`OP_NET_CONNECT` carries the attempt its start answered; its looks and its
deadline act on that attempt only, never on a later connect of the same
socket. TCP timer retries (SYN, FIN, window and keep-alive probes,
retransmissions) are recorded under the connection-table lock before the
segment leaves, and only while the slot still holds the same connection in
the same state.

A datagram `connect` claims its socket the same way before it draws an
ephemeral port: if the socket is closed or made again while the port is being
bound, the port is released and the new socket gets neither it nor the peer.
A second `connect` on a socket whose connect is running fails.

The capability is the whole authority. It is resolved in the caller's own
capability table with the needed right, and whoever holds it may use the
socket, also when another task made it. A handle whose socket closed, before
the call or while it runs, answers `CapStale`, from a ring entry too.

Each socket also has an **owner**: the process that created or accepted it, or
the one a move gave it to. The owner's exit closes the socket, its quota counts
it, and only its close ends it: any other holder's close gives up the handle and
leaves the socket open. A move of the capability makes its receiver the owner
in the same step. A process that has begun to exit gets no socket, and nothing
new is admitted by its envelope, also when the kernel still runs an entry of its
ring: its number can be given to another process later, and no socket carries it
then. A socket whose move is undone after its sender ended is nobody's, and is
closed.

Both egress envelopes hold: a connect or a send leaves only if the envelope of
the Domain that calls and the envelope of the socket's owner both admit the
destination. A connection taken from another Domain's listener is shown to both
as well. The thread that makes the call is asked too, besides its process: a
thread carries the scope of the request it took, which its leader does not. A
name query asks the process and the thread in the same way.

What a task reads from a socket adds to its scope, and stays there until the
task ends: no later read, IPC accept or IPC reply takes it out. The other threads
of its program hold it too, since they share the memory it was read into; a
server that gives each connection a thread of its own says
`threads_apart = true` in its row and keeps it on that thread. A service that
keeps its requests apart, so that nothing of one reaches the next, says
`requests_apart = true` in its row. For its threads a datagram read from a
socket with no peer, or a connection accepted by a call, starts the scope again
from that request's label. Bytes of a stream and datagrams of a connected socket
still add. While the thread serves an IPC request the scope only grows, and the
reply empties it. An io_ring entry never starts a request: one pass may take
several before the owner looks at the first. What it receives stays in the
owner's scope through the requests that follow until the owner has read its
completion ([effects.md](effects.md#provenance-labels-and-the-envelope-meet)). Between two sockets of this node
over IPv4 the reader gets the `remote` and `agent` labels of the thread that
sent.

A socket keeps the last admitted destination of its owner and of the two other
Domains that used it last, so users in turns are not asked, or recorded, again.
With three or more such Domains in turns, each send is asked and recorded.

A `Cap<Socket>` stores a socket number: the table index and the generation of
the socket made there. The table is unlocked between the resolution and the
operation, so the operation compares the generation again in each lock hold
in which it reads or changes the entry. A socket closed in between is refused,
and the one that took its index since is not reached: a port taken for a
listener is given back if its socket closed meanwhile. An operation that is
running when its caller moves the capability away may finish on the socket it
gave away. Indexes are used in turn, and a generation is handed out once per
index; before an index starts its generations again, every socket capability at
it is revoked in every table, and with no sweep installed the index is retired.

Sockets created from kernel context carry `SOCK_OWNER_KERNEL`, which no task
id equals, so ring 3 cannot reach them. A task may hold at most
`MAX_SOCKETS_PER_TASK` sockets (half of `MAX_SOCKETS`); the quota is counted
under the same lock that allocates the slot.

The ring-3 operation set covers TCP (connect, and listen and accept, which
`SSHD.ELF` uses) and UDP (bound, connected or unconnected, with multicast).
Kernel tasks (for example the OTA listener) use `socket_listen` and
`socket_accept` in `azos_net` directly. The std port does not use the listen
and accept ops: `std::net::TcpListener` answers `Unsupported`.
An io_ring submission can also send or receive on a socket capability: the
capability is resolved in the ring owner's table with `WRITE` (send) or `READ`
(receive), as the typed call does it, and the bytes are queued or taken
without waiting.

The raw descriptor-style functions (`sys_socket`, `sys_bind`, ...) in
`handlers.rs` check no authority: only the typed ones, which resolve the
capability first, call them.

## Native network objects: one object per role

This section is the contract of the native network surface that replaces the
`ty::SOCKET` handle above. `ty::SOCKET` and the `NODE_*` socket ops keep working
where Kconfig `NET_CAP_REQUIRED` is off. The parts not served say so. Nothing in it is shaped like BSD sockets; the Linux shape lives only
in the Linux personality (see [linux.md](linux.md)).

**Rule.** An object has one role from the call that makes it to its close. No
op changes the role, the address family or the transport of an object that
exists: there is no `socket()` that is later told to listen or connect, no
`listen` on a connected object, no family switch. A role is made by a
constructor and a different role is a different object.

### Kind and classes

One kind, `Net`, with four classes (the class field of a handle's type is two
bits, so the four are all it holds):

| Class | Object | Made by | Holds |
|-------|--------|---------|-------|
| 0 `Net` | the network capability of the Domain | the signed topology | the right to make the other three, within its caveats |
| 1 `Listener` | a bound TCP port accepting connections | `NET_LISTEN` on a `Net` | the bound local address |
| 2 `Stream` | one TCP connection | `NET_CONNECT` on a `Net`, `NET_ACCEPT` on a `Listener` | both endpoints |
| 3 `Datagram` | a UDP port | `NET_DGRAM` on a `Net` | the bound local address |

A Domain reaches the network only through the `Net` capability its topology
row grants (`{ kind = "net", target = "connect+dgram", perm = "rw" }`: the
constructors it opens); with none, none of the constructors exist for it. The
grant stays in its row: it is minted without `DUP` and `TRANSFER`, and the
admission rule `net-grant-stays` refuses a topology that asks for them. The
program finds it with `CAP_INFO_LOOKUP` (`ty::NET`, resource 0). The node's own
address is `NET_GETIP` on it: an address identifies the node.

The rows of the built-in topology that have a network, and for what. Every other
row has none:

| Row | `target` | Why |
|-----|----------|-----|
| `PKGD.ELF` | `connect` | a fetch dials its HTTPS source (a development build with `PKG_FETCH_TFTP` adds `dgram`) |
| `RPCSRV.ELF` | `dgram:` and `RPC_UDP_PORT` | the link to the peer node |
| `RPCQUIC.ELF` | `dgram` | the relay of that link |
| `ZENOHD.ELF` | `connect` | the router |
| `MCPD.ELF` | `connect` | the client over the link |
| `SSHD.ELF` | `listen:` and `SSHD_PORT` | the login port; it dials nobody |
| `PTPD.ELF` | `dgram:319-320>224.0.1.129:319-320` | the event and general ports, sending to the PTP group; none with a NIC queue |
| `NTPD.ELF` | `dgram` | the UDP port its requests leave from |
| `autorun` | `connect` | the companion's client, on a build that carries it |

### Rights

Rights of the constructors are per-kind op classes 10 to 13 of kind `Net`. A
capability reaches them only through an `OP_MASK` caveat that names the class
(`INVOKE_OP_MASK`, `CLASS_PER_KIND`), so a `Net` capability with no mask cannot
make anything. No bit of `CapPerms` is added.

| Class | Right | Constructors it opens |
|-------|-------|-----------------------|
| 10 | `CONNECT` | `NET_CONNECT` |
| 11 | `LISTEN` | `NET_LISTEN` |
| 12 | `DGRAM` | `NET_DGRAM` |
| 13 | `RAW` | none: the class is reserved, no op of it is served and no word of a row's grant opens it |

A raw endpoint (whole IP packets of one IP protocol) is not served to ring 3;
layer 2 is not reachable from a `Net` capability (a whole NIC queue is a
`NicQueue`, above).

A capability derived from a `Net` capability narrows it: the `OP_MASK` can only
lose classes, and the network caveat (ports to bind, destination prefixes and
ports to reach) can only shrink. The caveat kind `NET` has its number reserved
in the shared caveat-kind table; its argument is the number of a scope the
row's `target` declares:

| `target` | Reach |
|----------|-------|
| `connect` | any peer |
| `connect>10.0.0.0/8:443` | port 443 of that network |
| `connect>*:53` | port 53 of any peer |
| `connect>[fd00::]/8` | an IPv6 network, in brackets |
| `listen:22` | that local port |
| `listen:22>10.0.0.0/8` | that port, and connections from that network alone |
| `dgram:319-320>224.0.1.129:319-320` | those local ports, and datagrams to those ports of that address alone |

Ports are a number or a range, a prefix has no bit past its length, and a dial
has no local port to name. The constructor checks what it is asked for. A
`Datagram` and a `Listener` carry the scope of the grant that made them, also
after they are handed on: each `NET_SENDTO` and `NET_MCAST_JOIN` is held to it,
and `NET_ACCEPT` closes a connection from outside it. The objects fall with the capability they were made
through, a `Stream` that was accepted with its `Listener`, when that is revoked,
not when it is closed ([capabilities.md](capabilities.md)). A `Stream` has one peer,
judged when it was made, and carries none. What is out of scope answers
`CapPerms` and is recorded as a denial of kind `Net`. Received datagrams are not
filtered by the scope: the receive names the sender. A grant without a limit has
no scope and its ops stay off the table's lock. Rows with the same limit share
one of the `NET_SCOPES_MAX` entries; a grant that finds none free is refused.

### Constructors and ops

The constructors take a `SockAddr` (`azos_abi::net`: family, port, 16 address
bytes, a scope index for link-local), read once, and return a new capability. One
that fails leaves no socket behind.

| Op | On | Class of the op | Right | Effect |
|----|----|-----------------|-------|--------|
| `NET_CONNECT(addr, deadline)` | `Net` | 10 | `CONNECT` | Handshake to `addr`; returns a `Stream` |
| `NET_LISTEN(addr, backlog)` | `Net` | 11 | `LISTEN` | Bind and listen; returns a `Listener` |
| `NET_DGRAM(bind)` | `Net` | 12 | `DGRAM` | Bind; returns a `Datagram` |
| `NET_GETIP` | `Net` | `CLASS_READ` | the grant | The node's IPv4 address |
| `NET_ACCEPT` | `Listener` | `CLASS_NET` | the `Listener` capability | Takes one connection the listener received as a `Stream`, and replies a tag of the network its peer is in (the IPv4 address, or the first 64 bits of the IPv6 one), equal for one network, for one program, until the next boot: a server can tell two networks apart, learns no address, and cannot compare its clients with another program's; 0 when the peer is gone or the pool has no seed; what nobody accepted is reset when it closes |
| `NET_SEND(buf)` | `Stream` | `CLASS_NET` | the `Stream` capability | What the window takes, and the count; `PeerReset` or `PeerLost` once the stack cut the connection, as `NODE_SEND` |
| `NET_RECV(buf)` | `Stream` | `CLASS_NET` | the `Stream` capability | Up to `buf` bytes; `Eof` at the peer's end |
| `NET_SENDTO(addr, buf)` | `Datagram` | `CLASS_NET` | the `Datagram` capability | One datagram to `addr` |
| `NET_RECVFROM(buf)` | `Datagram` | `CLASS_NET` | the `Datagram` capability | One datagram and its sender |
| `NET_MCAST_JOIN(group)`, `NET_MCAST_LEAVE(group)` | `Datagram` | `CLASS_NET` | the `Datagram` capability | Group membership, ended with the object |

Every op is named by its kind, class and index in the op number, and the call
refuses a handle whose kind or class does not match, so a `Listener` handle can
never be sent `NET_SEND`. The object's capability, not a flag word, is the
right to use it: an object made with `CONNECT` stays usable after the
constructor's right is gone. `CapPerms::TRANSFER` moves an object to another
Domain, which then holds the same authority and no more.

The numbers are in [abi.md](abi.md). Containment refuses every constructor and
`NET_ACCEPT` with `Contained`; the holder of the companion-link grant may still
dial the companion's address.

### Whole messages

- A datagram is sent whole or not at all. One longer than the route's MTU less
  the headers (the stack does not fragment) is refused with `MessageTooLong`;
  it is never cut.
- A datagram is received whole or not at all. One longer than the buffer is
  consumed and answered `MessageTooLong`; nothing of it is copied, and it is
  counted. A buffer of one full-MTU datagram always suffices.
- `NET_SEND` on a `Stream` goes in steps inside the op, preemptible between
  them, and asks the capability again before each; it answers the bytes the
  window took.
- `NET_RECV` on a `Stream` is a byte stream: it answers with what is there, 0
  for nothing yet, or `Eof`.

### Asynchronous form

On an `io_ring`, the send of a ring entry acts on a `Stream` as `NET_SEND`, the
receive on a `Stream` or a `Datagram` as `NET_RECV` or `NET_RECVFROM` (whose
sender it does not tell), and the accept on a `Listener` as `NET_ACCEPT`; the completion of an accept carries the new `Stream`. The owner's
profile must list the class of the op on `Net`. A dial has no entry: only the authority makes a stream, with
`NET_CONNECT`, which waits up to its deadline. No other direct form sleeps.

### Authority and the object's life

The socket table entry has its own generation, checked on every op, so a
capability to a closed object never reaches a new object in the same slot.
Authority is the capability held in the caller's own table; there is no owner
stamp to compare. The per-Domain count of live objects is a topology quota.

### What the Linux personality does

`socket()` allocates a descriptor with a pending record (family, type,
protocol, options, a bound address). `bind` fills the record. `listen` makes
`NET_LISTEN`, `connect` makes `NET_CONNECT` (or, for a datagram, records the
peer), the first datagram call makes `NET_DGRAM`. Options that the native
objects do not have (`IPV6_ADDRFORM`, switching family or protocol on a made
socket, `listen` on a connected socket) answer the Linux error in the
personality; the kernel never sees them. The pending record never reaches the
native ABI.

## Packet filter hooks

Source: `crates/net/stack/src/filter.rs`.

The IPv4 path asks one installed object, a `PacketFilter`, at three hooks; the
IPv6 path asks the same object at the first two (`ipv6_rx` and the one send
funnel of `ipv6.rs`, the Neighbour Discovery messages it sends included):

| Hook | Asked when |
|------|-----------|
| `Hook::Ingress` | A datagram for this host, after the header checks and destination filter, before any transport sees it |
| `Hook::Egress` | A datagram this host built, before it is looped back, queued for ARP or put on the wire |
| `Hook::Forward` | A datagram this host routes for someone else (`NET_IP_FORWARD`); the NAT is its connection tracker |

The egress hook sees what leaves through `ip::send`. Frames the stack builds
whole and hands to the NIC directly do not pass it: the DHCP client's
DISCOVER and REQUEST, ARP, packet-socket frames and every IPv6 datagram.

```text
pub trait PacketFilter: Sync {
    fn check(&self, hook: Hook, pkt: &PacketView, conn: Option<&ConnState>) -> Verdict;
}
```

`check` runs on any hart, possibly concurrently; it must be quick, must not
block and must not call back into the stack's send path. A `PacketView` is a
read-only view of an IPv4 or IPv6 packet already validated by the stack: the
family (`v6`), addresses (16 bytes; an IPv4 address in the first four),
protocol or next header, header length and, for TCP and UDP, ports and the TCP
flag byte.
`ConnState` (phase `New`, `Established` or `Related`, and a reply flag) is what
a tracker knows of the flow; the stack passes `None` at ingress and egress and
the NAT's view at forward.

`set_filter` installs a filter and `clear_filter` removes it. **With no filter
installed the hooks cost one relaxed load of a flag** (`filter::active`) and
the stack behaves as if the module did not exist.

Verdicts:

| Verdict | Ingress and forward | Egress |
|---------|--------------------|--------|
| `Accept` | The packet goes on | The packet goes on |
| `Drop` | Discarded silently | Discarded; `send` reports 0 |
| `Reject` | Discarded; ICMP "administratively prohibited" (type 3, code 13) to the sender, for IPv6 ICMPv6 Destination Unreachable code 1 | Discarded; `send` reports -1 |

No ICMP is sent about a broadcast or multicast datagram, about an ICMP
datagram, or to a source that is not a single host (RFC 1122 section 3.2.2;
for IPv6, RFC 4443 section 2.4 (e)), and replies are rate-limited
(`REPLIES_PER_SEC`, `REPLY_BURST`).

Every `Drop` and `Reject` bumps a counter and is offered to the decision
recorder as `Rule::PacketRefused`. The record is rate-limited before it is
written (`RECORDS_PER_SEC`, `RECORD_BURST`, a token bucket); the refusals it
holds back are counted and the count rides in the third number of the next
record written. The first number is source and destination (32 bits each),
the second the hook, verdict, protocol, an IPv6 flag (bit 32) and the ports;
an IPv6 address is recorded by its last four bytes. `filter::stats` returns
the counters.

## The built-in firewall

Source: `crates/net/stack/src/filter.rs`, `kernel/src/boot/net.rs`,
`crates/core/topology/src/types.rs`, `crates/core/topology/src/parser.rs`.

`filter::Firewall` is the simple filter every preset can have. At boot,
`install_firewall` compiles the topology's `[firewall.NAME]` rows into a rule
table (`FwRule`, at most `MAX_RULES`, Kconfig `TOPOLOGY_MAX_FIREWALL_ROWS`) and
installs the firewall only if it could refuse something (`Firewall::needed`):
no refusing rule and an accepting default leaves the stack unfiltered.

A row has these fields:

| Field | Required | Meaning |
|-------|----------|---------|
| `dir` | yes | `in`, `out` or `forward` (the three hooks) |
| `action` | yes | `allow`, `drop` or `reject` |
| `proto` | no | `any` (default), `tcp`, `udp` or `icmp` |
| `port` | no | First destination port matched (1 to 65535); only with `tcp` or `udp` |
| `port_end` | no | Last port of a range; needs `port` |
| `addr` | no | Remote prefix such as `10.0.0.0/8` or `2001:db8::/32`: the source of an `in` packet, the destination of an `out` or `forward` one |

A row with an IPv4 prefix judges IPv4 packets only, one with an IPv6 prefix
IPv6 packets only, and a row without `addr` both; its `icmp` is ICMP for an
IPv4 packet and ICMPv6 for an IPv6 one. A `forward` row with an IPv6 prefix
never matches: the stack does not route IPv6.

Rows are tried in file order and the first match decides. A packet no row
matches gets the default policy: at the ingress and forward hooks, drop when
Kconfig `FIREWALL_INBOUND_DROP` is on (its default is on under `USE_GATEWAY`),
otherwise accept; at the egress hook, accept. The inbound default never drops
the Neighbour Discovery messages, ICMPv6 types 133 to 137 (router and
neighbour solicitation and advertisement, redirect) with hop limit 255: they
are to IPv6 what ARP is to IPv4, and SLAAC needs them. A row still decides
about them first. The topology parser rejects a row whose match (`dir`,
`proto`, ports, `addr`) is identical to an earlier row's; a row shadowed by a
broader earlier one is accepted and never matches.

The firewall is stateful for TCP and UDP. A flow that one side opened with an
accepted packet is tracked by its 5-tuple (whole addresses and the family, so
an IPv4 and an IPv6 flow never share an entry), and once the peer has answered,
packets of the flow pass in both directions whatever the rules say. The flow
table has `CT_SLOTS` entries (Kconfig `FIREWALL_CONNTRACK_MAX`, rounded to
sets of four ways) and never grows. It hashes each flow with a key drawn from
the kernel generator at load. A key drawn before the pool is seeded is
provisional: the first packet judged after seeding draws a seeded key and moves
the live flows to their new sets (a flow with no room there is forgotten); the
key then holds until the next load. A new flow evicts an expired entry, then the oldest
one nobody has answered or that is closing, so a flood of SYNs cannot push out
an established flow; a flow whose set holds only live answered flows is
dropped rather than started untracked. A FIN or RST starts a flow's end but
the entry stays 20 s so the closing exchange still passes. Idle timeouts are
`FIREWALL_UDP_TIMEOUT_S`, 20 s for a TCP flow nobody has answered, and
`FIREWALL_TCP_TIMEOUT_S` for an established one.

A `Reject` from the firewall is the ICMP answer described above; the filter
sends no TCP reset.

## NAT

Source: `crates/net/stack/src/nat.rs`, `crates/net/stack/src/ip.rs`.

With Kconfig `NET_NAT` on, traffic forwarded out of the uplink (the interface
of the best default route, `ip::uplink`) is masqueraded. The NAT is not a
`PacketFilter`: a filter cannot change a packet, a translation rewrites it. It
is called by `ip::forward`, and the order is the one a Linux gateway has so a
firewall row means the same thing: the forward hook sees the LAN addresses on
both legs, and the translation is the last step before the packet is queued.

- A forwarded packet leaving by the uplink gets the uplink's address as source
  and a port from `NAT_PORT_MIN..=NAT_PORT_MAX` as source port (an ICMP echo's
  identifier stands for the port). The range must not overlap the TCP
  ephemeral range, which is checked at compile time.
- The answer arriving on the uplink for that port, from the remote the flow
  was opened to, is translated back. An ICMP error about a translated flow is
  translated back too, including the quoted packet's addresses, ports and
  checksums.
- Only a TCP SYN, a UDP datagram or an ICMP echo request opens a mapping.
  Nothing arriving from outside opens one: there is no port forwarding. Other
  protocols are refused (`Refused::Unsupported`).
- Checksums: the IP header's is recomputed; the transport checksum is updated
  incrementally (RFC 1624), so payload is never read. A UDP checksum of 0 stays
  0.

The table has `NAT_SLOTS` mappings (Kconfig `NAT_TABLE_MAX`), four-way
set-associative, never grown. The translated port is chosen congruent to the
mapping's set, so one table is indexed from both directions: the outbound
lookup hashes the 5-tuple (a key drawn once the entropy pool is seeded) to a
set, the inbound lookup takes the set from the port. Until the pool is seeded
no mapping is opened (`Refused::Unseeded`). A flow whose set is full of live answered
mappings is refused (`Refused::TableFull`); a new flow evicts an expired
mapping, then the oldest unanswered or closing one. Timeouts are per protocol
(`NAT_UDP_TIMEOUT_S`, `NAT_TCP_TIMEOUT_S`, `NAT_TCP_TRANSIENT_S`,
`NAT_ICMP_TIMEOUT_S`) and every packet in either direction renews a mapping, so
there is no sweeper.

## Packet sockets

Source: `crates/net/stack/src/socket.rs`.

`AF_PACKET` with `SOCK_RAW` gives a socket that sees whole Ethernet frames and
sends whole frames. The `proto` argument is the EtherType wanted (host byte
order), or `ETH_P_ALL`. `socket_bind` takes an interface index in the port
field (0 means every interface).

- It is a tap, not a filter: the stack still handles every frame it would have
  handled. The protocols meant for it are those that live below IP and that
  the stack does not implement, such as gPTP (0x88F7) or LLDP.
- Receive is a bounded ring per socket (`NET_PACKET_RX_SLOTS` frames, at most
  `NET_PACKET_SOCKETS` sockets), filled by the receive pass. A reader that
  stalls loses the newest frames, which are counted (`socket::packet_stats`).
  With no packet socket open, a frame costs one relaxed load.
- Send picks the interface that owns the frame's source MAC. It is refused if
  no interface owns it, if the socket is bound to another interface, if the
  EtherType differs from the socket's, or if the frame exceeds the link's MTU.
  A packet socket is not a way to speak as someone else's MAC.
- **Only kernel context may create one** (`create_packet` requires
  `SOCK_OWNER_KERNEL`). A socket that can put any frame on the wire can forge
  any peer at layer 2; ring 3 has no capability for it. What ring 3 gets at
  layer 2 is a whole NIC queue, taken from the stack (next section).

## NIC queues in ring 3

Source: `crates/net/stack/src/nic_queue.rs`, `crates/core/syscall/src/nicq.rs`,
`crates/core/abi/src/nic_queue.rs`.

A program whose topology row holds a NIC queue (`{ kind = "device", target =
"nicq.pci@1c.0/00.0.0", perm = "rw" }`, a `Cap<NicQueue>`: kind `Queue`, class 1) may
take it from the stack and run it on a pair of rings, in the netmap and AF_XDP
shape (Kconfig `NET_NIC_QUEUES`):

- **The NIC** is named by its place: `pci@` and the device and function, in
  hex, of each step from bus 0 (the kernel prints it when the NIC comes up).
  A card that fails or is added does not give the grant to another NIC. The
  other spelling, `eth<N>`, is the interface in the order the NICs came up; it
  is read only with Kconfig `NET_NICQ_ETH_NAMES`, on by default at the General
  security level alone. A USB or on-chip NIC has no place of its own yet.
- **The rings** are two regions the program made (read-write, physically
  contiguous, `SHM_KIND_CONTIG`) and hands to `QUEUE_NICQ_ATTACH`. The kernel
  lays an `azos_rings::region::SpscBytes` ring of 1,544-byte slots into each
  and writes the geometry into its header. Every slot carries an 8-byte
  descriptor (`nic_queue::Desc`) and a frame of at most 1,518 bytes. The
  attach replies both sizes (`nic_queue::geometry_word`); a program reads them
  there.
- **Receive needs no call per frame.** The receive pass pushes every frame of
  the taken queue on the receive ring with its stamp, instead of handing it to
  the packet sockets, ARP and IP. The reader sleeps on the ring's head word
  and is woken once per pass when it said it may be asleep. A full ring drops
  the newest frame and counts it. The frames are the interface's own, broadcast
  and group ones; one to another host's address, which a NIC without a filter
  lets through, is dropped and counted (`ip::foreign_l2_drops`).
- **Transmit is a kick** (`QUEUE_NICQ_KICK`, the AF_XDP `sendto`): the kernel
  walks the transmit ring, checks every frame (an Ethernet header at least, a
  slot at most, the interface's own MAC as source) and hands it to the NIC. A
  slot that asks for it (`TX_STAMP`) is answered on the receive ring by a
  `DESC_TX_DONE` with its departure stamp, or `TX_REFUSED` and the reason
  (`REFUSED_*`). A descriptor that sets a flag or field the kernel does not
  serve is refused and answered whether it asked or not. When the NIC has no
  room the kick ends and the remaining slots stay on the ring for the next one:
  the call returns the frames the NIC took.
- **Under load a transmit needs no call either** (Kconfig
  `NET_NICQ_NEED_WAKEUP`, attach flag `ATTACH_NEED_WAKEUP`, AF_XDP's
  need-wakeup). A kick that finds more than one frame, or a NIC with no room,
  hands the ring to `net-poll`, which drains it pass after pass until it is
  empty. Before it sleeps it sets the ring's consumer-wait word, and the next
  push answers `Wake`: only then does the program kick (`nicq_publish` in
  libsys). A program that sends one frame at a time kicks for each and the
  poller sleeps on. The price is that a frame waits for `net-poll`'s turn on its
  CPU while the poller has the ring; a kick after every push stays allowed.
  The poller holds the program to what a kick would: containment stops the ring
  at the next frame, and its frames wait for the end of it. A capability that
  carries a caveat checked at each use (a quota, a receipt) is not granted the
  flag. A ring whose frames are mostly refused goes back to its program, whose
  next push kicks; when that happens twice in a row, a good frame that lands
  behind the refused ones waits for that push, a kick, or the poller's own turn.
  A ring whose head is further ahead than it has slots ends the attachment.
- **Stamps.** A descriptor says who took the stamp of its slot: `STAMP_HW` the
  NIC, on the wire, `STAMP_SW` the kernel, at the driver boundary (the
  frame taken off the NIC's receive ring, or just before it is handed to the
  transmit ring). Both are in nanoseconds of the monotonic clock: the kernel
  reads the NIC's clock and its own together and takes the stamp's age off, so
  a program needs neither the NIC's clock nor its rate. The attach replies the
  kinds a queue may give. With Kconfig `NET_HW_TIMESTAMP` the 82576 (QEMU's
  `igb`) stamps PTP version 2 event messages that arrive and the frames that ask
  for a departure stamp. It has one latch each way, and a stamp is given to a frame only
  when it is surely that frame's; in doubt the frame carries the kernel's. A
  received stamp must have the frame's PTP sequence number, so of two event
  messages in one burst the second may carry the kernel's; with several receive
  queues only queue 0, where PTP over Ethernet arrives, reads it. One frame at a time asks for a
  departure stamp: the first of a kick that wants one, unless an earlier frame
  that asked has not left yet. The kick waits up to 100 us for it, once.
  Every other NIC reports `STAMP_SW`.
- **The stack does not see a taken queue.** Nothing the stack builds leaves by
  it (`net_raw_send` refuses), and none of its frames reach a socket. The
  interface keeps its address and routes. Every NIC the stack drives has one
  queue, so taking queue 0 takes the NIC.
- **What is never handed over.** The primary interface, which every kernel
  service runs on, and the interface the route to the link peer (the companion the
  behaviour engine dials, CONFIG.INI `behavior_server_ip`, which carries the
  e-stop) leaves by. The attach is then
  refused (`Refused`) and recorded (`Rule::NicQueue`). These checks run at
  the attach, not at the seed: a NIC can come and go, and a route can change.
- **The e-stop ingress (Kconfig `ESTOP_INGRESS_ETH`).** Its AZES frames
  (EtherType 0x88B5) are taken in the stack's receive pass, which a taken
  queue's frames never reach. The remote stop is therefore guaranteed on the
  primary interface, which is never handed over; a station on another
  interface loses it, silently, the moment a ring-3 program takes that NIC.
  Keep the station on the primary interface, or reach the robot by
  `ESTOP_INGRESS_UDP` through an interface the stack keeps. The tap also runs after the packet sockets, so a
  ring-3 packet socket sees AZES frames (their tags, the boot id, the
  challenge): nothing in them is a secret, and none of it forges a frame.
- **The e-stop ingress over UDP (Kconfig `ESTOP_INGRESS_UDP`).** A datagram to
  `ESTOP_INGRESS_UDP_PORT` goes to the ingress after the IP header, fragment and
  UDP checksum checks and the packet filter, and before the socket table. The
  port is the ingress's alone: `bind` to it is refused (as when the port is taken),
  the resolver never draws it as a source port, and a build whose TCP ephemeral
  or NAT range holds it does not compile. IP fragments are dropped, not reassembled.
  A filter rule that drops the port takes the remote stop away; the refusal is counted
  and recorded like any other. UDP is routable: any sender that reaches the
  port can send frames, not only a station on the same segment. A frame costs
  one tag check from a budget per receive pass, and the budget is shared by
  all senders; the device tag, boot id and challenge a frame needs to reach
  the tag check are sent in the clear by the robot's status frames. A sender that exhausts it makes the ingress drop the
  heartbeats, the dead-man fires and the robot stops. That is a stop, never a
  release: a release needs the operator's signed warrant.
- **The network transports of the e-stop are best effort.** The receive pass that
  carries AZES frames, over Ethernet or UDP, is the net-poll task: a fair-class task
  that shares its hart, drains the NIC ring in order and runs behind any task of a
  higher class. The time from the wire to the latch is not bounded, and no lane measures it.
  The bound of a stop that depends on the network is the dead-man
  (`ESTOP_DEADMAN_LATCH`, the default with a transport): a starved or
  flooded receive pass is silence, and silence latches the stop. The dead-man
  arms only after the first heartbeat that answers a current challenge, fires
  once on silence and stays disarmed until the next such heartbeat. Silence
  from boot, before any heartbeat, is not a stop on this path: the remote stop
  of a robot that has never heard its operator rests on the physical e-stop
  input and on `STOP` frames, not on the dead-man.
- **A real-time task may hold sockets; a wait on one is not guaranteed.** Opening and using a
  socket is allowed in every class: create, bind, send, receive, accept, multicast, the
  `io_ring` net ops and `QUEUE_NICQ_ATTACH` / `QUEUE_NICQ_KICK`. The network is served by
  net-poll at fair class, so a task that waits on it (a TCP connect, a send that waits for an
  ARP answer) is served at that class, which no reservation can promise. When a task that holds
  a reservation or a declared budget waits, the first wait of the call leaves one `cap-denial`
  record of the task (reason 8, under the task's denial bound); the wait goes ahead. A real-time
  task with no reservation or budget leaves none. Lending the caller's class through the stack
  is a later layer.
- **The holder names its multicast groups** (`QUEUE_NICQ_FILTER`, op class
  `FILTER_STEER`, which a `nicq.<nic>.<q>` row names in `ops`). A queue receives every
  group until the first join, then only the groups joined (`NET_NICQ_GROUPS` at
  most), as far as the NIC filters (e1000e and igc by hash). They go with the
  attachment. `PTPD.ELF` joins the PTP group and no other.
- **The attachment is the capability's.** Any thread of the process that holds
  the queue kicks and detaches; the kernel compares capability tables, never
  task ids. It ends with `QUEUE_NICQ_DETACH`, with the capability (revoked,
  closed, expired, moved to another process, or gone with the process), or when a ring's
  region goes away. From then on nothing is received and no further frame is
  taken off the transmit ring, not even by a kick already running; the frame it
  is at and those the NIC already has still leave. The queue goes back to the stack with the next
  frame or the next pass of `net-poll`, which the revoke wakes, and a
  `nic-queue` record says so.
- **A queue does not outlive its NIC.** The capability's resource carries the
  generation of the interface (`nic_queue::at_generation`), which passes when
  its NIC is unplugged. The interface keeps its number for the next NIC, but
  who held the old one's queue gets `CapStale` there; a program started later
  is granted the new one. A program looks its queue up by name
  (`nic_queue::resource`) and never sees the generation.
- **Who uses it.** The PTP daemon (`PTPD.ELF`, Kconfig `PTPD_NIC_PATH` or
  `PTPD_NIC_QUEUE`):
  IEEE 1588 over Ethernet (Annex F, EtherType 0x88F7) on the queue, every
  timestamp the queue's instead of a clock read after a socket poll. It falls
  back to UDP when the kernel keeps the queue. What one frame costs on the
  rings against the socket path is measured at boot by the
  `nicq-cost-probe` kernel feature (`kernel/src/smokes/nicq_cost.rs`).

## TLS and QUIC in ring 3

Source: `userspace/lib/tls`, `userspace/lib/quic`, `userspace/lib/tls-probe`,
`userspace/services/rpcquic`.

Neither protocol is in the kernel. Both are `std` libraries over the std
port's sockets (`std::net`), built on rustls with the `rustls-rustcrypto`
provider (no aws-lc-rs, no ring).
`azos_tls::provider()`, which QUIC also uses, keeps only X25519 key exchange and Ed25519 signatures and loads only Ed25519 keys, so `pkgd` reaches only pinned servers holding Ed25519 keys and never a server with a public-CA web certificate, because public CAs do not issue Ed25519 web certificates.

No hybrid post-quantum key exchange is implemented. The identifiers are reserved (`azos_tls::pq`, also `azos_quic::pq`): the TLS named groups `X25519MLKEM768` (0x11EC), `SecP256r1MLKEM768` (0x11EB), `SecP384r1MLKEM1024` (0x11ED) and the obsolete `X25519Kyber768Draft00` (0x6399) and `SecP256r1Kyber768Draft00` (0x639A), and for the Noise sessions of the companion link and the RPC transport the `hfs` pattern modifier with a KEM after the DH name in the protocol name. None is offered or accepted: the provider holds X25519 alone, and `noise::Pattern::from_protocol_name` answers `Unsupported` to a hybrid name instead of running its classical part. A handshake with a peer that only speaks a hybrid group fails; one that also speaks X25519 falls back to it, so the exchange is not post-quantum until a hybrid group is implemented.

**`azos_tls`** (`userspace/lib/tls`):

- `client`: a client whose only trust is a list of pins, the SHA-256 of the
  server's SubjectPublicKeyInfo (`pin`, `verify`). There is no system CA store
  and no switch that adds one. A pin names a key, so a certificate can be
  renewed under the same key and the next key listed as a second pin.
- `rows`: the configuration, plain `key=value` rows (`host`, `addr`, `path`,
  `pin_1` ..., at most `MAX_PINS` pins, at least one). `addr` is a socket
  address; no DNS is involved.
- `server`: the other side of the same handshake.
- `http`: a minimal HTTP/1.0 GET over any byte stream, strict about truncation
  (a body that ends without `close_notify` or short of `Content-Length` is an
  error).
- `time`: `DeviceTime` returns no time until the system clock has been set, and
  no time means no handshake, rather than trusting a wrong clock.
- `remote` (feature `packages`): the package source of the installer
  (`HttpsRemote`). `pkgd` links it and `Packages::fetch` (`azpkg fetch`) runs it, and what
  it gets is installed on the package volume ([services.md](services.md));
  `tests/host/tls-tests` drives the installer's fetch over it against a pinned
  server on loopback.
- The program that links the crate registers the entropy hook for `getrandom`;
  the library cannot, because only one registration is allowed per binary.
  `userspace/services/pkgd/src/main.rs` and `userspace/lib/tls-probe/src/main.rs`
  show the hook.

**`azos_quic`** (`userspace/lib/quic`): QUIC (RFC 9000) for the transparent RPC
link, using the vendored `quinn-proto` state machine over `std::net::UdpSocket`.

- `identity` uses raw public keys (RFC 7250): the server holds an Ed25519 key
  it generates at start, and the client accepts the key it is shown after
  verifying the handshake signature with it. **TLS authenticates nobody here.**
  The RPC session inside the connection is Noise IK with the static keys the
  signed topology pins, so a peer that is not the pinned node never gets a
  session whatever it presents to QUIC. QUIC is asked for what Noise does not
  give datagrams: proof the other end can receive at its address, loss
  recovery, congestion control and flow control. Every frame is sealed twice,
  by QUIC's AEAD around Noise's.
- `pump` drives the connection, one frame per unidirectional stream.
- `relay` runs the stack as a separate process (`rpcquic`) so that `rpcsrv`,
  which is `no_std` and holds the lend rights on exported endpoints, keeps no
  network parser inside it. The relay's only authority is the network and the
  entropy pool; `rpcsrv` talks to it over UDP datagrams on this host's own
  address.

`userspace/lib/tls-probe` builds the same TLS and QUIC type graph as a program
and as a host test (a loopback handshake), so the stack can be exercised
without a network.

## DNS

Source: `crates/net/stack/src/dns.rs`, `sdk/std/sys/net/connection/azos.rs`.

The resolver is a kernel-side function set in `azos_net::dns`:
`resolve_with_yield` (A record) and `resolve_aaaa_with_yield` (AAAA record), which
take the wait function the caller sleeps with. There is one outstanding query
at a time (a second caller waits its turn, for at most the query timeout,
`NET_DNS_TIMEOUT_MS`), a cache of `DNS_CACHE_SIZE` entries (one entry per name
and record type, kept for its record's TTL, at most DNS_CACHE_MAX_TTL, and not at all for TTL 0), and the server
address comes from DHCP (`set_dns_server`).

A response is accepted only if it answers the query in flight. The code checks
that:

- the query is active (an unsolicited response outside that window is
  discarded);
- the datagram comes from the server and port the query went to, and is
  addressed to the query's source port;
- the transaction id matches;
- the echoed question section equals the transmitted one byte for byte;
- the record type is the one asked for;
- the record's owner name is the name asked, compared without regard to ASCII
  case, or the target of a CNAME chain that starts at it. A chain is followed
  for at most `DNS_MAX_CNAME_HOPS` (8) links, so a loop or a longer chain gives
  no address, and a record for any other name in the answer is skipped.

The transaction id and the source port (a fresh port per query from
1024..=65535, never the mDNS port, the SNTP client port or a bound port) are
drawn independently from the kernel generator. With
`ENTROPY_UNSEEDED_FAIL_CLOSED` (the robot default), an unseeded boot keeps
network interfaces and services down. Other presets keep the network up, but the
resolver sends no query (and resolves nothing) until the pool is seeded; the
SNTP client likewise sends no request and asks again at its next retry.

Ring 3 reaches the resolver through the kernel-hosted `Net` interface
(`azos_devif::net`, `endpoint = "net"`): `resolve` takes a name of up to 48
bytes and a family (A or AAAA) and answers one address. It needs `READ` and
waits for the answer, so it is not a real-time call. A query is egress of the
calling process: it is admitted by the `egress` level that lets the process send
a datagram to the name server (`socket::QueryPass`), asked before the cache is
read and looked at again before the query leaves, and containment refuses it.
Either refusal answers `DENIED`. The level looks at the name server's address
only: a server on the local link or a private network may forward the name
beyond it. `TOOLBOX.ELF`'s `host` is
its caller, and the kernel's NTP client resolves the time server's name through
the same function. The same interface's `ntp_status` (toolbox `ntp`) reports
the SNTP client's state. `std::net` name lookup (`lookup_host`) answers
`Unsupported`: the std port does not call the interface, which is why the TLS and
QUIC configurations carry socket addresses rather than names.
