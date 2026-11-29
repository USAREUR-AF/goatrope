<!--
SPDX-FileCopyrightText: 2026 U.S. Federal Government (in countries where recognized)
SPDX-License-Identifier: Apache-2.0
-->

# goatrope over a real NetBird mesh

Status: measured on a lab of two virtual machines joined by a self-hosted NetBird mesh, on one
host; no hardware link. Every relay and tap feature on main at d490104 ran across the mesh's own
`wt0` interface (kernel WireGuard), with the counts below: 129 results, all passed. Multicast (ADR 0004
module 3) ran on main at e2af877, after it merged: 7 of 7. ADR 0004's Validation asks for this
run before a release.

## The lab

| Part | What it is |
|---|---|
| Machines | two KVM virtual machines, Ubuntu 26.04 LTS cloud image (amd64), kernel 7.0.0-43, 2 vCPUs and 2 GiB each |
| Mesh | NetBird 0.70.4: the upstream combined `netbird-server` (management, signal, relay and STUN) in one container, with its embedded identity provider; both machines joined with one setup key |
| Path between the machines | P2P (host/host candidates) over a private segment, 198.51.100.11 and .12/24; kernel WireGuard on `wt0`, MTU 1,280, persistent keepalive 25 s |
| Access policy | NetBird's default, protocol all, between the two machines, unless a row says otherwise |
| Roles | machine a is the relay (and the tap); its link is a namespace joined to `r0` by a veth pair, as in `tests/netns`. Machine b is the remote machine (and the mirror's collector, the lane's far end) |

`tests/mesh/lab.sh up` builds it, `push` copies this tree to both machines, `test <phase>...`
runs `tests/mesh/test_mesh.py` on machine a, and `down` removes everything. The host's own
networking is not touched: each machine reaches the control plane through QEMU's user-mode
network, and the two machines share a QEMU socket segment.

## Results

On main at d490104. Phases with `GOATROPE_MESH_ENCAP=gre` (the default) and, for the mirror and
the lane, again with `GOATROPE_MESH_ENCAP=udp`.

| Feature | Across the mesh | In namespaces |
|---|---|---|
| Relay UDP (`relay`) | 50 of 50 datagrams to the target from the relay's address, 50 of 50 replies back; one-way rule 20 of 20; a port with no rule 0; on the link only ARP and the allowed datagrams (72 frames, 0 other); a mesh peer that is not the rule's remote denied 10 of 10 | the same rows |
| TCP and link-initiated traffic (`relay-tcp`) | TCP from the remote 20 of 20; UDP a link machine sends first 50 of 50 with replies; TCP a link machine opens 20 of 20; a link address not in `sources` denied (UDP 10 of 10, TCP 5 of 5); `max_connections = 4`: 4 of 6 held, 2 over the limit | the same rows |
| Address proxy (`proxy`) | taken 6.0 s after start, after the ARP probe; ARP answered 10 of 10; 50 of 50 to the target from the proxy address and 50 of 50 back; 50 of 50 from the link to `<proxy address>:7100` reached the remote; removed 8 s after the remote left the mesh, 0 of 3 ARP answered after; taken back 7 s after it rejoined, 20 of 20; removed when the relay stops | removed within 180 s of the last handshake |
| The service under a mesh client (`service`) | `systemctl restart netbird` (wt0 made again, a new index): the relay restarted once and forwarded again 8 s later, 20 of 20. NetBird stopped 2 minutes: the unit stayed active, `check` said "waiting for wt0". NetBird started: the first datagram through 1 s after; 10 of 20 crossed while NetBird settled its peer connection, then 20 of 20; `check` 0 | `relay-recreate`: wg0 gone 90 s, back, traffic under 1 s later |
| Layer-2 lane (`l2`), encap gre | both ends up 2.3 s after start; ARP and IPv4 both ways 20 of 20; a 1,514-byte frame with DF set across MTU 1,280, 10 of 10; a declared EtherType 50 of 50; an undeclared EtherType dropped at the port (0 of 30 crossed, 30 counted) and an undeclared source MAC dropped from the tunnel (0 of 30, 30 counted); forwarding off on all four interfaces; NetBird restarted on a: carries traffic 4 s later; the remote left the mesh: lane down 6 s later; it rejoined: up 6 s later | `l2`, `relay-recreate-l2` |
| Layer-2 lane (`l2`), encap udp | the same 15 rows: up 2.3 s after start, 20 of 20 both ways, the 1,514-byte DF-set frame 10 of 10, the declared EtherType 50 of 50, 0 of 30 and 0 of 30 dropped and counted; carries traffic 4 s after a NetBird restart; down 8 s after the remote left, up 6 s after it rejoined | `l2-udp` |
| Remote mirror (`mirror`), encap gre | an inline tap on machine a mirrors to a goatrope listen tap (source `erspan`, underlay `wt0`) on machine b: the mirror interface sent exactly the 160 copies its filter passes; every mirrored frame arrived (30 of 30 and 30 of 30 from the two sides of the link, 50 of 50 small, 50 of 50 full-size, 30 of 30 after NetBird restarted at both ends), the 1,514-byte frames whole across MTU 1,280; 0 of 20 filtered frames and nothing else arrived | `mirror`, `mirror-arrived` |
| Remote mirror (`mirror`), encap udp | the same 17 rows: 160 of 160 sent, every frame arrived (30, 30, 50, 50 and 30 of each), 1,514-byte frames whole, 0 of 20 filtered, nothing else | `mirror-udp`, `mirror-arrived-udp` |
| Multicast (`multicast`), on main at e2af877 | the relay joins 239.1.2.3 on `r0` only, not on `wt0`; a group stream from the link reaches the remote over `wt0`, 50 of 50, from the relay's mesh address; a source not listed 0 of 10 and a group the rule does not name 0 of 10; the remote's datagrams arrive on the link as members of 239.1.2.5, 30 of 30, from the relay's address; `relay.health` counts 50 copies, 10 denials and 30 to the link; the group is left when the relay stops; forwarding stays off | `relay-multicast` |
| Relay kernel path (`kernel`) | NetBird's own netfilter rules see `wt0`, so `kernel_path = true` alone is refused (exit 2, naming the rule); with `kernel_path_bypasses_netfilter = true` 50 of 50 reach the target from the relay's address, all 50 counted in `relay.health` as `kernel_to_link`, 0 failed. Under a NetBird policy that does not allow the rule's UDP port, NetBird drops it for the user-space relay (0 of 20) and the accepted bypass forwards it (20 of 20) | `relay-kernel` |
| IP forwarding | off on `wt0`, `r0` and the lane's interfaces at every sample; NetBird as a plain peer does not turn it on | the same |

### What the mesh does that namespaces do not

| Behavior | What goatrope does |
|---|---|
| A NetBird restart, upgrade, or `netbird down` and `up` deletes `wt0` and makes it again under a new index | The relay follows its interfaces: one that is not there is waited for (at start too, so the relay may start before the mesh client), one that vanishes or comes back under a new index restarts the relay on it. `relay.health` records the bound indexes and `check` item `relay-interfaces` exits 3 on a mismatch or while it waits |
| NetBird adds `wt0`'s address and peers a few seconds after it makes the interface | The relay waits for each lane's address and peer on `wt0` before it builds the lane |
| When a peer leaves the mesh, NetBird resets it on the other machine: its handshake time goes back to none | The proxy address and the lane go down within seconds, not at the 180 s limit; this is the intended outcome, sooner |
| Right after NetBird starts, its peer connection settles over a few seconds | Datagrams sent then can be lost in the mesh (11 of 20 in the first 10 s); the relay forwards whatever arrives |
| NetBird's MTU on `wt0` is 1,280 | Full-size frames cross the lane and the relay's 1,400-byte datagrams cross as two fragments |

### GRE and NetBird's access policy

The layer-2 lane (GRETAP) and the remote mirror (ERSPAN) are GRE, IP protocol 47. NetBird's
policies offer protocol all, TCP, UDP or ICMP, so GRE between two machines needs a policy with
protocol all between them.

| Policy between the two machines | Mirror, encap gre | Lane, encap gre | Mirror, encap udp | Lane, encap udp | Relay UDP | Plain GRETAP between the machines |
|---|---|---|---|---|---|---|
| protocol all | 50 of 50 frames | 10 of 10 pings | 50 of 50 | 10 of 10 | 20 of 20 | 5 of 5 |
| UDP and TCP only | 0 of 50 | 0 of 10 | 50 of 50 | 10 of 10 | 20 of 20 | 0 of 5 |
| protocol all again | 50 of 50 | 10 of 10 | 50 of 50 | 10 of 10 | 20 of 20 | 5 of 5 |

`encap = "udp"` is what a site declares when its policy between the two machines allows UDP and
TCP but not every protocol.

Narrowing the policy does not stop a lane that is already carrying traffic: its GRE flow is
established in connection tracking, which NetBird's input filter accepts first (10 of 10 pings
still crossed). It stops when its connection tracking entry goes (0 of 10 once the tables were
emptied). A mirror sends one way, so its flow is never established, and it stops at once.

## Throughput across the mesh

`bench` on the lab, relay UDP rule `remote-to-link`, sender on machine b, the link host on
machine a; 3 s trials, 7 search steps, host load under 1; on main with the relay following its
interfaces (#34), before the encap and kernel path merges.

| Payload | Datagrams/s, loss under 0.1 % | Delivered/s when offered all it can take | `wt0` alone, no relay |
|---|---|---|---|
| 64 bytes | 61,607 | 73,324 | 27,770 (the sink's limit) |
| 512 bytes | 38,994 | 56,207 | 44,312 |
| 1,400 bytes (two fragments in `wt0`) | 13,771 | 41,521 | 13,376 |

These are the lab's numbers: two 2-vCPU machines and a QEMU socket segment between them, all on
one host. The `wt0` alone column is a Python sink on machine a's own `wt0` address, and is below
the relay's rate at 64 bytes, so it measures the sink. The namespace numbers on one machine are
in [performance.md](performance.md).

## Not measured here

| Feature | Status |
|---|---|
| The kernel path's throughput across the mesh (`bench-kernel`) | phase written, not run |
| Two machines on two hosts, a NetBird relay path (no P2P), a hardware link | not measured |

## Run it

```
tests/mesh/lab.sh up
tests/mesh/lab.sh push
tests/mesh/lab.sh test relay relay-tcp proxy service mirror l2 policy policy-mirror policy-lane multicast kernel bench
GOATROPE_MESH_ENCAP=udp tests/mesh/lab.sh test mirror l2 policy-mirror policy-lane
tests/mesh/lab.sh down
```

Needs Linux with KVM, Docker, `qemu-system-x86_64` and `xorriso`, and internet access for the
cloud image, the NetBird container and client, and the machines' packages.
