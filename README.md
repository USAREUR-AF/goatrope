<!--
SPDX-FileCopyrightText: 2026 U.S. Federal Government (in countries where recognized)
SPDX-License-Identifier: Apache-2.0
-->

# goatrope

[Copy UDP payloads to a mesh peer or reach a service on the link](docs/two-jobs.md)
with two worked examples, from cabling to the first reply.

goatrope takes a copy of the traffic on one network link and records it, sends on the
datagrams you name, and lets remote machines reach named machines on the link through
WireGuard. The copy can come from any of these:

| Where the copy comes from | goatrope declaration | Status |
|---|---|---|
| a **prebuilt tap device** in the cable: a passive copper tap, or a powered tap device that keeps the link closed when its power fails | `mode = "listen"`, `source = "copper-tap"` or `"bypass-relay"` | built; tested in network namespaces; no device measured with goatrope |
| a switch **mirror port**: SPAN on the same switch, or RSPAN delivered to a port of another | `mode = "listen"`, `source = "mirror-port"` | built; tested in network namespaces |
| **ERSPAN**: a mirror sent over IP, in GRE, to an address on the goatrope machine | `mode = "listen"`, `source = "erspan"` and a `[tap.erspan]` table | built; tested in network namespaces with a mirroring namespace, and as the collector of a goatrope remote mirror over WireGuard |
| goatrope's **own inline tap**: a small computer with two Ethernet ports, such as a Raspberry Pi, bridging the link | `mode = "inline"` | built; tested in network namespaces |

When the system that sends the data seems locked down, [three-ways.md](docs/three-ways.md)
compares the ways to get a copy without taking control of it.
[related-work.md](docs/related-work.md) lists the established practice goatrope follows, with
its sources, and the practice it does not follow yet, and compares goatrope on a WireGuard mesh
with the ZeroTier overlay network, job by job.

On the machine that receives the copy, goatrope runs in up to three declared roles:

| Role | What it does | Status |
|---|---|---|
| **tap** | records the link: **listen** (a tap device or mirror port hands the machine a copy) or **inline** (the machine bridges the link) | built; tested in network namespaces on Ubuntu 24.04 and 26.04 |
| **decode-and-send** | takes the tap's copy, extracts the datagrams you name, optionally decodes them with a pinned first-bite decoder or converts them with the goat-transformers engine linked into goatrope, and sends them to UDP, TCP, HTTP or a file | built; tested in network namespaces |
| **relay** | lets remote machines exchange the UDP datagrams and TCP connections its rules name with machines on the link, in either direction, over the WireGuard mesh the site already runs or, for a site outside the deployment, over a dedicated tunnel whose one peer is the declared boundary point. It can give a remote machine an address of its own on the link, and, accepted by name, bridge one port to one peer at layer 2 | built, in release 0.3.0; tested in network namespaces on Ubuntu 24.04 and 26.04; [ADR 0002](docs/adr/0002-relay.md), [ADR 0004](docs/adr/0004-relay-1-0.md) |

The relay's parts, and the data paths under them, each with its status on `main`:

| Feature | Declaration | Status |
|---|---|---|
| The relay as a service | `[relay]`; `goatrope install` writes `goatrope-relay.service` | built ([ADR 0004](docs/adr/0004-relay-1-0.md) §1) |
| UDP rules, remote to link, with replies | `[relay].allow`, `protocol = "udp"`, `direction = "remote-to-link"` or `"both"` | built ([ADR 0002](docs/adr/0002-relay.md)) |
| TCP rules, and traffic that machines on the link start | `protocol = "tcp"`; `direction = "link-to-remote"` with `sources` | built (ADR 0004 §2) |
| Multicast groups on the link | a rule's multicast `target` (remote to link, `ttl`); `group` on a `link-to-remote` rule, sent to every listed `remote` | built (ADR 0004 §3): a group from the link reached two remotes, 50 of 50 at each; a remote's datagrams reached the link as the group, 30 of 30; the link interface joined the declared group only |
| A remote machine under a local address of its own | `[[relay.proxy]]` and a rule's `link_address` | built (ADR 0004 §4) |
| Frames from a tap port sent to a remote collector as ERSPAN | `[[tap.mirror]]` | built (ADR 0004 §5): 160 of 160 frames at a goatrope collector over WireGuard MTU 1,280, 1,514-byte frames whole; the kernel path is measured in [performance.md](docs/performance.md) |
| One port bridged to one peer, filtered by EtherType and source MAC | `[[relay.l2]]` with `accept_layer2 = true` | built (ADR 0004 §6); also run in the emulated arm64 VM |
| A dedicated tunnel to a boundary point | `transport = "boundary"`, `[relay.boundary]` | built |
| Batched UDP forwarding | a rule's `receive_buffer_kb` (default 8,192) | built ([ADR 0006](docs/adr/0006-data-path.md)) |
| UDP forwarding inside the kernel (a tc program), opt-in; netfilter does not see its datagrams | `kernel_path = true`, and `kernel_path_bypasses_netfilter = true` where netfilter has rules for these interfaces | built (ADR 0006) |
| Conversion in the send process, with the goat-transformers engine linked in | `convert` in a `[[send]]`, with `packs_sha256` | built (ADR 0006) |
| Every phase on two machines joined by a real NetBird mesh | `tests/mesh/lab.sh` | run on main for every built module: 136 of 136 results, encap gre and udp, the kernel path and multicast included ([mesh-validation.md](docs/mesh-validation.md)) |

Measured in network namespaces on one shared workstation ([performance.md](docs/performance.md)):
the relay forwards 77,000 to 218,000 datagrams of 64 bytes a second over WireGuard with under
0.1 % loss in user space and 290,000 to 356,000 with its kernel path, and the linked converter turns 22,581 to 52,666 Remote ID messages a second into
Cursor on Target, one message in 51 to 115 µs at p99. Across a real NetBird mesh of two virtual
machines the relay carries 61,607 datagrams of 64 bytes a second with under 0.1 % loss
([mesh-validation.md](docs/mesh-validation.md)). No hardware link is measured yet.

It runs with no goat component installed. Why it is a repository of its own, and
what it leaves to other repositories: [ADR 0001](docs/adr/0001-goatrope-is-its-own-repository.md).

## Inline is fail-closed

**In inline mode the link is down whenever the machine is off, restarting or
hung.** Every frame passes through the machine's bridge, and nothing carries the
frames when its processor stops. No software setting changes this. A hardware
watchdog restarts a hung machine. To keep the link up while the machine is down,
use listen mode behind a passive copper tap, a powered tap device that closes the
link on power loss, or a switch mirror port ([hardware.md](docs/hardware.md)).

## Install

Start with a [verified release](docs/install-card.md#verify-the-release) or
build the binary from a checkout. The `bin/goatrope` launcher looks for
a binary under `bin/` for your architecture.

For a Linux checkout, install Rust with rustup and the `musl-tools` package.
Run these commands from the repository root.

```sh
tools/build-bin.sh && ./bin/goatrope --help
```

After a successful build, the launcher prints usage information. If you
unpacked a release, run only `./bin/goatrope --help` in the extracted directory.

The [install card](docs/install-card.md) covers the remaining host setup.
The commands below assume you are in the directory that contains `bin/`.

```console
sudo apt-get install -y tcpdump ethtool
sudoedit /etc/goatrope/goatrope.toml          # start from examples/inline.toml
./bin/goatrope validate --config /etc/goatrope/goatrope.toml
sudo ./bin/goatrope install --config /etc/goatrope/goatrope.toml
sudo goatrope check                           # exit 0: matches; 3: differs
```

## The declaration

One TOML file, `/etc/goatrope/goatrope.toml`. What the operator must decide has no
default, and a missing value is refused: the mode, the ports, the management
interface, the recording filter and ring size, and every address and port number in
a `[[send]]` or `[relay]` section.

```toml
schema = 1

[tap]
mode = "inline"                    # "inline" or "listen"; required
ports = ["enxPORTA", "enxPORTB"]   # inline: exactly two; listen: one, or two for a passive tap's outputs
management = "eth0"                # never a tap port
# listen only:  source = "copper-tap" | "mirror-port" | "bypass-relay" | "erspan" (with [tap.erspan])
# optional:     speed_mbps = 100   (forced, full duplex; required for copper-tap)

[tap.record]
ports = ["enxPORTA"]               # inline: one bridge port (it sees both directions); listen: one ring per port
filter = ""                        # a BPF filter, or "" for every frame
file_mb = 50
files = 40

# optional, any number: a remote mirror (below)
[[tap.mirror]]
ports = ["enxPORTA"]               # as [tap.record]: inline, one bridge port; listen, one or two
underlay = "wt0"                   # the interface the mirror leaves by (the mesh); never a tap port
local = "192.0.2.10"               # an address the underlay holds
remote = "198.51.100.20"           # the collector
session_id = 7                     # 0 to 1023, one per mirror
filter = ""                        # optional: a BPF filter; "" or absent for every frame
encap = "udp"                      # "gre", or "udp" with udp_port (below: GRE or GRE in UDP)
udp_port = 4790
```

`examples/` holds an inline tap (`inline.toml`), a listen tap behind a passive copper tap
(`listen-copper-tap.toml`), an ERSPAN listen tap (`listen-erspan.toml`), decode-and-send
(`send.toml`), and relays: over the mesh (`relay-over-mesh.toml`), to a boundary point
(`relay-boundary.toml`), started from the link (`relay-link-initiated.toml`), with an address
proxy (`relay-proxy.toml`) and with a layer-2 lane (`relay-l2.toml`), and an inline tap with a
remote mirror (`inline-mirror.toml`).

The tables above are schema 1. [ADR 0007](docs/adr/0007-one-flow-model.md) (Accepted) makes
every path a flow with a source, a destination, a filter, a transform and a carriage, keeps
schema 1 accepted through 1.x, and adds a per-flow health record. Built: the flows, `goatrope
flows`, the per-flow health record, the per-flow `check` and `status` blocks, and schema 2:
a file with `schema = 2` declares `[tap]` (the ports), `[transport.<name>]`, `[link]` and one
`[[flow]]` per path, and `goatrope validate --flows` prints any declaration that way
(`examples/relay-schema2.toml`). Per-flow supervision is designed, not built.

## Commands

| Command | Does |
|---|---|
| `goatrope install` | applies the declaration. Refuses, changing nothing, when the OS is not Ubuntu 24.04 or 26.04, a port is missing, wireless, in another bridge, carries a VLAN or other device, holds an address, carries the default route, the operator's session or any established connection (link-local ones included), when the rings (one per recorded port) and file destinations do not fit on disk, or when the state file of an earlier install is unreadable. For a `[[tap.mirror]]`: when the underlay is missing or does not hold `local`, the route to `remote` does not leave by the underlay, or tcpdump cannot compile the filter |
| `goatrope deploy [--dry-run]` | `install`, only when the machine does not already have this software and declaration and match it. With `--dry-run`, makes every refusal and changes nothing. [docs/deploy.md](docs/deploy.md): the Ansible play that runs it from a verified release file |
| `goatrope status` | the mode in plain words, each port's carrier and speed, the bridge, each mirror and the packets it has sent, each recorder and its ring, each send and decoder, the relay's rules and counters, a block per flow (its state, from and to in words, its counts, last message and last error), and the check result |
| `goatrope check [--json]` | compares the machine with the declaration. Exit **0** matches, **3** differs, anything else is an error (2: invalid or unreadable declaration) |
| `goatrope uninstall [--purge]` | removes every unit, network file, sysctl and watchdog drop-in install wrote, `relay.health`, the per-flow health records and the relay's boundary interface, deletes the bridge and each mirror's interface and tc filters (the operator's own tc filters stay), and restores each port's offloads, EEE, speed, ARP, IPv6 and up/down state as install found them. Keeps the declaration and recordings unless `--purge` |
| `goatrope validate [--flows]` | checks the declaration alone; `--flows` prints it in schema 2, as flows |
| `goatrope flows [--json]` | the declaration's flows ([ADR 0007](docs/adr/0007-one-flow-model.md)), one line each in words; `--json` prints the declared-link manifest goat's link registry imports: each flow's name, link id, owner, source, destinations, filter, transform and health record path |
| `goatrope relay` | runs the relay in the foreground (`install` runs it as `goatrope-relay.service`) |
| `goatrope relay-kernel-off` | removes every filter of the relay's kernel path, on any interface, with no declaration needed; the relay unit runs it after the relay stops |
| `goatrope packs-digest PACKS FROM TO` | prints the `version` and `packs_sha256` a `convert` with the linked engine declares for those packs |
| `goatrope l2 down` | closes every layer-2 lane (takes its GRETAP interface down); the relay unit runs it whenever the relay stops |
| `goatrope boundary key\|sheet\|up\|check\|down` | the relay's boundary interface (`transport = "boundary"`): make the key, print what the boundary point needs, bring it up, check it (exit 0 or 3), remove it |

## Per-flow health records

Each flow that a goatrope program carries has a health record, rewritten every 2 s, in the
fields of goat's link-health record: `state` (`flowing`, `idle`, `waiting`, `held-off`,
`refused`), `messages_in`, `converted`, `failed`, `sent` per destination, `last_message`,
`last_error` and a `summary` (messages per second over 10 s, declared senders seen in the last
60 s). goatrope's own counters (replies, denied, dropped, and the carrier's) are under
`goatrope`; a send's are `capture_dropped` and `capture_truncated` (the ring) and `queue_dropped`
per destination. The relay writes `/var/lib/goatrope/flows/<rule or lane>.health`; each `[[send]]`
writes its own, which `flows/send-<name>.health` links to. A record older than 10 s is a stopped
flow: `check` has one item per such flow, `flow:<name>:health`, and `check --json` names its
flow. Relay rules are named `relay-<protocol>-<port>` (`relay-<protocol>-link-<port>` for a rule
that listens on the link), lanes `lane-<name>`, sends `send-<name>`.

## What the tap sets, and what `check` reads

| Property | Inline | Listen |
|---|---|---|
| no IPv4 or IPv6 address on a tap port or the bridge; IPv6 disabled; no DHCP, RA or LLDP sent | yes | yes |
| the `.network` file systemd-networkd applies to each port is goatrope's | yes | yes |
| one bridge of exactly the two ports, STP off, forward delay 0, ports forwarding | yes | no bridge holds a port |
| LLDP frames (group address 01:80:C2:00:00:0E) forwarded across the bridge | yes | n/a |
| every outgoing frame from an ordinary process dropped (tc egress `matchall drop`, and `check` requires it to be the first filter tc runs: the only one at the lowest pref, on every protocol), ARP off; the port goes up only after the drop is in place. **A process with `CAP_NET_RAW` (root has it) that sends with `PACKET_QDISC_BYPASS` skips this drop** (the tests show it) | n/a | yes |
| GRO, LRO, TSO and GSO off; Energy-Efficient Ethernet off; declared speed | yes | yes |
| recording on a port, not the bridge device, as a bounded ring (`files` x `file_mb`) that a restart continues and never truncates, synced as frames arrive | yes | one ring per port |
| the bridge forwards only while the recorder records: down at boot, up once the ring is open, down when the recorder ends (a crash or a kill too) | yes | not applicable |
| boot waits for no tap port (`RequiredForOnline=no`; the port service does not block boot) | yes | yes |
| NetworkManager, where it runs, manages no tap port (`unmanaged-devices+=`, reloaded at install) | yes | yes |
| hardware watchdog: `RuntimeWatchdogSec=15s`, and a watchdog device present | yes | yes |
| bridged frames do not pass through iptables (`bridge-nf-call-*` = 0 where present) | yes | n/a |
| root filesystem encryption | reported, not required | reported, not required |

**Where transmission onto the link must be impossible, use a physically
receive-only tap**: a passive copper tap, whose outputs have no path back into the
link, or a tap device whose monitor ports cannot transmit. Listen mode's egress drop
is software on the goatrope machine; a process with `CAP_NET_RAW` can get past it, and
on a mirror port a frame that gets past it reaches the switch.

## Decode-and-send

A `[[send]]` reads frames on one tap port, receive only, reassembles IPv4
fragments, keeps the UDP datagrams its `match` names (at least one address or
port is required), optionally converts each payload with the goat-transformers engine linked into goatrope,
and sends it to each destination: `udp://`, `tcp://`
(`framing = "len32be"` or `"raw"`), `http(s)://` (one POST per message, redirects
refused) or `file:///var/lib/goatrope/send/...` (`format = "jsonl"` or `"raw"`, and
`max_mb`: the file is cut there and one older file kept). A destination whose
route leaves through a tap port or the inline bridge, or whose name does not resolve, is
refused at install and at send time: decode-and-send never transmits on the tapped link. The
name is resolved once and that address is checked and used: UDP and TCP sockets are bound to
the device the route left by (`SO_BINDTODEVICE`) and checked again every 2 s, so a route added
later through a tap port makes the sends fail and be counted rather than leave by it; each
HTTP request resolves once and connects to exactly the address it checked. TCP stream
reassembly is not built.

Each `[[send]]` runs as `goatrope-send@<name>.service`, which parses link traffic and converts
it, so it runs as a dynamic user of its own (`goatrope-send`, shared by every send), not root,
with `CAP_NET_RAW` only (to read the tap port) and a read-only system. It can write only its
directory, `/var/lib/goatrope/send` (a systemd `StateDirectory`, kept under
`/var/lib/private/goatrope/send`), so file destinations must be there, and it cannot read
root-only files such as the boundary transport's private key or goatrope's state file. The packs
a `convert` names must be readable by others. `uninstall --purge` removes the directory.

Frames are captured through a ring the kernel fills as they arrive (TPACKET_V2, one slot per
frame of the port's MTU): `capture_mb` (1 to 1,024, 16 when not set) sizes it, and 16 MiB holds
8,192 frames at an MTU of 1,500, about 4 s at 2,000 frames a second, so a busy machine or a stall
of the send process loses nothing until the ring is full. Each destination has its own queue
(8,192 messages) and thread: a destination that is slow or down drops its own messages when its
queue is full, counted, and the capture and the other destinations go on. The heartbeat
(`/var/lib/goatrope/send/<name>.health`) and `status` give the frames captured, the frames the
kernel dropped because the ring was full (`capture_dropped`), frames longer than a slot
(`capture_truncated`), and per destination the messages sent, the ones that could not be sent
and the ones dropped. An error is printed at most once every 10 s per destination (and for
conversions), followed by a count of the ones held back.

A `convert` converts with the goat-transformers engine linked into goatrope
([ADR 0006](docs/adr/0006-data-path.md)), the only converter: the send process loads the two
packs and the model modules they use once, at start, and converts each message in process.
`version` must be the linked engine's (`0.8.0`), and `packs_sha256` pins what it loads;
`goatrope packs-digest <packs> <from> <to>` prints both. The files are read once, hashed,
and the engine loads those same bytes; a digest that differs refuses the start, and `check`
reports it. A `convert` that names a goat-xf `binary` is refused. One conversion takes a
millisecond or less (Remote ID to Cursor on Target on amd64: p99 110 to 115 µs over 10,000
messages, asserted by phase `linked-engine`); loading the two packs at start takes 0.1 to
0.4 s and 3.3 MiB.
`status` shows each conversion's count, p50, p99 and maximum time. Rates are in
[performance.md](docs/performance.md).

A `[[decode]]` runs a first-bite `mind` binary pinned by SHA-256 on the declared
ports, with its own dictionary and its own sinks, as its own dynamic user with
`CAP_NET_RAW` and `CAP_NET_ADMIN` only and a read-only system. Zenoh delivery goes
only through a component's own sink; goatrope opens no Zenoh session.

A pinned binary is hashed and copied to `/var/lib/goatrope/components/<sha256>`
in one read, and the copy is what runs: a binary replaced after the check never
runs, and `check` reports it.

## Relay

A `[relay]` forwards the UDP datagrams and TCP connections its `allow` rules name between a
remote machine, authenticated by WireGuard, and machines on the link, from the relay's own
interface and address. Everything else is dropped and counted. The rules and the refusals are in
[ADR 0002](docs/adr/0002-relay.md) and [ADR 0004](docs/adr/0004-relay-1-0.md).

| `direction` | `protocol` | The relay listens on | It accepts | It sends to | Required keys |
|---|---|---|---|---|---|
| `remote-to-link` | `udp` or `tcp` | the remote interface, `listen_port` | the rule's `remote` only | `target`:`target_port` on the link, from its link address | `remote`, `listen_port`, `target`, `target_port` |
| `both` | `udp` | as above | as above; and replies from the target only | as above, and the target's replies back to the remote | as above |
| `link-to-remote` | `udp` or `tcp` | its link address, `listen_port` | the `sources` listed (the link is not authenticated, so the list is the control) | `remote`:`remote_port` through the remote interface; UDP replies go back to the sender | `remote`, `listen_port`, `remote_port`, `sources` |
| `remote-to-link`, multicast `target` | `udp` | the remote interface, `listen_port` | the rule's `remote` only | the group `target`:`target_port` on the link interface only, with `ttl` (default 1), not looped back | as `remote-to-link`; optional `ttl` |
| `link-to-remote` with `group` | `udp` | the `group` at `listen_port`, joined on the link interface only | the `sources` listed | one unicast copy of each datagram to every `remote` listed (`remote` may be a list) at `remote_port`; no replies | as `link-to-remote`, plus `group` |

Multicast: a group is IPv4 and outside 224.0.0.0/24 (the local network control block); IPv6
multicast is not built. Joining sends IGMP membership reports on the link; these are the only
frames multicast adds. The link input filter admits a group rule's group and port, and IGMP
from the link so a snooping switch keeps sending the group. The tunnel carries no multicast, so
a group crosses as unicast copies; a second relay at the far end can send the stream onto its
own link as a group again.

The remote is trusted by its source address because WireGuard binds a peer's allowed IPs to its
key: that names one machine only when the remote's peer is allowed that one address. At start and
every 2 s, the relay finds the WireGuard peer that holds each rule's `remote`, each proxy's
`remote` and each lane's `peer` (the longest prefix), and refuses to start, or stops (exit 1),
when its allowed IP is wider than a /32 or /128, as for a routing peer (a NetBird network route),
behind which any machine could send as the remote. A rule that means it declares
`accept_routed_remote = true`, and `status` marks it; a lane's peer has no such key. A remote no
peer holds yet is not reported (the mesh client adds peers after its interface). A group rule's
remotes are not checked: it only sends to them and takes nothing from them.

TCP: the relay accepts a connection, opens one to the other side, and copies both ways until
each side has closed; a side that closes only its sending half is passed on as a half-close.
A sender the rule does not name gets no answer at all: a socket filter on the rule's listening
socket passes only SYNs from the rule's `remote` (or `sources`), so the kernel never sends that
sender a SYN-ACK, and the port looks closed, as a UDP rule's does. The kernel counts each refused
segment (`listener_drops` in `relay.health` and in the rule's flow record). The relay checks the
peer again after accepting; a connection that got past the filter is closed at once and counted
as denied. `max_connections`
(default 64) bounds the connections open on a rule at once; one more is closed and counted.
`direction = "both"` is refused for TCP, because a connection always carries both directions.
A peer that vanishes without closing (the normal case when a WireGuard path dies) frees its slot
within a fixed 2 minutes: both sockets of a connection send keepalive probes after 60 s idle,
every 10 s, and give up after 6 unanswered, and data not acknowledged within 120 s fails the
connection (`TCP_USER_TIMEOUT`); it is then closed both ways and counted as broken. Both sockets
have `TCP_NODELAY`, so small messages are not held back.
`relay.health` counts, per rule, the datagrams each way (UDP) or the connections open and
accepted and the bytes each way (TCP), and what was denied, over the limit, could not be sent or
broken.
Examples: `examples/relay-over-mesh.toml`, `examples/relay-boundary.toml`,
`examples/relay-link-initiated.toml`, `examples/relay-multicast.toml`.

A declaration may hold only `[relay]`. `goatrope install` then installs the software, the
declaration and `goatrope-relay.service`, and touches no tap port, network file, sysctl or
watchdog setting. With a `[tap]` too, it installs both.

| Property | What `check` reads |
|---|---|
| `goatrope-relay.service` is installed as rendered, enabled and active | `file:`, `enabled:` and `unit:` items |
| the relay is running, not hung: it rewrites `/var/lib/goatrope/relay.health` every 2 s | `relay-health`: written in the last 10 s. A relay that refused (exit 2) or stopped (exit 1) leaves the reason there, and the item shows it: `refused 12 s ago: IP forwarding is on (ipv4 on r0): ...`; `status` prints the same |
| from the link, the machine admits only replies and the rules' ports (below) | `relay-link-filter`: the nft table is the one the relay installed from this declaration |
| the link interface answers ARP only for its own addresses | `relay-arp:<if>:arp_ignore` 1 and `relay-arp:<if>:arp_announce` 2 |
| interfaces made later start with forwarding off | `relay-forwarding-default`: `net.ipv4.conf.default.forwarding` and `net.ipv6.conf.default.forwarding` are 0 |

The link is not authenticated, so the relay admits from it only what its rules name. At start it
installs an nftables table of its own, `inet goatrope_relay`, on the input hook:

| Arriving | Admitted | Everything else |
|---|---|---|
| on `link_interface` | replies to flows the machine started (conntrack established or related); each `link-to-remote` rule's protocol and `listen_port` at the address it listens on (the relay's link address, or its proxy address); IPv6 neighbor discovery when the link address is IPv6 | dropped and counted (`link_dropped`): SSH and every other service of the machine do not answer the link, at the link address or at a proxy address |
| on any other interface but loopback, addressed to the link or proxy addresses | nothing | dropped and counted (`elsewhere_dropped`) |

`net.ipv4.conf.<link_interface>.arp_ignore = 1` and `arp_announce = 2` keep the link from
resolving the machine's other addresses and keep those addresses out of the ARP requests the
machine sends on the link. `goatrope install` writes them to `/etc/sysctl.d/91-goatrope-relay.conf`;
the relay in the foreground sets them itself, and refuses to start when it cannot. Every 2 s the
relay compares the table with the one it installed; a change stops it (exit 1), and the restart
puts the table back. The table stays while the relay is stopped, so a stopped relay still admits
nothing new; `uninstall` removes it and restores the ARP settings. `status` prints both counters.
The relay needs `nft` (package `nftables`). The link address must be static: a DHCP lease on
`link_interface` would not be renewed.

The unit has `Restart=on-failure`, so a relay that stops (for example because IP forwarding
was turned on while it ran, exit 1) is started again. A refusal (exit 2: IPv6 or IP forwarding
on, an interface missing or not WireGuard, the address not held) is not restarted
(`RestartPreventExitStatus=2`): the unit stays failed and `check` exits 3 until the cause is
fixed and the unit is started again.

**The host's default forwarding must be off.** A new interface takes its forwarding setting from
`net.ipv4.conf.default.forwarding` and `net.ipv6.conf.default.forwarding`. NetBird 0.70.4 keeps
the value `wt0` is made with: on a host where the default is 1, `wt0` comes back with forwarding
on after every NetBird restart, and the relay refuses (exit 2, not restarted) with a message that
names the default. Set both defaults to 0 on a relay host (for example in a file under
`/etc/sysctl.d/`). goatrope does not set them: the default applies to every interface made later,
Docker's and other tools' included, so it is the operator's decision for the host. `check` item
`relay-forwarding-default` reports them.

The relay's sockets are bound to its two interfaces, which the kernel tracks by index. A mesh
client that restarts or is upgraded deletes its interface and makes it again (NetBird's `wt0`
does), a mesh client may come up after the relay at boot, and a USB adapter that is plugged in
again comes back under a new index. So:

| The interface | The relay |
|---|---|
| not there when it starts | waits for it (the unit stays active), then runs its checks and starts forwarding; never a refusal |
| gone while it runs | stops (exit 1); systemd starts it again, and it waits as above |
| back under a new index | stops (exit 1); systemd starts it again on the interface as it is now |

`relay.health` records each interface's index as the relay bound to it, or what it is waiting
for; `check` item `relay-interfaces` compares them with the live indexes and exits 3 on a
mismatch or while it waits ("waiting for wt0"). The boundary interface is the relay's own, so
with `transport = "boundary"` only the link interface is waited for.

The relay runs with `CAP_NET_RAW` (to bind its sockets to
an interface) and `CAP_NET_ADMIN` (the boundary interface) only, on a read-only system except
`/var/lib/goatrope`. `wip` is no longer needed; `wip = true` is accepted and does nothing.

Installing a declaration with no `[tap]` over an installed tap is refused: run `goatrope
uninstall` first, so the tap ports are restored.

### Address proxy

A `[[relay.proxy]]` gives a remote machine an address of its own on the link
([ADR 0004](docs/adr/0004-relay-1-0.md) §4, [example](examples/relay-proxy.toml)). A rule
whose `link_address` names it sends to its target from that address, so machines on the link
see the remote there, and their replies to it go back to the remote.

| Key | Value |
|---|---|
| `address` | an IPv4 address on the link's network: not the relay's own, the network, a broadcast, multicast or a rule's target. IPv6 is refused |
| `remote` | the remote machine it stands for; a rule must name it as its `remote` |
| a rule's `link_address` | a proxy address whose `remote` is the rule's own; every proxy address must be used by a rule |

| What the relay does | When |
|---|---|
| sends three ARP probes from 0.0.0.0 (RFC 5227), then waits 2 s | the remote's tunnel is up: the WireGuard peer whose allowed IPs hold the remote has a handshake younger than 180 s |
| adds the address to `link_interface` as a /32 with `noprefixroute`, then sends two announcements | no machine answered for it or probed for it |
| does not take it, logs and counts a conflict, and probes again 10 s later | another machine answered for it or probed for it |
| removes it, logs and counts it | the handshake is 180 s old or older (checked every 2 s), another machine claims it, or the relay stops (SIGTERM, `systemctl stop`, any exit) |
| removes it at start, then probes before taking it again | an earlier run that was killed left it on `link_interface` |

A rule's sockets on the address are bound with `IP_FREEBIND`, so they exist while the address
is absent: the kernel delivers to them only while it is on `link_interface`. While the address
is not held, a datagram for the link counts as `send_errors`, a TCP connection toward the link
is not made (also `send_errors`), and an open TCP connection on it is closed. Every rule shape
can use it: on a `link-to-remote` rule, machines on the link send to `<address>:<listen_port>`. IP forwarding stays off
and no route names the remote, so the kernel does not route to it; only the rules' sockets on
the address forward anything. The relay refuses to start when the link interface does not use
ARP, or when the address is already configured on this machine by someone else. With a proxy
declared, the unit also allows `AF_PACKET` sockets, for the probes.

| Property | What `check` reads |
|---|---|
| each proxy address is on `link_interface` exactly when the relay says it holds it | `relay-proxy-<address>`: held (with the handshake age) or not held, and why |

`relay.health` carries, per proxy address: `held`, `why`, `handshake_age`, `probes`,
`conflicts`, `added` and `removed`. `status` prints them.

The relay sleeps in `poll` until a socket is readable, takes up to 64 datagrams from it in one
`recvmmsg` call, applies the rule to each, and sends the allowed ones in one `sendmmsg` call.
A UDP rule may set `receive_buffer_kb` (256 to 1,048,576; 8,192 when not set), the receive
buffer of each of its sockets, which holds a burst while the relay is not running
([ADR 0006](docs/adr/0006-data-path.md); rates in [performance.md](docs/performance.md)).

The relay can also forward in the kernel, opt-in: `kernel_path = true` in `[relay]` makes it
attach a tc program to the WireGuard interface's ingress (`pref 3000`) that forwards the
datagrams of the UDP `remote-to-link` rules (IPv4, no proxy address) straight to the
link, without waking the relay ([ADR 0006](docs/adr/0006-data-path.md)). The program forwards
only what the relay's socket would accept for a rule, and only when well formed (no IP options,
a valid header checksum, not a fragment, lengths consistent, within the link's MTU); it sends
each as the relay's link socket would (the relay's link address and that socket's port, to the
rule's target, TTL 64). Everything else reaches the relay's sockets as before: every denial,
fragments, `both` rules (the link filter admits a reply only for a flow conntrack saw leave), IPv6,
`link-to-remote` rules and rules with a proxy address. It follows addresses added to and removed
from the WireGuard interface (up to 8 IPv4 addresses) and the link's MTU within 2 s.

**The mesh's ACL and the host firewall do not see kernel-path datagrams.** tc ingress runs
before netfilter's PREROUTING and INPUT, and the redirect skips OUTPUT and POSTROUTING, so for
those datagrams the relay's own default-deny rules are the only control. If netfilter has any
rule that can see the WireGuard interface's input or the link interface's output (a NetBird
mesh always installs rules on its interface), the relay refuses to start with `kernel_path =
true` unless the declaration also says `kernel_path_bypasses_netfilter = true`, accepting that
by name. The relay reads netfilter again every 2 s: a rule that appears while it runs, without
that acceptance, detaches the kernel path within 2 s, and everything is then forwarded in user
space where the rule applies (`relay.health`, `status` and `check` say why). A rule that matches
a literal other interface name does not count; a wildcard that matches the interface (`wg*`)
does, and so does a base chain with policy drop; when the ruleset cannot be read (nf_tables in
the kernel and no `nft` command), it refuses.

| `[relay]` key | Default | Means |
|---|---|---|
| `kernel_path` | `false` | `true`: forward the eligible rules in the kernel |
| `kernel_path_bypasses_netfilter` | `false` | `true`: accepted that netfilter does not see kernel-path datagrams; needed when netfilter has rules for these interfaces |

The program needs `CAP_BPF`, which the unit grants and the relay drops once the program is
attached. When it cannot be loaded, the relay says why and forwards everything in user space.
No filter outlives the relay: before it starts, the relay removes any filter of its program on
any interface, whatever its declaration says, and refuses to start if one cannot be removed; it
removes its own on the way out; the unit's `ExecStopPost` runs `goatrope relay-kernel-off`,
which needs no declaration, after any exit; `uninstall` removes it too. `relay.health` gives
`kernel_path` (loaded and its mode, or why not) and each rule's `kernel_to_link` and
`kernel_failed`; `status` prints them; `check` compares the filters at `pref 3000` on every
interface with the one the declaration would attach (`relay-kernel-path`) and exits 3 on any
difference, a stray filter included.

A datagram larger than the tunnel's MTU less 28 bytes (1,392 on WireGuard's 1,420) crosses the
tunnel as fragments and is relayed whole. After an overload of fragments, fragmented traffic
is lost until the kernel's reassembly entries time out (`net.ipv4.ipfrag_time`, 30 s by
default; goatrope does not change it) while unfragmented traffic keeps flowing.
`relay.health` carries `reassembly` (this machine's reassembly failures and time-outs since
the relay started), and `status` prints them when there are any.

## Layer-2 lane (opt-in)

A `[[relay.l2]]` table bridges one dedicated port with a GRETAP interface to one mesh peer
([ADR 0004](docs/adr/0004-relay-1-0.md) §6), so machines on the two links exchange frames
as on one segment, within declared lists. It is refused unless the table says
`accept_layer2 = true`: the lane keeps the risks [ADR 0002](docs/adr/0002-relay.md) lists for
a layer-2 tunnel (the far side's ARP and broadcasts, any address it claims, the tunnel's loss
and latency on every frame), bounded by the lists. `examples/relay-l2.toml` is one end; the
far end declares the same lane with `peer` and `local` swapped and its own `macs`. Status:
built; tested in network namespaces on Ubuntu 24.04 and 26.04 and in the emulated arm64 VM.

| Key | Required | Meaning |
|---|---|---|
| `name` | yes | 1 to 11 lowercase letters, digits or hyphens; the bridge is `l2b-<name>`, the GRETAP interface `l2g-<name>` |
| `port` | yes | a dedicated Ethernet port: no address, IPv6 off (`disable_ipv6 = 1`), in no other bridge, no qdisc of anyone else's; never a tap port, the management interface, or the relay's link or remote interface |
| `peer`, `local` | yes | the far end's and this end's IPv4 tunnel addresses on `remote_interface`; `local` must be held there, and on the mesh a WireGuard peer must be allowed `peer`. With `transport = "boundary"`, they are the boundary point and this end |
| `key` | yes | the GRE key (1 to 4294967295), the same at both ends |
| `accept_layer2` | yes, `true` | the operator's acceptance of the lane by name |
| `ethertypes` | yes, 1 to 16 | e.g. `["0x0806", "0x0800"]`. A VLAN tag (0x8100, 0x88a8, 0x9100) is refused, because the filter sees only the outer EtherType |
| `macs` | yes, 1 to 64 | source MAC addresses accepted from across the tunnel; group and all-zero addresses are refused |
| `encap` | yes | `"gre"` or `"udp"`, the same at both ends ([GRE or GRE in UDP](#gre-or-gre-in-udp)) |
| `udp_port` | with `"udp"` | the UDP port both ends send to and open, 1 to 65535 |

The relay makes the lane when it starts, and owns it while it runs:

| Part | As made |
|---|---|
| bridge `l2b-<name>` | the port and the GRETAP interface only; STP off, forward delay 0; no address and no IPv6 address (`addrgenmode none`); multicast snooping and querier off, so multicast floods to the one other member; no VLAN filtering; link-local group frames (01:80:C2:00:00:0X) not forwarded. A tc drop on its own ingress and egress: this machine neither receives from the lane nor sends into it |
| GRETAP `l2g-<name>` | `local` to `peer`, keyed, bound to `remote_interface`; MTU 1500 with `nopmtudisc` and `ignore-df`, so a 1,514-byte frame crosses as two outer fragments over a WireGuard MTU below 1,500 |
| filters (tc flower, clsact ingress) | from the port: only the declared EtherTypes. From the tunnel: only the declared EtherTypes from the declared source MACs, and ARP only when its sender hardware address is that source MAC too. Then a matchall drop. Each filter carries a cookie naming what it passes; `goatrope status` and `tc -s filter show` count what passed and what was dropped |
| state | the GRETAP interface is up only while the WireGuard peer that owns `peer` has a handshake younger than 180 s, read every 2 s; down otherwise. The relay takes it down when it stops (SIGTERM, or the unit's `ExecStopPost=goatrope l2 down` after any stop, a crash included) |

The relay refuses to start when the port is not as above, `ip` or `tc` is missing, the lane's
interface names are taken by another kind of interface, or `net.bridge.bridge-nf-call-iptables`,
`-ip6tables` or `-arptables` is 1 (bridged frames would pass through the firewall and its NAT).
IP forwarding stays off: the relay's forwarding check covers the port, the bridge and the
GRETAP interface too. Every 2 s the relay re-reads each lane; when any part differs from the
declaration (a filter removed or changed, the bridge or the GRETAP interface deleted, a setting
changed), it closes that lane alone and builds it again after the checks a start makes, while its
rules and other lanes keep running (ADR 0007, per-flow supervision). A lane that cannot be built
again (its port has gained an address, say) stays closed, its flow record says `refused` and
why, and it is tried again every 10 s. The relay stops only when a lane that must close cannot.
`check` reports each part (`l2:<name>:bridge`, `:gretap`, `:port`, `:filters:<interface>`,
`:bridge-nf-call`); `uninstall` deletes the bridge and the GRETAP interface and removes the
port's filters. The port's own settings (IPv6, up) are the operator's and are not restored.

Each end needs a WireGuard peer that handshakes: when neither end sends a persistent keepalive
(NetBird sends one every 25 s), an idle tunnel stops handshaking and the lane stays down until
other traffic to the peer renews it. The relay prints a warning at start when this end's peer
has none.

## GRE or GRE in UDP

The remote mirror (ERSPAN) and the layer-2 lane (GRETAP) are GRE, IP protocol 47. A mesh
access policy that allows only some protocols (NetBird's offer all, TCP, UDP or ICMP) drops
GRE, so `[[tap.mirror]]` and `[[relay.l2]]` each declare `encap`, with no default, and
`[tap.erspan]` may (it defaults to `"gre"`, what a switch sends and what 0.2.0 received)
([ADR 0004](docs/adr/0004-relay-1-0.md), Amendment: encapsulation):

| `encap` | On the mesh | The mesh policy between the two ends must allow |
|---|---|---|
| `"gre"` | GRE, IP protocol 47 | all protocols |
| `"udp"` | the same GRE packet in UDP to `udp_port` (Foo-over-UDP, the kernel's `fou`) | UDP |

With `"udp"`, the sender's GRE interface carries `encap fou encap-sport auto encap-dport
<udp_port>`, and the receiver opens the port (`ip fou add port <udp_port> ipproto 47`), which
hands what arrives to GRE as if it came as protocol 47. Each packet is 8 bytes longer; a
1,514-byte frame crosses as two outer fragments either way. The `fou` module loads at boot from
`/etc/modules-load.d/goatrope-fou.conf`, and install loads it (and refuses when it cannot).
`check` reports each GRE interface's encapsulation and each port that must be open
(`erspan-fou:<port>`, `l2:<name>:fou`); uninstall closes the ports. A policy narrowed while a
lane carries traffic does not stop it at once: its GRE flow is established in connection
tracking, which the mesh's filter accepts first. A mirror, sent one way, stops at once.

## Remote mirror

Status: built; tested in network namespaces on Ubuntu 24.04 and 26.04, between two
machines joined by WireGuard ([ADR 0004](docs/adr/0004-relay-1-0.md) module 5).

A `[[tap.mirror]]` sends whole frames from tap ports to a remote collector, as ERSPAN
type II over the mesh. install makes one `erspan` interface per mirror,
`goatrope-m<session_id>`, keyed by the session, from `local` to `remote`, and on each
mirrored port a tc filter (`bpf` with the compiled filter, or `matchall`) whose action is
`mirred egress mirror` to that interface. On an inline tap the one port is mirrored at
ingress and egress, so both directions of the link are sent, as its recording holds
both. A listen port is mirrored at ingress; its egress drop stays.

- The outer packets may be fragmented (`nopmtudisc`, `ignore-df`), and the interface's
  MTU is 9,000, so a 1,500-byte frame crosses a mesh whose MTU is 1,280 whole. A frame
  longer than 9,014 bytes is truncated by the kernel.
- Nothing is sent onto the tapped link: the packets leave by the underlay, and install
  refuses a route to the collector by any other interface. The interface has no address
  and IPv6 off before it goes up, so it sends only the copies.
- `check` reports the interface (kind, session, addresses, fragmentation, MTU, up, IPv6
  off), the underlay address, the route to the collector, and each tc filter; exit 3 when
  one is missing or differs. goatrope-ports puts back a removed filter at boot or restart.
- `encap` (`"gre"` or `"udp"` with `udp_port`) is how it crosses the mesh ([GRE or GRE in
  UDP](#gre-or-gre-in-udp)). With `"udp"`, goatrope-ports sets the interface's encapsulation
  (systemd-networkd makes the interface and cannot make it in UDP).
- A goatrope listen tap with `source = "erspan"` is a collector, its underlay the mesh
  interface, with the same `encap` and `udp_port` (with `"udp"`, systemd-networkd opens the
  port at every boot); so is any ERSPAN receiver for `"gre"`. The collector accepts a sender that restarted
  (its interface keeps `oseq` and drops the receive sequence check).

## Tests

`tests/netns/run.sh` runs the tests in a privileged container with systemd as PID 1,
once on Ubuntu 24.04 and once on 26.04, using veth pairs and network namespaces on
the host's kernel. No hardware is involved. They cover:

- inline: 500 UDP datagrams each way, ping, and LLDP frames through the bridge;
  every frame received at either end is in the recording on one port; no frame from
  the tap's own addresses reaches either end;
- listen: every injected frame on each of two ports recorded on that port only, and
  no frame reaching the feed side during install, traffic, attempts to send (ping,
  raw sockets) and service restarts;
- install refusals, each changing nothing: among them a VLAN on a port, a TCP
  connection or SSH session over a port (link-local ones included), rings that do
  not fit once there is one per port, a recording directory outside goatrope's own,
  a newline or quote in the filter, and an unreadable state file;
- `check` exit codes: 3 before install, 0 after, 3 for each induced difference
  (address, GRO, recorder stopped, STP on, ARP on, egress drop removed, a changed
  component binary), 0 when undone, 2 for an invalid or missing declaration;
- a container restart with the ports appearing after boot: check returns to 0 and
  traffic passes with no one touching it;
- `uninstall` leaves only the declaration and recordings; `uninstall --purge` leaves
  the file tree and port state (IPv6 address generation included) exactly as before
  install;
- decode-and-send to UDP, TCP, HTTP and file destinations, fragment reassembly, and a
  file destination cut at `max_mb`; the send process runs as its own user with `CAP_NET_RAW` only,
  cannot read a root-only key or the state file, and cannot write outside its directory;
- `send-capture`: at 2,000 messages a second, every message offered is converted and sent with the
  send process stopped for 2 s, with one busy process on every processor, and confined to one
  processor with 8 busy processes there (none dropped by the ring); a TCP destination that never
  reads does not slow a UDP destination beside it (20,000 of 20,000), its own messages are dropped
  and counted, it writes at most a few journal lines, and `status` shows the drops;
- `relay-kernel`: off unless declared; with `kernel_path = true` it forwards 200 of 200 allowed
  datagrams, each as the relay's socket sends it, IP and UDP checksums verified in the captured
  frames; crafted packets sent into the tunnel (a UDP checksum of 0, IP options, fragments, bad
  UDP and IP lengths, a bad IP checksum, a destination that is not the relay's, another peer's
  source) are forwarded by the kernel only when well formed, and otherwise reach the link
  exactly as with the socket path alone; still denied: another peer, a port with no rule, the
  rule's addresses over the underlay; fragments and datagrams over the link MTU go by the
  socket path; an address added to and removed from wg0 is followed; a `both` rule stays in user
  space and its replies return; a
  netfilter rule for wg0, or for `wg*`, refuses it unless `kernel_path_bypasses_netfilter =
  true`, and then that rule does not see its datagrams; a rule added while it runs detaches it
  within 3 s (0 of 20 then pass the rule); with UDP GRO on wg0, aggregates go by the socket path
  and every datagram arrives; a refused redirect is counted in `kernel_failed`; a killed relay's filter is removed by the next relay
  and by `relay-kernel-off` with no valid declaration; without `CAP_BPF` it forwards in user
  space; the service drops `CAP_BPF`, `check` matches the filter and reports a stray one, its
  `ExecStopPost` removes the filter after a kill and with an invalid declaration, and
  `uninstall --purge` removes it;
- `fragments`: a 1,400-byte datagram relayed and a 1,514-byte frame mirrored whole over a
  1,420-byte tunnel; after an overload of them, unfragmented datagrams and small frames still
  cross, `relay.health` counts the reassembly failures, and fragmented traffic crosses again
  once `ipfrag_time` has passed;
- `linked-engine`, with the packs of the pinned goat-transformers commit (run.sh copies them from
  Cargo's checkout): a `convert` converts 50 of 50 Remote ID messages to Cursor
  on Target in the send process, and over 10,000 more, p99 of one conversion 1 ms or less
  (asserted on amd64); another `version` and a goat-xf `binary` are refused; a changed pack
  makes `check` exit 3 and is refused at start;
- `components`, when `GOATROPE_TEST_COMPONENTS` names a directory holding them: the
  linked engine converting with the given packs in a `[[send]]`, and the real
  first-bite `mind` decoding in a `[[decode]]` as its own user;
- `networkmanager`, in an image with NetworkManager managing the wired ports:
  install takes the ports from it at once and leaves the management port alone,
  and uninstall gives them back;
- `guide`: install and check both [operator examples](docs/two-jobs.md), receive the selected
  payload over WireGuard, get a reply through the relay and verify it denies the other peer;
- the relay (ADR 0002): default deny, refusals, IP forwarding, send errors;
- `relay-filter` (#39): the relay machine's own TCP and UDP services do not answer the link at its
  link address or a proxy address, each attempt counted; the link no longer resolves the machine's
  other addresses; the declared rules still pass both ways; the link address does not answer from
  another interface; a changed table makes check exit 3 and the restarted relay puts it back;
  uninstall removes the table and restores the ARP settings;
- `relay-service` (ADR 0004 module 1): install of a relay-only declaration writes and starts the
  unit and writes no tap file; check exits 0 while it runs, 3 when it is stopped and 3 when it is
  hung (relay.health older than 10 s); a failure is restarted and a refusal is not; uninstall
  leaves only the declaration and `--purge` leaves nothing; a declaration with a tap and a relay
  installs, checks and removes both;
- `relay-tcp` (ADR 0004 module 2): TCP both ways through a rule with a half-close; a connection
  from another peer denied; `max_connections` enforced; a remote that vanishes without a FIN
  freed at the 120 s bound; link-initiated UDP and TCP flows reach the
  remote and are answered; a link address not in `sources` denied; refusals of TCP `both` and of a
  missing or off-link `sources`;
- `relay-multicast` (ADR 0004 module 3): a group stream from the link reaches two remotes; an
  unlisted source and a group not named are not forwarded; a remote's datagrams arrive on the
  link as the group with TTL 1; `/proc/net/igmp` lists the declared group on the link interface
  only, and it is left when the relay stops; on the link the relay sends only ARP, IGMP reports
  and the group datagrams;
- the relay's boundary transport: its own interface with one peer, drift and refusals;
- `proxy` (ADR 0004 module 4): an address another machine on the link holds is not taken (probes
  sent, no announcement, datagrams for its rule counted as send errors); once free it is probed,
  taken as a /32 with `noprefixroute` and announced twice, and answers ARP from the link; the
  remote's datagrams and TCP connections reach the link from it, and link machines' datagrams and
  TCP connections to it reach the remote; the kernel does
  not route to the remote; the address is removed within 180 s (+ one 2 s tick) of the peer's
  latest handshake once the peer stops, and taken back after a new probe when it returns; a
  killed relay's address is removed at the next start; SIGTERM and `systemctl stop` remove it;
  `check` and `status` report it; IP forwarding stays off throughout;
- `l2` (ADR 0004 module 6): refusals without `accept_layer2` and of bad lists; ARP, IPv4 and a
  declared EtherType crossing both ways between two link hosts, each behind its own lane end,
  over real WireGuard; an undeclared EtherType, an undeclared source MAC and a spoofed ARP sender
  dropped and counted; a 1,472-byte ping over a WireGuard MTU of 1,280 (NetBird's); a start that
  fails while making the lane removes what it made; the lane down within
  180 s and one tick of the last handshake and up again when it is fresh; check 3 when a filter,
  the GRETAP interface or the bridge is removed, and 0 once the restarted relay builds it again;
  uninstall leaves nothing;
- `deploy`, in an image with Ansible: the play from a release file. Refusals leave the machine,
  `current` and the ledger as they were; install, a second run that changes nothing, repair,
  a changed declaration, a newer release, rollback, and inline with no ping lost on a re-run;
- `units`: a full disk, HTTP redirects, the reassembly bound, default routes in other
  tables, the state backup, and the operator's own tc filters kept;
- `mirror`, in two containers joined by WireGuard (MTU 1,280): a listen tap and an inline
  tap mirror to a goatrope ERSPAN collector. Every mirrored frame arrives, 1,500-byte
  frames whole; filtered frames and frames on a port not mirrored do not; nothing reaches
  the tapped link; check 0, and 3 with the filter or the interface removed; refusals change
  nothing; uninstall restores the ports and keeps the operator's own tc filter.

`tests/arm64/run.sh 24.04|26.04` runs the same phases, except `components`,
`networkmanager` and `deploy`, in an emulated arm64 Ubuntu VM
(the Ubuntu arm64 cloud image under qemu-system-aarch64, inside a container), with an
emulated i6300esb watchdog, so `check` reads a real `/dev/watchdog0`. Emulation shows
that the arm64 packages behave as the amd64 ones; it says nothing about a Raspberry
Pi's timing or its USB adapters. In the VM the uninstall comparison covers, under
`/var/lib`, goatrope's own directories only.

Known limits the tests record: a process with `CAP_NET_RAW` sending with
`PACKET_QDISC_BYPASS` skips the listen-mode egress drop; stopping a recorder can
lose the frames still on their way to disk when the power fails; inline, those frames have
already crossed the link.

Not tested: real hardware (a Raspberry Pi, USB adapters, a passive tap), the Pi's
own watchdog, forced link speed (veth cannot be forced), recording throughput, and the phases
on two machines joined by a real NetBird mesh.

`fuzz/` fuzzes what goatrope parses from untrusted input with cargo-fuzz (libFuzzer):
`frame` (Ethernet, IPv4 and UDP frames from a tapped link, fragment reassembly included),
`arp` (ARP on the relay's link, as the address proxy reads it), `convert` (payloads for the
linked converter, with the pinned packs) and `declaration` (any text as a declaration). Each must
end without a panic. The `fuzz` workflow runs each for a minute on every pull request and for half
an hour every week, and keeps a crashing input as an artifact. Locally:
`cargo +nightly fuzz run frame` (for `convert`, `GOATROPE_FUZZ_PACKS=<the packs directory>`).

`bench`, in a container of its own after the others, measures the data paths: relay UDP
over real WireGuard, the remote mirror, and decode-and-send with a converter. It records
numbers and passes or fails nothing; [performance.md](docs/performance.md) has the method
and the results.

## Layout

| Path | Holds |
|---|---|
| `bin/goatrope` | the entry point: runs `bin/x86_64/goatrope` or `bin/aarch64/goatrope`, which `tools/build-bin.sh` builds and each release archive holds |
| `fuzz/` | the fuzz targets (cargo-fuzz) for frames, ARP, converter input and the declaration |
| `src/` | the Rust source: `lib.rs` (the library the command line and the fuzz targets use), `main.rs` (the command line); `config.rs` (the declaration), `flow.rs` (the declaration as flows, ADR 0007), `tap.rs`, `mirror.rs`, `send.rs`, `engine.rs` (the linked converter), `relay.rs`, `kpath.rs` (the relay's kernel path), `proxy.rs`, `l2.rs` (the layer-2 lane), `boundary.rs`, `nl.rs` and `link.rs` (netlink; WireGuard peers and their handshakes), `sys.rs` and `sysutil.rs`; one static binary ([ADR 0003](docs/adr/0003-goatrope-is-written-in-rust.md)) |
| `deploy/ansible/` | the play and role that install the tap from a release file |
| `examples/` | declarations with placeholder names and documentation addresses |
| `tests/netns/` | the namespace tests, their container, and `benchgen.py` (the `bench` phase's traffic generator) |
| `tools/` | `build-release.sh` (the archive and SHA256SUMS), `check-release.sh` (the release is exactly its three files) |
| `docs/` | ADRs, hardware, install card |

## License

Written by U.S. Federal government employees; public domain in the U.S., Apache
License 2.0 elsewhere. See [LICENSE](LICENSE), [NOTICE](NOTICE) and [INTENT.md](INTENT.md).
