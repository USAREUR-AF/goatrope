# Changelog

## 0.4.2 (2026-12-07)

- tap, inline: deploy waits, up to 30 s, until the bridge is up and every port in it forwards
  (state 3) before it verifies. It returned once the ports were in the bridge, before
  `goatrope record` raised the bridge, so verify read the bridge down and its ports in state 0
  and deploy exited 3 on a correct machine. Deploy says when the ports did not settle in time.

## 0.4.1 (2026-12-05)

- tap: tcpdump runs in immediate mode, so each frame reaches the recorder as the kernel captures
  it. Without it libpcap handed frames over in blocks up to a second late, and a power cut lost
  the frames an inline tap had forwarded in that second: 30 frames at 50 per second in a VM
  power cycle on 0.4.0.

## 0.4.0 (2026-12-05)

- tap: a power cut no longer costs the recording made before it (ADR 0008). tcpdump captures
  and hands each frame to `goatrope record`, which writes the ring: a start, after a power cut
  too, opens a new file numbered after the highest one present (`<port>.pcap00000123`) and
  removes the oldest beyond `files`. tcpdump's own ring started again at its first file on every
  start and truncated it. Frames are synced to disk as soon as they are written, one sync per
  batch; tcpdump's writer buffered and never synced. Files named by earlier versions
  (`<port>.pcap0`...) are part of the ring and go oldest first.
- tap, inline: the link forwards only while it is recorded. The bridge stays down at boot
  (`ActivationPolicy=manual`), goes up once the ring file is open and tcpdump listens, and goes
  down whenever the recorder ends, after a crash or a kill too (`ExecStopPost=goatrope record
  --stopped`). With `always-up` the bridge forwarded for about 5 s after boot before the
  recorder started, and those frames were never recorded.

## 0.3.0 (2026-11-29)

- relay: each layer-2 lane is supervised on its own (ADR 0007 step 4, #54). A lane that drifts
  from the declaration (a filter, its bridge or its GRETAP interface removed) is closed alone and
  built again after the start checks; the relay is not restarted and its rules keep forwarding. A
  lane that cannot be built again stays closed, its flow record says `refused` and why, and it is
  retried every 10 s. The record counts rebuilds (`goatrope.rebuilds`). Namespace phase `l2`.
- relay TCP: a rule's listening socket has a socket filter that passes only SYNs from the rule's
  `remote` or `sources`, so any other sender gets no SYN-ACK and cannot tell the port is open
  (#48). `relay.health` and the rule's flow record count the refused segments as
  `listener_drops`; the relay's own check after accept stays as a second layer. Namespace phase
  `relay-tcp`: 3 of 3 attempts from another peer, and 3 of 3 from an unlisted link address, got no
  SYN-ACK.
- decode-and-send route guard (#43): a destination is resolved once and the checked address is
  the one used. UDP and TCP sockets are bound to the device the route left by and checked again
  every 2 s; a route added later through a tap port or the inline bridge makes the sends fail and
  be counted. Each HTTP request resolves once and connects only to that checked address. Namespace
  phase `send`: with a route to a sending destination through the inline bridge, 0 datagrams
  reached the link and 99 attempts were counted as errors; sending resumed when it was removed.
- relay: a refusal or stop for IP forwarding names the host's default when it is on (`ipv4 on wt0,
  as net.ipv4.conf.default.forwarding = 1`) and the fix: set `net.ipv4.conf.default.forwarding`
  and `net.ipv6.conf.default.forwarding` to 0. A new interface takes the default, and NetBird keeps
  it, so on a host where the default is 1 `wt0` comes back with forwarding on after each NetBird
  restart. New `check` item `relay-forwarding-default`; the README lists both defaults at 0 as a
  relay requirement. goatrope does not change the defaults.
- tests/mesh: every phase on two machines joined by a real NetBird mesh (`tests/mesh/lab.sh`: two
  KVM machines and a self-hosted NetBird 0.70.4, `wt0` MTU 1,280, P2P), on main at d490104, 129 of
  129 results: relay 7, relay-tcp 5, proxy 8, service 8, mirror 17 (encap gre) and 17 (encap
  udp), l2 15 and 15, policy 3, policy-mirror 9 and 9, policy-lane 6 and 6, kernel 4; and
  multicast 7 on main at e2af877. Under a
  NetBird policy of UDP and TCP only, encap gre carries 0 of 50 mirrored frames and 0 of 10 lane
  pings, and encap udp 50 of 50 and 10 of 10 (docs/mesh-validation.md).
- relay: why it refused (exit 2) or stopped (exit 1) is written to `relay.health` before it exits;
  `check` item `relay-health` and `status` show it, for example `refused 12 s ago: IP forwarding
  is on (ipv4 on r0): ...`, instead of `absent` (#46).
- decode-and-send captures through a TPACKET_V2 ring of frame slots (`capture_mb`, default 16 MiB:
  8,192 frames), so a stall or a busy machine loses nothing until the ring is full; what the
  kernel still drops is counted (`capture_dropped`). Each destination has its own queue and
  thread: a slow destination drops its own messages, counted, and stalls neither the capture nor
  the others. Errors are printed at most once every 10 s per destination. The heartbeat and
  `status` show the counts. Namespace phase `send-capture`; the `linked-engine` phase checks the
  count and the conversion time apart. In the flow model each send flow's limits carry
  `capture_mb` and the queue bound, and its health record gives each destination's sent count
  and, under `goatrope`, `capture_dropped`, `capture_truncated` and `queue_dropped` per destination.
  Fixes #45.
- `encap = "gre" | "udp"`, required, no default, on `[[tap.mirror]]` and `[[relay.l2]]`, and
  optional on `[tap.erspan]`, where it defaults to `"gre"`, so a 0.2.0 declaration is unchanged (ADR
  0004, Amendment: encapsulation): `"udp"` carries the same GRE packet in UDP to `udp_port` (Foo-
  over-UDP), so the remote mirror and the layer-2 lane cross a mesh policy that allows UDP but not
  every protocol. `check` reports each encapsulation and open port; install refuses when the `fou`
  module cannot be loaded. Namespace phases `mirror-udp` (with its collector steps) and `l2-udp`.
- relay: a rule's or proxy's `remote`, or a lane's `peer`, whose WireGuard peer is allowed more than
  that one address (a routing peer) is refused at start and stops a running relay, since any
  machine behind that peer could send as it; `accept_routed_remote = true` on a rule accepts it,
  and `status` marks it, and the rule's flow carries the acceptance `routed_remote` (in schema 2,
  `accept = ["routed_remote"]` on the flow) (#41). Namespace phase `relay-routed`.
- flow model, step 3 (ADR 0007): schema 2, the declaration written as flows (`[tap]` for the ports,
  `[transport.<name>]`, `[link]`, `[[flow]]`). A schema 2 file is translated into the schema 1
  tables and validated by the same code, and a refusal names its flow. `goatrope validate --flows`
  prints any declaration in schema 2; every example reads back as the same flows.
- relay kernel path (ADR 0006), opt-in (`kernel_path = true`): a tc program on the WireGuard
  interface's ingress, built by goatrope as BPF instructions (no object file, no new dependency),
  forwards the well-formed datagrams of UDP `remote-to-link` rules to the link with
  `bpf_redirect_neigh`; everything else stays in user space. It bypasses netfilter, so the relay
  refuses it while netfilter has rules for these interfaces (a wildcard such as `wg*` counts)
  unless `kernel_path_bypasses_netfilter = true`, and detaches it within 2 s when such a rule
  appears while it runs. No filter outlives the relay: removed before start,
  on exit, by the unit's `ExecStopPost` (`goatrope relay-kernel-off`, no declaration needed) and
  by `uninstall`; `check` compares what is attached with the declaration. `CAP_BPF` is dropped
  once attached. Namespace phase `relay-kernel`.
- flow model, step 2 (ADR 0007): each relay rule, layer-2 lane and `[[send]]` writes a health record
  every 2 s with goat's link-health fields (state, messages in, converted, failed, sent per
  destination, last message, last error, summary); `goatrope flows [--json]` lists the flows and
  prints the declared-link manifest; `check` has a `flow:<name>:health` item per flow and `status`
  a block per flow. A refused relay start writes the refusal into each record.
- flow model, step 1 (ADR 0007): `src/flow.rs` holds the one `Flow` type (source, destinations,
  filter, transform, carriage, replies, limits, acceptances) with named transports and the link
  side, and translates every schema 1 table into flows with unique names. The roles still run
  from the tables; behavior is unchanged. The `declaration` fuzz target translates every
  declaration it accepts.
- ADR 0007, Accepted: one flow model. The eight declaration tables become shorthands for a flow
  (source, destination, filter, transform, carriage); schema 1 stays accepted through 1.x; `check`
  and `status` report per flow; each flow writes a health record with goat's link-health fields.
  Designed, not built.
- fuzzing (#44): cargo-fuzz targets for frames from a tapped link (with fragment reassembly), ARP
  on the relay's link, the linked converter's input and the declaration; a `fuzz` workflow runs
  each for a minute on every pull request and half an hour weekly. goatrope is now a library
  (`src/lib.rs`) with the command line on top (`src/main.rs`), so the targets call the same code.
- relay: from the link, the relay machine admits only replies and the `link-to-remote` rules'
  ports at its link and proxy addresses; everything else to the machine is dropped and counted,
  and nothing addressed to those addresses is admitted from another interface (an nftables table
  `inet goatrope_relay`). `arp_ignore = 1` and `arp_announce = 2` on the link interface. `check`
  (`relay-link-filter`, `relay-arp:*`), `status` and `uninstall` cover them. Fixes #39. Namespace
  phase `relay-filter`.
- decode-and-send runs as a dynamic user of its own (`goatrope-send`), not root, with
  `CAP_NET_RAW` only and a hardened unit (read-only system, no access to root-only files, a system
  call filter, restricted address families). File destinations must be under
  `/var/lib/goatrope/send/`, its only writable directory. Fixes #40.
- check: a listen port's egress drop is judged by what the first egress filter does (the only
  filter at the lowest pref, a matchall on every protocol that drops), not by words in `tc`'s
  output; a pass filter ahead of the drop makes check exit 3. Fixes #42.
- relay: it follows its interfaces. One that is not there is waited for, at start and after a
  restart, and is never a refusal: a relay that starts before the mesh client, or outlives a mesh
  outage of any length, starts forwarding once the interface is back. One that vanishes, or comes
  back under a new index (a NetBird restart or upgrade makes `wt0` again; a USB adapter is plugged
  in again), stops the relay (exit 1) so the service starts it again on the interface as it is;
  before, the relay kept running and forwarded nothing. `relay.health` records the bound indexes,
  and `check` item `relay-interfaces` exits 3 on a mismatch or while it waits. Namespace phase
  `relay-recreate`; found on a real NetBird mesh.
- layer-2 lane (ADR 0004 module 6): `[[relay.l2]]` bridges one dedicated port with a GRETAP
  interface to one mesh peer, only with `accept_layer2 = true`. tc flower passes only the declared
  EtherTypes, and from the tunnel only the declared source MACs (ARP only with a matching sender
  address); everything else is dropped and counted. The GRETAP interface follows the peer's
  WireGuard handshake (down after 180 s) and carries 1,500-byte frames over a WireGuard MTU as
  low as NetBird's 1,280. A start that fails while making a lane leaves none of it behind. The
  relay's IP forwarding check covers the lane's interfaces. `check`, `status` and `uninstall`
  cover it; `goatrope l2 down` closes every lane and runs when the relay unit stops. Namespace
  phase `l2`; also run in the emulated arm64 VM.
- ADR 0006 (Proposed): the data path of each role. Relay UDP is batched in user space
  (`recvmmsg`/`sendmmsg`, 64 datagrams a call, no busy polling) behind one internal interface,
  with a per-rule `receive_buffer_kb` (default 8,192), and a kernel path for relay UDP (above).
  Datagrams above the tunnel MTU
  are relayed as fragments; `relay.health` counts this machine's reassembly failures.
  Namespace phase `fragments`.
- decode-and-send converts only with the goat-transformers engine linked into goatrope (0.8.0,
  commit `37d2430`): packs loaded once and pinned by `packs_sha256`; `goatrope packs-digest`
  prints it. A `convert` naming a goat-xf `binary` is refused. One conversion takes 1 ms or less
  (p99 115 µs over 10,000 messages on amd64, asserted by namespace phase `linked-engine`); the
  send heartbeat and `status` report each conversion's count, p50, p99 and maximum, and the
  pack load's time and memory. Fixes #29.
- docs: the README's role and feature tables give each part of the relay its status on `main`;
  docs/related-work.md compares ZeroTier 1.14.2 with goatrope on a WireGuard mesh, job by job;
  the landing page shows the relay's parts and the measured rates.
- tests: `tests/arm64/run.sh` takes `GOATROPE_ARM64_CONTAINER` (the VM's container name, so two VMs
  can share a host) and `GOATROPE_ARM64_PHASES` (only the named phases, with no reboot). The
  `boundary` phase keeps the boundary point down while it changes the peer's endpoint, so
  WireGuard roaming cannot undo the change before the relay starts.
- source: the WireGuard handshake helpers are in `src/nl.rs` and the relay's stop-signal flag in
  `src/sys.rs`, shared by the address proxy, the layer-2 lane and the relay loop.
- tests: `tests/netns/run.sh` and `tests/arm64/run.sh` name their images by a hash of the
  Dockerfile (`goatrope-netns-<hash>`, `goatrope-qemu-arm64-<hash>`), so runs from trees whose
  Dockerfiles differ no longer overwrite each other's image on a shared host.
- namespace phase `bench` and docs/performance.md: the sustained rate of relay UDP over WireGuard
  (64, 512 and 1,400-byte payloads, loss under 0.1 %, added latency), of the remote mirror
  (frames with none lost at the collector) and of decode-and-send with a converter run once per
  message. Measurements only; run.sh runs it in its own container.
- relay address proxy (ADR 0004 module 4): `[[relay.proxy]]` gives a remote machine an IPv4 address
  of its own on the link, and a rule's `link_address` (any protocol or direction) uses it there. The
  relay adds it as a /32 (`noprefixroute`) only after an RFC 5227 ARP probe finds no other holder,
  announces it, holds it while the remote's WireGuard peer has a handshake younger than 180 s, and
  removes it when the handshake is stale, another machine claims it, or the relay stops. `check`,
  `status` and `relay.health` report it. Namespace phase `proxy`.
- relay multicast (ADR 0004 module 3): a remote-to-link rule may send to a group on the link
  (`IP_MULTICAST_IF` on the link interface, `ttl` default 1, loop off); a link-to-remote rule
  with `group` joins it on the link interface only and sends each datagram from a listed source,
  as unicast, to every listed `remote`. Groups in 224.0.0.0/24 and IPv6 groups are refused.
  Namespace phase `relay-multicast`.
- relay TCP and link-initiated traffic (ADR 0004 module 2): `protocol = "tcp"` rules (accepted only
  from the rule's remote, a connection opened from the link address, copied both ways with
  half-close, `max_connections`, default 64); `direction = "link-to-remote"` for UDP and TCP, with a
  required `sources` list and `remote_port`; `both` refused for TCP. A dead peer frees its slot
  within 2 minutes (keepalive 60 s idle, 6 probes 10 s apart, and `TCP_USER_TIMEOUT` 120 s);
  `TCP_NODELAY` on both sockets. relay.health counts connections, bytes each way, denials and
  broken connections per rule. Namespace phase `relay-tcp`.
- relay service (ADR 0004 module 1): `goatrope install` writes and starts `goatrope-relay.service`
  for a declaration with `[relay]`, which may now be the only role; a refusal is not restarted.
  `check` reads the unit and the age of `relay.health` (stale after 10 s); `status` shows the rules
  and counters; `uninstall` removes the unit, `relay.health` and a boundary interface. `wip` is no
  longer required (`wip = true` is accepted and does nothing). Namespace phase `relay-service`.
- remote mirror (ADR 0004 module 5): `[[tap.mirror]]` sends whole frames from tap ports, through
  tc `mirred` and an optional BPF filter, to a collector as ERSPAN type II over the mesh; outer
  packets may be fragmented, so 1,500-byte frames cross a 1,280-byte mesh MTU. Phase `mirror`
  (two containers over WireGuard), on 24.04 and 26.04: 160 of 160 mirrored frames arrived, 50 of
  50 at 1,514 bytes; 0 of 40 filtered or unmirrored frames; 0 frames on the tapped link.
- listen source `erspan`: the interface no longer checks the receive sequence, so a sender that
  restarts is recorded (before: every frame dropped until its count passed the old one); its MTU
  is fixed at 9,000, so over an underlay below 1,280 (a mesh) it keeps IPv6 settings that are
  turned off and checked.
- ADR 0004 (Accepted): the relay reaches 1.0 in six modules: a service, TCP and link-initiated
  traffic, multicast, an address proxy, a remote mirror over ERSPAN, and an opt-in layer-2 lane.

## 0.2.0 (2026-11-25)

- listen source `erspan`: goatrope makes an `erspan` interface for one declared mirror session
  arriving on an underlay address, and records and decodes from it (ADR 0003 step 5).
- goatrope is one static Rust binary for amd64 and arm64 (ADR 0003): the declaration,
  commands, exit codes, installed files and state file are unchanged, and a machine installed
  by 0.1.0 is checked, upgraded and removed by this release. The release archive holds both
  binaries and `bin/goatrope`, which runs the one for the machine.
- relay boundary transport: keys and the peer are set through netlink; the `wg` tool is not needed.
- ADR 0003 (Accepted): goatrope is written in Rust; the declaration, commands, exit codes,
  release shape and namespace tests stay as they are.
- landing page (site/) and its Pages workflow.
- relay: `transport = "mesh"` (default) uses the site's existing WireGuard mesh and creates no tunnel;
  `transport = "boundary"` reaches a site outside the deployment through a dedicated WireGuard
  interface with exactly one peer, the declared boundary point, checked at start and while running.
- `goatrope boundary key|sheet|up|check|down`.

## 0.1.0 (2026-11-24)

- tap: inline and listen modes; install, status, check (exit 0 / 3), uninstall.
- decode-and-send: UDP, TCP, HTTP and file destinations; pinned goat-transformers
  convert; pinned first-bite decoder unit.
- relay: WIP fixed-port UDP forwarder through WireGuard (ADR 0002).
- release: exactly the archive, SHA256SUMS and SHA256SUMS.cosign-bundle, signed keylessly at the tag.
- deploy: `goatrope deploy` and an Ansible play that installs the tap from a verified release file.
- network-namespace tests on Ubuntu 24.04 and 26.04; the same tests in an emulated
  arm64 VM (`tests/arm64/run.sh`); NetworkManager and the real goat-xf and mind
  binaries in their own phases.
