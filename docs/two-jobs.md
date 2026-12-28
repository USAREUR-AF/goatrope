<!--
SPDX-FileCopyrightText: 2026 U.S. Federal Government (in countries where recognized)
SPDX-License-Identifier: Apache-2.0
-->

# Copy Traffic to the Mesh or Reach a Machine on the Link

Choose one job for a fresh goatrope host.

- [Copy UDP payloads to a mesh peer](#copy-udp-payloads-to-a-mesh-peer) through a switch mirror port. The original packets stay on the link.
- [Reach a UDP service from the mesh](#reach-a-udp-service-from-the-mesh) through a relay. The relay transmits on the link.

Follow steps 1 and 2 of the [install card](install-card.md) for the Ubuntu packages and release.
Run the goatrope commands from the unpacked directory. The traffic checks use Bash and Python 3.

Use an isolated test link and an existing WireGuard mesh. The goatrope host has `10.99.0.1` on `wg0`.
Its peer has `10.99.0.2`. Confirm that the peers can exchange traffic before you start.
Replace the example addresses, ports and interface names in both the declaration and the commands.

Stop if a command fails. If `check` exits 3, correct each `DIFF` before you send traffic.
Expect `result: matches the declaration` and exit 0. The peer checks below confirm delivery.

## Copy UDP Payloads to a Mesh Peer

Use a host with a watchdog device (`/dev/watchdog*`). The tap enables the systemd watchdog and checks for the device.

1. Connect the switch mirror output to the dedicated port `tp0`. Keep management on `eth0`.
   Leave `tp0` without an IP address. Mirror the traffic from `192.0.2.10` to `192.0.2.20`.
2. Check that `ip route get 10.99.0.2` shows `wg0`.
3. Save this declaration as `goatrope.toml`. The recorder rotates through four 5 MB files.
   The peer receives the selected UDP payloads. For complete Ethernet frames, see [remote mirrors](../README.md#remote-mirror).

```toml
schema = 1

[tap]
mode = "listen"
source = "mirror-port"
ports = ["tp0"]
management = "eth0"

[tap.record]
ports = ["tp0"]
filter = "udp dst port 5000"
file_mb = 5
files = 4

[[send]]
name = "copy"
port = "tp0"
match = { protocol = "udp", src = "192.0.2.10", dst = "192.0.2.20", dst_port = 5000 }
to = ["udp://10.99.0.2:9101"]
```

4. Install the tap on the goatrope host.

```sh
./bin/goatrope validate --config goatrope.toml
sudo ./bin/goatrope install --config goatrope.toml
sudo goatrope check
```

5. On the mesh peer, start a receiver for one datagram.

```sh
python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind(("10.99.0.2", 9101))
    s.settimeout(30)
    data, sender = s.recvfrom(1024)
    print(sender[0], data)
PY
```

6. Within 30 seconds, send a sample from `192.0.2.10` on the original link.

```sh
bash -c 'printf copy-ok > /dev/udp/192.0.2.20/5000'
```

The peer must print `10.99.0.1 b'copy-ok'`. If it times out, check the mirror source and the counters in `sudo goatrope status`.

## Reach a UDP Service From the Mesh

Keep management on a separate interface. The [relay filter](../README.md#relay) blocks new SSH connections from the link.
Install the filter tools on the relay host with `sudo apt-get install -y nftables`.

1. Connect `r0` to a normal switch port on the target network. Assign the static address `192.0.2.50/24` to `r0`.
2. Keep IPv4 and IPv6 forwarding off on both interfaces, in the host defaults and globally for IPv6 (`net.ipv6.conf.all.forwarding = 0`). Disable IPv6 on `r0` for this IPv4 example.
   Check that the WireGuard peer on `wg0` has only `10.99.0.2/32` in its allowed IPs.
3. Save this declaration as `goatrope.toml`. The peer sends to the relay, which contacts `192.0.2.2`.
   The `both` rule permits replies from that target.

```toml
schema = 1

[relay]
remote_interface = "wg0"
link_interface = "r0"
link_address = "192.0.2.50/24"

[[relay.allow]]
direction = "both"
protocol = "udp"
remote = "10.99.0.2"
listen_port = 7000
target = "192.0.2.2"
target_port = 7000
```

4. Install the relay on the goatrope host.

```sh
./bin/goatrope validate --config goatrope.toml
sudo ./bin/goatrope install --config goatrope.toml
sudo goatrope check
```

5. On the test target `192.0.2.2`, check that UDP port 7000 is free. Start this service for one reply.

```sh
python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind(("192.0.2.2", 7000))
    s.settimeout(30)
    data, sender = s.recvfrom(1024)
    if sender[0] == "192.0.2.50" and data == b"relay-ok":
        s.sendto(data, sender)
PY
```

6. Within 30 seconds, send a request from the mesh peer.

```sh
python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(5)
    s.connect(("10.99.0.1", 7000))
    s.send(b"relay-ok")
    print(s.recv(1024))
PY
```

The peer must print `b'relay-ok'`. If it times out, check the peer address and the relay counters in `sudo goatrope status`.

The `guide` phase in `tests/netns/run.sh` uses these declarations in Linux network namespaces.
It checks delivery and rejection of an unlisted peer. A file stands in for the watchdog.
These checks do not measure a physical switch or tap.
