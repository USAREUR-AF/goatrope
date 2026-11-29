#!/usr/bin/python3 -I
# SPDX-FileCopyrightText: 2026 U.S. Federal Government (in countries where recognized)
# SPDX-License-Identifier: Apache-2.0
"""goatrope over a real NetBird mesh: two machines, kernel WireGuard (wt0), a self-hosted
NetBird control plane (tests/mesh/lab.sh makes the lab).

Runs as root on machine a, the relay machine. Machine b is the remote machine, reached over
SSH on the lab's underlay; its mesh address is each rule's `remote`. The link is a namespace
on machine a (linkhost, 192.0.2.2 and .3 on l0), joined to the relay's interface r0
(192.0.2.50/24) by a veth pair, as in tests/netns.

  sudo python3 -I tests/mesh/test_mesh.py <phase>...      phases: relay relay-tcp proxy service mirror l2 policy multicast kernel bench
  sudo python3 -I tests/mesh/test_mesh.py --b <step> <a> <b>   a step machine a runs on machine b

Each phase prints one line per assertion (ok / not ok) or measurement (bench) and the run
ends non-zero when any assertion failed. The helpers are tests/netns/test_tap.py's.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "netns"))
# the lab VMs' management interface: the user-mode NIC the SSH session arrives on
os.environ.setdefault("GOATROPE_TEST_MGMT", "enp0s2")
import test_tap as T  # noqa: E402

# ---------------------------------------------------------------- helpers of its own, so it runs on any module's tree

BENCH_SECONDS = float(os.environ.get("GOATROPE_BENCH_SECONDS", "2"))
BENCHGEN = os.path.join(os.path.dirname(HERE), "netns", "benchgen.py")
_RUN = [1000]


def wait_for(cond, timeout: float, step: float = 0.5) -> float | None:
    """Seconds until cond() held; None on timeout."""
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        if cond():
            return time.monotonic() - t0
        time.sleep(step)
    return None


def next_run() -> int:
    _RUN[0] += 1
    return _RUN[0]


def fmt(n) -> str:
    return f"{int(round(n)):,}"


def gen(ns: str, *args) -> dict:
    p = subprocess.run((["ip", "netns", "exec", ns] if ns else []) + [sys.executable, "-I", BENCHGEN] + [str(a) for a in args],
                       capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"benchgen {args[0]}: {p.stderr.strip()[-300:]}")
    return json.loads(p.stdout.strip().splitlines()[-1])


def bench(name: str, detail: str, values: dict) -> None:
    """A measurement: printed and recorded, never a pass or a failure."""
    print(f"bench - {name}  [{detail}]", flush=True)
    T.RESULTS.append({"result": "bench", "name": name, "detail": detail, "values": values})


B_UNDERLAY = os.environ.get("GOATROPE_MESH_B", "198.51.100.12")
B_KEY = os.environ.get("GOATROPE_MESH_KEY", "/home/ubuntu/.ssh/lab")
WT = "wt0"
TOOLS = "/tmp/gr-mesh"  # on machine b


def b(cmd: str, check: bool = True, timeout: float = 300) -> subprocess.CompletedProcess:
    """A command as root on machine b."""
    p = subprocess.run(["ssh", "-i", B_KEY, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                        "-o", "LogLevel=ERROR", f"ubuntu@{B_UNDERLAY}", "sudo", "sh", "-c", json.dumps(cmd)],
                       capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"b: {cmd}: {p.returncode}\n{p.stdout}\n{p.stderr}")
    return p


def b_bg(cmd: str) -> subprocess.Popen:
    return subprocess.Popen(["ssh", "-i", B_KEY, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                             "-o", "LogLevel=ERROR", f"ubuntu@{B_UNDERLAY}", "sudo", "sh", "-c", json.dumps(cmd)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def wt_addr(out: str) -> str:
    """The IPv4 address in `ip -o -4 addr show` output."""
    w = out.split()
    return w[w.index("inet") + 1].split("/")[0]


A_IP = ""
B_IP = ""


def setup() -> None:
    global A_IP, B_IP
    A_IP = wt_addr(T.sh(f"ip -o -4 addr show dev {WT}").stdout)
    B_IP = wt_addr(b(f"ip -o -4 addr show dev {WT}").stdout)
    b(f"mkdir -p {TOOLS}")
    for f in ("benchgen.py",):
        if not os.path.exists(os.path.join(os.path.dirname(HERE), "netns", f)):
            continue
        with open(os.path.join(os.path.dirname(HERE), "netns", f)) as src:
            subprocess.run(["ssh", "-i", B_KEY, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                            "-o", "LogLevel=ERROR", f"ubuntu@{B_UNDERLAY}", f"sudo tee {TOOLS}/{f} >/dev/null"],
                           input=src.read(), text=True, check=True)
    with open(f"{TOOLS}-tool.py", "w") as f:
        f.write(TOOL)
    subprocess.run(["ssh", "-i", B_KEY, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                    "-o", "LogLevel=ERROR", f"ubuntu@{B_UNDERLAY}", f"sudo tee {TOOLS}/tool.py >/dev/null"],
                   input=TOOL, text=True, check=True)
    nb = T.sh("netbird version", check=False).stdout.strip()
    print(f"# mesh: a {A_IP} (relay), b {B_IP} (remote) on {WT}; NetBird {nb}; kernel {os.uname().release}; "
          f"path {path_kind()}", flush=True)


def path_kind() -> str:
    out = T.sh("netbird status -d", check=False).stdout
    kinds = [ln.split(":", 1)[1].strip() for ln in out.splitlines() if "Connection type" in ln]
    return ", ".join(kinds) or "unknown"


def topo_link() -> None:
    """The link: namespace linkhost (192.0.2.2 and .3 on l0) and the relay's r0 (192.0.2.50/24)."""
    T.sh("ip netns del linkhost", check=False)
    T.sh("ip link del r0", check=False)
    T.sh("ip netns add linkhost && ip -n linkhost link set lo up")
    T.sh("ip link add r0 type veth peer name l0 && ip link set l0 netns linkhost")
    T.sh("sysctl -qw net.ipv6.conf.r0.disable_ipv6=1")
    T.sh("ip addr add 192.0.2.50/24 dev r0 && ip link set r0 up")
    T.sh("ip -n linkhost addr add 192.0.2.2/24 dev l0 && ip -n linkhost addr add 192.0.2.3/24 dev l0 && ip -n linkhost link set l0 up")


def forwarding() -> list[str]:
    keys = [f"net.ipv4.conf.{WT}.forwarding", "net.ipv4.conf.r0.forwarding", "net.ipv6.conf.all.forwarding"]
    return [k for k in keys if T.sh(f"sysctl -n {k}", check=False).stdout.strip() != "0"]


# On either machine: echo servers, a UDP or TCP client that counts echoes, and a held connection.
#   serve-udp <addr> <port> [log]     echo datagrams; with a log, one JSON line [port, data, source] each
#   serve-tcp <addr> <port> [log]     echo connections; with a log, one JSON line [port, "tcp", peer] each
#   udp <src> <dst> <port> <n> <tag> [dev]   n datagrams; prints how many came back from dst:port
#   tcp <src> <dst> <port> <n> <tag> [dev]   n connections; prints how many echoed
#   hold <src> <dst> <port> <seconds>        open n connections at once and hold them; prints how many opened
#   inject <ifname> <n> <tag> <src mac> <ethertype>   n broadcast frames of that EtherType, tagged
TOOL = r'''
import json, select, socket, sys, threading, time
mode = sys.argv[1]
def dev_bind(s, src, dev):
    if dev: s.setsockopt(socket.SOL_SOCKET, 25, dev.encode())
    s.bind((src, 0))
def log_line(log, row):
    if log:
        with open(log, "a") as f: f.write(json.dumps(row) + "\n")
if mode == "serve-udp":
    addr, port, log = sys.argv[2], int(sys.argv[3]), (sys.argv[4] if len(sys.argv) > 4 else "")
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((addr, port))
    while True:
        d, a = u.recvfrom(65535); log_line(log, [port, d.decode(errors="replace"), a[0]]); u.sendto(b"reply-" + d, a)
elif mode == "serve-tcp":
    addr, port, log = sys.argv[2], int(sys.argv[3]), (sys.argv[4] if len(sys.argv) > 4 else "")
    l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind((addr, port)); l.listen(64)
    def one(c, a):
        log_line(log, [port, "tcp", a[0]])
        try:
            while True:
                d = c.recv(65535)
                if not d: break
                c.sendall(d)
        except OSError: pass
        c.close()
    while True:
        c, a = l.accept(); threading.Thread(target=one, args=(c, a), daemon=True).start()
elif mode == "udp":
    src, dst, port, n, tag = sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); dev_bind(s, src, sys.argv[7] if len(sys.argv) > 7 else ""); s.settimeout(0.5)
    got = 0
    for i in range(n):
        m = f"{tag}{i}".encode(); s.sendto(m, (dst, port))
        try:
            d, a = s.recvfrom(65535); got += d.endswith(m) and a == (dst, port)
        except socket.timeout: pass
    print(got)
elif mode == "tcp":
    src, dst, port, n, tag = sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
    got = 0
    for i in range(n):
        try:
            s = socket.socket(); dev_bind(s, src, sys.argv[7] if len(sys.argv) > 7 else ""); s.settimeout(3)
            s.connect((dst, port)); m = f"{tag}{i}".encode(); s.sendall(m)
            got += s.recv(65535) == m; s.close()
        except OSError: pass
    print(got)
elif mode == "inject":
    ifname, n, tag, src, et = sys.argv[2], int(sys.argv[3]), sys.argv[4].encode(), bytes.fromhex(sys.argv[5].replace(":", "")), int(sys.argv[6], 16)
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind((ifname, 0))
    for i in range(n):
        s.send(b"\xff" * 6 + src + et.to_bytes(2, "big") + b"GTROPE" + tag + i.to_bytes(4, "big") + b"z" * 40); time.sleep(0.002)
    print(n)
elif mode == "hold":
    src, dst, port, n, secs = sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]), float(sys.argv[6])
    open_ = []
    for i in range(n):
        try:
            s = socket.socket(); s.bind((src, 0)); s.settimeout(3); s.connect((dst, port)); s.sendall(b"x")
            if s.recv(10) == b"x": open_.append(s)
        except OSError: pass
    print(len(open_), flush=True); time.sleep(secs)
'''


def tool_a(ns: str, *args: str, bg: bool = False):
    argv = (["ip", "netns", "exec", ns] if ns else []) + [sys.executable, "-I", f"{TOOLS}-tool.py", *args]
    if bg:
        return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    p = subprocess.run(argv, capture_output=True, text=True, timeout=200)
    return int((p.stdout.strip() or "0").splitlines()[-1])


def tool_b(*args: str, bg: bool = False):
    cmd = f"python3 -I {TOOLS}/tool.py " + " ".join(args)
    if bg:
        return b_bg(cmd)
    return int((b(cmd, check=False).stdout.strip() or "0").splitlines()[-1])


def relay_decl(rules: str, extra: str = "") -> str:
    return f"""schema = 1
[relay]
remote_interface = "{WT}"
link_interface = "r0"
link_address = "192.0.2.50/24"
allow = [
{rules}
]
{extra}"""


def start_relay() -> subprocess.Popen:
    p = subprocess.Popen(T.GR + ["relay", "--config", T.CFG], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(2)
    return p


def stop_relay(p: subprocess.Popen) -> str:
    p.terminate()
    try:
        return p.communicate(timeout=15)[0]
    except subprocess.TimeoutExpired:
        p.kill()
        return p.communicate()[0]


def health() -> dict:
    try:
        return json.load(open("/var/lib/goatrope/relay.health"))
    except (OSError, ValueError):
        return {}


def rule_row(port: int, proto: str = "udp") -> dict:
    return next((r for r in health().get("rules", []) if r["listen_port"] == port and r.get("protocol", "udp") == proto), {})


def received(log: str, tag: str) -> list:
    try:
        return [x for x in (json.loads(ln) for ln in open(log)) if str(x[1]).startswith(tag)]
    except OSError:
        return []


# ---------------------------------------------------------------- relay: UDP rules over the mesh

def phase_relay() -> None:
    topo_link()
    log = f"{T.WORK}/mesh-rx.jsonl"
    open(log, "w").close()
    srv = [tool_a("linkhost", "serve-udp", "192.0.2.2", "7000", log, bg=True),
           tool_a("linkhost", "serve-udp", "192.0.2.2", "7002", log, bg=True),
           tool_a("linkhost", "serve-udp", "192.0.2.2", "7001", log, bg=True)]
    T.write_cfg(relay_decl(
        f'  {{ direction = "both", protocol = "udp", remote = "{B_IP}", listen_port = 7000, target = "192.0.2.2", target_port = 7000 }},\n'
        f'  {{ direction = "remote-to-link", protocol = "udp", remote = "{B_IP}", listen_port = 7002, target = "192.0.2.2", target_port = 7002 }},'))
    cap = T.Capture("linkhost", "l0", "mesh-relay")
    relay = start_relay()
    rep = tool_b("udp", B_IP, A_IP, "7000", "50", "both", WT)
    tool_b("udp", B_IP, A_IP, "7002", "20", "oneway", WT)
    tool_b("udp", B_IP, A_IP, "7001", "10", "unlisted", WT)
    time.sleep(1)
    out = stop_relay(relay)
    frames = cap.stop()
    both = received(log, "both")
    T.result(len(both) == 50 and all(x[2] == "192.0.2.50" for x in both),
             "mesh relay: datagrams from the remote over wt0 reach the target, from the relay's address", f"{len(both)} of 50")
    T.result(rep == 50, "mesh relay: the target's replies return to the remote over wt0 (direction both)", f"{rep} of 50")
    T.result(len(received(log, "oneway")) == 20, "mesh relay: a one-way rule forwards", f"{len(received(log, 'oneway'))} of 20")
    T.result(not received(log, "unlisted"), "mesh relay: a port with no rule forwards nothing", f"{len(received(log, 'unlisted'))}")
    bad = [f[:40].hex() for f in frames if f[12:14] != b"\x08\x06" and not (
        f[12:14] == b"\x08\x00" and f[23] == 17 and f[26:30] == bytes([192, 0, 2, 50]) and f[30:34] == bytes([192, 0, 2, 2]))]
    T.result(not bad, "mesh relay: on the link, only ARP and the allowed datagrams were sent", f"{len(frames)} frames, {len(bad)} other")
    # a rule whose remote is another mesh address: the remote machine's datagrams are denied and counted
    T.write_cfg(relay_decl(
        '  { direction = "both", protocol = "udp", remote = "100.64.0.99", listen_port = 7000, target = "192.0.2.2", target_port = 7000 },'))
    relay = start_relay()
    tool_b("udp", B_IP, A_IP, "7000", "10", "wrongpeer", WT)
    time.sleep(2.5)
    denied = rule_row(7000).get("denied", 0)
    stop_relay(relay)
    T.result(not received(log, "wrongpeer") and denied == 10, "mesh relay: a mesh peer that is not the rule's remote is denied",
             f"{len(received(log, 'wrongpeer'))} reached the link, denied {denied} of 10")
    for s in srv:
        s.kill()
    T.result(not forwarding(), "mesh relay: IP forwarding off on wt0 and r0 (NetBird does not turn it on)", ", ".join(forwarding()))
    _ = out


# ---------------------------------------------------------------- relay: multicast (ADR 0004 module 3) over the mesh

def phase_multicast() -> None:
    """A group stream from the link reaches the remote over wt0; the remote's datagrams arrive on the link as a group."""
    if not hasattr(T, "MC_RECEIVER"):
        T.result(None, "mesh multicast: not run (this tree has no multicast)")
        return
    topo_link()
    T.sh("sysctl -qw net.ipv4.conf.r0.forwarding=0")
    rcv = f"{T.WORK}/mc-receiver.py"
    for path, text in ((rcv, T.MC_RECEIVER), (f"{T.WORK}/mc-sender.py", T.MC_SENDER)):
        with open(path, "w") as f:
            f.write(text)
    subprocess.run(["ssh", "-i", B_KEY, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                    "-o", "LogLevel=ERROR", f"ubuntu@{B_UNDERLAY}", f"sudo tee {TOOLS}/mc-receiver.py >/dev/null"],
                   input=T.MC_RECEIVER, text=True, check=True)
    T.write_cfg(relay_decl(
        f'  {{ direction = "link-to-remote", protocol = "udp", group = "239.1.2.3", remote = "{B_IP}", listen_port = 9000, remote_port = 9000, sources = ["192.0.2.2"] }},\n'
        f'  {{ direction = "remote-to-link", protocol = "udp", remote = "{B_IP}", listen_port = 9100, target = "239.1.2.5", target_port = 9100, ttl = 1 }},'))
    relay = start_relay()
    try:
        groups = T.igmp_groups("r0")
        T.result(groups == ["224.0.0.1", "239.1.2.3"] and "239.1.2.3" not in T.igmp_groups(WT),
                 "mesh multicast: the relay joins the declared group on its link interface only", f"r0 {groups}, {WT} {T.igmp_groups(WT)}")
        # link -> remote: the sensor's group stream, one copy to the remote over wt0
        rx = b_bg(f"python3 -I {TOOLS}/mc-receiver.py {B_IP} 9000 - - 10")
        time.sleep(1)
        snd = f"{T.WORK}/mc-sender.py"
        T.sh(f"ip netns exec linkhost {sys.executable} -I {snd} 192.0.2.2 239.1.2.3 9000 50 grp", check=False)
        T.sh(f"ip netns exec linkhost {sys.executable} -I {snd} 192.0.2.3 239.1.2.3 9000 10 unlisted", check=False)
        T.sh(f"ip netns exec linkhost {sys.executable} -I {snd} 192.0.2.2 239.1.2.4 9000 10 othergroup", check=False)
        got = json.loads(rx.communicate(timeout=60)[0].strip() or "{}")
        grp = got.get("grp", [])
        T.result(len(grp) == 50 and set(grp) == {A_IP}, "mesh multicast: a group stream from the link reaches the remote over wt0",
                 f"{len(grp)} of 50, from {sorted(set(grp))}")
        T.result(not got.get("unlisted") and not got.get("othergroup"),
                 "mesh multicast: a source not listed and a group the rule does not name are not forwarded",
                 f"unlisted {len(got.get('unlisted', []))} of 10, other group {len(got.get('othergroup', []))} of 10")
        # remote -> link: the remote's datagrams arrive on the link as the group 239.1.2.5
        lrx = subprocess.Popen(["ip", "netns", "exec", "linkhost", sys.executable, "-I", rcv, "192.0.2.2", "9100", "239.1.2.5", "l0", "25"],
                               stdout=subprocess.PIPE, text=True)
        time.sleep(1)
        tool_b("udp", B_IP, A_IP, "9100", "30", "down", WT)
        down = json.loads(lrx.communicate(timeout=60)[0].strip() or "{}").get("down", [])
        T.result(len(down) == 30 and set(down) == {"192.0.2.50"},
                 "mesh multicast: the remote's datagrams arrive on the link as the group, from the relay's address",
                 f"{len(down)} of 30 received as members of 239.1.2.5")
        time.sleep(2.5)
        g, d = rule_row(9000), rule_row(9100)
        T.result(g.get("to_remote") == 50 and g.get("denied") == 10 and d.get("to_link") == 30,
                 "mesh multicast: relay.health counts the copies and the denials", f"9000 {g}; 9100 {d}")
    finally:
        stop_relay(relay)
    T.result(T.igmp_groups("r0") == ["224.0.0.1"], "mesh multicast: the group is left when the relay stops", f"{T.igmp_groups('r0')}")
    T.result(not forwarding(), "mesh multicast: IP forwarding stays off", ", ".join(forwarding()))


# ---------------------------------------------------------------- relay: the kernel path (ADR 0006) under NetBird's rules

def set_policy_udp_elsewhere() -> float | None:
    """The same peers, TCP, and UDP to port 9 only: the relay's UDP rule ports are not allowed."""
    if not POLICY_ORIG:
        POLICY_ORIG.append(next(p for p in nb("GET", "/api/policies") if p.get("enabled")))
    orig = POLICY_ORIG[0]
    groups = [g["id"] if isinstance(g, dict) else g for g in orig["rules"][0]["sources"]]
    rules = [{"name": "lab udp 9", "enabled": True, "action": "accept", "bidirectional": True, "protocol": "udp",
              "ports": ["9"], "sources": groups, "destinations": groups},
             {"name": "lab tcp", "enabled": True, "action": "accept", "bidirectional": True, "protocol": "tcp",
              "sources": groups, "destinations": groups}]
    nb("PUT", f"/api/policies/{orig['id']}", {"name": orig["name"], "description": orig.get("description", ""),
                                               "enabled": True, "rules": rules})
    t = wait_for(lambda: acl(T.sh) == "narrow" and acl(b) == "narrow", 90, 1)
    for run in (T.sh, b):
        run("conntrack -F", check=False)
    return t


def phase_kernel() -> None:
    """kernel_path = true on wt0: NetBird's nftables rules make the relay refuse it unless the declaration accepts the
    bypass by name; accepted, the kernel forwards, and NetBird's input filter no longer sees those datagrams."""
    topo_link()
    log = f"{T.WORK}/mesh-rx.jsonl"
    open(log, "w").close()
    srv = tool_a("linkhost", "serve-udp", "192.0.2.2", "7002", log, bg=True)
    # the kernel path carries IPv4 UDP remote-to-link rules (ADR 0006)
    rule = f'  {{ direction = "remote-to-link", protocol = "udp", remote = "{B_IP}", listen_port = 7002, target = "192.0.2.2", target_port = 7002 }},'
    # 1. kernel_path alone: refused at start, with the reason
    T.write_cfg(relay_decl(rule, "kernel_path = true\n"))
    relay = start_relay()
    time.sleep(1)
    out = stop_relay(relay) if relay.poll() is None else relay.communicate()[0]
    refused = relay.returncode not in (None, 0, -15) and "kernel_path_bypasses_netfilter" in out
    why = next((ln for ln in out.splitlines() if "kernel_path" in ln), out.strip()[-300:])
    T.result(refused, "mesh kernel path: with NetBird's rules on wt0 the relay refuses kernel_path without the bypass accepted",
             f"exit {relay.returncode}: {why[:400]}")
    # 2. the bypass accepted by name: the kernel forwards
    T.write_cfg(relay_decl(rule, "kernel_path = true\nkernel_path_bypasses_netfilter = true\n"))
    relay = start_relay()
    time.sleep(1)
    tool_b("udp", B_IP, A_IP, "7002", "50", "kboth", WT)
    time.sleep(2.5)
    row = rule_row(7002)
    out = stop_relay(relay)
    got = received(log, "kboth")
    T.result(len(got) == 50 and all(x[2] == "192.0.2.50" for x in got),
             "mesh kernel path: datagrams from the remote reach the target from the relay's address",
             f"{len(got)} of 50; relay: {next((ln for ln in out.splitlines() if 'kernel path' in ln), '')[:200]}")
    T.result(bool(row.get("kernel_path")) and row.get("kernel_to_link", 0) >= 45 and row.get("kernel_failed", 0) == 0,
             "mesh kernel path: relay.health shows the kernel path forwarded them",
             f"kernel_path {row.get('kernel_path')}, kernel_to_link {row.get('kernel_to_link')}, to_link {row.get('to_link')}, "
             f"kernel_failed {row.get('kernel_failed')}")
    # 3. a NetBird policy that does not allow the rule's port: user space sees NetBird's drop, the kernel path does not
    t = set_policy_udp_elsewhere()
    try:
        counts = {}
        for name, extra in (("user space", ""), ("kernel path", "kernel_path = true\nkernel_path_bypasses_netfilter = true\n")):
            T.write_cfg(relay_decl(rule, extra))
            relay = start_relay()
            time.sleep(1)
            tag = "kpol" + ("k" if extra else "u")
            tool_b("udp", B_IP, A_IP, "7002", "20", tag, WT)
            time.sleep(1)
            stop_relay(relay)
            counts[name] = len(received(log, tag))
        T.result(counts["user space"] == 0 and counts["kernel path"] == 20,
                 "mesh kernel path: under a policy without the rule's UDP port, NetBird drops it for user space; the accepted bypass forwards it",
                 f"user space {counts['user space']} of 20, kernel path {counts['kernel path']} of 20; policy in force after "
                 f"{t if t is None else round(t, 1)} s")
    finally:
        set_policy("all")
    srv.kill()
    _ = out


# ---------------------------------------------------------------- relay: TCP and link-initiated traffic

def phase_relay_tcp() -> None:
    topo_link()
    log = f"{T.WORK}/mesh-rx.jsonl"
    open(log, "w").close()
    srv = [tool_a("linkhost", "serve-tcp", "192.0.2.2", "7200", log, bg=True),
           tool_b("serve-udp", B_IP, "7100", bg=True), tool_b("serve-tcp", B_IP, "7300", bg=True)]
    time.sleep(1)
    T.write_cfg(relay_decl(
        f'  {{ direction = "remote-to-link", protocol = "tcp", remote = "{B_IP}", listen_port = 7200, target = "192.0.2.2", target_port = 7200, max_connections = 4 }},\n'
        f'  {{ direction = "link-to-remote", protocol = "udp", remote = "{B_IP}", listen_port = 7100, remote_port = 7100, sources = ["192.0.2.2"] }},\n'
        f'  {{ direction = "link-to-remote", protocol = "tcp", remote = "{B_IP}", listen_port = 7300, remote_port = 7300, sources = ["192.0.2.2"] }},'))
    relay = start_relay()
    n = tool_b("tcp", B_IP, A_IP, "7200", "20", "tin", WT)
    peers = [x for x in (json.loads(ln) for ln in open(log)) if x[0] == 7200]
    T.result(n == 20 and peers and all(p[2] == "192.0.2.50" for p in peers),
             "mesh relay-tcp: TCP from the remote over wt0 reaches the target, from the relay's address", f"{n} of 20 echoed")
    n = tool_a("linkhost", "udp", "192.0.2.2", "192.0.2.50", "7100", "50", "l2r")
    T.result(n == 50, "mesh relay-tcp: UDP a link machine sends first reaches the remote over wt0, and its replies come back",
             f"{n} of 50")
    n = tool_a("linkhost", "tcp", "192.0.2.2", "192.0.2.50", "7300", "20", "l2rtcp")
    T.result(n == 20, "mesh relay-tcp: TCP a link machine opens reaches the remote over wt0", f"{n} of 20 echoed")
    n1 = tool_a("linkhost", "udp", "192.0.2.3", "192.0.2.50", "7100", "10", "notlisted")
    n2 = tool_a("linkhost", "tcp", "192.0.2.3", "192.0.2.50", "7300", "5", "notlistedtcp")
    time.sleep(2.5)
    d_udp, d_tcp = rule_row(7100).get("denied", 0), rule_row(7300, "tcp").get("denied", 0)
    T.result(n1 == 0 and n2 == 0 and d_udp == 10 and d_tcp == 5, "mesh relay-tcp: a link address not in sources is denied",
             f"UDP {n1} of 10 through, denied {d_udp}; TCP {n2} of 5 through, denied {d_tcp}")
    hold = tool_b("hold", B_IP, A_IP, "7200", "6", "6", bg=True)
    time.sleep(4)
    over = rule_row(7200, "tcp").get("over_limit", 0)
    opened = int((hold.communicate(timeout=30)[0].strip() or "0").splitlines()[0])
    T.result(opened == 4 and over == 2, "mesh relay-tcp: max_connections (4) holds over the mesh",
             f"{opened} of 6 held open, {over} over the limit")
    stop_relay(relay)
    for s in srv:
        s.kill()
    b("pkill -f 'tool.py serve' || true", check=False)


# ---------------------------------------------------------------- address proxy

PROXY_IP = "192.0.2.60"


def proxy_held() -> bool:
    return f"inet {PROXY_IP}/32" in T.sh("ip -o -4 addr show dev r0", check=False).stdout


def phase_proxy() -> None:
    topo_link()
    log = f"{T.WORK}/mesh-rx.jsonl"
    open(log, "w").close()
    srv = [tool_a("linkhost", "serve-udp", "192.0.2.2", "7000", log, bg=True), tool_b("serve-udp", B_IP, "7100", bg=True)]
    T.write_cfg(relay_decl(
        f'  {{ direction = "both", protocol = "udp", remote = "{B_IP}", listen_port = 7000, target = "192.0.2.2", target_port = 7000, link_address = "{PROXY_IP}" }},\n'
        f'  {{ direction = "link-to-remote", protocol = "udp", remote = "{B_IP}", listen_port = 7100, remote_port = 7100, sources = ["192.0.2.2"], link_address = "{PROXY_IP}" }},',
        f'[[relay.proxy]]\naddress = "{PROXY_IP}"\nremote = "{B_IP}"\n'))
    r0_mac = open("/sys/class/net/r0/address").read().strip()
    relay = start_relay()
    took = wait_for(proxy_held, 30)
    T.result(took is not None, "mesh proxy: taken while the NetBird peer handshakes, after an ARP probe",
             f"after {took if took is None else round(took + 2, 1)} s from start")
    T.PROXY_IP = PROXY_IP
    got, macs = T.arping(10)
    T.result(got == 10 and macs == {r0_mac}, "mesh proxy: answers ARP from the link", f"{got} of 10, from {sorted(macs)}")
    rep = tool_b("udp", B_IP, A_IP, "7000", "50", "pvia", WT)
    via = received(log, "pvia")
    T.result(len(via) == 50 and all(x[2] == PROXY_IP for x in via) and rep == 50,
             "mesh proxy: the remote's datagrams reach the target from the proxy address, replies return",
             f"{len(via)} of 50 to the link, {rep} of 50 back")
    n = tool_a("linkhost", "udp", "192.0.2.2", PROXY_IP, "7100", "50", "pl2r")
    T.result(n == 50, "mesh proxy: datagrams a link machine sends to <proxy address>:7100 reach the remote", f"{n} of 50")
    # the remote leaves the mesh (netbird down): the relay gives the address up within 180 s of the last handshake
    def last_hs() -> int:
        for ln in T.sh(f"wg show {WT} latest-handshakes", check=False).stdout.splitlines():
            parts = ln.split()
            if len(parts) == 2 and parts[1] != "0":
                return int(parts[1])
        return 0
    b("netbird down", check=False)
    t_stop = time.time()
    hs = last_hs()
    gone = wait_for(lambda: not proxy_held(), 240)
    t_rm = time.time()
    h = next((x for x in health().get("proxies", [])), {})
    peers_left = T.sh(f"wg show {WT} peers", check=False).stdout.split()
    T.result(gone is not None and (t_rm - hs) <= 180 + 2 + 1.5,
             "mesh proxy: removed within 180 s of the peer's latest handshake once the remote leaves (netbird down)",
             f"handshake {t_stop - hs:.0f} s before the stop; removed {gone if gone is None else round(gone)} s after the stop, "
             f"{t_rm - hs:.1f} s after the handshake; why: {h.get('why', '')[:110]}; wt0 peers on a: {len(peers_left)}")
    got, _ = T.arping(3)
    T.result(got == 0, "mesh proxy: once removed, no ARP answer", f"{got} of 3")
    b("netbird up", check=False)
    back = wait_for(proxy_held, 120)
    n = tool_a("linkhost", "udp", "192.0.2.2", PROXY_IP, "7100", "20", "pback")
    T.result(back is not None and n == 20, "mesh proxy: when the remote rejoins, probed and taken back; traffic flows again",
             f"after {back if back is None else round(back)} s; {n} of 20")
    stop_relay(relay)
    T.result(not proxy_held(), "mesh proxy: the relay removes the address when it stops", "")
    for s in srv:
        s.kill()
    b("pkill -f 'tool.py serve' || true", check=False)


# ---------------------------------------------------------------- the relay as a service

def phase_service() -> None:
    topo_link()
    log = f"{T.WORK}/mesh-rx.jsonl"
    open(log, "w").close()
    srv = tool_a("linkhost", "serve-udp", "192.0.2.2", "7002", log, bg=True)
    T.write_cfg(relay_decl(
        f'  {{ direction = "remote-to-link", protocol = "udp", remote = "{B_IP}", listen_port = 7002, target = "192.0.2.2", target_port = 7002 }},'))
    p = T.gr("install", "--config", T.CFG)
    u = T.wait_unit("active")
    T.result(p.returncode == 0 and u.get("ActiveState") == "active", "mesh service: install runs goatrope-relay.service on wt0",
             f"exit {p.returncode}, {u.get('ActiveState')}")
    T.check_exit(0, "mesh service: active")
    tool_b("udp", B_IP, A_IP, "7002", "20", "svc", WT)
    time.sleep(1)
    T.result(len(received(log, "svc")) == 20, "mesh service: the service forwards over wt0", f"{len(received(log, 'svc'))} of 20")
    # the mesh client restarts under a running relay: NetBird deletes wt0 and makes it again (a new index)
    old = open(f"/sys/class/net/{WT}/ifindex").read().strip()
    T.sh("systemctl restart netbird", check=False)
    t0 = time.monotonic()
    back = None
    while time.monotonic() - t0 < 90:
        u = T.unit_props()
        if u.get("NRestarts") == "1" and u.get("ActiveState") == "active" and \
                tool_b("udp", B_IP, A_IP, "7002", "1", f"probe{int(time.monotonic())}", WT) >= 0 and received(log, "probe"):
            back = time.monotonic() - t0
            break
        time.sleep(2)
    new = open(f"/sys/class/net/{WT}/ifindex").read().strip() if os.path.exists(f"/sys/class/net/{WT}/ifindex") else "none"
    tool_b("udp", B_IP, A_IP, "7002", "20", "after", WT)
    time.sleep(1)
    u = T.unit_props()
    T.result(u.get("ActiveState") == "active" and len(received(log, "after")) == 20,
             "mesh service: after the NetBird client restarts (wt0 made again), the relay restarts on the new wt0 and forwards",
             f"wt0 index {old} -> {new}; NRestarts {u.get('NRestarts')}; forwarding again {back if back is None else round(back)} s "
             f"after the restart; {len(received(log, 'after'))} of 20")
    # NetBird stopped for 2 minutes (wt0 gone), then started: the relay waits, and forwards once wt0 is back
    T.sh("systemctl stop netbird")
    time.sleep(10)
    gone = not os.path.exists(f"/sys/class/net/{WT}")
    j = json.loads(T.gr("check", "--config", T.CFG, "--json").stdout or "{}")
    it = next((i for i in j.get("items", []) if i.get("id") == "relay-interfaces"), {})
    u = T.unit_props()
    T.result(gone and u.get("ActiveState") == "active" and it.get("have") == f"waiting for {WT}",
             "mesh service: NetBird stopped (wt0 gone): the relay waits for wt0; check says so", f"wt0 gone {gone}; {u.get('ActiveState')}; {it.get('have')}")
    time.sleep(110)
    u = T.unit_props()
    T.result(u.get("ActiveState") == "active", "mesh service: still waiting after 2 minutes (not failed)", f"{u.get('ActiveState')}, NRestarts {u.get('NRestarts')}")
    T.sh("systemctl start netbird")
    t0 = time.monotonic()
    back = None
    while time.monotonic() - t0 < 120:
        if tool_b("udp", B_IP, A_IP, "7002", "1", f"up{int(time.monotonic() * 10)}", WT) >= 0 and received(log, "up"):
            back = time.monotonic() - t0
            break
        time.sleep(1)
    tool_b("udp", B_IP, A_IP, "7002", "20", "settling", WT)
    settling = len(received(log, "settling"))
    settled = wait_for(lambda: "1/1 Connected" in T.sh("netbird status", check=False).stdout and path_kind() == "P2P", 60, 1)
    tool_b("udp", B_IP, A_IP, "7002", "20", "restarted", WT)
    time.sleep(1)
    T.result(back is not None and len(received(log, "restarted")) == 20,
             "mesh service: NetBird started again after 2 minutes: the relay forwards with no one touching it",
             f"first datagram through {back if back is None else round(back)} s after `systemctl start netbird`; "
             f"while NetBird settled its peer connection {settling} of 20 crossed; once it reported the peer connected "
             f"(P2P, {settled if settled is None else round(settled)} s later) {len(received(log, 'restarted'))} of 20")
    T.check_exit(0, "mesh service: after NetBird is back")
    T.gr("uninstall", "--purge")
    srv.kill()


# ---------------------------------------------------------------- remote mirror to a collector over wt0

SESSION = 7
# encap for the mirror, the collector and the lane (ADR 0004, Amendment: encapsulation): "gre" or "udp"
ENCAP = os.environ.get("GOATROPE_MESH_ENCAP", "gre")


def encap_lines(port: int) -> str:
    if not ENCAP:
        return ""
    return f'encap = "{ENCAP}"\n' + (f"udp_port = {port}\n" if ENCAP == "udp" else "")


def b_side(step: str) -> None:
    """Run a step of a phase on machine b, and record its assertions here."""
    p = b(f"cd /home/ubuntu/goatrope && GOATROPE_MESH_ENCAP={ENCAP} python3 -I tests/mesh/test_mesh.py --b {step} {A_IP} {B_IP}",
          check=False, timeout=600)
    lines = [ln for ln in p.stdout.splitlines() if ln.startswith(("ok - ", "not ok - "))]
    for ln in lines:
        ok = ln.startswith("ok - ")
        body = ln.split(" - ", 1)[1]
        name, _, detail = body.partition("  [")
        T.result(ok, f"(b) {name}", detail.rstrip("]"))
    if p.returncode != 0 and not any(ln.startswith("not ok") for ln in lines):
        T.result(False, f"(b) {step} completed", (p.stdout + p.stderr).strip()[-400:])


def collector_decl(a_ip: str, b_ip: str) -> str:
    return f"""schema = 1
[tap]
mode = "listen"
source = "erspan"
ports = ["grspan0"]
management = "eth0"
[tap.erspan]
underlay = "{WT}"
local = "{b_ip}"
remote = "{a_ip}"
session_id = {SESSION}
version = 1
{encap_lines(4790)}[tap.record]
ports = ["grspan0"]
filter = ""
file_mb = 5
files = 4
"""


MIRROR_SENT = {"IA": 30, "IB": 30, "SM": 50, "BG": 50, "RS": 30}   # mirrored: every one arrives (RS: after NetBird restarts)
MIRROR_HELD = {"FX": 20}                                   # the mirror's filter excludes it


def b_mirror_collector(a_ip: str, b_ip: str) -> None:
    T.write_cfg(collector_decl(a_ip, b_ip))
    T.stand_in_watchdog()
    p = T.gr("install", "--config", T.CFG)
    T.result(p.returncode == 0, f"mesh mirror collector: install (listen, source erspan, underlay {WT})",
             f"exit {p.returncode}: {(p.stdout + p.stderr).strip()[-300:]}")
    T.check_exit(0, "mesh mirror collector after install")
    T.wait_packet_sockets("grspan0", 1)


def b_mirror_arrived(a_ip: str, b_ip: str) -> None:
    time.sleep(3)
    T.flush_recorders(["grspan0"])
    frames = T.ring_frames("grspan0")
    for tag, n in MIRROR_SENT.items():
        got = T.tagged(frames, tag.encode())
        T.result(got == set(range(n)), f"mesh mirror collector: every mirrored frame arrived over {WT} ({tag})", f"{len(got)} of {n}")
    big = [f for f in frames if T.MAGIC + b"BG" in f]
    mtu = open(f"/sys/class/net/{WT}/mtu").read().strip()
    T.result(len(big) == MIRROR_SENT["BG"] and all(len(f) == 1514 for f in big),
             f"mesh mirror collector: 1,500-byte frames arrived whole across {WT} (MTU {mtu})",
             f"{len(big)} frames, lengths {sorted(set(len(f) for f in big))}")
    for tag, n in MIRROR_HELD.items():
        got = T.tagged(frames, tag.encode())
        T.result(not got, f"mesh mirror collector: frames the filter excludes did not arrive ({tag})", f"{len(got)} of {n}")
    other = [f for f in frames if T.MAGIC not in f]
    T.result(not other, "mesh mirror collector: only the mirrored frames arrived", f"{len(other)} other")
    p = T.gr("uninstall", "--purge")
    T.result(p.returncode == 0, "mesh mirror collector: uninstall", p.stdout.strip()[-160:])


def phase_mirror() -> None:
    b_side("mirror-collector")
    T.topo_inline()
    for ns, peer in (("a", "a0"), ("b", "b0")):
        T.sh(f"ip netns exec {ns} sysctl -qw net.ipv6.conf.{peer}.disable_ipv6=1")
    T.stand_in_watchdog()
    T.write_cfg(T.INLINE + f"""
[[tap.mirror]]
ports = ["tp0"]
underlay = "{WT}"
local = "{A_IP}"
remote = "{B_IP}"
session_id = {SESSION}
filter = "not udp port 9999"
{encap_lines(4790)}""")
    p = T.gr("install", "--config", T.CFG)
    T.result(p.returncode == 0, f"mesh mirror: install (inline tap, mirror of tp0 to the collector over {WT})",
             f"exit {p.returncode}: {(p.stdout + p.stderr).strip()[-300:]}")
    T.check_exit(0, "mesh mirror after install")
    cb, ca = T.Capture("b", "b0", "mesh-mirror-b0"), T.Capture("a", "a0", "mesh-mirror-a0")
    T.raw_inject("a", "a0", MIRROR_SENT["IA"], b"IA")
    T.raw_inject("b", "b0", MIRROR_SENT["IB"], b"IB")
    T.inject_udp("a", "a0", MIRROR_SENT["SM"], b"SM", 5000, 80, False)
    T.inject_udp("a", "a0", MIRROR_SENT["BG"], b"BG", 5001, 1514, True)
    T.inject_udp("a", "a0", MIRROR_HELD["FX"], b"FX", 9999, 80, False)
    time.sleep(2)
    fb, fa = cb.stop(), ca.stop()
    sent = int(open(f"/sys/class/net/goatrope-m{SESSION}/statistics/tx_packets").read())
    want = sum(v for k, v in MIRROR_SENT.items() if k != "RS")
    T.result(sent == want, "mesh mirror: the mirror interface sent exactly the copies the filter passes", f"{sent} of {want}")
    a_to_b = len(T.tagged(fb, b"IA")) + len(T.tagged(fb, b"SM")) + len(T.tagged(fb, b"BG")) + len(T.tagged(fb, b"FX"))
    T.result(a_to_b == 150 and len(T.tagged(fa, b"IB")) == 30, "mesh mirror: the inline link carries both directions",
             f"b0 got {a_to_b} of 150 from a; a0 got {len(T.tagged(fa, b'IB'))} of 30 from b")
    # the underlay is made again (a NetBird restart): the mirror is kernel-only and not bound to wt0, so it goes on
    old = open(f"/sys/class/net/{WT}/ifindex").read().strip()
    T.sh("systemctl restart netbird", check=False)
    b("systemctl restart netbird", check=False)  # the collector's end too
    settled = wait_for(lambda: os.path.exists(f"/sys/class/net/{WT}") and "1/1 Connected" in T.sh("netbird status", check=False).stdout
                       and path_kind() == "P2P", 90, 1)
    time.sleep(3)
    new = open(f"/sys/class/net/{WT}/ifindex").read().strip()
    T.raw_inject("a", "a0", MIRROR_SENT["RS"], b"RS")
    T.check_exit(0, f"mesh mirror: after NetBird restarted at both ends (wt0 index {old} -> {new}, settled in {settled if settled is None else round(settled)} s)")
    b_side("mirror-arrived")
    p = T.gr("uninstall", "--purge")
    T.result(p.returncode == 0 and not os.path.exists(f"/sys/class/net/goatrope-m{SESSION}"),
             "mesh mirror: uninstall removes the mirror interface", p.stdout.strip()[-160:])


# ---------------------------------------------------------------- layer-2 lane, one port each end, bridged over wt0

MAC_A, MAC_B = "02:00:00:00:a0:01", "02:00:00:00:b0:01"


def lane_decl(mine: str, peer: str, port: str, macs: str) -> str:
    return f"""schema = 1
[relay]
remote_interface = "{WT}"
link_interface = "l2d0"
link_address = "203.0.113.129/25"
allow = [{{ direction = "remote-to-link", protocol = "udp", remote = "{peer}", listen_port = 7100, target = "203.0.113.130", target_port = 7100 }}]
[[relay.l2]]
name = "lane0"
port = "{port}"
peer = "{peer}"
local = "{mine}"
key = 4242
accept_layer2 = true
ethertypes = ["0x0806", "0x0800", "0x88b5"]
macs = ["{macs}"]
{encap_lines(4791)}"""


def lane_topo(run, host_ns: str, mac: str, addr: str) -> None:
    """One end: lane port lp0 to a link host in host_ns, and the relay's own link interface l2d0 (a dummy)."""
    for c in (f"ip netns del {host_ns}", "ip link del lp0", "ip link del l2d0", "ip link del l2b-lane0", "ip link del l2g-lane0"):
        run(c, check=False)
    run(f"ip netns add {host_ns} && ip -n {host_ns} link set lo up")
    run(f"ip netns exec {host_ns} sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1")
    run(f"ip link add lp0 type veth peer name h0 address {mac} && ip link set h0 netns {host_ns}")
    run(f"ip -n {host_ns} addr add {addr}/24 dev h0 && ip -n {host_ns} link set h0 up")
    run("sysctl -qw net.ipv6.conf.lp0.disable_ipv6=1 && ip link set lp0 up")
    run("ip link add l2d0 type dummy && ip addr add 203.0.113.129/25 dev l2d0 && sysctl -qw net.ipv6.conf.l2d0.disable_ipv6=1 && ip link set l2d0 up")


def lane_up(run) -> bool:
    p = run("ip -j link show dev l2g-lane0", check=False)
    return p.returncode == 0 and "UP" in json.loads(p.stdout)[0].get("flags", [])


def b_lane_up(a_ip: str, b_ip: str) -> None:
    lane_topo(T.sh, "hostB", MAC_B, "192.0.2.2")
    T.write_cfg(lane_decl(b_ip, a_ip, "lp0", MAC_A))
    p = T.gr("install", "--config", T.CFG)
    T.result(p.returncode == 0, "mesh l2 end b: install of a relay with a lane over wt0", f"exit {p.returncode}: {(p.stdout + p.stderr).strip()[-200:]}")


def b_lane_down(a_ip: str, b_ip: str) -> None:
    p = T.gr("uninstall", "--purge")
    gone = [i for i in ("l2b-lane0", "l2g-lane0") if os.path.exists(f"/sys/class/net/{i}")]
    T.result(p.returncode == 0 and not gone, "mesh l2 end b: uninstall removes the lane", ", ".join(gone))
    T.sh("ip netns del hostB", check=False)
    T.sh("ip link del lp0", check=False)
    T.sh("ip link del l2d0", check=False)


def ping(run, ns: str, dst: str, n: int, size: int = 56) -> int:
    p = run(f"ip netns exec {ns} ping -n -q -M do -s {size} -c {n} -i 0.2 -W 3 {dst}", check=False)
    for ln in p.stdout.splitlines():
        if "received" in ln:
            return int(ln.split(",")[1].split()[0])
    return 0


def drops(run, dev: str) -> int:
    p = run(f"tc -s -j filter show dev {dev} ingress", check=False)
    try:
        rows = json.loads(p.stdout or "[]")
    except ValueError:
        return -1
    return sum(f["options"]["actions"][0]["stats"]["packets"] for f in rows if f.get("kind") == "matchall" and "options" in f)


def phase_l2() -> None:
    b_side("l2-up")
    lane_topo(T.sh, "hostA", MAC_A, "192.0.2.1")
    T.write_cfg(lane_decl(A_IP, B_IP, "lp0", MAC_B))
    p = T.gr("install", "--config", T.CFG)
    T.result(p.returncode == 0, "mesh l2: install of a relay with a lane over wt0", f"exit {p.returncode}: {(p.stdout + p.stderr).strip()[-200:]}")
    up = wait_for(lambda: lane_up(T.sh) and lane_up(b), 60)
    T.result(up is not None, "mesh l2: both lane ends up while the NetBird peers handshake", f"after {up if up is None else round(up, 1)} s")
    T.check_exit(0, "mesh l2: lane up")
    T.sh("ip -n hostA neigh flush dev h0", check=False)
    n1 = ping(T.sh, "hostA", "192.0.2.2", 20)
    n2 = ping(b, "hostB", "192.0.2.1", 20)
    neigh = T.sh("ip -n hostA neigh show 192.0.2.2 dev h0").stdout
    T.result(n1 == 20 and n2 == 20 and MAC_B in neigh, "mesh l2: ARP and IPv4 cross the lane both ways over wt0",
             f"{n1} of 20 A to B, {n2} of 20 B to A; A resolved B: {MAC_B in neigh}")
    mtu = int(open(f"/sys/class/net/{WT}/mtu").read())
    n = ping(T.sh, "hostA", "192.0.2.2", 10, 1472)
    T.result(n == 10, f"mesh l2: a 1,514-byte frame (1,472-byte ping, DF set) crosses {WT} (MTU {mtu})", f"{n} of 10")
    cap = T.Capture("hostA", "h0", "mesh-l2-a")
    d_b0, d_a0 = drops(b, "lp0"), drops(T.sh, "l2g-lane0")
    inj = f"python3 -I {TOOLS}/tool.py inject h0"
    b(f"ip netns exec hostB {inj} 50 E2 {MAC_B} 0x88b5")
    b(f"ip netns exec hostB {inj} 30 U2 {MAC_B} 0x88b6")
    b(f"ip netns exec hostB {inj} 30 M2 02:00:00:00:b0:66 0x88b5")
    time.sleep(1)
    fa = cap.stop()
    d_b, d_a = drops(b, "lp0") - d_b0, drops(T.sh, "l2g-lane0") - d_a0
    T.result(T.tagged(fa, b"E2") == set(range(50)), "mesh l2: a declared EtherType (0x88b5) crosses", f"{len(T.tagged(fa, b'E2'))} of 50")
    T.result(not T.tagged(fa, b"U2") and d_b >= 30, "mesh l2: an undeclared EtherType (0x88b6) is dropped at the port, and counted",
             f"{len(T.tagged(fa, b'U2'))} of 30 crossed; {d_b} dropped at b's port")
    T.result(not T.tagged(fa, b"M2") and d_a >= 30, "mesh l2: an undeclared source MAC is dropped from the tunnel, and counted",
             f"{len(T.tagged(fa, b'M2'))} of 30 crossed; {d_a} dropped at a's GRETAP")
    fwd = {i: open(f"/proc/sys/net/ipv4/conf/{i}/forwarding").read().strip() for i in ("lp0", "l2b-lane0", "l2g-lane0", WT)}
    T.result(set(fwd.values()) == {"0"}, "mesh l2: IP forwarding stays off", str(fwd))
    # the NetBird client on a restarts: wt0 is made again
    T.sh("systemctl restart netbird", check=False)
    back = wait_for(lambda: ping(T.sh, "hostA", "192.0.2.2", 1) == 1, 90, 1)
    u = T.unit_props()
    T.result(back is not None, "mesh l2: after the NetBird client on a restarts (wt0 made again), the lane carries traffic again",
             f"after {back if back is None else round(back)} s; NRestarts {u.get('NRestarts')}")
    # the remote leaves the mesh: the lane goes down; when it rejoins, the lane comes back
    b("netbird down", check=False)
    t0 = time.time()
    down = wait_for(lambda: not lane_up(T.sh), 240, 0.5)
    n = ping(T.sh, "hostA", "192.0.2.2", 3)
    T.result(down is not None and n == 0, "mesh l2: when the remote leaves the mesh (netbird down), the lane goes down",
             f"down {down if down is None else round(down)} s after; {n} of 3 pings crossed")
    b("netbird up", check=False)
    again = wait_for(lambda: lane_up(T.sh) and ping(T.sh, "hostA", "192.0.2.2", 1) == 1, 120, 1)
    T.result(again is not None, "mesh l2: when the remote rejoins, the lane comes back up and carries traffic",
             f"after {again if again is None else round(again)} s ({time.time() - t0:.0f} s after it left)")
    p = T.gr("uninstall", "--purge")
    gone = [i for i in ("l2b-lane0", "l2g-lane0") if os.path.exists(f"/sys/class/net/{i}")]
    T.result(p.returncode == 0 and not gone, "mesh l2: uninstall removes the lane", ", ".join(gone))
    b_side("l2-down")
    T.sh("ip netns del hostA", check=False)
    T.sh("ip link del lp0", check=False)
    T.sh("ip link del l2d0", check=False)


def phase_l2_hold() -> None:
    """Diagnosis only: both lane ends up, left up."""
    b_side("l2-up")
    lane_topo(T.sh, "hostA", MAC_A, "192.0.2.1")
    T.write_cfg(lane_decl(A_IP, B_IP, "lp0", MAC_B))
    T.gr("install", "--config", T.CFG)
    up = wait_for(lambda: lane_up(T.sh) and lane_up(b), 60)
    T.result(up is not None, "l2 hold: lane up", f"{ping(T.sh, 'hostA', '192.0.2.2', 3)} of 3")


B_STEPS = {"mirror-collector": b_mirror_collector, "mirror-arrived": b_mirror_arrived, "l2-up": b_lane_up, "l2-down": b_lane_down}


# ---------------------------------------------------------------- the mesh's access policy and GRE

OWNER = ("lab-owner@example.com", "/home/ubuntu/.ssh/lab-owner")


def nb(method: str, path: str, body=None):
    argv = [sys.executable, "-I", os.path.join(HERE, "nbapi.py"), "18081", "call", OWNER[0], open(OWNER[1]).read().strip(),
            method, path] + ([json.dumps(body)] if body is not None else [])
    return json.loads(subprocess.run(argv, capture_output=True, text=True, check=True).stdout)


def gre_ping(n: int = 5) -> int:
    """Pings across a plain GRETAP between the two machines over wt0 (IP protocol 47, as the mirror and the lane use)."""
    out = T.sh(f"ping -n -q -c {n} -i 0.2 -W 2 10.240.0.2", check=False).stdout
    return next((int(ln.split(",")[1].split()[0]) for ln in out.splitlines() if "received" in ln), 0)


# ---------------------------------------------------------------- GRE and the mesh's policy; UDP alternatives

POLICY_ORIG: list = []


def acl(run) -> str:
    """"all" when NetBird's input filter on wt0 accepts every protocol from the peers, "narrow" when only some. NetBird
    keeps it in an iptables-nft chain or, after a restart here, in a table of its own; both are read."""
    out = (run("nft list chain ip filter NETBIRD-ACL-INPUT", check=False).stdout
           + run("nft list chain ip netbird netbird-acl-input-rules", check=False).stdout)
    rules = [ln.strip() for ln in out.splitlines() if "accept" in ln and not ln.strip().startswith("ct state")]
    narrow = ("ip protocol", "meta l4proto", "udp ", "tcp ")
    return "all" if any(not any(w in ln for w in narrow) for ln in rules) else "narrow"


def set_policy(kind: str, flush: bool = True) -> float | None:
    """kind "all": the lab's original policy (protocol all); "udptcp": the same peers, UDP and TCP only. Returns the
    seconds until NetBird's input filter on both machines matches it. With flush, the connection tracking tables on
    both machines are emptied then, so no flow that began under the old policy is let through as established."""
    if not POLICY_ORIG:
        POLICY_ORIG.append(next(p for p in nb("GET", "/api/policies") if p.get("enabled")))
    orig = POLICY_ORIG[0]
    groups = [g["id"] if isinstance(g, dict) else g for g in orig["rules"][0]["sources"]]
    if kind == "all":
        rules = [{"name": "lab all", "enabled": True, "action": "accept", "bidirectional": True, "protocol": "all",
                  "sources": groups, "destinations": groups}]
    else:
        rules = [{"name": f"lab {proto}", "enabled": True, "action": "accept", "bidirectional": True, "protocol": proto,
                  "sources": groups, "destinations": groups} for proto in ("udp", "tcp")]
    nb("PUT", f"/api/policies/{orig['id']}", {"name": orig["name"], "description": orig.get("description", ""),
                                               "enabled": True, "rules": rules})
    want = "all" if kind == "all" else "narrow"
    t = wait_for(lambda: acl(T.sh) == want and acl(b) == want, 90, 1)
    if flush:
        for run in (T.sh, b):
            run("conntrack -F", check=False)
    return t


def gre_up() -> None:
    if os.path.exists("/sys/class/net/grp0"):
        return
    for run, mine, peer, addr in ((T.sh, A_IP, B_IP, "10.240.0.1"), (b, B_IP, A_IP, "10.240.0.2")):
        run("ip link del grp0", check=False)
        run(f"ip link add grp0 type gretap local {mine} remote {peer} dev {WT} nopmtudisc ignore-df")
        run(f"ip link set grp0 mtu 1500 && ip addr add {addr}/30 dev grp0 && ip link set grp0 up")


def gre_down() -> None:
    for run in (T.sh, b):
        run("ip link del grp0", check=False)


def b_mirror_tags(a_ip: str, b_ip: str) -> None:
    """Count the tags named in GOATROPE_MESH_TAGS ("P0:50,P1:0") in the collector's recording."""
    time.sleep(3)
    T.flush_recorders(["grspan0"])
    frames = T.ring_frames("grspan0")
    for spec in os.environ.get("GOATROPE_MESH_TAGS", "").split(","):
        tag, n = spec.split(":")
        got = len(T.tagged(frames, tag.encode()))
        T.result(got == int(n), f"mesh collector: {tag} frames arrived", f"{got} (expected {n})")
    T.sh("systemctl start goatrope-record@grspan0.service", check=False)


def phase_policy_mirror() -> None:
    """The goatrope mirror (ERSPAN, IP protocol 47) under NetBird's policy: protocol all, then UDP and TCP only."""
    b_side("mirror-collector")
    T.topo_inline()
    T.stand_in_watchdog()
    T.write_cfg(T.INLINE + f'\n[[tap.mirror]]\nports = ["tp0"]\nunderlay = "{WT}"\nlocal = "{A_IP}"\nremote = "{B_IP}"\nsession_id = {SESSION}\n'
                + encap_lines(4790))
    p = T.gr("install", "--config", T.CFG)
    T.result(p.returncode == 0, "mesh policy: the goatrope mirror installed", f"exit {p.returncode}")
    expect = []
    for i, kind in enumerate(("all", "udptcp", "all")):
        t = set_policy(kind)
        T.raw_inject("a", "a0", 50, f"P{i}".encode())
        expect.append(f"P{i}:{50 if kind == 'all' or ENCAP == 'udp' else 0}")
        T.result(t is not None, f"mesh policy: policy {kind} in force (NetBird's input filter on both machines)",
                 f"after {t if t is None else round(t)} s")
    b(f"echo GOATROPE_MESH_TAGS={','.join(expect)} > /tmp/gr-mesh/tags")
    pb = b(f"cd /home/ubuntu/goatrope && GOATROPE_MESH_ENCAP={ENCAP} GOATROPE_MESH_TAGS={','.join(expect)} python3 -I tests/mesh/test_mesh.py --b mirror-tags {A_IP} {B_IP}",
           check=False)
    for ln in pb.stdout.splitlines():
        if ln.startswith(("ok - ", "not ok - ")):
            name, _, detail = ln.split(" - ", 1)[1].partition("  [")
            T.result(ln.startswith("ok"), f"(b) {name} (P0 under all, P1 under UDP+TCP only, P2 all again)", detail.rstrip("]"))
    T.gr("uninstall", "--purge")
    b_side("mirror-arrived-quiet")
    gre_down()


def b_mirror_quiet(a_ip: str, b_ip: str) -> None:
    T.gr("uninstall", "--purge")


def phase_policy_lane() -> None:
    """The goatrope layer-2 lane (GRETAP, IP protocol 47) under NetBird's policy."""
    b_side("l2-up")
    lane_topo(T.sh, "hostA", MAC_A, "192.0.2.1")
    T.write_cfg(lane_decl(A_IP, B_IP, "lp0", MAC_B))
    p = T.gr("install", "--config", T.CFG)
    up = wait_for(lambda: lane_up(T.sh) and lane_up(b), 60)
    T.result(p.returncode == 0 and up is not None, "mesh policy: the goatrope lane up", f"exit {p.returncode}, up after {up}")
    for kind in ("all", "udptcp", "all"):
        t = set_policy(kind)
        n = ping(T.sh, "hostA", "192.0.2.2", 10)
        want = 10 if kind == "all" or ENCAP == "udp" else 0
        T.result(n == want, f"mesh policy: lane (encap {ENCAP or 'gre'}) pings under protocol {kind}", f"{n} of 10 (expected {want}); policy in force after {t} s")
    # a lane already carrying traffic when the policy is narrowed: its GRE flow is established in connection tracking
    pinger = subprocess.Popen(["ip", "netns", "exec", "hostA", "ping", "-n", "-q", "-i", "0.2", "-c", "300", "192.0.2.2"],
                              stdout=subprocess.PIPE, text=True)
    time.sleep(3)
    t = set_policy("udptcp", flush=False)
    n = ping(T.sh, "hostA", "192.0.2.2", 10)
    for run in (T.sh, b):
        run("conntrack -F", check=False)
    n2 = ping(T.sh, "hostA", "192.0.2.2", 10)
    pinger.kill()
    T.result(None, "mesh policy: a lane carrying traffic when the policy is narrowed to UDP and TCP",
             f"{n} of 10 pings still crossed (its GRE flow is established in connection tracking); after the tables were "
             f"emptied {n2} of 10; policy in force after {t} s")
    set_policy("all")
    T.gr("uninstall", "--purge")
    b_side("l2-down")
    for c in ("ip netns del hostA", "ip link del lp0", "ip link del l2d0"):
        T.sh(c, check=False)
    gre_down()


def vx_end(run, mine: str, peer: str, kind: str, host_addr: str) -> None:
    """A prototype lane end by hand: bridge + tunnel + a veth port to a link host (namespace px)."""
    for c in ("ip netns del px", "ip link del pxp", "ip link del pxb", "ip link del pxt"):
        run(c, check=False)
    run("ip netns add px && ip -n px link set lo up && ip netns exec px sysctl -qw net.ipv6.conf.all.disable_ipv6=1")
    run("ip link add pxp type veth peer name h0 && ip link set h0 netns px")
    run(f"ip -n px addr add {host_addr}/24 dev h0 && ip -n px link set h0 up")
    if kind == "vxlan":   # no dev: with dev wt0 the kernel caps the MTU at wt0's less 50
        run(f"ip link add pxt type vxlan id 4242 local {mine} remote {peer} dstport 4789 df unset")
    elif kind == "gretap-fou":   # GRETAP in UDP: FOU sends it to port 4791, where the far end's FOU port hands it to GRE
        run("modprobe fou && (ip fou del port 4791 2>/dev/null; ip fou add port 4791 ipproto 47)")
        run(f"ip link add pxt type gretap local {mine} remote {peer} key 4243 nopmtudisc ignore-df "
            "encap fou encap-sport auto encap-dport 4791")
    else:
        run(f"ip link add pxt type gretap local {mine} remote {peer} key 4243 dev {WT} nopmtudisc ignore-df")
    run("ip link set pxt mtu 1500")
    run("ip link add pxb type bridge stp_state 0 && ip link set pxp master pxb && ip link set pxt master pxb")
    run("sysctl -qw net.ipv6.conf.pxp.disable_ipv6=1 net.ipv6.conf.pxt.disable_ipv6=1 net.ipv6.conf.pxb.disable_ipv6=1")
    run("ip link set pxp up && ip link set pxt up && ip link set pxb up")


def vx_down(run) -> None:
    for c in ("ip netns del px", "ip link del pxp", "ip link del pxb", "ip link del pxt", "ip fou del port 4791"):
        run(c, check=False)


def lane_rate(size: int, D: float, rate: float = 0) -> dict:
    """UDP from the link host at a to the one at b through the prototype lane, at rate a second (0: unpaced)."""
    run = next_run()
    sink = b_bg(f"ip netns exec px python3 -I {TOOLS}/benchgen.py udp-sink 192.0.2.12 7400 {D} {run}")
    time.sleep(1)
    s = gen("px", "udp-send", "192.0.2.11", "192.0.2.12", 7400, size, rate, D, run)
    r = json.loads(sink.communicate(timeout=D + 60)[0].strip().splitlines()[-1])
    return {"offered": s["offered_per_s"], "delivered": r["received"] / max(s["seconds"], 1e-9), "loss": 1 - r["received"] / max(1, s["sent"])}


def phase_transports() -> None:
    """Prototypes, by hand: the lane over VXLAN (UDP) and the mirror's ERSPAN in FOU (UDP), against GRE, under both
    policies; full-size frames, MTU and unpaced throughput."""
    mtu = int(open(f"/sys/class/net/{WT}/mtu").read())
    D = BENCH_SECONDS
    lanes = os.environ.get("GOATROPE_MESH_LANES", "gretap,vxlan,gretap-fou").split(",")
    for kind in [k for k in lanes if k]:
        vx_end(T.sh, A_IP, B_IP, kind, "192.0.2.11")
        vx_end(b, B_IP, A_IP, kind, "192.0.2.12")
        T.sh("ip netns exec px ping -c 2 -W 2 192.0.2.12", check=False)
        for pol in ("all", "udptcp"):
            t = set_policy(pol)
            n = ping(T.sh, "px", "192.0.2.12", 10)
            big = ping(T.sh, "px", "192.0.2.12", 10, 1472)
            big_nodf = int(next((ln.split(",")[1].split()[0] for ln in T.sh(
                "ip netns exec px ping -n -q -M dont -s 1472 -c 10 -i 0.2 -W 3 192.0.2.12", check=False).stdout.splitlines()
                if "received" in ln), "0"))
            T.result(None, f"transports: {kind} lane under policy {pol}",
                     f"{n} of 10 pings; full-size (1,514-byte frame) {big} of 10 with DF, {big_nodf} of 10 without DF; "
                     f"{WT} MTU {mtu}; policy in force after {t} s")
        set_policy("all")
        rates = [float(x) for x in os.environ.get("GOATROPE_MESH_RATES", "0").split(",")]
        for size in (64, 1400):
            for rate in rates:
                T.sh("sysctl -qw net.ipv4.ipfrag_time=2")
                b("sysctl -qw net.ipv4.ipfrag_time=2")
                r = lane_rate(size, D, rate)
                time.sleep(2.5)  # reassembly memory a trial left behind is freed before the next
                label = "unpaced" if not rate else f"at {fmt(rate)}/s"
                bench(f"transports: {kind} lane, {size}-byte UDP, {label}", f"{fmt(r['offered'])} offered/s, {fmt(r['delivered'])} delivered/s, "
                      f"loss {r['loss']:.1%}; {D:g} s", {"kind": kind, "size": size, "rate": rate} | r)
        vx_down(T.sh)
        vx_down(b)
    if os.environ.get("GOATROPE_MESH_MIRRORS", "1") == "0":
        return
    # the mirror: plain ERSPAN (GRE) and ERSPAN in FOU (UDP 4790) into a goatrope erspan collector on b
    b_side("mirror-collector")
    T.sh("modprobe fou")
    b("modprobe fou && ip fou add port 4790 ipproto 47")
    for kind in ("erspan", "erspan-fou"):
        T.sh("ip link del pxm", check=False)
        enc = " encap fou encap-sport auto encap-dport 4790" if kind == "erspan-fou" else ""
        T.sh(f"ip link add pxm type erspan seq key {SESSION} local {A_IP} remote {B_IP} erspan_ver 1 erspan 1 nopmtudisc ignore-df{enc}")
        T.sh("ip link set pxm mtu 9000 && sysctl -qw net.ipv6.conf.pxm.disable_ipv6=1 && ip link set pxm arp off && ip link set pxm up")
        imtu = T.sh("cat /sys/class/net/pxm/mtu").stdout.strip()
        for pol in ("all", "udptcp"):
            set_policy(pol)
            rx0 = int(b("cat /sys/class/net/grspan0/statistics/rx_packets").stdout)
            s1 = gen("", "raw-send", "pxm", 80, 1000, 2, next_run(), 5000)
            s2 = gen("", "raw-send", "pxm", 1514, 1000, 2, next_run(), 5000)
            time.sleep(1.5)
            got = int(b("cat /sys/class/net/grspan0/statistics/rx_packets").stdout) - rx0
            T.result(None, f"transports: {kind} mirror under policy {pol}",
                     f"{got} of {s1['sent'] + s2['sent']} frames at the goatrope collector (80-byte and 1,514-byte frames, {WT} MTU {mtu})")
        set_policy("all")
        for size in (64, 1514):
            rx0 = int(b("cat /sys/class/net/grspan0/statistics/rx_packets").stdout)
            sres = gen("", "raw-send", "pxm", size, 0, D, next_run(), 5000)
            time.sleep(1.5)
            got = int(b("cat /sys/class/net/grspan0/statistics/rx_packets").stdout) - rx0
            bench(f"transports: {kind} mirror, {size}-byte frames, unpaced",
                    f"{fmt(sres['offered_per_s'])} offered/s, {fmt(got / D)} arrived/s ({got} of {sres['sent']}); interface MTU {imtu}",
                    {"kind": kind, "size": size, "sent": sres["sent"], "arrived": got})
        T.sh("ip link del pxm", check=False)
    # the goatrope collector saw the FOU frames as its own session: count them in its recording
    b_side("mirror-arrived-quiet")
    b("ip fou del port 4790", check=False)
    gre_down()


def phase_policy() -> None:
    """GRE (IP protocol 47) and the relay's UDP under NetBird's policy, with a plain GRETAP between the machines."""
    gre_up()
    topo_link()
    log = f"{T.WORK}/mesh-rx.jsonl"
    open(log, "w").close()
    srv = tool_a("linkhost", "serve-udp", "192.0.2.2", "7002", log, bg=True)
    T.write_cfg(relay_decl(
        f'  {{ direction = "remote-to-link", protocol = "udp", remote = "{B_IP}", listen_port = 7002, target = "192.0.2.2", target_port = 7002 }},'))
    relay = start_relay()
    for i, kind in enumerate(("all", "udptcp", "all")):
        t = set_policy(kind)
        g = gre_ping(5)
        tool_b("udp", B_IP, A_IP, "7002", "20", f"pol{i}", WT)
        time.sleep(1)
        u = len(received(log, f"pol{i}"))
        want_g = 5 if kind == "all" else 0
        T.result(g == want_g and u == 20, f"mesh policy: protocol {kind}: GRE {'crosses' if want_g else 'is dropped'}, the relay's UDP crosses",
                 f"GRE {g} of 5, relay UDP {u} of 20; policy in force after {t if t is None else round(t, 1)} s")
    stop_relay(relay)
    srv.kill()
    gre_down()


# ---------------------------------------------------------------- bench: relay UDP over the mesh

def phase_bench(kernel: bool = False) -> None:
    topo_link()
    T.sh("sysctl -qw net.ipv4.ipfrag_time=2")
    b("sysctl -qw net.ipv4.ipfrag_time=2")
    T.write_cfg(relay_decl(
        f'  {{ direction = "remote-to-link", protocol = "udp", remote = "{B_IP}", listen_port = 7002, target = "192.0.2.2", target_port = 7002 }},',
        "kernel_path = true\nkernel_path_bypasses_netfilter = true\n" if kernel else ""))
    relay = start_relay()
    D = BENCH_SECONDS
    print(f"# bench host: {T.host_line()}; {D:g} s trials, {T.BENCH_STEPS} search steps", flush=True)

    def trial_path(path: str, size: int):
        def trial(rate: float) -> dict:
            run = next_run()
            if path == "wireguard":
                sink = T.Sink("", A_IP, 7100, D, run)
                port = 7100
            else:
                sink = T.Sink("linkhost", "192.0.2.2", 7002, D, run)
                port = 7002
            d0 = T.udp_drops("")
            out = b(f"python3 -I {TOOLS}/benchgen.py udp-send {B_IP} {A_IP} {port} {size} {rate} {D} {run} {WT}", timeout=D + 60)
            s = json.loads(out.stdout.strip().splitlines()[-1])
            r = sink.result()
            time.sleep(0.5)
            return s | {"received": r["received"], "relay_socket_drops": T.udp_drops("") - d0}
        return trial

    mtu = int(open(f"/sys/class/net/{WT}/mtu").read())
    for size in (64, 512, 1400):
        base = T.ceiling(trial_path("wireguard", size), 0.001)
        rel = T.ceiling(trial_path("relay", size), 0.001)
        un = rel["unpaced"]
        frag = f", two fragments in the tunnel ({WT} MTU {mtu:,})" if size + 28 > mtu else ""
        bench(f"mesh relay{' kernel path' if kernel else ''} UDP {size}-byte payload{frag}: {fmt(rel['rate'])} datagrams/s with loss under 0.1 %",
                f"unpaced: {fmt(un['offered_per_s'])} offered, {fmt(un['received'] / max(un['seconds'], 1e-9))} delivered/s, "
                f"{fmt(un['relay_socket_drops'])} dropped at the relay's socket; wt0 alone (no relay) {fmt(base['rate'])}/s"
                f"{' (generator-bound)' if base['generator_bound'] else ''}; {rel['trials']} trials of {D:g} s",
                {"path": "mesh-relay-udp-kernel" if kernel else "mesh-relay-udp", "size": size, "rate": rel["rate"], "unpaced": un, "wt0_alone_rate": base["rate"],
                 "wt0_alone_generator_bound": base["generator_bound"], "trial_seconds": D})
    stop_relay(relay)


PHASES = {"relay": phase_relay, "relay-tcp": phase_relay_tcp, "proxy": phase_proxy, "service": phase_service,
          "mirror": phase_mirror, "l2": phase_l2, "policy": phase_policy, "policy-mirror": phase_policy_mirror,
          "policy-lane": phase_policy_lane, "l2-hold": phase_l2_hold, "transports": phase_transports, "bench": phase_bench,
          "kernel": phase_kernel, "multicast": phase_multicast, "bench-kernel": lambda: phase_bench(kernel=True)}


B_STEPS.update({"mirror-tags": b_mirror_tags, "mirror-arrived-quiet": b_mirror_quiet})


if __name__ == "__main__":
    os.makedirs(T.WORK, exist_ok=True)
    if sys.argv[1:2] == ["--b"]:
        B_STEPS[sys.argv[2]](sys.argv[3], sys.argv[4])
        sys.exit(1 if T.FAILED else 0)
    setup()
    for name in sys.argv[1:]:
        print(f"# phase mesh {name}", flush=True)
        try:
            PHASES[name]()
        except Exception as e:  # a crash is a failure of the phase, reported as such
            T.result(False, f"phase mesh {name} completed", f"{type(e).__name__}: {e}"[:800])
    with open(f"{T.WORK}/mesh-results.jsonl", "a") as f:
        for r in T.RESULTS:
            f.write(json.dumps(r) + "\n")
    print(f"# {len(T.RESULTS)} results, {len(T.FAILED)} failed", flush=True)
    sys.exit(1 if T.FAILED else 0)
