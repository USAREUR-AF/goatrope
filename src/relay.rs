// SPDX-FileCopyrightText: 2026 U.S. Federal Government (in countries where recognized)
// SPDX-License-Identifier: Apache-2.0
//! Relay: the fixed-port forwarder of docs/adr/0002, run as a service (docs/adr/0004 §1), for
//! UDP and TCP (relay_tcp.rs), opened from the remote or from the link (docs/adr/0004 §2).
//!
//! A remote machine reaches the relay through a WireGuard interface. WireGuard
//! authenticates the remote machine by its key and binds its tunnel address to that
//! key, so a datagram's source address inside the tunnel names an authenticated
//! machine. Each allow rule names that address, a port on the tunnel, and one
//! address and port on the link; or, for traffic a machine on the link starts
//! (link-to-remote), a port on the relay's link address, the link addresses
//! accepted, and the remote's port. Everything else is dropped and counted.
//!
//! The relay TRANSMITS on the link, from its own interface and address. It never
//! uses a tap port, never bridges and forwards no broadcast. Multicast (docs/adr/0004 §3)
//! only as a rule names it: a remote's datagrams sent to one group on the link, or one
//! group joined on the link interface and sent, as unicast, to each listed remote.
//! An interface that is not there (a mesh client not started yet, or restarting) is waited for,
//! at start and after a restart, and is never a refusal: relay.health and `check` say what the
//! relay is waiting for. The relay stops (exit 1) when IP forwarding is turned on, or when one of
//! its interfaces vanishes or comes back under a new index, so the service starts it again: it
//! waits for the interface, then binds its sockets to it as it is.
//! `goatrope install` installs goatrope-relay.service, which runs `goatrope relay`;
//! a refusal exits with the refusal code, which the unit does not restart.
//! `goatrope relay` also runs it in the foreground.

use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::boundary;
use crate::config::{Config, Relay, RelayRule};
use crate::flow_health;
use crate::kpath;
use crate::nl;
use crate::proxy::{self, Hold, Proxies};
use crate::relay_tcp;
use crate::sys;
use crate::sysutil as su;
use crate::tap::{item, Item};

pub const HEALTH: &str = "/var/lib/goatrope/relay.health";
pub const UNIT: &str = "goatrope-relay.service";
/// relay.health is rewritten every 2 s while the relay runs; older than this, it is stale.
pub const STALE_S: f64 = 10.0;

pub struct RelayRefusal(pub String);

fn refuse<T>(msg: String) -> Result<T, RelayRefusal> {
    Err(RelayRefusal(msg))
}

pub fn preflight(cfg: &Config) -> Result<(), RelayRefusal> {
    let Some(r) = &cfg.relay else {
        return refuse("this declaration has no [relay]".to_string());
    };
    let is_wg = |i: &str| nl::kind(i).as_deref() == Some("wireguard");
    if r.transport == "mesh" && !is_wg(&r.remote_interface) {
        return refuse(format!(
            "{} is not a WireGuard interface; the relay authenticates the remote machine through WireGuard and accepts nothing else",
            r.remote_interface
        ));
    }
    if r.transport == "boundary" && sys::exists(&r.remote_interface) && !is_wg(&r.remote_interface) {
        return refuse(format!("{} exists and is not a WireGuard interface; it cannot be the boundary interface", r.remote_interface));
    }
    if !sys::exists(&r.link_interface) {
        return refuse(format!("no interface {}", r.link_interface));
    }
    let link_kind = nl::kind(&r.link_interface);
    if matches!(link_kind.as_deref(), Some("bridge") | Some("wireguard")) || sys::master(&r.link_interface).is_some() {
        return refuse(format!(
            "{} is a bridge, a tunnel or a bridge member; the relay sends from a plain interface of its own",
            r.link_interface
        ));
    }
    let mut taps = cfg.tap_ports();
    taps.push("goatrope0".to_string());
    if taps.contains(&r.link_interface) || taps.contains(&r.remote_interface) {
        return refuse("a relay interface is a tap interface".to_string());
    }
    if !r.link_address.contains(':')
        && sys::read(&format!("/proc/sys/net/ipv6/conf/{}/disable_ipv6", r.link_interface)).as_deref() != Some("1")
    {
        return refuse(format!(
            "IPv6 is on for {}: the kernel would send neighbor discovery and MLD frames on the link. Disable it (net.ipv6.conf.<if>.disable_ipv6 = 1) or declare an IPv6 address",
            r.link_interface
        ));
    }
    let fwd = forwarding(r);
    if !fwd.is_empty() {
        return refuse(format!(
            "IP forwarding is on ({}): the kernel would route between the tunnel and the link, around the relay's allow rules. Turn it off for both interfaces (net.ipv4.conf.<if>.forwarding = 0, net.ipv6.conf.<if>.forwarding = 0); a machine that must route (Docker, a mesh router) cannot be the relay{}",
            fwd.join(", "),
            default_note()
        ));
    }
    crate::relay_filter::preflight(r).map_err(RelayRefusal)?;
    let routed = routed_remotes(r);
    if !routed.is_empty() {
        return refuse(routed.join("; "));
    }
    proxy::preflight(r).map_err(RelayRefusal)?;
    let addrs = nl::addresses(&r.link_interface);
    if !addrs.contains(&r.link_address) {
        let have = if addrs.is_empty() { "none".to_string() } else { addrs.join(", ") };
        return refuse(format!(
            "{} does not hold {} (it has {have}); configure the relay's own address on its interface first",
            r.link_interface, r.link_address
        ));
    }
    crate::l2::preflight(cfg).map_err(RelayRefusal)?;
    if r.kernel_path && !r.kernel_path_bypasses_netfilter {
        let why = match kpath::netfilter_applies(&r.remote_interface, &r.link_interface) {
            Ok(None) => None,
            Ok(Some(w)) => Some(w),
            Err(e) => Some(format!("netfilter's rules cannot be read ({e})")),
        };
        if let Some(why) = why {
            return refuse(format!(
                "kernel_path = true, and {why}. Datagrams the kernel path forwards are not seen by netfilter (the mesh's ACL, the host firewall); the relay's own rules are then their only control. Declare kernel_path_bypasses_netfilter = true to accept that, or set kernel_path = false"
            ));
        }
    }
    if r.transport == "boundary" {
        // last, so a refusal above leaves the machine as it was
        let b = r.boundary.as_ref().expect("transport boundary has a [relay.boundary]");
        let made = boundary::up(b, &r.remote_interface).map_err(|e| RelayRefusal(e.0))?;
        println!(
            "goatrope relay: boundary interface {} {}, one peer {} at {}",
            r.remote_interface,
            if made { "made" } else { "present" },
            b.peer_address,
            b.peer_endpoint
        );
    }
    // from here the link reaches only the rules' ports on this machine
    crate::relay_filter::up(r).map_err(RelayRefusal)?;
    crate::l2::up(cfg).map_err(RelayRefusal)?;
    Ok(())
}

fn forwarding(r: &Relay) -> Vec<String> {
    let mut ifs = vec![r.remote_interface.clone(), r.link_interface.clone()];
    ifs.extend(crate::l2::interfaces(r)); // a lane bridges and never routes
    let defaults = forwarding_defaults();
    let mut on: Vec<String> = ifs
        .iter()
        .flat_map(|i| {
            let defaults = defaults.clone();
            sys::forwarding(i).into_iter().map(move |fam| {
                if defaults.contains(&fam) {
                    format!("{fam} on {i}, as net.{fam}.conf.default.forwarding = 1")
                } else {
                    format!("{fam} on {i}")
                }
            })
        })
        .collect();
    if sys::read("/proc/sys/net/ipv6/conf/all/forwarding").as_deref() == Some("1") {
        // IPv6 forwards on the global setting, whatever each interface says
        on.push("ipv6 on all interfaces".to_string());
    }
    on
}

/// The families whose default forwarding is on (`net.<family>.conf.default.forwarding = 1`): every
/// interface made later starts with forwarding on, a mesh client's interface after each restart
/// included (NetBird keeps the value its interface is made with).
fn forwarding_defaults() -> Vec<&'static str> {
    ["ipv4", "ipv6"]
        .into_iter()
        .filter(|fam| sys::read(&format!("/proc/sys/net/{fam}/conf/default/forwarding")).as_deref() == Some("1"))
        .collect()
}

/// What a forwarding refusal or stop adds when the host's default is on: the cause and the fix.
/// goatrope does not change the default itself: it applies to every interface made later, Docker's
/// and other tools' included, which is the operator's decision for the host.
fn default_note() -> String {
    let on = forwarding_defaults();
    if on.is_empty() {
        return String::new();
    }
    let keys: Vec<String> = on.iter().map(|f| format!("net.{f}.conf.default.forwarding = 1")).collect();
    format!(
        ". {} on this host: every interface made later starts with forwarding on, so a mesh client's interface comes back with it on after each restart. Set net.ipv4.conf.default.forwarding = 0 and net.ipv6.conf.default.forwarding = 0 (goatrope does not change the host's default)",
        keys.join(" and ")
    )
}

/// addr:port as a sockaddr for bind(2) and connect(2).
fn sockaddr(addr: IpAddr, port: u16) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: an all-zero sockaddr_storage is valid; the fields are filled below.
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match addr {
        IpAddr::V4(a) => {
            // SAFETY: sockaddr_storage is large enough and suitably aligned for a sockaddr_in.
            let sa = unsafe { &mut *(&mut ss as *mut libc::sockaddr_storage as *mut libc::sockaddr_in) };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = port.to_be();
            sa.sin_addr.s_addr = u32::from_ne_bytes(a.octets());
            std::mem::size_of::<libc::sockaddr_in>()
        }
        IpAddr::V6(a) => {
            // SAFETY: sockaddr_storage is large enough and suitably aligned for a sockaddr_in6.
            let sa = unsafe { &mut *(&mut ss as *mut libc::sockaddr_storage as *mut libc::sockaddr_in6) };
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_port = port.to_be();
            sa.sin6_addr.s6_addr = a.octets();
            std::mem::size_of::<libc::sockaddr_in6>()
        }
    };
    (ss, len as libc::socklen_t)
}

pub(crate) fn sockaddr_of(a: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    sockaddr(a.ip(), a.port())
}

fn setopt<T>(fd: libc::c_int, level: libc::c_int, name: libc::c_int, v: &T) -> io::Result<()> {
    // SAFETY: v points to a value of the size given.
    let rc =
        unsafe { libc::setsockopt(fd, level, name, v as *const T as *const libc::c_void, std::mem::size_of::<T>() as libc::socklen_t) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A socket of type `ty` (SOCK_DGRAM, SOCK_STREAM) bound to one device (SO_BINDTODEVICE) and to
/// addr:port. With `freebind` (IP_FREEBIND), addr need not be on the machine yet. A proxy address
/// (ADR 0004 §4) is bound that way: the kernel delivers to the socket only while the address is
/// on the link interface, and the relay sends from it only while it holds it.
pub(crate) fn bound_fd_free(dev: &str, addr: IpAddr, port: u16, ty: libc::c_int, freebind: bool) -> io::Result<OwnedFd> {
    let fam = if addr.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    // SAFETY: plain socket(2) call; the descriptor is owned by the OwnedFd below.
    let fd = unsafe { libc::socket(fam, ty | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh socket that nothing else owns.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: the option value is dev's bytes with their length.
    let rc = unsafe {
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, dev.as_ptr() as *const libc::c_void, dev.len() as libc::socklen_t)
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if freebind {
        setopt(fd, libc::IPPROTO_IP, libc::IP_FREEBIND, &(1 as libc::c_int))?;
    }
    if ty == libc::SOCK_STREAM && port != 0 {
        setopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, &(1 as libc::c_int))?; // a restart binds again at once
    }
    let (sa, len) = sockaddr(addr, port);
    // SAFETY: sa is a socket address of the length given.
    if unsafe { libc::bind(fd, &sa as *const _ as *const libc::sockaddr, len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sock)
}

/// A UDP socket bound to one device (SO_BINDTODEVICE) and to addr:port, non-blocking.
fn bound(dev: &str, addr: IpAddr, port: u16) -> io::Result<UdpSocket> {
    bound_free(dev, addr, port, false)
}

fn bound_free(dev: &str, addr: IpAddr, port: u16, freebind: bool) -> io::Result<UdpSocket> {
    let sock = UdpSocket::from(bound_fd_free(dev, addr, port, libc::SOCK_DGRAM, freebind)?);
    sock.set_nonblocking(true)?;
    Ok(sock)
}

/// A rule's socket with its receive buffer (`receive_buffer_kb`, docs/adr/0006-data-path.md): a burst
/// that arrives while the relay's one thread is not running waits there instead of being dropped.
/// SO_RCVBUFFORCE (the unit has CAP_NET_ADMIN) sets it past net.core.rmem_max; without the capability,
/// SO_RCVBUF sets as much as rmem_max allows.
fn sized(sock: io::Result<UdpSocket>, rule: &RelayRule) -> io::Result<UdpSocket> {
    let sock = sock?;
    let bytes: libc::c_int = (rule.receive_buffer_kb * 1024).min(i32::MAX as usize) as libc::c_int;
    let size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    for opt in [libc::SO_RCVBUFFORCE, libc::SO_RCVBUF] {
        // SAFETY: the option value is a c_int of the size given.
        let rc = unsafe { libc::setsockopt(sock.as_raw_fd(), libc::SOL_SOCKET, opt, &bytes as *const _ as *const libc::c_void, size) };
        if rc == 0 {
            break;
        }
    }
    Ok(sock)
}

/// The unspecified address of addr's family.
pub(crate) fn any_of(addr: IpAddr) -> IpAddr {
    if addr.is_ipv4() {
        IpAddr::from([0u8; 4])
    } else {
        IpAddr::from([0u16; 8])
    }
}

/// One UDP rule. `listen` receives from the side that sends first: the remote (remote-to-link,
/// both) or machines on the link (link-to-remote). Each accepted sender has its own outgoing
/// socket, so a reply goes back to the sender it answers.
struct RuleState<'a> {
    rule: &'a RelayRule,
    /// the senders `listen` accepts
    clients: Vec<IpAddr>,
    /// where their datagrams go: one machine, the group on the link, or (a group rule) every remote
    dests: Vec<SocketAddr>,
    listen: UdpSocket,
    /// one per client
    outs: Vec<UdpSocket>,
    /// each client's last address and port, where its replies go
    peers: Vec<Option<SocketAddr>>,
    replies: bool,
    /// the rule's proxy address is held (None: the rule sends from the relay's own address)
    held: Option<Hold>,
    /// a group rule: the relay's own link address, whose datagrams to the group are never sent back
    own: Option<IpAddr>,
    to_link: u64,
    to_remote: u64,
    denied: u64,
    send_errors: u64,
    /// the rule's slot in the kernel path's map, when the kernel path carries it
    kslot: Option<u32>,
    /// datagrams the kernel path forwarded to the link, and the count when the peer was last read
    kernel_to_link: u64,
    kernel_seen: u64,
    /// datagrams the kernel path matched and could not redirect
    kernel_failed: u64,
    /// datagrams taken from an accepted sender on the listening socket
    received: u64,
    /// what each client sent, for the flow's distinct senders
    seen: Vec<u64>,
    /// the latest send error, for the flow's health record
    last_error: Option<String>,
}

impl RuleState<'_> {
    /// A datagram toward the link from a proxy address the relay does not hold: a send error.
    fn blocked(&mut self) {
        self.send_errors += 1;
        if !self.last_error.as_deref().is_some_and(|e| e.starts_with("the proxy address")) {
            let a = self.rule.link_address.as_deref().unwrap_or("?");
            self.last_error = Some(format!("the proxy address {a} is not held"));
        }
    }
}

/// The time as Python's json module writes a float: the shortest form that reads back the
/// same, with ".0" on a whole number.
fn json_float(f: f64) -> String {
    let s = format!("{f}");
    if s.contains(['.', 'e', 'E']) || !f.is_finite() {
        s
    } else {
        format!("{s}.0")
    }
}

/// Where a rule sends: the target on the link, or (link-to-remote) the remote.
fn dest_of(rule: &RelayRule) -> String {
    let at = |a: &String, p: u16| if a.contains(':') { format!("[{a}]:{p}") } else { format!("{a}:{p}") };
    if rule.link_initiated() {
        rule.remotes.iter().map(|a| at(a, rule.remote_port)).collect::<Vec<_>>().join(", ")
    } else {
        at(&rule.target, rule.target_port)
    }
}

/// This machine's IP reassembly failures and timeouts so far, IPv4 and IPv6 together
/// (/proc/net/snmp ReasmFails and ReasmTimeout, /proc/net/snmp6 Ip6ReasmFails and Ip6ReasmTimeout).
/// A fragmented datagram that the tunnel half-dropped holds reassembly memory until it times out,
/// and while that memory is full every fragmented datagram is lost (docs/adr/0006-data-path.md).
pub fn reassembly() -> (u64, u64) {
    let mut fails = 0;
    let mut timeouts = 0;
    if let Some(t) = su::read("/proc/net/snmp") {
        let ip: Vec<&str> = t.lines().filter(|l| l.starts_with("Ip:")).collect();
        if ip.len() == 2 {
            for (k, v) in ip[0].split_whitespace().zip(ip[1].split_whitespace()) {
                match k {
                    "ReasmFails" => fails += v.parse::<u64>().unwrap_or(0),
                    "ReasmTimeout" => timeouts += v.parse::<u64>().unwrap_or(0),
                    _ => {}
                }
            }
        }
    }
    if let Some(t) = su::read("/proc/net/snmp6") {
        for l in t.lines() {
            let mut w = l.split_whitespace();
            match (w.next(), w.next().and_then(|v| v.parse::<u64>().ok())) {
                (Some("Ip6ReasmFails"), Some(n)) => fails += n,
                (Some("Ip6ReasmTimeout"), Some(n)) => timeouts += n,
                _ => {}
            }
        }
    }
    (fails, timeouts)
}

/// The interface's index, or an error naming it.
fn index_of(dev: &str) -> io::Result<u32> {
    ifindex(dev).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no interface {dev}")))
}

fn mreqn(group: std::net::Ipv4Addr, local: std::net::Ipv4Addr, ifindex: u32) -> libc::ip_mreqn {
    libc::ip_mreqn {
        imr_multiaddr: libc::in_addr { s_addr: u32::from_ne_bytes(group.octets()) },
        imr_address: libc::in_addr { s_addr: u32::from_ne_bytes(local.octets()) },
        imr_ifindex: ifindex as libc::c_int,
    }
}

fn v4(a: IpAddr) -> io::Result<std::net::Ipv4Addr> {
    match a {
        IpAddr::V4(x) => Ok(x),
        IpAddr::V6(_) => Err(io::Error::new(io::ErrorKind::InvalidInput, "IPv6 multicast is not built")),
    }
}

/// The socket a remote-to-link rule sends to a group with: from the link address, out of the link
/// interface only, with the declared TTL, and never looped back to this machine.
fn group_sender(dev: &str, local: IpAddr, ttl: u8, freebind: bool) -> io::Result<UdpSocket> {
    let sock = bound_free(dev, local, 0, freebind)?;
    let fd = sock.as_raw_fd();
    setopt(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &mreqn(std::net::Ipv4Addr::UNSPECIFIED, v4(local)?, index_of(dev)?))?;
    setopt(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &(ttl as libc::c_int))?;
    setopt(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP, &(0 as libc::c_int))?;
    Ok(sock)
}

/// The socket a link-to-remote rule receives a group with: bound to group:port on the link
/// interface, a member of that group on the link interface only, and of no other group.
fn group_receiver(dev: &str, local: IpAddr, group: IpAddr, port: u16) -> io::Result<UdpSocket> {
    let fd = bound_fd_free(dev, group, port, libc::SOCK_DGRAM, false)?;
    let raw = fd.as_raw_fd();
    // only the groups this socket joined, not every group any socket on the machine joined
    setopt(raw, libc::IPPROTO_IP, libc::IP_MULTICAST_ALL, &(0 as libc::c_int))?;
    setopt(raw, libc::IPPROTO_IP, libc::IP_ADD_MEMBERSHIP, &mreqn(v4(group)?, v4(local)?, index_of(dev)?))?;
    let sock = UdpSocket::from(fd);
    sock.set_nonblocking(true)?;
    Ok(sock)
}

/// Each interface the relay's sockets are bound to, and its index then.
type Bound = Vec<(String, Option<u32>)>;

fn bound_json(bound: &Bound) -> String {
    let rows: Vec<String> = bound
        .iter()
        .map(|(n, i)| format!("{}: {}", serde_json::Value::String(n.clone()), i.map(|i| i.to_string()).unwrap_or("null".into())))
        .collect();
    format!("{{{}}}", rows.join(", "))
}

fn health_json(
    r: &Relay,
    time: f64,
    state: &[RuleState],
    tcp: &[(&RelayRule, Arc<relay_tcp::Counters>)],
    proxies: &Proxies,
    bound: &Bound,
    kernel: &str,
) -> String {
    let mut rows: Vec<String> = state
        .iter()
        .map(|s| {
            format!(
                "{{\"listen_port\": {}, \"protocol\": \"udp\", \"direction\": \"{}\", \"target\": \"{}\", \"to_link\": {}, \"to_remote\": {}, \"denied\": {}, \"send_errors\": {}, \"kernel_path\": {}, \"kernel_to_link\": {}, \"kernel_failed\": {}}}",
                s.rule.listen_port,
                s.rule.direction,
                dest_of(s.rule),
                s.to_link + s.kernel_to_link,
                s.to_remote,
                s.denied,
                s.send_errors,
                s.kslot.is_some(),
                s.kernel_to_link,
                s.kernel_failed
            )
        })
        .collect();
    rows.extend(tcp.iter().map(|(rule, c)| {
        format!(
            "{{\"listen_port\": {}, \"protocol\": \"tcp\", \"direction\": \"{}\", \"target\": \"{}\", {}}}",
            rule.listen_port,
            rule.direction,
            dest_of(rule),
            c.json()
        )
    }));
    let (fails, timeouts) = reassembly();
    let (f0, t0) = *REASM_AT_START.get_or_init(reassembly);
    format!(
        "{{\"time\": {}, \"interfaces\": {}, \"rules\": [{}], \"proxies\": {}, \"link_filter\": {}, \"reassembly\": {{\"failed\": {}, \"timed_out\": {}}}, \"kernel_path\": {kernel}}}",
        json_float(time),
        bound_json(bound),
        rows.join(", "),
        proxies.health_json(),
        crate::relay_filter::health_json(r),
        fails.saturating_sub(f0),
        timeouts.saturating_sub(t0)
    )
}

fn health(
    r: &Relay,
    state: &[RuleState],
    tcp: &[(&RelayRule, Arc<relay_tcp::Counters>)],
    proxies: &Proxies,
    bound: &Bound,
    kernel: &str,
) -> Result<(), String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
    write_health(&health_json(r, now, state, tcp, proxies, bound, kernel));
    Ok(())
}

/// relay.health, written whole (a new file renamed over the old); an error is printed, not fatal.
fn write_health(body: &str) {
    let dir = std::path::Path::new(HEALTH).parent().unwrap();
    if let Err(e) = std::fs::create_dir_all(dir) {
        println!("health: {}", sys::oserror(&e, &dir.to_string_lossy()));
        return;
    }
    let tmp = format!("{HEALTH}.new");
    let res = std::fs::write(&tmp, body)
        .map_err(|e| sys::oserror(&e, &tmp))
        .and_then(|_| std::fs::rename(&tmp, HEALTH).map_err(|e| sys::oserror(&e, &tmp)));
    if let Err(e) = res {
        println!("health: {e}");
    }
}

/// The relay's flows, its rules and lanes, and their health records (docs/adr/0007-one-flow-model.md).
struct FlowRecords {
    flows: Vec<crate::flow::Flow>,
    trackers: Vec<flow_health::Tracker>,
    host: String,
    declaration: String,
}

impl FlowRecords {
    fn new(cfg: &Config) -> FlowRecords {
        let flows: Vec<crate::flow::Flow> = crate::flow::from_config(cfg).flows.into_iter().filter(|f| f.role() == "relay").collect();
        let names: Vec<String> = flows.iter().map(|f| f.name.clone()).collect();
        flow_health::prune(&["relay-", "lane-"], &names); // a rule or lane the declaration no longer has
        let trackers = vec![flow_health::Tracker::default(); flows.len()];
        FlowRecords { flows, trackers, host: crate::flow::host(), declaration: cfg.path.clone() }
    }

    /// Write every record; `of` gives each flow's readiness, counts and latest error.
    fn write(&mut self, of: impl Fn(&crate::flow::Flow) -> (flow_health::Readiness, flow_health::Counts, Option<String>)) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        for (f, t) in self.flows.iter().zip(self.trackers.iter_mut()) {
            let (ready, c, err) = of(f);
            t.update(now, &c, err.as_deref());
            let v = flow_health::record(f, &self.host, &self.declaration, now, ready, &c, t);
            if let Some(p) = f.health_path() {
                if let Err(e) = flow_health::write(&p, &v) {
                    println!("flow health: {}", sys::oserror(&e, &p));
                }
            }
        }
    }

    /// Every record with one readiness and no counts: while the relay waits, or after a refusal.
    fn write_all(&mut self, ready: flow_health::Readiness, err: Option<String>) {
        let failed = u64::from(err.is_some());
        self.write(|f| (ready, flow_health::Counts { failed, sent: vec![0; f.to.len()], ..Default::default() }, err.clone()));
    }

    /// From the relay's running state: each UDP rule, each TCP rule and each lane.
    fn write_running(
        &mut self,
        r: &Relay,
        state: &[RuleState],
        tcp: &[(&RelayRule, Arc<relay_tcp::Counters>)],
        lanes: &crate::l2::Supervisor,
    ) {
        use flow_health::{Counts, Readiness};
        use std::sync::atomic::Ordering::Relaxed;
        let udp: std::collections::HashMap<String, &RuleState> = state.iter().map(|s| (crate::flow::rule_name(s.rule), s)).collect();
        let tcp: std::collections::HashMap<String, &Arc<relay_tcp::Counters>> =
            tcp.iter().map(|(rule, c)| (crate::flow::rule_name(rule), c)).collect();
        self.write(|f| {
            if let Some(st) = udp.get(&f.name) {
                let (fwd, back) = if st.rule.link_initiated() { (st.to_remote, st.to_link) } else { (st.to_link, st.to_remote) };
                let ready = if st.held.as_ref().is_some_and(|h| !h.held()) { Readiness::HeldOff } else { Readiness::Ready };
                // what the kernel path forwarded never reached the sockets: from the rule's one remote, to the link
                let mut seen = st.seen.clone();
                if let Some(first) = seen.first_mut() {
                    *first += st.kernel_to_link + st.kernel_failed;
                }
                let c = Counts {
                    messages_in: st.received + st.kernel_to_link + st.kernel_failed,
                    failed: st.send_errors + st.kernel_failed,
                    sent: vec![fwd + st.kernel_to_link],
                    replies: f.replies.then_some(back),
                    denied: Some(st.denied),
                    identities: Some(seen),
                    extra: if st.kslot.is_some() || st.kernel_to_link > 0 {
                        vec![
                            ("kernel_to_link".into(), serde_json::json!(st.kernel_to_link)),
                            ("kernel_failed".into(), serde_json::json!(st.kernel_failed)),
                        ]
                    } else {
                        vec![]
                    },
                    ..Default::default()
                };
                return (ready, c, st.last_error.clone());
            }
            if let Some(k) = tcp.get(&f.name) {
                let n = |a: &std::sync::atomic::AtomicU64| a.load(Relaxed);
                let c = Counts {
                    messages_in: n(&k.accepted),
                    failed: n(&k.send_errors),
                    sent: vec![n(&k.connected)],
                    denied: Some(n(&k.denied)),
                    identities: Some(k.seen.iter().map(n).collect()),
                    extra: vec![
                        ("connections".into(), serde_json::json!(n(&k.open))),
                        ("over_limit".into(), serde_json::json!(n(&k.over_limit))),
                        ("broken".into(), serde_json::json!(n(&k.broken))),
                        ("bytes_to_link".into(), serde_json::json!(n(&k.bytes_to_link))),
                        ("bytes_to_remote".into(), serde_json::json!(n(&k.bytes_to_remote))),
                        // segments the listener's source filter refused before the handshake (#48)
                        ("listener_drops".into(), serde_json::json!(relay_tcp::listener_drops(k.listen_fd.load(Relaxed)))),
                    ],
                    ..Default::default()
                };
                return (Readiness::Ready, c, k.last_error.lock().ok().and_then(|e| e.clone()));
            }
            if let Some(l) = r.l2.iter().find(|l| format!("lane-{}", l.name) == f.name) {
                let lc = crate::l2::counts(l);
                let sup = lanes.state(r, &l.name);
                let c = Counts {
                    messages_in: lc.from_port,
                    // each drift and each failed attempt to build it again is a failure, so the last error says why
                    failed: lc.send_failed + sup.failures,
                    sent: vec![lc.sent],
                    replies: Some(lc.from_tunnel),
                    dropped: Some(lc.dropped),
                    identities: Some(lc.per_mac),
                    extra: vec![("rebuilds".into(), serde_json::json!(sup.rebuilds))],
                    ..Default::default()
                };
                // closed on its own: refused while a check before building it again fails, held off while it is rebuilt
                let ready = match (&sup.closed, sup.refused) {
                    (Some(_), true) => Readiness::Refused,
                    (Some(_), false) => Readiness::HeldOff,
                    (None, _) if lc.up => Readiness::Ready,
                    (None, _) => Readiness::HeldOff,
                };
                return (ready, c, sup.closed);
            }
            (Readiness::Waiting, Counts { sent: vec![0; f.to.len()], ..Default::default() }, None)
        });
    }
}

/// The interfaces the relay needs before it can start: the link interface, the remote interface
/// unless the relay makes it itself (transport "boundary"), and each lane's port.
fn needed(r: &Relay) -> Vec<&String> {
    let mut v = vec![&r.link_interface];
    if r.transport != "boundary" {
        v.insert(0, &r.remote_interface);
    }
    v.extend(r.l2.iter().map(|l| &l.port)); // a lane's dedicated port: a USB adapter may come late too
    v
}

/// Wait until every needed interface exists, and each lane's address and peer are on the mesh
/// interface, writing relay.health (what it waits for) every 2 s.
/// Some(exit code) when a stop signal comes first.
fn wait_interfaces(r: &Relay, records: &mut FlowRecords) -> Option<i32> {
    let mut said: Vec<String> = Vec::new();
    let mut last: Option<Instant> = None;
    loop {
        let mut missing: Vec<String> = needed(r).into_iter().filter(|i| !sys::exists(i)).cloned().collect();
        if missing.is_empty() {
            missing = crate::l2::waiting_for(r); // the lane's address and peer, which the mesh client adds after its interface
        }
        if missing.is_empty() {
            if !said.is_empty() {
                println!("goatrope relay: {} is there; starting", said.join(", "));
            }
            return None;
        }
        if missing != said {
            println!("goatrope relay: waiting for {} (not there yet)", missing.join(", "));
            said = missing.clone();
        }
        if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(2)) {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
            let w: Vec<String> = missing.iter().map(|m| serde_json::Value::String(m.clone()).to_string()).collect();
            write_health(&format!("{{\"time\": {}, \"waiting\": [{}], \"rules\": [], \"proxies\": []}}", json_float(now), w.join(", ")));
            records.write_all(flow_health::Readiness::Waiting, None);
            last = Some(Instant::now());
        }
        if sys::stop_requested() {
            println!("goatrope relay: stopping on a signal");
            return Some(crate::EXIT_OK);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// The reassembly counters when the relay started; relay.health reports what happened since.
static REASM_AT_START: std::sync::OnceLock<(u64, u64)> = std::sync::OnceLock::new();

/// Why the relay stopped, said once by `stopping` and written to relay.health by `run` (#46).
static STOPPED: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Print why the relay stops, and keep it for relay.health.
fn stopping(msg: String) {
    eprintln!("{msg}");
    if let Ok(mut g) = STOPPED.lock() {
        *g = Some(msg.trim_start_matches("goatrope relay: stopping: ").to_string());
    }
}

/// ("refused" or "stopped", why) when relay.health is the record of a relay that exited.
fn exited(v: &serde_json::Value) -> Option<(&'static str, String)> {
    ["refused", "stopped"].into_iter().find_map(|k| v[k].as_str().map(|w| (k, w.to_string())))
}

/// relay.health after the relay refused (exit 2) or stopped (exit 1): what `check` and `status` show,
/// so the operator reads why without the journal.
fn record_exit(kind: &str, why: &str) {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
    write_health(&format!(
        "{{\"time\": {}, \"{kind}\": {}, \"rules\": [], \"proxies\": []}}",
        json_float(now),
        serde_json::Value::String(why.to_string())
    ));
}

pub fn run(cfg: &Config) -> i32 {
    // first, so a stop request during start-up still ends in the loop, which removes what it added
    sys::catch_stop_signals();
    // a kernel-path filter left by a relay that did not stop cleanly forwards with no relay behind
    // it: remove it before anything else, whatever this declaration says, or do not start
    if let Err(e) = kpath::detach_all() {
        eprintln!("goatrope relay: refused: {e}");
        record_exit("refused", &e.to_string());
        return crate::EXIT_REFUSED;
    }
    let mut records = FlowRecords::new(cfg);
    if let Some(code) = wait_interfaces(cfg.relay.as_ref().unwrap(), &mut records) {
        return code;
    }
    if let Err(e) = preflight(cfg) {
        eprintln!("goatrope relay: refused: {}", e.0);
        records.write_all(flow_health::Readiness::Refused, Some(format!("refused: {}", e.0)));
        record_exit("refused", &e.0);
        return crate::EXIT_REFUSED;
    }
    match serve(cfg, &mut records) {
        Ok(code) => {
            if code == crate::EXIT_ERROR {
                let why = STOPPED.lock().ok().and_then(|g| g.clone()).unwrap_or_else(|| "stopped (exit 1)".into());
                record_exit("stopped", &why);
            }
            code
        }
        Err(e) => {
            eprintln!("goatrope relay: {e}");
            record_exit("stopped", &e);
            crate::EXIT_ERROR
        }
    }
}

fn serve(cfg: &Config, records: &mut FlowRecords) -> Result<i32, String> {
    REASM_AT_START.get_or_init(reassembly);
    let r = cfg.relay.as_ref().unwrap();
    let link_ip = r.link_address.split('/').next().unwrap_or_default();
    let link_addr: IpAddr = link_ip.parse().map_err(|_| format!("bad link address {link_ip}"))?;
    let ip = |s: &str| -> Result<IpAddr, String> { s.parse().map_err(|_| format!("bad address {s}")) };
    // Every socket is bound to an interface (SO_BINDTODEVICE), which the kernel keeps as its index. A mesh client
    // that restarts deletes and recreates its interface (NetBird's wt0 does), and a USB adapter that is replugged
    // comes back the same way: under a new index the sockets receive nothing.
    let bound_to: Bound = [&r.remote_interface, &r.link_interface].iter().map(|i| (i.to_string(), ifindex(i))).collect();
    let mut state: Vec<RuleState> = Vec::new();
    let mut tcp: Vec<(&RelayRule, Arc<relay_tcp::Counters>)> = Vec::new();
    // dropped on every path out of serve, which removes the proxy addresses it added
    let mut proxies = Proxies::new(r)?;
    proxies.check_tunnels();
    let own = link_addr;
    for rule in &r.rules {
        let link_addr = rule_link_ip(rule, own);
        let held = proxies.hold(link_addr);
        let free = held.is_some();
        let link_ip = link_addr.to_string();
        let l2r = rule.link_initiated();
        let remote = ip(&rule.remote)?;
        let (clients, dests) = if l2r {
            let dests = rule.remotes.iter().map(|a| Ok(SocketAddr::new(ip(a)?, rule.remote_port))).collect::<Result<Vec<_>, String>>()?;
            (rule.sources.iter().map(|s| ip(s)).collect::<Result<Vec<_>, _>>()?, dests)
        } else {
            (vec![remote], vec![SocketAddr::new(ip(&rule.target)?, rule.target_port)])
        };
        let on = if rule.group.is_empty() { link_ip.to_string() } else { format!("group {}", rule.group) };
        let shown = if l2r {
            format!(
                "{} -> {on}:{} on {} => {} -> {} on {} ({} {})",
                rule.sources.join(","),
                rule.listen_port,
                r.link_interface,
                r.remote_interface,
                dest_of(rule),
                r.remote_interface,
                rule.protocol,
                rule.direction
            )
        } else {
            format!(
                "{} -> {}:{} => {link_ip} -> {} on {} ({} {})",
                rule.remote,
                r.remote_interface,
                rule.listen_port,
                dest_of(rule),
                r.link_interface,
                rule.protocol,
                rule.direction
            )
        };
        if rule.protocol == "tcp" {
            let c = relay_tcp::start(r, rule, link_addr, held, clients, dests[0])?;
            tcp.push((rule, c));
            println!("goatrope relay: {shown}");
            continue;
        }
        let (listen, outs) = if l2r {
            let listen = if rule.group.is_empty() {
                bound_free(&r.link_interface, link_addr, rule.listen_port, free)
            } else {
                group_receiver(&r.link_interface, link_addr, ip(&rule.group)?, rule.listen_port)
            };
            let listen = sized(listen, rule).map_err(|e| sys::strerror(&e))?;
            let outs = clients.iter().map(|_| sized(bound(&r.remote_interface, any_of(remote), 0), rule)).collect::<io::Result<Vec<_>>>();
            (listen, outs.map_err(|e| sys::strerror(&e))?)
        } else {
            let listen = sized(bound(&r.remote_interface, any_of(remote), rule.listen_port), rule).map_err(|e| sys::strerror(&e))?;
            let out = if rule.multicast() {
                group_sender(&r.link_interface, link_addr, rule.ttl, free)
            } else {
                bound_free(&r.link_interface, link_addr, 0, free)
            };
            (listen, vec![sized(out, rule).map_err(|e| sys::strerror(&e))?])
        };
        let n = clients.len();
        state.push(RuleState {
            rule,
            clients,
            dests,
            listen,
            outs,
            peers: vec![None; n],
            // replies go back to one sender; a group rule has none
            replies: (l2r && rule.group.is_empty()) || rule.direction == "both",
            held,
            own: if rule.group.is_empty() { None } else { Some(link_addr) },
            to_link: 0,
            to_remote: 0,
            denied: 0,
            send_errors: 0,
            kslot: None,
            kernel_to_link: 0,
            kernel_seen: 0,
            kernel_failed: 0,
            received: 0,
            seen: vec![0; n],
            last_error: None,
        });
        println!("goatrope relay: {shown}");
    }
    // the kernel path, for the rules it can carry; dropped on every path out of serve, which detaches it
    let (mut kpath, mut kernel) = start_kernel_path(r, own, &mut state);
    // what is left of the kernel path (its maps, removing its filter) needs no CAP_BPF, and with
    // no kernel path nothing does: drop it whatever happened
    if let Err(e) = kpath::drop_cap_bpf() {
        println!("goatrope relay: CAP_BPF not dropped: {e}");
    }
    // each polled socket: (rule state, None for its listening socket or Some(client) for an outgoing one)
    let slots: Vec<(usize, Option<usize>)> = state
        .iter()
        .enumerate()
        .flat_map(|(i, s)| std::iter::once((i, None)).chain((0..s.outs.len()).map(move |k| (i, Some(k)))))
        .collect();
    health(r, &state, &tcp, &proxies, &bound_to, &kernel)?; // at once, so a service manager sees it running
    let mut lanes = crate::l2::Supervisor::new(r);
    records.write_running(r, &state, &tcp, &lanes);
    let mut last = Instant::now();
    let mut path = Batched::new();
    let mut denied_log = DeniedLog(None);
    loop {
        if sys::stop_requested() {
            crate::l2::close_all();
            println!("goatrope relay: stopping on a signal");
            return Ok(crate::EXIT_OK);
        }
        proxies.step();
        let mut fds: Vec<libc::pollfd> = slots
            .iter()
            .map(|&(i, o)| match o {
                None => state[i].listen.as_raw_fd(),
                Some(k) => state[i].outs[k].as_raw_fd(),
            })
            .map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 })
            .collect();
        if let Some(fd) = proxies.fd() {
            fds.push(libc::pollfd { fd, events: libc::POLLIN, revents: 0 }); // last; read in proxies.step()
        }
        // SAFETY: fds is a valid array of pollfd of the length given (poll with none is a sleep).
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, proxies.timeout_ms(1000)) };
        if n > 0 {
            // the proxy's fd, if any, is last and has no slot: zip stops before it
            for (pfd, &(i, out)) in fds.iter().zip(slots.iter()) {
                if pfd.revents != 0 {
                    if out.is_some() {
                        // a reply goes to the remote the kernel path last forwarded for, when it forwarded since
                        kernel_peer(&kpath, &mut state[i]);
                    }
                    path.pump(&mut state[i], out, &mut denied_log);
                }
            }
        }
        if last.elapsed() >= Duration::from_secs(2) {
            proxies.check_tunnels();
            // netfilter as it is now: a rule that appears while the kernel path runs would not see its
            // datagrams, so unless the bypass is declared the kernel path goes and user space forwards
            if kpath.is_some() && !r.kernel_path_bypasses_netfilter {
                let why = match kpath::netfilter_applies(&r.remote_interface, &r.link_interface) {
                    Ok(None) => None,
                    Ok(Some(w)) => Some(w),
                    Err(e) => Some(format!("netfilter's rules cannot be read ({e})")),
                };
                if let Some(why) = why {
                    let why = format!("detached while running: {why}; kernel_path_bypasses_netfilter is not declared");
                    // fail closed: a filter that cannot be removed would keep forwarding past netfilter,
                    // so the relay stops; ExecStopPost removes it and the restart's preflight refuses
                    if let Some(k) = kpath.take() {
                        if let Err(e) = k.detach() {
                            println!("goatrope relay: kernel path must go ({why}) and its filter could not be removed: {e}; stopping");
                            return Ok(crate::EXIT_ERROR);
                        }
                    }
                    println!("goatrope relay: kernel path {why}; every datagram is forwarded in user space");
                    for st in state.iter_mut() {
                        st.to_link += st.kernel_to_link;
                        // the flow's record keeps counting them as received from the rule's remote
                        st.received += st.kernel_to_link;
                        if let Some(first) = st.seen.first_mut() {
                            *first += st.kernel_to_link;
                        }
                        st.kernel_to_link = 0;
                        st.kslot = None;
                    }
                    kernel = format!("{{\"loaded\": false, \"why\": {}}}", crate::send::json_str(&why));
                }
            }
            if let Some(k) = &mut kpath {
                // an address added to or removed from the WireGuard interface, or a new link MTU
                if let Err(e) = k.refresh() {
                    println!("goatrope relay: kernel path: cannot update its addresses: {e}");
                }
                for st in state.iter_mut() {
                    if let Some((_, n, failed)) = st.kslot.and_then(|i| k.slot(i)) {
                        st.kernel_to_link = n;
                        st.kernel_failed = failed;
                    }
                }
            }
            health(r, &state, &tcp, &proxies, &bound_to, &kernel)?;
            records.write_running(r, &state, &tcp, &lanes);
            last = Instant::now();
            let routed = routed_remotes(r);
            if !routed.is_empty() {
                crate::l2::close_all();
                stopping(format!("goatrope relay: stopping: {}", routed.join("; ")));
                return Ok(crate::EXIT_ERROR);
            }
            let fwd = forwarding(r);
            if !fwd.is_empty() {
                crate::l2::close_all();
                stopping(format!("goatrope relay: stopping: IP forwarding was turned on ({}){}", fwd.join(", "), default_note()));
                return Ok(crate::EXIT_ERROR);
            }
            // an interface gone or made again under a new index: the sockets on it receive nothing. Stop; the
            // service starts the relay again, which waits for the interface and binds to it as it is then.
            for (name, was) in &bound_to {
                match ifindex(name) {
                    Some(n) if Some(n) == *was => {}
                    Some(n) => {
                        crate::l2::close_all();
                        stopping(format!(
                            "goatrope relay: stopping: {name} was made again (index {} -> {n}); the service starts the relay again on it",
                            was.map(|w| w.to_string()).unwrap_or("none".into())
                        ));
                        return Ok(crate::EXIT_ERROR);
                    }
                    None => {
                        crate::l2::close_all();
                        stopping(format!(
                            "goatrope relay: stopping: {name} is gone; the service starts the relay again, and it waits for {name}"
                        ));
                        return Ok(crate::EXIT_ERROR);
                    }
                }
            }
            if r.transport == "boundary" {
                let drift = boundary::check(r.boundary.as_ref().unwrap(), &r.remote_interface);
                if !drift.is_empty() {
                    stopping(format!(
                        "goatrope relay: stopping: {} no longer matches the declaration: {}",
                        r.remote_interface,
                        drift.join("; ")
                    ));
                    return Ok(crate::EXIT_ERROR);
                }
            }
            if let Err(e) = crate::relay_filter::tick(r) {
                crate::l2::close_all();
                stopping(format!("goatrope relay: stopping: {e}"));
                return Ok(crate::EXIT_ERROR);
            }
            // each lane on its own: one that drifts is closed and built again, and nothing else stops (#54)
            if let Err(e) = lanes.tick(r) {
                crate::l2::close_all();
                stopping(format!("goatrope relay: stopping: {e}"));
                return Ok(crate::EXIT_ERROR);
            }
        }
    }
}

/// Each remote the relay trusts by its source address (a rule's `remote`, a proxy's `remote`, a lane's
/// `peer`) whose WireGuard peer on the mesh is allowed more than that one address (#41). WireGuard
/// binds a peer's allowed IPs to its key, so a source address names one machine only when its peer
/// is allowed that address alone; a routing peer (a NetBird network route) can send from any address
/// in its route. A rule may accept that by name (`accept_routed_remote = true`); a lane cannot. A
/// remote no peer holds yet is not reported: the mesh client adds peers after its interface.
fn routed_remotes(r: &Relay) -> Vec<String> {
    let mut out = Vec::new();
    if r.transport != "mesh" {
        return out; // the boundary interface is goatrope's own, its one peer allowed one address
    }
    let Ok(dev) = nl::wg_get(&r.remote_interface) else { return out };
    let accepted = |remote: &str| r.rules.iter().any(|x| x.remote == remote && x.accept_routed_remote);
    let mut seen: Vec<String> = Vec::new();
    let mut look = |remote: &str, what: String, may_accept: bool| {
        let Ok(ip) = remote.parse::<IpAddr>() else { return };
        let host = if ip.is_ipv4() { 32 } else { 128 };
        if let Some((net, cidr)) = nl::owning_route(&dev, ip) {
            if cidr < host && !(may_accept && accepted(remote)) && !seen.contains(&what) {
                let fix = if may_accept {
                    "; declare accept_routed_remote = true on the rule to accept that, or give the peer a host route"
                } else {
                    "; a lane's far end must be allowed its one address"
                };
                out.push(format!(
                    "{what} {remote} is reached through a WireGuard peer on {} allowed {net}/{cidr}, not that one address: any machine behind that peer could send as {remote}{fix}",
                    r.remote_interface
                ));
                seen.push(what);
            }
        }
    };
    for rule in &r.rules {
        if !rule.group.is_empty() {
            continue; // a group rule only sends to its remotes and takes no replies: it trusts no remote's address
        }
        look(&rule.remote, format!("the remote of the rule on {} port {}:", rule.protocol, rule.listen_port), true);
    }
    for p in &r.proxies {
        look(&p.remote, format!("the remote of proxy address {}:", p.address), true);
    }
    for l in &r.l2 {
        look(&l.peer, format!("the peer of lane {}:", l.name), false);
    }
    out
}

/// The interface's index; None when there is no such interface.
pub(crate) fn ifindex(name: &str) -> Option<u32> {
    sys::read(&format!("/sys/class/net/{name}/ifindex")).and_then(|s| s.parse().ok())
}

/// Load and attach the kernel path for the rules it can carry: UDP, `remote-to-link`, IPv4, no
/// proxy address. Returns it (None when not declared or not loaded) and the
/// `kernel_path` object of relay.health.
fn start_kernel_path(r: &Relay, own: IpAddr, state: &mut [RuleState]) -> (Option<kpath::KernelPath>, String) {
    if !r.kernel_path {
        return (None, "{\"loaded\": false, \"why\": \"not declared (kernel_path = true turns it on)\"}".to_string());
    }
    let IpAddr::V4(link) = own else {
        return (None, "{\"loaded\": false, \"why\": \"the link address is IPv6\"}".to_string());
    };
    let mut rules = Vec::new();
    let mut slots = Vec::new();
    for (i, st) in state.iter().enumerate() {
        let (Some(IpAddr::V4(remote)), Some(SocketAddr::V4(dest))) = (st.clients.first().copied(), st.dests.first().copied()) else {
            continue;
        };
        // a `both` rule stays in user space: the link filter admits the target's replies only for
        // flows conntrack saw leave, and a kernel-path datagram never passes conntrack
        if st.rule.direction != "remote-to-link" || st.held.is_some() || st.outs.len() != 1 {
            continue;
        }
        let Ok(link_port) = st.outs[0].local_addr().map(|a| a.port()) else { continue };
        slots.push(i);
        rules.push(kpath::KRule {
            remote,
            listen_port: st.rule.listen_port,
            link,
            link_port,
            target: *dest.ip(),
            target_port: dest.port(),
        });
    }
    let mode = if r.kernel_path_bypasses_netfilter {
        "bypasses netfilter (accepted by kernel_path_bypasses_netfilter)"
    } else {
        "netfilter had no rule for these interfaces at start"
    };
    // the link address and each proxy address belong to the link side: a datagram to one of them on
    // the WireGuard interface is never the kernel path's, even when that interface holds the address
    let exclude: Vec<std::net::Ipv4Addr> =
        std::iter::once(link).chain(r.rules.iter().filter_map(|x| x.link_address.as_deref()?.parse().ok())).collect();
    match kpath::KernelPath::start(&r.remote_interface, &r.link_interface, &rules, &exclude, r.kernel_path_bypasses_netfilter) {
        Ok(k) => {
            for (slot, &i) in slots.iter().enumerate() {
                state[i].kslot = Some(slot as u32);
            }
            println!(
                "goatrope relay: kernel path on {} (tc ingress, pref {}): {} rule(s), {mode}; denials, fragments, replies and the other rules stay in user space",
                r.remote_interface,
                kpath::PRIO,
                k.rules
            );
            let j = format!(
                "{{\"loaded\": true, \"rules\": {}, \"mode\": {}, \"unmatched_locals\": {}}}",
                k.rules,
                crate::send::json_str(mode),
                k.unmatched_locals
            );
            (Some(k), j)
        }
        Err(e) => {
            println!("goatrope relay: kernel path not loaded ({e}); every datagram is forwarded in user space");
            (None, format!("{{\"loaded\": false, \"why\": {}}}", crate::send::json_str(&e)))
        }
    }
}

/// Take the remote the kernel path last forwarded for as the rule's peer, when it has forwarded since
/// the last look; replies (user space) go there.
fn kernel_peer(k: &Option<kpath::KernelPath>, st: &mut RuleState) {
    let (Some(k), Some(slot)) = (k, st.kslot) else { return };
    if let Some((Some(peer), n, _)) = k.slot(slot) {
        if n != st.kernel_seen {
            st.kernel_seen = n;
            st.kernel_to_link = n;
            if let Some(p) = st.peers.first_mut() {
                *p = Some(peer);
            }
        }
    }
}

/// The address a rule's link-side sockets bind to: its proxy address, else the relay's own.
fn rule_link_ip(rule: &RelayRule, own: IpAddr) -> IpAddr {
    rule.link_address.as_deref().and_then(|a| a.parse().ok()).unwrap_or(own)
}

// ---------------------------------------------------------------- the UDP data path (docs/adr/0006)

/// Rate-limits the "denied" line: one every 10 s at most.
struct DeniedLog(Option<Instant>);

/// How datagrams cross the relay. Every UDP rule is forwarded through this one interface; ADR 0006
/// records what was measured for each way of doing it.
trait Datapath {
    /// Forward what is waiting on one of a rule's sockets: its listening socket (`out` None), or the
    /// outgoing socket of client `out` (the replies). Every datagram is either sent and counted, or
    /// denied or failed and counted.
    fn pump(&mut self, st: &mut RuleState, out: Option<usize>, log: &mut DeniedLog);
}

/// Datagrams per system call.
const BATCH: usize = 64;
/// Batches taken from one socket before the others are served.
const ROUNDS: usize = 8;
const DGRAM: usize = 65535;

/// User space, batched: recvmmsg takes up to BATCH datagrams in one call, the rule is applied to each,
/// and sendmmsg sends the allowed ones in one call. The bytes are not copied in between.
struct Batched {
    bufs: Vec<u8>,
    lens: Vec<usize>,
    from: Vec<libc::sockaddr_storage>,
    to: Vec<libc::sockaddr_storage>,
    keep: Vec<usize>,
}

impl Batched {
    fn new() -> Batched {
        // SAFETY: an all-zero sockaddr_storage is a valid value.
        let zero: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        Batched {
            bufs: vec![0u8; BATCH * DGRAM],
            lens: vec![0; BATCH],
            from: vec![zero; BATCH],
            to: vec![zero; BATCH],
            keep: Vec::with_capacity(BATCH),
        }
    }

    /// Up to BATCH datagrams from sock, without waiting; their lengths and sources are in self.
    fn recv(&mut self, sock: &UdpSocket) -> usize {
        let base = self.bufs.as_mut_ptr();
        let mut iov: Vec<libc::iovec> =
            // SAFETY: each pointer is inside bufs, DGRAM bytes apart.
            (0..BATCH).map(|i| libc::iovec { iov_base: unsafe { base.add(i * DGRAM) } as *mut libc::c_void, iov_len: DGRAM }).collect();
        // SAFETY: an all-zero mmsghdr is a valid value; the pointers are filled below.
        let mut msgs: Vec<libc::mmsghdr> = (0..BATCH).map(|_| unsafe { std::mem::zeroed() }).collect();
        for (i, m) in msgs.iter_mut().enumerate() {
            m.msg_hdr.msg_name = &mut self.from[i] as *mut _ as *mut libc::c_void;
            m.msg_hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            m.msg_hdr.msg_iov = &mut iov[i];
            m.msg_hdr.msg_iovlen = 1;
        }
        // SAFETY: msgs, iov, from and bufs outlive the call and hold BATCH entries each.
        let n = unsafe {
            libc::recvmmsg(sock.as_raw_fd(), msgs.as_mut_ptr(), BATCH as libc::c_uint, libc::MSG_DONTWAIT as _, std::ptr::null_mut())
        };
        if n <= 0 {
            return 0;
        }
        for (i, m) in msgs.iter().take(n as usize).enumerate() {
            self.lens[i] = m.msg_len as usize;
        }
        n as usize
    }

    /// Send the datagrams in self.keep to the addresses in self.to; returns (sent, failed).
    /// Send the kept datagrams: (sent, failed, the last failure's errno).
    fn send(&mut self, sock: &UdpSocket) -> (u64, u64, Option<i32>) {
        let base = self.bufs.as_mut_ptr();
        let mut iov: Vec<libc::iovec> = self
            .keep
            .iter()
            // SAFETY: each pointer is inside bufs, at a datagram received into it.
            .map(|&i| libc::iovec { iov_base: unsafe { base.add(i * DGRAM) } as *mut libc::c_void, iov_len: self.lens[i] })
            .collect();
        // SAFETY: an all-zero mmsghdr is a valid value; the pointers are filled below.
        let mut msgs: Vec<libc::mmsghdr> = (0..self.keep.len()).map(|_| unsafe { std::mem::zeroed() }).collect();
        for (j, m) in msgs.iter_mut().enumerate() {
            let len = match self.to[j].ss_family as libc::c_int {
                libc::AF_INET6 => std::mem::size_of::<libc::sockaddr_in6>(),
                _ => std::mem::size_of::<libc::sockaddr_in>(),
            };
            m.msg_hdr.msg_name = &mut self.to[j] as *mut _ as *mut libc::c_void;
            m.msg_hdr.msg_namelen = len as libc::socklen_t;
            m.msg_hdr.msg_iov = &mut iov[j];
            m.msg_hdr.msg_iovlen = 1;
        }
        let (mut sent, mut failed, mut at, mut errno) = (0u64, 0u64, 0usize, None);
        while at < msgs.len() {
            // SAFETY: msgs[at..] and what it points to outlive the call.
            let k = unsafe {
                libc::sendmmsg(sock.as_raw_fd(), msgs[at..].as_mut_ptr(), (msgs.len() - at) as libc::c_uint, libc::MSG_DONTWAIT as _)
            };
            if k > 0 {
                sent += k as u64;
                at += k as usize;
            } else {
                // the datagram at `at` cannot be sent (no route, no peer, a full buffer): dropped and counted
                failed += 1;
                errno = io::Error::last_os_error().raw_os_error();
                at += 1;
            }
        }
        (sent, failed, errno)
    }
}

fn to_sockaddr(a: SocketAddr, out: &mut libc::sockaddr_storage) {
    match a {
        SocketAddr::V4(v) => {
            // SAFETY: sockaddr_storage is large enough and aligned for a sockaddr_in.
            let sa = unsafe { &mut *(out as *mut libc::sockaddr_storage as *mut libc::sockaddr_in) };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = v.port().to_be();
            sa.sin_addr.s_addr = u32::from_ne_bytes(v.ip().octets());
        }
        SocketAddr::V6(v) => {
            // SAFETY: sockaddr_storage is large enough and aligned for a sockaddr_in6.
            let sa = unsafe { &mut *(out as *mut libc::sockaddr_storage as *mut libc::sockaddr_in6) };
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_port = v.port().to_be();
            sa.sin6_addr.s6_addr = v.ip().octets();
            sa.sin6_flowinfo = 0;
            sa.sin6_scope_id = v.scope_id();
        }
    }
}

fn from_sockaddr(s: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match s.ss_family as libc::c_int {
        libc::AF_INET => {
            // SAFETY: the family says this storage holds a sockaddr_in.
            let sa = unsafe { &*(s as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
            Some(SocketAddr::new(IpAddr::from(sa.sin_addr.s_addr.to_ne_bytes()), u16::from_be(sa.sin_port)))
        }
        libc::AF_INET6 => {
            // SAFETY: the family says this storage holds a sockaddr_in6.
            let sa = unsafe { &*(s as *const libc::sockaddr_storage as *const libc::sockaddr_in6) };
            Some(SocketAddr::new(IpAddr::from(sa.sin6_addr.s6_addr), u16::from_be(sa.sin6_port)))
        }
        _ => None,
    }
}

impl Datapath for Batched {
    fn pump(&mut self, st: &mut RuleState, out: Option<usize>, log: &mut DeniedLog) {
        let rule = st.rule;
        let l2r = rule.link_initiated();
        // a send toward the link from a proxy address the relay does not hold is a send error
        let link_blocked = st.held.as_ref().is_some_and(|h| !h.held());
        for _ in 0..ROUNDS {
            let n = self.recv(match out {
                None => &st.listen,
                Some(k) => &st.outs[k],
            });
            if n == 0 {
                return;
            }
            // (datagram, the socket it leaves by: Some(client) for an outgoing one, None for the listening one)
            let mut via: Vec<(usize, Option<usize>, SocketAddr)> = Vec::with_capacity(n);
            for i in 0..n {
                let Some(src) = from_sockaddr(&self.from[i]) else {
                    st.denied += 1;
                    continue;
                };
                match out {
                    None => {
                        if Some(src.ip()) == st.own {
                            continue; // this machine's own datagram to the group: never sent back where it came from
                        }
                        let Some(c) = st.clients.iter().position(|a| *a == src.ip()) else {
                            st.denied += 1;
                            if log.0.is_none_or(|t| t.elapsed() > Duration::from_secs(10)) {
                                let allowed = if l2r { rule.sources.join(", ") } else { rule.remote.clone() };
                                println!("denied: {}:{} -> port {} (allowed: {allowed})", src.ip(), src.port(), rule.listen_port);
                                log.0 = Some(Instant::now());
                            }
                            continue;
                        };
                        st.peers[c] = Some(src);
                        st.received += 1;
                        st.seen[c] += 1;
                        if !l2r && link_blocked {
                            st.blocked();
                        } else if st.dests.is_empty() {
                            st.send_errors += 1;
                        } else {
                            // one copy per destination: one machine, the group, or (a group rule) every remote
                            via.extend(st.dests.iter().map(|&to| (i, Some(c), to)));
                        }
                    }
                    Some(k) => match st.peers[k].filter(|_| st.replies && st.dests.contains(&src)) {
                        Some(_) if l2r && link_blocked => st.blocked(),
                        Some(peer) => via.push((i, None, peer)),
                        None => st.denied += 1,
                    },
                }
            }
            // one sendmmsg per socket the datagrams leave by; each socket's datagrams in the order they arrived
            let mut socks: Vec<Option<usize>> = via.iter().map(|v| v.1).collect();
            socks.sort();
            socks.dedup();
            for sk in socks {
                let mine: Vec<(usize, SocketAddr)> = via.iter().filter(|v| v.1 == sk).map(|v| (v.0, v.2)).collect();
                // at most BATCH per sendmmsg: a group rule sends each datagram to several remotes
                for chunk in mine.chunks(BATCH) {
                    self.keep.clear();
                    for &(i, to) in chunk {
                        let j = self.keep.len();
                        to_sockaddr(to, &mut self.to[j]);
                        self.keep.push(i);
                    }
                    let (sent, failed, errno) = self.send(match sk {
                        Some(c) => &st.outs[c],
                        None => &st.listen,
                    });
                    // from the listening socket toward the rule's destination; back toward the sender for replies
                    let toward_link = if sk.is_some() { !l2r } else { l2r };
                    if toward_link {
                        st.to_link += sent;
                    } else {
                        st.to_remote += sent;
                    }
                    st.send_errors += failed;
                    if let Some(e) = errno {
                        st.last_error = Some(format!("sendmmsg: {}", sys::strerror(&io::Error::from_raw_os_error(e))));
                    }
                }
            }
            if n < BATCH {
                return;
            }
        }
    }
}

// ---------------------------------------------------------------- install time: unit, check, status

pub fn banner(r: &Relay) -> String {
    let mut b = format!(
        "relay: default deny. It forwards only the {} declared rule(s) between {} and machines on {}, from its own address {}; everything else is dropped and counted.",
        r.rules.len(),
        r.remote_interface,
        r.link_interface,
        r.link_address
    );
    for p in &r.proxies {
        b.push_str(&format!(
            " Proxy address {} stands for {} on the link, held only while its tunnel is up and no other machine answers for it.",
            p.address, p.remote
        ));
    }
    b
}

/// The relay's unit, keyed by its path. Empty without a [relay].
pub fn render(cfg: &Config) -> std::collections::BTreeMap<String, String> {
    let mut files = std::collections::BTreeMap::new();
    if cfg.relay.is_none() {
        return files;
    }
    let proxy = !cfg.relay.as_ref().unwrap().proxies.is_empty();
    let h = format!(
        "# Written by goatrope {} from {}/goatrope.toml. goatrope uninstall removes it; do not edit.\n",
        crate::version(),
        crate::tap::ETC
    );
    files.insert(
        format!("/etc/systemd/system/{UNIT}"),
        format!(
            "{h}[Unit]
Description=goatrope: relay, the declared rules only (default deny)
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
ExecStart={bin} relay --config {etc}/goatrope.toml
# the kernel path's tc filter goes with the relay, however it stopped (docs/adr/0006-data-path.md)
ExecStopPost={bin} relay-kernel-off
Restart=on-failure
RestartSec=3
# a refusal (exit {refused}) is not restarted: the unit stays failed, and goatrope check shows it
RestartPreventExitStatus={refused}
{l2}# SO_BINDTODEVICE (and ARP probes for a proxy address) need CAP_NET_RAW; the boundary interface, proxy addresses and
# the kernel path's tc filter (netlink) need CAP_NET_ADMIN; loading the kernel path's program needs CAP_BPF, which
# the relay drops once it is attached
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_BPF
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN CAP_BPF
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths={state}
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX{packet}

[Install]
WantedBy=multi-user.target
",
            bin = crate::tap::BIN,
            etc = crate::tap::ETC,
            state = crate::tap::STATE_DIR,
            refused = crate::EXIT_REFUSED,
            // ARP probes and announcements for a proxy address go through a packet socket
            packet = if proxy { " AF_PACKET" } else { "" },
            l2 = crate::l2::unit_lines(cfg),
        ),
    );
    let r = cfg.relay.as_ref().unwrap();
    files.insert(crate::relay_filter::SYSCTL.to_string(), crate::relay_filter::sysctl_file(r, &h));
    if cfg.relay.as_ref().unwrap().l2.iter().any(|l| matches!(l.encap, crate::config::Encap::Udp(_))) {
        // GRE in UDP: the relay unit cannot load modules (ProtectKernelModules), so fou loads at boot
        let (path, text) = crate::fou::modules_file(&h);
        files.insert(path, text);
    }
    files
}

pub fn units(cfg: &Config) -> Vec<String> {
    if cfg.relay.is_some() {
        vec![UNIT.to_string()]
    } else {
        vec![]
    }
}

fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64()
}

/// relay.health as the relay wrote it, parsed, and its age in seconds.
fn read_health() -> Option<(serde_json::Value, f64)> {
    let v: serde_json::Value = serde_json::from_str(&su::read(HEALTH)?).ok()?;
    let t = v.get("time")?.as_f64()?;
    Some((v, now() - t))
}

/// Wait up to `seconds` for the relay to write relay.health or for its unit to stop.
pub fn settle(cfg: &Config, seconds: f64) {
    if cfg.relay.is_none() {
        return;
    }
    let end = Instant::now() + Duration::from_secs_f64(seconds);
    while Instant::now() < end {
        if read_health().is_some_and(|(_, age)| age < 1.5) || su::unit_active(UNIT) != "active" {
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

pub fn check(cfg: &Config) -> Vec<Item> {
    let mut items = Vec::new();
    // the kernel path's filter: what is attached against what the declaration would attach
    let active = cfg.relay.is_some() && su::unit_active(UNIT) == "active";
    let why = read_health().and_then(|(v, _)| v["kernel_path"]["why"].as_str().map(str::to_string));
    let (ok, want, have) = kpath::check_item(cfg.relay.as_ref(), active, why.as_deref());
    if cfg.relay.is_some() || !ok {
        item(&mut items, "relay-kernel-path", Some(ok), want, have);
    }
    if cfg.relay.is_none() {
        return items;
    }
    let (want, have) = match read_health() {
        Some((v, age)) => match exited(&v) {
            // a refusal or a stop, with its reason: what the operator fixes, without the journal
            Some((kind, why)) => (Some(false), format!("{kind} {age:.0} s ago: {why}")),
            None => (Some(age <= STALE_S), format!("written {age:.1} s ago")),
        },
        None => (Some(false), "absent".to_string()),
    };
    item(&mut items, "relay-health", want, format!("written in the last {STALE_S:.0} s"), have);
    // a relay requirement: an interface made later (a mesh client's, after a restart) starts with the default
    let on = forwarding_defaults();
    item(
        &mut items,
        "relay-forwarding-default",
        Some(on.is_empty()),
        "0 for ipv4 and ipv6 (net.ipv4.conf.default.forwarding, net.ipv6.conf.default.forwarding)",
        if on.is_empty() { "0 for ipv4 and ipv6".to_string() } else { format!("1 for {}", on.join(" and ")) },
    );
    let health = read_health();
    if let Some((v, _)) = &health {
        let (ok, have) = interfaces_state(v, cfg.relay.as_ref().unwrap());
        item(&mut items, "relay-interfaces", Some(ok), "the relay's sockets are bound to its interfaces as they are now", have);
    }
    proxy::check(cfg.relay.as_ref().unwrap(), health.as_ref().map(|(v, _)| v), &mut items);
    items.extend(crate::relay_filter::check(cfg, health.as_ref().map(|(v, _)| v)));
    items
}

/// From relay.health: whether the relay is bound to the declaration's interfaces under their live index,
/// and in words. Only the interfaces this declaration names are compared.
fn interfaces_state(v: &serde_json::Value, r: &Relay) -> (bool, String) {
    if let Some(w) = v["waiting"].as_array().filter(|w| !w.is_empty()) {
        let names: Vec<&str> = w.iter().filter_map(|x| x.as_str()).collect();
        return (false, format!("waiting for {}", names.join(", ")));
    }
    let Some(bound) = v["interfaces"].as_object() else {
        return (true, "not reported".into());
    };
    let mut bad = Vec::new();
    let mut good = Vec::new();
    let declared = [&r.remote_interface, &r.link_interface];
    for (name, idx) in bound.iter().filter(|(n, _)| declared.contains(n)) {
        let was = idx.as_u64().map(|i| i as u32);
        match (was, ifindex(name)) {
            (Some(w), Some(n)) if w == n => good.push(format!("{name} (index {n})")),
            (w, n) => bad.push(format!(
                "{name} bound under index {}, now {}",
                w.map(|x| x.to_string()).unwrap_or("none".into()),
                n.map(|x| x.to_string()).unwrap_or("gone".into())
            )),
        }
    }
    if good.is_empty() && bad.is_empty() {
        (true, "not reported for this declaration's interfaces".into())
    } else if bad.is_empty() {
        (true, format!("bound to {}", good.join(", ")))
    } else {
        (false, bad.join("; "))
    }
}

pub fn status(cfg: &Config) {
    let Some(r) = &cfg.relay else { return };
    println!("  relay  {} ({UNIT}), from {} to {} as {}", su::unit_active(UNIT), r.remote_interface, r.link_interface, r.link_address);
    let health = read_health();
    match &health {
        Some((v, age)) if exited(v).is_some() => {
            let (kind, why) = exited(v).unwrap();
            println!("  relay  {kind} {age:.0} s ago: {why}");
        }
        Some((_, age)) => println!("  relay  counters written {age:.1} s ago{}", if *age > STALE_S { " (stale)" } else { "" }),
        None => println!("  relay  no counters yet ({HEALTH} absent)"),
    }
    if let Some((v, _)) = &health {
        let (ok, have) = interfaces_state(v, r);
        println!("  relay  {have}{}", if ok { "" } else { " (not forwarding)" });
        let k = &v["kernel_path"];
        match k["loaded"].as_bool() {
            Some(true) => println!(
                "  relay  kernel path on {}: {} rule(s) forwarded in the kernel (tc ingress, pref {}); {}",
                r.remote_interface,
                k["rules"],
                kpath::PRIO,
                k["mode"].as_str().unwrap_or("")
            ),
            Some(false) => println!("  relay  kernel path not loaded: {}", k["why"].as_str().unwrap_or("")),
            None => {}
        }
        let n = |k: &str| v["reassembly"][k].as_u64().unwrap_or(0);
        if n("failed") + n("timed_out") > 0 {
            println!(
                "  relay  this machine failed to reassemble {} fragmented datagram(s), {} timed out, since the relay started: fragmented traffic is lost while that lasts",
                n("failed"),
                n("timed_out")
            );
        }
    }
    crate::relay_filter::status(r);
    proxy::status(r, health.as_ref().map(|(v, _)| v));
    for rule in &r.rules {
        let line = match (rule.link_initiated(), rule.protocol.as_str()) {
            (true, "tcp") => format!(
                "tcp port {} on {}: connections from {} go to {} (at most {} at once)",
                rule.listen_port,
                r.link_interface,
                rule.sources.join(", "),
                dest_of(rule),
                rule.max_connections
            ),
            (true, _) if !rule.group.is_empty() => format!(
                "udp group {} port {} on {}: datagrams from {} go to {} (each one to every remote)",
                rule.group,
                rule.listen_port,
                r.link_interface,
                rule.sources.join(", "),
                dest_of(rule)
            ),
            (false, _) if rule.multicast() => format!(
                "udp port {}: from {} to the group {} on {} (ttl {})",
                rule.listen_port,
                rule.remote,
                dest_of(rule),
                r.link_interface,
                rule.ttl
            ),
            (true, _) => format!(
                "udp port {} on {}: datagrams from {} go to {}, and its replies back",
                rule.listen_port,
                r.link_interface,
                rule.sources.join(", "),
                dest_of(rule)
            ),
            (false, "tcp") => format!(
                "tcp port {}: connections from {} go to {} (at most {} at once)",
                rule.listen_port,
                rule.remote,
                dest_of(rule),
                rule.max_connections
            ),
            (false, _) => format!(
                "udp port {}: from {} to {}{}",
                rule.listen_port,
                rule.remote,
                dest_of(rule),
                if rule.direction == "both" { ", and the target's replies back" } else { "" }
            ),
        };
        let from = rule.link_address.as_ref().map(|a| format!(" (on the link as proxy address {a})")).unwrap_or_default();
        let routed = if rule.accept_routed_remote { " (remote routed: accepted, any machine behind its peer may send as it)" } else { "" };
        println!("  rule   {line}{from}{routed}");
        let row = health.as_ref().and_then(|(v, _)| {
            v["rules"]
                .as_array()?
                .iter()
                .find(|x| {
                    x["listen_port"].as_u64() == Some(rule.listen_port as u64)
                        && x["protocol"].as_str().unwrap_or("udp") == rule.protocol
                        && x["direction"].as_str().is_none_or(|d| d == rule.direction)
                })
                .cloned()
        });
        if let Some(x) = row {
            let n = |k: &str| x[k].as_u64().unwrap_or(0);
            if rule.protocol == "tcp" {
                println!(
                    "         {} open now, {} accepted, {} bytes to the link, {} bytes to the remote, {} refused before the handshake, {} denied, {} over the limit, {} could not connect, {} broken",
                    n("connections"),
                    n("accepted"),
                    n("bytes_to_link"),
                    n("bytes_to_remote"),
                    n("listener_drops"),
                    n("denied"),
                    n("over_limit"),
                    n("send_errors"),
                    n("broken")
                );
            } else {
                println!(
                    "         {} sent to the link, {} sent to the remote, {} denied, {} could not be sent",
                    n("to_link"),
                    n("to_remote"),
                    n("denied"),
                    n("send_errors")
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_float_matches_python() {
        assert_eq!(json_float(1764000000.0), "1764000000.0");
        assert_eq!(json_float(1764000000.25), "1764000000.25");
        assert_eq!(json_float(0.1), "0.1");
    }
}
