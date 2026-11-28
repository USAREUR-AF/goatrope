// SPDX-FileCopyrightText: 2026 U.S. Federal Government (in countries where recognized)
// SPDX-License-Identifier: Apache-2.0
//! The flow model (docs/adr/0007-one-flow-model.md): every path goatrope carries is a flow with a
//! source, one or more destinations, a filter, a transform and a carriage.
//!
//! This module holds the one `Flow` type and the translators that turn a schema 1 declaration's
//! tables into flows. The roles still run from the tables; the translation is total over every
//! declaration `config::parse` accepts, and the flows it gives are the names and parts that
//! `check`, `status`, the per-flow health record and schema 2 build on.

use crate::config::{self, Config, Relay, RelayRule, Tap};

/// A named tunnel that a flow's mesh end crosses. Several flows share one.
#[derive(Debug, Clone, PartialEq)]
pub struct Transport {
    /// "mesh" or "boundary": today a declaration has at most one transport, named by its kind
    pub name: String,
    pub kind: TransportKind,
    /// the WireGuard interface: the mesh's, or goatrope's own boundary interface
    pub interface: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TransportKind {
    /// an existing WireGuard interface
    Mesh,
    /// goatrope's own WireGuard interface with exactly one peer, the boundary point
    Boundary { peer_address: String, peer_endpoint: String },
}

/// goatrope's own place on the link: the interface and the address with its prefix.
#[derive(Debug, Clone, PartialEq)]
pub struct LinkSide {
    pub interface: String,
    pub address: String,
}

/// Where traffic enters goatrope.
#[derive(Debug, Clone, PartialEq)]
pub enum Source {
    /// a copy of a link, receive only: one or two tap ports (inline: the bridge port that sees both directions)
    Tap { ports: Vec<String> },
    /// an ERSPAN mirror arriving on this machine, decapsulated by the tap's one port
    Erspan { port: String, underlay: String, local: String, remote: String, session: i64, version: i64 },
    /// machines on the link that send first, to goatrope's address (or a proxy address) at `port`
    Link { addresses: Vec<String>, port: u16, at: String },
    /// a mesh peer that sends first, to goatrope at `port` over `transport`
    Peer { address: String, port: u16, transport: String },
    /// the frames of a dedicated port
    Port { interface: String },
}

/// Where traffic leaves goatrope.
#[derive(Debug, Clone, PartialEq)]
pub enum Destination {
    /// a bounded recording ring
    Ring { directory: String, files: i64, file_mb: i64 },
    /// a decode-and-send destination: UDP, TCP, HTTP(S) or a file
    Send(config::Destination),
    /// a pinned decoder; its outputs are its own
    Component { sha256: String, version: String },
    /// a machine on the link
    Link { address: String, port: u16 },
    /// mesh peers at `port` over `transport`
    Peer { addresses: Vec<String>, port: u16, transport: String },
    /// the far end of a layer-2 lane: `local` is this end's tunnel address
    PeerL2 { address: String, local: String, key: u32, transport: String },
    /// the inline bridge's other port
    TapPort { port: String },
    /// a remote collector of an ERSPAN mirror, keyed by `session`, sent from `local` on `underlay`
    /// (the mesh interface; the mirror needs no relay transport)
    Collector { address: String, session: i64, local: String, underlay: String },
}

/// What is let through; everything else is dropped.
#[derive(Debug, Clone, PartialEq)]
pub enum Filter {
    /// every frame: the inline bridge, which carries the link itself
    Everything,
    /// a BPF expression compiled by tcpdump; "" passes every frame
    Bpf(String),
    /// protocol, addresses and ports of datagrams taken from a copy
    Match(config::Match),
    /// relayed datagrams or connections of one protocol; the ports are the source's and destination's
    Protocol(String),
    /// layer-2 frames: EtherTypes, and the source MACs accepted from across the tunnel
    Layer2 { ethertypes: Vec<u16>, macs: Vec<String> },
}

/// What goatrope changes on the way.
#[derive(Debug, Clone, PartialEq)]
pub enum Transform {
    /// the bytes as they arrived
    None,
    /// convert with the linked engine, pinned by the packs digest
    Convert(config::Convert),
    /// decode with a pinned first-bite decoder
    Decode { sha256: String, version: String },
    /// re-sent from goatrope's own address on the destination side; on the link from `appear_as`
    /// (a proxy address that stands for the peer) when one is declared
    Relay { appear_as: Option<String> },
}

/// How the bytes cross. Chosen from the source and the destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carriage {
    InlineBridge,
    RecordRing,
    /// a capture of the tap port and a sender per destination (decode-and-send)
    Capture,
    /// the pinned decoder process
    Decoder,
    /// the relay's sockets, in user space
    RelaySocket,
    /// the kernel path: a tc program on the mesh interface rewrites and forwards each well-formed
    /// datagram; the relay's socket carries what the program passes up (ADR 0006)
    Kernel,
    /// a GRETAP interface in a bridge
    Gretap,
    /// tc `mirred` to an ERSPAN type II interface (a remote mirror)
    Erspan,
}

/// Limits a flow carries.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Limits {
    /// TCP: connections open at once
    pub max_connections: Option<usize>,
    /// UDP relay: each socket's receive buffer, KiB
    pub receive_buffer_kb: Option<usize>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Flow {
    /// the flow's identity in check, status, the health record and the goat link registry
    pub name: String,
    /// where the flow was declared, as the operator wrote it: `[tap]`, `[[send]] "a"`, `[relay].allow[2]`
    pub declared: String,
    pub from: Source,
    pub to: Vec<Destination>,
    pub filter: Filter,
    pub transform: Transform,
    pub carriage: Carriage,
    /// traffic may come back from the destination to the source
    pub replies: bool,
    pub limits: Limits,
    /// acceptances given by name
    pub accept: Vec<String>,
}

/// A declaration as flows: the transports and the link side they share, and the flows.
#[derive(Debug, Clone, PartialEq)]
pub struct Model {
    pub transports: Vec<Transport>,
    pub link: Option<LinkSide>,
    pub flows: Vec<Flow>,
}

impl Model {
    pub fn flow(&self, name: &str) -> Option<&Flow> {
        self.flows.iter().find(|f| f.name == name)
    }
}

/// The flows of a schema 1 declaration, in the order declared: the tap's, then each `[[send]]`,
/// each `[[decode]]`, each relay rule and each lane.
pub fn from_config(cfg: &Config) -> Model {
    let mut flows = Vec::new();
    if let Some(tap) = &cfg.tap {
        tap_flows(tap, &mut flows);
    }
    for s in &cfg.sends {
        flows.push(Flow {
            name: format!("send-{}", s.name),
            declared: format!("[[send]] {}", config::pystr(&s.name)),
            from: tap_source(cfg.tap.as_ref(), std::slice::from_ref(&s.port)),
            to: s.to.iter().cloned().map(Destination::Send).collect(),
            filter: Filter::Match(s.matcher.clone()),
            transform: s.convert.clone().map(Transform::Convert).unwrap_or(Transform::None),
            carriage: Carriage::Capture,
            replies: false,
            limits: Limits::default(),
            accept: vec![],
        });
    }
    for d in &cfg.decodes {
        flows.push(Flow {
            name: format!("decode-{}", d.name),
            declared: format!("[[decode]] {}", config::pystr(&d.name)),
            from: tap_source(cfg.tap.as_ref(), &d.ports),
            to: vec![Destination::Component { sha256: d.sha256.clone(), version: d.version.clone() }],
            filter: Filter::Bpf(d.filter.clone()),
            transform: Transform::Decode { sha256: d.sha256.clone(), version: d.version.clone() },
            carriage: Carriage::Decoder,
            replies: false,
            limits: Limits::default(),
            accept: vec![],
        });
    }
    let mut transports = Vec::new();
    let mut link = None;
    if let Some(r) = &cfg.relay {
        let t = transport(r);
        link = Some(LinkSide { interface: r.link_interface.clone(), address: r.link_address.clone() });
        for (i, rule) in r.rules.iter().enumerate() {
            flows.push(rule_flow(r, rule, i, &t.name));
        }
        for lane in &r.l2 {
            flows.push(Flow {
                name: format!("lane-{}", lane.name),
                declared: format!("[[relay.l2]] {}", config::pystr(&lane.name)),
                from: Source::Port { interface: lane.port.clone() },
                to: vec![Destination::PeerL2 {
                    address: lane.peer.clone(),
                    local: lane.local.clone(),
                    key: lane.key,
                    transport: t.name.clone(),
                }],
                filter: Filter::Layer2 { ethertypes: lane.ethertypes.clone(), macs: lane.macs.clone() },
                transform: Transform::None,
                carriage: Carriage::Gretap,
                replies: true,
                limits: Limits::default(),
                accept: vec!["layer2".into()],
            });
        }
        transports.push(t);
    }
    Model { transports, link, flows }
}

/// A tap port's traffic: an ERSPAN mirror's when the tap's source is erspan, else a copy of the link.
fn tap_source(tap: Option<&Tap>, ports: &[String]) -> Source {
    if let Some(Tap { erspan: Some(e), .. }) = tap {
        return Source::Erspan {
            port: ports.first().cloned().unwrap_or_default(),
            underlay: e.underlay.clone(),
            local: e.local.clone(),
            remote: e.remote.clone(),
            session: e.gre_key,
            version: e.version,
        };
    }
    Source::Tap { ports: ports.to_vec() }
}

fn tap_flows(tap: &Tap, flows: &mut Vec<Flow>) {
    if tap.mode == "inline" && tap.ports.len() == 2 {
        flows.push(Flow {
            name: "inline".into(),
            declared: "[tap]".into(),
            from: Source::Tap { ports: vec![tap.ports[0].clone()] },
            to: vec![Destination::TapPort { port: tap.ports[1].clone() }],
            filter: Filter::Everything,
            transform: Transform::None,
            carriage: Carriage::InlineBridge,
            replies: true,
            limits: Limits::default(),
            accept: vec![],
        });
    }
    let rec = &tap.record;
    for port in &rec.ports {
        flows.push(Flow {
            name: format!("record-{port}"),
            declared: "[tap.record]".into(),
            from: tap_source(Some(tap), std::slice::from_ref(port)),
            to: vec![Destination::Ring { directory: rec.directory.clone(), files: rec.files, file_mb: rec.file_mb }],
            filter: Filter::Bpf(rec.filter.clone()),
            transform: Transform::None,
            carriage: Carriage::RecordRing,
            replies: false,
            limits: Limits::default(),
            accept: vec![],
        });
    }
    for (i, m) in tap.mirrors.iter().enumerate() {
        flows.push(Flow {
            name: format!("mirror-{}", m.gre_key),
            declared: format!("[[tap.mirror]] {}", i + 1),
            from: tap_source(Some(tap), &m.ports),
            to: vec![Destination::Collector {
                address: m.remote.clone(),
                session: m.gre_key,
                local: m.local.clone(),
                underlay: m.underlay.clone(),
            }],
            filter: Filter::Bpf(m.filter.clone()),
            transform: Transform::None,
            carriage: Carriage::Erspan,
            replies: false,
            limits: Limits::default(),
            accept: vec![],
        });
    }
}

fn transport(r: &Relay) -> Transport {
    match &r.boundary {
        Some(b) if r.transport == "boundary" => Transport {
            name: "boundary".into(),
            kind: TransportKind::Boundary { peer_address: b.peer_address.clone(), peer_endpoint: b.peer_endpoint.clone() },
            interface: r.remote_interface.clone(),
        },
        _ => Transport { name: "mesh".into(), kind: TransportKind::Mesh, interface: r.remote_interface.clone() },
    }
}

/// A relay rule's name: one socket per side, protocol and listen port (what `config` refuses twice),
/// so the name is unique. Remote-side rules: `relay-<protocol>-<port>`; link-side: `relay-<protocol>-link-<port>`.
pub fn rule_name(rule: &RelayRule) -> String {
    if rule.link_initiated() {
        format!("relay-{}-link-{}", rule.protocol, rule.listen_port)
    } else {
        format!("relay-{}-{}", rule.protocol, rule.listen_port)
    }
}

fn rule_flow(r: &Relay, rule: &RelayRule, i: usize, transport: &str) -> Flow {
    let limits = if rule.protocol == "tcp" {
        Limits { max_connections: Some(rule.max_connections), receive_buffer_kb: None }
    } else {
        Limits { max_connections: None, receive_buffer_kb: Some(rule.receive_buffer_kb) }
    };
    let own = r.link_address.split('/').next().unwrap_or_default().to_string();
    let kernel = crate::kpath::carries(r, rule);
    let (from, to, replies) = if rule.link_initiated() {
        (
            Source::Link { addresses: rule.sources.clone(), port: rule.listen_port, at: rule.link_address.clone().unwrap_or(own) },
            Destination::Peer { addresses: vec![rule.remote.clone()], port: rule.remote_port, transport: transport.into() },
            // UDP: replies from the peer; TCP: the connection's other direction
            true,
        )
    } else {
        (
            Source::Peer { address: rule.remote.clone(), port: rule.listen_port, transport: transport.into() },
            Destination::Link { address: rule.target.clone(), port: rule.target_port },
            rule.direction == "both" || rule.protocol == "tcp",
        )
    };
    Flow {
        name: rule_name(rule),
        declared: format!("[relay].allow[{i}]"),
        from,
        to: vec![to],
        filter: Filter::Protocol(rule.protocol.clone()),
        transform: Transform::Relay { appear_as: rule.link_address.clone() },
        carriage: if kernel { Carriage::Kernel } else { Carriage::RelaySocket },
        replies,
        limits,
        // netfilter does not see what the kernel path forwards; the declaration accepts that by name
        accept: if kernel && r.kernel_path_bypasses_netfilter { vec!["kernel_path_bypasses_netfilter".into()] } else { vec![] },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn model(text: &str) -> Model {
        from_config(&config::parse(text, "t.toml").expect("valid"))
    }

    fn names(m: &Model) -> Vec<&str> {
        m.flows.iter().map(|f| f.name.as_str()).collect()
    }

    #[test]
    fn every_example_translates_with_unique_names() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/examples");
        let mut n = 0;
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.extension().and_then(|x| x.to_str()) != Some("toml") {
                continue;
            }
            let cfg = config::load(p.to_str().unwrap()).unwrap_or_else(|e| panic!("{}: {}", p.display(), e.0));
            let m = from_config(&cfg);
            assert!(!m.flows.is_empty(), "{}: no flows", p.display());
            let set: BTreeSet<&str> = names(&m).into_iter().collect();
            assert_eq!(set.len(), m.flows.len(), "{}: a flow name is used twice", p.display());
            n += 1;
        }
        assert!(n >= 9, "examples read: {n}");
    }

    const INLINE: &str = r#"schema = 1
[tap]
mode = "inline"
ports = ["enxa", "enxb"]
management = "eth0"
[tap.record]
ports = ["enxa"]
filter = "udp"
file_mb = 50
files = 40
"#;

    #[test]
    fn inline_tap_is_the_bridge_and_one_recording() {
        let m = model(INLINE);
        assert_eq!(names(&m), ["inline", "record-enxa"]);
        let b = m.flow("inline").unwrap();
        assert_eq!(b.from, Source::Tap { ports: vec!["enxa".into()] });
        assert_eq!(b.to, vec![Destination::TapPort { port: "enxb".into() }]);
        assert!(b.replies);
        assert_eq!(b.carriage, Carriage::InlineBridge);
        let r = m.flow("record-enxa").unwrap();
        assert_eq!(r.filter, Filter::Bpf("udp".into()));
        assert!(matches!(&r.to[0], Destination::Ring { files: 40, file_mb: 50, .. }));
        assert!(m.transports.is_empty() && m.link.is_none());
    }

    #[test]
    fn a_mirror_is_its_ports_to_a_collector_carried_as_erspan() {
        let cfg = config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/inline-mirror.toml")).unwrap();
        let m = from_config(&cfg);
        assert_eq!(names(&m), ["inline", "record-enxPORTA", "mirror-7"]);
        let f = m.flow("mirror-7").unwrap();
        assert_eq!(f.declared, "[[tap.mirror]] 1");
        assert_eq!(f.from, Source::Tap { ports: vec!["enxPORTA".into()] });
        assert_eq!(
            f.to,
            vec![Destination::Collector {
                address: "198.51.100.20".into(),
                session: 7,
                local: "192.0.2.10".into(),
                underlay: "wt0".into()
            }]
        );
        assert_eq!(f.filter, Filter::Bpf("udp".into()));
        assert_eq!((f.transform.clone(), f.carriage, f.replies), (Transform::None, Carriage::Erspan, false));
        // no [relay]: the mirror needs no relay transport
        assert!(m.transports.is_empty());

        // two mirrors on a listen tap: one flow each, in the order declared; filter "" when absent
        let two = "schema = 1\n[tap]\nmode = \"listen\"\nsource = \"mirror-port\"\nports = [\"enxa\", \"enxb\"]\nmanagement = \"eth0\"\n[tap.record]\nports = [\"enxa\"]\nfilter = \"\"\nfile_mb = 5\nfiles = 4\n\
                   [[tap.mirror]]\nports = [\"enxa\", \"enxb\"]\nunderlay = \"wt0\"\nlocal = \"192.0.2.10\"\nremote = \"198.51.100.20\"\nsession_id = 1023\n\
                   [[tap.mirror]]\nports = [\"enxb\"]\nunderlay = \"wt0\"\nlocal = \"192.0.2.10\"\nremote = \"198.51.100.21\"\nsession_id = 0\nfilter = \"udp\"\n";
        let m = model(two);
        assert_eq!(names(&m), ["record-enxa", "mirror-1023", "mirror-0"]);
        assert_eq!(m.flows[1].from, Source::Tap { ports: vec!["enxa".into(), "enxb".into()] });
        assert_eq!(m.flows[1].filter, Filter::Bpf(String::new()));
        assert_eq!(m.flows[2].declared, "[[tap.mirror]] 2");
    }

    #[test]
    fn listen_tap_records_each_port() {
        let m = model(
            r#"schema = 1
[tap]
mode = "listen"
source = "copper-tap"
speed_mbps = 100
ports = ["enxa", "enxb"]
management = "eth0"
[tap.record]
ports = ["enxa", "enxb"]
filter = ""
file_mb = 10
files = 4
"#,
        );
        assert_eq!(names(&m), ["record-enxa", "record-enxb"]);
        assert_eq!(m.flows[1].from, Source::Tap { ports: vec!["enxb".into()] });
    }

    #[test]
    fn erspan_recording_and_send_take_the_mirror_as_source() {
        let cfg = config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/listen-erspan.toml")).unwrap();
        let m = from_config(&cfg);
        let e = cfg.tap.as_ref().unwrap().erspan.as_ref().unwrap();
        for f in &m.flows {
            match &f.from {
                Source::Erspan { remote, session, .. } => {
                    assert_eq!(remote, &e.remote);
                    assert_eq!(*session, e.gre_key);
                }
                other => panic!("{}: {other:?}", f.name),
            }
        }
    }

    #[test]
    fn send_is_capture_match_convert_and_its_destinations() {
        let cfg = config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/send.toml")).unwrap();
        let m = from_config(&cfg);
        for s in &cfg.sends {
            let f = m.flow(&format!("send-{}", s.name)).unwrap();
            assert_eq!(f.from, Source::Tap { ports: vec![s.port.clone()] });
            assert_eq!(f.to.len(), s.to.len());
            assert!(matches!(&f.filter, Filter::Match(x) if x.protocol == s.matcher.protocol));
            assert_eq!(matches!(f.transform, Transform::Convert(_)), s.convert.is_some());
            assert_eq!(f.carriage, Carriage::Capture);
            assert!(!f.replies);
        }
    }

    const RELAY: &str = r#"schema = 1
[relay]
remote_interface = "wt0"
link_interface = "eth1"
link_address = "192.0.2.50/24"
allow = [
  { direction = "remote-to-link", protocol = "udp", remote = "203.0.113.20", listen_port = 40000, target = "192.0.2.10", target_port = 40001 },
  { direction = "both", protocol = "udp", remote = "203.0.113.20", listen_port = 40002, target = "192.0.2.10", target_port = 40002, receive_buffer_kb = 256 },
  { direction = "link-to-remote", protocol = "udp", remote = "203.0.113.20", listen_port = 40000, remote_port = 9000, sources = ["192.0.2.10", "192.0.2.11"] },
  { direction = "remote-to-link", protocol = "tcp", remote = "203.0.113.20", listen_port = 40000, target = "192.0.2.10", target_port = 22 },
  { direction = "link-to-remote", protocol = "tcp", remote = "203.0.113.20", listen_port = 7300, remote_port = 7300, sources = ["192.0.2.10"], max_connections = 16 },
]
"#;

    #[test]
    fn relay_rules_become_one_flow_each() {
        let m = model(RELAY);
        assert_eq!(names(&m), ["relay-udp-40000", "relay-udp-40002", "relay-udp-link-40000", "relay-tcp-40000", "relay-tcp-link-7300"]);
        assert_eq!(m.transports, vec![Transport { name: "mesh".into(), kind: TransportKind::Mesh, interface: "wt0".into() }]);
        assert_eq!(m.link, Some(LinkSide { interface: "eth1".into(), address: "192.0.2.50/24".into() }));

        let a = &m.flows[0];
        assert_eq!(a.declared, "[relay].allow[0]");
        assert_eq!(a.from, Source::Peer { address: "203.0.113.20".into(), port: 40000, transport: "mesh".into() });
        assert_eq!(a.to, vec![Destination::Link { address: "192.0.2.10".into(), port: 40001 }]);
        assert!(!a.replies);
        assert_eq!(a.limits.receive_buffer_kb, Some(config::DEFAULT_RECEIVE_BUFFER_KB as usize));
        assert_eq!(a.transform, Transform::Relay { appear_as: None });

        assert!(m.flows[1].replies);
        assert_eq!(m.flows[1].limits.receive_buffer_kb, Some(256));

        let l = &m.flows[2];
        assert_eq!(
            l.from,
            Source::Link { addresses: vec!["192.0.2.10".into(), "192.0.2.11".into()], port: 40000, at: "192.0.2.50".into() }
        );
        assert_eq!(l.to, vec![Destination::Peer { addresses: vec!["203.0.113.20".into()], port: 9000, transport: "mesh".into() }]);
        assert!(l.replies);

        let t = &m.flows[3];
        assert_eq!(t.filter, Filter::Protocol("tcp".into()));
        assert!(t.replies);
        assert_eq!(t.limits, Limits { max_connections: Some(config::DEFAULT_MAX_CONNECTIONS as usize), receive_buffer_kb: None });
        assert_eq!(m.flows[4].limits.max_connections, Some(16));
    }

    #[test]
    fn the_kernel_path_carries_only_plain_remote_to_link_udp_rules() {
        // without kernel_path every rule is the relay's sockets
        assert!(model(RELAY).flows.iter().all(|f| f.carriage != Carriage::Kernel));

        let with = |extra: &str| {
            model(&RELAY.replace("link_address = \"192.0.2.50/24\"\n", &format!("link_address = \"192.0.2.50/24\"\n{extra}")))
        };
        let m = with("kernel_path = true\n");
        let kernel: Vec<&str> = m.flows.iter().filter(|f| f.carriage == Carriage::Kernel).map(|f| f.name.as_str()).collect();
        // the `both` rule (40002), link-to-remote and TCP rules stay in user space
        assert_eq!(kernel, ["relay-udp-40000"]);
        assert!(m.flows.iter().all(|f| f.accept.is_empty()));
        assert_eq!(m.flow("relay-udp-40002").unwrap().carriage, Carriage::RelaySocket);

        let m = with("kernel_path = true\nkernel_path_bypasses_netfilter = true\n");
        for f in &m.flows {
            let want: Vec<String> = if f.carriage == Carriage::Kernel { vec!["kernel_path_bypasses_netfilter".into()] } else { vec![] };
            assert_eq!(f.accept, want, "{}", f.name);
        }
        assert_eq!(m.flow("relay-udp-40000").unwrap().carriage, Carriage::Kernel);

        // a rule with a proxy address sends from that address, which the kernel path does not do
        let mut cfg = config::parse(
            &RELAY.replace("link_address = \"192.0.2.50/24\"\n", "link_address = \"192.0.2.50/24\"\nkernel_path = true\n"),
            "t.toml",
        )
        .expect("valid");
        cfg.relay.as_mut().unwrap().rules[0].link_address = Some("192.0.2.60".into());
        assert!(from_config(&cfg).flows.iter().all(|f| f.carriage != Carriage::Kernel));
    }

    #[test]
    fn a_proxy_address_is_the_rules_appear_as_and_link_side() {
        let cfg = config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/relay-proxy.toml")).unwrap();
        let m = from_config(&cfg);
        let r = &cfg.relay.as_ref().unwrap().rules;
        for (rule, f) in r.iter().zip(m.flows.iter()) {
            assert_eq!(f.transform, Transform::Relay { appear_as: rule.link_address.clone() });
            if let (Source::Link { at, .. }, Some(proxy)) = (&f.from, &rule.link_address) {
                assert_eq!(at, proxy);
            }
        }
        assert!(m.flows.iter().any(|f| f.transform == Transform::Relay { appear_as: Some("192.0.2.60".into()) }));
    }

    #[test]
    fn a_lane_is_a_flow_of_its_own_accepted_as_layer2() {
        let cfg = config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/relay-l2.toml")).unwrap();
        let m = from_config(&cfg);
        let f = m.flow("lane-lane0").unwrap();
        assert_eq!(f.from, Source::Port { interface: "eth2".into() });
        assert_eq!(
            f.to,
            vec![Destination::PeerL2 { address: "203.0.113.21".into(), local: "203.0.113.20".into(), key: 4242, transport: "mesh".into() }]
        );
        assert_eq!(f.filter, Filter::Layer2 { ethertypes: vec![0x0806, 0x0800], macs: vec!["02:00:00:00:b0:01".into()] });
        assert_eq!(f.accept, vec!["layer2".to_string()]);
        assert!(f.replies);
        assert_eq!(f.carriage, Carriage::Gretap);
    }

    #[test]
    fn the_boundary_is_a_transport_every_rule_crosses() {
        let cfg = config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/relay-boundary.toml")).unwrap();
        let m = from_config(&cfg);
        let b = cfg.relay.as_ref().unwrap().boundary.as_ref().unwrap();
        assert_eq!(m.transports.len(), 1);
        assert_eq!(m.transports[0].name, "boundary");
        assert_eq!(
            m.transports[0].kind,
            TransportKind::Boundary { peer_address: b.peer_address.clone(), peer_endpoint: b.peer_endpoint.clone() }
        );
        for f in &m.flows {
            match (&f.from, &f.to[0]) {
                (Source::Peer { transport, .. }, _) | (_, Destination::Peer { transport, .. }) => assert_eq!(transport, "boundary"),
                other => panic!("{}: {other:?}", f.name),
            }
        }
    }

    #[test]
    fn decode_is_its_ports_filter_and_pinned_component() {
        // the examples hold no [[decode]]
        let text = format!(
            "{INLINE}\n[[decode]]\nname = \"d\"\ncomponent = \"first-bite\"\nbinary = \"/opt/first-bite/bin/first-bite\"\nversion = \"0.1.0\"\nsha256 = \"{}\"\nports = [\"enxa\"]\nfilter = \"udp port 9\"\ndictionary = \"/etc/goatrope/d.json\"\nsubscribers = \"/etc/goatrope/s.json\"\npublishers = \"/etc/goatrope/p.json\"\n",
            "a".repeat(64)
        );
        let cfg = config::parse(&text, "t.toml").unwrap_or_else(|e| panic!("{}", e.0));
        let m = from_config(&cfg);
        let f = m.flow("decode-d").unwrap();
        assert_eq!(f.from, Source::Tap { ports: vec!["enxa".into()] });
        assert_eq!(f.filter, Filter::Bpf("udp port 9".into()));
        assert_eq!(f.carriage, Carriage::Decoder);
    }
}
