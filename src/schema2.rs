// SPDX-FileCopyrightText: 2026 U.S. Federal Government (in countries where recognized)
// SPDX-License-Identifier: Apache-2.0
//! Schema 2 (docs/adr/0007-one-flow-model.md): the declaration written as flows.
//!
//! A schema 2 file is translated into the schema 1 tables and then validated by the same code,
//! so the two schemas cannot behave differently and every refusal is the same refusal. A
//! refusal names the flow it is about. `print` writes any valid declaration in schema 2;
//! `goatrope validate --flows` shows it.
//!
//! Shape:
//!
//! ```toml
//! schema = 2
//! [tap]                      # the machine's ports, as in schema 1, without record and mirror
//! [transport.mesh]           # kind = "mesh", interface; or kind = "boundary" and [relay.boundary]'s keys
//! [link]                     # interface, address: goatrope's own place on the link
//! [[flow]]                   # name, from, to, filter, transform, replies, appear_as, carry, accept, limits
//! ```
//!
//! Every flow's name is the name its schema 1 table would give it (`relay-udp-7000`,
//! `send-feed-a`, `lane-lane0`, `record-eth1`, `mirror-7`, `decode-x`), so moving a file between
//! the schemas changes nothing on the machine.

use toml::{Table, Value};

use crate::config::{Config, ConfigError, RECORD_DIR};
use crate::flow;

type R<T> = Result<T, ConfigError>;

fn err<T>(m: impl Into<String>) -> R<T> {
    Err(ConfigError(m.into()))
}

fn tbl<'a>(v: &'a Value, w: &str) -> R<&'a Table> {
    v.as_table().ok_or_else(|| ConfigError(format!("{w} must be a table")))
}

fn s<'a>(t: &'a Table, k: &str, w: &str) -> R<&'a str> {
    t.get(k).and_then(|v| v.as_str()).ok_or_else(|| ConfigError(format!("{w}.{k} is required, a string")))
}

fn only(t: &Table, w: &str, allowed: &[&str]) -> R<()> {
    if let Some(k) = t.keys().find(|k| !allowed.contains(&k.as_str())) {
        return err(format!("{w}: unknown key {k:?}; allowed: {}", allowed.join(", ")));
    }
    Ok(())
}

fn copy(from: &Table, to: &mut Table, keys: &[&str]) {
    for k in keys {
        if let Some(v) = from.get(*k) {
            to.insert(k.to_string(), v.clone());
        }
    }
}

/// What a schema 1 table location was made from, to name the flow in a refusal.
struct Origin {
    schema1: String,
    flow: String,
}

/// Translate a schema 2 document into the schema 1 document that declares the same flows.
/// The flow names come back too, in the order declared.
pub fn to_schema1(doc: &Table, path: &str) -> R<(Table, Vec<String>)> {
    only(doc, path, &["schema", "tap", "transport", "link", "flow"])?;
    let mut out = Table::new();
    out.insert("schema".into(), Value::Integer(1));
    let mut names = Vec::new();

    // transports: at most one in this version, as the relay runs over one tunnel
    let transports = match doc.get("transport") {
        Some(v) => tbl(v, "[transport]")?.clone(),
        None => Table::new(),
    };
    if transports.len() > 1 {
        return err(format!("{path}: [transport] declares {} transports; the relay runs over one", transports.len()));
    }
    let transport = transports.iter().next().map(|(n, v)| (n.clone(), v.clone()));

    let flows: Vec<Value> = match doc.get("flow") {
        Some(Value::Array(a)) => a.clone(),
        Some(other) => vec![other.clone()],
        None => vec![],
    };
    let mut tap: Option<Table> = doc.get("tap").map(|v| tbl(v, "[tap]").cloned()).transpose()?;
    if let Some(t) = &tap {
        if t.contains_key("record") || t.contains_key("mirror") {
            return err(format!("{path}: [tap] in schema 2 holds the ports only; recordings and mirrors are flows"));
        }
    }
    let mut record: Option<(Vec<Value>, Table)> = None;
    let mut mirrors = Vec::new();
    let mut sends = Vec::new();
    let mut decodes = Vec::new();
    let mut allow = Vec::new();
    let mut lanes = Vec::new();
    let mut proxies: Vec<(String, String)> = Vec::new();
    let mut kernel: Vec<String> = Vec::new();
    let mut bypass: Vec<String> = Vec::new();

    for (i, fv) in flows.iter().enumerate() {
        let w0 = format!("[[flow]] #{}", i + 1);
        let f = tbl(fv, &w0)?;
        let name = s(f, "name", &w0)?.to_string();
        let w = format!("[[flow]] {name:?}");
        only(
            f,
            &w,
            &[
                "name",
                "from",
                "to",
                "filter",
                "transform",
                "replies",
                "appear_as",
                "carry",
                "accept",
                "max_connections",
                "receive_buffer_kb",
            ],
        )?;
        let from = tbl(f.get("from").ok_or_else(|| ConfigError(format!("{w}.from is required")))?, &format!("{w}.from"))?;
        let to_v = f.get("to").ok_or_else(|| ConfigError(format!("{w}.to is required")))?;
        let accept: Vec<String> = match f.get("accept") {
            None => vec![],
            Some(Value::Array(a)) => a
                .iter()
                .map(|x| x.as_str().map(String::from).ok_or_else(|| ConfigError(format!("{w}.accept is a list of names"))))
                .collect::<R<_>>()?,
            Some(_) => return err(format!("{w}.accept is a list of names")),
        };
        for a in &accept {
            if !["layer2", "kernel_path_bypasses_netfilter", "routed_remote"].contains(&a.as_str()) {
                return err(format!(
                    "{w}.accept: {a:?} is not an acceptance goatrope knows (layer2, kernel_path_bypasses_netfilter, routed_remote)"
                ));
            }
        }
        let filter = f.get("filter").map(|v| tbl(v, &format!("{w}.filter"))).transpose()?;
        let replies =
            f.get("replies").map(|v| v.as_bool().ok_or_else(|| ConfigError(format!("{w}.replies is true or false")))).transpose()?;
        let want_name = |expected: String| -> R<()> {
            if expected != name {
                return err(format!("{w}: this flow is named {expected:?}: a flow's name is the one its kind and ports give it"));
            }
            Ok(())
        };
        let bpf = || -> R<Option<Value>> {
            match filter {
                None => Ok(None),
                Some(ft) => {
                    only(ft, &format!("{w}.filter"), &["bpf"])?;
                    Ok(ft.get("bpf").cloned())
                }
            }
        };
        let to_t = to_v.as_table();
        let from_has = |k: &str| from.contains_key(k);
        let to_has = |k: &str| to_t.is_some_and(|t| t.contains_key(k));

        if from_has("tap") && to_has("ring") {
            // a recording
            let port = s(from, "tap", &format!("{w}.from"))?.to_string();
            want_name(format!("record-{port}"))?;
            let t = to_t.unwrap();
            only(t, &format!("{w}.to"), &["ring", "files", "file_mb"])?;
            let mut ring = Table::new();
            ring.insert("filter".into(), bpf()?.unwrap_or(Value::String(String::new())));
            copy(t, &mut ring, &["files", "file_mb"]);
            let dir = s(t, "ring", &format!("{w}.to"))?;
            if dir != RECORD_DIR {
                ring.insert("directory".into(), Value::String(dir.to_string()));
            }
            match &mut record {
                None => record = Some((vec![Value::String(port)], ring)),
                Some((ports, first)) if *first == ring => ports.push(Value::String(port)),
                Some(_) => {
                    return err(format!("{w}: every recording shares one ring (directory, files, file_mb) and one filter in this version"))
                }
            }
        } else if from_has("tap") && to_has("collector") {
            let t = to_t.unwrap();
            only(t, &format!("{w}.to"), &["collector", "session", "local", "underlay", "encap", "udp_port"])?;
            let session =
                t.get("session").and_then(|v| v.as_integer()).ok_or_else(|| ConfigError(format!("{w}.to.session is required")))?;
            want_name(format!("mirror-{session}"))?;
            let mut m = Table::new();
            m.insert("ports".into(), list_of(&from["tap"]));
            m.insert("remote".into(), t.get("collector").cloned().unwrap_or(Value::String(String::new())));
            m.insert("session_id".into(), Value::Integer(session));
            copy(t, &mut m, &["local", "underlay", "encap", "udp_port"]);
            if let Some(b) = bpf()? {
                m.insert("filter".into(), b);
            }
            mirrors.push(Value::Table(m));
        } else if from_has("tap") && to_has("component") {
            let n = name.strip_prefix("decode-").ok_or_else(|| ConfigError(format!("{w}: a decoder's flow is named decode-<name>")))?;
            let t = to_t.unwrap();
            only(t, &format!("{w}.to"), &["component"])?;
            let tr = f
                .get("transform")
                .and_then(|v| v.get("decode"))
                .and_then(|v| v.as_table())
                .ok_or_else(|| ConfigError(format!("{w}.transform.decode is required for a decoder")))?;
            let mut d = Table::new();
            d.insert("name".into(), Value::String(n.to_string()));
            copy(t, &mut d, &["component"]);
            d.insert("ports".into(), list_of(&from["tap"]));
            d.insert("filter".into(), bpf()?.unwrap_or(Value::String(String::new())));
            for (k, v) in tr {
                d.insert(k.clone(), v.clone());
            }
            decodes.push(Value::Table(d));
        } else if from_has("tap") {
            // decode-and-send
            let n = name.strip_prefix("send-").ok_or_else(|| ConfigError(format!("{w}: a send's flow is named send-<name>")))?;
            let mut snd = Table::new();
            snd.insert("name".into(), Value::String(n.to_string()));
            snd.insert("port".into(), from["tap"].clone());
            snd.insert(
                "match".into(),
                Value::Table(
                    filter.cloned().ok_or_else(|| ConfigError(format!("{w}.filter is required: the protocol and ports a send takes")))?,
                ),
            );
            if let Some(c) = f.get("transform").and_then(|v| v.get("convert")) {
                snd.insert("convert".into(), c.clone());
            }
            snd.insert("to".into(), to_v.clone());
            sends.push(Value::Table(snd));
        } else if from_has("port") && to_has("peer_l2") {
            let n = name.strip_prefix("lane-").ok_or_else(|| ConfigError(format!("{w}: a lane's flow is named lane-<name>")))?;
            let t = to_t.unwrap();
            only(t, &format!("{w}.to"), &["peer_l2", "via", "key", "local", "encap", "udp_port"])?;
            let ft = filter.ok_or_else(|| ConfigError(format!("{w}.filter is required: ethertypes and macs")))?;
            only(ft, &format!("{w}.filter"), &["ethertypes", "macs"])?;
            if replies == Some(false) {
                return err(format!("{w}: a lane carries both directions; replies = false is not built"));
            }
            check_via(t, &w, &transport)?;
            let mut l = Table::new();
            l.insert("name".into(), Value::String(n.to_string()));
            l.insert("port".into(), from["port"].clone());
            l.insert("peer".into(), t.get("peer_l2").cloned().unwrap());
            copy(t, &mut l, &["local", "key", "encap", "udp_port"]);
            l.insert("accept_layer2".into(), Value::Boolean(accept.iter().any(|a| a == "layer2")));
            copy(ft, &mut l, &["ethertypes", "macs"]);
            lanes.push(Value::Table(l));
        } else if from_has("peer") || from_has("link") {
            // a relay rule
            let l2r = from_has("link");
            only(
                from,
                &format!("{w}.from"),
                if l2r { &["link", "group", "protocol", "port"] } else { &["peer", "via", "protocol", "port"] },
            )?;
            let t = to_t.ok_or_else(|| ConfigError(format!("{w}.to is a table")))?;
            let protocol = s(from, "protocol", &format!("{w}.from"))?.to_string();
            let port =
                from.get("port").and_then(|v| v.as_integer()).ok_or_else(|| ConfigError(format!("{w}.from.port is required, a number")))?;
            want_name(if l2r { format!("relay-{protocol}-link-{port}") } else { format!("relay-{protocol}-{port}") })?;
            let mut a = Table::new();
            a.insert("protocol".into(), Value::String(protocol.clone()));
            a.insert("listen_port".into(), from.get("port").cloned().ok_or_else(|| ConfigError(format!("{w}.from.port is required")))?);
            if l2r {
                only(t, &format!("{w}.to"), &["peer", "via", "port"])?;
                check_via(t, &w, &transport)?;
                // a group rule (from.group) sends one copy to every listed peer and takes no replies
                if let Some(g) = from.get("group") {
                    if replies != Some(false) {
                        return err(format!("{w}: a flow from a group on the link takes no replies; declare replies = false"));
                    }
                    a.insert("group".into(), g.clone());
                } else if replies == Some(false) {
                    return err(format!("{w}: a rule from the link always takes the peer's replies; replies = false is not built"));
                }
                a.insert("direction".into(), Value::String("link-to-remote".into()));
                a.insert("remote".into(), t.get("peer").cloned().ok_or_else(|| ConfigError(format!("{w}.to.peer is required")))?);
                a.insert("remote_port".into(), t.get("port").cloned().ok_or_else(|| ConfigError(format!("{w}.to.port is required")))?);
                a.insert("sources".into(), list_of(&from["link"]));
            } else {
                // a multicast `link` is a group on the link, sent with `ttl`
                only(t, &format!("{w}.to"), &["link", "port", "ttl"])?;
                copy(t, &mut a, &["ttl"]);
                check_via(from, &format!("{w}.from"), &transport)?;
                let replies = replies.unwrap_or(protocol == "tcp");
                if protocol == "tcp" && !replies {
                    return err(format!("{w}: a TCP connection always carries both directions; replies = false is not built"));
                }
                a.insert("direction".into(), Value::String(if replies && protocol == "udp" { "both" } else { "remote-to-link" }.into()));
                a.insert("remote".into(), from.get("peer").cloned().unwrap());
                a.insert("target".into(), t.get("link").cloned().ok_or_else(|| ConfigError(format!("{w}.to.link is required")))?);
                a.insert("target_port".into(), t.get("port").cloned().ok_or_else(|| ConfigError(format!("{w}.to.port is required")))?);
            }
            if let Some(ap) = f.get("appear_as") {
                a.insert("link_address".into(), ap.clone());
                let remote = a["remote"].as_str().unwrap_or_default().to_string();
                let addr = ap.as_str().unwrap_or_default().to_string();
                if !proxies.iter().any(|(x, _)| *x == addr) {
                    proxies.push((addr, remote));
                }
            }
            copy(f, &mut a, &["max_connections", "receive_buffer_kb"]);
            if let Some(c) = f.get("carry") {
                if c.as_str() != Some("kernel") {
                    return err(format!("{w}.carry: only \"kernel\" is a choice (the relay's sockets are the default)"));
                }
                kernel.push(name.clone());
            }
            if accept.iter().any(|x| x == "kernel_path_bypasses_netfilter") {
                bypass.push(name.clone());
            }
            if accept.iter().any(|x| x == "routed_remote") {
                a.insert("accept_routed_remote".into(), Value::Boolean(true));
            }
            if let Some(ft) = filter {
                only(ft, &format!("{w}.filter"), &[])?;
            }
            allow.push((Value::Table(a), name.clone()));
        } else {
            return err(format!("{w}: from and to name no flow goatrope carries"));
        }
        names.push(name);
    }

    if let Some(t) = &mut tap {
        if let Some((ports, mut ring)) = record.take() {
            ring.insert("ports".into(), Value::Array(ports));
            t.insert("record".into(), Value::Table(ring));
        }
        if !mirrors.is_empty() {
            t.insert("mirror".into(), Value::Array(mirrors));
        }
        out.insert("tap".into(), Value::Table(t.clone()));
    } else if record.is_some() || !mirrors.is_empty() {
        return err(format!("{path}: a recording or mirror flow needs [tap]"));
    }
    if !sends.is_empty() {
        out.insert("send".into(), Value::Array(sends));
    }
    if !decodes.is_empty() {
        out.insert("decode".into(), Value::Array(decodes));
    }
    if !allow.is_empty() || !lanes.is_empty() {
        let mut r = Table::new();
        let link = doc.get("link").map(|v| tbl(v, "[link]")).transpose()?;
        if let Some(l) = link {
            only(l, "[link]", &["interface", "address"])?;
            r.insert("link_interface".into(), l.get("interface").cloned().unwrap_or(Value::String(String::new())));
            r.insert("link_address".into(), l.get("address").cloned().unwrap_or(Value::String(String::new())));
        } else {
            return err(format!("{path}: [link] is required with relay flows (a lane-only relay still needs it until #33)"));
        }
        let (tname, tv) = transport.clone().ok_or_else(|| ConfigError(format!("{path}: relay flows need a [transport.<name>]")))?;
        let tt = tbl(&tv, &format!("[transport.{tname}]"))?;
        let kind = s(tt, "kind", &format!("[transport.{tname}]"))?;
        r.insert("remote_interface".into(), Value::String(s(tt, "interface", &format!("[transport.{tname}]"))?.to_string()));
        match kind {
            "mesh" => only(tt, &format!("[transport.{tname}]"), &["kind", "interface"])?,
            "boundary" => {
                let mut b = tt.clone();
                b.remove("kind");
                b.remove("interface");
                r.insert("transport".into(), Value::String("boundary".into()));
                r.insert("boundary".into(), Value::Table(b));
            }
            other => return err(format!("[transport.{tname}].kind is \"mesh\" or \"boundary\", not {other:?}")),
        }
        if !kernel.is_empty() {
            r.insert("kernel_path".into(), Value::Boolean(true));
        }
        if !bypass.is_empty() {
            r.insert("kernel_path_bypasses_netfilter".into(), Value::Boolean(true));
        }
        r.insert("allow".into(), Value::Array(allow.iter().map(|(a, _)| a.clone()).collect()));
        if !proxies.is_empty() {
            let p: Vec<Value> = proxies
                .iter()
                .map(|(a, rm)| {
                    let mut t = Table::new();
                    t.insert("address".into(), Value::String(a.clone()));
                    t.insert("remote".into(), Value::String(rm.clone()));
                    Value::Table(t)
                })
                .collect();
            r.insert("proxy".into(), Value::Array(p));
        }
        if !lanes.is_empty() {
            r.insert("l2".into(), Value::Array(lanes));
        }
        out.insert("relay".into(), Value::Table(r));
    } else if doc.contains_key("link") || transport.is_some() {
        return err(format!("{path}: [link] and [transport] are for relay flows, and this file declares none"));
    }
    Ok((out, names))
}

fn check_via(t: &Table, w: &str, transport: &Option<(String, Value)>) -> R<()> {
    let via = t
        .get("via")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ConfigError(format!("{w}.via is required: the [transport.<name>] it crosses")))?;
    match transport {
        Some((n, _)) if n == via => Ok(()),
        _ => err(format!("{w}.via: no [transport.{via}]")),
    }
}

fn list_of(v: &Value) -> Value {
    match v {
        Value::Array(_) => v.clone(),
        other => Value::Array(vec![other.clone()]),
    }
}

/// Rewrite a schema 1 refusal so it names the schema 2 flow it is about.
fn rename(msg: &str, origins: &[(String, String)]) -> String {
    let mut m = msg.to_string();
    // longest first, so "[relay].allow[1" does not match inside "[relay].allow[10]"
    let mut o: Vec<&(String, String)> = origins.iter().collect();
    o.sort_by_key(|(a, _)| std::cmp::Reverse(a.len()));
    for (s1, f) in o {
        m = m.replace(s1.as_str(), &format!("[[flow]] {f:?}"));
    }
    m
}

/// Parse a schema 2 document: translate, validate as schema 1, then hold the flow-level choices
/// (names, the kernel path) to what the relay will do.
pub fn parse(doc: &Table, path: &str) -> R<Config> {
    let (s1, names) = to_schema1(doc, path)?;
    let origins = origin_pairs(doc);
    let cfg = crate::config::parse_doc(&s1, path).map_err(|e| ConfigError(rename(&e.0, &origins)))?;
    // what the schema 1 tables make must be the flows this file names, carried as it says
    let m = flow::from_config(&cfg);
    let got: Vec<&str> = m.flows.iter().filter(|f| f.name != "inline").map(|f| f.name.as_str()).collect();
    let mut want: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut have = got.clone();
    want.sort_unstable();
    have.sort_unstable();
    if want != have {
        return err(format!("{path}: the flows declared ({}) are not the flows they make ({})", want.join(", "), have.join(", ")));
    }
    let flows: Vec<&Value> = match doc.get("flow") {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(v) => vec![v],
        None => vec![],
    };
    for f in m.flows.iter().filter(|f| f.role() == "relay" && f.carriage != flow::Carriage::Gretap) {
        let decl = flows.iter().find(|v| v.get("name").and_then(|n| n.as_str()) == Some(f.name.as_str()));
        let says_kernel = decl.and_then(|v| v.get("carry")).and_then(|c| c.as_str()) == Some("kernel");
        let is_kernel = f.carriage == flow::Carriage::Kernel;
        if says_kernel != is_kernel {
            return err(format!(
                "[[flow]] {:?}: {}; in this version the kernel path carries every rule it can or none, so declare carry = \"kernel\" on each of {}",
                f.name,
                if is_kernel { "the kernel path would carry it" } else { "the kernel path cannot carry it" },
                m.flows.iter().filter(|x| x.carriage == flow::Carriage::Kernel).map(|x| x.name.as_str()).collect::<Vec<_>>().join(", ")
            ));
        }
        let says_bypass = decl
            .and_then(|v| v.get("accept"))
            .and_then(|a| a.as_array())
            .is_some_and(|a| a.iter().any(|x| x.as_str() == Some("kernel_path_bypasses_netfilter")));
        if is_kernel && says_bypass != f.accept.iter().any(|a| a == "kernel_path_bypasses_netfilter") {
            return err(format!("[[flow]] {:?}: accept kernel_path_bypasses_netfilter on every kernel-carried flow or on none", f.name));
        }
    }
    Ok(cfg)
}

/// The schema 1 location each flow becomes, in the same order as `to_schema1` makes them.
fn origin_pairs(doc: &Table) -> Vec<(String, String)> {
    let flows: Vec<&Value> = match doc.get("flow") {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(v) => vec![v],
        None => vec![],
    };
    let (mut allow, mut lanes, mut mirrors) = (0usize, 0usize, 0usize);
    let mut out = Vec::new();
    for f in flows {
        let name = f.get("name").and_then(|n| n.as_str()).unwrap_or_default().to_string();
        let from = f.get("from").and_then(|v| v.as_table());
        let to = f.get("to").and_then(|v| v.as_table());
        let has = |t: Option<&Table>, k: &str| t.is_some_and(|t| t.contains_key(k));
        let o = if has(from, "tap") && has(to, "ring") {
            Origin { schema1: "[tap.record]".into(), flow: name }
        } else if has(from, "tap") && has(to, "collector") {
            mirrors += 1;
            Origin { schema1: format!("[[tap.mirror]] {mirrors}"), flow: name }
        } else if has(from, "port") && has(to, "peer_l2") {
            lanes += 1;
            Origin { schema1: format!("[[relay.l2]][{}]", lanes - 1), flow: name }
        } else if has(from, "peer") || has(from, "link") {
            allow += 1;
            Origin { schema1: format!("[relay].allow[{}]", allow - 1), flow: name }
        } else if let Some(n) = name.strip_prefix("send-") {
            Origin { schema1: format!("[[send]] {n}"), flow: name.clone() }
        } else if let Some(n) = name.strip_prefix("decode-") {
            Origin { schema1: format!("[[decode]] {n}"), flow: name.clone() }
        } else {
            continue;
        };
        if let Some(n) = o.flow.strip_prefix("lane-") {
            // a lane's own checks name it by its name
            out.push((format!("[[relay.l2]] {}", crate::config::pystr(n)), o.flow.clone()));
        }
        out.push((o.schema1, o.flow));
    }
    out
}

// ---------------------------------------------------------------- the printer

/// A TOML value written inline.
fn lit(v: &Value) -> String {
    match v {
        Value::String(x) => serde_json::to_string(x).unwrap_or_default(),
        Value::Integer(i) => i.to_string(),
        Value::Float(f) => f.to_string(),
        Value::Boolean(b) => b.to_string(),
        Value::Array(a) => format!("[{}]", a.iter().map(lit).collect::<Vec<_>>().join(", ")),
        Value::Table(t) => {
            if t.is_empty() {
                "{}".into()
            } else {
                format!("{{ {} }}", t.iter().map(|(k, v)| format!("{} = {}", key(k), lit(v))).collect::<Vec<_>>().join(", "))
            }
        }
        Value::Datetime(d) => d.to_string(),
    }
}

fn key(k: &str) -> String {
    if !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        k.to_string()
    } else {
        serde_json::to_string(k).unwrap_or_default()
    }
}

/// An inline table from (key, value) pairs, in the order given.
fn it(pairs: &[(&str, Value)]) -> String {
    format!("{{ {} }}", pairs.iter().map(|(k, v)| format!("{} = {}", key(k), lit(v))).collect::<Vec<_>>().join(", "))
}

fn st(x: &str) -> Value {
    Value::String(x.to_string())
}

fn int(x: impl Into<i64>) -> Value {
    Value::Integer(x.into())
}

/// `encap` and, with "udp", `udp_port`, as the tables declare them.
fn encap_pairs(e: &crate::config::Encap) -> Vec<(&'static str, Value)> {
    match e {
        crate::config::Encap::Gre => vec![("encap", st("gre"))],
        crate::config::Encap::Udp(p) => vec![("encap", st("udp")), ("udp_port", int(*p))],
    }
}

fn strs(v: &[String]) -> Value {
    Value::Array(v.iter().map(|x| st(x)).collect())
}

/// The declaration in schema 2.
pub fn print(cfg: &Config) -> String {
    let mut o = String::from("schema = 2\n");
    if let Some(t) = &cfg.tap {
        o.push_str(&format!(
            "\n[tap]\nmode = {}\nports = {}\nmanagement = {}\n",
            lit(&st(&t.mode)),
            lit(&strs(&t.ports)),
            lit(&st(&t.management))
        ));
        if let Some(src) = &t.source {
            o.push_str(&format!("source = {}\n", lit(&st(src))));
        }
        if let Some(sp) = t.speed_mbps {
            o.push_str(&format!("speed_mbps = {sp}\n"));
        }
        if let Some(e) = &t.erspan {
            o.push_str(&format!(
                "\n[tap.erspan]\nunderlay = {}\nlocal = {}\nremote = {}\nsession_id = {}\nversion = {}\n",
                lit(&st(&e.underlay)),
                lit(&st(&e.local)),
                lit(&st(&e.remote)),
                e.gre_key,
                e.version
            ));
            if let crate::config::Encap::Udp(p) = e.encap {
                o.push_str(&format!("encap = \"udp\"\nudp_port = {p}\n"));
            }
        }
    }
    if let Some(r) = &cfg.relay {
        let tname = if r.transport == "boundary" { "boundary" } else { "mesh" };
        o.push_str(&format!("\n[transport.{tname}]\nkind = {}\ninterface = {}\n", lit(&st(tname)), lit(&st(&r.remote_interface))));
        if let Some(b) = &r.boundary {
            o.push_str(&format!(
                "listen_port = {}\nprivate_key_file = {}\naddress = {}\npeer_public_key = {}\npeer_endpoint = {}\npeer_address = {}\n",
                b.listen_port,
                lit(&st(&b.private_key_file)),
                lit(&st(&b.address)),
                lit(&st(&b.peer_public_key)),
                lit(&st(&b.peer_endpoint)),
                lit(&st(&b.peer_address))
            ));
            if !b.preshared_key_file.is_empty() {
                o.push_str(&format!("preshared_key_file = {}\n", lit(&st(&b.preshared_key_file))));
            }
            o.push_str(&format!("keepalive_s = {}\n", b.keepalive_s));
        }
        o.push_str(&format!("\n[link]\ninterface = {}\naddress = {}\n", lit(&st(&r.link_interface)), lit(&st(&r.link_address))));
    }
    let m = flow::from_config(cfg);
    let flow_head = |o: &mut String, name: &str| o.push_str(&format!("\n[[flow]]\nname = {}\n", lit(&st(name))));
    if let Some(t) = &cfg.tap {
        let rec = &t.record;
        for p in &rec.ports {
            flow_head(&mut o, &format!("record-{p}"));
            o.push_str(&format!("from = {}\n", it(&[("tap", st(p))])));
            o.push_str(&format!("filter = {}\n", it(&[("bpf", st(&rec.filter))])));
            o.push_str(&format!(
                "to = {}\n",
                it(&[("ring", st(&rec.directory)), ("files", int(rec.files)), ("file_mb", int(rec.file_mb))])
            ));
        }
        for mi in &t.mirrors {
            flow_head(&mut o, &format!("mirror-{}", mi.gre_key));
            o.push_str(&format!("from = {}\n", it(&[("tap", strs(&mi.ports))])));
            if !mi.filter.is_empty() {
                o.push_str(&format!("filter = {}\n", it(&[("bpf", st(&mi.filter))])));
            }
            let mut to =
                vec![("collector", st(&mi.remote)), ("session", int(mi.gre_key)), ("local", st(&mi.local)), ("underlay", st(&mi.underlay))];
            to.extend(encap_pairs(&mi.encap));
            o.push_str(&format!("to = {}\n", it(&to)));
        }
    }
    for s in &cfg.sends {
        flow_head(&mut o, &format!("send-{}", s.name));
        o.push_str(&format!("from = {}\n", it(&[("tap", st(&s.port))])));
        let mut mt = vec![("protocol", st(&s.matcher.protocol))];
        if let Some(x) = &s.matcher.src {
            mt.push(("src", st(x)));
        }
        if let Some(x) = &s.matcher.dst {
            mt.push(("dst", st(x)));
        }
        if let Some(x) = s.matcher.src_port {
            mt.push(("src_port", int(x)));
        }
        if let Some(x) = s.matcher.dst_port {
            mt.push(("dst_port", int(x)));
        }
        o.push_str(&format!("filter = {}\n", it(&mt)));
        if let Some(c) = &s.convert {
            o.push_str(&format!(
                "transform = {{ convert = {} }}\n",
                it(&[
                    ("component", st("goat-transformers")),
                    ("version", st(crate::engine::VERSION)),
                    ("from", st(&c.from_format)),
                    ("to", st(&c.to_format)),
                    ("packs", st(&c.packs)),
                    ("packs_sha256", st(&c.sha256)),
                ])
            ));
        }
        let to: Vec<String> =
            s.to.iter()
                .map(|d| {
                    let mut p = vec![("url", st(&d.url))];
                    if let Some(x) = &d.framing {
                        p.push(("framing", st(x)));
                    }
                    if let Some(x) = &d.format {
                        p.push(("format", st(x)));
                    }
                    if let Some(x) = d.max_mb {
                        p.push(("max_mb", int(x)));
                    }
                    if p.len() == 1 {
                        lit(&st(&d.url))
                    } else {
                        it(&p)
                    }
                })
                .collect();
        o.push_str(&format!("to = [{}]\n", to.join(", ")));
    }
    for d in &cfg.decodes {
        flow_head(&mut o, &format!("decode-{}", d.name));
        o.push_str(&format!("from = {}\n", it(&[("tap", strs(&d.ports))])));
        o.push_str(&format!("filter = {}\n", it(&[("bpf", st(&d.filter))])));
        o.push_str(&format!(
            "transform = {{ decode = {} }}\n",
            it(&[
                ("binary", st(&d.binary)),
                ("sha256", st(&d.sha256)),
                ("version", st(&d.version)),
                ("dictionary", st(&d.dictionary)),
                ("subscribers", st(&d.subscribers)),
                ("publishers", st(&d.publishers)),
            ])
        ));
        o.push_str(&format!("to = {}\n", it(&[("component", st("first-bite"))])));
    }
    if let Some(r) = &cfg.relay {
        let tname = if r.transport == "boundary" { "boundary" } else { "mesh" };
        for rule in &r.rules {
            let name = flow::rule_name(rule);
            let f = m.flow(&name);
            flow_head(&mut o, &name);
            if rule.link_initiated() {
                let mut from = vec![("link", strs(&rule.sources))];
                if !rule.group.is_empty() {
                    from.push(("group", st(&rule.group)));
                }
                from.extend([("protocol", st(&rule.protocol)), ("port", int(rule.listen_port))]);
                o.push_str(&format!("from = {}\n", it(&from)));
                let peer = if rule.group.is_empty() { st(&rule.remote) } else { strs(&rule.remotes) };
                o.push_str(&format!("to = {}\n", it(&[("peer", peer), ("via", st(tname)), ("port", int(rule.remote_port))])));
                if !rule.group.is_empty() {
                    o.push_str("replies = false\n");
                }
            } else {
                o.push_str(&format!(
                    "from = {}\n",
                    it(&[
                        ("peer", st(&rule.remote)),
                        ("via", st(tname)),
                        ("protocol", st(&rule.protocol)),
                        ("port", int(rule.listen_port))
                    ])
                ));
                let mut to = vec![("link", st(&rule.target)), ("port", int(rule.target_port))];
                if rule.multicast() {
                    to.push(("ttl", int(rule.ttl)));
                }
                o.push_str(&format!("to = {}\n", it(&to)));
                if rule.protocol == "udp" {
                    o.push_str(&format!("replies = {}\n", rule.direction == "both"));
                }
            }
            if let Some(a) = &rule.link_address {
                o.push_str(&format!("appear_as = {}\n", lit(&st(a))));
            }
            if rule.protocol == "tcp" {
                o.push_str(&format!("max_connections = {}\n", rule.max_connections));
            } else {
                o.push_str(&format!("receive_buffer_kb = {}\n", rule.receive_buffer_kb));
            }
            let kernel = f.is_some_and(|f| f.carriage == flow::Carriage::Kernel);
            if kernel {
                o.push_str("carry = \"kernel\"\n");
            }
            let mut accept = Vec::new();
            if kernel && r.kernel_path_bypasses_netfilter {
                accept.push("kernel_path_bypasses_netfilter".to_string());
            }
            if rule.accept_routed_remote {
                accept.push("routed_remote".to_string());
            }
            if !accept.is_empty() {
                o.push_str(&format!("accept = {}\n", lit(&strs(&accept))));
            }
        }
        for l in &r.l2 {
            flow_head(&mut o, &format!("lane-{}", l.name));
            o.push_str(&format!("from = {}\n", it(&[("port", st(&l.port))])));
            let mut to = vec![("peer_l2", st(&l.peer)), ("via", st(tname)), ("key", int(l.key)), ("local", st(&l.local))];
            to.extend(encap_pairs(&l.encap));
            o.push_str(&format!("to = {}\n", it(&to)));
            let et: Vec<String> = l.ethertypes.iter().map(|e| format!("0x{e:04x}")).collect();
            o.push_str(&format!("filter = {}\n", it(&[("ethertypes", strs(&et)), ("macs", strs(&l.macs))])));
            o.push_str("replies = true\naccept = [\"layer2\"]\n");
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    fn examples() -> Vec<std::path::PathBuf> {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/examples");
        let mut v: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("toml"))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn every_example_prints_in_schema_2_and_reads_back_as_the_same_flows() {
        for p in examples() {
            let a = config::load(p.to_str().unwrap()).unwrap();
            let text = print(&a);
            let b = config::parse(&text, "s2.toml").unwrap_or_else(|e| panic!("{}: {}\n{text}", p.display(), e.0));
            assert_eq!(flow::from_config(&a).flows, flow::from_config(&b).flows, "{}\n{text}", p.display());
            assert_eq!(format!("{:?}", a.relay), format!("{:?}", b.relay), "{}", p.display());
            assert_eq!(format!("{:?}", a.tap), format!("{:?}", b.tap), "{}", p.display());
            assert_eq!(print(&b), text, "{}: printing is stable", p.display());
        }
    }

    const S2: &str = r#"schema = 2

[transport.mesh]
kind = "mesh"
interface = "wt0"

[link]
interface = "eth1"
address = "192.0.2.50/24"

[[flow]]
name = "relay-udp-40000"
from = { peer = "203.0.113.20", via = "mesh", protocol = "udp", port = 40000 }
to = { link = "192.0.2.10", port = 40000 }
replies = true

[[flow]]
name = "lane-lane0"
from = { port = "eth2" }
to = { peer_l2 = "203.0.113.21", via = "mesh", key = 4242, local = "203.0.113.20", encap = "udp", udp_port = 4791 }
filter = { ethertypes = ["0x0806", "0x0800"], macs = ["02:00:00:00:b0:01"] }
replies = true
accept = ["layer2"]
"#;

    #[test]
    fn a_routed_remote_is_accepted_by_name_and_prints_back() {
        let text = S2.replace("replies = true\n\n[[flow]]", "replies = true\naccept = [\"routed_remote\"]\n\n[[flow]]");
        let c = config::parse(&text, "s2.toml").unwrap();
        assert!(c.relay.as_ref().unwrap().rules[0].accept_routed_remote);
        let m = flow::from_config(&c);
        assert_eq!(m.flow("relay-udp-40000").unwrap().accept, ["routed_remote"]);
        assert!(print(&c).contains("accept = [\"routed_remote\"]"));
        let b = config::parse(&print(&c), "s2.toml").unwrap();
        assert_eq!(flow::from_config(&b).flows, m.flows);
        // without it the rule does not accept a routed remote
        assert!(!config::parse(S2, "s2.toml").unwrap().relay.unwrap().rules[0].accept_routed_remote);
    }

    #[test]
    fn a_schema_2_file_runs_as_its_schema_1_tables() {
        let c = config::parse(S2, "s2.toml").unwrap();
        let r = c.relay.as_ref().unwrap();
        assert_eq!(r.rules[0].direction, "both");
        assert_eq!(r.l2[0].name, "lane0");
        assert_eq!(r.remote_interface, "wt0");
        let names: Vec<String> = flow::from_config(&c).flows.into_iter().map(|f| f.name).collect();
        assert_eq!(names, ["relay-udp-40000", "lane-lane0"]);
    }

    #[test]
    fn refusals_name_the_flow() {
        let e = config::parse(&S2.replace("192.0.2.10", "198.51.100.9"), "s2.toml").unwrap_err();
        assert!(e.0.contains("[[flow]] \"relay-udp-40000\"") && e.0.contains("is not on the link"), "{}", e.0);
        let e = config::parse(&S2.replace("accept = [\"layer2\"]\n", ""), "s2.toml").unwrap_err();
        assert!(e.0.contains("[[flow]] \"lane-lane0\"") && e.0.contains("accept_layer2"), "{}", e.0);
        let e = config::parse(&S2.replace("name = \"relay-udp-40000\"", "name = \"control\""), "s2.toml").unwrap_err();
        assert!(e.0.contains("is named \"relay-udp-40000\""), "{}", e.0);
        let e = config::parse(&S2.replace("via = \"mesh\", protocol", "via = \"other\", protocol"), "s2.toml").unwrap_err();
        assert!(e.0.contains("no [transport.other]"), "{}", e.0);
        let e = config::parse(&S2.replace("[link]\ninterface = \"eth1\"\naddress = \"192.0.2.50/24\"\n", ""), "s2.toml").unwrap_err();
        assert!(e.0.contains("[link] is required"), "{}", e.0);
        let e = config::parse(&S2.replace("replies = true\n\n[[flow]]", "replies = true\ncarry = \"fast\"\n\n[[flow]]"), "s2.toml")
            .unwrap_err();
        assert!(e.0.contains("only \"kernel\""), "{}", e.0);
    }

    #[test]
    fn a_file_is_one_schema_or_the_other() {
        let e = config::parse(&format!("{S2}\n[relay]\nremote_interface = \"wt0\"\n"), "s2.toml").unwrap_err();
        assert!(e.0.contains("unknown key \"relay\""), "{}", e.0);
    }
}
