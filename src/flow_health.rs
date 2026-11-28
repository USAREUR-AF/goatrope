// SPDX-FileCopyrightText: 2026 U.S. Federal Government (in countries where recognized)
// SPDX-License-Identifier: Apache-2.0
//! The per-flow health record (docs/adr/0007-one-flow-model.md), in the fields of goat's
//! link-health record (goatcore ADR 1260): state, messages in, converted, failed, sent per
//! destination, the time of the last message, the last error, and a summary.
//!
//! The program that carries a flow writes its record every 2 s: the relay for its rules and
//! lanes, under `/var/lib/goatrope/flows/<name>.health`; decode-and-send for its flow, in its own
//! state directory, which `flows/send-<name>.health` links to. goatrope opens no Zenoh session:
//! goat's publisher reads the record and puts it on the fabric.

use std::collections::VecDeque;
use std::path::Path;

use serde_json::{json, Value};

use crate::flow::{self, Flow};

pub const SCHEMA: &str = "goatrope.flow-health/v1";
/// Older than this, a record is stale and the flow is reported stopped.
pub const STALE_S: f64 = 10.0;
/// A flow that carried something within this many seconds is flowing; otherwise idle.
pub const FLOWING_S: f64 = 60.0;
/// The window of the messages-per-second summary.
pub const RATE_S: f64 = 10.0;

/// Where a decode-and-send flow writes its record: its own state directory (a dynamic user's).
pub fn send_record(name: &str) -> String {
    format!("/var/lib/goatrope/send/{name}.flow")
}

/// What the carrier reports: cumulative counts since it started.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Counts {
    /// received from the source (frames, datagrams or connections, as the flow counts)
    pub messages_in: u64,
    /// converted or decoded; None for a flow without a transform that converts
    pub converted: Option<u64>,
    /// conversions that failed plus sends that failed
    pub failed: u64,
    /// sent, one count per destination, in the declared order
    pub sent: Vec<u64>,
    /// traffic back from the destination to the source; None for a flow without replies
    pub replies: Option<u64>,
    /// dropped by the filter
    pub dropped: Option<u64>,
    /// from a sender the flow does not accept
    pub denied: Option<u64>,
    /// per declared sender (a rule's clients, a lane's MACs): what each sent; None when not counted
    pub identities: Option<Vec<u64>>,
    /// the carrier's own counters, kept beside ADR 1260's fields
    pub extra: Vec<(String, Value)>,
}

/// What the carrier knows about the flow's state, beyond its counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    Ready,
    /// an interface, address or peer it needs is not there yet
    Waiting,
    /// ready but closed on purpose: a lane with no fresh handshake, a proxy address not held
    HeldOff,
    /// a check before start failed; the last error is the refusal
    Refused,
}

/// The time-based part of a record: when the last message came, the last error, the rate and
/// the senders seen. One per flow, kept by the writer across writes.
#[derive(Debug, Clone, Default)]
pub struct Tracker {
    history: VecDeque<(f64, u64)>,
    last_in: u64,
    last_failed: u64,
    last_message: Option<f64>,
    last_error: Option<(f64, String)>,
    ident_prev: Vec<u64>,
    ident_seen: Vec<Option<f64>>,
}

impl Tracker {
    /// Take the counts at `now`. `error` is the carrier's latest error text, if it has one.
    pub fn update(&mut self, now: f64, c: &Counts, error: Option<&str>) {
        if c.messages_in > self.last_in {
            self.last_message = Some(now);
        }
        self.last_in = c.messages_in;
        if c.failed > self.last_failed {
            let n = c.failed - self.last_failed;
            let text = match error {
                Some(e) => e.to_string(),
                None => format!("{n} failed"),
            };
            self.last_error = Some((now, text));
        }
        self.last_failed = c.failed;
        self.history.push_back((now, c.messages_in));
        while self.history.len() > 2 && self.history.front().is_some_and(|(t, _)| now - t > RATE_S + 2.5) {
            self.history.pop_front();
        }
        if let Some(ids) = &c.identities {
            self.ident_prev.resize(ids.len(), 0);
            self.ident_seen.resize(ids.len(), None);
            for (i, n) in ids.iter().enumerate() {
                if *n > self.ident_prev[i] {
                    self.ident_seen[i] = Some(now);
                }
                self.ident_prev[i] = *n;
            }
        }
    }

    /// Messages a second over the last RATE_S seconds (or what history there is).
    pub fn rate(&self, now: f64) -> f64 {
        let Some(&(t1, n1)) = self.history.back() else { return 0.0 };
        let Some(&(t0, n0)) = self.history.iter().find(|(t, _)| now - t <= RATE_S + 0.5).or(self.history.front()) else {
            return 0.0;
        };
        if t1 - t0 <= 0.0 {
            return 0.0;
        }
        (n1.saturating_sub(n0)) as f64 / (t1 - t0)
    }

    /// Declared senders that sent within FLOWING_S.
    pub fn identities(&self, now: f64) -> usize {
        self.ident_seen.iter().filter(|t| t.is_some_and(|t| now - t <= FLOWING_S)).count()
    }

    pub fn state(&self, now: f64, r: Readiness) -> &'static str {
        match r {
            Readiness::Waiting => "waiting",
            Readiness::HeldOff => "held-off",
            Readiness::Refused => "refused",
            Readiness::Ready if self.last_message.is_some_and(|t| now - t <= FLOWING_S) => "flowing",
            Readiness::Ready => "idle",
        }
    }
}

/// The record, as written.
pub fn record(flow: &Flow, host: &str, declaration: &str, now: f64, ready: Readiness, c: &Counts, t: &Tracker) -> Value {
    let sent: serde_json::Map<String, Value> =
        flow.to.iter().enumerate().map(|(i, d)| (d.describe(), json!(c.sent.get(i).copied().unwrap_or(0)))).collect();
    let mut goatrope = serde_json::Map::new();
    for (k, v) in [("replies", c.replies), ("dropped", c.dropped), ("denied", c.denied)] {
        if let Some(v) = v {
            goatrope.insert(k.into(), json!(v));
        }
    }
    for (k, v) in &c.extra {
        goatrope.insert(k.clone(), v.clone());
    }
    let mut v = json!({
        "schema": SCHEMA,
        "link_id": flow::link_id(host, &flow.name),
        "flow": flow.name,
        "time": now,
        "state": t.state(now, ready),
        "messages_in": c.messages_in,
        "failed": c.failed,
        "sent": sent,
        "last_message": t.last_message,
        "last_error": t.last_error.as_ref().map(|(at, text)| json!({"time": at, "text": text})),
        "summary": {
            "messages_per_s": (t.rate(now) * 100.0).round() / 100.0,
            "identities": c.identities.as_ref().map(|_| t.identities(now)),
            "data_class": Value::Null,
        },
        "owner": {"role": flow.role(), "declaration": declaration},
        "goatrope": goatrope,
    });
    if let Some(n) = c.converted {
        v["converted"] = json!(n);
    }
    v
}

/// Write a record whole: a new file renamed over the old.
pub fn write(path: &str, v: &Value) -> std::io::Result<()> {
    if let Some(dir) = Path::new(path).parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = format!("{path}.new");
    std::fs::write(&tmp, format!("{v}\n"))?;
    std::fs::rename(&tmp, path)
}

/// Remove the records under HEALTH_DIR whose name starts with one of `prefixes` and is not in
/// `keep`: a flow the declaration no longer has.
pub fn prune(prefixes: &[&str], keep: &[String]) {
    let Ok(rd) = std::fs::read_dir(flow::HEALTH_DIR) else { return };
    for e in rd.flatten() {
        let f = e.file_name().to_string_lossy().to_string();
        let Some(name) = f.strip_suffix(".health") else { continue };
        if prefixes.iter().any(|p| name.starts_with(p)) && !keep.iter().any(|k| k == name) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// At install: `flows/send-<name>.health` for each `[[send]]`, a link to the record the send
/// process writes in its own state directory; a link for a send no longer declared is removed.
pub fn link_send_records(cfg: &crate::config::Config) -> std::io::Result<()> {
    if cfg.sends.is_empty() {
        prune(&["send-"], &[]);
        return Ok(());
    }
    std::fs::create_dir_all(flow::HEALTH_DIR)?;
    let mut want = Vec::new();
    for s in &cfg.sends {
        let name = format!("send-{}", s.name);
        let link = format!("{}/{name}.health", flow::HEALTH_DIR);
        let target = send_record(&s.name);
        if std::fs::read_link(&link).ok().map(|t| t.to_string_lossy().to_string()) != Some(target.clone()) {
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&target, &link)?;
        }
        want.push(name);
    }
    prune(&["send-"], &want);
    Ok(())
}

/// At uninstall: the records and links are state of the running programs, and go with them.
pub fn remove_all() {
    let _ = std::fs::remove_dir_all(flow::HEALTH_DIR);
}

/// A record as the reader sees it: its value and its age, from `time`.
pub fn read(path: &str, now: f64) -> Option<(Value, f64)> {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    let t = v.get("time")?.as_f64()?;
    Some((v, now - t))
}

/// The state a reader reports: the record's, or "stopped" when there is none or it is stale.
pub fn reported_state(rec: Option<&(Value, f64)>) -> String {
    match rec {
        Some((v, age)) if *age <= STALE_S => v["state"].as_str().unwrap_or("stopped").to_string(),
        _ => "stopped".into(),
    }
}

pub fn now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs_f64()
}

/// A time as UTC in ISO 8601, to the second, for `status`.
pub fn utc(t: f64) -> String {
    let s = t as i64;
    let (days, rem) = (s.div_euclid(86400), s.rem_euclid(86400));
    // civil from days (Howard Hinnant's algorithm)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// The per-flow lines of `status`, after the machine-wide ones.
pub fn status(cfg: &crate::config::Config) {
    let m = flow::from_config(cfg);
    let now = now();
    for f in &m.flows {
        let rec = f.health_path().and_then(|p| read(&p, now));
        let state = match f.health_path() {
            Some(_) => reported_state(rec.as_ref()),
            None => "no record".into(),
        };
        println!("  flow   {:<20} {state}: {}", f.name, f.describe());
        if let Some((v, age)) = rec.as_ref().filter(|_| state != "stopped") {
            let n = |k: &str| v[k].as_u64().unwrap_or(0);
            let sent: Vec<String> = v["sent"]
                .as_object()
                .map(|o| o.iter().map(|(k, x)| format!("{} to {k}", x.as_u64().unwrap_or(0))).collect())
                .unwrap_or_default();
            let conv = v.get("converted").and_then(|x| x.as_u64()).map(|c| format!(", converted {c}")).unwrap_or_default();
            println!(
                "         in {}{conv}, sent {}, failed {}, {} a second; record {age:.0} s old",
                n("messages_in"),
                sent.join(", "),
                n("failed"),
                v["summary"]["messages_per_s"].as_f64().unwrap_or(0.0)
            );
            let last = v["last_message"].as_f64().map(utc).unwrap_or_else(|| "none".into());
            let err = match &v["last_error"] {
                Value::Object(e) => format!("{} at {}", e["text"].as_str().unwrap_or(""), e["time"].as_f64().map(utc).unwrap_or_default()),
                _ => "none".into(),
            };
            println!("         last message {last}; last error {err}");
        }
    }
}

/// One check item per flow whose program writes a record: `flow:<name>:health`.
pub fn check(cfg: &crate::config::Config) -> Vec<crate::tap::Item> {
    let mut items = Vec::new();
    let now = now();
    for f in flow::from_config(cfg).flows {
        let Some(p) = f.health_path() else { continue };
        let rec = read(&p, now);
        let (ok, have) = match &rec {
            Some((v, age)) if *age <= STALE_S => (true, format!("{}, written {age:.1} s ago", v["state"].as_str().unwrap_or("?"))),
            Some((_, age)) => (false, format!("stopped: written {age:.1} s ago")),
            None => (false, "stopped: no record".to_string()),
        };
        crate::tap::item(
            &mut items,
            format!("flow:{}:health", f.name),
            Some(ok),
            format!("a health record written in the last {STALE_S:.0} s"),
            have,
        );
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    fn relay_flow() -> Flow {
        let cfg = config::load(concat!(env!("CARGO_MANIFEST_DIR"), "/examples/relay-over-mesh.toml")).unwrap();
        flow::from_config(&cfg).flows.into_iter().next().unwrap()
    }

    #[test]
    fn state_follows_the_last_message() {
        let mut t = Tracker::default();
        let c0 = Counts { sent: vec![0], ..Default::default() };
        t.update(100.0, &c0, None);
        assert_eq!(t.state(100.0, Readiness::Ready), "idle");
        let c1 = Counts { messages_in: 5, sent: vec![5], ..Default::default() };
        t.update(102.0, &c1, None);
        assert_eq!(t.state(102.0, Readiness::Ready), "flowing");
        t.update(161.0, &c1, None);
        assert_eq!(t.state(161.0, Readiness::Ready), "flowing");
        t.update(163.0, &c1, None);
        assert_eq!(t.state(163.0, Readiness::Ready), "idle");
        assert_eq!(t.state(163.0, Readiness::HeldOff), "held-off");
        assert_eq!(t.state(163.0, Readiness::Waiting), "waiting");
    }

    #[test]
    fn rate_is_over_the_last_ten_seconds() {
        let mut t = Tracker::default();
        for i in 0..20u64 {
            t.update(i as f64 * 2.0, &Counts { messages_in: i * 200, ..Default::default() }, None);
        }
        let r = t.rate(38.0);
        assert!((r - 100.0).abs() < 0.01, "{r}");
    }

    #[test]
    fn last_error_takes_the_carriers_text_or_counts() {
        let mut t = Tracker::default();
        t.update(1.0, &Counts { failed: 0, ..Default::default() }, Some("ignored: nothing failed"));
        assert!(t.last_error.is_none());
        t.update(3.0, &Counts { failed: 2, ..Default::default() }, Some("sendmmsg: No route to host"));
        assert_eq!(t.last_error, Some((3.0, "sendmmsg: No route to host".into())));
        t.update(5.0, &Counts { failed: 5, ..Default::default() }, None);
        assert_eq!(t.last_error, Some((5.0, "3 failed".into())));
        t.update(7.0, &Counts { failed: 5, ..Default::default() }, Some("later text, no new failure"));
        assert_eq!(t.last_error.as_ref().unwrap().0, 5.0);
    }

    #[test]
    fn identities_are_declared_senders_seen_in_the_last_minute() {
        let mut t = Tracker::default();
        t.update(0.0, &Counts { identities: Some(vec![0, 0, 0]), ..Default::default() }, None);
        t.update(2.0, &Counts { identities: Some(vec![1, 0, 4]), ..Default::default() }, None);
        assert_eq!(t.identities(2.0), 2);
        t.update(40.0, &Counts { identities: Some(vec![1, 3, 4]), ..Default::default() }, None);
        assert_eq!(t.identities(40.0), 3);
        assert_eq!(t.identities(70.0), 1);
    }

    #[test]
    fn the_record_has_adr_1260_fields() {
        let f = relay_flow();
        let mut t = Tracker::default();
        let c = Counts {
            messages_in: 7,
            failed: 1,
            sent: vec![6],
            replies: Some(3),
            denied: Some(2),
            identities: Some(vec![7]),
            ..Default::default()
        };
        t.update(1000.0, &c, Some("sendmmsg: No route to host"));
        let v = record(&f, "h1", "/etc/goatrope/goatrope.toml", 1000.0, Readiness::Ready, &c, &t);
        assert_eq!(v["schema"], SCHEMA);
        assert_eq!(v["link_id"], format!("goatrope/h1/{}", f.name));
        assert_eq!(v["state"], "flowing");
        assert_eq!(v["messages_in"], 7);
        assert_eq!(v["failed"], 1);
        assert_eq!(v["sent"][f.to[0].describe()], 6);
        assert_eq!(v["last_message"], 1000.0);
        assert_eq!(v["last_error"]["text"], "sendmmsg: No route to host");
        assert_eq!(v["summary"]["identities"], 1);
        assert!(v["summary"]["data_class"].is_null());
        assert_eq!(v["owner"]["role"], "relay");
        assert_eq!(v["goatrope"]["replies"], 3);
        assert_eq!(v["goatrope"]["denied"], 2);
        assert!(v.get("converted").is_none());
    }

    #[test]
    fn a_stale_or_missing_record_is_stopped() {
        assert_eq!(reported_state(None), "stopped");
        let v = json!({"state": "flowing"});
        assert_eq!(reported_state(Some(&(v.clone(), 3.0))), "flowing");
        assert_eq!(reported_state(Some(&(v, STALE_S + 1.0))), "stopped");
    }

    #[test]
    fn utc_is_iso_8601() {
        assert_eq!(utc(0.0), "1970-01-01T00:00:00Z");
        assert_eq!(utc(1_795_000_000.0), "2026-11-18T11:06:40Z");
    }
}
