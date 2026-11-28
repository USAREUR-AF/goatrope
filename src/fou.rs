// SPDX-FileCopyrightText: 2026 U.S. Federal Government (in countries where recognized)
// SPDX-License-Identifier: Apache-2.0
//! GRE in UDP (Foo-over-UDP, the kernel's `fou`), for `encap = "udp"` (ADR 0004, Amendment:
//! encapsulation). A mesh policy narrower than "all protocols" drops GRE (IP protocol 47); the same
//! GRE packet in UDP to a declared port passes as UDP does.
//!
//! A sender sets `encap fou encap-sport auto encap-dport <port>` on its GRE interface (the remote
//! mirror's ERSPAN, a lane's GRETAP). A receiver opens the port (`ip fou add port <port> ipproto 47`)
//! and the kernel hands what arrives there to GRE as if it had come as IP protocol 47, so the
//! receiving erspan or gretap interface is unchanged. The `fou` module is loaded at every boot from
//! a file in /etc/modules-load.d, and by goatrope when it sets either up.

use serde_json::Value;

use crate::config::Encap;
use crate::sysutil as su;

pub const MODULES_FILE: &str = "/etc/modules-load.d/goatrope-fou.conf";

/// The modules-load.d file that loads `fou` at boot.
pub fn modules_file(header: &str) -> (String, String) {
    (MODULES_FILE.to_string(), format!("{header}# GRE in UDP (encap = \"udp\"): the kernel's Foo-over-UDP\nfou\n"))
}

/// Load the module now (the boot file loads it from the next boot on); false when it cannot be.
/// Already loaded is enough: in a container, modprobe fails without the host's /lib/modules even
/// for a module the host has loaded.
pub fn load() -> bool {
    std::path::Path::new("/sys/module/fou").exists() || su::run(&["modprobe", "fou"]).code == 0
}

/// Whether the port is open for GRE (`ip fou add port <port> ipproto 47`).
pub fn has_port(port: u16) -> bool {
    let p = su::run(&["ip", "-j", "fou", "show"]);
    serde_json::from_str::<Value>(&p.stdout)
        .ok()
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .any(|f| f["port"].as_u64() == Some(port as u64) && f["ipproto"].as_u64() == Some(47))
}

/// Open the port for GRE; already open is not an error.
pub fn add_port(port: u16) -> Result<(), String> {
    if has_port(port) {
        return Ok(());
    }
    if !load() {
        return Err("the fou module cannot be loaded (modprobe fou); GRE in UDP needs it".into());
    }
    let p = port.to_string();
    let r = su::run(&["ip", "fou", "add", "port", &p, "ipproto", "47"]);
    if r.code != 0 && !has_port(port) {
        return Err(format!("ip fou add port {p} ipproto 47: {}", r.stderr.trim()));
    }
    Ok(())
}

pub fn del_port(port: u16) {
    if has_port(port) {
        su::run(&["ip", "fou", "del", "port", &port.to_string()]);
    }
}

/// The encapsulation of a GRE interface, from its `ip -d -j link` entry.
pub fn of_link(link: &Value) -> Encap {
    let e = &link["linkinfo"]["info_data"]["encap"];
    match (e["type"].as_str(), e["dport"].as_u64()) {
        (Some("fou"), Some(p)) => Encap::Udp(p as u16),
        _ => Encap::Gre,
    }
}

/// The `ip link` arguments that set an encapsulation on a GRE interface.
pub fn ip_args(e: Encap) -> Vec<String> {
    match e {
        Encap::Gre => vec!["encap".into(), "none".into()],
        Encap::Udp(p) => {
            ["encap", "fou", "encap-sport", "auto", "encap-dport"].iter().map(|s| s.to_string()).chain([p.to_string()]).collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_and_writes_the_encapsulation() {
        let fou = json!({"linkinfo": {"info_data": {"encap": {"type": "fou", "sport": 0, "dport": 4790}}}});
        assert_eq!(of_link(&fou), Encap::Udp(4790));
        assert_eq!(of_link(&json!({"linkinfo": {"info_data": {"okey": "0.0.0.7"}}})), Encap::Gre);
        assert_eq!(ip_args(Encap::Udp(4790)).join(" "), "encap fou encap-sport auto encap-dport 4790");
        assert_eq!(ip_args(Encap::Gre).join(" "), "encap none");
    }
}
