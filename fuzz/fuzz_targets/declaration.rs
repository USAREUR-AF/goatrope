// SPDX-FileCopyrightText: 2026 U.S. Federal Government (in countries where recognized)
// SPDX-License-Identifier: Apache-2.0
//! The declaration: any text is valid or refused with a message, never a panic.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        match goatrope::config::parse(text, "fuzz.toml") {
            Err(e) => assert!(!e.0.is_empty()),
            // every accepted declaration translates into flows with unique names (ADR 0007)
            Ok(cfg) => {
                let m = goatrope::flow::from_config(&cfg);
                let mut names: Vec<&str> = m.flows.iter().map(|f| f.name.as_str()).collect();
                names.sort_unstable();
                names.dedup();
                assert_eq!(names.len(), m.flows.len());
            }
        }
    }
});
