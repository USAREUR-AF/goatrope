<!--
SPDX-FileCopyrightText: 2026 U.S. Federal Government (in countries where recognized)
SPDX-License-Identifier: Apache-2.0
-->

# ADR 0008: goatrope writes the recording ring; tcpdump only captures

| Field | Value |
|---|---|
| Status | Proposed |
| Date | 2026-12-04 |
| Deciders | operator |
| Owner | `goat-owners` |
| Related | [ADR 0003](0003-goatrope-is-written-in-rust.md) (its "Recording" row is amended here) |

## Decision

`tcpdump` still captures a recording port, with the same filter and kernel buffer, and the
files are still pcap files any reader opens. It no longer keeps the ring. It hands each frame
to `goatrope record <port>` as it captures it (`-U -w -`), and goatrope writes the ring:

| Rule | Why |
|---|---|
| A start opens a new file numbered after the highest one present (`<port>.pcap00000123`) and removes the oldest beyond `files` | tcpdump's ring (`-C`, `-W`) starts again at its first file on every start, so the restart after a power cut truncated the recording made before it |
| Files are ordered by number, never by time | a machine with no real-time clock can boot with its clock behind the files it wrote |
| The file being written is synced to disk every second and when it is closed | a power cut loses at most the last second |
| A frame is never split between two files | every file stays a pcap file of whole frames |
| Inline, the bridge's network file says `ActivationPolicy=manual`; goatrope raises the bridge once every recording port's capture listens | with `always-up` the bridge forwarded for seconds at boot before any recorder started |

Files an earlier version named (`<port>.pcap0` to `<port>.pcap<files - 1>`) are part of the
ring: the first start after an upgrade numbers its file after them and removes them oldest
first.

## Amends

ADR 0003, table "How it touches the machine", row "Recording": `tcpdump`, unchanged, captures; goatrope
writes the ring. The pcap file format is unchanged.
