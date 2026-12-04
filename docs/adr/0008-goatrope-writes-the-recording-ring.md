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
| Frames are synced to disk as soon as goatrope has written them: one sync for each batch that arrived while the last sync ran | a power cut loses only frames still on their way to disk; tcpdump's own writer buffered up to its buffer size and never synced |
| A frame is never split between two files | every file stays a pcap file of whole frames |
| Inline, the bridge's network file says `ActivationPolicy=manual`. `goatrope record` lowers the bridge when it starts and when it ends, and raises it once the ring file is open and tcpdump listens; the unit's `ExecStopPost` (`goatrope record --stopped`) lowers it after a crash or a kill | with `always-up` the bridge forwarded for seconds at boot before any recorder started. Inline is fail-closed: the link forwards only while it is recorded |
| A start that finds the newest file holding no frame writes into it; a file numbered at the top of the range stops the ring | a recorder restarting in a loop does not push the earlier files out one per restart, and the numbering never wraps to the oldest |

Files an earlier version named (`<port>.pcap0` to `<port>.pcap<files - 1>`) are part of the
ring: the first start after an upgrade numbers its file after them and removes them oldest
first.

## Amends

ADR 0003, table "How it touches the machine", row "Recording": `tcpdump`, unchanged, captures; goatrope
writes the ring. The pcap file format is unchanged.
