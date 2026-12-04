// SPDX-FileCopyrightText: 2026 U.S. Federal Government (in countries where recognized)
// SPDX-License-Identifier: Apache-2.0
//! The recording ring of one tap port: `goatrope record <port>`, run by `goatrope-record@<port>`.
//!
//! tcpdump captures (`-U -w -`, so each frame reaches goatrope as it is captured) and goatrope
//! writes the ring of `files` files of `file_mb` MB each:
//!
//! - a start, after a power cut too, opens a new file numbered after the highest one present.
//!   It never truncates a file an earlier run wrote, and the oldest files go to keep the
//!   declared count. Files are ordered by number, never by time: a machine with no real-time
//!   clock can boot with its clock behind the files it wrote before.
//! - the file being written is synced to disk every second and when it is closed, so a power
//!   cut loses at most the last second of the recording.
//! - a frame is never split between two files: each file is a pcap file of whole frames.
//!
//! Inline, the bridge stays down at boot and goes up only when every recording port's capture
//! is listening ([`crate::tap::recorder_listening`]), so nothing crosses the link unrecorded.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::config::Config;

/// How often the file being written is synced to disk while frames arrive.
pub const SYNC_EVERY: Duration = Duration::from_secs(1);
/// A frame larger than this is a corrupt stream, not a frame.
const MAX_FRAME: usize = 1 << 20;

/// The name of the ring file numbered `index`: `<port>.pcap` and eight or more digits.
pub fn file_name(port: &str, index: u64) -> String {
    format!("{port}.pcap{index:08}")
}

/// The number of a ring file of `port`, from its name. Earlier versions let tcpdump name the
/// files (`<port>.pcap0` to `<port>.pcap<files - 1>`); those are ring files too.
fn index_of(port: &str, name: &str) -> Option<u64> {
    let digits = name.strip_prefix(port)?.strip_prefix(".pcap")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The ring files of `port` in `dir`, lowest number first.
pub fn ring_files(dir: &Path, port: &str) -> io::Result<Vec<(u64, PathBuf)>> {
    let mut v = Vec::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        if let Some(i) = e.file_name().to_str().and_then(|n| index_of(port, n)) {
            v.push((i, e.path()));
        }
    }
    v.sort();
    Ok(v)
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// The ring of one port while it is written.
pub struct Ring {
    dir: PathBuf,
    port: String,
    files: usize,
    file_bytes: u64,
    header: Vec<u8>,
    cur: File,
    cur_index: u64,
    cur_len: u64,
    dirty: bool,
    last_sync: Instant,
}

impl Ring {
    /// Start writing: a new file after the highest-numbered one present, then the oldest files
    /// beyond `files` removed. `header` is the pcap file header every file begins with.
    pub fn open(dir: &Path, port: &str, files: usize, file_bytes: u64, header: Vec<u8>, now: Instant) -> io::Result<Ring> {
        let index = ring_files(dir, port)?.last().map(|(i, _)| i + 1).unwrap_or(0);
        let cur = create(dir, port, index, &header)?;
        let mut ring = Ring {
            dir: dir.to_path_buf(),
            port: port.to_string(),
            files: files.max(1),
            file_bytes,
            cur_len: header.len() as u64,
            header,
            cur,
            cur_index: index,
            dirty: false,
            last_sync: now,
        };
        ring.prune()?;
        Ok(ring)
    }

    /// The number of the file being written.
    pub fn current(&self) -> u64 {
        self.cur_index
    }

    /// Append one frame (its 16-byte record header and its bytes). A frame that would take the
    /// file past its size starts the next file, unless the file holds no frame yet.
    pub fn record(&mut self, frame: &[u8]) -> io::Result<()> {
        if self.cur_len > self.header.len() as u64 && self.cur_len + frame.len() as u64 > self.file_bytes {
            self.cur.sync_data()?;
            let index = self.cur_index + 1;
            self.cur = create(&self.dir, &self.port, index, &self.header)?;
            self.cur_index = index;
            self.cur_len = self.header.len() as u64;
            self.prune()?;
        }
        self.cur.write_all(frame)?;
        self.cur_len += frame.len() as u64;
        self.dirty = true;
        Ok(())
    }

    /// Sync the file being written when it has unsynced frames and the last sync is at least
    /// [`SYNC_EVERY`] old. True when it synced.
    pub fn tick(&mut self, now: Instant) -> io::Result<bool> {
        if !self.dirty || now.saturating_duration_since(self.last_sync) < SYNC_EVERY {
            return Ok(false);
        }
        self.cur.sync_data()?;
        self.dirty = false;
        self.last_sync = now;
        Ok(true)
    }

    /// Sync what is left; the ring is done.
    pub fn close(self) -> io::Result<()> {
        self.cur.sync_data()
    }

    fn prune(&mut self) -> io::Result<()> {
        let have = ring_files(&self.dir, &self.port)?;
        let excess = have.len().saturating_sub(self.files);
        let mut removed = false;
        for (i, p) in have.iter().take(excess) {
            if *i != self.cur_index {
                fs::remove_file(p)?;
                removed = true;
            }
        }
        if removed {
            sync_dir(&self.dir)?;
        }
        Ok(())
    }
}

/// A new ring file holding the header, on disk with its directory entry before a frame goes in.
fn create(dir: &Path, port: &str, index: u64, header: &[u8]) -> io::Result<File> {
    let mut f = OpenOptions::new().write(true).create_new(true).open(dir.join(file_name(port, index)))?;
    f.write_all(header)?;
    f.sync_data()?;
    sync_dir(dir)?;
    Ok(f)
}

// ---------------------------------------------------------------- the pcap stream from tcpdump

/// The pcap file header of the stream, and the byte order of its numbers.
#[derive(Debug, Clone)]
pub struct Header {
    pub bytes: Vec<u8>,
    big_endian: bool,
}

/// Read until `buf` is full or the stream ends; the number of bytes read.
fn fill(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

fn bad(m: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.into())
}

/// The stream's file header; `None` when the stream ends before it starts.
pub fn read_header(r: &mut impl Read) -> io::Result<Option<Header>> {
    let mut b = vec![0u8; 24];
    match fill(r, &mut b)? {
        0 => return Ok(None),
        24 => {}
        n => return Err(bad(format!("the pcap stream ended {n} bytes into its header"))),
    }
    let big_endian = match b[..4] {
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => true,
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => false,
        _ => return Err(bad("the stream is not pcap (unknown magic number)")),
    };
    Ok(Some(Header { bytes: b, big_endian }))
}

/// The next frame (record header and bytes); `None` when the stream ends between frames.
pub fn read_frame(r: &mut impl Read, h: &Header) -> io::Result<Option<Vec<u8>>> {
    let mut head = [0u8; 16];
    match fill(r, &mut head)? {
        0 => return Ok(None),
        16 => {}
        n => return Err(bad(format!("the pcap stream ended {n} bytes into a frame's header"))),
    }
    let len_bytes = [head[8], head[9], head[10], head[11]];
    let len = if h.big_endian { u32::from_be_bytes(len_bytes) } else { u32::from_le_bytes(len_bytes) } as usize;
    if len > MAX_FRAME {
        return Err(bad(format!("a frame of {len} bytes: the pcap stream is corrupt")));
    }
    let mut frame = Vec::with_capacity(16 + len);
    frame.extend_from_slice(&head);
    frame.resize(16 + len, 0);
    let n = fill(r, &mut frame[16..])?;
    if n < len {
        return Err(bad(format!("the pcap stream ended {n} of {len} bytes into a frame")));
    }
    Ok(Some(frame))
}

// ---------------------------------------------------------------- the recorder

enum Msg {
    Listening,
    Header(Header),
    Frame(Vec<u8>),
    Broken(String),
    End,
}

/// `goatrope record <port>`: run tcpdump on the port and write its ring until tcpdump ends.
pub fn run(cfg: &Config, port: &str) -> i32 {
    let Some(tap) = cfg.tap.as_ref() else {
        eprintln!("goatrope record: the declaration has no [tap]");
        return 2;
    };
    let r = &tap.record;
    if !r.ports.iter().any(|p| p == port) {
        eprintln!("goatrope record: {port} is not one of [tap.record].ports");
        return 2;
    }
    let dir = PathBuf::from(&r.directory);
    if let Err(e) = fs::create_dir_all(&dir) {
        eprintln!("goatrope record: {}: {e}", dir.display());
        return 1;
    }
    let argv = crate::tap::recorder_argv(cfg, port);
    let mut child = match Command::new(&argv[0]).args(&argv[1..]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("goatrope record: {}: {e}", argv[0]);
            return 1;
        }
    };
    // systemd stops the unit with SIGTERM to every process in it. tcpdump ends and closes the
    // stream; goatrope then writes and syncs what is left. Set after the spawn: tcpdump keeps
    // the default action.
    crate::sys::ignore_stop_signals();

    let (tx, rx) = mpsc::channel::<Msg>();
    let stderr = child.stderr.take().expect("piped");
    let tx_err = tx.clone();
    std::thread::spawn(move || {
        let mut told = false;
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            eprintln!("{line}");
            if !told && line.contains("listening on") {
                told = true;
                let _ = tx_err.send(Msg::Listening);
            }
        }
    });
    let stdout = child.stdout.take().expect("piped");
    std::thread::spawn(move || {
        let mut rd = BufReader::with_capacity(1 << 20, stdout);
        let h = match read_header(&mut rd) {
            Ok(Some(h)) => h,
            Ok(None) => {
                let _ = tx.send(Msg::End);
                return;
            }
            Err(e) => {
                let _ = tx.send(Msg::Broken(e.to_string()));
                let _ = tx.send(Msg::End);
                return;
            }
        };
        let _ = tx.send(Msg::Header(h.clone()));
        loop {
            match read_frame(&mut rd, &h) {
                Ok(Some(f)) => {
                    if tx.send(Msg::Frame(f)).is_err() {
                        return;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let _ = tx.send(Msg::Broken(e.to_string()));
                    break;
                }
            }
        }
        let _ = tx.send(Msg::End);
    });

    let files = r.files.max(2) as usize;
    let file_bytes = (r.file_mb.max(1) as u64) * 1_000_000;
    let mut ring: Option<Ring> = None;
    let mut failed = false;
    loop {
        match rx.recv_timeout(SYNC_EVERY / 4) {
            Ok(Msg::Listening) => crate::tap::recorder_listening(cfg, port),
            Ok(Msg::Header(h)) => match Ring::open(&dir, port, files, file_bytes, h.bytes, Instant::now()) {
                Ok(rg) => ring = Some(rg),
                Err(e) => {
                    eprintln!("goatrope record: {}: {e}", dir.display());
                    failed = true;
                    break;
                }
            },
            Ok(Msg::Frame(f)) => {
                if let Some(rg) = ring.as_mut() {
                    if let Err(e) = rg.record(&f) {
                        eprintln!("goatrope record: writing {}: {e}", dir.display());
                        failed = true;
                        break;
                    }
                }
            }
            Ok(Msg::Broken(m)) => {
                eprintln!("goatrope record: {m}");
                failed = true;
            }
            Ok(Msg::End) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if let Some(rg) = ring.as_mut() {
            if let Err(e) = rg.tick(Instant::now()) {
                eprintln!("goatrope record: syncing {}: {e}", dir.display());
                failed = true;
                break;
            }
        }
    }
    crate::tap::recorder_stopped(port);
    if let Some(rg) = ring {
        if let Err(e) = rg.close() {
            eprintln!("goatrope record: syncing {}: {e}", dir.display());
            failed = true;
        }
    }
    if failed {
        let _ = child.kill();
    }
    let status = child.wait();
    if failed {
        return 1;
    }
    match status {
        Ok(s) => s.code().unwrap_or(0),
        Err(_) => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("goatrope-ring-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// A little-endian pcap file header (Ethernet).
    fn header() -> Vec<u8> {
        let mut h = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        h.extend_from_slice(&[0; 8]);
        h.extend_from_slice(&65535u32.to_le_bytes());
        h.extend_from_slice(&1u32.to_le_bytes());
        h
    }

    /// One frame of `n` bytes carrying `seq`, with its record header.
    fn frame(seq: u32, n: usize) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&seq.to_le_bytes());
        f.extend_from_slice(&0u32.to_le_bytes());
        f.extend_from_slice(&(n as u32).to_le_bytes());
        f.extend_from_slice(&(n as u32).to_le_bytes());
        let mut body = seq.to_le_bytes().to_vec();
        body.resize(n, 0xab);
        f.extend_from_slice(&body);
        f
    }

    /// The sequence numbers in one ring file; panics when it is not a pcap file of whole frames.
    fn seqs(path: &Path) -> Vec<u32> {
        let mut rd = File::open(path).unwrap();
        let h = read_header(&mut rd).unwrap().expect("a header");
        let mut out = Vec::new();
        while let Some(f) = read_frame(&mut rd, &h).unwrap() {
            out.push(u32::from_le_bytes([f[16], f[17], f[18], f[19]]));
        }
        out
    }

    #[test]
    fn a_restart_never_truncates_a_file_an_earlier_run_wrote() {
        let d = tmp();
        let mut r = Ring::open(&d, "tp0", 4, 10_000, header(), Instant::now()).unwrap();
        for s in 0..30 {
            r.record(&frame(s, 100)).unwrap();
        }
        r.close().unwrap();
        let before: Vec<(u64, Vec<u8>)> = ring_files(&d, "tp0").unwrap().into_iter().map(|(i, p)| (i, fs::read(p).unwrap())).collect();
        // the restart after a power cut
        let r = Ring::open(&d, "tp0", 4, 10_000, header(), Instant::now()).unwrap();
        assert_eq!(r.current(), before.last().unwrap().0 + 1);
        for (i, bytes) in &before {
            assert_eq!(&fs::read(d.join(file_name("tp0", *i))).unwrap(), bytes, "file {i} changed by the restart");
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_ring_keeps_the_declared_number_of_files_the_newest_ones() {
        let d = tmp();
        let mut r = Ring::open(&d, "tp0", 3, 1_000, header(), Instant::now()).unwrap();
        for s in 0..200 {
            r.record(&frame(s, 100)).unwrap();
        }
        let last = r.current();
        r.close().unwrap();
        let have: Vec<u64> = ring_files(&d, "tp0").unwrap().into_iter().map(|(i, _)| i).collect();
        assert_eq!(have, vec![last - 2, last - 1, last]);
        // the newest frames are all there, in order, with no gap
        let mut all = Vec::new();
        for (_, p) in ring_files(&d, "tp0").unwrap() {
            all.extend(seqs(&p));
        }
        assert_eq!(*all.last().unwrap(), 199);
        assert!(all.windows(2).all(|w| w[1] == w[0] + 1));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_restart_keeps_the_newest_files_of_the_earlier_run_within_the_count() {
        let d = tmp();
        let mut r = Ring::open(&d, "tp0", 3, 1_000, header(), Instant::now()).unwrap();
        for s in 0..50 {
            r.record(&frame(s, 100)).unwrap();
        }
        r.close().unwrap();
        let r = Ring::open(&d, "tp0", 3, 1_000, header(), Instant::now()).unwrap();
        let have = ring_files(&d, "tp0").unwrap();
        assert_eq!(have.len(), 3);
        // the two files before the new one hold the end of the earlier run
        let kept: Vec<u32> = have.iter().filter(|(i, _)| *i != r.current()).flat_map(|(_, p)| seqs(p)).collect();
        assert_eq!(*kept.last().unwrap(), 49);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_frame_is_never_split_and_every_file_is_a_pcap_file() {
        let d = tmp();
        let mut r = Ring::open(&d, "tp0", 50, 1_000, header(), Instant::now()).unwrap();
        for s in 0..40 {
            r.record(&frame(s, 300)).unwrap();
        }
        r.close().unwrap();
        let mut n = 0;
        for (_, p) in ring_files(&d, "tp0").unwrap() {
            assert!(fs::metadata(&p).unwrap().len() <= 1_000, "{} over its size", p.display());
            n += seqs(&p).len();
        }
        assert_eq!(n, 40);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn files_tcpdump_named_in_earlier_versions_are_part_of_the_ring() {
        let d = tmp();
        for i in 0..3 {
            fs::write(d.join(format!("tp0.pcap{i}")), header()).unwrap();
        }
        fs::write(d.join("tp1.pcap0"), header()).unwrap();
        fs::write(d.join("tp0.pcap.notes"), b"x").unwrap();
        let r = Ring::open(&d, "tp0", 3, 1_000, header(), Instant::now()).unwrap();
        assert_eq!(r.current(), 3);
        let have: Vec<u64> = ring_files(&d, "tp0").unwrap().into_iter().map(|(i, _)| i).collect();
        assert_eq!(have, vec![1, 2, 3]);
        assert!(d.join("tp1.pcap0").exists(), "another port's file is not this ring's");
        assert!(d.join("tp0.pcap.notes").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn unsynced_frames_are_synced_once_a_second() {
        let d = tmp();
        let t0 = Instant::now();
        let mut r = Ring::open(&d, "tp0", 3, 100_000, header(), t0).unwrap();
        assert!(!r.tick(t0 + Duration::from_secs(5)).unwrap(), "nothing to sync");
        r.record(&frame(1, 60)).unwrap();
        assert!(!r.tick(t0 + Duration::from_millis(900)).unwrap());
        assert!(r.tick(t0 + Duration::from_millis(1000)).unwrap());
        assert!(!r.tick(t0 + Duration::from_millis(1100)).unwrap(), "nothing new since the sync");
        r.record(&frame(2, 60)).unwrap();
        assert!(!r.tick(t0 + Duration::from_millis(1900)).unwrap());
        assert!(r.tick(t0 + Duration::from_millis(2000)).unwrap());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_stream_reader_takes_whole_frames_and_refuses_a_broken_stream() {
        let mut s = header();
        s.extend(frame(7, 64));
        s.extend(frame(8, 64));
        let mut rd = io::Cursor::new(s.clone());
        let h = read_header(&mut rd).unwrap().unwrap();
        assert_eq!(read_frame(&mut rd, &h).unwrap().unwrap(), frame(7, 64));
        assert_eq!(read_frame(&mut rd, &h).unwrap().unwrap(), frame(8, 64));
        assert!(read_frame(&mut rd, &h).unwrap().is_none(), "a clean end between frames");
        // cut inside a frame
        let mut rd = io::Cursor::new(s[..s.len() - 10].to_vec());
        let h = read_header(&mut rd).unwrap().unwrap();
        read_frame(&mut rd, &h).unwrap();
        assert!(read_frame(&mut rd, &h).is_err());
        // not pcap
        assert!(read_header(&mut io::Cursor::new(vec![0u8; 24])).is_err());
        // an empty stream
        assert!(read_header(&mut io::Cursor::new(Vec::new())).unwrap().is_none());
        // a big-endian stream
        let mut be = vec![0xa1, 0xb2, 0xc3, 0xd4];
        be.extend_from_slice(&[0; 20]);
        be.extend_from_slice(&[0; 8]);
        be.extend_from_slice(&4u32.to_be_bytes());
        be.extend_from_slice(&4u32.to_be_bytes());
        be.extend_from_slice(&[1, 2, 3, 4]);
        let mut rd = io::Cursor::new(be);
        let h = read_header(&mut rd).unwrap().unwrap();
        assert_eq!(read_frame(&mut rd, &h).unwrap().unwrap().len(), 20);
    }
}
