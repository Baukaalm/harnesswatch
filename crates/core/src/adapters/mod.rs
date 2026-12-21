//! Adapters turn one harness's session logs into [`Event`]s.
//!
//! | harness | where | format |
//! | --- | --- | --- |
//! | `claude-code` | `~/.claude/projects` | JSONL per session and subagent |
//! | `codex` | `$CODEX_HOME/sessions` (`~/.codex/sessions`) | rollout JSONL |
//! | `gemini` | `~/.gemini/tmp/*/chats` | JSONL records (legacy: one JSON file) |
//! | `kimi` | `$KIMI_SHARE_DIR/sessions` (`~/.kimi/sessions`) | `wire.jsonl` |
//! | `opencode` | `~/.local/share/opencode/opencode.db` | SQLite, read with the `sqlite3` CLI |
//! | `jsonl` | `~/.harnesswatch/events` | harnesswatch's own event format (`docs/events.md`) |
//!
//! Models served through another harness (GLM or Kimi models in Claude Code or OpenCode) need no
//! adapter of their own: their sessions are in that harness's logs.

pub mod claude_code;
pub mod codex;
pub mod common;
pub mod gemini;
pub mod jsonl;
pub mod kimi;
pub mod opencode;

use crate::event::Event;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};

/// One log and who wrote it.
#[derive(Debug, Clone)]
pub struct Source {
    pub path: PathBuf,
    pub harness: &'static str,
    pub project: String,
    pub session: String,
    pub agent: String,
    /// Set for a subagent: the session that started it.
    pub parent: Option<String>,
    pub agent_type: Option<String>,
}

/// How much of a log the adapter understood. `bad_json + unknown_shape` is what `scan` calls
/// "not parsed": a silent format change shows up here first.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LineStats {
    pub lines: u64,
    pub bytes: u64,
    /// Records that carry no agent activity (titles, request blobs, listings).
    pub skipped: u64,
    /// Activity records that produced events.
    pub parsed: u64,
    /// Activity records the adapter read but found nothing in.
    pub no_activity: u64,
    pub bad_json: u64,
    pub unknown_shape: u64,
}

impl LineStats {
    pub fn add(&mut self, o: &LineStats) {
        self.lines += o.lines;
        self.bytes += o.bytes;
        self.skipped += o.skipped;
        self.parsed += o.parsed;
        self.no_activity += o.no_activity;
        self.bad_json += o.bad_json;
        self.unknown_shape += o.unknown_shape;
    }
    pub fn not_parsed(&self) -> u64 {
        self.bad_json + self.unknown_shape
    }
    /// Counts a record by whether it produced events.
    pub fn record(&mut self, produced: bool) {
        if produced {
            self.parsed += 1;
        } else {
            self.no_activity += 1;
        }
    }
}

/// Reads one log line by line. Some formats need memory across lines (a tool call seen twice).
pub trait LineParser {
    fn line(
        &mut self,
        src: &Source,
        line_no: usize,
        line: &str,
        out: &mut Vec<Event>,
        stats: &mut LineStats,
    );
    /// The file ended (formats that are one JSON document parse here).
    fn end(&mut self, _src: &Source, _out: &mut Vec<Event>, _stats: &mut LineStats) {}
}

struct Stateless(fn(&Source, usize, &str, &mut Vec<Event>, &mut LineStats));

impl LineParser for Stateless {
    fn line(&mut self, s: &Source, n: usize, l: &str, o: &mut Vec<Event>, st: &mut LineStats) {
        (self.0)(s, n, l, o, st)
    }
}

/// The line parser for a harness; `None` for one that is not line-based (OpenCode's database).
pub fn parser(harness: &str) -> Option<Box<dyn LineParser + Send>> {
    Some(match harness {
        claude_code::HARNESS => Box::new(Stateless(claude_code::parse_line)),
        codex::HARNESS => Box::new(Stateless(codex::parse_line)),
        kimi::HARNESS => Box::new(Stateless(kimi::parse_line)),
        jsonl::HARNESS => Box::new(Stateless(jsonl::parse_line)),
        gemini::HARNESS => Box::<gemini::Parser>::default(),
        _ => return None,
    })
}

/// Streams a whole log through its adapter, calling `sink` per event.
pub fn read_source(src: &Source, mut sink: impl FnMut(Event)) -> io::Result<LineStats> {
    let mut stats = LineStats::default();
    let Some(mut p) = parser(src.harness) else {
        return match src.harness {
            opencode::HARNESS => opencode::read(src, &mut sink, &mut stats).map(|_| stats),
            other => Err(io::Error::other(format!("no adapter for {other}"))),
        };
    };
    let mut reader = BufReader::with_capacity(1 << 20, File::open(&src.path)?);
    let mut buf = Vec::new();
    let mut events = Vec::new();
    let mut line_no = 0;
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        line_no += 1;
        stats.bytes += n as u64;
        let line = String::from_utf8_lossy(&buf);
        p.line(src, line_no, line.trim_end(), &mut events, &mut stats);
        for e in events.drain(..) {
            sink(e);
        }
    }
    p.end(src, &mut events, &mut stats);
    for e in events.drain(..) {
        sink(e);
    }
    Ok(stats)
}

pub const HARNESSES: [&str; 6] = [
    claude_code::HARNESS,
    codex::HARNESS,
    gemini::HARNESS,
    kimi::HARNESS,
    opencode::HARNESS,
    jsonl::HARNESS,
];

/// Where a harness keeps its logs by default.
pub fn default_root(harness: &str, home: &Path) -> PathBuf {
    let env = |k: &str| std::env::var_os(k).map(PathBuf::from);
    match harness {
        codex::HARNESS => env("CODEX_HOME")
            .unwrap_or_else(|| home.join(".codex"))
            .join("sessions"),
        gemini::HARNESS => home.join(".gemini/tmp"),
        kimi::HARNESS => env("KIMI_SHARE_DIR")
            .unwrap_or_else(|| home.join(".kimi"))
            .join("sessions"),
        opencode::HARNESS => env("OPENCODE_DB").unwrap_or_else(|| {
            env("XDG_DATA_HOME")
                .unwrap_or_else(|| home.join(".local/share"))
                .join("opencode/opencode.db")
        }),
        jsonl::HARNESS => home.join(".harnesswatch/events"),
        _ => home.join(".claude/projects"),
    }
}

/// What discovery found and where it looked.
#[derive(Debug, Default)]
pub struct Found {
    pub sources: Vec<Source>,
    /// `harness: path` for every place looked at.
    pub searched: Vec<String>,
    /// Logs found but not readable as asked (a database without `sqlite3`).
    pub notes: Vec<String>,
}

/// Finds logs. `only` limits it to one harness, `root` replaces that harness's default place
/// (and needs `only`, or means Claude Code); otherwise every harness at its default place.
pub fn discover(
    only: Option<&str>,
    root: Option<&Path>,
    home: &Path,
    project: Option<&str>,
    newer_than_ms: Option<i64>,
) -> Result<Found, String> {
    let harnesses: Vec<&str> = match (only, root) {
        (Some(h), _) => {
            let h = HARNESSES
                .iter()
                .find(|k| **k == h)
                .ok_or(format!("unknown harness {h}: use {}", HARNESSES.join(", ")))?;
            vec![*h]
        }
        (None, Some(_)) => vec![claude_code::HARNESS],
        (None, None) => HARNESSES.to_vec(),
    };
    let mut found = Found::default();
    for h in harnesses {
        let place = root
            .map(Path::to_path_buf)
            .unwrap_or_else(|| default_root(h, home));
        found.searched.push(format!("{h}: {}", place.display()));
        let mut got = match h {
            claude_code::HARNESS => claude_code::discover(&place, project, newer_than_ms),
            codex::HARNESS => codex::discover(&place, project, newer_than_ms),
            gemini::HARNESS => gemini::discover(&place, project, newer_than_ms),
            kimi::HARNESS => kimi::discover(&place, home, project, newer_than_ms),
            jsonl::HARNESS => jsonl::discover(&place, project, newer_than_ms),
            _ => match opencode::discover(&place, project, newer_than_ms) {
                Ok(s) => s,
                Err(note) => {
                    found.notes.push(note);
                    Vec::new()
                }
            },
        };
        found.sources.append(&mut got);
    }
    Ok(found)
}

pub(crate) fn stem(p: &Path) -> String {
    p.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

pub(crate) fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

pub(crate) fn mtime_ms(p: &Path) -> Option<i64> {
    let m = fs::metadata(p).ok()?.modified().ok()?;
    Some(m.duration_since(std::time::UNIX_EPOCH).ok()?.as_millis() as i64)
}

/// Files under `dir`, at any depth, for which `keep` holds.
pub(crate) fn walk(dir: &Path, keep: &dyn Fn(&Path) -> bool, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            walk(&p, keep, out);
        } else if keep(&p) {
            out.push(p);
        }
    }
}

/// The first line of a file, for formats that name the session in a header.
pub(crate) fn first_line(p: &Path) -> Option<String> {
    let mut line = String::new();
    BufReader::new(File::open(p).ok()?)
        .read_line(&mut line)
        .ok()?;
    Some(line)
}
