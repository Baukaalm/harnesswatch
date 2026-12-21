//! harnesswatch's own event format, for any harness that writes it: `*.jsonl` files under
//! `~/.harnesswatch/events` (or `--from jsonl --root DIR`), one event per line. See `docs/events.md`.
//!
//! Required: `ts` (unix ms or RFC 3339), `kind`. Everything else has a default: `session` from the
//! file name, `project` from its folder, `agent` = `session`, `harness` = `jsonl`. Text is
//! redacted on the way in, like every other adapter.

use crate::adapters::common::{clip, clip_lines, COMMAND_MAX, PROMPT_MAX, QUOTE_MAX, TARGET_MAX};
use crate::adapters::{file_name, mtime_ms, stem, walk, LineStats, Source};
use crate::event::{ErrorClass, Event, Kind};
use crate::redact::redact;
use crate::time::parse_rfc3339_ms;
use serde::Deserialize;
use serde_json::Value;
use std::path::Path;

pub const HARNESS: &str = "jsonl";

pub fn discover(root: &Path, project: Option<&str>, newer_than_ms: Option<i64>) -> Vec<Source> {
    let mut files = Vec::new();
    walk(
        root,
        &|p| p.extension().is_some_and(|x| x == "jsonl"),
        &mut files,
    );
    let mut out = Vec::new();
    for path in files {
        if newer_than_ms.is_some_and(|cut| mtime_ms(&path).is_some_and(|m| m < cut)) {
            continue;
        }
        let proj = path.parent().map(file_name).unwrap_or_default();
        if project.is_some_and(|p| !proj.contains(p)) {
            continue;
        }
        let session = stem(&path);
        out.push(Source {
            harness: HARNESS,
            project: proj,
            agent: session.clone(),
            session,
            parent: None,
            agent_type: None,
            path,
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

#[derive(Deserialize)]
struct Line {
    ts: Value,
    kind: Kind,
    harness: Option<String>,
    project: Option<String>,
    session: Option<String>,
    agent: Option<String>,
    parent: Option<String>,
    tool: Option<String>,
    target: Option<String>,
    call_id: Option<String>,
    error: Option<ErrorClass>,
    sig: Option<String>,
    edit_old: Option<String>,
    edit_new: Option<String>,
}

pub fn parse_line(
    src: &Source,
    line_no: usize,
    line: &str,
    out: &mut Vec<Event>,
    stats: &mut LineStats,
) {
    stats.lines += 1;
    if line.trim().is_empty() {
        stats.skipped += 1;
        return;
    }
    let Ok(v) = serde_json::from_str::<Value>(line) else {
        stats.bad_json += 1;
        return;
    };
    let Ok(l) = serde_json::from_value::<Line>(v) else {
        stats.unknown_shape += 1;
        return;
    };
    let ts = match &l.ts {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => parse_rfc3339_ms(s),
        _ => None,
    };
    let Some(ts) = ts else {
        stats.unknown_shape += 1;
        return;
    };
    let target = l.target.as_deref().map(|t| match l.kind {
        Kind::Prompt => clip(t, PROMPT_MAX),
        Kind::Say => clip(t, QUOTE_MAX),
        Kind::ToolCall if matches!(l.tool.as_deref(), Some("Bash")) => clip_lines(t, COMMAND_MAX),
        _ => clip(t, TARGET_MAX.max(QUOTE_MAX)),
    });
    let session = l.session.unwrap_or_else(|| src.session.clone());
    out.push(Event {
        ts,
        harness: l.harness.unwrap_or_else(|| HARNESS.into()),
        project: l.project.unwrap_or_else(|| src.project.clone()),
        agent: l.agent.unwrap_or_else(|| session.clone()),
        session,
        parent: l.parent,
        kind: l.kind,
        tool: l.tool,
        target,
        call_id: l.call_id,
        error: l.error,
        sig: l.sig.map(|s| redact(&s).into_owned()),
        edit_old: l.edit_old,
        edit_new: l.edit_new,
        raw_ref: format!("{}:{}", src.path.display(), line_no),
    });
    stats.parsed += 1;
}
