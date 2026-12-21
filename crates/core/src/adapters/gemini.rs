//! Gemini CLI sessions: `~/.gemini/tmp/<project>/chats/session-*.jsonl`.
//!
//! The first line is the header (`sessionId`, `projectHash`, `kind`), then one record per line:
//! a message (`id`, `timestamp`, `type`: `user` | `gemini` | `info` | `error`, `content`,
//! `toolCalls` with `id`, `name`, `args`, `status`, `resultDisplay`), or an update (`$patch`,
//! `$set`, `$rewindTo`) that carries no new activity. Older versions wrote one JSON document,
//! `session-*.json`, with the same messages under `messages`.

use crate::adapters::common::{base, clip, text_of, tool_call, tool_result, PROMPT_MAX, QUOTE_MAX};
use crate::adapters::{file_name, first_line, mtime_ms, walk, LineParser, LineStats, Source};
use crate::event::{ErrorClass, Event, Kind};
use crate::time::parse_rfc3339_ms;
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;

pub const HARNESS: &str = "gemini";

pub fn discover(root: &Path, project: Option<&str>, newer_than_ms: Option<i64>) -> Vec<Source> {
    let mut files = Vec::new();
    walk(
        root,
        &|p| {
            let name = file_name(p);
            name.starts_with("session-")
                && (name.ends_with(".jsonl") || name.ends_with(".json"))
                && p.parent().is_some_and(|d| file_name(d) == "chats")
        },
        &mut files,
    );
    let mut out = Vec::new();
    for path in files {
        if newer_than_ms.is_some_and(|cut| mtime_ms(&path).is_some_and(|m| m < cut)) {
            continue;
        }
        // <root>/<project>/chats/session-….jsonl
        let proj = path
            .parent()
            .and_then(Path::parent)
            .map(file_name)
            .unwrap_or_default();
        if project.is_some_and(|p| !proj.contains(p)) {
            continue;
        }
        let head = first_line(&path)
            .and_then(|l| serde_json::from_str::<Value>(&l).ok())
            .unwrap_or(Value::Null);
        let session = head
            .get("sessionId")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| crate::adapters::stem(&path));
        let sub = head.get("kind").and_then(Value::as_str) == Some("subagent");
        out.push(Source {
            harness: HARNESS,
            project: proj,
            agent: session.clone(),
            session,
            parent: None,
            agent_type: sub.then(|| "subagent".into()),
            path,
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Remembers the tool calls already turned into events: a message may be written again.
#[derive(Default)]
pub struct Parser {
    seen: HashSet<String>,
    /// A legacy `.json` session: the whole document, parsed at the end.
    doc: String,
}

impl Parser {
    fn message(&mut self, src: &Source, raw: String, m: &Value, out: &mut Vec<Event>) -> bool {
        let Some(ts) = m
            .get("timestamp")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339_ms)
        else {
            return false;
        };
        let b = |k, ts| base(src, ts, raw.clone(), k);
        let before = out.len();
        let text = text_of(m.get("content").unwrap_or(&Value::Null));
        match m.get("type").and_then(Value::as_str) {
            Some("user") if !text.trim().is_empty() => out.push(Event {
                target: Some(clip(&text, PROMPT_MAX)),
                ..b(Kind::Prompt, ts)
            }),
            Some("gemini") => {
                if !text.trim().is_empty() {
                    out.push(Event {
                        target: Some(clip(&text, QUOTE_MAX)),
                        ..b(Kind::Say, ts)
                    });
                }
                for tc in m
                    .get("toolCalls")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let id = tc.get("id").and_then(Value::as_str).map(str::to_string);
                    if let Some(id) = &id {
                        if !self.seen.insert(id.clone()) {
                            continue;
                        }
                    }
                    let at = tc
                        .get("timestamp")
                        .and_then(Value::as_str)
                        .and_then(parse_rfc3339_ms)
                        .unwrap_or(ts);
                    let name = tc.get("name").and_then(Value::as_str).unwrap_or("?");
                    let args = tc.get("args").unwrap_or(&Value::Null);
                    out.extend(tool_call(b(Kind::ToolCall, at), name, args, id.clone()));
                    let status = tc.get("status").and_then(Value::as_str).unwrap_or("");
                    if matches!(status, "success" | "error" | "cancelled") {
                        let shown = tc
                            .get("resultDisplay")
                            .map(text_of)
                            .filter(|t| !t.is_empty())
                            .unwrap_or_else(|| text_of(tc.get("result").unwrap_or(&Value::Null)));
                        let class = (status == "cancelled").then_some(ErrorClass::Denied);
                        out.push(tool_result(
                            b(Kind::ToolResult, at),
                            id,
                            status != "success",
                            &shown,
                            class,
                        ));
                    }
                }
            }
            _ => {}
        }
        out.len() > before
    }
}

impl LineParser for Parser {
    fn line(
        &mut self,
        src: &Source,
        line_no: usize,
        line: &str,
        out: &mut Vec<Event>,
        stats: &mut LineStats,
    ) {
        stats.lines += 1;
        if src.path.extension().is_some_and(|x| x == "json") {
            self.doc.push_str(line);
            self.doc.push('\n');
            return;
        }
        if line.trim().is_empty() {
            stats.skipped += 1;
            return;
        }
        let Ok(o) = serde_json::from_str::<Value>(line) else {
            stats.bad_json += 1;
            return;
        };
        if ["$patch", "$set", "$rewindTo"]
            .iter()
            .any(|k| o.get(*k).is_some())
            || (o.get("sessionId").is_some() && o.get("type").is_none())
        {
            stats.skipped += 1;
            return;
        }
        if o.get("type").is_none() || o.get("timestamp").is_none() {
            stats.unknown_shape += 1;
            return;
        }
        let raw = format!("{}:{}", src.path.display(), line_no);
        let produced = self.message(src, raw, &o, out);
        stats.record(produced);
    }

    fn end(&mut self, src: &Source, out: &mut Vec<Event>, stats: &mut LineStats) {
        if self.doc.is_empty() {
            return;
        }
        let doc = std::mem::take(&mut self.doc);
        let Ok(v) = serde_json::from_str::<Value>(&doc) else {
            stats.bad_json += 1;
            return;
        };
        for m in v
            .get("messages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let raw = format!("{}:1", src.path.display());
            let produced = self.message(src, raw, m, out);
            stats.record(produced);
        }
    }
}
