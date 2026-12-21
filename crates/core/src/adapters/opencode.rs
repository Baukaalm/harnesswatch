//! OpenCode sessions: the SQLite database `~/.local/share/opencode/opencode.db` (`OPENCODE_DB`
//! overrides it), read through the `sqlite3` CLI in read-only mode so harnesswatch needs no database
//! library.
//!
//! - `session_v2`: `id`, `parent_id` (a subagent session), `directory`, `agent`, `time_updated`;
//! - `session_message`: `session_id`, `type` (`user`, `assistant`, `skill`, `compaction`, …),
//!   `seq`, `time_created`, `data` (JSON: `text` for a user message, `content` for an assistant);
//! - `session_part`: an assistant message's content when `data.content` is absent; a `tool` part
//!   has `id`, `name`, `state` (`status`: `completed` | `error`, `input`, `error`), `time.created`.

use crate::adapters::common::{
    base, clip, project_key, text_of, tool_call, tool_result, PROMPT_MAX, QUOTE_MAX,
};
use crate::adapters::{LineStats, Source};
use crate::event::{ErrorClass, Event, Kind};
use serde_json::Value;
use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::process::Command;

pub const HARNESS: &str = "opencode";

fn query(db: &Path, sql: &str) -> io::Result<Vec<Value>> {
    let out = Command::new("sqlite3")
        .arg("-readonly")
        .arg("-json")
        .arg(db)
        .arg(sql)
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_str::<Vec<Value>>(&text).map_err(io::Error::other)
}

/// Ids go into SQL text: only the characters OpenCode ids use.
fn safe_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub fn discover(
    db: &Path,
    project: Option<&str>,
    newer_than_ms: Option<i64>,
) -> Result<Vec<Source>, String> {
    if !db.is_file() {
        return Ok(Vec::new());
    }
    let since = newer_than_ms.unwrap_or(0);
    let rows = query(
        db,
        &format!(
            "select id, parent_id, directory, agent from session_v2 where time_updated >= {since}"
        ),
    )
    .map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            format!(
                "opencode: {} found, but reading it needs the sqlite3 CLI",
                db.display()
            )
        } else {
            format!("opencode: cannot read {}: {e}", db.display())
        }
    })?;
    let s = |r: &Value, k: &str| r.get(k).and_then(Value::as_str).map(str::to_string);
    let parents: HashMap<String, Option<String>> = rows
        .iter()
        .filter_map(|r| Some((s(r, "id")?, s(r, "parent_id"))))
        .collect();
    // A subagent's session groups under the root session that started the chain.
    let root = |mut id: String| {
        for _ in 0..16 {
            match parents.get(&id).cloned().flatten() {
                Some(p) => id = p,
                None => break,
            }
        }
        id
    };
    let mut out = Vec::new();
    for r in &rows {
        let Some(id) = s(r, "id").filter(|i| safe_id(i)) else {
            continue;
        };
        let dir = s(r, "directory").unwrap_or_default();
        if project.is_some_and(|p| !dir.contains(p) && !project_key(&dir).contains(p)) {
            continue;
        }
        let parent = s(r, "parent_id");
        let session = root(id.clone());
        out.push(Source {
            path: db.to_path_buf(),
            harness: HARNESS,
            project: project_key(&dir),
            agent: id,
            parent: parent.map(|_| session.clone()),
            session,
            agent_type: s(r, "agent"),
        });
    }
    out.sort_by(|a, b| a.agent.cmp(&b.agent));
    Ok(out)
}

fn assistant(src: &Source, ts: i64, raw: &str, content: &[Value], out: &mut Vec<Event>) {
    for c in content {
        match c.get("type").and_then(Value::as_str) {
            Some("text") => {
                let t = text_of(c);
                if !t.trim().is_empty() {
                    out.push(Event {
                        target: Some(clip(&t, QUOTE_MAX)),
                        ..base(src, ts, raw.to_string(), Kind::Say)
                    });
                }
            }
            Some("tool") => {
                let at = c
                    .pointer("/time/created")
                    .and_then(Value::as_i64)
                    .unwrap_or(ts);
                let b = |k| base(src, at, raw.to_string(), k);
                let name = c.get("name").and_then(Value::as_str).unwrap_or("?");
                let id = c.get("id").and_then(Value::as_str).map(str::to_string);
                let state = c.get("state").unwrap_or(&Value::Null);
                let input = state.get("input").unwrap_or(&Value::Null);
                out.extend(tool_call(b(Kind::ToolCall), name, input, id.clone()));
                match state.get("status").and_then(Value::as_str) {
                    Some("completed") => {
                        out.push(tool_result(b(Kind::ToolResult), id, false, "", None))
                    }
                    Some("error") => {
                        let err = state.get("error").map(text_of).unwrap_or_default();
                        let err = if err.is_empty() {
                            state
                                .pointer("/error/message")
                                .and_then(Value::as_str)
                                .unwrap_or("error")
                                .to_string()
                        } else {
                            err
                        };
                        // OpenCode words a refusal as the user rejecting or denying the call.
                        let lower = err.to_lowercase();
                        let refused = ["rejected permission", "rejected by user", "denied by user"]
                            .iter()
                            .any(|w| lower.contains(w));
                        let class = refused.then_some(ErrorClass::Denied);
                        out.push(tool_result(b(Kind::ToolResult), id, true, &err, class));
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

/// Every event of one session (`src.agent`), in order.
pub fn read(src: &Source, sink: &mut dyn FnMut(Event), stats: &mut LineStats) -> io::Result<()> {
    let id = &src.agent;
    if !safe_id(id) {
        return Ok(());
    }
    let messages = query(
        &src.path,
        &format!(
            "select id, type, seq, time_created, data from session_message \
             where session_id = '{id}' order by seq"
        ),
    )?;
    let parts = query(
        &src.path,
        &format!(
            "select message_id, data from session_part where session_id = '{id}' \
             order by message_id, ordinal"
        ),
    )
    .unwrap_or_default();
    let mut by_message: HashMap<String, Vec<Value>> = HashMap::new();
    for p in parts {
        let (Some(m), Some(d)) = (
            p.get("message_id").and_then(Value::as_str),
            p.get("data")
                .and_then(Value::as_str)
                .and_then(|d| serde_json::from_str::<Value>(d).ok()),
        ) else {
            continue;
        };
        by_message.entry(m.to_string()).or_default().push(d);
    }
    let mut out = Vec::new();
    for m in messages {
        stats.lines += 1;
        let data = m
            .get("data")
            .and_then(Value::as_str)
            .and_then(|d| serde_json::from_str::<Value>(d).ok());
        let (Some(data), Some(ts)) = (data, m.get("time_created").and_then(Value::as_i64)) else {
            stats.unknown_shape += 1;
            continue;
        };
        let raw = format!(
            "{}:session/{id}/{}",
            src.path.display(),
            m.get("seq").and_then(Value::as_i64).unwrap_or(0)
        );
        let b = |k| base(src, ts, raw.clone(), k);
        let before = out.len();
        match m.get("type").and_then(Value::as_str).unwrap_or("") {
            "user" if src.parent.is_none() => {
                let t = data.get("text").and_then(Value::as_str).unwrap_or("");
                if !t.trim().is_empty() {
                    out.push(Event {
                        target: Some(clip(t, PROMPT_MAX)),
                        ..b(Kind::Prompt)
                    });
                }
            }
            "skill" => out.push(Event {
                tool: Some("Skill".into()),
                target: data.get("name").and_then(Value::as_str).map(str::to_string),
                ..b(Kind::Skill)
            }),
            "compaction" if data.get("status").and_then(Value::as_str) == Some("completed") => {
                out.push(b(Kind::Compact))
            }
            "assistant" => {
                let own = data.get("content").and_then(Value::as_array).cloned();
                let mid = m.get("id").and_then(Value::as_str).unwrap_or("");
                let content = own
                    .or_else(|| by_message.get(mid).cloned())
                    .unwrap_or_default();
                assistant(src, ts, &raw, &content, &mut out);
            }
            _ => {}
        }
        stats.record(out.len() > before);
    }
    for e in out {
        sink(e);
    }
    Ok(())
}
