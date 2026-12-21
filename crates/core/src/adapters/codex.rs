//! Codex CLI rollouts: `$CODEX_HOME/sessions/YYYY/MM/DD/rollout-<time>-<id>.jsonl`, one JSON
//! record per line: `{"timestamp", "type", "payload"}`.
//!
//! - `session_meta` (first line): `id`, `cwd`, and for a subagent `parent_thread_id`/`agent_role`;
//! - `event_msg` `user_message` / `agent_message`: what the human typed and the agent said (the
//!   `response_item` messages also hold injected context, so prompts come from here);
//! - `response_item` `function_call` / `custom_tool_call` / `local_shell_call` and their
//!   `*_output`: tool calls and results;
//! - `compacted`: the context was compacted.

use crate::adapters::common::{
    base, clip, project_key, text_of, tool_call, tool_result, PROMPT_MAX, QUOTE_MAX,
};
use crate::adapters::{first_line, mtime_ms, walk, LineStats, Source};
use crate::event::{ErrorClass, Event, Kind};
use crate::time::parse_rfc3339_ms;
use regex::Regex;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::OnceLock;

pub const HARNESS: &str = "codex";

pub fn discover(root: &Path, project: Option<&str>, newer_than_ms: Option<i64>) -> Vec<Source> {
    let mut files = Vec::new();
    walk(
        root,
        &|p| {
            p.extension().is_some_and(|x| x == "jsonl")
                && p.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("rollout-"))
        },
        &mut files,
    );
    let mut out = Vec::new();
    for path in files {
        if newer_than_ms.is_some_and(|cut| mtime_ms(&path).is_some_and(|m| m < cut)) {
            continue;
        }
        let meta = first_line(&path)
            .and_then(|l| serde_json::from_str::<Value>(&l).ok())
            .filter(|v| v.get("type").and_then(Value::as_str) == Some("session_meta"))
            .and_then(|v| v.get("payload").cloned())
            .unwrap_or(Value::Null);
        let s = |k: &str| meta.get(k).and_then(Value::as_str).map(str::to_string);
        let cwd = s("cwd").unwrap_or_default();
        if project.is_some_and(|p| !cwd.contains(p) && !project_key(&cwd).contains(p)) {
            continue;
        }
        let id = s("id").unwrap_or_else(|| crate::adapters::stem(&path));
        let parent = s("parent_thread_id");
        // `session_id` is the root thread: a subagent's rollout groups under its parent's session.
        let session = s("session_id")
            .or_else(|| parent.clone())
            .unwrap_or_else(|| id.clone());
        out.push(Source {
            harness: HARNESS,
            project: project_key(&cwd),
            agent: id,
            parent: parent.map(|_| session.clone()),
            session,
            agent_type: s("agent_role").or_else(|| s("agent_nickname")),
            path,
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

fn exit_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^\s*(?:exit code|process exited with code)\s*:?\s*(-?\d+)").expect("valid")
    })
}

/// A tool output and whether it failed: `success: false`, a non-zero exit code, or a refusal.
fn output(v: &Value) -> (String, bool, Option<ErrorClass>) {
    let mut failed = v.get("success").and_then(Value::as_bool) == Some(false);
    let mut text = match v {
        Value::String(s) => s.clone(),
        other => text_of(other),
    };
    // Shell outputs are often JSON in a string: {"output": "...", "metadata": {"exit_code": 1}}.
    if let Ok(inner) = serde_json::from_str::<Value>(&text) {
        if let Some(code) = inner.pointer("/metadata/exit_code").and_then(Value::as_i64) {
            failed |= code != 0;
        }
        if let Some(o) = inner.get("output").and_then(Value::as_str) {
            text = o.to_string();
        }
    }
    if let Some(c) = exit_re().captures(&text) {
        failed |= c[1] != *"0";
    }
    let lower = text.to_lowercase();
    let refused = lower.contains("rejected by user")
        || lower.contains("user rejected")
        || lower.contains("declined by user");
    (
        text,
        failed || refused,
        refused.then_some(ErrorClass::Denied),
    )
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
    let Ok(o) = serde_json::from_str::<Value>(line) else {
        stats.bad_json += 1;
        return;
    };
    let ty = o.get("type").and_then(Value::as_str).unwrap_or("");
    if matches!(ty, "session_meta" | "turn_context") {
        stats.skipped += 1;
        return;
    }
    let Some(ts) = o
        .get("timestamp")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_ms)
    else {
        stats.unknown_shape += 1;
        return;
    };
    let raw = format!("{}:{}", src.path.display(), line_no);
    let b = |k| base(src, ts, raw.clone(), k);
    let p = o.get("payload").unwrap_or(&Value::Null);
    let pty = p.get("type").and_then(Value::as_str).unwrap_or("");
    let s = |k: &str| p.get(k).and_then(Value::as_str).map(str::to_string);
    let before = out.len();
    match (ty, pty) {
        ("event_msg", "user_message") => {
            if let Some(m) = s("message").filter(|m| !m.trim().is_empty() && !m.starts_with('<')) {
                out.push(Event {
                    target: Some(clip(&m, PROMPT_MAX)),
                    ..b(Kind::Prompt)
                });
            }
        }
        ("event_msg", "agent_message") => {
            if let Some(m) = s("message").filter(|m| !m.trim().is_empty()) {
                out.push(Event {
                    target: Some(clip(&m, QUOTE_MAX)),
                    ..b(Kind::Say)
                });
            }
        }
        ("event_msg", "context_compacted") | ("compacted", _) => out.push(b(Kind::Compact)),
        ("response_item", "function_call") => {
            let args = s("arguments")
                .and_then(|a| serde_json::from_str(&a).ok())
                .unwrap_or(Value::Null);
            let name = s("name").unwrap_or_else(|| "?".into());
            out.extend(tool_call(b(Kind::ToolCall), &name, &args, s("call_id")));
        }
        ("response_item", "custom_tool_call") => {
            let name = s("name").unwrap_or_else(|| "?".into());
            let input = json!({ "input": s("input").unwrap_or_default() });
            out.extend(tool_call(b(Kind::ToolCall), &name, &input, s("call_id")));
        }
        ("response_item", "local_shell_call") => {
            let cmd = p.pointer("/action/command").cloned().unwrap_or(Value::Null);
            let id = s("call_id").or_else(|| s("id"));
            out.extend(tool_call(
                b(Kind::ToolCall),
                "local_shell",
                &json!({ "command": cmd }),
                id,
            ));
        }
        ("response_item", "web_search_call") => {
            let q = p.pointer("/action/query").cloned().unwrap_or(Value::Null);
            out.extend(tool_call(
                b(Kind::ToolCall),
                "web_search",
                &json!({ "query": q }),
                None,
            ));
        }
        ("response_item", "function_call_output" | "custom_tool_call_output") => {
            let (text, failed, class) = output(p.get("output").unwrap_or(&Value::Null));
            out.push(tool_result(
                b(Kind::ToolResult),
                s("call_id"),
                failed,
                &text,
                class,
            ));
        }
        ("response_item", _) | ("event_msg", _) => {}
        _ => {
            stats.unknown_shape += 1;
            return;
        }
    }
    stats.record(out.len() > before);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_and_refusals_are_failures() {
        assert!(!output(&json!("{\"output\":\"ok\",\"metadata\":{\"exit_code\":0}}")).1);
        assert!(
            output(&json!(
                "{\"output\":\"boom\",\"metadata\":{\"exit_code\":2}}"
            ))
            .1
        );
        assert!(
            output(&json!(
                "Exit code: 1\nWall time: 0.2 seconds\nOutput:\nfail"
            ))
            .1
        );
        assert!(!output(&json!("Exit code: 0\nOutput:\nfine")).1);
        assert!(output(&json!({"content": "x", "success": false})).1);
        let (_, failed, class) = output(&json!("exec command rejected by user"));
        assert!(failed);
        assert_eq!(class, Some(ErrorClass::Denied));
    }
}
