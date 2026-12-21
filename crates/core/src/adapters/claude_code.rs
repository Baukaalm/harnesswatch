//! Claude Code session logs: `<root>/<project>/<session>.jsonl`, subagents in
//! `<root>/<project>/<session>/subagents/[workflows/wf_*/]agent-<id>.jsonl` with a sibling `.meta.json`.
//! The format is undocumented: unknown records are counted, never fatal.

use crate::adapters::common::{
    clip, edit_fingerprints, str_field, target_of, PROMPT_MAX, QUOTE_MAX,
};
use crate::adapters::{file_name, mtime_ms, stem, LineStats, Source};
use crate::detect::error_signature;
use crate::event::{fingerprint, ErrorClass, Event, Kind};
use crate::redact::redact;
use crate::time::parse_rfc3339_ms;
use serde_json::Value;
use std::fs;
use std::path::Path;

pub const HARNESS: &str = "claude-code";

/// Finds every main and subagent log under `root`. `project` keeps only project dirs whose name
/// contains it; `newer_than_ms` drops files not modified since then.
pub fn discover(root: &Path, project: Option<&str>, newer_than_ms: Option<i64>) -> Vec<Source> {
    let mut out = Vec::new();
    let Ok(dirs) = fs::read_dir(root) else {
        return out;
    };
    for dir in dirs.flatten() {
        let name = dir.file_name().to_string_lossy().into_owned();
        if !dir.path().is_dir() || project.is_some_and(|p| !name.contains(p)) {
            continue;
        }
        let Ok(entries) = fs::read_dir(dir.path()) else {
            continue;
        };
        for e in entries.flatten() {
            let path = e.path();
            if path.extension().is_some_and(|x| x == "jsonl") {
                let session = stem(&path);
                out.push(Source {
                    path,
                    harness: HARNESS,
                    project: name.clone(),
                    agent: session.clone(),
                    session,
                    parent: None,
                    agent_type: None,
                });
            } else if path.is_dir() {
                let session = file_name(&path);
                let mut logs = Vec::new();
                agent_logs(&path.join("subagents"), &mut logs);
                for sp in logs {
                    let id = stem(&sp).trim_start_matches("agent-").to_string();
                    let agent_type = fs::read_to_string(sp.with_extension("meta.json"))
                        .ok()
                        .and_then(|m| serde_json::from_str::<Value>(&m).ok())
                        .and_then(|m| m.get("agentType")?.as_str().map(str::to_string));
                    out.push(Source {
                        path: sp,
                        harness: HARNESS,
                        project: name.clone(),
                        session: session.clone(),
                        agent: id,
                        parent: Some(session.clone()),
                        agent_type,
                    });
                }
            }
        }
    }
    if let Some(cut) = newer_than_ms {
        out.retain(|s| mtime_ms(&s.path).is_none_or(|m| m >= cut));
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// `agent-*.jsonl` under a session's `subagents/`, including workflow runs in
/// `subagents/workflows/wf_*/`. Workflow journals are not agent logs.
fn agent_logs(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            agent_logs(&p, out);
        } else if p.extension().is_some_and(|x| x == "jsonl") && file_name(&p).starts_with("agent-")
        {
            out.push(p);
        }
    }
}

/// Records worth parsing. Everything else (api-request blobs, titles, tool listings) is skipped
/// by substring before JSON parsing: they are most of the bytes and carry no activity.
fn interesting(line: &str) -> bool {
    const MARKS: [&str; 6] = [
        r#""type":"assistant""#,
        r#""type":"user""#,
        r#""type":"system""#,
        r#""hook_additional_context""#,
        r#""hook_non_blocking_error""#,
        r#""type": "#, // pretty-printed logs: decide after parsing
    ];
    MARKS.iter().any(|m| line.contains(m))
}

/// Parses one log line into zero or more events.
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
    if !interesting(line) {
        stats.skipped += 1;
        return;
    }
    let Ok(o) = serde_json::from_str::<Value>(line) else {
        stats.bad_json += 1;
        return;
    };
    let ty = o.get("type").and_then(Value::as_str).unwrap_or("");
    if !matches!(ty, "assistant" | "user" | "system" | "attachment") {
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
    let before = out.len();
    // Text the harness puts in the human's place (a skill's body after a slash command, the
    // summary after a compaction) is neither a prompt nor a command.
    let typed = !["isMeta", "isCompactSummary"]
        .iter()
        .any(|k| o.get(*k).and_then(Value::as_bool).unwrap_or(false));
    let base = |kind: Kind| Event {
        ts,
        harness: HARNESS.into(),
        project: src.project.clone(),
        session: src.session.clone(),
        agent: src.agent.clone(),
        parent: src.parent.clone(),
        kind,
        tool: None,
        target: None,
        call_id: None,
        error: None,
        sig: None,
        edit_old: None,
        edit_new: None,
        raw_ref: format!("{}:{}", src.path.display(), line_no),
    };
    let content = o.pointer("/message/content");
    match ty {
        "assistant" => {
            for b in content.and_then(Value::as_array).into_iter().flatten() {
                match b.get("type").and_then(Value::as_str) {
                    Some("tool_use") => {
                        let name = b.get("name").and_then(Value::as_str).unwrap_or("?");
                        let input = b.get("input").unwrap_or(&Value::Null);
                        let id = b.get("id").and_then(Value::as_str).map(str::to_string);
                        let (edit_old, edit_new) = edit_fingerprints(name, input);
                        out.push(Event {
                            tool: Some(name.into()),
                            target: target_of(name, input),
                            call_id: id.clone(),
                            sig: Some(fingerprint(&[name, &input.to_string()])),
                            edit_old,
                            edit_new,
                            ..base(Kind::ToolCall)
                        });
                        match name {
                            "Skill" => out.push(Event {
                                tool: Some(name.into()),
                                target: str_field(input, "skill"),
                                call_id: id,
                                ..base(Kind::Skill)
                            }),
                            "Agent" | "Task" => out.push(Event {
                                tool: Some(name.into()),
                                target: Some(
                                    str_field(input, "subagent_type")
                                        .unwrap_or_else(|| "general-purpose".into()),
                                ),
                                call_id: id,
                                ..base(Kind::Subagent)
                            }),
                            _ => {}
                        }
                    }
                    Some("text") => {
                        if let Some(t) = b
                            .get("text")
                            .and_then(Value::as_str)
                            .filter(|t| !t.trim().is_empty())
                        {
                            out.push(Event {
                                target: Some(clip(t, QUOTE_MAX)),
                                ..base(Kind::Say)
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
        "user" => match content {
            Some(Value::String(s)) if typed => user_text(s, &base, out),
            Some(Value::Array(blocks)) => {
                for b in blocks {
                    match b.get("type").and_then(Value::as_str) {
                        Some("tool_result") => {
                            let failed =
                                b.get("is_error").and_then(Value::as_bool).unwrap_or(false);
                            let text = failed.then(|| result_text(b.get("content")));
                            let call_id = b
                                .get("tool_use_id")
                                .and_then(Value::as_str)
                                .map(str::to_string);
                            out.push(Event {
                                call_id,
                                error: text.as_deref().map(ErrorClass::classify),
                                target: text.as_deref().map(|t| clip(t, QUOTE_MAX)),
                                // Signature of the whole message, before clipping, so one
                                // failure with paths of any length groups together.
                                sig: text.as_deref().map(|t| error_signature(&redact(t))),
                                ..base(Kind::ToolResult)
                            });
                        }
                        Some("text") if typed => {
                            if let Some(t) = b.get("text").and_then(Value::as_str) {
                                user_text(t, &base, out);
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        },
        "system" => match o.get("subtype").and_then(Value::as_str) {
            Some("stop_hook_summary") => {
                let errors = o
                    .get("hookErrors")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                let prevented = o
                    .get("preventedContinuation")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                out.push(Event {
                    tool: Some("Stop".into()),
                    target: Some(format!(
                        "{} hooks",
                        o.get("hookCount").and_then(Value::as_u64).unwrap_or(0)
                    )),
                    error: (errors || prevented).then_some(ErrorClass::Hook),
                    ..base(Kind::Hook)
                });
            }
            Some("compact_boundary") => out.push(base(Kind::Compact)),
            _ => {}
        },
        "attachment" => {
            let a = o.get("attachment").unwrap_or(&Value::Null);
            let ty = a.get("type").and_then(Value::as_str);
            if matches!(
                ty,
                Some("hook_additional_context" | "hook_non_blocking_error")
            ) {
                out.push(Event {
                    tool: str_field(a, "hookEvent"),
                    target: str_field(a, "hookName"),
                    call_id: str_field(a, "toolUseID"),
                    error: (ty == Some("hook_non_blocking_error")).then_some(ErrorClass::Hook),
                    ..base(Kind::Hook)
                });
            }
        }
        _ => {}
    }
    if out.len() > before {
        stats.parsed += 1;
    } else {
        stats.no_activity += 1;
    }
}

/// Slash commands built into the Claude Code CLI: they run no skill of the harness.
const BUILTIN_COMMANDS: [&str; 26] = [
    "add-dir",
    "agents",
    "clear",
    "compact",
    "config",
    "context",
    "cost",
    "doctor",
    "effort",
    "exit",
    "export",
    "fast",
    "help",
    "hooks",
    "init",
    "login",
    "logout",
    "mcp",
    "memory",
    "model",
    "permissions",
    "plugin",
    "rename",
    "resume",
    "status",
    "usage",
];

/// A human prompt, or a slash command (`<command-name>/x</command-name>`), which is a skill run.
fn user_text(s: &str, base: &dyn Fn(Kind) -> Event, out: &mut Vec<Event>) {
    if let Some(cmd) = between(s, "<command-name>", "</command-name>") {
        let cmd = cmd.trim().trim_start_matches('/');
        if BUILTIN_COMMANDS.contains(&cmd) {
            return;
        }
        out.push(Event {
            tool: Some("slash".into()),
            target: Some(cmd.to_string()),
            ..base(Kind::Skill)
        });
    } else if !s.trim_start().starts_with(['<', '[']) && !s.trim().is_empty() {
        out.push(Event {
            target: Some(clip(s, PROMPT_MAX)),
            ..base(Kind::Prompt)
        });
    }
}

fn between<'a>(s: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = s.find(open)? + open.len();
    let end = s[start..].find(close)? + start;
    Some(&s[start..end])
}

fn result_text(c: Option<&Value>) -> String {
    match c {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|b| b.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join(" "),
        Some(v) => v.to_string(),
        None => String::new(),
    }
}
