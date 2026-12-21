//! What every adapter shares: clipping and redaction of text, the target of a tool call, and one
//! vocabulary of tool names, so the detectors' rules (`Bash` runs `git commit`, `Edit` changes
//! code, `Task` starts a subagent) hold for every harness.

use crate::detect::error_signature;
use crate::event::{fingerprint, ErrorClass, Event, Kind};
use crate::redact::redact;
use serde_json::Value;

pub const TARGET_MAX: usize = 140;
pub const QUOTE_MAX: usize = 160;
/// Prompts keep more text: rules look for a request anywhere in them.
pub const PROMPT_MAX: usize = 2000;
pub const COMMAND_MAX: usize = 4000;

fn home_to_tilde(mut t: String) -> String {
    if let Some(home) = crate::home_dir()
        .map(|h| h.display().to_string())
        .filter(|h| h.len() > 1)
    {
        t = t.replace(&home, "~");
    }
    t
}

fn cut(t: String, max: usize) -> String {
    match t.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &t[..i]),
        None => t,
    }
}

/// Redacts, collapses whitespace, shortens home to `~`, cuts to `max` chars.
pub fn clip(s: &str, max: usize) -> String {
    let red = redact(s);
    cut(
        home_to_tilde(red.split_whitespace().collect::<Vec<_>>().join(" ")),
        max,
    )
}

/// Like `clip`, but keeps line breaks: commands need them to tell a heredoc body from the command.
pub fn clip_lines(s: &str, max: usize) -> String {
    cut(home_to_tilde(redact(s).trim().to_string()), max)
}

pub fn str_field(v: &Value, k: &str) -> Option<String> {
    v.get(k)
        .and_then(Value::as_str)
        .map(|s| clip(s, TARGET_MAX))
}

/// Text of a message body in any of the shapes harnesses use: a string, `{text}`, or a list of
/// parts.
pub fn text_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a
            .iter()
            .map(text_of)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" "),
        Value::Object(o) => o
            .get("text")
            .or_else(|| o.get("content"))
            .or_else(|| o.get("output"))
            .map(text_of)
            .unwrap_or_default(),
        _ => String::new(),
    }
}

/// One name per kind of tool, whatever the harness calls it. Unknown names pass through.
pub fn canonical(tool: &str) -> &str {
    match tool {
        "shell" | "shell_command" | "exec_command" | "local_shell" | "local_shell_call"
        | "run_shell_command" | "bash" | "Shell" => "Bash",
        "read_file" | "ReadFile" | "ReadMediaFile" | "read" | "read_many_files" | "view_image"
        | "view" => "Read",
        "write_file" | "WriteFile" | "write" | "create_file" => "Write",
        "replace" | "edit" | "apply_patch" | "patch" | "edit_file" | "str_replace"
        | "StrReplaceFile" => "Edit",
        "multiedit" | "multi_edit" => "MultiEdit",
        "glob" | "find_files" => "Glob",
        "grep" | "search_file_content" | "grep_search" | "rg" | "codebase_search" => "Grep",
        "list_directory" | "list" | "ls" => "LS",
        "web_fetch" | "FetchURL" | "webfetch" | "fetch" => "WebFetch",
        "google_web_search" | "web_search" | "websearch" | "web_search_call" | "SearchWeb" => {
            "WebSearch"
        }
        "task" | "spawn_agent" | "delegate" => "Task",
        "skill" | "activate_skill" => "Skill",
        "todowrite" | "todo_write" | "update_plan" | "write_todos" | "SetTodoList" => "TodoWrite",
        other => other,
    }
}

/// A shell command given as a string or as argv (`["bash", "-lc", "make verify"]`).
fn command_of(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Array(a) => {
            let parts: Vec<&str> = a.iter().filter_map(Value::as_str).collect();
            match parts.as_slice() {
                [_, flag, script, ..] if matches!(*flag, "-lc" | "-c" | "/C" | "-Command") => {
                    Some(script.to_string())
                }
                _ if !parts.is_empty() => Some(parts.join(" ")),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Paths a patch touches (`*** Update File: x`, the format of `apply_patch`).
fn patch_paths(patch: &str) -> Option<String> {
    let paths: Vec<&str> = patch
        .lines()
        .filter_map(|l| {
            ["*** Update File: ", "*** Add File: ", "*** Delete File: "]
                .iter()
                .find_map(|p| l.strip_prefix(p))
        })
        .map(str::trim)
        .collect();
    (!paths.is_empty()).then(|| paths.join(" "))
}

/// The one field that says what a tool call is about. Commands keep their full length: rules
/// look for `make verify` or `git commit` anywhere in a long chain.
pub fn target_of(tool: &str, input: &Value) -> Option<String> {
    for k in ["command", "cmd"] {
        if let Some(c) = input.get(k).and_then(command_of) {
            return Some(clip_lines(&c, COMMAND_MAX));
        }
    }
    if tool == "Edit" {
        let patch = input
            .as_str()
            .or_else(|| input.get("input").and_then(Value::as_str))
            .or_else(|| input.get("patchText").and_then(Value::as_str))
            .or_else(|| input.get("patch").and_then(Value::as_str));
        if let Some(p) = patch.and_then(patch_paths) {
            return Some(clip(&p, TARGET_MAX));
        }
    }
    const KEYS: [&str; 15] = [
        "file_path",
        "filePath",
        "absolute_path",
        "path",
        "dir_path",
        "pattern",
        "url",
        "query",
        "skill",
        "subagent_type",
        "agent",
        "name",
        "description",
        "prompt",
        "paths",
    ];
    KEYS.iter().find_map(|k| str_field(input, k))
}

/// Fingerprints of what an in-place edit removes and adds, for `loops.revert`.
pub fn edit_fingerprints(tool: &str, input: &Value) -> (Option<String>, Option<String>) {
    if tool != "Edit" {
        return (None, None);
    }
    let field = |ks: &[&str]| {
        ks.iter()
            .find_map(|k| input.get(*k).and_then(Value::as_str))
    };
    match (
        field(&["file_path", "filePath", "path", "absolute_path"]),
        field(&["old_string", "oldString"]),
        field(&["new_string", "newString"]),
    ) {
        (Some(f), Some(old), Some(new)) => {
            (Some(fingerprint(&[f, old])), Some(fingerprint(&[f, new])))
        }
        _ => (None, None),
    }
}

/// A tool call as events: the call itself, plus a `Skill` or `Subagent` event for those tools.
pub fn tool_call(
    base: Event,
    raw_name: &str,
    input: &Value,
    call_id: Option<String>,
) -> Vec<Event> {
    let name = canonical(raw_name).to_string();
    let (edit_old, edit_new) = edit_fingerprints(&name, input);
    let mut out = vec![Event {
        tool: Some(name.clone()),
        target: target_of(&name, input),
        call_id: call_id.clone(),
        sig: Some(fingerprint(&[&name, &input.to_string()])),
        edit_old,
        edit_new,
        ..base.clone()
    }];
    match name.as_str() {
        "Skill" => out.push(Event {
            tool: Some(name),
            target: str_field(input, "skill").or_else(|| str_field(input, "name")),
            call_id,
            ..base.clone_as(Kind::Skill)
        }),
        "Task" | "Agent" => out.push(Event {
            tool: Some(name),
            target: Some(
                ["subagent_type", "subagent_name", "agent", "name"]
                    .iter()
                    .find_map(|k| str_field(input, k))
                    .unwrap_or_else(|| "general-purpose".into()),
            ),
            call_id,
            ..base.clone_as(Kind::Subagent)
        }),
        _ => {}
    }
    out
}

/// The result of a call: `text` is read only when it failed. `class` overrides the guess from
/// the text (a call the user cancelled is a refusal even with no message).
pub fn tool_result(
    base: Event,
    call_id: Option<String>,
    failed: bool,
    text: &str,
    class: Option<ErrorClass>,
) -> Event {
    Event {
        call_id,
        error: failed.then(|| class.unwrap_or_else(|| ErrorClass::classify(text))),
        target: failed.then(|| clip(text, QUOTE_MAX)),
        sig: failed.then(|| error_signature(&redact(text))),
        ..base.clone_as(Kind::ToolResult)
    }
}

impl Event {
    /// A blank event of `kind` with this one's who, when and where.
    pub fn clone_as(&self, kind: Kind) -> Event {
        Event {
            ts: self.ts,
            harness: self.harness.clone(),
            project: self.project.clone(),
            session: self.session.clone(),
            agent: self.agent.clone(),
            parent: self.parent.clone(),
            kind,
            tool: None,
            target: None,
            call_id: None,
            error: None,
            sig: None,
            edit_old: None,
            edit_new: None,
            raw_ref: self.raw_ref.clone(),
        }
    }
}

/// A blank event for `src`, at `ts`, from record `raw_ref`.
pub fn base(src: &crate::adapters::Source, ts: i64, raw_ref: String, kind: Kind) -> Event {
    Event {
        ts,
        harness: src.harness.into(),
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
        raw_ref,
    }
}

/// A project dir as Claude Code names it (`/a/b.c` → `-a-b-c`), so every harness labels the same
/// directory the same way.
pub fn project_key(dir: &str) -> String {
    dir.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn names_and_targets_agree_across_harnesses() {
        assert_eq!(canonical("run_shell_command"), "Bash");
        assert_eq!(canonical("exec_command"), "Bash");
        assert_eq!(canonical("apply_patch"), "Edit");
        assert_eq!(canonical("mcp__x__y"), "mcp__x__y");
        let argv = json!({"command": ["bash", "-lc", "make verify"]});
        assert_eq!(target_of("Bash", &argv).as_deref(), Some("make verify"));
        let patch = json!({"input": "*** Begin Patch\n*** Update File: src/a.rs\n@@\n-x\n+y\n*** End Patch"});
        assert_eq!(target_of("Edit", &patch).as_deref(), Some("src/a.rs"));
        let oc = json!({"filePath": "/r/a.ts", "oldString": "a", "newString": "b"});
        assert_eq!(target_of("Edit", &oc).as_deref(), Some("/r/a.ts"));
        assert!(edit_fingerprints("Edit", &oc).0.is_some());
        assert_eq!(text_of(&json!([{"text": "a"}, {"text": "b"}])), "a b");
    }
}
