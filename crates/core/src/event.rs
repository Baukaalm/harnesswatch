//! The normalized event every adapter produces. It is also the documented JSONL format a harness
//! without an adapter can write itself: one `Event` per line.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A message from the human (or the parent agent, for a subagent).
    Prompt,
    /// Text the agent said.
    Say,
    /// The agent called a tool.
    ToolCall,
    /// A tool returned; `error` is set when it failed.
    ToolResult,
    /// A skill ran, by tool call or by slash command.
    Skill,
    /// The agent started a subagent.
    Subagent,
    /// A hook ran.
    Hook,
    /// The context was compacted.
    Compact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    /// The harness refused the call before it ran: the user, a permission rule or a guard.
    Denied,
    /// A hook blocked or failed.
    Hook,
    /// The user interrupted.
    Interrupt,
    Other,
}

impl ErrorClass {
    /// Sorts a failed result by the harness's own words for a refusal. A tool that fails with
    /// "access denied" or "permission denied" of its own (an MCP server's path check, the OS, ssh)
    /// was allowed to run and failed: that is `Other`, not a refusal.
    pub fn classify(text: &str) -> Self {
        let t = text.trim_start().to_lowercase();
        let t = t
            .strip_prefix("<tool_use_error>")
            .unwrap_or(&t)
            .trim_start();
        let has = |words: &[&str]| words.iter().any(|w| t.contains(w));
        let starts = |words: &[&str]| words.iter().any(|w| t.starts_with(w));
        if has(&[
            "hook error",
            "hook blocked",
            "blocked by hook",
            "hook blocking error",
        ]) {
            ErrorClass::Hook
        } else if has(&["interrupted by user"]) {
            ErrorClass::Interrupt
        } else if starts(&[
            // A permission rule or the permission mode said no.
            "permission to use",
            "permission for this action",
            "claude requested permissions",
            "this command requires approval",
            // The user said no.
            "the user doesn't want to",
            // The harness's own guard on the call.
            "blocked:",
        ]) || has(&[
            "was blocked by a deny rule",
            "was blocked. for security",
            "denied by your permission settings",
            "part requires approval",
            "safety check denied",
        ]) {
            ErrorClass::Denied
        } else {
            ErrorClass::Other
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// Unix time in milliseconds.
    pub ts: i64,
    pub harness: String,
    pub project: String,
    pub session: String,
    pub agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    pub kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// What the event is about: a path, a command, a skill name, a short quote. Redacted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Ties a tool call to its result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorClass>,
    /// Tool call: fingerprint of the full input, equal `sig` means the same call.
    /// Failed tool result: the error signature (message with paths and numbers blanked).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
    /// For an in-place edit: fingerprints of `file + old text` and `file + new text`.
    /// An edit whose old/new equal an earlier edit's new/old undoes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit_old: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit_new: Option<String>,
    /// `file:line` of the raw log record.
    pub raw_ref: String,
}

/// FNV-1a 64, hex. Stable across runs and platforms; not for security.
pub fn fingerprint(parts: &[&str]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            h ^= 0xff;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        for b in p.bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    format!("{h:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_errors_seen_in_real_logs() {
        let cases = [
            (
                "Permission to use Bash with command rm -rf x has been denied.",
                ErrorClass::Denied,
            ),
            (
                "The user doesn't want to proceed with this tool use.",
                ErrorClass::Denied,
            ),
            (
                "grep from '/repo/.env' was blocked by a deny rule.",
                ErrorClass::Denied,
            ),
            (
                "find in '/etc' was blocked. For security, Claude Code may only search files",
                ErrorClass::Denied,
            ),
            (
                "Claude Code's removal safety check denied this command; the user did not reject it.",
                ErrorClass::Denied,
            ),
            (
                "This Bash command contains multiple operations. The following part requires approval: make clean",
                ErrorClass::Denied,
            ),
            (
                "<tool_use_error>Blocked: sleep 30 followed by: cat out.log",
                ErrorClass::Denied,
            ),
            // The tool ran and failed on its own check: not a refusal.
            (
                "Error: Access denied: path \"/private/tmp/x\" is not within any of the configured workspace roots.",
                ErrorClass::Other,
            ),
            (
                "Exit code 126\nbash: ./deploy.sh: Permission denied",
                ErrorClass::Other,
            ),
            (
                "git@github.com: Permission denied (publickey).",
                ErrorClass::Other,
            ),
            (
                "Exit code 1\nmerge was blocked by branch protection",
                ErrorClass::Other,
            ),
            (
                "Exit code 130\nread: interrupted system call",
                ErrorClass::Other,
            ),
            (
                "PreToolUse:Bash hook error: [bin/commit-gate]: no verdict",
                ErrorClass::Hook,
            ),
            (
                "[Request interrupted by user for tool use]",
                ErrorClass::Interrupt,
            ),
            ("Error: No page found", ErrorClass::Other),
        ];
        for (text, want) in cases {
            assert_eq!(ErrorClass::classify(text), want, "{text}");
        }
    }

    #[test]
    fn event_round_trips_as_jsonl() {
        let e = Event {
            ts: 1,
            harness: "claude-code".into(),
            project: "p".into(),
            session: "s".into(),
            agent: "s".into(),
            parent: None,
            kind: Kind::ToolResult,
            tool: None,
            target: None,
            call_id: Some("c".into()),
            error: Some(ErrorClass::Denied),
            sig: None,
            edit_old: None,
            edit_new: None,
            raw_ref: "f:1".into(),
        };
        let line = serde_json::to_string(&e).unwrap();
        assert!(line.contains(r#""kind":"tool_result""#) && line.contains(r#""error":"denied""#));
        assert_eq!(serde_json::from_str::<Event>(&line).unwrap(), e);
    }
}
