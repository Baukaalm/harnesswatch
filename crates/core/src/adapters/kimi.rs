//! Kimi CLI (Moonshot) sessions: `$KIMI_SHARE_DIR/sessions/<md5 of work dir>/<session>/wire.jsonl`.
//!
//! The first line is a header (`{"type": "metadata", "protocol_version"}`), then one record per
//! line: `{"timestamp": <unix seconds>, "message": {"type", "payload"}}` with `TurnBegin`
//! (`user_input`), `ToolCall` (`id`, `function.name`, `function.arguments` as a JSON string),
//! `ToolResult` (`tool_call_id`, `return_value.is_error`, `output`, `message`). The work dir is
//! found by hashing the paths `kimi.json` lists.

use crate::adapters::common::{
    base, clip, project_key, text_of, tool_call, tool_result, PROMPT_MAX,
};
use crate::adapters::{file_name, mtime_ms, LineStats, Source};
use crate::event::{ErrorClass, Event, Kind};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub const HARNESS: &str = "kimi";

/// md5 hex digest: Kimi names a work dir's folder by it. Not for security.
pub fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let k: Vec<u32> = (0..64)
        .map(|i| ((i as f64 + 1.0).sin().abs() * 4_294_967_296.0) as u32)
        .collect();
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_le_bytes());
    let (mut a0, mut b0, mut c0, mut d0) = (
        0x6745_2301u32,
        0xefcd_ab89u32,
        0x98ba_dcfeu32,
        0x1032_5476u32,
    );
    for chunk in msg.chunks(64) {
        let m: Vec<u32> = chunk
            .chunks(4)
            .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
            .collect();
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(k[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    [a0, b0, c0, d0]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// md5 of each work dir `kimi.json` lists → the dir.
fn work_dirs(share: &Path) -> HashMap<String, String> {
    let Ok(text) = fs::read_to_string(share.join("kimi.json")) else {
        return HashMap::new();
    };
    let Ok(v) = serde_json::from_str::<Value>(&text) else {
        return HashMap::new();
    };
    v.get("work_dirs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|w| w.get("path").and_then(Value::as_str))
        .map(|p| (md5_hex(p.as_bytes()), p.to_string()))
        .collect()
}

pub fn discover(
    root: &Path,
    _home: &Path,
    project: Option<&str>,
    newer_than_ms: Option<i64>,
) -> Vec<Source> {
    let dirs = root.parent().map(work_dirs).unwrap_or_default();
    let mut out = Vec::new();
    let Ok(hashes) = fs::read_dir(root) else {
        return out;
    };
    for h in hashes.flatten() {
        let hash = file_name(&h.path());
        let proj = dirs
            .get(&hash)
            .map(|d| project_key(d))
            .unwrap_or_else(|| hash.clone());
        if project.is_some_and(|p| !proj.contains(p)) {
            continue;
        }
        let Ok(sessions) = fs::read_dir(h.path()) else {
            continue;
        };
        for s in sessions.flatten() {
            let path = s.path().join("wire.jsonl");
            if !path.is_file()
                || newer_than_ms.is_some_and(|cut| mtime_ms(&path).is_some_and(|m| m < cut))
            {
                continue;
            }
            let session = file_name(&s.path());
            out.push(Source {
                harness: HARNESS,
                project: proj.clone(),
                agent: session.clone(),
                session,
                parent: None,
                agent_type: None,
                path,
            });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

fn message(
    src: &Source,
    ts: i64,
    raw: &str,
    agent: Option<&str>,
    msg: &Value,
    out: &mut Vec<Event>,
) {
    let b = |k| base(src, ts, raw.to_string(), k);
    let ev = |k| {
        let mut e = b(k);
        if let Some(a) = agent {
            e.parent = Some(e.session.clone());
            e.agent = a.to_string();
        }
        e
    };
    let p = msg.get("payload").unwrap_or(&Value::Null);
    let s = |k: &str| p.get(k).and_then(Value::as_str).map(str::to_string);
    match msg.get("type").and_then(Value::as_str).unwrap_or("") {
        "TurnBegin" if agent.is_none() => {
            let text = text_of(p.get("user_input").unwrap_or(&Value::Null));
            if !text.trim().is_empty() {
                out.push(Event {
                    target: Some(clip(&text, PROMPT_MAX)),
                    ..ev(Kind::Prompt)
                });
            }
        }
        "ToolCall" => {
            let name = p
                .pointer("/function/name")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let args = p
                .pointer("/function/arguments")
                .and_then(Value::as_str)
                .and_then(|a| serde_json::from_str(a).ok())
                .unwrap_or(Value::Null);
            out.extend(tool_call(ev(Kind::ToolCall), name, &args, s("id")));
        }
        "ToolResult" => {
            let rv = p.get("return_value").unwrap_or(&Value::Null);
            let failed = rv.get("is_error").and_then(Value::as_bool).unwrap_or(false);
            let text = [rv.get("message"), rv.get("output")]
                .iter()
                .flatten()
                .map(|v| text_of(v))
                .filter(|t| !t.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            let refused = text.to_lowercase().contains("reject");
            out.push(tool_result(
                ev(Kind::ToolResult),
                s("tool_call_id"),
                failed,
                &text,
                refused.then_some(ErrorClass::Denied),
            ));
        }
        "CompactionBegin" => out.push(ev(Kind::Compact)),
        // A subagent's own events, wrapped with the call that started it.
        "SubagentEvent" => {
            let id = s("task_tool_call_id").unwrap_or_else(|| "subagent".into());
            if let Some(inner) = p.get("event") {
                message(src, ts, raw, Some(&id), inner, out);
            }
        }
        _ => {}
    }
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
    if o.get("type").and_then(Value::as_str) == Some("metadata") {
        stats.skipped += 1;
        return;
    }
    let (Some(secs), Some(msg)) = (o.get("timestamp").and_then(Value::as_f64), o.get("message"))
    else {
        stats.unknown_shape += 1;
        return;
    };
    let raw = format!("{}:{}", src.path.display(), line_no);
    let before = out.len();
    message(src, (secs * 1000.0) as i64, &raw, None, msg, out);
    stats.record(out.len() > before);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_matches_known_digests() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        // python3 -c "import hashlib;print(hashlib.md5(b'/Users/me/project').hexdigest())"
        assert_eq!(
            md5_hex(b"/Users/me/project"),
            "1dd42f8736dfb9ce70f83306c7e5d6ef"
        );
    }
}
