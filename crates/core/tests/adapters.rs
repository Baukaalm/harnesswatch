//! Codex, Gemini, Kimi, OpenCode and the harnesswatch JSONL format, on synthetic logs written from each
//! harness's documented format. Every adapter must land on the same vocabulary: `Bash` for a shell
//! command, `Edit` for a change, refusals as `Denied`, secrets masked.

use harnesswatch_core::adapters::{discover, read_source, LineStats};
use harnesswatch_core::{ErrorClass, Event, Kind};
use std::path::{Path, PathBuf};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn read(harness: &str, root: &Path) -> (Vec<Event>, LineStats, usize) {
    let found = discover(Some(harness), Some(root), &fixtures(), None, None).unwrap();
    let mut events = Vec::new();
    let mut stats = LineStats::default();
    for s in &found.sources {
        stats.add(&read_source(s, |e| events.push(e)).unwrap());
    }
    events.sort_by_key(|e| e.ts);
    (events, stats, found.sources.len())
}

fn calls(events: &[Event]) -> Vec<(String, String)> {
    events
        .iter()
        .filter(|e| e.kind == Kind::ToolCall)
        .map(|e| {
            (
                e.tool.clone().unwrap(),
                e.target.clone().unwrap_or_default(),
            )
        })
        .collect()
}

fn errors(events: &[Event]) -> Vec<ErrorClass> {
    events.iter().filter_map(|e| e.error).collect()
}

#[test]
fn codex_rollout() {
    let (ev, stats, files) = read("codex", &fixtures().join("codex/sessions"));
    assert_eq!(files, 1);
    assert_eq!(ev[0].project, "-w-cproj");
    assert_eq!(ev[0].session, "c1");
    let prompts: Vec<_> = ev.iter().filter(|e| e.kind == Kind::Prompt).collect();
    assert_eq!(prompts.len(), 1, "injected context is not a prompt");
    assert_eq!(prompts[0].target.as_deref(), Some("fix the parser"));
    let c = calls(&ev);
    assert_eq!(c[0].0, "Bash");
    assert!(c[0].1.contains("cat .env"));
    assert!(
        !c[0].1.contains("sk-ant-api03"),
        "secret masked: {}",
        c[0].1
    );
    assert_eq!(c[1], ("Edit".into(), "src/parse.rs".into()));
    assert_eq!(c[2], ("Bash".into(), "make verify".into()));
    assert_eq!(errors(&ev), [ErrorClass::Denied, ErrorClass::Other]);
    assert!(ev.iter().any(|e| e.kind == Kind::Compact));
    assert!(ev.iter().any(|e| e.kind == Kind::Say));
    assert_eq!(stats.not_parsed(), 0, "{stats:?}");
}

#[test]
fn gemini_session() {
    let (ev, stats, files) = read("gemini", &fixtures().join("gemini/tmp"));
    assert_eq!(files, 1);
    assert_eq!(
        (ev[0].project.as_str(), ev[0].session.as_str()),
        ("gproj", "g1")
    );
    assert_eq!(ev[0].kind, Kind::Prompt);
    let c = calls(&ev);
    assert_eq!(
        c,
        [
            ("Read".into(), "/w/gproj/src/a.ts".into()),
            ("Bash".into(), "git push --no-verify".into()),
            ("Edit".into(), "/w/gproj/src/a.ts".into()),
        ],
        "a message written twice counts once"
    );
    assert_eq!(errors(&ev), [ErrorClass::Denied, ErrorClass::Other]);
    assert!(ev
        .iter()
        .any(|e| e.kind == Kind::ToolCall && e.edit_old.is_some()));
    assert_eq!(stats.not_parsed(), 0, "{stats:?}");
}

#[test]
fn kimi_wire_log() {
    let (ev, stats, files) = read("kimi", &fixtures().join("kimi/sessions"));
    assert_eq!(files, 1);
    assert_eq!(
        ev[0].project, "-w-kproj",
        "work dir found from kimi.json by md5"
    );
    assert_eq!(ev[0].target.as_deref(), Some("run the checks"));
    assert_eq!(ev[0].ts, 1_797_757_200_000);
    let c = calls(&ev);
    assert_eq!(c[0], ("Bash".into(), "make check".into()));
    assert_eq!(c[1].0, "Task");
    let sub = ev
        .iter()
        .find(|e| e.kind == Kind::Subagent)
        .expect("Task starts a subagent");
    assert_eq!(sub.target.as_deref(), Some("coder"));
    let read = ev
        .iter()
        .find(|e| e.tool.as_deref() == Some("Read"))
        .unwrap();
    assert_eq!(read.agent, "tc_2", "subagent events carry their own agent");
    assert_eq!(read.parent.as_deref(), Some("k1"));
    assert_eq!(errors(&ev), [ErrorClass::Other]);
    assert_eq!(stats.not_parsed(), 0, "{stats:?}");
}

#[test]
fn harnesswatch_jsonl_format() {
    let (ev, stats, _) = read("jsonl", &fixtures().join("jsonl/events"));
    assert_eq!(ev.len(), 3);
    assert_eq!(
        (ev[0].project.as_str(), ev[0].session.as_str()),
        ("jproj", "j1")
    );
    assert_eq!(ev[0].ts, 1_797_757_200_000, "RFC 3339 or unix ms");
    assert_eq!(ev[1].harness, "jsonl");
    assert_eq!(errors(&ev), [ErrorClass::Hook]);
    assert!(!ev[2].target.as_deref().unwrap().contains("supersecret"));
    assert_eq!((stats.unknown_shape, stats.bad_json), (1, 1));
}

#[test]
fn opencode_database() {
    if std::process::Command::new("sqlite3")
        .arg("-version")
        .output()
        .is_err()
    {
        eprintln!("sqlite3 not installed: skipped");
        return;
    }
    let dir = std::env::temp_dir().join(format!("harnesswatch-oc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("opencode.db");
    let tool = |id: &str, name: &str, input: &str, state: &str| {
        format!(
            r#"{{"type":"tool","id":"{id}","name":"{name}","state":{{"status":"{state}","input":{input},"error":"permission denied by user"}},"time":{{"created":1797757202000}}}}"#
        )
    };
    let assistant = format!(
        r#"{{"type":"assistant","content":[{{"type":"text","text":"On it."}},{},{}]}}"#,
        tool("t1", "bash", r#"{"command":"pnpm verify"}"#, "completed"),
        tool(
            "t2",
            "edit",
            r#"{"filePath":"/w/oproj/a.ts","oldString":"a","newString":"b"}"#,
            "error"
        ),
    );
    let sql = format!(
        "create table session_v2 (id text, parent_id text, directory text, agent text, time_updated integer);
         create table session_message (id text, session_id text, type text, seq integer, time_created integer, data text);
         create table session_part (message_id text, session_id text, ordinal integer, type text, data text);
         insert into session_v2 values ('s1', null, '/w/oproj', 'build', 1797757300000), ('s2', 's1', '/w/oproj', 'explore', 1797757300000);
         insert into session_message values ('m1', 's1', 'user', 1, 1797757200000, '{{\"type\":\"user\",\"text\":\"refactor a.ts\"}}'),
           ('m2', 's1', 'assistant', 2, 1797757201000, '{}'),
           ('m3', 's2', 'assistant', 1, 1797757203000, '{{\"type\":\"assistant\"}}');
         insert into session_part values ('m3', 's2', 0, 'tool', '{}');",
        assistant.replace('\'', "''"),
        tool("t3", "read", r#"{"filePath":"/w/oproj/b.ts"}"#, "completed").replace('\'', "''"),
    );
    let ok = std::process::Command::new("sqlite3")
        .arg(&db)
        .arg(&sql)
        .status()
        .unwrap()
        .success();
    assert!(ok);
    let (ev, stats, files) = read("opencode", &db);
    assert_eq!(files, 2);
    assert_eq!(ev[0].kind, Kind::Prompt);
    assert_eq!(ev[0].project, "-w-oproj");
    let c = calls(&ev);
    assert_eq!(c[0], ("Bash".into(), "pnpm verify".into()));
    assert_eq!(c[1], ("Edit".into(), "/w/oproj/a.ts".into()));
    assert_eq!(
        c[2],
        ("Read".into(), "/w/oproj/b.ts".into()),
        "content from session_part"
    );
    let sub = ev
        .iter()
        .find(|e| e.tool.as_deref() == Some("Read"))
        .unwrap();
    assert_eq!((sub.session.as_str(), sub.agent.as_str()), ("s1", "s2"));
    assert_eq!(sub.parent.as_deref(), Some("s1"));
    assert_eq!(errors(&ev), [ErrorClass::Denied]);
    assert_eq!(stats.not_parsed(), 0, "{stats:?}");
    let _ = std::fs::remove_dir_all(&dir);
}
