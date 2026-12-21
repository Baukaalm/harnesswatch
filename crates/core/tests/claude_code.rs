use harnesswatch_core::adapters::claude_code::discover;
use harnesswatch_core::{read_source, ErrorClass, Event, Kind, LineStats};
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/claude-code")
}

fn read_all(project: Option<&str>) -> (Vec<Event>, LineStats) {
    let mut events = Vec::new();
    let mut stats = LineStats::default();
    for src in discover(&root(), project, None) {
        stats.add(&read_source(&src, |e| events.push(e)).unwrap());
    }
    (events, stats)
}

#[test]
fn discovers_main_sessions_and_subagents() {
    let all = discover(&root(), None, None);
    assert_eq!(all.len(), 13, "workflow agent found, journal skipped");
    let demo = discover(&root(), Some("demo"), None);
    assert_eq!(demo.len(), 3);
    let sub = demo.iter().find(|s| s.agent == "a1").unwrap();
    assert_eq!((sub.agent.as_str(), sub.session.as_str()), ("a1", "s1"));
    assert_eq!(sub.agent_type.as_deref(), Some("verifier"));
}

#[test]
fn turns_a_session_into_events() {
    let (events, stats) = read_all(Some("demo"));
    let main: Vec<_> = events.iter().filter(|e| e.parent.is_none()).collect();
    let kinds: Vec<Kind> = main.iter().map(|e| e.kind).collect();
    use Kind::*;
    assert_eq!(
        kinds,
        [
            Prompt, Say, ToolCall, ToolResult, ToolCall, Skill, ToolResult, Skill, ToolCall,
            Subagent, Hook, Compact, Hook, ToolResult
        ]
    );
    let errors: Vec<_> = main.iter().filter_map(|e| e.error).collect();
    assert_eq!(
        errors,
        [ErrorClass::Denied, ErrorClass::Hook, ErrorClass::Interrupt]
    );

    let skills: Vec<_> = main
        .iter()
        .filter(|e| e.kind == Skill)
        .map(|e| e.target.as_deref().unwrap())
        .collect();
    assert_eq!(skills, ["code-review", "build-slice"]);
    let spawned = main.iter().find(|e| e.kind == Subagent).unwrap();
    assert_eq!(spawned.target.as_deref(), Some("verifier"));

    let sub: Vec<_> = events
        .iter()
        .filter(|e| e.parent.as_deref() == Some("s1"))
        .collect();
    assert_eq!(sub.len(), 4);
    assert_eq!(sub.iter().filter(|e| e.agent == "a1").count(), 3);
    assert_eq!(sub.iter().filter(|e| e.agent == "w1").count(), 1);

    assert_eq!(stats.bad_json, 1, "broken line counted");
    assert_eq!(stats.unknown_shape, 1, "record without timestamp counted");
    assert_eq!(stats.skipped, 2, "title and request blob skipped");
    assert_eq!(stats.parsed, 11 + 3 + 1);
    assert_eq!(stats.lines, 15 + 3 + 1);
}

#[test]
fn every_event_points_back_to_its_log_line() {
    let (events, _) = read_all(Some("demo"));
    let first = events.iter().find(|e| e.parent.is_none()).unwrap();
    assert!(first.raw_ref.ends_with("s1.jsonl:2"), "{}", first.raw_ref);
}

#[test]
fn secrets_never_leave_the_adapter() {
    let (events, _) = read_all(None);
    let out = serde_json::to_string(&events).unwrap();
    assert!(!out.contains("abcdefghijklmnop123"));
    assert!(out.contains("[redacted]"));
}

#[test]
fn builtin_slash_commands_are_not_skills() {
    let (events, _) = read_all(Some("other"));
    assert_eq!(
        events.len(),
        1,
        "only the prompt; /compact is a CLI builtin, a skill's body and a compaction summary \
         are the harness's text, not the human's"
    );
    assert_eq!(events[0].kind, Kind::Prompt);
}
