//! The speed promise: two weeks of heavy use are read and judged within a minute, which is what
//! the wall does before it shows its first page.
//!
//! Writes a synthetic Claude Code log tree of `HARNESSWATCH_BENCH_MB` megabytes (700 by default), shaped
//! like real logs (most bytes are tool output and records harnesswatch skips), and fails when
//! `harnesswatch scan --debug` (every log read, every rule run) takes longer than `HARNESSWATCH_BENCH_MAX_SECS` (60). Ignored by `cargo test`: run it
//! with `make bench`, which builds the release binary.

use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

fn env_num(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// One session log of about `bytes`: prompts, tool calls with long results, a failure now and
/// then, an edit followed by a verify run, and the snapshot records an adapter passes over.
fn write_session(path: &Path, session: &str, bytes: u64, day: u32) -> u64 {
    let mut w = BufWriter::new(std::fs::File::create(path).unwrap());
    // Tool output: the bulk of a real log. No JSON escapes inside.
    let output =
        "running 42 tests ... ok; src/module_a.rs:118 compared left and right; ".repeat(90);
    let snapshot = "x".repeat(9000);
    let (mut written, mut i) = (0u64, 0u64);
    while written < bytes {
        let ts = |plus: u64| {
            let s = i * 4 + plus;
            format!(
                "2026-12-{day:02}T{:02}:{:02}:{:02}.000Z",
                (s / 3600) % 24,
                (s / 60) % 60,
                s % 60
            )
        };
        let id = format!("{session}-{i}");
        let (tool, input, result, failed) = match i % 10 {
            0 => (
                "Edit",
                format!(
                    r#"{{"file_path":"/repo/src/m{}.rs","old_string":"a{i}","new_string":"b{i}"}}"#,
                    i % 40
                ),
                "ok",
                false,
            ),
            1 => (
                "Bash",
                r#"{"command":"make verify"}"#.to_string(),
                output.as_str(),
                false,
            ),
            2 => (
                "Bash",
                format!(r#"{{"command":"ls /repo/missing-{}"}}"#, i % 7),
                "ls: no such file or directory",
                true,
            ),
            3 | 4 => (
                "Read",
                format!(r#"{{"file_path":"/repo/src/m{}.rs"}}"#, i % 40),
                output.as_str(),
                false,
            ),
            5 => (
                "Grep",
                format!(r#"{{"pattern":"fn handler_{}","path":"/repo"}}"#, i % 90),
                output.as_str(),
                false,
            ),
            _ => (
                "Bash",
                format!(r#"{{"command":"cargo build -p crate{}"}}"#, i % 12),
                output.as_str(),
                false,
            ),
        };
        let mut lines = Vec::with_capacity(4);
        if i % 25 == 0 {
            lines.push(format!(
                r#"{{"type":"user","message":{{"role":"user","content":"next step {i}"}},"timestamp":"{}","sessionId":"{session}"}}"#,
                ts(0)
            ));
        }
        lines.push(format!(
            r#"{{"type":"assistant","message":{{"role":"assistant","content":[{{"type":"tool_use","id":"{id}","name":"{tool}","input":{input}}}],"usage":{{"input_tokens":1200,"output_tokens":80}}}},"timestamp":"{}","sessionId":"{session}"}}"#,
            ts(1)
        ));
        lines.push(format!(
            r#"{{"type":"user","message":{{"role":"user","content":[{{"type":"tool_result","tool_use_id":"{id}","content":"{result}"{}}}]}},"timestamp":"{}","sessionId":"{session}"}}"#,
            if failed { r#","is_error":true"# } else { "" },
            ts(2)
        ));
        if i % 3 == 0 {
            lines.push(format!(
                r#"{{"type":"file-history-snapshot","messageId":"{id}","snapshot":{{"blob":"{snapshot}"}}}}"#
            ));
        }
        for l in lines {
            w.write_all(l.as_bytes()).unwrap();
            w.write_all(b"\n").unwrap();
            written += l.len() as u64 + 1;
        }
        i += 1;
    }
    w.flush().unwrap();
    written
}

fn write_logs(root: &Path, total: u64) -> (u64, usize) {
    // Real use: a couple of hundred files, a long tail of short subagent logs.
    const SESSION: u64 = 12_000_000;
    const SUBAGENT: u64 = 1_500_000;
    let (mut written, mut files, mut n) = (0u64, 0usize, 0u32);
    while written < total {
        let project = root.join(format!("-bench-project-{}", n % 6));
        let session = format!("s{n}");
        std::fs::create_dir_all(project.join(&session).join("subagents")).unwrap();
        let day = 1 + n % 28;
        written += write_session(
            &project.join(format!("{session}.jsonl")),
            &session,
            SESSION.min(total - written),
            day,
        );
        files += 1;
        for a in 0..3 {
            if written >= total {
                break;
            }
            let sub = project.join(&session).join("subagents");
            written += write_session(
                &sub.join(format!("agent-a{n}x{a}.jsonl")),
                &session,
                SUBAGENT.min(total - written),
                day,
            );
            std::fs::write(
                sub.join(format!("agent-a{n}x{a}.meta.json")),
                r#"{"agentType":"general-purpose"}"#,
            )
            .unwrap();
            files += 1;
        }
        n += 1;
    }
    (written, files)
}

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
#[ignore = "writes hundreds of megabytes; run with `make bench`"]
fn two_weeks_of_logs_are_read_and_judged_within_a_minute() {
    let mb = env_num("HARNESSWATCH_BENCH_MB", 700);
    let max_secs = env_num("HARNESSWATCH_BENCH_MAX_SECS", 60);
    let dir = std::env::temp_dir().join(format!("harnesswatch-bench-{}", std::process::id()));
    let _cleanup = Cleanup(dir.clone());
    let root = dir.join("logs");
    let (bytes, files) = write_logs(&root, mb * 1_000_000);
    let harness = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../core/tests/fixtures/harness");

    let started = Instant::now();
    let out = Command::new(env!("CARGO_BIN_EXE_harnesswatch"))
        .env("HOME", harness.join("home"))
        .current_dir(harness.join("project"))
        .args(["scan", "--root", root.to_str().unwrap()])
        .args(["--since", "100000d", "--debug"])
        .output()
        .unwrap();
    let secs = started.elapsed().as_secs_f64();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    println!(
        "bench: {:.0} MB in {files} files, read and judged in {secs:.1} s ({:.0} MB/s), limit {max_secs} s",
        bytes as f64 / 1e6,
        bytes as f64 / 1e6 / secs
    );

    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stderr.contains("debug errors.recurring"),
        "the seeded failures are findings: {stderr}"
    );
    assert!(
        stdout.contains(&format!("logs       {files} files")),
        "every file was read: {stdout}"
    );
    assert!(
        stdout.contains(" 0 not parsed"),
        "the synthetic logs are well-formed: {stdout}"
    );
    assert!(
        secs <= max_secs as f64,
        "the scan took {secs:.1} s over {:.0} MB; the promise is {max_secs} s",
        bytes as f64 / 1e6
    );
}
