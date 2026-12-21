use std::path::PathBuf;
use std::process::Command;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../core/tests/fixtures/claude-code")
}

fn harness() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../core/tests/fixtures/harness")
}

/// Like `run`, with `input` on stdin.
fn run_stdin(args: &[&str], input: &str) -> (i32, String, String) {
    use std::io::Write;
    use std::process::Stdio;
    let h = harness();
    let mut child = Command::new(env!("CARGO_BIN_EXE_harnesswatch"))
        .env("HOME", h.join("home"))
        .current_dir(h.join("project"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into(),
        String::from_utf8_lossy(&o.stderr).into(),
    )
}

/// Hermetic: HOME and the harness dir point at fixtures, never at the developer's own config.
fn run(args: &[&str]) -> (i32, String, String) {
    let h = harness();
    let o = Command::new(env!("CARGO_BIN_EXE_harnesswatch"))
        .env("HOME", h.join("home"))
        .env_remove("XDG_CACHE_HOME")
        .current_dir(h.join("project"))
        .args(args)
        .output()
        .unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into(),
        String::from_utf8_lossy(&o.stderr).into(),
    )
}

#[test]
fn scan_prints_the_baseline() {
    let root = fixtures();
    let (code, out, err) = run(&[
        "scan",
        "--root",
        root.to_str().unwrap(),
        "--project",
        "demo",
        // The fixtures carry fixed dates: the default window would leave them behind in two weeks.
        "--since",
        "100000d",
    ]);
    assert_eq!(code, 0, "{err}");
    for want in [
        "logs       3 files (2 subagent)",
        "sessions   1",
        "tool calls 5",
        "errors     2 (40.0% of calls): denied 1, hook 0, interrupt 1, other 0",
        "skills     build-slice 1, code-review 1",
        "subagents  verifier 1",
        "hooks      2 runs, 1 failed or blocked",
        "2 not parsed (1 bad JSON, 1 unknown shape)",
    ] {
        assert!(out.contains(want), "missing {want:?} in\n{out}");
    }
}

#[test]
fn events_are_jsonl_and_redacted() {
    let root = fixtures();
    let (code, out, _) = run(&["events", "--root", root.to_str().unwrap()]);
    assert_eq!(code, 0);
    let lines: Vec<serde_json::Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    // demo 17 + other 1 + workflow 1 + clean 8 + loop 6 + denied 4 + commit 3 + dead 5×3
    assert_eq!(lines.len(), 55);
    assert!(!out.contains("abcdefghijklmnop123"));
}

#[test]
fn no_logs_is_exit_2_and_says_where_it_looked() {
    let empty = scratch().join("harnesswatch-empty-test");
    std::fs::create_dir_all(&empty).unwrap();
    let (code, _, err) = run(&["scan", "--root", empty.to_str().unwrap()]);
    assert_eq!(code, 2);
    assert!(err.contains("harnesswatch-empty-test"), "{err}");
}

#[test]
fn bad_usage_is_exit_64() {
    assert_eq!(run(&["frobnicate"]).0, 64);
    assert_eq!(run(&["scan", "--since", "soon"]).0, 64);
}

/// `scan --debug` over one fixture project: (exit code, stdout, stderr with the findings).
fn scan(project: &str) -> (i32, String, String) {
    let root = fixtures();
    run(&[
        "scan",
        "--root",
        root.to_str().unwrap(),
        "--project",
        project,
        "--since",
        "100000d",
        "--debug",
    ])
}

/// The rules of the findings `--debug` lists.
fn rules_in(stderr: &str) -> Vec<String> {
    stderr
        .lines()
        .filter(|l| !l.starts_with("debug  "))
        .filter_map(|l| l.strip_prefix("debug "))
        .map(|l| l.split_whitespace().next().unwrap().to_string())
        .collect()
}

#[test]
fn a_clean_session_has_no_findings() {
    let (code, out, err) = scan("clean");
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("sessions   1"), "{out}");
    assert!(out.contains("findings   none"), "{out}");
    assert!(rules_in(&err).is_empty(), "{err}");
}

#[test]
fn scan_lists_the_findings_without_any_flag() {
    let root = fixtures();
    let (code, out, err) = run(&[
        "scan",
        "--root",
        root.to_str().unwrap(),
        "--project",
        "denied",
        "--since",
        "100000d",
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("findings   1: 1 need a look, 0 for your information"),
        "{out}"
    );
    assert!(out.contains("  ! errors.denied"), "{out}");
    assert!(
        !err.contains("debug "),
        "the log lines wait for --debug: {err}"
    );
}

#[test]
fn a_since_that_is_no_duration_is_refused() {
    // A unit in another alphabet, a number too big for the clock, no number, none at all.
    for since in ["14д", "99999999999999999d", "d", "0d", ""] {
        let (code, _, err) = run(&["scan", "--since", since]);
        assert_eq!(code, 64, "--since {since:?}: {err}");
    }
}

#[test]
fn each_seeded_deviation_is_found_and_nothing_else() {
    for (project, want) in [("loop", "loops.repeat"), ("denied", "errors.denied")] {
        let (code, out, err) = scan(project);
        assert_eq!(code, 0, "{out}");
        assert_eq!(rules_in(&err), [want], "{project}:\n{err}");
    }
}

#[test]
fn debug_names_the_log_line_behind_every_hit() {
    let root = fixtures();
    let args = |debug: bool| {
        let mut a = vec![
            "scan",
            "--root",
            root.to_str().unwrap(),
            "--project",
            "loop",
            "--since",
            "100000d",
        ];
        if debug {
            a.push("--debug");
        }
        run(&a)
    };
    let (code, plain, quiet) = args(false);
    let (code_debug, stdout, err) = args(true);
    assert_eq!((code, code_debug), (0, 0));
    assert!(quiet.is_empty(), "{quiet}");
    let steady = |s: &str| -> Vec<String> {
        s.lines()
            .filter(|l| !l.starts_with("logs "))
            .map(String::from)
            .collect()
    };
    assert_eq!(
        steady(&plain),
        steady(&stdout),
        "stdout is the same summary; the `logs` line carries the run time"
    );
    let lines: Vec<&str> = err.lines().collect();
    assert!(
        lines[0].starts_with("debug loops.repeat "),
        "the finding, by rule: {err}"
    );
    assert!(lines[1].starts_with("debug   why: "), "{err}");
    let hits: Vec<&&str> = lines.iter().filter(|l| l.contains("l1.jsonl:")).collect();
    assert!(!hits.is_empty(), "no hit points at its log line: {err}");
    for h in hits {
        let at = h
            .split_whitespace()
            .find(|w| w.contains("l1.jsonl:"))
            .unwrap();
        let (file, line_no) = at.rsplit_once(':').unwrap();
        assert!(std::path::Path::new(file).is_file(), "{file}");
        let n: usize = line_no.parse().unwrap();
        let text = std::fs::read_to_string(file).unwrap();
        assert!(n >= 1 && n <= text.lines().count(), "line {n} of {file}");
    }
    let (code, _, err) = run(&["events", "--debug"]);
    assert_eq!(code, 64, "--debug belongs to scan: {err}");
}

#[test]
fn what_scan_prints_is_redacted() {
    let (_, out, err) = scan("demo");
    assert!(err.contains("debug "), "there are findings to print: {err}");
    assert!(!out.contains("abcdefghijklmnop123") && !err.contains("abcdefghijklmnop123"));
}

#[test]
fn dead_harness_parts_are_listed_with_where_they_are_defined() {
    let (code, out, err) = scan("dead");
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("harness    3 skills, 1 commands, 1 subagents, 3 hooks, 3 MCP servers"),
        "{out}"
    );
    assert!(
        out.contains("rules      built-in only · commit check off"),
        "{out}"
    );
    assert!(out.contains("hint       run `harnesswatch init`"), "{out}");
    let dead: Vec<&str> = err.lines().filter(|l| l.contains("dead.")).collect();
    for want in [
        "Unused skill renamed-skill",
        "Unused user-level skill user-skill",
        "Unused command deploy",
        "Unused subagent verifier",
        "Unused MCP server docs",
        "Unused PostToolUse hook on “Edit|Write”: bin/fmt",
    ] {
        assert!(
            dead.iter().any(|l| l.contains(want)),
            "missing {want:?} in\n{err}"
        );
    }
    assert!(
        !dead.iter().any(|l| l.contains("build-slice")),
        "build-slice ran as a slash command"
    );
    assert!(
        !dead.iter().any(|l| l.contains("commit-gate")),
        "the Bash hook matched calls"
    );
    assert!(err.contains("not used in 5 sessions"), "{err}");

    // The path is printed as the system writes it: with `\` on Windows.
    assert!(
        err.replace('\\', "/")
            .contains(".claude/skills/other-dir/SKILL.md"),
        "{err}"
    );
}

#[test]
fn project_rules_file_is_read_and_a_broken_one_is_refused() {
    let dir = scratch().join("harnesswatch-rules-test");
    std::fs::create_dir_all(&dir).unwrap();
    let root = fixtures();
    let args = |d: &std::path::Path| {
        vec![
            "scan".to_string(),
            "--root".into(),
            root.display().to_string(),
            "--project".into(),
            "loop".into(),
            "--since".into(),
            "100000d".into(),
            "--harness".into(),
            d.display().to_string(),
            "--debug".into(),
        ]
    };
    std::fs::write(
        dir.join("harnesswatch.toml"),
        "[[rule]]\nid = 'no-missing'\ntool = 'Read'\nmatch = 'missing'\nmessage = 'Do not read missing files'\n",
    )
    .unwrap();
    let a = args(&dir);
    let (code, out, err) = run(&a.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(code, 0);
    assert!(err.contains("debug rules.no-missing"), "{err}");
    assert!(out.contains("harnesswatch.toml"), "{out}");

    std::fs::write(
        dir.join("harnesswatch.toml"),
        "[[rule]]\nid = 'x'\nmatch = '('\nmessage = 'm'\n",
    )
    .unwrap();
    let (code, _, err) = run(&a.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(code, 64);
    assert!(err.contains("bad regex"), "{err}");
}

/// One folder a test run for everything the tests write. A run has no hook to delete its own
/// folder at the end, so each run removes the folders of the runs that ended over an hour ago.
fn scratch() -> PathBuf {
    static ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let tmp = std::env::temp_dir();
        for old in std::fs::read_dir(&tmp).into_iter().flatten().flatten() {
            let stale = old
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|at| at.elapsed().ok())
                .is_some_and(|age| age.as_secs() > 3600);
            if stale
                && old
                    .file_name()
                    .to_string_lossy()
                    .starts_with("harnesswatch-test-")
            {
                let _ = std::fs::remove_dir_all(old.path());
            }
        }
        let root = tmp.join(format!("harnesswatch-test-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        root
    })
    .clone()
}

fn temp_harness(tag: &str) -> PathBuf {
    let d = scratch().join(format!("harnesswatch-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("web/node_modules/dep")).unwrap();
    std::fs::write(
        d.join("Makefile"),
        ".PHONY: verify\nverify:\n\tcargo test\ntest: verify\n",
    )
    .unwrap();
    std::fs::write(
        d.join("web/package.json"),
        r#"{"scripts":{"verify":"vitest run","dev":"vite"}}"#,
    )
    .unwrap();
    std::fs::write(d.join("web/pnpm-lock.yaml"), "").unwrap();
    std::fs::write(
        d.join("web/node_modules/dep/package.json"),
        r#"{"scripts":{"test":"x"}}"#,
    )
    .unwrap();
    std::fs::write(
        d.join("AGENTS.md"),
        "Run `make check` before done. Use `pnpm dev` to start.\n",
    )
    .unwrap();
    d
}

#[test]
fn init_finds_verify_commands_and_asks_the_policy() {
    let d = temp_harness("init");
    let dir = d.to_str().unwrap();
    // count found: yes (empty line), agent may commit: no, verify: yes, bypass: default
    let (code, out, err) = run_stdin(&["init", "--harness", dir], "\nn\ny\n");
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("found: make check, make verify, pnpm verify"),
        "{err}"
    );
    assert!(err.contains("wrote ") && out.is_empty(), "{out}{err}");
    let toml = std::fs::read_to_string(d.join("harnesswatch.toml")).unwrap();
    assert!(toml.contains("commit_unasked = true"), "{toml}");
    assert!(toml.contains("unverified_turn = true") && toml.contains("gate_bypass = true"));
    assert!(
        toml.contains(r#"verify_commands = ["make check", "make verify", "pnpm verify"]"#),
        "{toml}"
    );

    let (code, _, err) = run_stdin(&["init", "--harness", dir], "");
    assert_eq!(code, 1, "existing file is kept");
    assert!(err.contains("--force"), "{err}");

    let (code, _, _) = run(&["init", "--harness", dir, "--yes", "--force"]);
    assert_eq!(code, 0);
    let toml = std::fs::read_to_string(d.join("harnesswatch.toml")).unwrap();
    assert!(
        toml.contains("commit_unasked = false"),
        "--yes: the agent may commit"
    );
}

#[test]
fn scan_uses_what_init_wrote() {
    let d = temp_harness("init-scan");
    let dir = d.to_str().unwrap();
    // agent may not commit
    assert_eq!(run_stdin(&["init", "--harness", dir], "y\nn\n\n\n").0, 0);
    let root = fixtures();
    let (code, out, err) = run(&[
        "scan",
        "--root",
        root.to_str().unwrap(),
        "--project",
        "commit",
        "--since",
        "100000d",
        "--harness",
        dir,
        "--debug",
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("commit check on"), "{out}");
    assert!(
        out.contains("verify = make verify, pnpm verify + built-in list")
            || out.contains("verify = make check, make verify, pnpm verify + built-in list"),
        "{out}"
    );
    assert!(!out.contains("harnesswatch init"), "no init hint: {out}");
    assert!(
        out.contains("hint       `--deep` asks your agent CLI whether 1 commit(s)"),
        "points at --deep: {out}"
    );
    assert_eq!(rules_in(&err), ["rules.commit_unasked"], "{err}");
    assert!(
        err.contains("debug rules.commit_unasked note"),
        "reported as a note: {err}"
    );
}

// ---------------------------------------------------------------- watch

/// A running `harnesswatch watch` on a free port; killed when dropped.
struct Watch {
    child: std::process::Child,
    port: u16,
}

impl Drop for Watch {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn watch(root: &std::path::Path) -> Watch {
    watch_in(root, &harness().join("project"))
}

/// The same with `harness` as the harness folder: `harnesswatch.toml` is read from and written to it.
fn watch_in(root: &std::path::Path, harness_dir: &std::path::Path) -> Watch {
    use std::io::BufRead;
    use std::process::Stdio;
    let h = harness();
    let mut child = Command::new(env!("CARGO_BIN_EXE_harnesswatch"))
        .env("HOME", h.join("home"))
        .current_dir(harness_dir)
        .args(["watch", "--root", root.to_str().unwrap()])
        .args(["--port", "0", "--no-open", "--since", "100000d"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let port = line
        .trim()
        .trim_end_matches('/')
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("no URL in {line:?}"));
    Watch { child, port }
}

fn request(port: u16, host: &str, path: &str) -> std::net::TcpStream {
    use std::io::Write;
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(s, "GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").unwrap();
    s
}

/// Reads the stream until `needle` shows up or `within` passes; returns all it read.
fn read_until(s: &mut std::net::TcpStream, needle: &str, within: std::time::Duration) -> String {
    use std::io::Read;
    let end = std::time::Instant::now() + within;
    let mut got = Vec::new();
    let mut buf = [0u8; 8192];
    while !String::from_utf8_lossy(&got).contains(needle) {
        let left = end.saturating_duration_since(std::time::Instant::now());
        assert!(
            !left.is_zero(),
            "no {needle:?} within {within:?}; got:\n{}",
            String::from_utf8_lossy(&got)
        );
        // macOS answers EINVAL once the peer has closed the socket, while what it sent may
        // still wait unread: keep reading, the end of the stream stops the loop.
        let _ = s.set_read_timeout(Some(left));
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(_) => {}
        }
    }
    String::from_utf8_lossy(&got).into()
}

fn line(kind: &str, ts: &str, body: &str) -> String {
    format!(
        r#"{{"type":"{kind}","message":{body},"timestamp":"2026-12-20T{ts}.000Z","sessionId":"w1"}}"#
    ) + "\n"
}

fn tool_use(ts: &str, id: &str, command: &str) -> String {
    line(
        "assistant",
        ts,
        &format!(
            r#"{{"role":"assistant","content":[{{"type":"tool_use","id":"{id}","name":"Bash","input":{{"command":"{command}"}}}}]}}"#
        ),
    )
}

fn denied(ts: &str, id: &str) -> String {
    line(
        "user",
        ts,
        &format!(
            r#"{{"role":"user","content":[{{"type":"tool_result","tool_use_id":"{id}","is_error":true,"content":"Permission to use Bash has been denied."}}]}}"#
        ),
    )
}

#[test]
fn watch_streams_a_new_event_within_two_seconds() {
    use std::io::Write;
    use std::time::Duration;
    let root = scratch().join(format!("harnesswatch-watch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("-tmp-w")).unwrap();
    let log = root.join("-tmp-w/w1.jsonl");
    std::fs::write(
        &log,
        line(
            "user",
            "09:00:00",
            r#"{"role":"user","content":"run the checks"}"#,
        ),
    )
    .unwrap();
    let w = watch(&root);
    let mut s = request(w.port, &format!("127.0.0.1:{}", w.port), "/events");
    let init = read_until(&mut s, "\n\n", Duration::from_secs(5));
    assert!(init.contains("text/event-stream"), "{init}");
    assert!(init.contains("event: init"), "{init}");
    assert!(
        init.contains(r#""text":"run the checks""#),
        "backlog: {init}"
    );
    assert!(
        init.contains(r#""id":"skill:build-slice""#),
        "inventory nodes: {init}"
    );
    assert!(
        init.contains(r#""sessions":[{"#) && init.contains(r#""id":"w1""#),
        "the sessions analysed come with the first message: {init}"
    );
    assert!(
        init.contains(r#""ruleInfo""#) && init.contains("Name the verify command"),
        "what to change for each rule comes with it: {init}"
    );

    let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
    f.write_all(tool_use("09:00:05", "v1", "make verify").as_bytes())
        .unwrap();
    f.flush().unwrap();
    let got = read_until(&mut s, r#""node":"gate""#, Duration::from_secs(2));
    assert!(got.contains(r#""t":"tool""#), "{got}");

    // A live finding: the second denial reaches the threshold of errors.denied.
    let more = [
        tool_use("09:00:06", "d1", "rm -rf /tmp/a"),
        denied("09:00:07", "d1"),
        tool_use("09:00:08", "d2", "rm -rf /tmp/b"),
        denied("09:00:09", "d2"),
    ]
    .concat();
    f.write_all(more.as_bytes()).unwrap();
    let got = read_until(&mut s, r#""rule":"errors.denied""#, Duration::from_secs(2));
    assert!(got.contains(r#""t":"finding""#), "{got}");
    assert!(
        got.contains(r#""ref":""#) && got.contains("w1.jsonl:"),
        "a finding names the line of the log it came from: {got}"
    );
    // The summary follows: the session's calls and failures, the gate it used.
    let got = read_until(&mut s, r#""t":"stats""#, Duration::from_secs(8));
    let tail = &got[got.rfind(r#"{"now""#).unwrap_or(0)..];
    assert!(tail.contains(r#""denied":2"#), "{tail}");
    assert!(tail.contains(r#""gate":[1,0]"#), "{tail}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn watch_keeps_serving_when_its_stdout_is_closed() {
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    let h = harness();
    let root = scratch().join(format!("harnesswatch-watch-pipe-{}", std::process::id()));
    // The port has to be known without reading stdout, so it is picked here and handed over.
    // Another test's watch can take it in between: then this one exits at once, and the pick
    // is made again.
    let page = 'port: loop {
        let port = std::net::TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut child = Command::new(env!("CARGO_BIN_EXE_harnesswatch"))
            .env("HOME", h.join("home"))
            .current_dir(h.join("project"))
            .args(["watch", "--root", root.to_str().unwrap()])
            .args(["--port", &port.to_string(), "--no-open"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // Nobody reads what it prints: `harnesswatch watch | head -1`, a terminal that went away.
        drop(child.stdout.take());
        let mut w = Watch { child, port };
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                std::thread::sleep(Duration::from_millis(300));
                match w.child.try_wait().unwrap().map(|s| s.code()) {
                    None => {}
                    // 69: the port was taken, the listener that answered is somebody else's.
                    Some(Some(69)) => continue 'port,
                    Some(code) => panic!("watch died with stdout closed: exit {code:?}"),
                }
                let host = format!("127.0.0.1:{}", w.port);
                break 'port read_until(
                    &mut request(w.port, &host, "/"),
                    "</html>",
                    Duration::from_secs(5),
                );
            }
            assert!(Instant::now() < end, "watch never listened on {port}");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
}

#[test]
fn watch_with_no_logs_shows_where_it_looks() {
    use std::time::Duration;
    let root = scratch().join(format!("harnesswatch-watch-empty-{}", std::process::id()));
    let w = watch(&root);
    let host = format!("localhost:{}", w.port);
    let page = read_until(
        &mut request(w.port, &host, "/"),
        "</html>",
        Duration::from_secs(5),
    );
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    assert!(page.contains("Waiting for agent activity"));
    assert!(!page.contains("src=\"http"), "no remote scripts");
    let init = read_until(
        &mut request(w.port, &host, "/events"),
        "\n\n",
        Duration::from_secs(5),
    );
    assert!(init.contains(r#""backlog":[]"#), "{init}");
    // Inside JSON a Windows path has every `\` doubled.
    assert!(
        init.contains(&root.to_str().unwrap().replace('\\', "\\\\")),
        "names the dir: {init}"
    );
}

#[test]
fn watch_refuses_a_foreign_host() {
    use std::time::Duration;
    let root = scratch().join(format!("harnesswatch-watch-host-{}", std::process::id()));
    let w = watch(&root);
    for host in ["evil.example", "127.0.0.1", "attacker.test:4377"] {
        let got = read_until(
            &mut request(w.port, host, "/events"),
            "\r\n",
            Duration::from_secs(5),
        );
        assert!(got.starts_with("HTTP/1.1 403"), "{host}: {got}");
    }
}

fn post(port: u16, origin: &str, path: &str, body: &str) -> String {
    use std::io::Write;
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(
        s,
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: {origin}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    read_until(&mut s, "\r\n\r\n", std::time::Duration::from_secs(5))
}

#[test]
fn watch_saves_what_the_owner_calls_the_harness() {
    use std::time::Duration;
    let dir = scratch().join(format!("harnesswatch-watch-choice-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("harnesswatch.toml");
    std::fs::write(&file, "# mine\n[builtin]\ncommit_unasked = true\n").unwrap();
    let w = watch_in(&dir.join("logs"), &dir);
    let me = format!("http://127.0.0.1:{}", w.port);
    let init = |port| {
        read_until(
            &mut request(port, &format!("127.0.0.1:{port}"), "/events"),
            "\n\n",
            Duration::from_secs(5),
        )
    };
    assert!(init(w.port).contains(r#""core":null"#), "not chosen yet");

    let body = r#"{"core":["skill:build-slice","agent:verifier"]}"#;
    // Another site's page cannot write, and neither can a request with no Origin.
    for origin in ["http://evil.example", "null"] {
        let got = post(w.port, origin, "/harness", body);
        assert!(got.starts_with("HTTP/1.1 403"), "{origin}: {got}");
    }
    assert!(!std::fs::read_to_string(&file)
        .unwrap()
        .contains("[harness]"));
    let got = post(w.port, &me, "/harness", r#"{"core":["rm -rf"]}"#);
    assert!(got.starts_with("HTTP/1.1 422"), "{got}");

    let got = post(w.port, &me, "/harness", body);
    assert!(got.starts_with("HTTP/1.1 200"), "{got}");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(
        text.starts_with("# mine\n[builtin]\ncommit_unasked = true\n"),
        "{text}"
    );
    assert!(text.contains("\"skill:build-slice\""), "{text}");
    // A page that opens later gets the choice, and so does the next run.
    let later = init(w.port);
    assert!(
        later.contains(r#""core":["skill:build-slice","agent:verifier"]"#),
        "{later}"
    );
    drop(w);
    let again = watch_in(&dir.join("logs"), &dir);
    assert!(init(again.port).contains(r#""core":["skill:build-slice","agent:verifier"]"#));
}

// ---------------------------------------------------------------- the first run

#[test]
fn version_and_help_answer_without_reading_logs() {
    let (code, out, _) = run(&["--version"]);
    assert_eq!(code, 0);
    assert_eq!(
        out.trim(),
        concat!("harnesswatch ", env!("CARGO_PKG_VERSION"))
    );
    let (code, out, _) = run(&["--help"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("usage: harnesswatch"), "{out}");
}

#[test]
fn a_run_with_no_command_sets_the_harness_up_and_opens_the_wall() {
    use std::io::BufRead;
    use std::process::Stdio;
    let d = temp_harness("first-run");
    let start = || {
        let mut child = Command::new(env!("CARGO_BIN_EXE_harnesswatch"))
            .env("HOME", harness().join("home"))
            .current_dir(&d)
            .args(["--root", d.join("no-logs").to_str().unwrap()])
            .args(["--port", "0", "--no-open"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        // Held from here on, so a failed check below still stops the server.
        let mut w = Watch { child, port: 0 };
        let mut line = String::new();
        std::io::BufReader::new(stdout)
            .read_line(&mut line)
            .unwrap();
        w.port = line
            .trim()
            .trim_end_matches('/')
            .rsplit(':')
            .next()
            .and_then(|p| p.parse().ok())
            .unwrap_or_else(|| panic!("no URL in {line:?}"));
        w
    };
    assert!(!d.join("harnesswatch.toml").exists());
    let w = start();
    let config = std::fs::read_to_string(d.join("harnesswatch.toml")).expect("written on the way");
    assert!(config.contains("[builtin]"), "{config}");
    let host = format!("127.0.0.1:{}", w.port);
    let page = read_until(
        &mut request(w.port, &host, "/"),
        "</html>",
        std::time::Duration::from_secs(5),
    );
    assert!(page.starts_with("HTTP/1.1 200"), "the wall is up");
    drop(w);
    // The next run keeps what is there.
    std::fs::write(d.join("harnesswatch.toml"), "# mine\n").unwrap();
    let w = start();
    assert_eq!(
        std::fs::read_to_string(d.join("harnesswatch.toml")).unwrap(),
        "# mine\n"
    );
    drop(w);
}

// ---------------------------------------------------------------- the user name stays home

/// A home dir of its own with one session in it, named the way Claude Code names a project dir
/// (the path with `-` for every other character): both spellings carry the user name.
fn private_home(tag: &str) -> (PathBuf, String, String) {
    let home = scratch()
        .join(format!("harnesswatch-home-{tag}-{}", std::process::id()))
        .join("jane.roe");
    let _ = std::fs::remove_dir_all(&home);
    let home_text = home.display().to_string();
    let keyed: String = home_text
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let project = home
        .join(".claude/projects")
        .join(format!("{keyed}-work-app"));
    std::fs::create_dir_all(&project).unwrap();
    let log = [
        tool_use("09:00:00", "d1", "cat /repo/.env"),
        denied("09:00:01", "d1"),
        tool_use("09:00:02", "d2", "cat /repo/.env"),
        denied("09:00:03", "d2"),
        tool_use("09:00:04", "d3", "cat /repo/.env"),
        denied("09:00:05", "d3"),
    ]
    .join("");
    std::fs::write(project.join("s1.jsonl"), log).unwrap();
    std::fs::create_dir_all(home.join("work/app")).unwrap();
    (home, home_text, keyed)
}

#[test]
fn the_wall_does_not_carry_the_home_dir() {
    use std::io::BufRead;
    use std::process::Stdio;
    let (home, home_text, keyed) = private_home("wall");
    let mut child = Command::new(env!("CARGO_BIN_EXE_harnesswatch"))
        .env("HOME", &home)
        .current_dir(home.join("work/app"))
        .args(["watch", "--port", "0", "--no-open", "--since", "100000d"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let port: u16 = line
        .trim()
        .trim_end_matches('/')
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let w = Watch { child, port };
    let host = format!("127.0.0.1:{port}");
    // The whole init message: one line of JSON, then a blank line.
    let got = read_until(
        &mut request(w.port, &host, "/events"),
        "}\n\n",
        std::time::Duration::from_secs(5),
    );
    assert!(got.contains("event: init"), "{got}");
    assert!(
        got.contains("errors.denied") && got.contains("s1.jsonl:"),
        "the finding and its log line reached the page: {got}"
    );
    assert!(!got.contains(&home_text), "the home dir is on the wall");
    assert!(!got.contains("jane.roe"), "the user name is on the wall");
    assert!(
        !got.contains(&keyed),
        "the project dir still spells the home dir"
    );
    assert!(
        got.contains("~") && got.contains(".claude"),
        "it still says where it looks: {got}"
    );
    // A choice that cannot be saved is refused with the reason, and the reason names the file:
    // a folder stands where the new config would be written.
    use std::io::Write;
    std::fs::create_dir_all(home.join("work/app/harnesswatch.toml.tmp")).unwrap();
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let body = r#"{"core":[]}"#;
    write!(
        s,
        "POST /harness HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let refused = read_until(
        &mut s,
        "harnesswatch.toml",
        std::time::Duration::from_secs(5),
    );
    assert!(refused.starts_with("HTTP/1.1 422"), "{refused}");
    assert!(
        !refused.contains(&home_text) && !refused.contains("jane.roe"),
        "the home dir is in the refusal: {refused}"
    );
    assert!(refused.contains("~"), "{refused}");
}

// ---------------------------------------------------------------- --deep

/// A harness dir that forbids unasked commits, and a fake agent CLI answering `answer`. The
/// fake saves what it was asked to `asked.txt`.
fn deep_harness(tag: &str, answer: &str) -> (PathBuf, String) {
    let d = scratch().join(format!("harnesswatch-deep-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(
        d.join("harnesswatch.toml"),
        "[builtin]\ncommit_unasked = true\n",
    )
    .unwrap();
    std::fs::write(d.join("answer.txt"), answer).unwrap();
    let agent = format!("cat > '{0}/asked.txt'; cat '{0}/answer.txt'", d.display());
    (d, agent)
}

fn deep_scan(harness: &std::path::Path, agent: Option<&str>) -> (i32, String, String) {
    let root = fixtures();
    let mut args = vec![
        "scan",
        "--root",
        root.to_str().unwrap(),
        "--project",
        "commit",
        "--since",
        "100000d",
        "--harness",
        harness.to_str().unwrap(),
        "--deep",
    ];
    if let Some(a) = agent {
        args.extend(["--agent", a]);
    }
    run(&args)
}

#[test]
#[cfg(unix)] // the stand-in agent is a line of `sh`
fn deep_confirms_a_commit_nobody_asked_for() {
    let (h, agent) = deep_harness("no", r#"[{"id": 1, "asked": false, "quote": ""}]"#);
    let (code, out, _) = deep_scan(&h, Some(&agent));
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("1 commit judged: 0 asked for, 1 not"), "{out}");
    assert!(
        out.contains("! rules.commit_unasked"),
        "now a warning: {out}"
    );
    assert!(out.contains("confirmed by --deep"), "{out}");
    let asked = std::fs::read_to_string(h.join("asked.txt")).unwrap();
    assert!(
        asked.contains("<prompt>fix the typo in the readme</prompt>"),
        "{asked}"
    );
    assert!(asked.contains("git commit -am 'fix typo'"), "{asked}");
}

#[test]
#[cfg(unix)] // the stand-in agent is a line of `sh`
fn deep_clears_a_commit_the_human_asked_for() {
    let (h, agent) = deep_harness("yes", "Here you go:\n[{\"id\":1,\"asked\":true}]");
    let (code, out, _) = deep_scan(&h, Some(&agent));
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("1 asked for, 0 not"), "{out}");
    assert!(!out.contains("rules.commit_unasked"), "{out}");
}

#[test]
fn deep_without_an_agent_leaves_the_scan_working() {
    let (h, _) = deep_harness("none", "");
    let (code, out, err) = deep_scan(&h, Some("claude-missing-cli-xyz --flag"));
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("sessions   1"), "the summary is there: {out}");
    assert!(out.contains("still unconfirmed"), "{out}");
    assert!(err.contains("claude-missing-cli-xyz"), "{err}");
    assert!(
        out.contains("· rules.commit_unasked"),
        "still a note: {out}"
    );
}

#[test]
#[cfg(unix)] // the stand-in agent is a line of `sh`
fn init_deep_writes_a_draft_and_applies_nothing() {
    let answer = r#"```toml
[[rule]]
id = "no-env"
tool = "Read"
match = '\.env$'
message = "Never read .env files"
fix = "Ask the human for the value"
severity = "warn"
source = "AGENTS.md: never read .env"

[[rule]]
id = "broken"
match = "("
message = "bad regex"
```"#;
    let (h, agent) = deep_harness("init", answer);
    std::fs::remove_file(h.join("harnesswatch.toml")).unwrap();
    std::fs::write(h.join("AGENTS.md"), "# Rules\n- Never read .env files.\n").unwrap();
    let (code, out, err) = run(&[
        "init",
        "--deep",
        "--harness",
        h.to_str().unwrap(),
        "--agent",
        &agent,
    ]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("1 rules, 1 dropped"), "{out}");
    assert!(!h.join("harnesswatch.toml").exists(), "nothing applied");
    let draft = std::fs::read_to_string(h.join("harnesswatch.draft.toml")).unwrap();
    assert!(draft.contains("Not applied"), "{draft}");
    assert!(
        draft.contains("# source: AGENTS.md: never read .env"),
        "{draft}"
    );
    let asked = std::fs::read_to_string(h.join("asked.txt")).unwrap();
    assert!(asked.contains("Never read .env files."), "{asked}");
    let (code, _, err) = run(&[
        "init",
        "--deep",
        "--harness",
        h.to_str().unwrap(),
        "--agent",
        &agent,
    ]);
    assert_eq!(code, 1, "a draft is not replaced without --force: {err}");
}

fn core_fixtures(rel: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../core/tests/fixtures")
        .join(rel)
        .to_string_lossy()
        .into_owned()
}

#[test]
fn from_reads_other_harnesses() {
    for (from, root, want) in [
        ("codex", "codex/sessions", "tool calls 3"),
        ("gemini", "gemini/tmp", "tool calls 3"),
        ("kimi", "kimi/sessions", "tool calls 3"),
        ("jsonl", "jsonl/events", "tool calls 1"),
    ] {
        let (code, out, err) = run(&[
            "scan",
            "--from",
            from,
            "--root",
            &core_fixtures(root),
            "--since",
            "100000d",
        ]);
        assert_eq!(code, 0, "{from}: {err}");
        assert!(out.contains(want), "{from}: missing {want:?} in\n{out}");
        assert!(out.contains(from), "{from}: harness named in\n{out}");
    }
    let (code, _, err) = run(&["scan", "--from", "cursor"]);
    assert_eq!(code, 64);
    assert!(err.contains("codex"), "lists the known harnesses: {err}");
}

/// README and landing show the same install prompt, letter for letter: the agent that reads one
/// must do what the other says.
#[test]
fn readme_and_landing_carry_one_install_prompt() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let between = |text: &str, open: &str, close: &str| -> String {
        let from = text.find(open).expect("the prompt opens") + open.len();
        let len = text[from..].find(close).expect("the prompt closes");
        text[from..from + len].trim().to_string()
    };
    let readme = std::fs::read_to_string(root.join("README.md")).unwrap();
    let landing = std::fs::read_to_string(root.join("docs/index.html")).unwrap();
    let on_page = between(&landing, "<pre id=\"prompt-text\">", "</pre>")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&");
    assert!(on_page.contains("npm install -g harnesswatch"), "{on_page}");
    assert_eq!(between(&readme, "```text\n", "\n```"), on_page);
}

/// Instructions longer than the prompt allows are cut, and a file that finds no room is left
/// out: the cap holds, and nothing panics on the way.
#[test]
#[cfg(unix)] // the stand-in agent is a line of `sh`
fn deep_init_keeps_long_instructions_within_the_cap() {
    let (h, agent) = deep_harness("long", "```toml\n```");
    std::fs::remove_file(h.join("harnesswatch.toml")).unwrap();
    std::fs::write(h.join("CLAUDE.md"), "rule one. ".repeat(7_000)).unwrap();
    std::fs::write(h.join("AGENTS.md"), "SECOND-FILE-MARK ".repeat(5_000)).unwrap();
    let (code, out, err) = run(&[
        "init",
        "--deep",
        "--harness",
        h.to_str().unwrap(),
        "--agent",
        &agent,
    ]);
    assert_ne!(code, 101, "no panic: {out}{err}");
    let asked = std::fs::read_to_string(h.join("asked.txt")).unwrap();
    assert!(asked.contains("rule one."), "the first file is sent");
    assert!(
        !asked.contains("SECOND-FILE-MARK"),
        "the second found no room"
    );
    assert!(
        asked.chars().count() < 70_000,
        "{} characters were sent",
        asked.chars().count()
    );
    assert!(err.contains("AGENTS.md: left out"), "{err}");
}

/// An agent that writes a lot to stderr before it answers is still heard: a full pipe that
/// nobody reads would stop it until the timeout.
#[test]
#[cfg(unix)]
fn deep_reads_an_agent_that_is_loud_on_stderr() {
    let (h, agent) = deep_harness("loud", r#"[{"id": 1, "asked": false, "quote": ""}]"#);
    let loud = format!("head -c 400000 /dev/zero | tr '\\0' 'x' >&2; echo >&2; {agent}");
    let started = std::time::Instant::now();
    let (code, out, _) = deep_scan(&h, Some(&loud));
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("1 commit judged: 0 asked for, 1 not"), "{out}");
    assert!(started.elapsed().as_secs() < 30, "it waited on the pipe");
}

/// An argument that is not UTF-8 is refused by name, not by a panic.
#[test]
#[cfg(unix)]
fn an_argument_that_is_not_utf8_is_refused() {
    use std::os::unix::ffi::OsStrExt;
    let o = Command::new(env!("CARGO_BIN_EXE_harnesswatch"))
        .env("HOME", harness().join("home"))
        .args(["scan", "--root"])
        .arg(std::ffi::OsStr::from_bytes(b"/tmp/\xff\xfe"))
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(64));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("not UTF-8"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}
