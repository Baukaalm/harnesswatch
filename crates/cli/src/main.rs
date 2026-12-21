//! harnesswatch CLI.
//!
//!   harnesswatch          set up this harness if it has no harnesswatch.toml, then the live wall
//!   harnesswatch watch    [--root DIR] [--project TEXT] [--since 14d] [--harness DIR] [--port N] [--no-open]
//!                         the live wall on 127.0.0.1: what agents do now, findings as they happen
//!   harnesswatch init     [--harness DIR] [--yes] [--force]   write harnesswatch.toml for this harness
//!   harnesswatch init --deep [--agent CMD]   draft rules from CLAUDE.md/AGENTS.md: harnesswatch.draft.toml
//!   harnesswatch scan     [--from H] [--root DIR] [--project TEXT] [--since 14d] [--harness DIR]
//!                         summary of the logs in the terminal
//!                         [--debug]   on stderr: why each finding was raised, the log line of every hit
//!                         [--deep [--agent CMD]]   unconfirmed commits judged by your agent CLI
//!   harnesswatch events   [--root DIR] [--project TEXT] [--since 14d]   normalized events, JSONL
//!
//! `--harness` is the project whose harness the sessions ran under (default: the current
//! directory): its `harnesswatch.toml` adds rules, its config gives the inventory for dead parts.
//!
//! `--from` picks one harness (claude-code, codex, gemini, kimi, opencode, jsonl); without it every
//! harness is read from its default place. `--root` replaces that place (Claude Code if no `--from`).
//!
//! Reads logs only. Exit codes: 0 fine, 2 no logs, 64 bad usage.
#![forbid(unsafe_code)]

mod deep;
mod init;
mod watch;

use harnesswatch_core::adapters;
use harnesswatch_core::inventory::{self, Inventory};
use harnesswatch_core::rules::{self, RuleSet};
use harnesswatch_core::{
    read_source, Detector, ErrorClass, Event, Finding, Kind, LineStats, Severity, Source,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const USAGE: &str =
    "usage: harnesswatch [watch|init|scan|events] [--from H] [--root DIR] [--project TEXT] [--since 14d|36h] [--harness DIR] [--port N] [--no-open] [--debug] [--deep] [--agent CMD] [--yes] [--force] [--version]\n       no command: set up this harness if needed, then open the live wall";

struct Args {
    cmd: String,
    root: Option<PathBuf>,
    from: Option<String>,
    project: Option<String>,
    since_ms: Option<i64>,
    since_label: Option<String>,
    harness: PathBuf,
    yes: bool,
    force: bool,
    port: Option<u16>,
    no_open: bool,
    deep: bool,
    agent: Option<String>,
    debug: bool,
}

fn parse_duration_ms(s: &str) -> Option<i64> {
    // The unit is the last character, whatever it is: `14д` is refused, not a panic.
    let unit = s.chars().next_back()?;
    let n: i64 = s[..s.len() - unit.len_utf8()]
        .parse()
        .ok()
        .filter(|n| *n > 0)?;
    n.checked_mul(match unit {
        'd' => 86_400_000,
        'h' => 3_600_000,
        'm' => 60_000,
        _ => return None,
    })
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn parse_args(raw: Vec<String>) -> Result<Args, String> {
    let mut it = raw.into_iter().peekable();
    // No command, only flags or nothing: the first run and every later one.
    let cmd = match it.peek() {
        Some(first) if !first.starts_with('-') => it.next().expect("peeked"),
        _ => "start".to_string(),
    };
    if !matches!(cmd.as_str(), "start" | "init" | "scan" | "events" | "watch") {
        return Err(USAGE.into());
    }
    let mut a = Args {
        cmd,
        root: None,
        from: None,
        project: None,
        since_ms: None,
        since_label: None,
        harness: std::env::current_dir().unwrap_or_default(),
        yes: false,
        force: false,
        port: None,
        no_open: false,
        deep: false,
        agent: None,
        debug: false,
    };
    while let Some(flag) = it.next() {
        let mut val = || it.next().ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            "--root" => a.root = Some(PathBuf::from(val()?)),
            "--from" => a.from = Some(val()?),
            "--project" => a.project = Some(val()?),
            "--since" => {
                let v = val()?;
                let d = parse_duration_ms(&v).ok_or(format!("--since {v}: use 14d, 36h or 90m"))?;
                a.since_ms = Some(now_ms() - d);
                a.since_label = Some(v);
            }
            "--yes" => a.yes = true,
            "--force" => a.force = true,
            "--no-open" => a.no_open = true,
            "--deep" => a.deep = true,
            "--debug" => a.debug = true,
            "--agent" => a.agent = Some(val()?),
            "--port" => {
                let v = val()?;
                a.port = Some(
                    v.parse()
                        .map_err(|_| format!("--port {v}: a number, 0 for any"))?,
                );
            }
            "--harness" => a.harness = PathBuf::from(val()?),
            _ => return Err(format!("unknown flag {flag}\n{USAGE}")),
        }
    }
    let default_since = match a.cmd.as_str() {
        "start" | "watch" | "scan" => Some("14d"),
        _ => None,
    };
    if let (Some(d), None) = (default_since, a.since_ms) {
        a.since_ms = Some(now_ms() - parse_duration_ms(d).expect("valid"));
        a.since_label = Some(d.into());
    }
    Ok(a)
}

#[derive(Default)]
struct Summary {
    sessions: BTreeSet<String>,
    subagent_logs: usize,
    calls: u64,
    results: u64,
    errors: BTreeMap<ErrorClass, u64>,
    skills: BTreeMap<String, u64>,
    subagents: BTreeMap<String, u64>,
    hooks: u64,
    hook_failures: u64,
    compacts: u64,
}

fn main() -> ExitCode {
    // A path that is not UTF-8 is refused by name, not by a panic inside `std::env::args`.
    let mut raw = Vec::new();
    for arg in std::env::args_os().skip(1) {
        match arg.into_string() {
            Ok(a) => raw.push(a),
            Err(a) => {
                eprintln!("{}: not UTF-8, cannot be read", a.to_string_lossy());
                return ExitCode::from(64);
            }
        }
    }
    if raw.iter().any(|a| a == "--version" || a == "-V") {
        println!("harnesswatch {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if raw.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let mut args = match parse_args(raw) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(64);
        }
    };
    if args.deep && !matches!(args.cmd.as_str(), "init" | "scan") {
        eprintln!("--deep works with init and scan\n{USAGE}");
        return ExitCode::from(64);
    }
    if args.debug && args.cmd != "scan" {
        eprintln!("--debug works with scan\n{USAGE}");
        return ExitCode::from(64);
    }
    if args.cmd == "start" {
        // The whole first run in one command: a config with the defaults, then the wall.
        if !args.harness.join(rules::FILE_NAME).exists() {
            let code = init::run(&args.harness, true, false, now_ms());
            if code == 0 {
                eprintln!(
                    "set up with the defaults; `harnesswatch init --force` asks the questions"
                );
            }
        }
        args.cmd = "watch".into();
    }
    if args.cmd == "init" && args.deep {
        let today = harnesswatch_core::time::format_utc_minutes(now_ms());
        return ExitCode::from(deep::draft(
            &args.harness,
            args.agent.as_deref(),
            args.force,
            &today[..10],
        ));
    }
    if args.cmd == "init" {
        return ExitCode::from(init::run(&args.harness, args.yes, args.force, now_ms()));
    }
    let started = Instant::now();
    let rules_file = args.harness.join(rules::FILE_NAME);
    let rule_set = match std::fs::read_to_string(&rules_file) {
        Ok(text) => match RuleSet::from_toml(&text) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("{}: {e}", rules_file.display());
                return ExitCode::from(64);
            }
        },
        Err(_) => RuleSet::default(),
    };
    let rules_used = rules_file
        .is_file()
        .then(|| rules_file.display().to_string());
    let rules_desc = rule_set.describe();
    let home = harnesswatch_core::home_dir().unwrap_or_default();
    let inventory: Inventory = inventory::claude_code(&args.harness, &home);
    if args.cmd == "watch" {
        // Runs with no logs yet: the wall shows where it looks and waits.
        return ExitCode::from(watch::run(
            watch::Config {
                root: args.root.clone(),
                from: args.from.clone(),
                home: home.clone(),
                project: args.project.clone(),
                since_ms: args.since_ms.unwrap_or(0),
                since_label: args.since_label.clone().unwrap_or_default(),
                harness: args.harness.clone(),
                rules_desc,
                inventory_line: inventory_line(&inventory),
                inventory,
                rules: rule_set,
                port: args.port,
                open: !args.no_open,
            },
            now_ms,
        ));
    }
    let found = match adapters::discover(
        args.from.as_deref(),
        args.root.as_deref(),
        &home,
        args.project.as_deref(),
        args.since_ms,
    ) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(64);
        }
    };
    for n in &found.notes {
        eprintln!("{n}");
    }
    let sources = found.sources;
    if sources.is_empty() {
        eprintln!("no session logs found; looked in:");
        for s in &found.searched {
            eprintln!("  {s}");
        }
        return ExitCode::from(2);
    }
    let harnesses = {
        let mut h: Vec<&str> = sources.iter().map(|s| s.harness).collect();
        h.sort();
        h.dedup();
        h.join(", ")
    };

    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    let mut sum = Summary::default();
    let mut stats = LineStats::default();
    let mut detector = Detector::with_rules(rule_set);
    if args.debug {
        detector.keep_every_hit();
    }
    // A session's main log and its subagents are read together and replayed in time order:
    // rules like "commit nobody asked for" need the human prompt before the subagent's commit.
    let mut by_session: BTreeMap<(&str, &str), Vec<&Source>> = BTreeMap::new();
    for src in &sources {
        by_session
            .entry((src.project.as_str(), src.session.as_str()))
            .or_default()
            .push(src);
        if src.parent.is_some() {
            sum.subagent_logs += 1;
        }
    }
    for group in by_session.values() {
        let mut events: Vec<Event> = Vec::new();
        for src in group {
            match read_source(src, |e| {
                if !args.since_ms.is_some_and(|cut| e.ts < cut) {
                    events.push(e);
                }
            }) {
                Ok(s) => stats.add(&s),
                Err(e) => eprintln!("cannot read {}: {e}", src.path.display()),
            }
        }
        events.sort_by_key(|e| e.ts);
        for e in events {
            if args.cmd == "events" {
                // A closed pipe (`| head`) ends the run quietly.
                let line = serde_json::to_string(&e).expect("event serializes");
                if writeln!(out, "{line}").is_err() {
                    std::process::exit(0);
                }
                continue;
            }
            detector.feed(&e);
            sum.sessions.insert(e.session.clone());
            match e.kind {
                Kind::ToolCall => sum.calls += 1,
                Kind::ToolResult => {
                    sum.results += 1;
                    if let Some(c) = e.error {
                        *sum.errors.entry(c).or_default() += 1;
                    }
                }
                Kind::Skill => *sum.skills.entry(e.target.unwrap_or_default()).or_default() += 1,
                Kind::Subagent => {
                    *sum.subagents
                        .entry(e.target.unwrap_or_default())
                        .or_default() += 1
                }
                Kind::Hook => {
                    sum.hooks += 1;
                    sum.hook_failures += u64::from(e.error.is_some());
                }
                Kind::Compact => sum.compacts += 1,
                Kind::Prompt | Kind::Say => {}
            }
        }
    }
    if args.cmd == "scan" {
        let _ = print_summary(
            &mut out,
            &sum,
            &stats,
            sources.len(),
            started.elapsed().as_secs_f64(),
            &harnesses,
        );
        let _ = writeln!(out, "harness    {}", inventory_line(&inventory));
        let _ = writeln!(
            out,
            "rules      {} · {}",
            rules_used.as_deref().unwrap_or("built-in only"),
            rules_desc
        );
        if rules_used.is_none() {
            let _ = writeln!(
                out,
                "hint       run `harnesswatch init` here to set the rules for this harness"
            );
        }
        let unconfirmed = detector.deep_cases().len();
        if args.deep {
            let line = match deep::find_agent(args.agent.as_deref()) {
                Ok(agent) => {
                    if unconfirmed > 0 {
                        eprintln!(
                            "asking {} about {unconfirmed} unconfirmed commit(s)…",
                            agent.name()
                        );
                    }
                    deep::judge_commits(&mut detector, &agent).line()
                }
                Err(e) => {
                    eprintln!("{e}; the scan goes on without it");
                    format!("skipped: {e}")
                }
            };
            let _ = writeln!(out, "deep       {line}");
        } else if unconfirmed > 0 {
            let _ = writeln!(
                out,
                "hint       `--deep` asks your agent CLI whether {unconfirmed} commit(s) were requested"
            );
        }
        let findings = detector.finish(now_ms(), Some(&inventory));
        // The same findings the wall shows, one a line: what needs a look (!) and notes (·).
        let warn = findings
            .iter()
            .filter(|f| f.severity == Severity::Warn)
            .count();
        let _ = match findings.len() {
            0 => writeln!(out, "findings   none"),
            n => writeln!(
                out,
                "findings   {n}: {warn} need a look, {} for your information",
                n - warn
            ),
        };
        for f in &findings {
            let _ = writeln!(
                out,
                "  {} {:<24} {} {}",
                match f.severity {
                    Severity::Warn => "!",
                    Severity::Note => "·",
                },
                f.rule,
                f.title,
                count_text(f)
            );
        }
        if args.debug {
            let _ = print_debug(&mut io::stderr().lock(), &findings);
        }
    }
    let _ = out.flush();
    ExitCode::SUCCESS
}

fn count_text(f: &Finding) -> String {
    let s = if f.sessions == 1 { "" } else { "s" };
    if f.count == 0 {
        format!("not used in {} session{s}", f.sessions)
    } else {
        format!("×{} in {} session{s}", f.count, f.sessions)
    }
}

/// `--debug`: every finding with the reason it was raised and the log line of each hit, so a
/// finding that looks wrong on the wall can be checked against the log itself.
fn print_debug(w: &mut impl Write, findings: &[Finding]) -> io::Result<()> {
    for f in findings {
        writeln!(
            w,
            "debug {} {} {} · {}",
            f.rule,
            match f.severity {
                Severity::Warn => "warn",
                Severity::Note => "note",
            },
            count_text(f),
            f.title
        )?;
        writeln!(w, "debug   why: {}", f.why)?;
        for ex in &f.examples {
            let quote: String = ex.quote.split_whitespace().collect::<Vec<_>>().join(" ");
            writeln!(
                w,
                "debug   {} {} {}  {}",
                harnesswatch_core::time::format_utc_minutes(ex.ts),
                ex.session,
                ex.raw_ref,
                quote
            )?;
        }
    }
    Ok(())
}

fn inventory_line(inv: &Inventory) -> String {
    use harnesswatch_core::inventory::ItemKind::*;
    format!(
        "{} skills, {} commands, {} subagents, {} hooks, {} MCP servers",
        inv.count(Skill),
        inv.count(Command),
        inv.count(Agent),
        inv.count(Hook),
        inv.count(Mcp)
    )
}

fn top(m: &BTreeMap<String, u64>, n: usize) -> String {
    let mut v: Vec<_> = m.iter().collect();
    v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    let s: Vec<String> = v.iter().take(n).map(|(k, c)| format!("{k} {c}")).collect();
    if s.is_empty() {
        "—".into()
    } else {
        s.join(", ")
    }
}

fn print_summary(
    w: &mut impl Write,
    s: &Summary,
    st: &LineStats,
    files: usize,
    secs: f64,
    harnesses: &str,
) -> io::Result<()> {
    let errs: u64 = s.errors.values().sum();
    let rate = if s.calls > 0 {
        100.0 * errs as f64 / s.calls as f64
    } else {
        0.0
    };
    let class = |c| s.errors.get(&c).copied().unwrap_or(0);
    writeln!(w, "harnesswatch · {harnesses}")?;
    writeln!(
        w,
        "logs       {files} files ({} subagent), {:.0} MB, {:.1} s",
        s.subagent_logs,
        st.bytes as f64 / 1e6,
        secs
    )?;
    writeln!(w, "sessions   {}", s.sessions.len())?;
    writeln!(w, "tool calls {}", s.calls)?;
    writeln!(
        w,
        "errors     {errs} ({rate:.1}% of calls): denied {}, hook {}, interrupt {}, other {}",
        class(ErrorClass::Denied),
        class(ErrorClass::Hook),
        class(ErrorClass::Interrupt),
        class(ErrorClass::Other)
    )?;
    writeln!(w, "skills     {}", top(&s.skills, 8))?;
    writeln!(w, "subagents  {}", top(&s.subagents, 8))?;
    writeln!(
        w,
        "hooks      {} runs, {} failed or blocked",
        s.hooks, s.hook_failures
    )?;
    writeln!(w, "compacts   {}", s.compacts)?;
    writeln!(
        w,
        "lines      {} read: {} activity, {} other records, {} not parsed ({} bad JSON, {} unknown shape)",
        st.lines,
        st.parsed + st.no_activity,
        st.skipped,
        st.not_parsed(),
        st.bad_json,
        st.unknown_shape
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration_ms("14d"), Some(14 * 86_400_000));
        assert_eq!(parse_duration_ms("36h"), Some(36 * 3_600_000));
        for bad in ["", "d", "0d", "-1d", "14w", "1.5d"] {
            assert_eq!(parse_duration_ms(bad), None, "{bad}");
        }
    }
}
