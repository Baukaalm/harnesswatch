//! `harnesswatch watch`: the live wall. Tails the session logs, runs the same detector as `scan`,
//! and streams what agents do to a page on 127.0.0.1 over Server-Sent Events.
//!
//! std only: one thread tails the logs and owns the detector, one accepts connections, one per
//! open page. Nothing leaves the machine: the server binds to loopback and refuses any `Host`
//! other than its own, so a web page cannot read the stream through DNS rebinding.

use harnesswatch_core::adapters::{self, LineParser};
use harnesswatch_core::inventory::{Inventory, ItemKind, Scope};
use harnesswatch_core::redact::Home;
use harnesswatch_core::rules::{self, shell_words, RuleSet};
use harnesswatch_core::{Detector, Event, Kind, LineStats, LiveHit, Source};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

const PAGE: &str = include_str!("wall.html");
const ICON: &str = include_str!("favicon.svg");
/// How often the logs are polled for new lines, and how often for new files.
const POLL: Duration = Duration::from_millis(250);
const REDISCOVER: Duration = Duration::from_secs(2);
const TICK: Duration = Duration::from_secs(5);
/// Events kept for a page that opens later.
const BACKLOG: usize = 3000;
/// Findings kept for a page that opens later: apart from the events, so a busy log keeps them.
const FINDINGS_KEPT: usize = 2000;
const TEXT_MAX: usize = 220;
/// The summary goes out at most this often while events flow.
const STATS_EVERY: Duration = Duration::from_secs(2);
pub const DEFAULT_PORT: u16 = 4377;

pub struct Config {
    /// `--root`: one harness's logs elsewhere; `None` reads every harness at its default place.
    pub root: Option<PathBuf>,
    pub from: Option<String>,
    pub home: PathBuf,
    pub project: Option<String>,
    /// Backlog start: events before it are not shown or checked.
    pub since_ms: i64,
    pub since_label: String,
    pub harness: PathBuf,
    pub rules: RuleSet,
    pub rules_desc: String,
    pub inventory: Inventory,
    pub inventory_line: String,
    /// `None`: the default port or the next free one; `Some(0)`: any free port.
    pub port: Option<u16>,
    pub open: bool,
}

/// What every open page shares: the head of the init message, the recent events, the pages.
struct Hub {
    head: Value,
    /// Everything sent to a page passes through it: no message carries the home dir.
    home: Home,
    /// `harnesswatch.toml` of the harness: the page writes the owner's choice of parts into it.
    rules_file: PathBuf,
    state: Mutex<HubState>,
}

#[derive(Default)]
struct HubState {
    backlog: VecDeque<Arc<str>>,
    clients: Vec<Sender<Arc<str>>>,
    findings: VecDeque<Arc<str>>,
    /// The latest summary: a page that opens gets it in the init message.
    stats: Option<Value>,
    /// What the owner marked as the harness; `None` until chosen.
    core: Option<Vec<String>>,
}

impl Hub {
    fn broadcast(&self, msg: String) {
        let msg: Arc<str> = self.home.hide(&msg).into();
        let mut st = self.state.lock().expect("hub lock");
        st.backlog.push_back(msg.clone());
        while st.backlog.len() > BACKLOG {
            st.backlog.pop_front();
        }
        st.clients.retain(|c| c.send(msg.clone()).is_ok());
    }

    fn finding(&self, msg: String) {
        let msg: Arc<str> = self.home.hide(&msg).into();
        let mut st = self.state.lock().expect("hub lock");
        st.findings.push_back(msg.clone());
        while st.findings.len() > FINDINGS_KEPT {
            st.findings.pop_front();
        }
        st.clients.retain(|c| c.send(msg.clone()).is_ok());
    }

    /// To every open page, and to none that opens later.
    fn tell(&self, v: &Value) {
        let msg: Arc<str> = self.home.hide(&v.to_string()).into();
        let mut st = self.state.lock().expect("hub lock");
        st.clients.retain(|c| c.send(msg.clone()).is_ok());
    }

    /// The summary replaces the last one instead of piling up in the backlog.
    fn stats(&self, v: Value) {
        let msg: Arc<str> = self.home.hide(&v.to_string()).into();
        let mut st = self.state.lock().expect("hub lock");
        st.stats = Some(v);
        st.clients.retain(|c| c.send(msg.clone()).is_ok());
    }
}

pub fn run(cfg: Config, now_ms: impl Fn() -> i64) -> u8 {
    let listener = match bind(cfg.port) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("cannot listen on 127.0.0.1: {e}");
            return 69;
        }
    };
    let searched = match adapters::discover(
        cfg.from.as_deref(),
        cfg.root.as_deref(),
        &cfg.home,
        cfg.project.as_deref(),
        Some(cfg.since_ms),
    ) {
        Ok(f) => {
            for n in &f.notes {
                eprintln!("{n}");
            }
            f.searched
        }
        Err(e) => {
            eprintln!("{e}");
            return 64;
        }
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let url = format!("http://127.0.0.1:{port}/");
    let nodes = Nodes::new(&cfg);
    let hub = Arc::new(Hub {
        head: json!({
            "harness": "agent",
            "root": searched.join(" · "),
            "harnessDir": cfg.harness.display().to_string(),
            "since": cfg.since_label,
            "rules": cfg.rules_desc,
            "inventory": cfg.inventory_line,
            "sinceMs": cfg.since_ms,
            "nodes": nodes.fixed(&cfg.inventory),
            "ruleInfo": rule_info(&cfg.rules),
        }),
        home: Home::of_user(),
        rules_file: cfg.harness.join(rules::FILE_NAME),
        state: Mutex::new(HubState {
            core: cfg.rules.core.clone(),
            ..Default::default()
        }),
    });

    let mut tailer = Tailer::new(&cfg, nodes);
    let backlog = tailer.start(&hub, now_ms());
    // Written without `println!`: that panics when stdout is gone (`harnesswatch watch | head -1`, a
    // closed terminal), and the wall has to keep serving.
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "harnesswatch watch · {url}");
    let _ = writeln!(
        out,
        "watching   {} ({} sessions since {}, {} events)",
        searched.join(", "),
        tailer.sessions(),
        cfg.since_label,
        backlog
    );
    let _ = writeln!(out, "rules      {}", cfg.rules_desc);
    let _ = writeln!(out, "Ctrl-C stops it.");
    let _ = out.flush();
    drop(out);

    let allowed = [format!("127.0.0.1:{port}"), format!("localhost:{port}")];
    let accept_hub = hub.clone();
    thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let hub = accept_hub.clone();
            let allowed = allowed.clone();
            thread::spawn(move || {
                let _ = serve(conn, &hub, &allowed);
            });
        }
    });
    if cfg.open {
        open_in_browser(&url);
    }
    tailer.follow(&hub, now_ms)
}

/// Opens the wall in the default browser; a failure only prints the address to open.
fn open_in_browser(url: &str) {
    let (cmd, pre): (&str, &[&str]) = if cfg!(target_os = "macos") {
        ("open", &[])
    } else if cfg!(windows) {
        ("cmd", &["/C", "start", ""])
    } else {
        ("xdg-open", &[])
    };
    if std::process::Command::new(cmd)
        .args(pre)
        .arg(url)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .is_err()
    {
        eprintln!("cannot open a browser; open {url} yourself");
    }
}

fn bind(port: Option<u16>) -> io::Result<TcpListener> {
    match port {
        Some(p) => TcpListener::bind(("127.0.0.1", p)),
        None => {
            let mut last = None;
            for p in DEFAULT_PORT..DEFAULT_PORT + 20 {
                match TcpListener::bind(("127.0.0.1", p)) {
                    Ok(l) => return Ok(l),
                    Err(e) => last = Some(e),
                }
            }
            Err(last.expect("tried a port"))
        }
    }
}

// ---------------------------------------------------------------- http

fn serve(mut conn: TcpStream, hub: &Hub, allowed: &[String]) -> io::Result<()> {
    conn.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut reader = BufReader::new(conn.try_clone()?);
    let mut request = String::new();
    reader.read_line(&mut request)?;
    let (mut host, mut origin, mut length) = (None, None, 0usize);
    let mut size = request.len();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        size += line.len();
        if size > 16 * 1024 {
            return respond(
                &mut conn,
                "431 Request Header Fields Too Large",
                "text/plain",
                "",
            );
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                host = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("origin") {
                origin = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("content-length") {
                length = v.trim().parse().unwrap_or(usize::MAX);
            }
        }
    }
    let mut parts = request.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if !host.is_some_and(|h| allowed.contains(&h)) {
        return respond(&mut conn, "403 Forbidden", "text/plain", "wrong Host\n");
    }
    let path = path.split('?').next().unwrap_or("");
    if method == "POST" && path == "/harness" {
        // Any site the owner visits can post to 127.0.0.1: only this page may write the choice.
        if !origin.is_some_and(|o| allowed.iter().any(|h| o == format!("http://{h}"))) {
            return respond(&mut conn, "403 Forbidden", "text/plain", "wrong Origin\n");
        }
        if length > 256 * 1024 {
            return respond(&mut conn, "413 Content Too Large", "text/plain", "");
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body)?;
        return match save_choice(hub, &body) {
            Ok(v) => respond(&mut conn, "200 OK", "application/json", &v.to_string()),
            // The reason names the config file: its path goes to the page like any other.
            Err(e) => respond(
                &mut conn,
                "422 Unprocessable Content",
                "text/plain",
                &hub.home.hide(&e),
            ),
        };
    }
    if method != "GET" {
        return respond(&mut conn, "405 Method Not Allowed", "text/plain", "");
    }
    match path {
        "/" => respond(&mut conn, "200 OK", "text/html; charset=utf-8", PAGE),
        "/favicon.svg" => respond(&mut conn, "200 OK", "image/svg+xml", ICON),
        "/events" => stream(conn, hub),
        _ => respond(&mut conn, "404 Not Found", "text/plain", "not found\n"),
    }
}

/// The owner's choice from the page, `{"core": [...]}`, written into the
/// `[harness]` table of `harnesswatch.toml` and told to every open page.
fn save_choice(hub: &Hub, body: &[u8]) -> Result<Value, String> {
    let v: Value = serde_json::from_slice(body).map_err(|e| format!("not JSON: {e}\n"))?;
    let list = v["core"]
        .as_array()
        .ok_or("core: a list of part ids is expected\n")?;
    if list.len() > 2000 {
        return Err("core: too many ids\n".into());
    }
    let mut core: Vec<String> = Vec::new();
    for id in list {
        match id.as_str().filter(|id| rules::is_part_id(id)) {
            Some(id) if !core.iter().any(|x| x == id) => core.push(id.into()),
            Some(_) => {}
            None => return Err(format!("core: {id} is not a part id\n")),
        }
    }
    let file = &hub.rules_file;
    let text = match std::fs::read_to_string(file) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{}: {e}\n", file.display())),
    };
    let new = rules::set_harness(&text, &core);
    // Never leave a file the next run cannot read.
    RuleSet::from_toml(&new).map_err(|e| format!("{}: {e}\n", file.display()))?;
    let tmp = file.with_extension("toml.tmp");
    std::fs::write(&tmp, &new)
        .and_then(|()| std::fs::rename(&tmp, file))
        .map_err(|e| format!("{}: {e}\n", file.display()))?;
    let msg = json!({ "t": "harness", "core": core });
    hub.state.lock().expect("hub lock").core = Some(core);
    hub.tell(&msg);
    Ok(msg)
}

fn respond(conn: &mut TcpStream, status: &str, ty: &str, body: &str) -> io::Result<()> {
    write!(
        conn,
        "HTTP/1.1 {status}\r\nContent-Type: {ty}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'self'; \
         script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )
}

/// One page: the init message (fixed nodes and the backlog), then every new event.
fn stream(mut conn: TcpStream, hub: &Hub) -> io::Result<()> {
    let (tx, rx) = mpsc::channel::<Arc<str>>();
    let init = {
        let mut st = hub.state.lock().expect("hub lock");
        st.clients.push(tx);
        let mut head = hub.head.clone();
        let backlog: Vec<Value> = st
            .backlog
            .iter()
            .filter_map(|m| serde_json::from_str::<Value>(m).ok())
            .collect();
        head["backlog"] = Value::Array(backlog);
        head["findings"] = st
            .findings
            .iter()
            .filter_map(|m| serde_json::from_str::<Value>(m).ok())
            .collect();
        head["stats"] = st.stats.clone().unwrap_or(Value::Null);
        head["core"] = json!(st.core);
        hub.home.hide(&head.to_string()).into_owned()
    };
    write!(
        conn,
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\nConnection: keep-alive\r\n\r\n\
         retry: 2000\nevent: init\ndata: {init}\n\n"
    )?;
    conn.flush()?;
    loop {
        match rx.recv_timeout(Duration::from_secs(15)) {
            Ok(msg) => write!(conn, "data: {msg}\n\n")?,
            Err(RecvTimeoutError::Timeout) => write!(conn, ": ping\n\n")?,
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        }
        conn.flush()?;
    }
}

// ---------------------------------------------------------------- tail

/// One log file read up to `offset`; a line still being written waits in `partial`.
struct Tail {
    src: Source,
    parser: Box<dyn LineParser + Send>,
    offset: u64,
    line_no: usize,
    partial: Vec<u8>,
}

impl Tail {
    fn read_new(&mut self, out: &mut Vec<Event>) -> io::Result<()> {
        let mut f = File::open(&self.src.path)?;
        let len = f.metadata()?.len();
        if len < self.offset {
            // Rewritten from scratch: read it again.
            self.offset = 0;
            self.line_no = 0;
            self.partial.clear();
        }
        if len == self.offset {
            return Ok(());
        }
        f.seek(SeekFrom::Start(self.offset))?;
        let mut buf = std::mem::take(&mut self.partial);
        let n = f.take(len - self.offset).read_to_end(&mut buf)?;
        self.offset += n as u64;
        let mut stats = LineStats::default();
        let mut rest = &buf[..];
        while let Some(i) = rest.iter().position(|b| *b == b'\n') {
            self.line_no += 1;
            let line = String::from_utf8_lossy(&rest[..i]);
            self.parser
                .line(&self.src, self.line_no, line.trim_end(), out, &mut stats);
            rest = &rest[i + 1..];
        }
        self.partial = rest.to_vec();
        Ok(())
    }
}

struct Tailer {
    root: Option<PathBuf>,
    from: Option<String>,
    home: PathBuf,
    project: Option<String>,
    since_ms: i64,
    tails: HashMap<PathBuf, Tail>,
    detector: Detector,
    nodes: Nodes,
    summary: Summary,
}

impl Tailer {
    fn new(cfg: &Config, nodes: Nodes) -> Self {
        Tailer {
            root: cfg.root.clone(),
            from: cfg.from.clone(),
            home: cfg.home.clone(),
            project: cfg.project.clone(),
            since_ms: cfg.since_ms,
            tails: HashMap::new(),
            detector: Detector::with_rules(cfg.rules.clone()),
            nodes,
            summary: Summary::default(),
        }
    }

    fn sessions(&self) -> usize {
        self.summary.sessions.len()
    }

    fn discover(&mut self) {
        let Ok(found) = adapters::discover(
            self.from.as_deref(),
            self.root.as_deref(),
            &self.home,
            self.project.as_deref(),
            Some(self.since_ms),
        ) else {
            return;
        };
        for src in found.sources {
            if self.tails.contains_key(&src.path) {
                continue;
            }
            // Tailing needs a log that grows by lines: a database (OpenCode) or a document
            // rewritten whole (legacy Gemini `.json`) is for `scan` only.
            if src.path.extension().is_some_and(|x| x == "json") {
                continue;
            }
            let Some(parser) = adapters::parser(src.harness) else {
                continue;
            };
            if let Some(t) = &src.agent_type {
                self.nodes.agent_types.insert(src.agent.clone(), t.clone());
            }
            self.tails.insert(
                src.path.clone(),
                Tail {
                    src,
                    parser,
                    offset: 0,
                    line_no: 0,
                    partial: Vec::new(),
                },
            );
        }
    }

    /// Reads what was written since the last poll, in time order across files.
    fn poll(&mut self) -> Vec<Event> {
        let mut events = Vec::new();
        for t in self.tails.values_mut() {
            let _ = t.read_new(&mut events);
        }
        events.retain(|e| e.ts >= self.since_ms);
        events.sort_by_key(|e| e.ts);
        events
    }

    fn publish(&mut self, hub: &Hub, events: Vec<Event>) -> usize {
        let mut sent = 0;
        for e in events {
            self.detector.feed(&e);
            let wall = self.nodes.wall_event(&e);
            let (name, _) = self.nodes.agent_name(&e);
            let project = self.nodes.project(&e);
            self.summary.note(&e, wall.as_ref(), project, name);
            if let Some(v) = wall {
                hub.broadcast(v.to_string());
                sent += 1;
            }
            for h in self.detector.drain_live() {
                hub.finding(finding(&h).to_string());
            }
        }
        sent
    }

    /// The backlog: everything since `since_ms`, checked by the detector, kept for new pages.
    fn start(&mut self, hub: &Hub, now: i64) -> usize {
        self.discover();
        let events = self.poll();
        let n = self.publish(hub, events);
        self.detector.tick(now);
        for h in self.detector.drain_live() {
            hub.finding(finding(&h).to_string());
        }
        hub.stats(self.summary.json(now));
        n
    }

    fn follow(&mut self, hub: &Hub, now_ms: impl Fn() -> i64) -> u8 {
        let (mut found, mut ticked) = (Instant::now(), Instant::now());
        let (mut stated, mut dirty) = (Instant::now(), false);
        loop {
            thread::sleep(POLL);
            if found.elapsed() >= REDISCOVER {
                self.discover();
                found = Instant::now();
            }
            let events = self.poll();
            dirty |= !events.is_empty();
            self.publish(hub, events);
            if ticked.elapsed() >= TICK {
                self.detector.tick(now_ms());
                for h in self.detector.drain_live() {
                    hub.finding(finding(&h).to_string());
                }
                ticked = Instant::now();
                // Live counts go stale with time alone, so the summary goes out on every tick.
                dirty = true;
            }
            if dirty && stated.elapsed() >= STATS_EVERY {
                hub.stats(self.summary.json(now_ms()));
                (stated, dirty) = (Instant::now(), false);
            }
        }
    }
}

fn finding(h: &LiveHit) -> Value {
    json!({
        "t": "finding",
        "ts": h.ex.ts,
        "agent": h.ex.agent,
        "session": h.ex.session,
        "rule": h.rule,
        "class": h.class,
        "severity": h.severity,
        "title": clip(&h.title, TEXT_MAX),
        "count": h.count,
        "text": clip(&h.ex.quote, TEXT_MAX),
        "ref": home_as_tilde(&h.ex.raw_ref),
    })
}

/// What each rule means, why it matters and what to change: the page shows it under a finding.
fn rule_info(rules: &RuleSet) -> Value {
    let mut out = serde_json::Map::new();
    for r in harnesswatch_core::detect::RULES {
        out.insert(
            r.id.into(),
            json!({ "what": r.what, "why": r.why, "fix": r.fix, "severity": r.severity }),
        );
    }
    for c in &rules.custom {
        out.insert(
            format!("rules.{}", c.id),
            json!({ "what": c.message, "why": c.message, "fix": c.fix, "severity": c.severity }),
        );
    }
    Value::Object(out)
}

/// A path as the page shows it: the home dir as `~`, so a screenshot does not carry the user name.
fn home_as_tilde(path: &str) -> String {
    match harnesswatch_core::home_dir().map(|h| h.display().to_string()) {
        Some(home) if path.starts_with(&home) => format!("~{}", &path[home.len()..]),
        _ => path.to_string(),
    }
}

// ---------------------------------------------------------------- summary

/// Every session in the window, for the page's two views: "now" takes the sessions active in the
/// last hour, "past" all of them, and both count the same way from this list. Kept here, not in
/// the page, because the page's event backlog is capped and these counts are not.
#[derive(Default)]
struct Summary {
    sessions: HashMap<String, SessionStat>,
}

#[derive(Default)]
struct SessionStat {
    name: String,
    project: String,
    plabel: String,
    pzone: &'static str,
    harness: String,
    first: i64,
    last: i64,
    calls: u64,
    prompts: u64,
    subagents: HashSet<String>,
    /// error class → failed tool results.
    errors: BTreeMap<String, u64>,
    /// node → (uses, failures).
    nodes: BTreeMap<String, (u64, u64)>,
    /// project → node → (uses, failures): what was called while working in that project.
    by: BTreeMap<String, BTreeMap<String, (u64, u64)>>,
    /// (from node, to node) → times an agent's next call was on another node. An agent starts
    /// on the session's project.
    moves: HashMap<(String, String), u64>,
    /// agent → the node of its last call.
    at: HashMap<String, String>,
}

/// The most-walked moves a session sends to the page.
const MOVES_KEPT: usize = 40;

impl Summary {
    fn note(
        &mut self,
        e: &Event,
        wall: Option<&Value>,
        project: (String, String, &'static str),
        name: String,
    ) {
        let s = self.sessions.entry(e.session.clone()).or_insert_with(|| {
            let (project, plabel, pzone) = project.clone();
            SessionStat {
                project,
                plabel,
                pzone,
                harness: e.harness.clone(),
                first: e.ts,
                last: e.ts,
                ..Default::default()
            }
        });
        if e.parent.is_none() && (s.name.is_empty() || s.project != project.0) {
            s.name = name;
            (s.project, s.plabel, s.pzone) = project;
        } else if e.parent.is_some() {
            s.subagents.insert(e.agent.clone());
        }
        s.first = s.first.min(e.ts);
        s.last = s.last.max(e.ts);
        match e.kind {
            Kind::ToolCall => s.calls += 1,
            Kind::Prompt => s.prompts += 1,
            Kind::ToolResult => {
                if let Some(err) = e.error {
                    let k = serde_json::to_value(err)
                        .ok()
                        .and_then(|v| v.as_str().map(String::from))
                        .unwrap_or_else(|| "other".into());
                    *s.errors.entry(k).or_default() += 1;
                }
            }
            _ => {}
        }
        let Some(v) = wall else { return };
        let Some(id) = v["node"].as_str().filter(|id| !id.is_empty()) else {
            return;
        };
        let failed = v.get("err").is_some_and(|x| !x.is_null());
        if v["t"] == "tool" {
            let from = s.at.insert(e.agent.clone(), id.to_string());
            let from = from.unwrap_or_else(|| s.project.clone());
            if from != id {
                *s.moves.entry((from, id.to_string())).or_default() += 1;
            }
        }
        let (used, broke) = match v["t"].as_str() {
            Some("tool" | "prompt") => (1, 0),
            Some("hook") => (1, failed as u64),
            Some("error") => (0, 1),
            _ => (0, 0),
        };
        let n = s.nodes.entry(id.to_string()).or_default();
        n.0 += used;
        n.1 += broke;
        if let Some(p) = v["in"].as_str().filter(|p| !p.is_empty()) {
            // Skills called in no project just before this: they were called for this project.
            if let (Some(from), Some(skills)) =
                (v["carry"]["from"].as_str(), v["carry"]["nodes"].as_array())
            {
                for skill in skills.iter().filter_map(Value::as_str) {
                    if let Some(there) = s.by.get_mut(from) {
                        if let Some(n) = there.get_mut(skill).filter(|n| n.0 > 0) {
                            n.0 -= 1;
                            if *n == (0, 0) {
                                there.remove(skill);
                            }
                            if there.is_empty() {
                                s.by.remove(from);
                            }
                            s.by.entry(p.to_string())
                                .or_default()
                                .entry(skill.to_string())
                                .or_default()
                                .0 += 1;
                        }
                    }
                }
            }
            let n =
                s.by.entry(p.to_string())
                    .or_default()
                    .entry(id.to_string())
                    .or_default();
            n.0 += used;
            n.1 += broke;
        }
    }

    fn json(&self, now: i64) -> Value {
        let mut list: Vec<(&String, &SessionStat)> = self.sessions.iter().collect();
        list.sort_by_key(|(_, s)| std::cmp::Reverse(s.last));
        let sessions: Vec<Value> = list
            .into_iter()
            .map(|(id, s)| {
                let mut moves: Vec<(&(String, String), &u64)> = s.moves.iter().collect();
                moves.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
                let moves: Vec<Value> = moves
                    .into_iter()
                    .take(MOVES_KEPT)
                    .map(|((a, b), n)| json!([a, b, n]))
                    .collect();
                json!({
                    "id": id,
                    "name": s.name,
                    "project": s.project,
                    "plabel": s.plabel,
                    "pzone": s.pzone,
                    "harness": s.harness,
                    "first": s.first,
                    "last": s.last,
                    "calls": s.calls,
                    "prompts": s.prompts,
                    "subagents": s.subagents.len(),
                    "errors": s.errors,
                    "nodes": s.nodes,
                    "by": s.by,
                    "moves": moves,
                })
            })
            .collect();
        json!({ "t": "stats", "now": now, "sessions": sessions })
    }
}

// ---------------------------------------------------------------- nodes

/// Puts events on the wall's nodes: the harness parts from the inventory, the repos under the
/// harness dir, and the delivery path (verify, git, CI).
struct Nodes {
    rules: RuleSet,
    /// The harness dir as targets spell it: absolute, and with the home dir as `~`.
    roots: Vec<String>,
    harness_name: String,
    /// The harness dir as Claude Code names its project dir (`/a/b.c` → `-a-b-c`).
    harness_key: String,
    /// The dirs above the harness dir, nearest first and up to the home dir, spelled the same
    /// way: what a project outside the harness is named against.
    above: Vec<String>,
    agent_types: HashMap<String, String>,
    /// The projects under the harness dir (its first-level folders that hold a repo).
    projects: Vec<String>,
    /// call id → (node id, label, zone, kind), so a failed result lights the node of its call.
    calls: HashMap<String, (String, String, &'static str, &'static str)>,
    /// agent → the project it works in: where its session started, then the project of its last
    /// edit or command that names a path. A read elsewhere does not move it.
    at: HashMap<String, String>,
    /// call id → the project the call was made in, for its result.
    call_in: HashMap<String, String>,
    /// agent → the skills it called from the harness dir, in no project, since the last prompt.
    /// A skill is started there and then worked on in a project: the first edit or command in
    /// one, by the agent or a subagent of it, takes these skills along (`carry`).
    unplaced: HashMap<String, Vec<String>>,
}

fn ci_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:^|[\s;&|(])(?:gh|glab)\s+(?:ci|run|pr|mr|pipeline|workflow)\b")
            .expect("valid")
    })
}

fn bare(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

impl Nodes {
    fn new(cfg: &Config) -> Self {
        let harness = cfg.harness.clone();
        let harness_key: String = harness
            .display()
            .to_string()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let abs = harness.display().to_string();
        let mut roots = vec![abs.clone()];
        let home = harnesswatch_core::home_dir().map(|h| h.display().to_string());
        if let Some(home) = &home {
            if let Some(rest) = abs.strip_prefix(home.as_str()) {
                roots.push(format!("~{rest}"));
            }
        }
        let mut above = Vec::new();
        for dir in harness.ancestors().skip(1) {
            if dir.parent().is_none() {
                break;
            }
            let dir = dir.display().to_string();
            above.push(key(&dir));
            if home.as_deref() == Some(dir.as_str()) {
                break;
            }
        }
        if let Some(home) = home.map(|h| key(&h)) {
            if !above.contains(&home) {
                above.push(home);
            }
        }
        Nodes {
            rules: cfg.rules.clone(),
            roots,
            harness_name: harness
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "harness".into()),
            harness_key,
            above,
            agent_types: HashMap::new(),
            projects: projects_in(&cfg.harness),
            calls: HashMap::new(),
            at: HashMap::new(),
            call_in: HashMap::new(),
            unplaced: HashMap::new(),
        }
    }

    /// Nodes shown before any event: the delivery path and everything the harness defines.
    fn fixed(&self, inv: &Inventory) -> Vec<Value> {
        let mut out = vec![
            node("you", "prompts", "you"),
            node("gate", "verify", "ship"),
            node("git", "git", "ship"),
            node("ci", "CI", "ship"),
            node(
                &format!("repo:{}", self.harness_name),
                // Work in the harness folder itself (on its instructions, skills, notes) is no
                // project: the page gives it a zone of its own, under the folder's name.
                &format!("{}/", self.harness_name),
                "self",
            ),
        ];
        for p in &self.projects {
            out.push(node(&format!("repo:{p}"), p, "projects"));
        }
        out.push(node("shell", "shell", "tools"));
        out.push(node("files", "files outside", "tools"));
        out.push(node("web", "web", "tools"));
        out.push(node("other", "other tools", "tools"));
        let mut seen = HashSet::new();
        for it in &inv.items {
            let (id, label, zone) = match it.kind {
                ItemKind::Skill => (
                    format!("skill:{}", bare(&it.name)),
                    it.name.clone(),
                    "skills",
                ),
                ItemKind::Command => (
                    format!("skill:{}", bare(&it.name)),
                    format!("/{}", it.name),
                    "skills",
                ),
                ItemKind::Agent => (format!("agent:{}", it.name), it.name.clone(), "agents"),
                ItemKind::Mcp => (format!("mcp:{}", it.name), it.name.clone(), "mcp"),
                ItemKind::Hook => {
                    let ev = it.event.clone().unwrap_or_else(|| "hook".into());
                    (format!("hook:{ev}"), ev, "hooks")
                }
            };
            if seen.insert(id.clone()) {
                let mut n = node(&id, &label, zone);
                n["src"] = home_as_tilde(&it.source).into();
                // Defined in the harness folder itself: the page ticks it when it asks what
                // the harness is.
                n["own"] = (it.scope == Scope::Project).into();
                out.push(n);
            }
        }
        out
    }

    fn agent_name(&self, e: &Event) -> (String, bool) {
        if e.parent.is_some() {
            let t = self
                .agent_types
                .get(&e.agent)
                .cloned()
                .unwrap_or_else(|| "subagent".into());
            return (t, true);
        }
        let (_, project, _) = self.project(e);
        let short: String = e.session.chars().take(4).collect();
        (format!("{project} · {short}"), false)
    }

    /// The card a session belongs on: a project under the harness, or one outside it.
    fn project(&self, e: &Event) -> (String, String, &'static str) {
        match e.project.strip_prefix(&self.harness_key) {
            Some("") => (
                format!("repo:{}", self.harness_name),
                self.harness_name.clone(),
                "self",
            ),
            // `-w-productive` only starts like `-w-product`: it is not under it.
            Some(rest) if rest.starts_with('-') => {
                let rest = rest.trim_start_matches('-');
                // `-w-product-mobile-backend` is the `mobile` project, not a new one.
                let name = self
                    .projects
                    .iter()
                    .filter(|p| {
                        let k = key(p);
                        rest == k || rest.starts_with(&format!("{k}-"))
                    })
                    .max_by_key(|p| p.len())
                    .cloned()
                    .unwrap_or_else(|| rest.to_string());
                (format!("repo:{name}"), name, "projects")
            }
            _ => {
                let name = self.outside(&e.project);
                (format!("out:{name}"), name, "outside")
            }
        }
    }

    /// The name of a project the harness does not wrap. Its key is its dir with every separator
    /// turned to a dash, so the dir cannot be read back: the name is what is left after the
    /// nearest dir it shares with the harness. Temp dirs and a hidden dir of the home (`~/.t3`)
    /// get one card each, whatever is under them.
    fn outside(&self, project: &str) -> String {
        const TEMP: [&str; 4] = ["-private-tmp", "-private-var", "-var-folders", "-tmp"];
        if TEMP
            .iter()
            .any(|t| project == *t || project.starts_with(&format!("{t}-")))
        {
            return "temp dirs".into();
        }
        for dir in &self.above {
            let Some(rest) = project
                .strip_prefix(dir.as_str())
                .and_then(|r| r.strip_prefix('-'))
            else {
                continue;
            };
            let name = match rest.strip_prefix('-') {
                Some(hidden) => format!(".{}", hidden.split('-').next().unwrap_or(hidden)),
                None => rest.to_string(),
            };
            if name.len() > 1 {
                return name;
            }
        }
        project
            .rsplit('-')
            .find(|s| !s.is_empty())
            .unwrap_or(project)
            .to_string()
    }

    /// The repo node for a path under the harness dir: its first component.
    fn place(&self, target: &str) -> Option<(String, String)> {
        let quotes = |c| matches!(c, '"' | '\'' | '(' | ')' | ';' | ',' | '&' | '|');
        for word in target.split_whitespace() {
            let w = word.trim_matches(quotes);
            // `DIR=/path cmd` and `--dir=/path` name the path after the `=`.
            let assigned = w.split_once('=').map(|(_, v)| v.trim_matches(quotes));
            let Some(rest) = [Some(w), assigned].into_iter().flatten().find_map(|w| {
                self.roots.iter().find_map(|r| {
                    let rest = w.strip_prefix(r.as_str())?;
                    if rest.is_empty() {
                        Some(rest)
                    } else {
                        rest.strip_prefix(['/', '\\'])
                    }
                })
            }) else {
                continue;
            };
            // `dir/…` or a bare `dir` is that project; the harness's own files (`CLAUDE.md`,
            // `.claude/`, `notes/`) are the harness root.
            let first = rest.split(['/', '\\']).next().unwrap_or("");
            let known = if self.projects.is_empty() {
                !first.is_empty() && (rest.contains(['/', '\\']) || !first.contains('.'))
            } else {
                self.projects.iter().any(|p| p == first)
            };
            let name = if known {
                first.to_string()
            } else {
                self.harness_name.clone()
            };
            return Some((format!("repo:{name}"), name));
        }
        None
    }

    fn tool_node(&self, tool: &str, target: &str) -> (String, String, &'static str, &'static str) {
        // A path under the harness lands on its project; anything else on the tool.
        let tools_or = |fallback: (&str, &str), kind| match self.place(target) {
            Some((id, label)) => (id, label, "projects", kind),
            None => (fallback.0.into(), fallback.1.into(), "tools", kind),
        };
        if let Some(rest) = tool.strip_prefix("mcp__") {
            let server = rest.split("__").next().unwrap_or(rest);
            return (format!("mcp:{server}"), server.into(), "mcp", "act");
        }
        match tool {
            "Bash" | "PowerShell" => {
                let words = shell_words(target);
                if self.rules.commit.is_match(&words) || self.rules.bypass.is_match(&words) {
                    ("git".into(), "git".into(), "ship", "run")
                } else if self.rules.verify.is_match(&words) {
                    ("gate".into(), "verify".into(), "ship", "run")
                } else if ci_re().is_match(&words) {
                    ("ci".into(), "CI".into(), "ship", "run")
                } else {
                    tools_or(("shell", "shell"), "run")
                }
            }
            "Edit" | "Write" | "MultiEdit" | "NotebookEdit" => {
                tools_or(("files", "files outside"), "edit")
            }
            "Read" | "Glob" | "Grep" | "LS" => tools_or(("files", "files outside"), "read"),
            "WebFetch" | "WebSearch" => ("web".into(), "web".into(), "tools", "read"),
            _ => ("other".into(), "other tools".into(), "tools", "act"),
        }
    }

    /// The node of work in the harness dir itself, in none of its projects.
    fn root_id(&self) -> String {
        format!("repo:{}", self.harness_name)
    }

    /// The page's view of an event, or `None` for what the wall does not draw.
    fn wall_event(&mut self, e: &Event) -> Option<Value> {
        let (name, sub) = self.agent_name(e);
        let target = e.target.clone().unwrap_or_default();
        let tool = e.tool.clone().unwrap_or_default();
        let mut v = json!({
            "ts": e.ts,
            "agent": e.agent,
            "parent": e.parent,
            "session": e.session,
            "name": name,
            "sub": sub,
        });
        let (pid, plabel, pzone) = self.project(e);
        // The project this event belongs to: the one its path names, else where the agent works.
        let works_in = self
            .at
            .get(&e.agent)
            .or_else(|| e.parent.as_ref().and_then(|p| self.at.get(p)))
            .cloned()
            .unwrap_or_else(|| pid.clone());
        let mut event_in = works_in.clone();
        if e.kind == Kind::ToolCall {
            if let Some((id, _)) = self.place(&target) {
                event_in = id;
            }
        }
        if let (Kind::ToolResult, Some(cid)) = (e.kind, &e.call_id) {
            if let Some(p) = self.call_in.remove(cid) {
                event_in = p;
            }
        } else if let Some(cid) = &e.call_id {
            if self.call_in.len() > 50_000 {
                self.call_in.clear();
            }
            self.call_in.insert(cid.clone(), event_in.clone());
        }
        self.at.entry(e.agent.clone()).or_insert(works_in);
        v["project"] = pid.into();
        v["plabel"] = plabel.into();
        v["pzone"] = pzone.into();
        v["in"] = event_in.clone().into();
        let (t, node_id, label, zone, kind) = match e.kind {
            Kind::ToolCall => {
                if matches!(tool.as_str(), "Skill" | "Agent" | "Task") {
                    return None;
                }
                let (id, label, zone, kind) = self.tool_node(&tool, &target);
                // An edit or a command in another project moves the agent there.
                if matches!(kind, "edit" | "run") {
                    let root = self.root_id();
                    if event_in != root {
                        let owner = [Some(&e.agent), e.parent.as_ref()]
                            .into_iter()
                            .flatten()
                            .find(|a| self.unplaced.contains_key(*a))
                            .cloned();
                        if let Some(skills) = owner.and_then(|a| self.unplaced.remove(&a)) {
                            v["carry"] = json!({ "from": root, "nodes": skills });
                        }
                    }
                    self.at.insert(e.agent.clone(), event_in);
                }
                if let Some(cid) = &e.call_id {
                    if self.calls.len() > 50_000 {
                        self.calls.clear();
                    }
                    self.calls
                        .insert(cid.clone(), (id.clone(), label.clone(), zone, kind));
                }
                ("tool", id, label, zone, kind)
            }
            Kind::Skill => {
                let id = format!("skill:{}", bare(&target));
                if event_in == self.root_id() {
                    self.unplaced
                        .entry(e.agent.clone())
                        .or_default()
                        .push(id.clone());
                }
                if let Some(cid) = &e.call_id {
                    self.calls
                        .insert(cid.clone(), (id.clone(), target.clone(), "skills", "act"));
                }
                ("tool", id, target.clone(), "skills", "act")
            }
            Kind::Subagent => {
                let id = format!("agent:{target}");
                if let Some(cid) = &e.call_id {
                    self.calls
                        .insert(cid.clone(), (id.clone(), target.clone(), "agents", "spawn"));
                }
                ("tool", id, target.clone(), "agents", "spawn")
            }
            Kind::ToolResult => {
                e.error?;
                let (id, label, zone, kind) = e
                    .call_id
                    .as_ref()
                    .and_then(|c| self.calls.get(c).cloned())
                    .unwrap_or_else(|| ("other".into(), "other tools".into(), "tools", "act"));
                ("error", id, label, zone, kind)
            }
            Kind::Hook => {
                let ev = if tool.is_empty() {
                    "hook".to_string()
                } else {
                    tool.clone()
                };
                ("hook", format!("hook:{ev}"), ev, "hooks", "act")
            }
            Kind::Prompt => {
                // A new turn: what the last one called in no project stays there.
                self.unplaced.remove(&e.agent);
                ("prompt", "you".into(), "prompts".into(), "you", "act")
            }
            Kind::Say => ("say", String::new(), String::new(), "", "act"),
            Kind::Compact => ("compact", String::new(), String::new(), "", "act"),
        };
        v["t"] = t.into();
        v["tool"] = (if e.kind == Kind::Skill {
            "Skill".into()
        } else {
            tool
        })
        .into();
        v["kind"] = kind.into();
        v["node"] = node_id.into();
        v["nlabel"] = label.into();
        v["nzone"] = zone.into();
        v["text"] = clip(&target, TEXT_MAX).into();
        v["id"] = e.call_id.clone().into();
        if let Some(err) = e.error {
            v["err"] = serde_json::to_value(err).unwrap_or(Value::Null);
        }
        Some(v)
    }
}

/// A path as Claude Code spells it in a project dir name: every other character becomes `-`.
fn key(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

/// First-level folders of the harness dir that hold a project, at their top or one level down
/// (`mobile/backend`): a repo, agent instructions or a build manifest.
fn projects_in(dir: &Path) -> Vec<String> {
    const MARKS: [&str; 8] = [
        ".git",
        "AGENTS.md",
        "CLAUDE.md",
        "package.json",
        "Cargo.toml",
        "pyproject.toml",
        "go.mod",
        "Makefile",
    ];
    let is_project = |d: &Path| MARKS.iter().any(|m| d.join(m).exists());
    let skip = |name: &str| {
        name.starts_with('.') || matches!(name, "node_modules" | "target" | "dist" | "build")
    };
    let dirs = |d: &Path| -> Vec<(String, PathBuf)> {
        std::fs::read_dir(d)
            .map(|r| {
                r.flatten()
                    .filter(|e| e.path().is_dir())
                    .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
                    .filter(|(n, _)| !skip(n))
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut out: Vec<String> = dirs(dir)
        .into_iter()
        .filter(|(_, p)| is_project(p) || dirs(p).iter().any(|(_, c)| is_project(c)))
        .map(|(n, _)| n)
        .collect();
    out.sort();
    out.truncate(40);
    out
}

fn node(id: &str, label: &str, zone: &str) -> Value {
    json!({ "id": id, "label": label, "zone": zone })
}

fn clip(s: &str, max: usize) -> String {
    let one: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() <= max {
        return one;
    }
    let mut out: String = one.chars().take(max - 1).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn nodes(harness: &str) -> Nodes {
        Nodes {
            rules: RuleSet::default(),
            roots: vec![harness.to_string(), "~/product".into()],
            harness_name: Path::new(harness)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into(),
            harness_key: harness.replace(['/', '.'], "-"),
            above: vec!["-w".into(), "-home-me".into()],
            agent_types: HashMap::new(),
            projects: vec!["billing".into(), "mobile".into(), "site".into()],
            calls: HashMap::new(),
            at: HashMap::new(),
            call_in: HashMap::new(),
            unplaced: HashMap::new(),
        }
    }

    #[test]
    fn events_land_on_harness_nodes() {
        let n = nodes("/w/product");
        let at = |tool: &str, target: &str| n.tool_node(tool, target).0;
        assert_eq!(at("Edit", "/w/product/site/app/x.py"), "repo:site");
        assert_eq!(
            at("Bash", "B=~/product/site echo hi; wc -l \"$B/x.py\""),
            "repo:site",
            "a path assigned to a variable is still a path"
        );
        assert_eq!(
            at("Bash", "tool --dir=\"/w/product/billing/app\""),
            "repo:billing"
        );
        assert_eq!(at("Read", "/w/product/CLAUDE.md"), "repo:product");
        assert_eq!(at("Read", "/etc/hosts"), "files");
        assert_eq!(
            at("Read", "~/product/billing/x.py"),
            "repo:billing",
            "home as ~"
        );
        assert_eq!(at("Bash", "cd /w/product/site && make verify"), "gate");
        assert_eq!(at("Bash", "git commit -m 'make verify later'"), "git");
        assert_eq!(at("Bash", "glab ci status"), "ci");
        assert_eq!(at("Bash", "ls /w/product/billing"), "repo:billing");
        let mut win = nodes("/w/product");
        win.roots = vec![r"C:\w\product".into()];
        assert_eq!(
            win.tool_node("Edit", r"C:\w\product\site\app\x.py").0,
            "repo:site",
            "a Windows path lands on its project too"
        );
        assert_eq!(
            win.tool_node("Read", r"C:\w\product\README.md").0,
            "repo:product"
        );
        assert_eq!(at("Bash", "ls"), "shell");
        assert_eq!(
            at("Read", "/w/product/notes/harnesswatch.md"),
            "repo:product",
            "the harness's own folders are the harness, not a project"
        );
        assert_eq!(at("Bash", "cd ~/product; ls"), "repo:product");
        assert_eq!(at("Bash", "ls /w/productive"), "shell");
        assert_eq!(at("mcp__semble__search", "x"), "mcp:semble");
        assert_eq!(at("TodoWrite", ""), "other");
    }

    #[test]
    fn agent_names_come_from_the_project_dir() {
        let n = nodes("/w/my.product");
        let mut e = Event {
            ts: 0,
            harness: "claude-code".into(),
            project: "-w-my-product-mobile-backend".into(),
            session: "9b687091".into(),
            agent: "9b687091".into(),
            parent: None,
            kind: Kind::Say,
            tool: None,
            target: None,
            call_id: None,
            error: None,
            sig: None,
            edit_old: None,
            edit_new: None,
            raw_ref: String::new(),
        };
        assert_eq!(
            n.agent_name(&e).0,
            "mobile · 9b68",
            "a session in a nested repo sits on its project"
        );
        e.project = "-w-my-product".into();
        assert_eq!(n.agent_name(&e).0, "my.product · 9b68");
        for (dir, name) in [
            ("-w-my-radar", "my-radar"),
            ("-w-my-productive", "my-productive"),
            ("-home-me-Documents-notes", "Documents-notes"),
            ("-home-me--t3-scratch-2026-12-19-ai-aeb80c1f", ".t3"),
            ("-private-var-folders-zz-T-title-1a2b", "temp dirs"),
            ("-srv-builds-site", "site"),
        ] {
            e.project = dir.into();
            assert_eq!(
                n.project(&e),
                (format!("out:{name}"), name.to_string(), "outside"),
                "a project outside the harness is named against the dirs they share"
            );
        }
        e.parent = Some("9b687091".into());
        e.agent = "a1".into();
        assert_eq!(n.agent_name(&e), ("subagent".into(), true));
    }

    #[test]
    fn the_summary_counts_each_session_and_the_nodes_it_used() {
        let mut n = nodes("/w/product");
        let mut sum = Summary::default();
        let call = Event {
            ts: 10,
            harness: "codex".into(),
            project: "-w-product-mobile-backend".into(),
            session: "s1".into(),
            agent: "s1".into(),
            parent: None,
            kind: Kind::ToolCall,
            tool: Some("Bash".into()),
            target: Some("make verify".into()),
            call_id: Some("c1".into()),
            error: None,
            sig: None,
            edit_old: None,
            edit_new: None,
            raw_ref: String::new(),
        };
        let fail = Event {
            ts: 20,
            kind: Kind::ToolResult,
            error: Some(harnesswatch_core::ErrorClass::Denied),
            ..call.clone()
        };
        let other = Event {
            session: "s2".into(),
            agent: "s2".into(),
            project: "-elsewhere-app".into(),
            ..call.clone()
        };
        let next = Event {
            ts: 15,
            target: Some("git commit -m x".into()),
            call_id: Some("c2".into()),
            ..call.clone()
        };
        // Work moves to site with an edit there; a read in billing does not move it.
        let step = |ts, kind, tool: &str, target: &str, id: &str| Event {
            ts,
            kind,
            tool: Some(tool.into()),
            target: Some(target.into()),
            call_id: Some(id.into()),
            ..call.clone()
        };
        let edit = step(16, Kind::ToolCall, "Edit", "/w/product/site/app.py", "c3");
        let read = step(17, Kind::ToolCall, "Read", "/w/product/billing/x.py", "c4");
        let skill = step(18, Kind::Skill, "Skill", "build-slice", "c5");
        for e in [&call, &next, &fail, &edit, &read, &skill, &other] {
            let v = n.wall_event(e);
            let (name, _) = n.agent_name(e);
            sum.note(e, v.as_ref(), n.project(e), name);
        }
        let j = sum.json(100);
        let s1 = j["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == "s1")
            .unwrap()
            .clone();
        assert_eq!(s1["project"], "repo:mobile");
        assert_eq!(
            (s1["first"].as_i64(), s1["last"].as_i64()),
            (Some(10), Some(20))
        );
        assert_eq!(s1["calls"], 4);
        assert_eq!(
            s1["by"]["repo:mobile"],
            json!({"gate": [1, 1], "git": [1, 0]}),
            "verify and its failure, the commit: made where the session started"
        );
        assert_eq!(
            s1["by"]["repo:site"],
            json!({"repo:site": [1, 0], "skill:build-slice": [1, 0]}),
            "the skill ran after the edit in site"
        );
        assert_eq!(s1["by"]["repo:billing"], json!({"repo:billing": [1, 0]}));
        assert_eq!(
            s1["moves"],
            json!([
                ["gate", "git", 1],
                ["git", "repo:site", 1],
                ["repo:billing", "skill:build-slice", 1],
                ["repo:mobile", "gate", 1],
                ["repo:site", "repo:billing", 1]
            ]),
            "from its project to verify, on to git, then through the other projects"
        );
        assert_eq!(s1["errors"]["denied"], 1);
        assert_eq!(s1["nodes"]["gate"], json!([1, 1]), "one use, one failure");
        assert_eq!(s1["harness"], "codex");
        let s2 = &j["sessions"][1];
        assert_eq!(
            (s2["project"].as_str(), s2["pzone"].as_str()),
            (Some("out:app"), Some("outside")),
            "a session outside the harness dir is marked as such"
        );
    }

    #[test]
    fn a_skill_called_in_no_project_goes_to_the_project_worked_on_next() {
        let mut n = nodes("/w/product");
        let mut sum = Summary::default();
        let step = |ts, agent: &str, kind, tool: &str, target: &str| Event {
            ts,
            harness: "claude-code".into(),
            project: "-w-product".into(),
            session: "s".into(),
            agent: agent.into(),
            parent: (agent != "s").then(|| "s".into()),
            kind,
            tool: Some(tool.into()),
            target: Some(target.into()),
            call_id: Some(format!("c{ts}")),
            error: None,
            sig: None,
            edit_old: None,
            edit_new: None,
            raw_ref: String::new(),
        };
        let events = [
            // A brief for site: the skill starts in the harness dir, the work is in site.
            step(1, "s", Kind::Skill, "slash", "product-brief"),
            step(2, "s", Kind::ToolCall, "Read", "/w/product/billing/x.py"),
            step(3, "s", Kind::ToolCall, "Edit", "/w/product/CLAUDE.md"),
            step(
                4,
                "s",
                Kind::ToolCall,
                "Write",
                "/w/product/site/docs/brief.md",
            ),
            // The next turn's skill stays in no project: nothing was worked on after it.
            step(5, "s", Kind::Prompt, "", "now the harness"),
            step(6, "s", Kind::ToolCall, "Edit", "/w/product/notes/x.md"),
            step(7, "s", Kind::Skill, "Skill", "repo-init"),
            step(8, "s", Kind::Prompt, "", "and billing"),
            step(9, "s", Kind::ToolCall, "Edit", "/w/product/billing/x.py"),
            // A subagent's edit places the skill its parent called.
            step(10, "s", Kind::Prompt, "", "plan it"),
            step(11, "s", Kind::ToolCall, "Edit", "/w/product/notes/y.md"),
            step(12, "s", Kind::Skill, "Skill", "plan-tasks"),
            step(13, "a1", Kind::ToolCall, "Edit", "/w/product/mobile/a.py"),
        ];
        for e in &events {
            let v = n.wall_event(e);
            let (name, _) = n.agent_name(e);
            sum.note(e, v.as_ref(), n.project(e), name);
        }
        let s = &sum.json(100)["sessions"][0];
        assert_eq!(
            s["by"]["repo:site"]["skill:product-brief"],
            json!([1, 0]),
            "a read elsewhere and an edit in the harness dir do not place it: {}",
            s["by"]
        );
        assert_eq!(s["by"]["repo:product"]["skill:repo-init"], json!([1, 0]));
        assert_eq!(s["by"]["repo:mobile"]["skill:plan-tasks"], json!([1, 0]));
        assert!(s["by"]["repo:product"].get("skill:product-brief").is_none());
        assert!(s["by"]["repo:product"].get("skill:plan-tasks").is_none());
        assert_eq!(s["nodes"]["skill:product-brief"], json!([1, 0]));
    }

    #[test]
    fn a_failed_result_lights_the_node_of_its_call() {
        let mut n = nodes("/w/product");
        let call = Event {
            ts: 1,
            harness: "claude-code".into(),
            project: "-w-product".into(),
            session: "s".into(),
            agent: "s".into(),
            parent: None,
            kind: Kind::ToolCall,
            tool: Some("Bash".into()),
            target: Some("make verify".into()),
            call_id: Some("c1".into()),
            error: None,
            sig: None,
            edit_old: None,
            edit_new: None,
            raw_ref: String::new(),
        };
        n.wall_event(&call).unwrap();
        let fail = Event {
            kind: Kind::ToolResult,
            tool: None,
            target: Some("exit 2".into()),
            error: Some(harnesswatch_core::ErrorClass::Other),
            ..call.clone()
        };
        let v = n.wall_event(&fail).unwrap();
        assert_eq!(
            (v["t"].as_str(), v["node"].as_str()),
            (Some("error"), Some("gate"))
        );
        let ok = Event {
            error: None,
            ..fail
        };
        assert!(
            n.wall_event(&ok).is_none(),
            "successful results are not drawn"
        );
    }
}
