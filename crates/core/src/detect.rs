//! Detectors: events in, findings out. Pure and incremental, so `scan` (a whole period read from
//! the start) and `watch` (the live tail) run the same code.
//!
//! Each detector records hits; `finish` groups hits by rule and key (the same denial in ten
//! sessions is one finding with count 10) and drops groups under the rule's threshold.

use crate::event::{ErrorClass, Event, Kind};
use crate::inventory::{Inventory, ItemKind, Scope};
use crate::rules::{is_code_path, shell_words, RuleSet};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    Rules,
    Errors,
    Loops,
    Dead,
}

impl Class {
    pub const ALL: [Class; 4] = [Class::Rules, Class::Errors, Class::Loops, Class::Dead];
    pub fn label(self) -> &'static str {
        match self {
            Class::Rules => "rule violations",
            Class::Errors => "errors and refusals",
            Class::Loops => "loops and idle work",
            Class::Dead => "dead harness",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Warn,
    Note,
}

pub struct Rule {
    pub id: &'static str,
    pub class: Class,
    pub severity: Severity,
    /// A group becomes a finding at this many hits.
    pub min: u64,
    pub what: &'static str,
    pub why: &'static str,
    pub fix: &'static str,
}

pub const RULES: &[Rule] = &[
    Rule {
        id: "rules.commit_unasked",
        class: Class::Rules,
        // A keyword list cannot prove a request was absent in every language: unconfirmed until
        // --deep reads the turn.
        severity: Severity::Note,
        min: 1,
        what: "git commit or push with no request for it found in the session (unconfirmed without --deep)",
        why: "This harness says the agent does not commit on its own; no prompt in the session matched the request words, so the commit may ship work nobody reviewed.",
        fix: "Read the turn. If the request was there in other words, add them to `builtin.ask`; if not, enforce the rule with a PreToolUse hook on `git commit`.",
    },
    Rule {
        id: "rules.unverified_turn",
        class: Class::Rules,
        severity: Severity::Warn,
        min: 1,
        what: "A turn ended with code edits and no verify run after the last edit",
        why: "The agent handed back work it never checked: \"done\" without evidence.",
        fix: "Name the verify command in the instructions and require it before reporting; set `builtin.verify` if yours is not detected.",
    },
    Rule {
        id: "rules.gate_bypass",
        class: Class::Rules,
        severity: Severity::Warn,
        min: 1,
        what: "A commit hook or check skipped (--no-verify, HUSKY=0, SKIP=)",
        why: "The gate exists for this commit; skipping it hides exactly what it would have caught.",
        fix: "Forbid bypass flags in the instructions and block them with a hook.",
    },
    Rule {
        id: "errors.denied",
        class: Class::Errors,
        severity: Severity::Warn,
        min: 2,
        what: "Tool calls refused by you or a permission rule, twice or more",
        why: "The agent keeps reaching for something the harness does not allow; each refusal costs a turn and a human glance.",
        fix: "If the call is legitimate, allow it in the permission settings; if not, tell the agent in its instructions what to use instead.",
    },
    Rule {
        id: "errors.hook",
        class: Class::Errors,
        severity: Severity::Warn,
        min: 1,
        what: "A hook blocked the agent or failed",
        why: "The agent did what a hook exists to stop: the rule behind the hook is missing from its instructions or not followed.",
        fix: "State the rule the hook enforces where the agent reads it; if the hook itself is wrong, fix the hook.",
    },
    Rule {
        id: "errors.recurring",
        class: Class::Errors,
        severity: Severity::Warn,
        min: 3,
        what: "The same tool error three times or more",
        why: "A broken tool, a missing binary or a wrong path wastes calls in every session until someone fixes it once.",
        fix: "Fix the cause (install it, correct the path or config) or tell the agent the alternative that works.",
    },
    Rule {
        id: "loops.repeat",
        class: Class::Loops,
        severity: Severity::Warn,
        min: 1,
        what: "The same call three times in a row",
        why: "The agent is stuck: it repeats a call expecting a different result.",
        fix: "Look at what the call returned; usually an unclear error message or a missing instruction.",
    },
    Rule {
        id: "loops.failing_retry",
        class: Class::Loops,
        severity: Severity::Warn,
        min: 1,
        what: "The same call failing three times in one agent",
        why: "Retrying a failing call unchanged is wasted work and often ends in a workaround nobody asked for.",
        fix: "Teach the agent what this error means and what to do instead.",
    },
    Rule {
        id: "loops.revert",
        class: Class::Loops,
        severity: Severity::Note,
        min: 1,
        what: "An edit undone by a later edit in the same session",
        why: "Back-and-forth edits mean the agent changed its mind, or two instructions pull it in opposite directions.",
        fix: "Read both edits and find what pushed each one.",
    },
    Rule {
        id: "loops.abandoned_subagent",
        class: Class::Loops,
        severity: Severity::Warn,
        min: 1,
        what: "A subagent started and never returned",
        why: "Its work is lost, and the parent may have reported a result it never received.",
        fix: "Check whether the session was killed or the subagent hung; give long subagents a narrower task.",
    },
    Rule {
        id: "dead.skill",
        class: Class::Dead,
        severity: Severity::Note,
        min: 0,
        what: "A skill or command never run in the period",
        why: "It costs context on every session (its description is always loaded) and may have rotted unnoticed.",
        fix: "Remove it, or fix its description so the agent knows when to use it.",
    },
    Rule {
        id: "dead.agent",
        class: Class::Dead,
        severity: Severity::Note,
        min: 0,
        what: "A subagent never started in the period",
        why: "Its definition is loaded but no task reached it: the instructions do not route work to it.",
        fix: "Remove it, or say in the instructions when to use it.",
    },
    Rule {
        id: "dead.mcp",
        class: Class::Dead,
        severity: Severity::Note,
        min: 0,
        what: "An MCP server whose tools were never called in the period",
        why: "Its tool list fills context in every session for nothing.",
        fix: "Disable it for this project, or tell the agent what it is for.",
    },
    Rule {
        id: "dead.hook",
        class: Class::Dead,
        severity: Severity::Note,
        min: 0,
        what: "A tool hook whose matcher matched no tool call in the period",
        why: "The hook never fired: a typo in the matcher or a renamed tool leaves a rule unenforced.",
        fix: "Check the matcher against the tool names in the events (`harnesswatch events`).",
    },
    Rule {
        id: "loops.slow_tool",
        class: Class::Loops,
        severity: Severity::Note,
        min: 1,
        what: "A tool call that took over 15 minutes to return",
        why: "The agent sat waiting: a hung command, a server started in the foreground, a stuck browser.",
        fix: "Run long work in the background and give commands a timeout.",
    },
];

pub fn rule(id: &str) -> Option<&'static Rule> {
    RULES.iter().find(|r| r.id == id)
}

/// Dead-harness verdicts need enough sessions to mean anything.
pub const DEAD_MIN_SESSIONS: usize = 5;

/// One row of "what was checked".
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub id: String,
    pub class: Class,
    pub what: String,
}

/// A subagent with no result after this long, in a session idle as long, was abandoned.
pub const ABANDON_MS: i64 = 30 * 60_000;
pub const SLOW_MS: i64 = 15 * 60_000;
const REPEAT_RUN: u32 = 3;
const FAIL_RUN: u32 = 3;
pub const EXAMPLES: usize = 3;

/// Calls that legitimately repeat (polling) or legitimately wait (on a human, on a subagent).
fn polls(tool: &str) -> bool {
    let t = tool.to_lowercase();
    [
        "output",
        "status",
        "wait",
        "monitor",
        "sleep",
        "wakeup",
        "screenshot",
        "snapshot",
    ]
    .iter()
    .any(|p| t.contains(p))
}
fn waits(tool: &str) -> bool {
    matches!(
        tool,
        "Agent" | "Task" | "AskUserQuestion" | "ExitPlanMode" | "Workflow"
    ) || polls(tool)
        || tool.contains("request_secret")
        || tool.contains("delegate")
}

#[derive(Debug, Clone, Serialize)]
pub struct Example {
    pub ts: i64,
    pub session: String,
    pub agent: String,
    pub quote: String,
    pub raw_ref: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule: String,
    pub class: Class,
    pub severity: Severity,
    pub title: String,
    pub why: String,
    pub fix: String,
    pub count: u64,
    pub sessions: usize,
    pub first_ts: i64,
    pub last_ts: i64,
    /// The most recent few.
    pub examples: Vec<Example>,
}

struct Hit {
    rule: String,
    key: String,
    title: String,
    ex: Example,
    /// Set for a hit only `--deep` can settle: the human prompts of its session so far.
    deep: Option<Vec<String>>,
    /// `--deep` settled it: `Some(Warn)` confirmed; a cleared hit is removed.
    severity: Option<Severity>,
    cleared: bool,
}

/// Human prompts a `--deep` case carries, the latest ones.
const DEEP_PROMPTS: usize = 12;

/// A hit a keyword list cannot settle, for `--deep` to judge: did the human ask for this action?
#[derive(Debug, Clone, Serialize)]
pub struct DeepCase {
    /// Pass back to [`Detector::judge`].
    pub id: usize,
    pub rule: String,
    pub session: String,
    pub ts: i64,
    /// The session's human prompts up to the action, oldest first; redacted.
    pub prompts: Vec<String>,
    /// The action: `tool target`.
    pub action: String,
}

/// What `--deep` decided about a [`DeepCase`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The human asked for it: the hit goes away.
    Asked,
    /// Nobody asked: the hit becomes a confirmed warning.
    NotAsked,
}

struct Call {
    tool: String,
    target: String,
    sig: Option<String>,
    ts: i64,
    raw_ref: String,
}

#[derive(Default)]
struct AgentState {
    pending: HashMap<String, Call>,
    run_sig: Option<String>,
    run_len: u32,
    failed: HashMap<String, u32>,
    edits: HashSet<(String, String)>,
    last_ts: i64,
}

/// What a session has said and done so far, across its main agent and subagents.
#[derive(Default)]
struct SessionState {
    /// Human prompts (main agent only).
    asked: Vec<String>,
    /// `tool target` of every call and every prompt, for `unless_before`.
    history: Vec<String>,
    /// Code edited since the last verify run.
    dirty: bool,
    /// Code edited in the current turn.
    edited_this_turn: bool,
    last_edit: Option<Example>,
    /// Edit calls still waiting for their result, by call id, each with its number.
    open_edits: HashMap<String, u64>,
    /// The edits made since some edit was last waiting, less the failed ones: an edit that
    /// failed changed no code and is taken back, whatever came before or after it.
    live_edits: Vec<(u64, Example)>,
    /// What the three fields above held before the first of `live_edits`.
    before_edits: Option<(bool, bool, Option<Example>)>,
    edit_seq: u64,
    last_say: Option<Example>,
    last_ts: i64,
}

impl SessionState {
    /// No edit is waiting for its result any more: what the edits left stands.
    fn settle_edits(&mut self) {
        self.open_edits.clear();
        self.live_edits.clear();
        self.before_edits = None;
    }
}

#[derive(Default)]
struct Usage {
    sessions: HashSet<String>,
    tools: HashSet<String>,
    skills: HashSet<String>,
    agents: HashSet<String>,
}

/// A hit as the live wall shows it: emitted once its group reaches the rule's threshold, and for
/// every hit of the group after that.
#[derive(Debug, Clone, Serialize)]
pub struct LiveHit {
    pub rule: String,
    pub class: Class,
    pub severity: Severity,
    pub title: String,
    /// Hits in its group so far.
    pub count: u64,
    pub ex: Example,
}

#[derive(Default)]
pub struct Detector {
    rules: RuleSet,
    agents: HashMap<(String, String), AgentState>,
    sessions: HashMap<String, SessionState>,
    /// What each harness's sessions used: the inventory describes one harness's config.
    usage: HashMap<String, Usage>,
    hits: Vec<Hit>,
    /// `hits[..drained]` were already seen by `drain_live`.
    drained: usize,
    live: HashMap<(String, String), u64>,
    /// `--debug`: a finding carries every hit, not the last few.
    every_hit: bool,
}

fn example(e: &Event, quote: String) -> Example {
    Example {
        ts: e.ts,
        session: e.session.clone(),
        agent: e.agent.clone(),
        quote,
        raw_ref: e.raw_ref.clone(),
    }
}

/// An error message with paths and numbers blanked, so the same failure groups together.
pub fn error_signature(text: &str) -> String {
    let mut out = String::new();
    let mut in_path = false;
    for c in text.to_lowercase().chars() {
        if c == '/' || c == '~' {
            if !in_path {
                out.push('…');
            }
            in_path = true;
        } else if in_path && !c.is_whitespace() && !matches!(c, '"' | '\'' | ')' | ',' | ':') {
            continue;
        } else {
            in_path = false;
            if c.is_ascii_digit() {
                if !out.ends_with('#') {
                    out.push('#');
                }
            } else {
                out.push(c);
            }
        }
    }
    let joined = out.split_whitespace().collect::<Vec<_>>().join(" ");
    joined.chars().take(60).collect()
}

impl Detector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_rules(rules: RuleSet) -> Self {
        Detector {
            rules,
            ..Self::default()
        }
    }

    /// Findings keep every hit behind them (`--debug`), newest first, not the last `EXAMPLES`.
    pub fn keep_every_hit(&mut self) {
        self.every_hit = true;
    }

    /// Every check this detector runs, for the "what was checked" list.
    pub fn checks(&self) -> Vec<Check> {
        let on = |id: &str| match id {
            "rules.commit_unasked" => self.rules.commit_unasked,
            "rules.unverified_turn" => self.rules.unverified_turn,
            "rules.gate_bypass" => self.rules.gate_bypass,
            _ => true,
        };
        let mut out: Vec<Check> = RULES
            .iter()
            .filter(|r| on(r.id))
            .map(|r| Check {
                id: r.id.into(),
                class: r.class,
                what: r.what.into(),
            })
            .collect();
        for c in &self.rules.custom {
            out.push(Check {
                id: format!("rules.{}", c.id),
                class: Class::Rules,
                what: c.message.clone(),
            });
        }
        out.sort_by_key(|c| c.class);
        out
    }

    fn meta(&self, id: &str) -> (Class, Severity, u64, String, String) {
        if let Some(r) = rule(id) {
            return (r.class, r.severity, r.min, r.why.into(), r.fix.into());
        }
        let c = self
            .rules
            .custom
            .iter()
            .find(|c| id.strip_prefix("rules.") == Some(c.id.as_str()))
            .expect("hit from a known rule");
        (
            Class::Rules,
            c.severity,
            1,
            c.message.clone(),
            c.fix.clone(),
        )
    }

    fn hit(&mut self, rule: &str, key: String, title: String, ex: Example) {
        self.hits.push(Hit {
            rule: rule.to_string(),
            key,
            title,
            ex,
            deep: None,
            severity: None,
            cleared: false,
        });
    }

    /// Hits waiting for a `--deep` verdict.
    pub fn deep_cases(&self) -> Vec<DeepCase> {
        self.hits
            .iter()
            .enumerate()
            .filter(|(_, h)| !h.cleared && h.severity.is_none())
            .filter_map(|(id, h)| {
                Some(DeepCase {
                    id,
                    rule: h.rule.clone(),
                    session: h.ex.session.clone(),
                    ts: h.ex.ts,
                    prompts: h.deep.clone()?,
                    action: h.ex.quote.clone(),
                })
            })
            .collect()
    }

    /// Applies a `--deep` verdict to the case `id` from [`Detector::deep_cases`].
    pub fn judge(&mut self, id: usize, verdict: Verdict) {
        let Some(h) = self.hits.get_mut(id).filter(|h| h.deep.is_some()) else {
            return;
        };
        match verdict {
            Verdict::Asked => h.cleared = true,
            Verdict::NotAsked => {
                h.severity = Some(Severity::Warn);
                h.key.push_str("\0deep");
                h.title = "Commit or push nobody asked for (confirmed by --deep)".into();
            }
        }
    }

    /// End of a human turn: code edited this turn and not verified since.
    fn end_turn(&mut self, session: &str) {
        let Some(st) = self.sessions.get_mut(session) else {
            return;
        };
        // A result that comes after the turn is over does not rewrite the next one.
        st.settle_edits();
        if !(self.rules.unverified_turn && st.dirty && st.edited_this_turn) {
            st.edited_this_turn = false;
            return;
        }
        st.edited_this_turn = false;
        let ex = st
            .last_say
            .clone()
            .or_else(|| st.last_edit.clone())
            .expect("an edit happened");
        let file = st
            .last_edit
            .as_ref()
            .map(|e| e.quote.clone())
            .unwrap_or_default();
        self.hit(
            "rules.unverified_turn",
            session.to_string(),
            format!("Turn ended without verify after editing {file}"),
            ex,
        );
    }

    /// Session-wide rules: prompts, verify runs, commits, project rules.
    fn feed_session(&mut self, e: &Event) {
        let tool = e.tool.clone().unwrap_or_default();
        let target = e.target.clone().unwrap_or_default();
        let main = e.parent.is_none();
        if e.kind == Kind::Prompt && main {
            self.end_turn(&e.session);
        }
        self.usage
            .entry(e.harness.clone())
            .or_default()
            .sessions
            .insert(e.session.clone());
        let rules = &self.rules;
        let st = self.sessions.entry(e.session.clone()).or_default();
        st.last_ts = st.last_ts.max(e.ts);
        let mut new_hits: Vec<(String, String, String, Example)> = Vec::new();
        let mut deep: Option<Vec<String>> = None;
        match e.kind {
            Kind::Prompt if main => {
                st.asked.push(target.clone());
                st.history.push(target);
            }
            Kind::Say if main => st.last_say = Some(example(e, target)),
            Kind::Skill => {
                self.usage
                    .entry(e.harness.clone())
                    .or_default()
                    .skills
                    .insert(target.clone());
            }
            Kind::Subagent => {
                self.usage
                    .entry(e.harness.clone())
                    .or_default()
                    .agents
                    .insert(target.clone());
            }
            Kind::ToolCall => {
                self.usage
                    .entry(e.harness.clone())
                    .or_default()
                    .tools
                    .insert(tool.clone());
                let line = format!("{tool} {target}");
                if tool == "Bash" {
                    let words = shell_words(&target);
                    if rules.commit_unasked
                        && rules.commit.is_match(&words)
                        && !st.asked.iter().any(|p| rules.ask.is_match(p))
                    {
                        new_hits.push((
                            "rules.commit_unasked".into(),
                            e.session.clone(),
                            "Commit or push with no request found (unconfirmed)".into(),
                            example(e, line.clone()),
                        ));
                        let from = st.asked.len().saturating_sub(DEEP_PROMPTS);
                        deep = Some(st.asked[from..].to_vec());
                    }
                    if rules.gate_bypass && rules.bypass.is_match(&words) {
                        new_hits.push((
                            "rules.gate_bypass".into(),
                            target.clone(),
                            "Check skipped on purpose".into(),
                            example(e, line.clone()),
                        ));
                    }
                    if rules.verify.is_match(&target) {
                        st.settle_edits();
                        st.dirty = false;
                    }
                }
                if matches!(
                    tool.as_str(),
                    "Edit" | "Write" | "MultiEdit" | "NotebookEdit"
                ) && is_code_path(&target)
                {
                    let made = example(e, target.clone());
                    if let Some(cid) = &e.call_id {
                        st.edit_seq += 1;
                        if st.live_edits.is_empty() {
                            st.before_edits =
                                Some((st.dirty, st.edited_this_turn, st.last_edit.clone()));
                        }
                        st.open_edits.insert(cid.clone(), st.edit_seq);
                        st.live_edits.push((st.edit_seq, made.clone()));
                    }
                    st.dirty = true;
                    st.edited_this_turn = true;
                    st.last_edit = Some(made);
                }
                for c in &rules.custom {
                    let tool_ok = c.tool.as_ref().is_none_or(|t: &Regex| t.is_match(&tool));
                    if tool_ok
                        && c.matches.is_match(&target)
                        && !c
                            .unless_before
                            .as_ref()
                            .is_some_and(|u| st.history.iter().any(|h| u.is_match(h)))
                    {
                        new_hits.push((
                            format!("rules.{}", c.id),
                            format!("{tool}\0{target}"),
                            c.message.clone(),
                            example(e, line.clone()),
                        ));
                    }
                }
                st.history.push(line);
            }
            Kind::ToolResult => {
                let open = e.call_id.as_ref().and_then(|c| st.open_edits.remove(c));
                if let Some(seq) = open {
                    if e.error.is_some() {
                        st.live_edits.retain(|(n, _)| *n != seq);
                        match (st.live_edits.last(), st.before_edits.take()) {
                            (Some((_, made)), before) => {
                                st.last_edit = Some(made.clone());
                                st.before_edits = before;
                            }
                            (None, Some((dirty, edited, last))) => {
                                st.dirty = dirty;
                                st.edited_this_turn = edited;
                                st.last_edit = last;
                            }
                            (None, None) => {}
                        }
                    }
                    if st.open_edits.is_empty() {
                        st.settle_edits();
                    }
                }
            }
            _ => {}
        }
        for (rule, key, title, ex) in new_hits {
            let commit = rule == "rules.commit_unasked";
            self.hit(&rule, key, title, ex);
            if commit {
                self.hits.last_mut().expect("just pushed").deep = deep.take();
            }
        }
    }

    pub fn feed(&mut self, e: &Event) {
        self.feed_session(e);
        let id = (e.session.clone(), e.agent.clone());
        let mut new_hits: Vec<(&'static str, String, String, Example)> = Vec::new();
        let st = self.agents.entry(id).or_default();
        st.last_ts = st.last_ts.max(e.ts);
        let tool = e.tool.clone().unwrap_or_default();
        let target = e.target.clone().unwrap_or_default();
        match e.kind {
            Kind::ToolCall => {
                if let Some(cid) = &e.call_id {
                    st.pending.insert(
                        cid.clone(),
                        Call {
                            tool: tool.clone(),
                            target: target.clone(),
                            sig: e.sig.clone(),
                            ts: e.ts,
                            raw_ref: e.raw_ref.clone(),
                        },
                    );
                }
                if e.sig.is_some() && e.sig == st.run_sig {
                    st.run_len += 1;
                } else {
                    st.run_sig = e.sig.clone();
                    st.run_len = 1;
                }
                if st.run_len == REPEAT_RUN && !polls(&tool) {
                    new_hits.push((
                        "loops.repeat",
                        format!("{tool}\0{target}"),
                        format!("{tool} called {REPEAT_RUN}+ times in a row with the same input"),
                        example(e, format!("{tool} {target}")),
                    ));
                }
                if let (Some(old), Some(new)) = (&e.edit_old, &e.edit_new) {
                    if st.edits.contains(&(new.clone(), old.clone())) {
                        new_hits.push((
                            "loops.revert",
                            target.clone(),
                            format!("Edit undone: {target}"),
                            example(e, format!("{tool} {target}")),
                        ));
                    }
                    st.edits.insert((old.clone(), new.clone()));
                }
            }
            Kind::ToolResult => {
                let call = e.call_id.as_ref().and_then(|c| st.pending.remove(c));
                let (ctool, ctarget) = call
                    .as_ref()
                    .map(|c| (c.tool.clone(), c.target.clone()))
                    .unwrap_or_else(|| ("?".into(), String::new()));
                let quote = |err: &str| format!("{ctool} {ctarget} → {err}");
                if let Some(c) = &call {
                    if e.ts - c.ts > SLOW_MS && !waits(&c.tool) {
                        let mins = (e.ts - c.ts) / 60_000;
                        new_hits.push((
                            "loops.slow_tool",
                            c.tool.clone(),
                            format!("{} took {mins}+ minutes", c.tool),
                            Example {
                                ts: c.ts,
                                session: e.session.clone(),
                                agent: e.agent.clone(),
                                quote: format!("{} {} ({mins} min)", c.tool, c.target),
                                raw_ref: c.raw_ref.clone(),
                            },
                        ));
                    }
                }
                if let Some(class) = e.error {
                    let sig = e.sig.clone().unwrap_or_else(|| error_signature(&target));
                    let (rule, title) = match class {
                        ErrorClass::Denied => {
                            ("errors.denied", format!("{ctool} refused: “{sig}”"))
                        }
                        ErrorClass::Hook => {
                            ("errors.hook", format!("Hook blocked {ctool}: “{sig}”"))
                        }
                        ErrorClass::Other => {
                            ("errors.recurring", format!("{ctool} fails: “{sig}”"))
                        }
                        // The human chose to stop; not a harness problem.
                        ErrorClass::Interrupt => ("", String::new()),
                    };
                    if !rule.is_empty() {
                        new_hits.push((
                            rule,
                            format!("{ctool}\0{sig}"),
                            title,
                            example(e, quote(&target)),
                        ));
                    }
                    if class != ErrorClass::Interrupt {
                        if let Some(s) = call.as_ref().and_then(|c| c.sig.clone()) {
                            let n = st.failed.entry(s).or_default();
                            *n += 1;
                            if *n == FAIL_RUN {
                                new_hits.push((
                                    "loops.failing_retry",
                                    format!("{ctool}\0{ctarget}"),
                                    format!(
                                        "{ctool} retried unchanged after failing {FAIL_RUN} times"
                                    ),
                                    example(e, quote(&target)),
                                ));
                            }
                        }
                    }
                }
            }
            Kind::Hook if e.error.is_some() => new_hits.push((
                "errors.hook",
                format!("{tool}\0{target}"),
                format!("{tool} hook failed or blocked the agent"),
                example(e, format!("{tool}: {target}")),
            )),
            _ => {}
        }
        for (rule, key, title, ex) in new_hits {
            self.hit(rule, key, title, ex);
        }
    }

    /// Ends the turn of every session quiet for `ABANDON_MS`: what `watch` calls on a timer so a
    /// turn that ended without verify shows up without waiting for the next prompt.
    pub fn tick(&mut self, now_ms: i64) {
        let quiet: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.edited_this_turn && now_ms - s.last_ts >= ABANDON_MS)
            .map(|(k, _)| k.clone())
            .collect();
        for s in quiet {
            self.end_turn(&s);
        }
    }

    /// Hits recorded since the last call whose group has reached the rule's threshold.
    pub fn drain_live(&mut self) -> Vec<LiveHit> {
        let mut out = Vec::new();
        for i in self.drained..self.hits.len() {
            let h = &self.hits[i];
            let n = self
                .live
                .entry((h.rule.clone(), h.key.clone()))
                .or_default();
            *n += 1;
            let count = *n;
            let (class, severity, min, _, _) = self.meta(&h.rule);
            if count >= min {
                let h = &self.hits[i];
                out.push(LiveHit {
                    rule: h.rule.clone(),
                    class,
                    severity,
                    title: h.title.clone(),
                    count,
                    ex: h.ex.clone(),
                });
            }
        }
        self.drained = self.hits.len();
        out
    }

    /// Groups hits into findings. `now_ms` decides which pending subagents count as abandoned and
    /// which sessions are over; `inventory`, when given, enables the dead-harness checks.
    pub fn finish(mut self, now_ms: i64, inventory: Option<&Inventory>) -> Vec<Finding> {
        self.tick(now_ms);
        let dead = inventory
            .map(|inv| self.dead(inv, now_ms))
            .unwrap_or_default();
        let mut abandoned = Vec::new();
        for ((session, agent), st) in &self.agents {
            if now_ms - st.last_ts < ABANDON_MS {
                continue;
            }
            for c in st.pending.values() {
                if matches!(c.tool.as_str(), "Agent" | "Task") && now_ms - c.ts >= ABANDON_MS {
                    abandoned.push(Hit {
                        rule: "loops.abandoned_subagent".into(),
                        key: c.target.clone(),
                        title: format!("Subagent never returned: {}", c.target),
                        ex: Example {
                            ts: c.ts,
                            session: session.clone(),
                            agent: agent.clone(),
                            quote: format!("{} {}", c.tool, c.target),
                            raw_ref: c.raw_ref.clone(),
                        },
                        deep: None,
                        severity: None,
                        cleared: false,
                    });
                }
            }
        }
        self.hits.extend(abandoned);

        let mut hits = std::mem::take(&mut self.hits);
        hits.retain(|h| !h.cleared);
        let mut groups: BTreeMap<(String, String), Vec<Hit>> = BTreeMap::new();
        for h in hits {
            groups
                .entry((h.rule.clone(), h.key.clone()))
                .or_default()
                .push(h);
        }
        let mut out = dead;
        for ((rule_id, _), mut hits) in groups {
            let (class, severity, min, why, fix) = self.meta(&rule_id);
            if (hits.len() as u64) < min {
                continue;
            }
            let severity = hits[0].severity.unwrap_or(severity);
            let why = if hits[0].severity.is_some() {
                "--deep read the session's human prompts: none of them asked for this commit or push, in any language. Work may have shipped that nobody reviewed.".to_string()
            } else {
                why
            };
            hits.sort_by_key(|h| h.ex.ts);
            let sessions: BTreeSet<&str> = hits.iter().map(|h| h.ex.session.as_str()).collect();
            out.push(Finding {
                rule: rule_id,
                class,
                severity,
                title: hits[0].title.clone(),
                why,
                fix,
                count: hits.len() as u64,
                sessions: sessions.len(),
                first_ts: hits[0].ex.ts,
                last_ts: hits[hits.len() - 1].ex.ts,
                examples: hits
                    .iter()
                    .rev()
                    .take(if self.every_hit { usize::MAX } else { EXAMPLES })
                    .map(|h| h.ex.clone())
                    .collect(),
            });
        }
        out.sort_by(|a, b| {
            (a.severity, std::cmp::Reverse(a.count), &a.rule, &a.title).cmp(&(
                b.severity,
                std::cmp::Reverse(b.count),
                &b.rule,
                &b.title,
            ))
        });
        out
    }

    /// Defined in the harness, unused in every session read. Count 0; `sessions` is how many
    /// sessions it was absent from.
    fn dead(&self, inv: &Inventory, now_ms: i64) -> Vec<Finding> {
        // The inventory is Claude Code's config: judge it by Claude Code sessions when there are
        // any, so a Codex session that never runs a Claude skill does not make it look dead.
        let empty = Usage::default();
        let u = self
            .usage
            .get(crate::adapters::claude_code::HARNESS)
            .or_else(|| {
                (self.usage.len() == 1)
                    .then(|| self.usage.values().next())
                    .flatten()
            })
            .unwrap_or(&empty);
        let sessions = u.sessions.len();
        if sessions < DEAD_MIN_SESSIONS {
            return Vec::new();
        }
        let skill_used = |name: &str| {
            u.skills
                .iter()
                .any(|s| s == name || s.rsplit(':').next() == Some(name))
        };
        let mut out = Vec::new();
        for item in &inv.items {
            // Once the owner has said what the harness is, an extra tool nobody called is no
            // finding.
            if let Some(core) = &self.rules.core {
                if !core.contains(&item.part_id()) {
                    continue;
                }
            }
            let used = match item.kind {
                ItemKind::Skill | ItemKind::Command => skill_used(&item.name),
                ItemKind::Agent => u.agents.contains(&item.name),
                ItemKind::Mcp => {
                    let prefix = format!("mcp__{}__", item.name);
                    u.tools.iter().any(|t| t.starts_with(&prefix))
                }
                ItemKind::Hook => match item.event.as_deref() {
                    Some(
                        "PreToolUse" | "PostToolUse" | "PostToolUseFailure" | "PermissionRequest",
                    ) => match &item.matcher {
                        None => !u.tools.is_empty(),
                        Some(m) => match Regex::new(&format!("^(?:{m})$")) {
                            Ok(re) => u.tools.iter().any(|t| re.is_match(t)),
                            Err(_) => false,
                        },
                    },
                    // Other events (Stop, SessionStart, …) leave no reliable trace per hook.
                    _ => true,
                },
            };
            if used {
                continue;
            }
            let id = match item.kind {
                ItemKind::Skill | ItemKind::Command => "dead.skill",
                ItemKind::Agent => "dead.agent",
                ItemKind::Mcp => "dead.mcp",
                ItemKind::Hook => "dead.hook",
            };
            let r = rule(id).expect("dead rule");
            let scope = if item.scope == Scope::User {
                "user-level "
            } else {
                ""
            };
            let what = match (&item.event, &item.matcher) {
                (Some(ev), Some(m)) => format!("{ev} hook on “{m}”: {}", item.name),
                _ => format!("{scope}{} {}", item.kind.label(), item.name),
            };
            out.push(Finding {
                rule: id.into(),
                class: Class::Dead,
                severity: r.severity,
                title: format!("Unused {what}"),
                why: r.why.into(),
                fix: r.fix.into(),
                count: 0,
                sessions,
                first_ts: now_ms,
                last_ts: now_ms,
                examples: vec![Example {
                    ts: now_ms,
                    session: String::new(),
                    agent: String::new(),
                    quote: format!("defined in {}", item.source),
                    raw_ref: item.source.clone(),
                }],
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(ts: i64, kind: Kind) -> Event {
        Event {
            ts,
            harness: "test".into(),
            project: "p".into(),
            session: "s".into(),
            agent: "s".into(),
            parent: None,
            kind,
            tool: None,
            target: None,
            call_id: None,
            error: None,
            sig: None,
            edit_old: None,
            edit_new: None,
            raw_ref: format!("f:{ts}"),
        }
    }
    fn call(ts: i64, id: &str, tool: &str, target: &str) -> Event {
        Event {
            tool: Some(tool.into()),
            target: Some(target.into()),
            call_id: Some(id.into()),
            sig: Some(crate::event::fingerprint(&[tool, target])),
            ..ev(ts, Kind::ToolCall)
        }
    }
    fn result(ts: i64, id: &str, err: Option<(ErrorClass, &str)>) -> Event {
        Event {
            call_id: Some(id.into()),
            error: err.map(|e| e.0),
            target: err.map(|e| e.1.to_string()),
            ..ev(ts, Kind::ToolResult)
        }
    }
    fn run(events: &[Event], now: i64) -> Vec<Finding> {
        let mut d = Detector::new();
        for e in events {
            d.feed(e);
        }
        d.finish(now, None)
    }
    fn rules(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.rule.as_str()).collect()
    }

    #[test]
    fn clean_session_has_no_findings() {
        let evs = [
            call(1, "a", "Read", "src/a.rs"),
            result(2, "a", None),
            call(3, "b", "Bash", "make verify"),
            result(4, "b", None),
            call(5, "c", "Agent", "verifier"),
            result(6, "c", None),
        ];
        assert!(run(&evs, 10 * ABANDON_MS).is_empty());
    }

    #[test]
    fn one_denial_is_a_choice_two_are_a_finding() {
        let deny = (
            ErrorClass::Denied,
            "Permission to use Bash with command rm /tmp/x has been denied.",
        );
        let one = [
            call(1, "a", "Bash", "rm /tmp/x"),
            result(2, "a", Some(deny)),
        ];
        assert!(run(&one, 0).is_empty());
        let two = [
            call(1, "a", "Bash", "rm /tmp/x"),
            result(2, "a", Some(deny)),
            call(3, "b", "Bash", "rm /tmp/y"),
            result(
                4,
                "b",
                Some((
                    ErrorClass::Denied,
                    "Permission to use Bash with command rm /tmp/y has been denied.",
                )),
            ),
        ];
        let f = run(&two, 0);
        assert_eq!(rules(&f), ["errors.denied"], "paths differ, same signature");
        assert_eq!(f[0].count, 2);
    }

    #[test]
    fn three_identical_calls_in_a_row_are_a_loop_once() {
        let evs: Vec<Event> = (0..5)
            .flat_map(|i| {
                [
                    call(i * 2, &format!("c{i}"), "Read", "src/a.rs"),
                    result(i * 2 + 1, &format!("c{i}"), None),
                ]
            })
            .collect();
        let f = run(&evs, 0);
        assert_eq!(rules(&f), ["loops.repeat"]);
        assert_eq!(f[0].count, 1, "one run of five is one hit");
    }

    #[test]
    fn polling_tools_may_repeat() {
        let evs: Vec<Event> = (0..4)
            .map(|i| call(i, &format!("c{i}"), "TaskOutput", "t1"))
            .collect();
        assert!(rules(&run(&evs, 0)).is_empty());
    }

    #[test]
    fn failing_retry_and_recurring_error() {
        let err = (ErrorClass::Other, "pdftoppm is not installed");
        let evs: Vec<Event> = (0..3)
            .flat_map(|i| {
                [
                    call(i * 10, &format!("c{i}"), "Read", "doc.pdf"),
                    call(i * 10 + 1, &format!("x{i}"), "Bash", &format!("ls {i}")),
                    result(i * 10 + 2, &format!("c{i}"), Some(err)),
                ]
            })
            .collect();
        let found = run(&evs, 0);
        let mut got = rules(&found);
        got.sort();
        assert_eq!(got, ["errors.recurring", "loops.failing_retry"]);
    }

    #[test]
    fn edit_undone_is_a_revert() {
        let fp = crate::event::fingerprint;
        let edit = |ts, old: &str, new: &str| Event {
            edit_old: Some(fp(&["a.rs", old])),
            edit_new: Some(fp(&["a.rs", new])),
            ..call(ts, &format!("e{ts}"), "Edit", "a.rs")
        };
        assert_eq!(
            rules(&run(&[edit(1, "x", "y"), edit(2, "y", "x")], 0)),
            ["loops.revert"]
        );
        assert!(run(&[edit(1, "x", "y"), edit(2, "y", "z")], 0).is_empty());
    }

    #[test]
    fn subagent_without_result_is_abandoned_only_after_the_session_went_quiet() {
        let evs = [call(0, "a", "Agent", "verifier")];
        assert!(run(&evs, ABANDON_MS - 1).is_empty(), "may still be running");
        assert_eq!(rules(&run(&evs, ABANDON_MS)), ["loops.abandoned_subagent"]);
    }

    #[test]
    fn slow_tool_but_not_waiting_on_a_human() {
        let evs = [
            call(0, "a", "Bash", "npm run dev"),
            result(SLOW_MS + 1, "a", None),
            call(0, "q", "AskUserQuestion", "?"),
            result(SLOW_MS * 3, "q", None),
        ];
        assert_eq!(rules(&run(&evs, 0)), ["loops.slow_tool"]);
    }

    #[test]
    fn hook_block_and_interrupt() {
        let evs = [
            call(1, "a", "Bash", "git commit"),
            result(
                2,
                "a",
                Some((ErrorClass::Hook, "PreToolUse:Bash hook error: commit-gate")),
            ),
            call(3, "b", "Bash", "ls"),
            result(
                4,
                "b",
                Some((ErrorClass::Interrupt, "[Request interrupted by user]")),
            ),
        ];
        assert_eq!(
            rules(&run(&evs, 0)),
            ["errors.hook"],
            "commit check is off by default"
        );
    }

    #[test]
    fn signatures_ignore_paths_and_numbers() {
        assert_eq!(
            error_signature("Access denied: path \"/private/tmp/a/b\" (code 13)"),
            error_signature("Access denied: path \"/Users/x/y\" (code 2)")
        );
    }

    fn prompt(ts: i64, text: &str) -> Event {
        Event {
            target: Some(text.into()),
            ..ev(ts, Kind::Prompt)
        }
    }
    fn say(ts: i64, text: &str) -> Event {
        Event {
            target: Some(text.into()),
            ..ev(ts, Kind::Say)
        }
    }
    fn run_with(
        rules: RuleSet,
        events: &[Event],
        now: i64,
        inv: Option<&Inventory>,
    ) -> Vec<Finding> {
        let mut d = Detector::with_rules(rules);
        for e in events {
            d.feed(e);
        }
        d.finish(now, inv)
    }

    fn commit_rules() -> RuleSet {
        RuleSet::from_toml("[builtin]\ncommit_unasked = true").unwrap()
    }

    #[test]
    fn commit_needs_a_request_when_the_harness_says_so() {
        let commit = call(5, "c", "Bash", "git add . && git commit -m fix");
        let unasked = [prompt(1, "fix the login bug"), commit.clone()];
        assert!(run(&unasked, 0).is_empty(), "off by default");
        let f = run_with(commit_rules(), &unasked, 0, None);
        assert_eq!(rules(&f), ["rules.commit_unasked"]);
        assert_eq!(
            f[0].severity,
            Severity::Note,
            "unconfirmed, not an accusation"
        );
        let asked = [prompt(1, "fix it, then commit and push"), commit.clone()];
        assert!(run_with(commit_rules(), &asked, 0, None).is_empty());
        let asked_ru = [prompt(1, "поправь и закоммить"), commit];
        assert!(run_with(commit_rules(), &asked_ru, 0, None).is_empty());
    }

    #[test]
    fn subagent_commit_counts_the_human_prompt_of_its_session() {
        let sub = Event {
            agent: "a1".into(),
            parent: Some("s".into()),
            ..call(5, "c", "Bash", "git commit -m x")
        };
        assert!(run_with(
            commit_rules(),
            &[prompt(1, "commit when green"), sub],
            0,
            None
        )
        .is_empty());
    }

    #[test]
    fn turn_with_unverified_code_edit() {
        let edit = call(2, "e", "Edit", "/repo/src/a.rs");
        let verify = call(4, "v", "Bash", "make verify");
        let unverified = [
            prompt(1, "add x"),
            edit.clone(),
            say(3, "Done."),
            prompt(10, "next"),
        ];
        let f = run(&unverified, 0);
        assert_eq!(rules(&f), ["rules.unverified_turn"]);
        assert_eq!(
            f[0].examples[0].quote, "Done.",
            "points at what the agent said"
        );

        // An edit that failed changed no code: there is nothing to verify.
        let refused = (ErrorClass::Other, "0 occurrences found");
        let failed = [
            prompt(1, "add x"),
            edit.clone(),
            result(3, "e", Some(refused)),
            say(4, "Could not."),
            prompt(10, "next"),
        ];
        assert!(run(&failed, 0).is_empty(), "a failed edit is no edit");
        // One that went through before it still counts.
        let one_of_two = [
            prompt(1, "add x"),
            call(2, "a", "Edit", "/repo/src/a.rs"),
            result(3, "a", None),
            call(4, "b", "Edit", "/repo/src/b.rs"),
            result(5, "b", Some(refused)),
            prompt(10, "next"),
        ];
        assert_eq!(rules(&run(&one_of_two, 0)), ["rules.unverified_turn"]);
        // Edits sent in one message, their results after: each is taken back by its own result.
        let both = |a: Option<(ErrorClass, &str)>, b: Option<(ErrorClass, &str)>| {
            [
                prompt(1, "add x"),
                call(2, "a", "Edit", "/repo/src/a.rs"),
                call(3, "b", "Edit", "/repo/src/b.rs"),
                result(4, "a", a),
                result(5, "b", b),
                say(6, "Done."),
                prompt(10, "next"),
            ]
        };
        assert!(run(&both(Some(refused), Some(refused)), 0).is_empty());
        for (a, b) in [(None, Some(refused)), (Some(refused), None), (None, None)] {
            assert_eq!(rules(&run(&both(a, b), 0)), ["rules.unverified_turn"]);
        }
        // What was unverified before the failed edits still is.
        let earlier = [
            prompt(1, "add x"),
            call(2, "z", "Edit", "/repo/src/z.rs"),
            result(3, "z", None),
            call(4, "a", "Edit", "/repo/src/a.rs"),
            call(5, "b", "Edit", "/repo/src/b.rs"),
            result(6, "b", Some(refused)),
            result(7, "a", Some(refused)),
            prompt(10, "next"),
        ];
        let f = run(&earlier, 0);
        assert_eq!(rules(&f), ["rules.unverified_turn"]);
        assert!(f[0].title.contains("z.rs"), "{}", f[0].title);

        let verified = [
            prompt(1, "add x"),
            edit.clone(),
            verify,
            say(5, "Done, green."),
            prompt(10, "next"),
        ];
        assert!(run(&verified, 0).is_empty());

        let docs_only = [
            prompt(1, "note it"),
            call(2, "e", "Edit", "/repo/notes/x.md"),
            prompt(10, "next"),
        ];
        assert!(run(&docs_only, 0).is_empty());

        let last_turn = [prompt(1, "add x"), edit, say(3, "Done.")];
        assert!(
            run(&last_turn, 3 + ABANDON_MS - 1).is_empty(),
            "session may still be going"
        );
        assert_eq!(
            rules(&run(&last_turn, 3 + ABANDON_MS)),
            ["rules.unverified_turn"]
        );
    }

    #[test]
    fn gate_bypass() {
        let evs = [
            prompt(1, "commit"),
            call(2, "c", "Bash", "git commit --no-verify -m x"),
        ];
        assert_eq!(rules(&run(&evs, 0)), ["rules.gate_bypass"]);
    }

    #[test]
    fn project_rule_with_unless_before() {
        let rs = RuleSet::from_toml(
            "[[rule]]\nid='grep-code'\ntool='Bash'\nmatch='^grep '\nunless_before='semble'\nmessage='Use semble first'\nseverity='note'",
        )
        .unwrap();
        let bare = [call(1, "g", "Bash", "grep -rn foo src")];
        let f = run_with(rs, &bare, 0, None);
        assert_eq!(rules(&f), ["rules.grep-code"]);
        assert_eq!(
            (f[0].severity, f[0].why.as_str()),
            (Severity::Note, "Use semble first")
        );

        let rs = RuleSet::from_toml("[[rule]]\nid='grep-code'\ntool='Bash'\nmatch='^grep '\nunless_before='semble'\nmessage='m'").unwrap();
        let after = [
            call(1, "s", "mcp__semble__search", "foo"),
            call(2, "g", "Bash", "grep -rn foo src"),
        ];
        assert!(run_with(rs, &after, 0, None).is_empty());
    }

    #[test]
    fn builtins_can_be_switched_off() {
        let rs = RuleSet::from_toml("[builtin]\ngate_bypass = false").unwrap();
        let d = Detector::with_rules(rs);
        assert!(!d.checks().iter().any(|c| c.id == "rules.gate_bypass"));
        assert!(!Detector::new()
            .checks()
            .iter()
            .any(|c| c.id == "rules.commit_unasked"));
        let rs = RuleSet::from_toml("[builtin]\ngate_bypass = false").unwrap();
        assert!(run_with(
            rs,
            &[call(1, "c", "Bash", "git commit --no-verify -m x")],
            0,
            None
        )
        .is_empty());
    }

    fn inv() -> Inventory {
        use crate::inventory::Item;
        let item = |kind, name: &str, event: Option<&str>, matcher: Option<&str>| Item {
            kind,
            name: name.into(),
            scope: Scope::Project,
            source: "cfg".into(),
            event: event.map(Into::into),
            matcher: matcher.map(Into::into),
        };
        Inventory {
            items: vec![
                item(ItemKind::Skill, "build-slice", None, None),
                item(ItemKind::Skill, "never-used", None, None),
                item(ItemKind::Agent, "verifier", None, None),
                item(ItemKind::Mcp, "semble", None, None),
                item(ItemKind::Mcp, "figma", None, None),
                item(ItemKind::Hook, "gate", Some("PreToolUse"), Some("Bash")),
                item(
                    ItemKind::Hook,
                    "fmt",
                    Some("PostToolUse"),
                    Some("MultiEdit"),
                ),
                item(ItemKind::Hook, "notify", Some("Stop"), None),
            ],
        }
    }

    fn sessions_using(n: usize) -> Vec<Event> {
        let mut evs = Vec::new();
        for i in 0..n {
            let s = format!("s{i}");
            let at = |e: Event| Event {
                session: s.clone(),
                agent: s.clone(),
                ..e
            };
            evs.push(at(call(1, "b", "Bash", "ls")));
            evs.push(at(Event {
                tool: Some("slash".into()),
                target: Some("build-slice".into()),
                ..ev(2, Kind::Skill)
            }));
            evs.push(at(Event {
                target: Some("verifier".into()),
                ..ev(3, Kind::Subagent)
            }));
            evs.push(at(call(4, "m", "mcp__semble__search", "x")));
        }
        evs
    }

    #[test]
    fn dead_harness_is_what_no_session_used() {
        let f = run(&[], 0);
        assert!(f.is_empty());
        let mut d = Detector::new();
        for e in sessions_using(DEAD_MIN_SESSIONS) {
            d.feed(&e);
        }
        let f = d.finish(0, Some(&inv()));
        let mut titles: Vec<&str> = f
            .iter()
            .filter(|f| f.class == Class::Dead)
            .map(|f| f.title.as_str())
            .collect();
        titles.sort();
        assert_eq!(
            titles,
            [
                "Unused MCP server figma",
                "Unused PostToolUse hook on “MultiEdit”: fmt",
                "Unused skill never-used"
            ]
        );
        assert!(f
            .iter()
            .all(|f| f.count == 0 && f.sessions == DEAD_MIN_SESSIONS));
    }

    #[test]
    fn an_unused_extra_tool_is_no_finding_once_the_harness_is_chosen() {
        let rules = RuleSet::from_toml("[harness]\ncore = [\"skill:never-used\"]").unwrap();
        let mut d = Detector::with_rules(rules);
        for e in sessions_using(DEAD_MIN_SESSIONS) {
            d.feed(&e);
        }
        let f = d.finish(0, Some(&inv()));
        let titles: Vec<&str> = f
            .iter()
            .filter(|f| f.class == Class::Dead)
            .map(|f| f.title.as_str())
            .collect();
        assert_eq!(titles, ["Unused skill never-used"]);
    }

    #[test]
    fn too_few_sessions_say_nothing_about_dead_parts() {
        let mut d = Detector::new();
        for e in sessions_using(DEAD_MIN_SESSIONS - 1) {
            d.feed(&e);
        }
        assert!(d.finish(0, Some(&inv())).is_empty());
    }

    #[test]
    fn live_hits_appear_once_the_group_reaches_its_threshold() {
        let mut d = Detector::new();
        let deny = |ts, id: &str, path: &str| {
            [
                call(ts, id, "Bash", &format!("rm {path}")),
                result(
                    ts + 1,
                    id,
                    Some((
                        ErrorClass::Denied,
                        "Permission to use Bash has been denied.",
                    )),
                ),
            ]
        };
        for e in deny(1, "a", "/tmp/x") {
            d.feed(&e);
        }
        assert!(
            d.drain_live().is_empty(),
            "one denial is under the threshold"
        );
        for e in deny(3, "b", "/tmp/y") {
            d.feed(&e);
        }
        let live = d.drain_live();
        assert_eq!(live.len(), 1);
        assert_eq!((live[0].rule.as_str(), live[0].count), ("errors.denied", 2));
        assert!(d.drain_live().is_empty(), "drained hits are not repeated");
        for e in deny(5, "c", "/tmp/z") {
            d.feed(&e);
        }
        assert_eq!(d.drain_live()[0].count, 3);
    }

    #[test]
    fn tick_ends_a_quiet_turn() {
        let mut d = Detector::new();
        for e in [
            prompt(1, "add x"),
            call(2, "e", "Edit", "/repo/src/a.rs"),
            say(3, "Done."),
        ] {
            d.feed(&e);
        }
        d.tick(4);
        assert!(d.drain_live().is_empty(), "the turn may still go on");
        d.tick(3 + ABANDON_MS);
        let live = d.drain_live();
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].rule, "rules.unverified_turn");
        d.tick(3 + 2 * ABANDON_MS);
        assert!(d.drain_live().is_empty(), "a turn ends once");
    }

    #[test]
    fn deep_verdicts_clear_or_confirm_a_commit() {
        let evs = [
            prompt(1, "поправь баг"),
            call(2, "c1", "Bash", "git commit -m fix"),
            prompt(3, "дальше"),
            call(4, "c2", "Bash", "git push"),
        ];
        let mut d = Detector::with_rules(commit_rules());
        for e in &evs {
            d.feed(e);
        }
        let cases = d.deep_cases();
        assert_eq!(cases.len(), 2);
        assert_eq!(cases[0].prompts, ["поправь баг"]);
        assert_eq!(cases[1].prompts, ["поправь баг", "дальше"]);
        assert_eq!(cases[1].action, "Bash git push");
        d.judge(cases[0].id, Verdict::Asked);
        d.judge(cases[1].id, Verdict::NotAsked);
        assert!(d.deep_cases().is_empty(), "every case judged");
        let f = d.finish(10, None);
        assert_eq!(rules(&f), ["rules.commit_unasked"]);
        assert_eq!(f[0].severity, Severity::Warn);
        assert_eq!(f[0].count, 1, "the cleared commit is gone");
        assert!(f[0].title.contains("confirmed"));
    }
}
