//! Rule violations: built-in checks plus the project's own rules from `harnesswatch.toml`.
//!
//! ```toml
//! [builtin]
//! commit_unasked = true          # git commit/push with no request found (default off)
//! unverified_turn = true         # a turn ended with code edits and no verify run after them
//! gate_bypass = true             # --no-verify, HUSKY=0, SKIP=
//! verify_commands = ["make verify", "pnpm verify"]   # verify runs, besides the built-in list
//! verify = 'just check'          # or a regex
//! ask = '(?i)commit|push'              # what counts as asking for a commit (regex)
//!
//! [harness]
//! core = ["skill:build-slice", "agent:verifier", "hook:PreToolUse"]   # what your harness is
//!
//! [[rule]]
//! id = "grep-for-code"
//! tool = "Bash"                  # regex, matched against the whole tool name
//! match = '(^|[;&|]\s*)(grep|rg)\s'   # regex on the call's target (command, path, query)
//! unless_before = 'semble'       # skip if anything earlier in the session matched this
//! message = "Code search goes through semble; grep only for literals"
//! fix = "Use the semble MCP search tool"
//! severity = "note"              # warn (default) or note
//! ```

use crate::detect::Severity;
use regex::Regex;
use serde::Deserialize;

pub const FILE_NAME: &str = "harnesswatch.toml";

pub const DEFAULT_VERIFY: &str = r"\bmake\b[^|;&]*\b(verify|check|test|lint)\b|\b(pnpm|npm|yarn|bun)\b[^|;&]*\b(verify|test|lint|typecheck)\b|\bpytest\b|\bcargo\b[^|;&]*\b(test|clippy)\b|\bvitest\b|\bgo test\b|\btox\b|\bunittest\b";
/// Asking for a commit, push or release, in English and in Russian (with the usual typos).
pub const DEFAULT_ASK: &str = r"(?i)\bcommit|\bpush|\bmerge|\bdeploy|\bship|\brelease|\bmr\b|pull request|ком?мит|запуш|\bпуш|залей|залив|залить|выкат|деплой|смерж|мерж|релиз";
const COMMIT: &str = r"\bgit(?:\s+-[cC]\s+\S+|\s+--?[\w-]+(?:=\S+)?)*\s+(?:commit|push)\b";
const BYPASS: &str = r"--no-verify\b|\bHUSKY=0\b|\bSKIP=\S|\bgit\b[^|;&]*\bcommit\b[^|;&]*\s-n\b";

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    builtin: Builtin,
    #[serde(default)]
    harness: Harness,
    #[serde(default, rename = "rule")]
    rules: Vec<RuleDef>,
}

/// What the owner calls the harness: the skills, subagents, hooks and MCP servers it is made of.
#[derive(Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Harness {
    core: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Builtin {
    commit_unasked: bool,
    unverified_turn: bool,
    gate_bypass: bool,
    verify: Option<String>,
    verify_commands: Vec<String>,
    ask: Option<String>,
}

impl Default for Builtin {
    fn default() -> Self {
        Builtin {
            // Off by default: many harnesses let the agent commit. `harnesswatch init` asks.
            commit_unasked: false,
            unverified_turn: true,
            gate_bypass: true,
            verify: None,
            verify_commands: Vec::new(),
            ask: None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleDef {
    id: String,
    #[serde(default)]
    tool: Option<String>,
    #[serde(rename = "match")]
    matches: String,
    #[serde(default)]
    unless_before: Option<String>,
    message: String,
    #[serde(default)]
    fix: Option<String>,
    #[serde(default)]
    severity: Option<Severity>,
}

/// A project rule, compiled.
#[derive(Debug, Clone)]
pub struct Custom {
    pub id: String,
    pub tool: Option<Regex>,
    pub matches: Regex,
    pub unless_before: Option<Regex>,
    pub message: String,
    pub fix: String,
    pub severity: Severity,
}

#[derive(Debug, Clone)]
pub struct RuleSet {
    pub commit_unasked: bool,
    pub unverified_turn: bool,
    pub gate_bypass: bool,
    pub verify: Regex,
    /// How verify runs are recognized, for the summary: the commands or "built-in list".
    pub verify_desc: String,
    pub ask: Regex,
    pub commit: Regex,
    pub bypass: Regex,
    pub custom: Vec<Custom>,
    /// The parts the owner marked as the harness (`skill:x`, `agent:x`, `hook:Event`, `mcp:x`).
    /// `None`: not chosen yet, every part found in the config counts.
    pub core: Option<Vec<String>>,
}

impl RuleSet {
    /// One line for the summary: which built-ins are on and what counts as verify.
    pub fn describe(&self) -> String {
        let on = |b: bool| if b { "on" } else { "off" };
        format!(
            "commit check {}, verify check {}, bypass check {}; verify = {}{}",
            on(self.commit_unasked),
            on(self.unverified_turn),
            on(self.gate_bypass),
            self.verify_desc,
            if self.custom.is_empty() {
                String::new()
            } else {
                format!("; {} own rules", self.custom.len())
            }
        )
    }
}

impl Default for RuleSet {
    fn default() -> Self {
        Self::from_toml("").expect("defaults compile")
    }
}

fn compile(what: &str, re: &str) -> Result<Regex, String> {
    Regex::new(re).map_err(|e| format!("{what}: bad regex: {e}"))
}

impl RuleSet {
    pub fn from_toml(text: &str) -> Result<Self, String> {
        let cfg: Config = toml::from_str(text).map_err(|e| e.message().to_string())?;
        let b = cfg.builtin;
        let mut custom = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for r in cfg.rules {
            if r.id.is_empty()
                || !r
                    .id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(format!("rule id {:?}: use letters, digits, - and _", r.id));
            }
            if !seen.insert(r.id.clone()) {
                return Err(format!("rule id {:?} is used twice", r.id));
            }
            let at = format!("rule {}", r.id);
            custom.push(Custom {
                tool: r
                    .tool
                    .as_deref()
                    .map(|t| compile(&format!("{at}.tool"), &format!("^(?:{t})$")))
                    .transpose()?,
                matches: compile(&format!("{at}.match"), &r.matches)?,
                unless_before: r
                    .unless_before
                    .as_deref()
                    .map(|u| compile(&format!("{at}.unless_before"), u))
                    .transpose()?,
                fix: r.fix.unwrap_or_else(|| {
                    "Restate the rule where the agent reads it, or enforce it with a hook.".into()
                }),
                severity: r.severity.unwrap_or(Severity::Warn),
                message: r.message,
                id: r.id,
            });
        }
        Ok(RuleSet {
            commit_unasked: b.commit_unasked,
            unverified_turn: b.unverified_turn,
            gate_bypass: b.gate_bypass,
            verify: {
                let mut alts = vec![b
                    .verify
                    .clone()
                    .unwrap_or_else(|| DEFAULT_VERIFY.to_string())];
                alts.extend(b.verify_commands.iter().map(|c| regex::escape(c.trim())));
                compile("builtin.verify", &alts.join("|"))?
            },
            verify_desc: match (&b.verify, b.verify_commands.is_empty()) {
                (None, true) => "built-in list".into(),
                (None, false) => format!("{} + built-in list", b.verify_commands.join(", ")),
                (Some(re), true) => format!("/{re}/"),
                (Some(re), false) => format!("{} + /{re}/", b.verify_commands.join(", ")),
            },
            ask: compile("builtin.ask", b.ask.as_deref().unwrap_or(DEFAULT_ASK))?,
            commit: Regex::new(COMMIT).expect("commit regex"),
            bypass: Regex::new(BYPASS).expect("bypass regex"),
            custom,
            core: match cfg.harness.core {
                Some(ids) => {
                    if let Some(bad) = ids.iter().find(|id| !is_part_id(id)) {
                        return Err(format!(
                            "harness.core: {bad:?} is not a part id (skill:…, agent:…, hook:…, mcp:…)"
                        ));
                    }
                    Some(ids)
                }
                None => None,
            },
        })
    }
}

/// A part of a harness as `harness.core` names it: its kind, then its name.
pub fn is_part_id(id: &str) -> bool {
    let Some((kind, name)) = id.split_once(':') else {
        return false;
    };
    matches!(kind, "skill" | "agent" | "hook" | "mcp")
        && !name.is_empty()
        && name.len() <= 120
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.:@/- ".contains(c))
}

/// `harnesswatch.toml` with its `[harness]` table set to `core`: the rest of the file, comments
/// included, stays as it was.
pub fn set_harness(text: &str, core: &[String]) -> String {
    let mut section = String::from(
        "[harness]\n# The parts that make up your harness, as chosen on the harnesswatch page. The wall and the\n\
         # \"never called\" findings count only these; anything else you have is an extra tool.\n",
    );
    if core.is_empty() {
        section.push_str("core = []\n");
    } else {
        section.push_str("core = [\n");
        for id in core {
            section.push_str(&format!("  \"{id}\",\n"));
        }
        section.push_str("]\n");
    }
    let lines: Vec<&str> = text.lines().collect();
    let Some(start) = lines.iter().position(|l| l.trim() == "[harness]") else {
        let mut out = text.trim_end().to_string();
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        return out + &section;
    };
    let mut end = lines[start + 1..]
        .iter()
        .position(|l| l.starts_with('['))
        .map_or(lines.len(), |i| start + 1 + i);
    // Comments right above the next table are that table's.
    while end > start + 1 && (lines[end - 1].trim().is_empty() || lines[end - 1].starts_with('#')) {
        end -= 1;
    }
    let mut out = lines[..start].join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(&section);
    if end < lines.len() {
        out.push('\n');
        out.push_str(&lines[end..].join("\n"));
        out.push('\n');
    }
    out
}

/// The command a shell would run, without heredoc bodies and quoted strings: text *about*
/// `git commit` (a script, a commit message, a sed pattern) is not a commit.
pub fn shell_words(cmd: &str) -> String {
    let mut out = String::new();
    let mut lines = cmd.lines();
    while let Some(line) = lines.next() {
        let mut terminator = None;
        let mut quote: Option<char> = None;
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            match quote {
                Some(q) if c == q => quote = None,
                Some(_) => {}
                None if c == '\'' || c == '"' => quote = Some(c),
                None if c == '<'
                    && chars.get(i + 1) == Some(&'<')
                    && chars.get(i + 2) != Some(&'<') =>
                {
                    let rest: String = chars[i + 2..].iter().collect();
                    let word: String = rest
                        .trim_start_matches('-')
                        .trim_start()
                        .trim_start_matches(['\'', '"'])
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect();
                    if !word.is_empty() {
                        terminator = Some(word);
                    }
                    out.push_str("<<");
                    i += 2;
                    continue;
                }
                None => out.push(c),
            }
            i += 1;
        }
        out.push('\n');
        if let Some(t) = terminator {
            for body in lines.by_ref() {
                if body.trim() == t {
                    break;
                }
            }
        }
    }
    out
}

/// Edits that need a verify run: source code, not notes, docs or scratch files.
pub fn is_code_path(path: &str) -> bool {
    let p = path.to_lowercase();
    let doc = [
        ".md", ".mdx", ".txt", ".rst", ".html", ".svg", ".png", ".csv", ".log",
    ];
    let scratch = ["/tmp/", "/scratchpad/", "/.claude/", "/notes/"];
    !p.is_empty() && !doc.iter().any(|d| p.ends_with(d)) && !scratch.iter().any(|s| p.contains(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_file_means_safe_builtins_on() {
        let r = RuleSet::from_toml("").unwrap();
        assert!(
            !r.commit_unasked,
            "off unless the harness says the agent must not commit"
        );
        assert!(r.unverified_turn && r.gate_bypass && r.custom.is_empty());
        assert_eq!(r.verify_desc, "built-in list");
        assert!(r.verify.is_match("cd backend && make verify"));
        assert!(r.verify.is_match("pnpm verify"));
        assert!(!r.verify.is_match("make migrate"));
        for asked in [
            "закоммить и запушь",
            "хорошо закомить фронт и бек",
            "все заливай",
            "выкати на стейдж",
            "ship it",
        ] {
            assert!(r.ask.is_match(asked), "{asked}");
        }
        assert!(!r.ask.is_match("поправь кнопку"));
        assert!(r.verify.is_match("make -C backend verify"));
        assert!(r.verify.is_match("pnpm --filter web verify"));
        assert!(r.commit.is_match("git add . && git commit -m 'x'"));
        assert!(
            !r.commit.is_match("git log --grep commit"),
            "commit as a log search word"
        );
        assert!(r.bypass.is_match("git commit --no-verify -m x"));
    }

    #[test]
    fn verify_commands_are_literal_and_add_to_the_list() {
        let r = RuleSet::from_toml(
            "[builtin]\nverify_commands = [\"just check\", \"./run tests (all)\"]",
        )
        .unwrap();
        assert!(r.verify.is_match("cd x && just check"));
        assert!(
            r.verify.is_match("./run tests (all)"),
            "parentheses are literal"
        );
        assert!(
            r.verify.is_match("make verify"),
            "built-in list still counts"
        );
        assert_eq!(
            r.verify_desc,
            "just check, ./run tests (all) + built-in list"
        );
        assert!(r.describe().contains("commit check off"));
    }

    #[test]
    fn parses_project_rules() {
        let r = RuleSet::from_toml(
            r#"
            [builtin]
            gate_bypass = false
            verify = 'just check'
            [[rule]]
            id = "grep-for-code"
            tool = "Bash"
            match = '(^|[;&|]\s*)(grep|rg)\s'
            unless_before = 'semble'
            message = "Use semble"
            severity = "note"
            "#,
        )
        .unwrap();
        assert!(!r.gate_bypass);
        assert!(r.verify.is_match("just check"));
        let c = &r.custom[0];
        assert_eq!(
            (c.id.as_str(), c.severity),
            ("grep-for-code", Severity::Note)
        );
        assert!(c.tool.as_ref().unwrap().is_match("Bash"));
        assert!(
            !c.tool.as_ref().unwrap().is_match("BashOutput"),
            "tool is matched whole"
        );
    }

    #[test]
    fn the_harness_choice_is_read_and_written_back() {
        assert_eq!(RuleSet::from_toml("").unwrap().core, None, "not chosen yet");
        let r =
            RuleSet::from_toml("[harness]\ncore = [\"skill:build-slice\", \"hook:Stop\"]").unwrap();
        assert_eq!(
            r.core,
            Some(vec![
                "skill:build-slice".to_string(),
                "hook:Stop".to_string()
            ])
        );
        let err = RuleSet::from_toml("[harness]\ncore = [\"build-slice\"]").unwrap_err();
        assert!(err.contains("harness.core"), "{err}");
        assert!(!is_part_id("skill:a\"b"), "nothing that needs escaping");

        // A file with rules keeps them, comments included; the table is replaced, not doubled.
        let file = "# mine\n[builtin]\ncommit_unasked = true\n\n# my rule\n[[rule]]\nid = \"a\"\nmatch = 'x'\nmessage = \"m\"\n";
        let ids = vec![
            "skill:build-slice".to_string(),
            "agent:verifier".to_string(),
        ];
        let once = set_harness(file, &ids);
        assert!(once.starts_with(file.trim_end()), "{once}");
        assert_eq!(RuleSet::from_toml(&once).unwrap().core, Some(ids.clone()));
        let twice = set_harness(&once, &ids[..1]);
        assert_eq!(twice.matches("[harness]").count(), 1, "{twice}");
        let r = RuleSet::from_toml(&twice).unwrap();
        assert_eq!(r.core, Some(ids[..1].to_vec()));
        assert!(r.commit_unasked && r.custom.len() == 1);

        // The table in the middle: what follows it, and the comment above that, stay.
        let mid = "[harness]\ncore = [\n  \"skill:old\",\n]\n\n# my rule\n[[rule]]\nid = \"a\"\nmatch = 'x'\nmessage = \"m\"\n";
        let out = set_harness(mid, &[]);
        assert!(
            out.contains("core = []") && out.contains("# my rule\n[[rule]]"),
            "{out}"
        );
        assert_eq!(RuleSet::from_toml(&out).unwrap().core, Some(vec![]));
        assert_eq!(
            RuleSet::from_toml(&set_harness("", &ids)).unwrap().core,
            Some(ids)
        );
    }

    #[test]
    fn rejects_bad_config_with_a_reason() {
        for (text, want) in [
            ("[[rule]]\nid='a'\nmatch='('\nmessage='m'", "bad regex"),
            ("[[rule]]\nid='a b'\nmatch='x'\nmessage='m'", "rule id"),
            ("[[rule]]\nid='a'\nmatch='x'\nmessage='m'\n[[rule]]\nid='a'\nmatch='y'\nmessage='m'", "twice"),
            ("[builtin]\ncommit_unaskd = true", "unknown field"),
        ] {
            let err = RuleSet::from_toml(text).unwrap_err();
            assert!(err.contains(want), "{text}: {err}");
        }
    }

    #[test]
    fn commits_inside_text_are_not_commits() {
        let r = RuleSet::default();
        let hit = |c: &str| r.commit.is_match(&shell_words(c));
        assert!(hit("git add . && git commit -m 'fix: x'"));
        assert!(hit("cd a && git commit -q -F - <<'EOF'\nfeat: y\nEOF"));
        assert!(!hit(
            "python3 - <<'EOF'\ns.replace('git commit --no-verify', '')\nEOF"
        ));
        assert!(!hit("sed -i '' 's|git commit|x|' f"));
        assert!(!hit("echo \"remember to git push\""));
        assert!(!r.bypass.is_match(&shell_words(
            "cat <<EOF > t.rs\nassert!(bypass(\"git commit --no-verify\"))\nEOF"
        )));
        assert!(r
            .bypass
            .is_match(&shell_words("git commit --no-verify -m x")));
    }

    #[test]
    fn code_paths() {
        assert!(is_code_path("/repo/src/app.rs"));
        assert!(is_code_path("/repo/pyproject.toml"));
        for p in [
            "/repo/README.md",
            "/private/tmp/x/scratchpad/a.py",
            "/repo/.claude/skills/x/SKILL.md",
            "/repo/notes/a.txt",
            "",
        ] {
            assert!(!is_code_path(p), "{p}");
        }
    }
}
