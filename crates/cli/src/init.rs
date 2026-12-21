//! `harnesswatch init`: writes `harnesswatch.toml` for a harness so nobody has to learn its format.
//!
//! Verify commands are found in build files (code, not prose, so the user's language does not
//! matter); the policy questions are yes/no. Answers come from stdin, one line each; an empty
//! line or end of input takes the default, so `harnesswatch init < /dev/null` is the same as `--yes`.

use harnesswatch_core::rules::{RuleSet, FILE_NAME};
use harnesswatch_core::time::format_utc_minutes;
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

const SKIP_DIRS: [&str; 8] = [
    "node_modules",
    ".git",
    "target",
    "dist",
    ".venv",
    "venv",
    "__pycache__",
    ".worktrees",
];

/// Verify commands, best first per project: `make verify` over `make test`, etc.
pub fn find_verify_commands(root: &Path) -> Vec<String> {
    let mut found = BTreeSet::new();
    for dir in dirs_upto(root, 2) {
        if let Some(c) = from_makefile(&dir.join("Makefile")) {
            found.insert(c);
        }
        if let Some(c) = from_package_json(&dir) {
            found.insert(c);
        }
        if dir.join("Cargo.toml").is_file() {
            found.insert("cargo test".to_string());
        }
        if dir.join("go.mod").is_file() {
            found.insert("go test".to_string());
        }
        if fs::read_to_string(dir.join("pyproject.toml")).is_ok_and(|t| t.contains("pytest"))
            && !dir.join("Makefile").is_file()
        {
            found.insert("pytest".to_string());
        }
        for doc in ["AGENTS.md", "CLAUDE.md"] {
            found.extend(from_instructions(&dir.join(doc)));
        }
    }
    found.into_iter().collect()
}

fn dirs_upto(root: &Path, depth: usize) -> Vec<PathBuf> {
    let mut out = vec![root.to_path_buf()];
    let mut frontier = vec![root.to_path_buf()];
    for _ in 0..depth {
        let mut next = Vec::new();
        for d in &frontier {
            let Ok(entries) = fs::read_dir(d) else {
                continue;
            };
            for e in entries.flatten() {
                let p = e.path();
                let name = e.file_name().to_string_lossy().into_owned();
                if p.is_dir() && !name.starts_with('.') && !SKIP_DIRS.contains(&name.as_str()) {
                    next.push(p);
                }
            }
        }
        next.sort();
        out.extend(next.iter().cloned());
        frontier = next;
    }
    out
}

fn from_makefile(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let targets: BTreeSet<&str> = text
        .lines()
        .filter(|l| !l.starts_with([' ', '\t', '#']))
        .filter_map(|l| l.split_once(':').map(|(t, _)| t.trim()))
        .filter(|t| !t.is_empty() && !t.contains(' ') && !t.starts_with('.'))
        .collect();
    ["verify", "check", "test"]
        .into_iter()
        .find(|t| targets.contains(t))
        .map(|t| format!("make {t}"))
}

fn from_package_json(dir: &Path) -> Option<String> {
    let v: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.join("package.json")).ok()?).ok()?;
    let scripts = v.get("scripts")?.as_object()?;
    let script = ["verify", "check", "test"]
        .into_iter()
        .find(|s| scripts.contains_key(*s))?;
    let runner = if dir.join("pnpm-lock.yaml").is_file() {
        "pnpm"
    } else if dir.join("yarn.lock").is_file() {
        "yarn"
    } else if dir.join("bun.lockb").is_file() || dir.join("bun.lock").is_file() {
        "bun run"
    } else if script == "test" {
        "npm"
    } else {
        "npm run"
    };
    Some(format!("{runner} {script}"))
}

/// Backticked commands in instructions that look like a check: `make check`, `pnpm verify`.
fn from_instructions(path: &Path) -> Vec<String> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    text.split('`')
        .skip(1)
        .step_by(2)
        .map(str::trim)
        .filter(|c| looks_like_check(c))
        .map(str::to_string)
        .collect()
}

/// `make check`, `uv run pytest`, `pnpm verify` — a runner followed by a check word as a word of
/// its own. Not `bin/audit`, `pytest-django`, or a template with `<placeholders>`.
fn looks_like_check(c: &str) -> bool {
    const RUNNERS: [&str; 10] = [
        "make", "pnpm", "npm", "yarn", "bun", "cargo", "uv", "just", "go", "tox",
    ];
    const CHECKS: [&str; 6] = ["verify", "check", "test", "lint", "pytest", "tox"];
    if c.len() > 60 || c.contains(['\n', '<', '>', '{', '$']) {
        return false;
    }
    let words: Vec<&str> = c.split_whitespace().collect();
    let Some(first) = words.first() else {
        return false;
    };
    (RUNNERS.contains(first) || *first == "pytest") && words.iter().any(|w| CHECKS.contains(w))
}

pub struct Answers {
    pub agent_may_commit: bool,
    pub require_verify: bool,
    pub flag_bypass: bool,
    pub use_found: bool,
}

fn ask(
    input: &mut impl BufRead,
    err: &mut impl Write,
    question: &str,
    default: bool,
) -> io::Result<bool> {
    write!(err, "{question} [{}] ", if default { "Y/n" } else { "y/N" })?;
    err.flush()?;
    let mut line = String::new();
    let answer = if input.read_line(&mut line)? == 0 {
        writeln!(err)?;
        default
    } else {
        match line.trim().to_lowercase().chars().next() {
            Some('y' | 'д') => true,
            Some('n' | 'н') => false,
            _ => default,
        }
    };
    Ok(answer)
}

fn toml_str(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

pub fn render(a: &Answers, verify: &[String], now_ms: i64) -> String {
    let list = if a.use_found && !verify.is_empty() {
        format!(
            "verify_commands = [{}]",
            verify
                .iter()
                .map(|c| toml_str(c))
                .collect::<Vec<_>>()
                .join(", ")
        )
    } else {
        "# verify_commands = [\"make verify\"]".to_string()
    };
    format!(
        r#"# harnesswatch rules for this harness. Written by `harnesswatch init` on {date} UTC; edit freely.
# Format and examples: https://github.com/Baukaalm/harnesswatch

[builtin]
# The agent may commit and push on its own: {may}.
# When it may not, harnesswatch flags commits with no request found in the session.
commit_unasked = {commit}

# A turn that edits code ends with a verify run.
unverified_turn = {verify_on}

# Flag skipped checks: --no-verify, HUSKY=0, SKIP=.
gate_bypass = {bypass}

# What counts as a verify run, besides the built-in list (make verify, pnpm test, pytest, …).
{list}

# Words that mean "please commit" in your language. The built-in list knows English and Russian;
# a commit with none of these words before it is reported as unconfirmed.
# ask = '(?i)commit|push|merge'

# Your own rules: a tool call that matches is a violation.
# [[rule]]
# id = "grep-for-code"
# tool = "Bash"
# match = '(^|[;&|]\s*)(grep|rg)\s'
# unless_before = 'semble'
# message = "Code search goes through semble; grep only for literals"
# severity = "note"
"#,
        date = format_utc_minutes(now_ms),
        may = if a.agent_may_commit { "yes" } else { "no" },
        commit = !a.agent_may_commit,
        verify_on = a.require_verify,
        bypass = a.flag_bypass,
    )
}

/// Returns the exit code.
pub fn run(harness: &Path, yes: bool, force: bool, now_ms: i64) -> u8 {
    let path = harness.join(FILE_NAME);
    if path.exists() && !force {
        eprintln!("{} exists; pass --force to replace it", path.display());
        return 1;
    }
    let verify = find_verify_commands(harness);
    let stderr = io::stderr();
    let mut err = stderr.lock();
    let _ = writeln!(err, "harnesswatch init · {}", harness.display());
    if verify.is_empty() {
        let _ = writeln!(err, "verify     none found in Makefile, package.json, Cargo.toml, go.mod, pyproject.toml or AGENTS.md");
    } else {
        let _ = writeln!(err, "verify     found: {}", verify.join(", "));
    }
    let answers = if yes {
        Answers {
            agent_may_commit: true,
            require_verify: true,
            flag_bypass: true,
            use_found: true,
        }
    } else {
        let stdin = io::stdin();
        let mut input = stdin.lock();
        let mut q =
            |text: &str, default: bool| ask(&mut input, &mut err, text, default).unwrap_or(default);
        let use_found = verify.is_empty() || q("Count these as verify runs?", true);
        Answers {
            agent_may_commit: q("May the agent commit and push on its own?", true),
            require_verify: q("Should a turn that edits code end with a verify run?", true),
            flag_bypass: q("Flag skipped checks (--no-verify, HUSKY=0)?", true),
            use_found,
        }
    };
    let text = render(&answers, &verify, now_ms);
    if let Err(e) = RuleSet::from_toml(&text) {
        eprintln!("internal error: generated config does not parse: {e}");
        return 70;
    }
    if let Err(e) = fs::write(&path, text) {
        eprintln!("cannot write {}: {e}", path.display());
        return 74;
    }
    // On stderr: a run with no command goes on to the wall, whose first stdout line is its address.
    eprintln!("wrote {}", path.display());
    0
}

#[cfg(test)]
mod tests {
    use super::looks_like_check;

    #[test]
    fn check_commands_from_prose() {
        for yes in [
            "make check",
            "pnpm verify",
            "uv run --group test pytest",
            "cargo test",
            "pytest",
            "go test ./...",
        ] {
            assert!(looks_like_check(yes), "{yes}");
        }
        for no in [
            "bin/audit",
            "pytest-django",
            "uv run pytest tests/<app>/",
            "pnpm dev",
            "make migrate",
            "npm run check:types",
        ] {
            assert!(!looks_like_check(no), "{no}");
        }
    }
}
