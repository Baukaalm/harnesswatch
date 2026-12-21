//! What the harness defines: skills, commands, subagents, hooks, MCP servers. The dead-harness
//! check compares this with what sessions actually used; the wall (later) draws it as nodes.
//! Reads names and matchers only: never the values of MCP env or headers.

use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Skill,
    Command,
    Agent,
    Hook,
    Mcp,
}

impl ItemKind {
    pub fn label(self) -> &'static str {
        match self {
            ItemKind::Skill => "skill",
            ItemKind::Command => "command",
            ItemKind::Agent => "subagent",
            ItemKind::Hook => "hook",
            ItemKind::Mcp => "MCP server",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Project,
    User,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Item {
    pub kind: ItemKind,
    pub name: String,
    pub scope: Scope,
    /// The file that defines it.
    pub source: String,
    /// Hooks: the event (`PreToolUse`, `Stop`, …).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    /// Hooks: the tool matcher, a regex over tool names; `None` matches every tool.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matcher: Option<String>,
}

impl Item {
    /// The id `harness.core` and the wall know this part by. A plugin skill `plugin:name` goes
    /// by its bare name, as sessions call it; a hook by its event.
    pub fn part_id(&self) -> String {
        match self.kind {
            ItemKind::Skill | ItemKind::Command => {
                format!(
                    "skill:{}",
                    self.name.rsplit(':').next().unwrap_or(&self.name)
                )
            }
            ItemKind::Agent => format!("agent:{}", self.name),
            ItemKind::Mcp => format!("mcp:{}", self.name),
            ItemKind::Hook => format!("hook:{}", self.event.as_deref().unwrap_or("hook")),
        }
    }
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct Inventory {
    pub items: Vec<Item>,
}

impl Inventory {
    pub fn count(&self, kind: ItemKind) -> usize {
        self.items.iter().filter(|i| i.kind == kind).count()
    }
}

/// `name:` from a Markdown file's front matter.
fn front_matter_name(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    if lines.next()?.trim() != "---" {
        return None;
    }
    for l in lines {
        if l.trim() == "---" {
            break;
        }
        if let Some(v) = l.strip_prefix("name:") {
            let v = v.trim().trim_matches(['"', '\'']);
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn read_json(path: &Path) -> Option<Value> {
    serde_json::from_str(&fs::read_to_string(path).ok()?).ok()
}

fn show(p: &Path) -> String {
    let s = p.display().to_string();
    match crate::home_dir().map(|h| h.display().to_string()) {
        Some(h) if h.len() > 1 => s.replace(&h, "~"),
        _ => s,
    }
}

fn skills(dir: &Path, scope: Scope, out: &mut Vec<Item>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let file = e.path().join("SKILL.md");
        if file.is_file() {
            let name = front_matter_name(&file)
                .unwrap_or_else(|| e.file_name().to_string_lossy().into_owned());
            out.push(Item {
                kind: ItemKind::Skill,
                name,
                scope,
                source: show(&file),
                event: None,
                matcher: None,
            });
        }
    }
}

fn markdown_items(dir: &Path, kind: ItemKind, scope: Scope, nested: bool, out: &mut Vec<Item>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() && nested {
            markdown_items(&p, kind, scope, nested, out);
        } else if p.extension().is_some_and(|x| x == "md") {
            let stem = p
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let name = if kind == ItemKind::Agent {
                front_matter_name(&p).unwrap_or(stem)
            } else {
                stem
            };
            out.push(Item {
                kind,
                name,
                scope,
                source: show(&p),
                event: None,
                matcher: None,
            });
        }
    }
}

fn hooks(settings: &Path, scope: Scope, out: &mut Vec<Item>) {
    let Some(hooks) = read_json(settings).and_then(|s| s.get("hooks").cloned()) else {
        return;
    };
    let Some(events) = hooks.as_object() else {
        return;
    };
    for (event, groups) in events {
        for g in groups.as_array().into_iter().flatten() {
            let matcher = g
                .get("matcher")
                .and_then(Value::as_str)
                .filter(|m| !m.is_empty() && *m != "*")
                .map(str::to_string);
            for h in g
                .get("hooks")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let name = h
                    .get("command")
                    .or_else(|| h.get("url"))
                    .or_else(|| h.get("prompt"))
                    .and_then(Value::as_str)
                    .unwrap_or("?")
                    .to_string();
                out.push(Item {
                    kind: ItemKind::Hook,
                    name,
                    scope,
                    source: show(settings),
                    event: Some(event.clone()),
                    matcher: matcher.clone(),
                });
            }
        }
    }
}

fn mcp_servers(v: Option<&Value>, scope: Scope, source: &Path, out: &mut Vec<Item>) {
    for name in v
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|m| m.keys())
    {
        out.push(Item {
            kind: ItemKind::Mcp,
            name: name.clone(),
            scope,
            source: show(source),
            event: None,
            matcher: None,
        });
    }
}

/// Claude Code: the project's `.claude/` and `.mcp.json`, the user's `~/.claude/` and
/// `~/.claude.json` (user servers and this project's entry). Plugins are not read yet.
pub fn claude_code(project: &Path, home: &Path) -> Inventory {
    let mut items = Vec::new();
    let pc = project.join(".claude");
    let uc = home.join(".claude");
    skills(&pc.join("skills"), Scope::Project, &mut items);
    skills(&uc.join("skills"), Scope::User, &mut items);
    markdown_items(
        &pc.join("commands"),
        ItemKind::Command,
        Scope::Project,
        true,
        &mut items,
    );
    markdown_items(
        &uc.join("commands"),
        ItemKind::Command,
        Scope::User,
        true,
        &mut items,
    );
    markdown_items(
        &pc.join("agents"),
        ItemKind::Agent,
        Scope::Project,
        false,
        &mut items,
    );
    markdown_items(
        &uc.join("agents"),
        ItemKind::Agent,
        Scope::User,
        false,
        &mut items,
    );
    for f in ["settings.json", "settings.local.json"] {
        hooks(&pc.join(f), Scope::Project, &mut items);
    }
    hooks(&uc.join("settings.json"), Scope::User, &mut items);
    let mcp = project.join(".mcp.json");
    mcp_servers(
        read_json(&mcp).as_ref().and_then(|v| v.get("mcpServers")),
        Scope::Project,
        &mcp,
        &mut items,
    );
    let user_json: PathBuf = home.join(".claude.json");
    if let Some(u) = read_json(&user_json) {
        mcp_servers(u.get("mcpServers"), Scope::User, &user_json, &mut items);
        let key = project.display().to_string();
        mcp_servers(
            u.pointer(&format!(
                "/projects/{}/mcpServers",
                key.replace('~', "~0").replace('/', "~1")
            )),
            Scope::Project,
            &user_json,
            &mut items,
        );
    }
    items.sort_by(|a, b| (a.kind, a.scope, &a.name).cmp(&(b.kind, b.scope, &b.name)));
    items.dedup_by(|a, b| {
        a.kind == b.kind && a.name == b.name && a.event == b.event && a.matcher == b.matcher
    });
    Inventory { items }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (PathBuf, PathBuf) {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/harness");
        (base.join("project"), base.join("home"))
    }

    #[test]
    fn reads_every_kind_from_project_and_user() {
        let (project, home) = fixture();
        let inv = claude_code(&project, &home);
        let names = |k| {
            inv.items
                .iter()
                .filter(|i| i.kind == k)
                .map(|i| i.name.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names(ItemKind::Skill),
            ["build-slice", "renamed-skill", "user-skill"]
        );
        assert_eq!(names(ItemKind::Command), ["deploy"]);
        assert_eq!(names(ItemKind::Agent), ["verifier"]);
        assert_eq!(names(ItemKind::Mcp), ["docs", "chrome-devtools", "semble"]);
        let hooks: Vec<_> = inv
            .items
            .iter()
            .filter(|i| i.kind == ItemKind::Hook)
            .collect();
        assert_eq!(hooks.len(), 3);
        let gate = hooks
            .iter()
            .find(|h| h.name.contains("commit-gate"))
            .unwrap();
        assert_eq!(
            (gate.event.as_deref(), gate.matcher.as_deref()),
            (Some("PreToolUse"), Some("Bash"))
        );
        assert!(hooks
            .iter()
            .any(|h| h.event.as_deref() == Some("Stop") && h.matcher.is_none()));
    }

    #[test]
    fn never_reads_secret_values() {
        let (project, home) = fixture();
        let out = serde_json::to_string(&claude_code(&project, &home)).unwrap();
        assert!(!out.contains("supersecret"));
    }

    #[test]
    fn missing_dirs_are_an_empty_inventory() {
        let nowhere = PathBuf::from("/nonexistent/harnesswatch");
        assert!(claude_code(&nowhere, &nowhere).items.is_empty());
    }
}
