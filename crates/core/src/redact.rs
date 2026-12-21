//! Masks secrets before any text leaves an adapter. Every output (terminal, wall, JSONL) only ever
//! sees redacted text, so a renderer cannot forget to call this.

use regex::Regex;
use std::borrow::Cow;
use std::sync::LazyLock;

pub const MASK: &str = "[redacted]";

/// Hides the user's home dir, and the user name in it, in what is shown on a page: a screenshot
/// of the wall gets shared. The home dir becomes `~`, in all three spellings a log
/// path has: as it is, escaped inside JSON (`C:\\Users\\me`), and as Claude Code names a project
/// dir (`-Users-me-work-app`, every other character a `-`).
pub struct Home {
    plain: Vec<String>,
    keyed: Option<Regex>,
}

impl Home {
    /// The home dir of whoever runs harnesswatch.
    pub fn of_user() -> Self {
        Self::new(
            crate::home_dir()
                .map(|h| h.display().to_string())
                .as_deref(),
        )
    }

    pub fn new(home: Option<&str>) -> Self {
        // `/` or `C:\` is no home worth hiding, and replacing it would eat every path.
        let Some(home) = home
            .map(|h| h.trim_end_matches(['/', '\\']))
            .filter(|h| h.len() >= 4)
        else {
            return Home {
                plain: Vec::new(),
                keyed: None,
            };
        };
        let mut plain = vec![home.to_string()];
        let escaped = home.replace('\\', "\\\\");
        if escaped != home {
            // Longest first: the escaped spelling contains none of the plain one.
            plain.insert(0, escaped);
        }
        let key: String = home
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        // Only as the start of a dir name: `--root` is not the home `/root`.
        let keyed = Regex::new(&format!(r#"(^|[/\\"\s:])(?:{})"#, regex::escape(&key))).ok();
        Home { plain, keyed }
    }

    pub fn hide<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let mut out = Cow::Borrowed(text);
        for p in &self.plain {
            if out.contains(p.as_str()) {
                out = Cow::Owned(out.replace(p.as_str(), "~"));
            }
        }
        if let Some(re) = &self.keyed {
            if re.is_match(&out) {
                out = Cow::Owned(re.replace_all(&out, "${1}~").into_owned());
            }
        }
        out
    }
}

static TOKENS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"sk-(?:ant-)?[A-Za-z0-9_-]{16,}",
        r"|gh[pousr]_[A-Za-z0-9]{20,}",
        r"|github_pat_[A-Za-z0-9_]{20,}",
        r"|glpat-[A-Za-z0-9_-]{16,}",
        r"|AKIA[0-9A-Z]{16}",
        r"|xox[abprs]-[A-Za-z0-9-]{10,}",
        r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
        r"|-----BEGIN [A-Z ]*PRIVATE KEY-----",
    ))
    .expect("token regex")
});

static ASSIGNED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)((?:bearer|basic)\s+|(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret)["']?\s*[=:]\s*["']?)[^\s"',;&]{6,}"#,
    )
    .expect("assignment regex")
});

pub fn redact(text: &str) -> Cow<'_, str> {
    let step = TOKENS.replace_all(text, MASK);
    if ASSIGNED.is_match(&step) {
        Cow::Owned(
            ASSIGNED
                .replace_all(&step, format!("${{1}}{MASK}"))
                .into_owned(),
        )
    } else {
        step
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_home_dir_is_hidden_in_every_spelling() {
        let unix = Home::new(Some("/Users/jane.roe"));
        assert_eq!(
            unix.hide("/Users/jane.roe/.claude/projects/-Users-jane-roe-work-app/s1.jsonl:12"),
            "~/.claude/projects/~-work-app/s1.jsonl:12"
        );
        assert_eq!(
            unix.hide(r#"{"project":"-Users-jane-roe-work-app","dir":"/Users/jane.roe/work"}"#),
            r#"{"project":"~-work-app","dir":"~/work"}"#
        );
        let win = Home::new(Some(r"C:\Users\jane"));
        assert_eq!(win.hide(r"C:\Users\jane\work\a.rs"), r"~\work\a.rs");
        assert_eq!(
            win.hide(r#"{"dir":"C:\\Users\\jane\\work"}"#),
            r#"{"dir":"~\\work"}"#,
            "as JSON escapes it"
        );
        assert_eq!(
            win.hide(r"C:\Users\jane\.claude\projects\C--Users-jane-work\s.jsonl"),
            r"~\.claude\projects\~-work\s.jsonl"
        );
        // A short home is still only a home at the start of a name.
        let root = Home::new(Some("/root"));
        assert_eq!(
            root.hide("harnesswatch scan --root /root/logs"),
            "harnesswatch scan --root ~/logs"
        );
        assert_eq!(root.hide("/x/-root-app"), "/x/~-app");
        // No home, or one too short to tell from any path: the text is left alone.
        for none in [None, Some("/"), Some(""), Some(r"C:\")] {
            assert_eq!(Home::new(none).hide("/a/b -a-b"), "/a/b -a-b");
        }
    }

    #[test]
    fn masks_known_secret_shapes() {
        let cases = [
            "curl -H 'Authorization: Bearer abcdefghijklmnop123' x",
            "export ANTHROPIC_API_KEY=sk-ant-api03-AAAAAAAAAAAAAAAAAAAA",
            "git remote add o https://ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123@github.com",
            "GITLAB_TOKEN=glpat-ABCDEFGHIJKLMNOPQRST",
            "aws AKIAABCDEFGHIJKLMNOP",
            r#"{"password": "hunter2hunter2"}"#,
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ];
        for c in cases {
            let out = redact(c);
            assert!(out.contains(MASK), "not masked: {c} -> {out}");
            for secret in [
                "abcdefghijklmnop123",
                "AAAAAAAAAAAAAAAAAAAA",
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123",
                "hunter2",
                "dozjgNry",
            ] {
                assert!(!out.contains(secret), "leaked {secret}: {out}");
            }
        }
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        let s = "make verify && git commit -m 'fix(token-list): skeleton'";
        assert_eq!(redact(s), s);
        assert!(matches!(redact(s), Cow::Borrowed(_)));
    }
}
