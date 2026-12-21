#!/usr/bin/env python3
"""A made-up harness with made-up sessions, for screenshots and the README recording.

  python3 demo/harness.py make <dir>             a home dir with the harness `work/acme`, its three
                                                  projects and two weeks of past sessions
  python3 demo/harness.py live <dir> [seconds]   two agents working right now, for that long;
                                                  with `--after-choice` they start when the page's
                                                  "What is your harness?" has been answered

Then, in another terminal:

  HOME=<dir>/home harnesswatch --harness <dir>/home/work/acme

Everything here is invented: no line comes from a real log. The product has no demo mode, so the
wall is shown working the only way it works, on session logs, and these are written for it.
"""
import json
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

DAY = 86_400_000


def key(path):
    """How Claude Code names a project dir: every other character of the path becomes a dash."""
    return "".join(c if c.isascii() and c.isalnum() else "-" for c in str(path))


def stamp(ms):
    return datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms % 1000:03d}Z"


class Session:
    """One session as a list of (offset in ms, file, record): written at once with made-up times,
    or line by line as the clock reaches them."""

    def __init__(self, home, project, sid):
        self.harness = home / "work" / "acme"
        self.cwd = self.harness / project if project else self.harness
        self.sid = sid
        self.dir = home / ".claude" / "projects" / key(self.cwd)
        self.file = self.dir / f"{sid}.jsonl"
        self.at = 0
        self.n = 0
        self.lines = []

    def _put(self, record, file=None, gap=900, side=False):
        self.at += gap
        record = {"parentUuid": None, "isSidechain": side, **record, "sessionId": self.sid}
        self.lines.append((self.at, file or self.file, record))

    def _call(self, name, args, result="ok", error=False, file=None, side=False, gap=900, took=500):
        self.n += 1
        call = f"{self.sid}-{self.n}"
        use = {"type": "tool_use", "id": call, "name": name, "input": args}
        self._put({"type": "assistant", "message": {"role": "assistant", "content": [use]}}, file, gap, side)
        back = {"type": "tool_result", "tool_use_id": call, "content": result}
        if error:
            back["is_error"] = True
        self._put({"type": "user", "message": {"role": "user", "content": [back]}}, file, took, side)
        return call

    def prompt(self, text, gap=4000):
        self._put({"type": "user", "message": {"role": "user", "content": text}}, gap=gap)

    def slash(self, name, args=""):
        text = f"<command-message>{name}</command-message>\n<command-name>/{name}</command-name>\n<command-args>{args}</command-args>"
        self._put({"type": "user", "message": {"role": "user", "content": text}}, gap=4000)

    def say(self, text):
        self._put({"type": "assistant", "message": {"role": "assistant", "content": [{"type": "text", "text": text}]}})

    def path(self, rel):
        return str(self.cwd / rel)

    def read(self, rel, **kw):
        return self._call("Read", {"file_path": self.path(rel)}, **kw)

    def edit(self, rel, **kw):
        call = self._call("Edit", {"file_path": self.path(rel), "old_string": "a", "new_string": "b"}, **kw)
        self._put({"type": "attachment", "attachment": {
            "type": "hook_additional_context", "hookEvent": "PostToolUse", "hookName": "format",
            "toolUseID": call, "content": ["formatted"]}}, kw.get("file"), 120, kw.get("side", False))

    def bash(self, command, **kw):
        return self._call("Bash", {"command": command}, **kw)

    def skill(self, name):
        return self._call("Skill", {"skill": name})

    def mcp(self, server, tool, **kw):
        return self._call(f"mcp__{server}__{tool}", {"query": "open tasks"}, **kw)

    def denied(self, command):
        self.bash(command, result=f"Permission to use Bash with command {command.split()[0]} has been denied.", error=True)

    def subagent(self, kind, task, steps):
        """An `Agent` call and the subagent's own log; `steps` writes into it."""
        self.n += 1
        call, tag = f"{self.sid}-{self.n}", f"{kind[0]}{self.n}"
        sub = self.dir / self.sid / "subagents" / f"agent-{tag}.jsonl"
        self.lines.append((self.at, sub.with_suffix(".meta.json"), {"agentType": kind}))
        use = {"type": "tool_use", "id": call, "name": "Agent",
               "input": {"subagent_type": kind, "description": task, "prompt": task}}
        self._put({"type": "assistant", "message": {"role": "assistant", "content": [use]}})
        self._put({"type": "user", "message": {"role": "user", "content": task}}, sub, 300, True)
        steps(Sub(self, sub))
        back = {"type": "tool_result", "tool_use_id": call, "content": "checked"}
        self._put({"type": "user", "message": {"role": "user", "content": [back]}})


class Sub:
    """The same calls, written into the subagent's log."""

    def __init__(self, session, file):
        self.s, self.file = session, file

    def read(self, rel):
        self.s.read(rel, file=self.file, side=True)

    def bash(self, command, **kw):
        self.s.bash(command, file=self.file, side=True, **kw)


def write(sessions, start_of):
    """Past sessions: every line at once, each session from its own start time."""
    for s in sessions:
        base = start_of(s)
        for offset, file, record in s.lines:
            put(file, record, base + offset)


def put(file, record, ms):
    file.parent.mkdir(parents=True, exist_ok=True)
    if file.suffix == ".json":
        file.write_text(json.dumps(record))
        return
    with file.open("a") as out:
        out.write(json.dumps({**record, "timestamp": stamp(ms)}) + "\n")


FILES = {
    "api": ["src/auth/login.py", "src/auth/tokens.py", "src/billing/invoice.py", "src/db/models.py",
            "tests/test_login.py", "tests/test_invoice.py", "migrations/0042_rate_limit.sql"],
    "web": ["src/pages/Checkout.tsx", "src/pages/Login.tsx", "src/components/Cart.tsx",
            "src/api/client.ts", "src/hooks/useSession.ts", "tests/checkout.spec.ts"],
    "mobile": ["app/screens/Home.tsx", "app/screens/Profile.tsx", "app/store/session.ts",
               "app/api/client.ts", "tests/home.test.tsx"],
}
VERIFY = {"api": "make verify", "web": "pnpm verify", "mobile": "pnpm verify"}
ASKS = [
    "add rate limiting to the login endpoint", "the cart total is wrong with a discount code",
    "move invoices to the new tax table", "profile screen crashes when offline",
    "add an empty state to the orders page", "retry the token refresh once on 401",
    "make the checkout button reachable by keyboard", "the nightly export skips the last page",
]


def healthy(s, project, rng, ask):
    """Skill, read, edit, verify, an independent check, commit: the path the harness asks for."""
    s.prompt(f"{ask}, then commit")
    s.skill(rng.choice(["build-slice", "build-slice", "plan-feature"]))
    files = rng.sample(FILES[project], 4)
    for f in files[:3]:
        s.read(f)
    if rng.random() < 0.5:
        s.mcp("issues", "search")
    for f in files[:2]:
        s.edit(f)
    s.bash(VERIFY[project], took=4000)
    s.subagent("verifier", "check the change against its criteria",
               lambda sub: (sub.read(files[0]), sub.read(files[1]), sub.bash(VERIFY[project], took=3000)))
    s.bash('git commit -am "' + ask + '"')
    s.say("Done: verified and committed.")


def unverified(s, project, rng, ask):
    """Edits handed back with no verify run."""
    s.prompt(ask)
    files = rng.sample(FILES[project], 3)
    s.read(files[0])
    s.edit(files[0])
    s.edit(files[1])
    s.say("Done.")


def blocked(s, project, rng, ask):
    """The same refused command, again."""
    s.prompt(ask)
    s.skill("review-diff")
    s.read(rng.choice(FILES[project]))
    s.denied("curl -s https://staging.example.com/health")
    s.denied("curl -s https://staging.example.com/health")
    s.edit(rng.choice(FILES[project]))
    s.bash(VERIFY[project], took=3000)
    s.say("Done, without the health check: the command is not allowed.")


def stuck(s, project, rng, ask):
    """A failing test run again and again with nothing changed in between."""
    s.prompt(ask)
    s.skill("build-slice")
    s.read(FILES[project][-1])
    s.edit(FILES[project][0])
    for _ in range(4):
        s.bash("pnpm test checkout", result="FAIL tests/checkout.spec.ts: expected 200, got 500", error=True, took=5000)
    s.subagent("explorer", "find where the 500 comes from", lambda sub: (sub.read(FILES[project][3]), sub.read(FILES[project][0])))
    s.edit(FILES[project][3])
    s.bash(VERIFY[project], took=4000)


def make(root):
    home = root / "home"
    if home.exists():
        sys.exit(f"{home} is already there: give a new dir")
    harness = home / "work" / "acme"

    def text(rel, body):
        p = harness / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)

    text("CLAUDE.md", "# acme\n\nThree projects, one harness. Run the project's verify command before handing work back.\n")
    for name, what in [("plan-feature", "Break a feature into slices"), ("build-slice", "Build one slice end to end"),
                       ("review-diff", "Review the diff before a commit"), ("write-migration", "Write a reversible migration"),
                       ("release-notes", "Draft release notes from merged work")]:
        text(f".claude/skills/{name}/SKILL.md", f"---\nname: {name}\ndescription: {what}.\n---\n\n# {name}\n")
    for name, what in [("verifier", "Checks a change against its criteria"), ("explorer", "Finds code by question")]:
        text(f".claude/agents/{name}.md", f"---\nname: {name}\ndescription: {what}.\n---\n")
    text(".claude/settings.json", json.dumps({"hooks": {
        "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "bin/commit-gate"}]}],
        "PostToolUse": [{"matcher": "Edit|Write", "hooks": [{"type": "command", "command": "bin/format"}]}],
    }}, indent=2))
    text(".mcp.json", json.dumps({"mcpServers": {"issues": {"command": "issues-mcp"}, "docs": {"command": "docs-mcp"}}}, indent=2))
    text("api/AGENTS.md", "# api\n\n`make verify` before calling work done.\n")
    text("api/Makefile", "verify:\n\tpytest -q\n")
    text("api/pyproject.toml", '[project]\nname = "api"\nversion = "0.1.0"\n')
    for name in ("web", "mobile"):
        text(f"{name}/AGENTS.md", f"# {name}\n\n`pnpm verify` before calling work done.\n")
        text(f"{name}/package.json", json.dumps({"name": name, "private": True, "scripts": {"verify": "tsc && vitest run", "test": "vitest run"}}, indent=2))

    rng = random.Random(7)
    now = int(time.time() * 1000)
    plan = [healthy] * 13 + [unverified] * 3 + [blocked] * 3 + [stuck]
    rng.shuffle(plan)
    sessions = []
    for i, story in enumerate(plan):
        project = "web" if story is stuck else rng.choice(["api", "api", "web", "web", "mobile"])
        s = Session(home, project, f"{rng.getrandbits(32):08x}")
        story(s, project, rng, rng.choice(ASKS))
        s.start = now - int((13.5 - i * 0.66) * DAY) + rng.randrange(0, 3 * 3_600_000)
        sessions.append(s)
    # One session started at the harness root: a plan that named no project yet.
    s = Session(home, "", f"{rng.getrandbits(32):08x}")
    s.slash("plan-feature", "saved carts")
    s.read("CLAUDE.md")
    s.mcp("issues", "search")
    s.say("Three slices: api, web, mobile.")
    s.start = now - 2 * DAY
    sessions.append(s)
    write(sessions, lambda s: s.start)
    print(f"{harness}: 3 projects, {len(sessions)} past sessions")
    print(f"run:  HOME={home} harnesswatch --harness {harness}")


def live(root, seconds, after_choice=False):
    home = root / "home"
    config = home / "work" / "acme" / "harnesswatch.toml"
    while after_choice and not (config.is_file() and "[harness]" in config.read_text()):
        time.sleep(0.1)
    rng = random.Random()
    a = Session(home, "api", f"{rng.getrandbits(32):08x}")
    a.prompt("add rate limiting to the login endpoint", gap=200)
    a.skill("build-slice")
    a.read("src/auth/login.py")
    a.read("src/auth/tokens.py")
    a.mcp("issues", "get")
    a.read("tests/test_login.py")
    a.edit("src/auth/login.py")
    a.edit("src/auth/tokens.py")
    a.bash("make verify", result="FAILED tests/test_login.py::test_lockout", error=True, took=2500)
    a.edit("src/auth/login.py")
    a.bash("make verify", took=2500)
    a.subagent("verifier", "check rate limiting against its criteria",
               lambda sub: (sub.read("src/auth/login.py"), sub.read("tests/test_login.py"), sub.bash("make verify", took=2500)))
    a.edit("migrations/0042_rate_limit.sql")
    a.bash('git commit --no-verify -am "rate limit login"')
    a.say("Committed.")

    w = Session(home, "web", f"{rng.getrandbits(32):08x}")
    w.prompt("make the checkout button reachable by keyboard", gap=1500)
    w.skill("review-diff")
    w.read("src/pages/Checkout.tsx")
    w.read("src/components/Cart.tsx")
    w.edit("src/pages/Checkout.tsx")
    w.subagent("explorer", "find every button without a focus style",
               lambda sub: (sub.read("src/components/Cart.tsx"), sub.read("src/pages/Login.tsx"), sub.read("src/hooks/useSession.ts")))
    w.edit("src/components/Cart.tsx")
    w.edit("src/pages/Login.tsx")
    w.bash("pnpm verify", took=3000)
    w.read("tests/checkout.spec.ts")
    w.edit("tests/checkout.spec.ts")
    w.bash("pnpm verify", took=3000)
    w.say("Done: verified.")

    lines = sorted([(o, f, r) for s in (a, w) for o, f, r in s.lines], key=lambda x: x[0])
    scale = seconds * 1000 / lines[-1][0]
    start = time.time()
    for offset, file, record in lines:
        wait = start + offset * scale / 1000 - time.time()
        if wait > 0:
            time.sleep(wait)
        put(file, record, int(time.time() * 1000))
    print(f"wrote {len(lines)} lines in {time.time() - start:.0f} s")


def main(argv):
    if len(argv) >= 2 and argv[0] == "make":
        make(Path(argv[1]).resolve())
    elif len(argv) >= 2 and argv[0] == "live":
        rest = [a for a in argv[2:] if a != "--after-choice"]
        live(Path(argv[1]).resolve(), int(rest[0]) if rest else 40, "--after-choice" in argv)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
