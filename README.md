# harnesswatch

harnesswatch shows whether your coding agent follows the harness you set up for it: the rules
in CLAUDE.md or AGENTS.md, the skills, the hooks, the verify command. It reads the agent's
session logs on your machine and opens a page on localhost that lists what went wrong: turns
that ended without a verify run, tool calls that failed or were refused, loops, and parts of
the harness that no session used. The page updates while the agent works.

It is one Rust binary, installed through npm. It makes no network requests.

![harnesswatch: run it, say what your harness is, watch the agents and the findings](docs/demo.gif)

## Install

The easy way is to let your agent do it. Open Claude Code, Codex CLI, Gemini CLI, Kimi CLI or
OpenCode in the folder that holds your CLAUDE.md or AGENTS.md and paste this:

```text
Install harnesswatch for this project and check that it sees my agent sessions.

harnesswatch is an open-source CLI (https://github.com/Baukaalm/harnesswatch, Apache-2.0). It reads the session logs of coding agents on this machine and shows where the agent drifts from the harness. It runs locally and sends nothing anywhere.

1. Find the harness root: the folder that holds my agent instructions and settings (CLAUDE.md, AGENTS.md, GEMINI.md, .claude/, .codex/, .gemini/, opencode.json). Start in the current folder and go up. Several candidates: ask me which one. Run every next step from that folder.
2. If `harnesswatch` is not on PATH, install it with `npm install -g harnesswatch`. No npm, or the install needs sudo: stop and ask me. Never use sudo.
3. No harnesswatch.toml in the harness root: run `harnesswatch init --yes`. There is one: keep it as it is.
4. Run `harnesswatch scan`. If it finds no sessions, tell me which log folders it looked in and stop there.
5. Start the wall detached, so that it keeps running after this session ends: `nohup harnesswatch watch --no-open > /tmp/harnesswatch.log 2>&1 &`. The first line of that log is the address, http://127.0.0.1:4377/ unless that port is taken.
6. Tell me: the verify commands `init` found, the scan summary in three lines, and the address of the wall. I open it and say there which parts are my harness.

Do not edit my instructions, hooks or settings. Do not commit. Do not run anything with `--deep` (it sends text to an agent CLI) unless I ask.
```

Or run it yourself in the same folder:

```sh
npx harnesswatch
```

The first run looks for your verify commands, writes `harnesswatch.toml` next to your
instructions and opens `http://127.0.0.1:4377/`. The page asks once which skills, subagents,
hooks and MCP servers are part of your harness. Later runs open the page right away.

You need Node 18 or newer. npm downloads a prebuilt binary for macOS (Apple silicon and Intel)
or Linux (x86-64 and arm64). To keep the command installed, use `npm install -g harnesswatch`.

Windows is not in npm yet: the registry refused the name of the Windows package, and 0.1.0 went
out without it. Until that is sorted out, build it [from source](#from-source); it builds and
passes the tests on Windows.

## What it checks

| Question | What counts as a finding |
| --- | --- |
| Does the agent follow your rules? | A turn that ended with edited code and no verify run after the last edit. A commit made with `--no-verify`, `HUSKY=0` or `SKIP=`. A commit or push nobody asked for (off by default, see below). Rules you write yourself. |
| Do tool calls go through? | The same command refused twice or more, the same tool error three times or more, a hook that blocked the agent or failed. The page also shows the share of calls that failed. |
| Does it work without looping? | The same call three times in a row, a failing call repeated three times, an edit undone by a later edit, a subagent that started and never returned, a tool call that took over 15 minutes. |
| Is your harness used? | Skills, commands, subagents, hooks and MCP servers that no session used in the period. |

Each finding says why it matters, what to change, and which log lines it came from.

The check for unasked commits is off by default. It works by looking for a request in your
prompts, and a word list cannot do that in every language, so on its own it only raises a note.
`scan --deep` asks your agent CLI to read the prompts and decide.

## Commands

```sh
harnesswatch                  # set up on the first run, then open the page
harnesswatch watch            # open the page without the first-run setup
harnesswatch scan             # the same checks as text, for the last 14 days
harnesswatch scan --debug     # also print why each finding was raised and its file:line
harnesswatch scan --deep      # ask your agent CLI whether each commit was requested
harnesswatch init --force     # answer the setup questions yourself
harnesswatch init --deep      # draft rules from CLAUDE.md / AGENTS.md
harnesswatch events --since 1d | head    # the normalized events, one JSON per line
```

Common flags: `--since 14d` (also `36h`, `90m`), `--harness DIR` if you are not in the harness
folder, `--port N`, `--no-open`, `--from codex` (or `claude-code`, `gemini`, `kimi`, `opencode`,
`jsonl`) to read one tool only, `--root DIR` to read logs from another folder.

One difference between the two views: the page leaves out sessions that never touched the
harness folder, and `scan` counts every session it finds.

## Setup and your own rules

`harnesswatch init` writes `harnesswatch.toml` in the harness folder. It takes verify commands
from Makefile, package.json, Cargo.toml, go.mod, pyproject.toml and AGENTS.md, and asks whether
the agent is allowed to commit on its own. Running `harnesswatch` with no command does the same
with the default answers.

Your own rules go into the same file:

```toml
[[rule]]
id = "raw-pytest"
tool = "Bash"
match = '(^|[;&|]\s*)pytest\b'
message = "Tests run through `make test`, not pytest directly"
severity = "note"
```

`tool` and `match` are regular expressions for the tool name and for what it was called with.
`unless_before` is optional: the rule is skipped when an earlier call or prompt in the session
matches it.

## The page

The headline names the first thing to fix. Under it are the four questions, then a map of your
harness, the list of findings and the activity log.

On the first open the page asks what your harness is. Tick the skills, subagents, hooks and MCP
servers that belong to it; the ones defined in the harness folder are ticked already. The
choice is saved to `harnesswatch.toml` and you can change it from the page later:

```toml
[harness]
core = ["skill:build-slice", "agent:verifier", "hook:PreToolUse"]
```

After that the map shows only those parts. Everything else you have installed is grouped as
extra tools, and "never used" findings are raised only for the parts you picked. Folders inside
the harness folder that have sessions are shown as its projects.

The page has two tabs:

- **Current session** covers the last hour. Agents are drawn on the map and move as they make
  calls. A new event shows up within two seconds. Here an error or a loop becomes the headline
  only after five repeats or when it happens in two sessions.
- **All sessions** covers the whole period (14 days unless you pass `--since`). The table under
  the map lets you open one session and see only its calls and findings.

A line on the map is the path of an agent from one box to another; a thicker line means it
went that way more often. Click a box to count only what happened there. Parts that were not
used are folded into one chip per zone, and a click on the chip lists them. The tab and the
session you picked are kept in the address, so a reload does not lose them.

If a finding looks wrong, run `harnesswatch scan --debug`. It prints the reason and the
`file:line` of every hit, so you can read the log record yourself.

## `--deep`

`--deep` is the only mode that sends text anywhere, and it sends it to the agent CLI you already
have: `claude`, `codex` or `gemini` from PATH, or any command given with `--agent CMD` that
reads a prompt on stdin and answers on stdout. The agent runs with its tools off.

- `scan --deep` sends the prompts of a session (with secrets masked) together with each commit
  that no prompt seems to ask for. The answer either drops the finding or confirms it.
- `init --deep` sends CLAUDE.md and AGENTS.md and writes proposed rules to
  `harnesswatch.draft.toml`. Nothing from the draft applies until you move it into
  `harnesswatch.toml`.

Without an agent CLI `scan --deep` runs the normal scan and says that the deep step was
skipped; `init --deep` stops and says what it needs.

## Privacy

harnesswatch reads the session logs in your home directory and writes one file,
`harnesswatch.toml`. The page is served on 127.0.0.1 only and answers only to its own `Host`.
Tokens and keys are masked in everything it prints. Your home directory is shown as `~`, so a
screenshot does not carry your user name.

The page does quote the commands the agent ran and what the tools answered, as they are in the
log. Look at a screenshot before you post it.

## Status

Early. Claude Code is the adapter that has been used on real sessions. Codex CLI, Gemini CLI,
Kimi CLI and OpenCode are tested on sample logs only, and their log formats are undocumented,
so expect breakage when they change. Records it cannot parse are counted and reported, not
fatal. OpenCode keeps its sessions in SQLite, and reading them needs the `sqlite3` command.
For any other tool there is a small [JSONL event format](docs/events.md) you can write yourself.

Reading 700 MB of logs takes a bit over a second on a laptop, and a CI job fails if it ever
takes a minute (`make bench`). The dependencies are `serde`, `serde_json`, `regex` and `toml`;
the HTTP server uses the standard library, and `unsafe` is forbidden in both crates.

## From source

With Rust 1.85 or newer:

```sh
cargo install --locked --git https://github.com/Baukaalm/harnesswatch harnesswatch
```

Or clone the repo and run `cargo build --release`; the binary is `target/release/harnesswatch`.
`make verify` runs the formatter, clippy and the tests.

The npm packages are built by the release workflow from this source. There is one package per
OS and CPU with the binary inside, and `harnesswatch` itself, which is a short launcher script
with no install script.

The recording at the top shows the real page on a made-up harness. `demo/harness.py` writes
that harness and its sessions, and `demo/stage.js` drives the recording.

## If it helped

This is a spare-time project. If it showed you something about your harness that you did not
know, a [star on GitHub](https://github.com/Baukaalm/harnesswatch) helps other people find it.
