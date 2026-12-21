# harnesswatch

Reads agent session logs (current and past) and shows where the agent drifts from its harness:
rule violations, errors and refusals, loops and idle work, dead harness parts. Rust, local only.

- `make verify` — fmt check, clippy `-D warnings`, tests, and `make npm-test` (the npm packages laid
  out from a debug build and run through the launcher; needs Node 18+). Green before calling work done.
- `make bench` — the speed promise (a scan over 700 MB of synthetic logs within 60 s); CI runs it.
  CI (`.github/workflows/ci.yml`) runs verify on Linux, macOS and Windows and checks `rust-version`.
- Distribution is npm only (`npm/`): `launcher.js` is what `npx harnesswatch` runs, `build.mjs` lays
  out the packages (`harnesswatch` = the launcher, `harnesswatch-<os>-<cpu>` = one binary each, picked
  by npm through `os`/`cpu`; no install script), `test.mjs` proves them. `make npm-pack` packs the
  two for this machine into `target/npm/` to try the real install before a release; it rewrites
  the source paths rustc puts into the binary and stops if the home dir is still in it. A new target goes into
  `TARGETS` in `build.mjs`, `PACKAGES` in `launcher.js` and the matrix of `release.yml`.
- A tag `vX.Y.Z` matching Cargo.toml builds the binaries and publishes the packages with
  provenance (`release.yml`). Release binaries come from CI only: a plain local build carries
  the builder's home path in its panic messages. Never `npm publish` from a laptop.
- Code that touches paths or the environment has to hold on Windows: the home dir comes from
  `harnesswatch_core::home_dir()` (never `HOME` directly), a path may use `\`, and a test that needs
  `sh` is marked `#[cfg(unix)]`.
- `crates/core` — event model (`event.rs`), adapters (`adapters/`), detectors (`detect.rs`: rules,
  thresholds, grouping), rules (`rules.rs`: built-ins + `harnesswatch.toml`), inventory (`inventory.rs`:
  what the harness defines), redaction, time. No output,
  no network: shared by `scan` and `watch`, kept portable.
- `crates/cli` — the `harnesswatch` binary. No command: `init --yes` if the harness has no
  `harnesswatch.toml`, then `watch`. `init` (`init.rs`: verify commands from build files, yes/no
  questions on stdin, writes `harnesswatch.toml`), `scan` (the checks as text; `--debug` prints why
  each finding was raised and the log line of every hit, `--deep` asks the agent CLI), `events`
  (normalized JSONL), `watch`
  (`watch.rs`: std-only HTTP + SSE on 127.0.0.1, `Host` checked; a tailer thread owns the
  detector and polls files every 250 ms; `wall.html` is the page, embedded, no external assets,
  no demo data: it draws only real events).
- `--deep` (`deep.rs`) is the only path off the machine: the user's agent CLI with tools off,
  log text quoted so it cannot close the prompt's tags, answers parsed as JSON/TOML and validated;
  a bad answer leaves a case unconfirmed, never fails the run. Tests use a fake agent (`--agent`).
- A new detector rule: add it to `RULES` with why/fix text, a unit test in `detect.rs`, and a
  fixture project under `tests/fixtures/` where it is the only finding.
- Fixtures in `crates/core/tests/fixtures/` are synthetic: never copy a real log into the repo,
  real logs hold code, secrets and conversations.
- Every text field leaves an adapter through `redact::redact`; a new adapter must too.
- Adapters map tool names onto Claude Code's (`adapters/common.rs::canonical`) so one set of rules
  holds for every harness; a new adapter adds its names there and a test in `crates/core/tests/adapters.rs`.
- Commands keep their full text and line breaks (`clip_lines`): rules match `git commit` or
  `make verify` anywhere in a chain, and `shell_words` drops heredoc bodies and quoted strings.
- CLI tests are hermetic: `HOME` and `--harness` point at `tests/fixtures/harness`, never at the
  developer's own config.
- Nothing may depend on the user's language: words like "commit" in prompts only clear a
  suspicion (`builtin.ask`), never prove one; a check that needs meaning goes to `--deep`.
- Unknown log records are counted (`LineStats`), never fatal: formats are undocumented and drift.
- The repo is public and its author works on private projects next to it: no name, path, ticket
  key, log line or screenshot of another project goes into code, tests, fixtures or docs. Use
  made-up names (`billing`, `mobile`, `site`). `docs/briefs/` and `docs/design/` stay local
  (`.gitignore`).
- The wall is the only page the product has. Every message to it passes `redact::Home`, so the home
  dir shows as `~`; a new field that carries a path needs no extra care, a new way out of the
  process (a file, a second endpoint) does.
- `demo/` makes the README recording: `harness.py` writes a made-up harness and sessions,
  `stage.js` plays the film over the real wall. The binary has no demo mode and gets none.
- `docs/index.html` is the landing page (GitHub Pages from `/docs`): one file, hand-written CSS in
  the wall's graphite look, fonts in `docs/fonts/`. README and landing show the same install
  prompt: change both.
