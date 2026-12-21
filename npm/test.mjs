// Proves the npm packages work on this machine: lays them out from a built binary, checks what
// `npm pack` would publish, installs them the way npm lays packages out, and runs the launcher.
//
//   node npm/test.mjs <path to a harnesswatch binary built for this machine>
import assert from 'node:assert/strict';
import { execFileSync, execSync, spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { TARGETS, launcher, packageName, platform, version } from './build.mjs';

let binary = process.argv[2];
if (!binary) {
  console.error('usage: test.mjs <binary>');
  process.exit(64);
}
if (process.platform === 'win32' && !binary.endsWith('.exe')) binary += '.exe';

const here = { os: process.platform, cpu: process.arch };
const target = Object.keys(TARGETS).find(
  (t) => TARGETS[t].os === here.os && TARGETS[t].cpu === here.cpu,
);
assert.ok(target, `no npm package is built for ${here.os} ${here.cpu}`);

const work = mkdtempSync(join(tmpdir(), 'harnesswatch-npm-'));
try {
  const out = join(work, 'out');
  const binDir = platform(target, resolve(binary), out);
  const mainDir = launcher(out);

  // What would be published: the binary, runnable, and nothing that was not meant to go.
  const packed = (dir) => JSON.parse(execSync('npm pack --dry-run --json', { cwd: dir }))[0].files;
  const exe = here.os === 'win32' ? 'bin/harnesswatch.exe' : 'bin/harnesswatch';
  const binFiles = packed(binDir);
  assert.deepEqual(binFiles.map((f) => f.path).sort(), ['LICENSE', 'README.md', exe, 'package.json'].sort());
  if (here.os !== 'win32') {
    assert.equal(binFiles.find((f) => f.path === exe).mode & 0o111, 0o111, 'the binary is packed executable');
  }
  assert.deepEqual(
    packed(mainDir).map((f) => f.path).sort(),
    ['LICENSE', 'README.md', 'bin/harnesswatch.js', 'package.json'],
  );

  // Installed side by side, as npm does it.
  const modules = join(work, 'app', 'node_modules');
  mkdirSync(modules, { recursive: true });
  cpSync(mainDir, join(modules, 'harnesswatch'), { recursive: true });
  const entry = join(modules, 'harnesswatch', 'bin', 'harnesswatch.js');
  // An empty home: the run must not read the session logs of whoever runs the test.
  const home = join(work, 'home');
  mkdirSync(home);
  const env = { ...process.env, HOME: home, USERPROFILE: home };
  const run = (...args) => spawnSync(process.execPath, [entry, ...args], { encoding: 'utf8', env });

  // Without the binary package the launcher says what is missing instead of a stack trace.
  const alone = run('--version');
  assert.equal(alone.status, 1);
  assert.match(alone.stderr, new RegExp(`the package ${packageName(here)} is not installed`));

  cpSync(binDir, join(modules, packageName(here)), { recursive: true });
  assert.equal(execFileSync(process.execPath, [entry, '--version'], { encoding: 'utf8' }).trim(), `harnesswatch ${version()}`);

  // The binary's own exit code comes back: no logs under this root is exit 2.
  const none = run('scan', '--root', join(work, 'no-logs-here'));
  assert.equal(none.status, 2, none.stderr);

  console.log(`npm packages ok: harnesswatch ${version()} + ${packageName(here)}`);
} finally {
  rmSync(work, { recursive: true, force: true });
}
