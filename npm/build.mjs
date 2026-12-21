// Lays out the npm packages from built binaries. The version is the one in Cargo.toml.
//
//   node npm/build.mjs platform <rust-target> <binary> <out-dir>   one binary package
//   node npm/build.mjs launcher <out-dir>                          the `harnesswatch` package
//   node npm/build.mjs pack <binary> <out-dir>                     both, for this machine, as the
//                                                                  tarballs npm would download
//
// `harnesswatch` holds the launcher only and names every binary package as an optional
// dependency; npm installs the one whose `os` and `cpu` fit the machine.
import { execSync } from 'node:child_process';
import { chmodSync, copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

// Linux binaries are static (musl): one package serves glibc and musl systems alike.
export const TARGETS = {
  'aarch64-apple-darwin': { os: 'darwin', cpu: 'arm64' },
  'x86_64-apple-darwin': { os: 'darwin', cpu: 'x64' },
  'aarch64-unknown-linux-musl': { os: 'linux', cpu: 'arm64' },
  'x86_64-unknown-linux-musl': { os: 'linux', cpu: 'x64' },
  'x86_64-pc-windows-msvc': { os: 'win32', cpu: 'x64' },
};

export const packageName = ({ os, cpu }) => `harnesswatch-${os}-${cpu}`;

export function version() {
  const found = readFileSync(join(ROOT, 'Cargo.toml'), 'utf8').match(/^version = "(.+)"$/m);
  if (!found) throw new Error('no version in Cargo.toml');
  return found[1];
}

const shared = {
  license: 'Apache-2.0',
  homepage: 'https://baukaalm.github.io/harnesswatch/',
  // npm provenance compares this with the repository that published, letter case included.
  repository: { type: 'git', url: 'git+https://github.com/Baukaalm/harnesswatch.git' },
  bugs: { url: 'https://github.com/Baukaalm/harnesswatch/issues' },
};

function start(dir, manifest) {
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(join(dir, 'bin'), { recursive: true });
  writeFileSync(join(dir, 'package.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  copyFileSync(join(ROOT, 'LICENSE'), join(dir, 'LICENSE'));
  return dir;
}

export function platform(target, binary, out) {
  const machine = TARGETS[target];
  if (!machine) throw new Error(`unknown target ${target}: one of ${Object.keys(TARGETS).join(', ')}`);
  const name = packageName(machine);
  const dir = start(join(out, name), {
    name,
    version: version(),
    description: `The harnesswatch binary for ${machine.os} ${machine.cpu}. Install \`harnesswatch\`, not this.`,
    ...shared,
    os: [machine.os],
    cpu: [machine.cpu],
    files: ['bin'],
  });
  const file = join(dir, 'bin', machine.os === 'win32' ? 'harnesswatch.exe' : 'harnesswatch');
  copyFileSync(binary, file);
  chmodSync(file, 0o755);
  writeFileSync(
    join(dir, 'README.md'),
    `# ${name}\n\nThe [harnesswatch](https://github.com/Baukaalm/harnesswatch) binary for ${machine.os} ${machine.cpu}.\nInstall \`harnesswatch\`: it picks this package by itself.\n`,
  );
  return dir;
}

export function launcher(out) {
  const v = version();
  const dir = start(join(out, 'harnesswatch'), {
    name: 'harnesswatch',
    version: v,
    description:
      'A live wall in your browser that shows whether your coding-agent harness works: rule violations, errors, loops and dead parts, read from the session logs on your machine.',
    keywords: ['ai', 'agents', 'claude-code', 'codex', 'harness', 'observability', 'cli'],
    ...shared,
    bin: { harnesswatch: 'bin/harnesswatch.js' },
    files: ['bin'],
    engines: { node: '>=18' },
    optionalDependencies: Object.fromEntries(
      Object.values(TARGETS).map((machine) => [packageName(machine), v]),
    ),
  });
  copyFileSync(join(ROOT, 'npm', 'launcher.js'), join(dir, 'bin', 'harnesswatch.js'));
  chmodSync(join(dir, 'bin', 'harnesswatch.js'), 0o755);
  copyFileSync(join(ROOT, 'README.md'), join(dir, 'README.md'));
  return dir;
}

// The install a user gets, before anything is published: `npm install -g <out>/*.tgz`.
export function pack(binary, out) {
  const target = Object.keys(TARGETS).find(
    (t) => TARGETS[t].os === process.platform && TARGETS[t].cpu === process.arch,
  );
  if (!target) throw new Error(`no npm package is built for ${process.platform} ${process.arch}`);
  mkdirSync(out, { recursive: true });
  return [platform(target, binary, join(out, 'pkg')), launcher(join(out, 'pkg'))].map((dir) => {
    const file = execSync(`npm pack --silent --pack-destination "${out}"`, { cwd: dir, encoding: 'utf8' });
    return join(out, file.trim().split('\n').pop());
  });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [kind, ...rest] = process.argv.slice(2);
  try {
    if (kind === 'platform' && rest.length === 3) console.log(platform(rest[0], rest[1], resolve(rest[2])));
    else if (kind === 'launcher' && rest.length === 1) console.log(launcher(resolve(rest[0])));
    else if (kind === 'pack' && rest.length === 2) console.log(pack(resolve(rest[0]), resolve(rest[1])).join('\n'));
    else throw new Error('usage: build.mjs platform <rust-target> <binary> <out-dir> | launcher <out-dir> | pack <binary> <out-dir>');
  } catch (error) {
    console.error(`build.mjs: ${error.message}`);
    process.exit(1);
  }
}
