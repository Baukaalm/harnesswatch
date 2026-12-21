#!/usr/bin/env node
// What `npx harnesswatch` runs: finds the binary npm installed for this machine and hands it the
// terminal. The binary comes from one of the optional dependencies, each built for one OS and CPU;
// npm installs only the one that fits. Nothing is downloaded here and there is no install script.
'use strict';

const { spawn } = require('node:child_process');
const fs = require('node:fs');

const PACKAGES = {
  'darwin arm64': 'harnesswatch-darwin-arm64',
  'darwin x64': 'harnesswatch-darwin-x64',
  'linux arm64': 'harnesswatch-linux-arm64',
  'linux x64': 'harnesswatch-linux-x64',
  'win32 x64': 'harnesswatch-win32-x64',
};

function fail(message) {
  console.error(`harnesswatch: ${message}`);
  process.exit(1);
}

const machine = `${process.platform} ${process.arch}`;
const name = PACKAGES[machine];
if (!name) {
  fail(
    `no binary is published for ${machine}. Build it from source: ` +
      'https://github.com/Baukaalm/harnesswatch#from-source',
  );
}

let binary;
try {
  binary = require.resolve(`${name}/bin/harnesswatch${process.platform === 'win32' ? '.exe' : ''}`);
} catch {
  fail(
    `the package ${name} is not installed. npm skips it when optional dependencies are off ` +
      '(--omit=optional, --no-optional): install again without that flag.',
  );
}

// An unpacker that drops the executable bit would otherwise end in "permission denied".
if (process.platform !== 'win32') {
  try {
    fs.accessSync(binary, fs.constants.X_OK);
  } catch {
    try {
      fs.chmodSync(binary, 0o755);
    } catch {
      fail(`${binary} is not executable: run \`chmod +x\` on it.`);
    }
  }
}

const child = spawn(binary, process.argv.slice(2), { stdio: 'inherit' });

// Ctrl-C in a terminal reaches the binary by itself; a signal sent to this process alone is
// passed on. Either way this process waits and ends the way the binary did.
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  process.on(signal, () => {
    if (child.exitCode === null && child.signalCode === null) child.kill(signal);
  });
}

child.on('error', (error) => fail(`could not start ${binary}: ${error.message}`));
child.on('exit', (code, signal) => {
  if (signal) {
    process.removeAllListeners(signal);
    process.kill(process.pid, signal);
  } else {
    process.exit(code === null ? 1 : code);
  }
});
