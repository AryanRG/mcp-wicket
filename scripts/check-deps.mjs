#!/usr/bin/env node
// Dependency hygiene (design 2.3 and 8.3).
//
// 1. Every entry in dependencies and devDependencies is an exact version.
// 2. No package in the runtime closure (package-lock.json entries not marked
//    dev) has an install script, by the lockfile flag or by its installed
//    package.json.
// 3. Our own package.json has no lifecycle hooks that run on install.
import { existsSync, readFileSync } from 'node:fs';

const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare'];
const EXACT = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

const problems = [];
const pkg = JSON.parse(readFileSync('package.json', 'utf8'));

let declared = 0;
for (const field of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
  for (const [name, spec] of Object.entries(pkg[field] ?? {})) {
    declared += 1;
    if (typeof spec !== 'string' || !EXACT.test(spec)) {
      problems.push(`package.json ${field}.${name}: "${String(spec)}" is not an exact version`);
    }
  }
}

function lifecycleKeys(scripts) {
  if (scripts === null || typeof scripts !== 'object') return [];
  return LIFECYCLE.filter((key) => Object.hasOwn(scripts, key));
}

for (const key of lifecycleKeys(pkg.scripts)) {
  problems.push(`package.json: scripts.${key} is not allowed`);
}

const lock = JSON.parse(readFileSync('package-lock.json', 'utf8'));
if (lock.lockfileVersion === undefined || lock.lockfileVersion < 2 || lock.packages === undefined) {
  problems.push('package-lock.json: lockfileVersion 2 or later with a "packages" map is required');
}
const packages = lock.packages ?? {};
const root = packages[''] ?? {};
for (const field of ['dependencies', 'devDependencies']) {
  const inLock = root[field] ?? {};
  const inPkg = pkg[field] ?? {};
  for (const [name, spec] of Object.entries(inPkg)) {
    if (inLock[name] !== spec) problems.push(`package-lock.json is out of date for ${field}.${name}`);
  }
}

// npm runs `prepare` for git, directory and local installs, never for a
// registry tarball. So `prepare` is only an error for a runtime package that
// does not come from the registry, and every such package is an error anyway.
const REGISTRY_TARBALL = /^https:\/\/registry\.npmjs\.org\/(?:@[^/]+\/)?[^/]+\/-\/[^/]+\.tgz$/;

let runtime = 0;
let checkedInstalled = 0;
const registryPrepare = [];
for (const [path, entry] of Object.entries(packages)) {
  if (path === '' || entry.dev === true) continue;
  if (entry.link === true) {
    problems.push(`${path}: linked runtime packages are not allowed`);
    continue;
  }
  runtime += 1;
  const fromRegistry = typeof entry.resolved === 'string' && REGISTRY_TARBALL.test(entry.resolved);
  if (!fromRegistry) {
    problems.push(`${path}: runtime packages must resolve to an npm registry tarball`);
  }
  if (typeof entry.integrity !== 'string' || !entry.integrity.startsWith('sha512-')) {
    problems.push(`${path}: missing sha512 integrity in package-lock.json`);
  }
  if (entry.hasInstallScript === true) {
    problems.push(`${path}: has an install script (package-lock.json hasInstallScript)`);
  }
  const manifest = `${path}/package.json`;
  if (existsSync(manifest)) {
    checkedInstalled += 1;
    const installed = JSON.parse(readFileSync(manifest, 'utf8'));
    for (const key of lifecycleKeys(installed.scripts)) {
      if (key === 'prepare' && fromRegistry) {
        registryPrepare.push(path);
        continue;
      }
      problems.push(`${path}: installed package.json has scripts.${key}`);
    }
    // npm adds an implicit `node-gyp rebuild` install script for this file.
    if (existsSync(`${path}/binding.gyp`)) {
      problems.push(`${path}: has binding.gyp, which npm turns into an install script`);
    }
  } else if (entry.optional !== true) {
    problems.push(`${path}: not installed; run npm ci --ignore-scripts first`);
  }
}

const total = Object.keys(packages).length - (packages[''] === undefined ? 0 : 1);
process.stdout.write(
  `check:deps: ${declared} declared, ${total} locked, ${runtime} in the runtime closure, ` +
    `${checkedInstalled} installed manifests checked\n`,
);
if (registryPrepare.length > 0) {
  process.stdout.write(
    `check:deps: note: scripts.prepare in ${registryPrepare.length} registry package(s), ` +
      `which npm does not run for registry installs: ${registryPrepare.join(', ')}\n`,
  );
}
if (problems.length > 0) {
  for (const problem of problems) process.stderr.write(`check:deps: ${problem}\n`);
  process.exitCode = 1;
} else {
  process.stdout.write('check:deps: ok\n');
}
