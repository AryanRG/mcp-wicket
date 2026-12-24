#!/usr/bin/env node
// Fails when a tracked or new, non-ignored text file contains an em dash
// (AGENTS.md, "Writing"). The character is built at runtime, so this file
// does not contain it.
import { execFileSync } from 'node:child_process';
import { readFileSync, statSync } from 'node:fs';

const EM_DASH = String.fromCharCode(0x2014);
const SKIP = new Set(['package-lock.json']);

const listed = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], {
  encoding: 'utf8',
  maxBuffer: 64 * 1024 * 1024,
});
const files = [...new Set(listed.split('\0').filter((name) => name !== ''))].sort();

const findings = [];
let scanned = 0;
for (const file of files) {
  if (SKIP.has(file) || file.endsWith('/package-lock.json')) continue;
  let stat;
  try {
    stat = statSync(file);
  } catch {
    // Deleted in the working tree but still in the index.
    continue;
  }
  if (!stat.isFile()) continue;
  const bytes = readFileSync(file);
  // A NUL byte in the first 8 KiB marks a binary file, as in git.
  if (bytes.subarray(0, 8192).includes(0)) continue;
  scanned += 1;
  const lines = bytes.toString('utf8').split('\n');
  lines.forEach((line, index) => {
    if (line.includes(EM_DASH)) findings.push(`${file}:${index + 1}`);
  });
}

if (findings.length > 0) {
  process.stderr.write(`check:style: em dash (U+2014) found in ${findings.length} line(s):\n`);
  for (const finding of findings) process.stderr.write(`  ${finding}\n`);
  process.stderr.write('Use a colon, a comma, parentheses or a new sentence instead.\n');
  process.exitCode = 1;
} else {
  process.stdout.write(`check:style: ok, ${scanned} text files scanned, no em dashes\n`);
}
