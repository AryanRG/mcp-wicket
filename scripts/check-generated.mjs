#!/usr/bin/env node
// Checks that generated or mirrored files match their source (design 8.3).
//
// 1. src/version.ts VERSION equals the package.json version.
// 2. schema/wicket.schema.json is generated from src/config/schema.ts.
//    The source arrives in B1. Until then the check is skipped, and a schema
//    file without a source is an error.
import { existsSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

const problems = [];
const notes = [];

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
const versionSource = readFileSync('src/version.ts', 'utf8');
const match = /export const VERSION = '([^']*)';/.exec(versionSource);
if (match === null) {
  problems.push("src/version.ts: no line of the form export const VERSION = '<version>';");
} else if (match[1] !== pkg.version) {
  problems.push(`src/version.ts: VERSION is ${match[1]}, package.json version is ${pkg.version}`);
} else {
  notes.push(`version ${pkg.version} matches src/version.ts`);
}

const SCHEMA_SOURCE = 'src/config/schema.ts';
const SCHEMA_FILE = 'schema/wicket.schema.json';
if (existsSync(SCHEMA_SOURCE)) {
  // Node 22.18 and later strip types, so the source can be imported directly.
  const module = await import(pathToFileURL(resolve(SCHEMA_SOURCE)).href);
  const build = module.buildJsonSchema ?? module.jsonSchema;
  if (typeof build !== 'function' && (build === undefined || typeof build !== 'object')) {
    problems.push(`${SCHEMA_SOURCE}: expected an export named buildJsonSchema (function) or jsonSchema (object)`);
  } else {
    const schema = typeof build === 'function' ? await build() : build;
    const expected = `${JSON.stringify(schema, null, 2)}\n`;
    if (!existsSync(SCHEMA_FILE)) {
      problems.push(`${SCHEMA_FILE} is missing. Generate it from ${SCHEMA_SOURCE}.`);
    } else if (readFileSync(SCHEMA_FILE, 'utf8') !== expected) {
      problems.push(`${SCHEMA_FILE} does not match ${SCHEMA_SOURCE}. Regenerate it.`);
    } else {
      notes.push(`${SCHEMA_FILE} matches ${SCHEMA_SOURCE}`);
    }
  }
} else if (existsSync(SCHEMA_FILE)) {
  problems.push(`${SCHEMA_FILE} exists but ${SCHEMA_SOURCE} does not. A generated file needs its source.`);
} else {
  notes.push(`skipped config schema check: ${SCHEMA_SOURCE} does not exist yet (B1)`);
}

for (const note of notes) process.stdout.write(`check:generated: ${note}\n`);
if (problems.length > 0) {
  for (const problem of problems) process.stderr.write(`check:generated: ${problem}\n`);
  process.exitCode = 1;
} else {
  process.stdout.write('check:generated: ok\n');
}
