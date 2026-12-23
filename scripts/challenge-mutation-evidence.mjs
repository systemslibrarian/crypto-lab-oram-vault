#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const sourcePath = join(root, 'src/challenge/oram-game.ts');
const original = readFileSync(sourcePath, 'utf8');
const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
const sourceDigest = digest(original);

const mutations = [
  {
    id: 'hide-direct-address',
    from: "    { operation: 'read' as const, bucket_ids: [blockId] },",
    to: "    { operation: 'read' as const, bucket_ids: [blockId * 0] },",
    owner: 'plain control exposes exactly the selected logical schedule',
  },
  {
    id: 'reverse-hidden-schedule',
    from: '        const chosen = bit === 0 ? schedules.left : schedules.right;',
    to: '        const chosen = bit === 0 ? schedules.right : schedules.left;',
    owner: 'Path mode returns only worker-produced physical events',
  },
  {
    id: 'remove-query-budget',
    from: '        if (queried) return fail(new Error(ONE_CALL));',
    to: '        if (queried && false) return fail(new Error(ONE_CALL));',
    owner: 'validates schedules, query budget and result type fail-closed',
  },
  {
    id: 'accept-non-bit-result',
    from: '  if (raw === 0 || raw === 1) return raw;',
    to: '  if (raw === 0 || raw === 1 || raw === 2) return raw as 0 | 1;',
    owner: 'validates schedules, query budget and result type fail-closed',
  },
  {
    id: 'invert-win-condition',
    from: '        won: guess === bit,',
    to: '        won: guess !== bit,',
    owner: 'checker and rendered title agree',
  },
  {
    id: 'allow-seven-reads',
    from: "    if (!Array.isArray(value) || value.length < 1 || value.length > MAX_READS) {",
    to: "    if (!Array.isArray(value) || value.length < 1 || value.length > MAX_READS + 1) {",
    owner: "refuses each malformed schedule with its own words",
  },
  {
    id: 'accept-block-sixteen',
    from: "    if (!value.every((entry) => Number.isSafeInteger(entry) && entry >= 0 && entry < BLOCKS)) {",
    to: "    if (!value.every((entry) => Number.isSafeInteger(entry) && entry >= 0 && entry <= BLOCKS)) {",
    owner: "refuses each malformed schedule with its own words",
  },
  {
    id: 'accept-unequal-lengths',
    from: "  if (left.length !== right.length) throw new RangeError('left and right schedules must have equal length.');",
    to: "  if (false) throw new RangeError('left and right schedules must have equal length.');",
    owner: "refuses each malformed schedule with its own words",
  },
  {
    id: 'accept-equal-schedules',
    from: "  if (left.every((entry, index) => entry === right[index])) {",
    to: "  if (false && left.every((entry, index) => entry === right[index])) {",
    owner: "refuses each malformed schedule with its own words",
  },
  {
    id: 'accept-extra-key',
    from: "  if (keys.length !== 2 || keys[0] !== 'left' || keys[1] !== 'right') {",
    to: "  if (keys[0] !== 'left' || keys[1] !== 'right') {",
    owner: "refuses each malformed schedule with its own words",
  },
  {
    id: 'forget-refused-call',
    from: "    if (failure) throw failure;",
    to: "    if (failure && false) throw failure;",
    owner: "refuses each malformed schedule with its own words",
  },
  {
    id: 'fixed-hidden-bit',
    from: "  const randomBit = options.randomBit ?? (() => (crypto.getRandomValues(new Uint8Array(1))[0]! & 1) as 0 | 1);",
    to: "  const randomBit = options.randomBit ?? (() => 0 as 0 | 1);",
    owner: "draws a fresh fair bit with crypto randomness for every game",
  },
  {
    id: 'path-shows-direct-addresses',
    from: "          events = mode === 'plain' ? plainTrace(chosen) : await runPath(chosen);",
    to: "          events = mode === 'plain' || chosen.length > 0 ? plainTrace(chosen) : await runPath(chosen);",
    owner: "Path mode returns only worker-produced physical events",
  },
  {
    id: 'score-closed-game-again',
    from: "    if (closed) throw new Error('This game is already closed.');",
    to: "    if (closed && false) throw new Error('This game is already closed.');",
    owner: "a closed or disposed game refuses every later call",
  },
  {
    id: 'wrong-schedule-in-result',
    from: "  return `You guessed ${guess}. The game ran schedule ${bit}, the ${bit === 1 ? 'right' : 'left'} schedule.`;",
    to: "  return `You guessed ${guess}. The game ran schedule ${bit}, the ${bit === 1 ? 'left' : 'right'} schedule.`;",
    owner: "writes every result text and the post-game record",
  },
  {
    id: 'wrong-event-count-in-transcript',
    from: "          output: `${events.length} read and write events with bucket ids`,",
    to: "          output: `${events.length / 2} read and write events with bucket ids`,",
    owner: "writes every result text and the post-game record",
  },
];

function run(command, args) {
  const result = spawnSync(command, args, { cwd: root, encoding: 'utf8', stdio: 'pipe' });
  return { command: [command, ...args].join(' '), status: result.status, output: `${result.stdout ?? ''}${result.stderr ?? ''}` };
}

function buildRecord() {
  const result = run('npm', ['run', 'build']);
  if (result.status !== 0) throw new Error(result.output || 'build failed');
  const entries = readdirSync(join(root, 'dist/assets')).filter((name) => /^index-.*\.js$/.test(name));
  if (entries.length !== 1) throw new Error(`expected one index-<hash>.js entry, found ${entries.join(', ')}`);
  const entry = entries[0];
  return { ...result, entry, sha256: digest(readFileSync(join(root, 'dist/assets', entry))) };
}

function testRecord(owner) {
  return run(join(root, 'node_modules/.bin/vitest'), [
    'run',
    'src/challenge/oram-game.test.ts',
    '-t',
    owner,
    '--reporter=dot',
  ]);
}

function restore() {
  writeFileSync(sourcePath, original);
  if (digest(readFileSync(sourcePath)) !== sourceDigest) throw new Error('Challenge source was not restored byte for byte.');
}

const evidence = {
  schema: 1,
  generatedUtc: new Date().toISOString(),
  baselineCommit: run('git', ['rev-parse', 'HEAD']).output.trim(),
  source: relative(root, sourcePath),
  baseline: null,
  mutations: [],
};

try {
  evidence.baseline = buildRecord();
  const baselineTest = testRecord('ORAM Challenge contract');
  if (baselineTest.status !== 0) throw new Error('Clean Challenge test baseline failed.');
  evidence.baseline.test = baselineTest;

  for (const mutation of mutations) {
    const occurrences = original.split(mutation.from).length - 1;
    if (occurrences !== 1) throw new Error(`${mutation.id}: expected one source anchor, found ${occurrences}`);
    writeFileSync(sourcePath, original.replace(mutation.from, mutation.to));
    const mutatedBuild = buildRecord();
    if (mutatedBuild.sha256 === evidence.baseline.sha256) throw new Error(`${mutation.id}: production entry hash did not change`);
    const test = testRecord(mutation.owner);
    if (test.status === 0) throw new Error(`${mutation.id}: owning test stayed green`);
    restore();
    const restoredBuild = buildRecord();
    if (restoredBuild.sha256 !== evidence.baseline.sha256) throw new Error(`${mutation.id}: restored entry hash differs from baseline`);
    const restoredTest = testRecord(mutation.owner);
    if (restoredTest.status !== 0) throw new Error(`${mutation.id}: restored owning test failed`);
    evidence.mutations.push({ ...mutation, mutatedBuild, test, restoredBuild, restoredTest });
    console.log(`caught ${evidence.mutations.length}/${mutations.length}: ${mutation.id}`);
  }

  const out = join(root, 'docs/evidence/student-challenge-mutations.json');
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, `${JSON.stringify(evidence, null, 2)}\n`);
  console.log(`wrote ${relative(root, out)}; all source and bundle hashes restored`);
} finally {
  restore();
}
