import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ANSWER, MAX_READS, NOT_RECORD, ONE_CALL, ONLY_KEYS, outcomeDetail } from './challenge/oram-game.ts';
import { PATH_SOLUTION, PLAIN_SOLUTION, PYTHON_STARTER, PYTHON_TIME_LIMIT_SECONDS } from './student-challenge.ts';

const kit = resolve('python');
const read = (path: string): string => readFileSync(resolve(kit, path), 'utf8');

// The kit needs Python 3.10 or newer and nothing else. Where it is missing,
// the last test below is reported as skipped.
const python = spawnSync('python3', ['-c', 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'], { encoding: 'utf8' });
const pythonReady = !python.error && python.status === 0;

describe('take-home Python kit', () => {
  it('ships the same starter and worked programs as the page', () => {
    expect(read('starters/adversary.py')).toBe(PYTHON_STARTER);
    expect(read('solutions/plain_address.py')).toBe(PLAIN_SOLUTION);
    expect(read('solutions/path_leaf_guess.py')).toBe(PATH_SOLUTION);
  });

  it('states the same limits and words as the page game', () => {
    const game = read('labkit/game.py');
    expect(game).toContain(`MAX_READS = ${MAX_READS} `);
    for (const text of [NOT_RECORD, ONLY_KEYS, ONE_CALL, ANSWER]) expect(game).toContain(text);
    expect(outcomeDetail(1, 0)).toBe('You guessed 0. The game ran schedule 1, the right schedule.');
    expect(game).toContain('return f"You guessed {guess}. The game ran schedule {bit}, the {side} schedule."');
    expect(read('run_game.py')).toContain(`TIME_LIMIT = ${PYTHON_TIME_LIMIT_SECONDS}.0 `);
    expect(read('labkit/helpers.py')).toBe(readFileSync(resolve('node_modules/crypto-lab-hidden-bit/python/labkit/helpers.py'), 'utf8'));
  });

  it.skipIf(!pythonReady)('passes its own tests (python -m unittest)', () => {
    const run = spawnSync('python3', ['-m', 'unittest', 'discover', '-s', 'tests'], {
      cwd: kit, encoding: 'utf8', timeout: 120_000, env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' },
    });
    const summary = run.stderr.trim().split('\n').slice(-3).join(' | ');
    console.log(`python kit: ${summary}`);
    expect(run.status, run.stderr.slice(-3000)).toBe(0);
  }, 150_000);
});
