import { describe, expect, it } from 'vitest';
import vectors from '../../python/fixtures/vectors.json';
import {
  ANSWER,
  NOT_RECORD,
  ONE_CALL,
  ONLY_KEYS,
  createOramChallenge,
  fixtureTrace,
  outcomeDetail,
  type TraceEvent,
} from './oram-game';
import { runPathSchedule } from './path-trace';

const pathEvents: readonly TraceEvent[] = [
  { operation: 'read', bucket_ids: [0, 1, 3, 7, 15] },
  { operation: 'write', bucket_ids: [0, 1, 3, 7, 15] },
];

describe('ORAM Challenge contract', () => {
  it('independently reproduces every shared browser/Python fixture', () => {
    for (const vector of vectors) {
      const schedule = vector.bit === 0 ? vector.left : vector.right;
      expect(fixtureTrace(vector.mode as 'plain' | 'path', schedule, vector.leaves)).toEqual(vector.view.events);
    }
  });

  it('plain control exposes exactly the selected logical schedule', async () => {
    for (const bit of [0, 1] as const) {
      const game = createOramChallenge('plain', { randomBit: () => bit });
      const view = await game.oracles.challenge({ left: [0, 2], right: [15, 13] }) as unknown as {
        mode: string;
        events: TraceEvent[];
      };
      expect(view.mode).toBe('plain');
      expect(view.events.map((event) => event.bucket_ids[0])).toEqual(bit ? [15, 15, 13, 13] : [0, 0, 2, 2]);
      expect((await game.finish(bit)).won).toBe(true);
    }
  });

  it('Path mode returns only worker-produced physical events', async () => {
    const seen: number[][] = [];
    const game = createOramChallenge('path', {
      randomBit: () => 1,
      runPath: async (schedule) => {
        seen.push([...schedule]);
        return pathEvents;
      },
    });
    const view = await game.oracles.challenge({ left: [0], right: [15] });
    expect(seen).toEqual([[15]]);
    expect(view).toEqual({ mode: 'path', events: pathEvents });
  });

  it('validates schedules, query budget and result type fail-closed', async () => {
    for (const bad of [null, {}, { left: [0], right: [0] }, { left: [], right: [1] }, { left: [0], right: [16] }, { left: [0], right: [1, 2] }]) {
      const game = createOramChallenge('plain', { randomBit: () => 0 });
      await expect(game.oracles.challenge(bad)).rejects.toThrow();
      await expect(game.oracles.challenge({ left: [0], right: [1] })).rejects.toThrow();
    }
    const repeated = createOramChallenge('plain', { randomBit: () => 0 });
    await repeated.oracles.challenge({ left: [0], right: [1] });
    await expect(repeated.oracles.challenge({ left: [0], right: [1] })).rejects.toThrow(/one challenge/);
    for (const answer of [true, false, -1, 2, '0', null]) {
      expect(() => createOramChallenge('plain').parseResult(answer)).toThrow(/integer 0 or 1/);
    }
  });

  it('checker and rendered title agree', async () => {
    const correct = await createOramChallenge('plain', { randomBit: () => 1 }).finish(1);
    expect(correct).toMatchObject({ won: true, title: 'Correct hidden schedule' });
    const wrong = await createOramChallenge('plain', { randomBit: () => 0 }).finish(1);
    expect(wrong).toMatchObject({ won: false, title: 'Incorrect hidden schedule' });
  });
});

describe('ORAM Challenge rules, one at a time', () => {
  const view = (value: unknown) => value as { mode: string; events: TraceEvent[] };
  const pathOf = (leaf: number): number[] => [0, 1 + (leaf >> 3), 3 + (leaf >> 2), 7 + (leaf >> 1), 15 + leaf];

  it('refuses each malformed schedule with its own words, in the page order, and ends the game', async () => {
    const cases: [unknown, string][] = [
      [null, NOT_RECORD], [[0], NOT_RECORD], ['left', NOT_RECORD], [7, NOT_RECORD], [true, NOT_RECORD],
      [{}, ONLY_KEYS], [{ left: [0] }, ONLY_KEYS], [{ left: [0], right: [1], x: 1 }, ONLY_KEYS],
      [new Uint8Array([0, 1]), ONLY_KEYS], [{ Left: [0], right: [1] }, ONLY_KEYS],
      [{ left: [], right: [1] }, 'left must contain 1 through 6 block ids.'],
      [{ left: [0, 0, 0, 0, 0, 0, 0], right: [1, 1, 1, 1, 1, 1, 1] }, 'left must contain 1 through 6 block ids.'],
      [{ left: new Uint8Array([0]), right: [1] }, 'left must contain 1 through 6 block ids.'],
      [{ left: [0], right: '1' }, 'right must contain 1 through 6 block ids.'],
      [{ left: [16], right: [1] }, 'left block ids must be integers from 0 through 15.'],
      [{ left: [-1], right: [1] }, 'left block ids must be integers from 0 through 15.'],
      [{ left: [1.5], right: [1] }, 'left block ids must be integers from 0 through 15.'],
      [{ left: [true], right: [1] }, 'left block ids must be integers from 0 through 15.'],
      [{ left: ['1'], right: [1] }, 'left block ids must be integers from 0 through 15.'],
      [{ left: [null], right: [1] }, 'left block ids must be integers from 0 through 15.'],
      [{ left: [1e300], right: [1] }, 'left block ids must be integers from 0 through 15.'],
      [{ left: [16], right: [] }, 'left block ids must be integers from 0 through 15.'],
      [{ left: [0], right: [99] }, 'right block ids must be integers from 0 through 15.'],
      [{ left: [0], right: [1, 2] }, 'left and right schedules must have equal length.'],
      [{ left: [0, 0], right: [0, 0] }, 'left and right schedules must be distinct.'],
    ];
    for (const [argument, message] of cases) {
      for (const mode of ['plain', 'path'] as const) {
        const game = createOramChallenge(mode, { randomBit: () => 1, runPath: async () => pathEvents });
        await expect(game.oracles.challenge(argument as never)).rejects.toThrow(message);
        await expect(game.oracles.challenge({ left: [0], right: [1] })).rejects.toThrow(message);
        expect(() => game.finish(1)).toThrow(message);
      }
    }
  });

  it('accepts whole numbers and the limits of one and six reads', async () => {
    const floats = createOramChallenge('plain', { randomBit: () => 1 });
    const shown = view(await floats.oracles.challenge({ left: [0.0, 1], right: [15.0, 0] }));
    expect(shown.events.map((event) => event.bucket_ids)).toEqual([[15], [15], [0], [0]]);
    const six = createOramChallenge('plain', { randomBit: () => 0 });
    expect(view(await six.oracles.challenge({ left: [3, 3, 3, 3, 3, 3], right: [3, 3, 3, 3, 3, 4] })).events).toHaveLength(12);
  });

  it('draws a fresh fair bit with crypto randomness for every game', async () => {
    const bits = new Set<number>();
    for (let index = 0; index < 64; index += 1) {
      const game = createOramChallenge('plain');
      const shown = view(await game.oracles.challenge({ left: [0], right: [15] }));
      bits.add(shown.events[0]!.bucket_ids[0] === 15 ? 1 : 0);
    }
    expect([...bits].sort()).toEqual([0, 1]); // fails with chance 2^-63
  });

  it('the worked direct-address idea wins both worlds, its control and Path ORAM do not', async () => {
    const guess = (shown: { events: TraceEvent[] }): 0 | 1 => (shown.events[0]!.bucket_ids[0] === 15 ? 1 : 0);
    for (const bit of [0, 1] as const) {
      const game = createOramChallenge('plain', { randomBit: () => bit });
      expect((await game.finish(guess(view(await game.oracles.challenge({ left: [0], right: [15] }))))).won).toBe(true);
      const control = createOramChallenge('plain', { randomBit: () => bit });
      await control.oracles.challenge({ left: [0], right: [15] });
      expect((await control.finish(0)).won).toBe(bit === 0);
      const path = createOramChallenge('path', { randomBit: () => bit, runPath: async () => fixtureTrace('path', [15], [15]) });
      const shown = view(await path.oracles.challenge({ left: [0], right: [15] }));
      expect(shown.events[0]!.bucket_ids).toEqual(pathOf(15));
      expect(guess(shown)).toBe(0); // the root, bucket 0, comes first on every path
    }
  });

  it('runs the real Path ORAM in Path mode and returns its paths', async () => {
    const game = createOramChallenge('path', { randomBit: () => 1, runPath: runPathSchedule });
    const shown = view(await game.oracles.challenge({ left: [0, 0, 0], right: [15, 2, 15] }));
    expect(shown.mode).toBe('path');
    expect(shown.events.map((event) => event.operation)).toEqual(['read', 'write', 'read', 'write', 'read', 'write']);
    for (let index = 0; index < shown.events.length; index += 2) {
      const read = shown.events[index]!.bucket_ids;
      expect(read).toEqual(pathOf(read[4]! - 15));
      expect(shown.events[index + 1]!.bucket_ids).toEqual(read);
    }
  }, 60_000);

  it('a failing Path worker ends the game as an error', async () => {
    const game = createOramChallenge('path', { randomBit: () => 0, runPath: async () => { throw new Error('worker stopped'); } });
    await expect(game.oracles.challenge({ left: [0], right: [15] })).rejects.toThrow('worker stopped');
    expect(() => game.finish(0)).toThrow('worker stopped');
  });

  it('writes every result text and the post-game record', async () => {
    expect(outcomeDetail(1, 1)).toBe('You guessed 1. The game ran schedule 1, the right schedule.');
    expect(outcomeDetail(0, 1)).toBe('You guessed 1. The game ran schedule 0, the left schedule.');
    const game = createOramChallenge('plain', { randomBit: () => 0 });
    await game.oracles.challenge({ left: [0, 1], right: [15, 14] });
    const outcome = await game.finish(1);
    expect(outcome).toEqual({
      won: false,
      title: 'Incorrect hidden schedule',
      detail: 'You guessed 1. The game ran schedule 0, the left schedule.',
      queries: [{ method: 'challenge', input: 'two different read schedules of the same length', output: '4 read and write events with bucket ids' }],
      distinguishing: { bit: 0, guess: 1 },
      record: { mode: 'plain' },
    });
    const silent = await createOramChallenge('path', { randomBit: () => 1 }).finish(1);
    expect(silent).toMatchObject({ won: true, queries: [], record: { mode: 'path' }, distinguishing: { bit: 1, guess: 1 } });
    expect(ANSWER).toBe('adversary(oracle) must return the integer 0 or 1.');
    expect(ONE_CALL).toBe('This game allows one challenge call.');
  });

  it('a closed or disposed game refuses every later call', async () => {
    const game = createOramChallenge('plain', { randomBit: () => 1 });
    await game.finish(1);
    expect(() => game.finish(1)).toThrow('already closed');
    await expect(game.oracles.challenge({ left: [0], right: [1] })).rejects.toThrow('already closed');
    const disposed = createOramChallenge('plain', { randomBit: () => 1 });
    disposed.dispose?.();
    await expect(disposed.oracles.challenge({ left: [0], right: [1] })).rejects.toThrow('already closed');
    expect(() => disposed.finish(1)).toThrow('already closed');
    expect(() => createOramChallenge('other' as never)).toThrow('Unknown ORAM mode');
  });
});
