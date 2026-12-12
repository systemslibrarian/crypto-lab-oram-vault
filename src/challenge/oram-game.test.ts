import { describe, expect, it } from 'vitest';
import vectors from '../../python/fixtures/vectors.json';
import { createOramChallenge, fixtureTrace, type TraceEvent } from './oram-game';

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
