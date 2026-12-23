import { describe, expect, it } from 'vitest';
import { runPathSchedule } from './path-trace';

const pathOf = (leaf: number): number[] => [0, 1 + (leaf >> 3), 3 + (leaf >> 2), 7 + (leaf >> 1), 15 + leaf];

describe('Path ORAM trace for the Challenge', () => {
  it('shows one read and one write of the same root-to-leaf path per block read, and nothing from the setup', async () => {
    for (const schedule of [[4], [0, 0, 0, 0, 0, 0], [15, 2, 15]]) {
      const events = await runPathSchedule(schedule);
      expect(events).toHaveLength(2 * schedule.length);
      for (let index = 0; index < events.length; index += 2) {
        const read = events[index]!;
        const write = events[index + 1]!;
        expect(read.operation).toBe('read');
        expect(write.operation).toBe('write');
        expect(read.bucket_ids).toEqual(pathOf(read.bucket_ids[4]! - 15));
        expect(write.bucket_ids).toEqual(read.bucket_ids);
        expect(Object.keys(read).sort()).toEqual(['bucket_ids', 'operation']);
      }
    }
  }, 60_000);

  it('starts a new vault for every call, with random leaves', async () => {
    const leaves = new Set<number>();
    for (let index = 0; index < 12; index += 1) {
      const events = await runPathSchedule([7]);
      expect(events).toHaveLength(2);
      leaves.add(events[0]!.bucket_ids[4]! - 15);
    }
    expect(leaves.size).toBeGreaterThan(1); // all 12 alike has chance 16^-11
  }, 60_000);
});
