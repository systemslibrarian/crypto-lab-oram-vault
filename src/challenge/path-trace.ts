import { initializeORAM, read } from '../client/oram-client.js';
import { getServerView } from '../server/oram-server.js';
import type { TraceEvent } from './oram-game';

/**
 * Run one schedule of reads on a new N = 16, Z = 4 vault with the lab's own
 * Path ORAM, and return only what the server saw after the setup.
 *
 * The module keeps one server tree, so the page calls this inside its own
 * worker for every game (see oram-worker.ts): the lesson vault never changes.
 */
export async function runPathSchedule(schedule: readonly number[]): Promise<TraceEvent[]> {
  const client = await initializeORAM(16, 4);
  const setupEvents = getServerView().length;
  for (const blockId of schedule) await read(client, blockId);
  return getServerView().slice(setupEvents).map((entry) => ({
    operation: entry.operation,
    bucket_ids: [...entry.bucketIds],
  }));
}
