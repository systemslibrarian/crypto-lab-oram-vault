/// <reference lib="webworker" />

import { initializeORAM, read } from '../client/oram-client.js';
import { getServerView } from '../server/oram-server.js';

interface Request {
  readonly id: string;
  readonly schedule: readonly number[];
}

interface Response {
  readonly id: string;
  readonly events?: readonly { operation: 'read' | 'write'; bucket_ids: readonly number[] }[];
  readonly error?: string;
}

self.addEventListener('message', async (event: MessageEvent<Request>) => {
  const { id, schedule } = event.data;
  try {
    const client = await initializeORAM(16, 4);
    const setupEvents = getServerView().length;
    for (const blockId of schedule) await read(client, blockId);
    const events = getServerView().slice(setupEvents).map((entry) => ({
      operation: entry.operation,
      bucket_ids: [...entry.bucketIds],
    }));
    self.postMessage({ id, events } satisfies Response);
  } catch (cause) {
    self.postMessage({
      id,
      error: cause instanceof Error ? cause.message : 'The isolated Path ORAM worker failed.',
    } satisfies Response);
  }
});
