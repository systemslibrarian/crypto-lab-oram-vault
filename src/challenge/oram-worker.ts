/// <reference lib="webworker" />

import { runPathSchedule } from './path-trace.js';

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
    const events = await runPathSchedule(schedule);
    self.postMessage({ id, events } satisfies Response);
  } catch (cause) {
    self.postMessage({
      id,
      error: cause instanceof Error ? cause.message : 'The isolated Path ORAM worker failed.',
    } satisfies Response);
  }
});
