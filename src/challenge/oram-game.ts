import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';

export type OramChallengeMode = 'plain' | 'path';

export interface TraceEvent {
  readonly operation: 'read' | 'write';
  readonly bucket_ids: readonly number[];
}

export interface OramChallengeView {
  readonly mode: OramChallengeMode;
  readonly events: readonly TraceEvent[];
}

export type PathRunner = (schedule: readonly number[]) => Promise<readonly TraceEvent[]>;

/** The refusal texts. The Python kit (python/labkit/game.py) uses the same words. */
export const NOT_RECORD = 'oracle.challenge expects one dict: {"left": [...], "right": [...]}.';
export const ONLY_KEYS = 'oracle.challenge expects a dict with exactly two keys, "left" and "right".';
export const ONE_CALL = 'This game allows one challenge call.';
export const ANSWER = 'adversary(oracle) must return the integer 0 or 1.';
export const MAX_READS = 6;
export const BLOCKS = 16;

function isolatedPathRunner(schedule: readonly number[]): Promise<readonly TraceEvent[]> {
  const worker = new Worker(new URL('./oram-worker.ts', import.meta.url), { type: 'module' });
  const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, '0')).join('');
  return new Promise((resolve, reject) => {
    worker.addEventListener('message', (event: MessageEvent<{ id: string; events?: TraceEvent[]; error?: string }>) => {
      if (event.data.id !== id) return;
      worker.terminate();
      if (event.data.error) reject(new Error(event.data.error));
      else resolve(event.data.events ?? []);
    });
    worker.addEventListener('error', (event) => {
      worker.terminate();
      reject(new Error(event.message || 'The isolated Path ORAM worker failed.'));
    });
    worker.postMessage({ id, schedule: [...schedule] });
  });
}

function parseSchedules(raw: unknown): { left: number[]; right: number[] } {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new TypeError(NOT_RECORD);
  }
  const record = raw as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  if (keys.length !== 2 || keys[0] !== 'left' || keys[1] !== 'right') {
    throw new TypeError(ONLY_KEYS);
  }
  const read = (name: 'left' | 'right'): number[] => {
    const value = record[name];
    if (!Array.isArray(value) || value.length < 1 || value.length > MAX_READS) {
      throw new RangeError(`${name} must contain 1 through 6 block ids.`);
    }
    if (!value.every((entry) => Number.isSafeInteger(entry) && entry >= 0 && entry < BLOCKS)) {
      throw new RangeError(`${name} block ids must be integers from 0 through 15.`);
    }
    return [...value] as number[];
  };
  const left = read('left');
  const right = read('right');
  if (left.length !== right.length) throw new RangeError('left and right schedules must have equal length.');
  if (left.every((entry, index) => entry === right[index])) {
    throw new RangeError('left and right schedules must be distinct.');
  }
  return { left, right };
}

function plainTrace(schedule: readonly number[]): TraceEvent[] {
  return schedule.flatMap((blockId) => [
    { operation: 'read' as const, bucket_ids: [blockId] },
    { operation: 'write' as const, bucket_ids: [blockId] },
  ]);
}

function pathBuckets(leaf: number): number[] {
  if (!Number.isSafeInteger(leaf) || leaf < 0 || leaf > 15) {
    throw new RangeError('fixture leaves must be integers from 0 through 15.');
  }
  return Array.from({ length: 5 }, (_, level) =>
    (1 << level) - 1 + Math.floor(leaf / (1 << (4 - level))),
  );
}

/** Deterministic fixture adapter. Production Path runs use the real ORAM worker. */
export function fixtureTrace(
  mode: OramChallengeMode,
  schedule: readonly number[],
  leaves: readonly number[] = [],
): TraceEvent[] {
  if (mode === 'plain') return plainTrace(schedule);
  if (leaves.length !== schedule.length) {
    throw new RangeError('A Path fixture needs one old leaf per logical read.');
  }
  return leaves.flatMap((leaf) => {
    const bucketIds = pathBuckets(leaf);
    return [
      { operation: 'read' as const, bucket_ids: [...bucketIds] },
      { operation: 'write' as const, bucket_ids: [...bucketIds] },
    ];
  });
}

/** The result line after a game. The Python kit writes the same words. */
export function outcomeDetail(bit: 0 | 1, guess: 0 | 1): string {
  return `You guessed ${guess}. The game ran schedule ${bit}, the ${bit === 1 ? 'right' : 'left'} schedule.`;
}

function readGuess(raw: unknown): 0 | 1 {
  if (raw === 0 || raw === 1) return raw;
  throw new TypeError(ANSWER);
}

export function createOramChallenge(
  mode: OramChallengeMode,
  options: { readonly randomBit?: () => 0 | 1; readonly runPath?: PathRunner } = {},
): StudentGame<0 | 1> {
  if (mode !== 'plain' && mode !== 'path') throw new TypeError('Unknown ORAM mode.');
  const randomBit = options.randomBit ?? (() => (crypto.getRandomValues(new Uint8Array(1))[0]! & 1) as 0 | 1);
  const runPath = options.runPath ?? isolatedPathRunner;
  const bit = randomBit();
  const transcript: StudentQuery[] = [];
  let queried = false;
  let closed = false;
  let failure: Error | undefined;

  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error('This game is already closed.');
  };

  return {
    oracles: Object.freeze({
      challenge: async (argument: unknown) => {
        checkOpen();
        if (queried) return fail(new Error(ONE_CALL));
        queried = true;
        let schedules: { left: number[]; right: number[] };
        try {
          schedules = parseSchedules(argument);
        } catch (cause) {
          return fail(cause);
        }
        const chosen = bit === 0 ? schedules.left : schedules.right;
        let events: readonly TraceEvent[];
        try {
          events = mode === 'plain' ? plainTrace(chosen) : await runPath(chosen);
        } catch (cause) {
          return fail(cause);
        }
        transcript.push({
          method: 'challenge',
          input: 'two different read schedules of the same length',
          output: `${events.length} read and write events with bucket ids`,
        });
        return structuredClone({ mode, events }) as unknown as WireValue;
      },
    }),
    parseResult: readGuess,
    finish: (answer: 0 | 1) => {
      checkOpen();
      const guess = readGuess(answer);
      closed = true;
      return {
        won: guess === bit,
        title: guess === bit ? 'Correct hidden schedule' : 'Incorrect hidden schedule',
        detail: outcomeDetail(bit, guess),
        queries: transcript.map((entry) => ({ ...entry })),
        distinguishing: { bit, guess },
        record: { mode },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
