import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { createOramChallenge, type OramChallengeMode } from './challenge/oram-game';
import { withReading } from './reading';

export const PYTHON_STARTER = `def adversary(oracle) -> int:
    view = oracle.challenge({"left": [0], "right": [15]})
    # TODO: study only the server-visible read/write events.
    _ = view["events"]
    return 0
`;

export const PLAIN_SOLUTION = `def adversary(oracle) -> int:
    view = oracle.challenge({"left": [0], "right": [15]})
    return 1 if view["events"][0]["bucket_ids"][0] == 15 else 0
`;

export const PATH_SOLUTION = `def adversary(oracle) -> int:
    oracle.challenge({"left": [0], "right": [15]})
    return 0
`;

const pythonApiHint =
  'def adversary(oracle) -> int returns exactly 0 or 1. oracle.challenge({"left": list[int], "right": list[int]}) may be called once. The schedules must be distinct, equal-length lists of 1 through 6 block ids from 0 through 15. It returns mode and server-visible events; each event has operation and bucket_ids. Keys, ciphertexts, plaintexts, the hidden bit, position map, stash and random state are not returned.';

function exercise(mode: OramChallengeMode): StudentExercise<0 | 1> {
  const plain = mode === 'plain';
  return {
    id: mode,
    label: plain ? 'Direct-address control' : 'Path ORAM',
    description: plain
      ? 'Confirm that ordinary direct-address storage exposes which logical schedule ran.'
      : 'Try to distinguish two equal-length logical read schedules from Path ORAM’s physical bucket traffic.',
    inputHint:
      'Every independent trial samples a fresh fair hidden bit and a fresh server realm. You choose both public schedules before the bit selects one.',
    apiHint:
      'async function attack(oracle) returns 0 or 1. Call oracle.challenge once with distinct equal-length left and right integer arrays; it returns only mode and physical read/write events.',
    metric: {
      kind: 'distinguishing',
      explanation:
        'Success is the fraction of correct hidden-schedule guesses. Signed advantage is twice that rate minus one, with the Wilson success interval transformed to the same scale.',
    },
    card: withReading('challenge', {
      construction: plain ? 'Direct-address positive control' : 'Path ORAM with N = 16 and bucket size Z = 4',
      game:
        'A fair hidden bit selects one of your two distinct equal-length logical read schedules. You see only the storage events allowed by the selected construction, then guess the bit.',
      budget:
        'One immutable challenge call per game; each schedule contains 1 through 6 reads of block ids 0 through 15. A malformed or repeated call, wrong return type, exception or timeout ends the batch as an error.',
      predict: plain
        ? 'The shown solution succeeds exactly: direct addresses identify the selected schedule.'
        : 'Any fixed-bit or schedule-independent strategy succeeds with probability 1/2 and signed advantage 0; a measured interval should include that baseline.',
    }),
    starter: 'async function attack(oracle) {\n  const view = await oracle.challenge({ left: [0], right: [15] });\n  void view.events;\n  return 0;\n}',
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: plain
        ? 'async function attack(oracle) {\n  const view = await oracle.challenge({ left: [0], right: [15] });\n  return view.events[0].bucket_ids[0] === 15 ? 1 : 0;\n}'
        : 'async function attack(oracle) {\n  await oracle.challenge({ left: [0], right: [15] });\n  return 0;\n}',
      pythonSource: plain ? PLAIN_SOLUTION : PATH_SOLUTION,
      title: plain ? 'Read the disclosed address' : 'Use the chance baseline',
      prediction: plain
        ? 'Exact success 1 and signed advantage 1.'
        : 'Success probability 1/2 and signed advantage 0.',
      explanation: plain
        ? 'The first physical address is the requested block id, so schedules beginning with zero and fifteen are perfectly distinguishable.'
        : 'The old leaf used for each access is uniform and the block receives a fresh uniform leaf afterward. Equal-length fixed schedules therefore expose the same path distribution, so a constant guess is a valid negative control rather than a claimed attack.',
    },
    createGame: () => createOramChallenge(mode),
  };
}

export const oramExercises: readonly StudentExercise<0 | 1>[] = [
  exercise('plain'),
  exercise('path'),
];

export function mountOramChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: oramExercises,
    kind: 'Distinguish',
    level: 'Advanced',
    goal: 'Write a Python distinguisher and measure what direct addresses leak—and what equal-length Path ORAM traffic hides.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro:
      'Choose two different logical read schedules, then act as the storage server and decide which one ran. The direct-address control shows what unprotected access patterns reveal. Repeating the same experiment against Path ORAM tests the mechanism’s central promise within this small semi-honest model.',
    rules:
      'Each independent game samples a fair hidden bit and a fresh isolated server realm. Submit two distinct, equal-length schedules of one through six block ids, call challenge once, and return integer 0 or 1. The oracle exposes direct addresses in the control or physical bucket paths for Path ORAM; it never exposes the hidden bit, keys, position map, stash or plaintext.',
    worlds: [
      { label: 'b = 0', title: 'Left schedule', description: 'The fresh game executes the public left read schedule.' },
      { label: 'b = 1', title: 'Right schedule', description: 'The fresh game executes the public right read schedule.' },
    ],
    runtimeHint:
      'Python runs in a dedicated worker with an external deadline. The Path ORAM oracle uses a second isolated module worker so its server state cannot replace the lesson vault.',
    traceHint:
      'The transcript records only the query shape and number of server-visible events. It never exports the selected schedule, hidden bit, keys, contents or random state before scoring.',
    languages: ['python'],
    defaultTrials: 24,
    maxTrials: 100,
    pythonKit: { href: 'oram-vault-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'oram-vault-distinguishing-experiment.json',
  });
}
