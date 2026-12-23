import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { createOramChallenge, type OramChallengeMode } from './challenge/oram-game';
import { withReading } from './reading';

/** Shared with the page's Python runner: the time limit for one game. */
export const PYTHON_TIME_LIMIT_SECONDS = 4;

export const PYTHON_STARTER = `def adversary(oracle) -> int:
    view = oracle.challenge({"left": [0], "right": [15]})
    # view["events"] is a list of dicts such as
    # {"operation": "read", "bucket_ids": [...]}.
    print(view["events"])
    # TODO: return 0 if you think the left schedule
    # ran, or 1 if you think the right schedule ran.
    return 0
`;

export const PLAIN_SOLUTION = `def adversary(oracle) -> int:
    # Read block 0 (left) or block 15 (right).
    view = oracle.challenge({"left": [0], "right": [15]})
    # Without ORAM, the first read event shows the
    # location of the block that was read: 0 or 15.
    first_read = view["events"][0]["bucket_ids"]
    return 1 if first_read == [15] else 0
`;

export const PATH_SOLUTION = `def adversary(oracle) -> int:
    view = oracle.challenge({"left": [0], "right": [15]})
    # The first read now touches 5 buckets: the path
    # from the root (bucket 0) to a leaf (15 to 30).
    leaf = view["events"][0]["bucket_ids"][-1]
    # Block 15 is at the right end of plain storage.
    # Is its leaf in the right half of the tree?
    return 1 if leaf >= 23 else 0
`;

const pythonApiHint =
  'def adversary(oracle) -> int: return 0 (left schedule ran) or 1 (right schedule ran). Call view = oracle.challenge({"left": [...], "right": [...]}) once. The two lists must be different, have the same length (1 to 6) and hold block ids from 0 to 15. view["mode"] is "plain" or "path". view["events"] is a list of dicts with "operation" ("read" or "write") and "bucket_ids" (a list of numbers). You never see the secret bit, keys, contents, position map or stash.';

function exercise(mode: OramChallengeMode): StudentExercise<0 | 1> {
  const plain = mode === 'plain';
  return {
    id: mode,
    label: plain ? 'Encrypted storage without ORAM' : 'Path ORAM',
    description: plain
      ? 'The blocks are encrypted, but reading block x reads storage location x. Can the server tell your two schedules apart?'
      : 'The same game, but the reads go through this lab’s Path ORAM. Each read and each write touches a whole path of 5 buckets. Can the server still tell your two schedules apart?',
    inputHint:
      'You choose both schedules. A secret bit, new in every game, decides which one runs.',
    apiHint:
      'async function attack(oracle) returns 0 or 1. Call oracle.challenge once with two different left and right lists of the same length; it returns mode and the read and write events.',
    metric: {
      kind: 'distinguishing',
      explanation:
        'Success rate is the share of games in which your guess was right. Signed advantage is 2 × success rate − 1: 0 means no better than tossing a coin, 1 means always right. The Wilson interval estimates the underlying win probability from the sampled games.',
    },
    card: withReading('challenge', {
      construction: plain
        ? 'Encrypted storage with 16 locations. Reading block x reads location x and then writes location x back.'
        : 'Path ORAM with N = 16 blocks and buckets of Z = 4 slots: a tree of 31 buckets (bucket 0 is the root, buckets 15 to 30 are the 16 leaves). Each game runs the lab’s own Path ORAM code on a new vault.',
      game: plain
        ? 'The game runs your left schedule if b = 0 and your right schedule if b = 1. For each block read you see a read event and a write event. Each event lists the location it touched. Then you guess b.'
        : 'The game runs your left schedule if b = 0 and your right schedule if b = 1. For each block read you see a read event and a write event. Each event lists the 5 buckets of one path, from the root to a leaf. Then you guess b.',
      budget:
        `One call to oracle.challenge per game. Each schedule has 1 to 6 block ids from 0 to 15. Both schedules have the same length and are not equal. A second call, a wrong schedule, a wrong return value, an error or more than ${PYTHON_TIME_LIMIT_SECONDS} seconds ends the batch with an error.`,
      predict: plain
        ? 'Which two one-block schedules make the first event show the answer? What success rate do you expect then?'
        : 'Path ORAM reads the path to the block’s leaf. Where does that leaf come from, and does it depend on which block you read? What success rate can any program reach?',
    }),
    starter: 'async function attack(oracle) {\n  const view = await oracle.challenge({ left: [0], right: [15] });\n  void view.events;\n  return 0;\n}',
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: plain
        ? 'async function attack(oracle) {\n  const view = await oracle.challenge({ left: [0], right: [15] });\n  return view.events[0].bucket_ids[0] === 15 ? 1 : 0;\n}'
        : 'async function attack(oracle) {\n  const view = await oracle.challenge({ left: [0], right: [15] });\n  return view.events[0].bucket_ids[4] >= 23 ? 1 : 0;\n}',
      pythonSource: plain ? PLAIN_SOLUTION : PATH_SOLUTION,
      title: plain ? 'Read the location of the first access' : 'Try the same idea on Path ORAM',
      prediction: plain
        ? 'Success rate 100% (exactly 1) and signed advantage 1.'
        : 'Expected success rate 50% and expected signed advantage 0 in this game. A finite batch can finish above or below 50%.',
      explanation: plain
        ? 'Without ORAM, the first read event shows the location of the first block that was read. With the schedules [0] and [15], location 15 means that the right schedule ran, so every guess is right. Path ORAM changes this: the server never sees a block id, only the path to a leaf, and that leaf was chosen at random.'
        : 'Path ORAM reads the path to the leaf that the position map gives for the block. Every block starts on a random leaf, and after each read it moves to a new random leaf. So for any two schedules of the same length, the server sees random paths that do not depend on which blocks you chose. For this worked program, the expected fraction of wins is one half, like a series of fair coin tosses. Your measured fraction varies from batch to batch. This holds in the game’s model only: Path ORAM does not hide how many reads there are, or when they happen.',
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
    goal: 'Play the storage server: from the storage traffic alone, guess which of two read schedules ran. First without ORAM, then with Path ORAM.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro:
      'A read schedule is a list of block ids that the client reads in order, such as [0, 4]. You choose two schedules of the same length, and the game runs one of them in secret. Your program sees only what the storage server sees and guesses which schedule ran. Encryption hides the contents of the blocks, but does it hide which blocks were read?',
    rules:
      'Each game draws a new secret bit b. For Path ORAM it also makes a new vault with new keys and a new position map. Call oracle.challenge once with two different schedules of the same length: 1 to 6 block ids each, every id from 0 to 15. The game runs the left schedule if b = 0 and the right schedule if b = 1. You see every storage read and write with the locations (bucket ids) it touched. You never see b, the keys, the contents, the position map or the stash. Return 0 or 1.',
    worlds: [
      { label: 'b = 0', title: 'Left schedule', description: 'The game runs your left schedule.' },
      { label: 'b = 1', title: 'Right schedule', description: 'The game runs your right schedule.' },
    ],
    runtimeHint:
      `Your Python runs in a separate worker on this page, with a limit of ${PYTHON_TIME_LIMIT_SECONDS} seconds per game. For Path ORAM, every game makes its own vault in its own worker, so the vault in the other tabs does not change.`,
    traceHint:
      'Each query shows only what kind of input you sent and how many events came back. The game shows the secret bit only after you have answered.',
    classroom: {
      steps: [
        'Before you run anything, write down which schedules you will choose and what success rate you expect for each construction.',
        'Without ORAM: write a program that wins every game. Run a batch and compare the result with your prediction.',
        'Path ORAM: run the same program, then try other schedules, such as reading one block several times. Write down the success rate and its interval each time.',
        'Explain in two or three sentences why no program does better than a coin toss against Path ORAM in this game, using the words leaf and position map.',
        'Name one thing that Path ORAM does not hide, even in this lab.',
      ],
      handIn: 'Hand in your two programs, the exported JSON of one batch for each construction, and your explanation.',
    },
    languages: ['python'],
    defaultTrials: 24,
    maxTrials: 100,
    pythonKit: { href: 'oram-vault-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'oram-vault-distinguishing-experiment.json',
    onMount: (mounted) => {
      const download = mounted.querySelector('#student-python-kit')
      if (!download) return
      const notice = document.createElement('p')
      notice.id = 'student-native-kit-notice'
      notice.className = 'field-hint'
      notice.textContent = 'Native Python kit: Run only your own or trusted Python files. The kit runs them with your local account’s permissions.'
      download.before(notice)
      mounted.querySelectorAll('#student-python-kit a, #student-python-fallback a').forEach(link => {
        const descriptions = link.getAttribute('aria-describedby')?.split(/\s+/).filter(Boolean) ?? []
        link.setAttribute('aria-describedby', [...descriptions, notice.id].join(' '))
      })
    },
  });
}
