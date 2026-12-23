"""The ORAM Vault Challenge game for the take-home kit.

It follows the page's game (src/challenge/oram-game.ts): the same rules, the
same refusals in the same order and with the same words, the same result texts.

The page runs the lab's real Path ORAM in a worker. This kit draws the same
server-visible values: every block starts on a fresh uniform leaf, each read
uses the block's current leaf, and after the read the block gets a new uniform
leaf. A read and its write-back touch the same root-to-leaf path.
"""

import math
import secrets

EXERCISES = ("plain", "path")
BLOCKS = 16           # block ids 0 to 15, and 16 leaves in the Path ORAM tree
TREE_LEVELS = 5       # root (level 0) to leaf (level 4)
MAX_READS = 6         # each schedule has 1 to 6 block ids
SAFE_INT = 2**53 - 1

NOT_RECORD = 'oracle.challenge expects one dict: {"left": [...], "right": [...]}.'
ONLY_KEYS = 'oracle.challenge expects a dict with exactly two keys, "left" and "right".'
LENGTH = "{name} must contain 1 through 6 block ids."
BLOCK_IDS = "{name} block ids must be integers from 0 through 15."
EQUAL_LENGTH = "left and right schedules must have equal length."
DISTINCT = "left and right schedules must be distinct."
ONE_CALL = "This game allows one challenge call."
CLOSED = "This game is already closed."
ANSWER = "adversary(oracle) must return the integer 0 or 1."
CORRECT = "Correct hidden schedule"
INCORRECT = "Incorrect hidden schedule"


class GameError(Exception):
    """A broken rule. It ends the game: every later call is refused too."""


class Outcome:
    """The result of one game, with the page's words."""

    __slots__ = ("won", "title", "detail", "bit", "guess")

    def __init__(self, bit, guess):
        self.bit = bit
        self.guess = guess
        self.won = guess == bit
        self.title = CORRECT if self.won else INCORRECT
        self.detail = detail(bit, guess)

    def __repr__(self):
        return f"Outcome(won={self.won}, bit={self.bit}, guess={self.guess})"


def detail(bit, guess):
    side = "right" if bit == 1 else "left"
    return f"You guessed {guess}. The game ran schedule {bit}, the {side} schedule."


def _is_number(value):
    """A JavaScript number on the page: int or float, but not True or False."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _block_id(value):
    """The page's test: Number.isSafeInteger(value) and 0 <= value <= 15."""
    if not _is_number(value):
        return None
    if isinstance(value, float) and (not math.isfinite(value) or not value.is_integer()):
        return None
    number = int(value)
    if abs(number) > SAFE_INT or not 0 <= number < BLOCKS:
        return None
    return number


def parse_schedules(argument):
    """Check one challenge argument as the page does and return (left, right)."""
    # Bytes travel to the page as a Uint8Array: an object that is not an array.
    if not isinstance(argument, (dict, bytes)):
        raise GameError(NOT_RECORD)
    if not isinstance(argument, dict) or sorted(argument) != ["left", "right"]:
        raise GameError(ONLY_KEYS)

    def read(name):
        value = argument[name]
        if not isinstance(value, list) or not 1 <= len(value) <= MAX_READS:
            raise GameError(LENGTH.format(name=name))
        ids = [_block_id(entry) for entry in value]
        if any(entry is None for entry in ids):
            raise GameError(BLOCK_IDS.format(name=name))
        return ids

    left = read("left")
    right = read("right")
    if len(left) != len(right):
        raise GameError(EQUAL_LENGTH)
    if left == right:
        raise GameError(DISTINCT)
    return left, right


def path_buckets(leaf):
    """The bucket ids from the root (0) to the leaf (15 to 30) of one path."""
    if type(leaf) is not int or not 0 <= leaf < BLOCKS:
        raise GameError("leaf must be an integer from 0 through 15.")
    return [(1 << level) - 1 + (leaf >> (TREE_LEVELS - 1 - level)) for level in range(TREE_LEVELS)]


def plain_trace(schedule):
    """Storage without ORAM: block x is read from location x and written back there."""
    events = []
    for block_id in schedule:
        events.append({"operation": "read", "bucket_ids": [block_id]})
        events.append({"operation": "write", "bucket_ids": [block_id]})
    return events


def path_trace(leaves):
    """Path ORAM: each read and its write-back touch the path to the block's old leaf."""
    events = []
    for leaf in leaves:
        buckets = path_buckets(leaf)
        events.append({"operation": "read", "bucket_ids": list(buckets)})
        events.append({"operation": "write", "bucket_ids": list(buckets)})
    return events


class ORAMGame:
    """One game: a secret bit, one challenge call, one answer."""

    def __init__(self, mode="path", randbelow=None, bit=None):
        if mode not in EXERCISES:
            raise GameError("Unknown ORAM mode.")
        self._mode = mode
        self._randbelow = randbelow or secrets.randbelow
        self._bit = self._randbelow(2) if bit is None else bit
        if type(self._bit) is not int or self._bit not in (0, 1):
            raise GameError("The hidden world must be 0 or 1.")
        # A fresh vault: every block starts on its own uniform leaf.
        self._position = [self._randbelow(BLOCKS) for _ in range(BLOCKS)]
        self._queried = False
        self._closed = False
        self._failure = None

    @property
    def mode(self):
        return self._mode

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(CLOSED)

    def challenge(self, argument):
        """Run the left schedule (bit 0) or the right one (bit 1); return what the server sees."""
        self._check_open()
        if self._queried:
            self._fail(GameError(ONE_CALL))
        self._queried = True
        try:
            left, right = parse_schedules(argument)
        except GameError as error:
            self._fail(error)
        schedule = left if self._bit == 0 else right
        if self._mode == "plain":
            events = plain_trace(schedule)
        else:
            leaves = []
            for block_id in schedule:
                leaves.append(self._position[block_id])
                self._position[block_id] = self._randbelow(BLOCKS)
            events = path_trace(leaves)
        return {"mode": self._mode, "events": events}

    def finish(self, answer):
        """Score the answer once. The answer must be the int 0 or 1."""
        self._check_open()
        if type(answer) is not int or answer not in (0, 1):
            self._fail(GameError(ANSWER))
        self._closed = True
        return Outcome(self._bit, answer)


def fixture_view(case):
    """Build the server view of one shared browser/Python fixture."""
    schedule = case["left"] if case["bit"] == 0 else case["right"]
    events = plain_trace(schedule) if case["mode"] == "plain" else path_trace(case["leaves"])
    return {"mode": case["mode"], "events": events}
