"""Dependency-free mirror of the ORAM Vault distinguishing game."""

import copy
import secrets

MODES = ("plain", "path")


class GameError(Exception):
    """A fail-closed game-contract violation."""


def _schedules(argument):
    if type(argument) is not dict or set(argument) != {"left", "right"}:
        raise GameError("challenge expects only left and right schedules.")

    def read(name):
        value = argument[name]
        if type(value) is not list or not 1 <= len(value) <= 6:
            raise GameError(f"{name} must contain 1 through 6 block ids.")
        if any(type(block_id) is not int or not 0 <= block_id <= 15 for block_id in value):
            raise GameError(f"{name} block ids must be integers from 0 through 15.")
        return list(value)

    left, right = read("left"), read("right")
    if len(left) != len(right):
        raise GameError("left and right schedules must have equal length.")
    if left == right:
        raise GameError("left and right schedules must be distinct.")
    return left, right


def path_buckets(leaf):
    if type(leaf) is not int or not 0 <= leaf <= 15:
        raise GameError("leaf must be an integer from 0 through 15.")
    return [(1 << level) - 1 + leaf // (1 << (4 - level)) for level in range(5)]


def plain_trace(schedule):
    events = []
    for block_id in schedule:
        events.extend((
            {"operation": "read", "bucket_ids": [block_id]},
            {"operation": "write", "bucket_ids": [block_id]},
        ))
    return events


def path_trace(leaves):
    events = []
    for leaf in leaves:
        buckets = path_buckets(leaf)
        events.extend((
            {"operation": "read", "bucket_ids": list(buckets)},
            {"operation": "write", "bucket_ids": list(buckets)},
        ))
    return events


class ORAMGame:
    """One fair-bit game with one immutable schedule challenge."""

    def __init__(self, mode="path", randbelow=None, bit=None):
        if mode not in MODES:
            raise GameError("Unknown ORAM mode.")
        self.mode = mode
        self._randbelow = randbelow or secrets.randbelow
        self.bit = self._randbelow(2) if bit is None else bit
        if type(self.bit) is not int or self.bit not in (0, 1):
            raise GameError("The hidden world must be 0 or 1.")
        self._position = [self._randbelow(16) for _ in range(16)]
        self._queried = False
        self._closed = False
        self._failure = None

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError("This game is already closed.")

    def challenge(self, argument):
        self._check_open()
        if self._queried:
            self._fail(GameError("This game allows one challenge call."))
        self._queried = True
        try:
            left, right = _schedules(argument)
        except Exception as error:
            self._fail(error)
        schedule = left if self.bit == 0 else right
        if self.mode == "plain":
            events = plain_trace(schedule)
        else:
            leaves = []
            for block_id in schedule:
                leaves.append(self._position[block_id])
                self._position[block_id] = self._randbelow(16)
            events = path_trace(leaves)
        return copy.deepcopy({"mode": self.mode, "events": events})

    def finish(self, answer):
        self._check_open()
        if type(answer) is not int or answer not in (0, 1):
            self._fail(GameError("adversary(oracle) must return the integer 0 or 1."))
        self._closed = True
        return answer == self.bit


def fixture_view(case):
    """Independently build one shared deterministic browser/Python fixture."""
    schedule = case["left"] if case["bit"] == 0 else case["right"]
    events = plain_trace(schedule) if case["mode"] == "plain" else path_trace(case["leaves"])
    return {"mode": case["mode"], "events": events}
