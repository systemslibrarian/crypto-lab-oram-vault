"""Tests of the take-home kit: the same game, rules, refusals and results as the page.

Run them with:  python -m unittest discover -s tests
"""

import json
import os
import random
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import game as kit  # noqa: E402
from labkit.game import GameError, ORAMGame  # noqa: E402
from oracle import EXERCISES, create_game, fixture_view  # noqa: E402

SOLUTION = (ROOT / "solutions" / "plain_address.py").read_text(encoding="utf-8")
PATH_SOLUTION = (ROOT / "solutions" / "path_leaf_guess.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "adversary.py").read_text(encoding="utf-8")


class Draws:
    """Fixed values for randbelow, in the order the game asks: bit, 16 leaves, then one new leaf per read."""

    def __init__(self, bit, leaves=range(16), later=()):
        self.values = iter([bit, *leaves, *later])
        self.asked = []

    def __call__(self, upper):
        self.asked.append(upper)
        value = next(self.values, 0)
        if not 0 <= value < upper:
            raise AssertionError(f"{value} is not below {upper}")
        return value


class Seeded:
    def __init__(self, seed):
        self.random = random.Random(seed)

    def __call__(self, upper):
        return self.random.randrange(upper)


def path_of(leaf):
    return [0, 1 + (leaf >> 3), 3 + (leaf >> 2), 7 + (leaf >> 1), 15 + leaf]


def program(body):
    return "def adversary(oracle) -> int:\n" + "".join(f"    {line}\n" for line in body.splitlines())


def play(source, game, time_limit=run_game.TIME_LIMIT):
    with run_game.Runner(source, time_limit) as runner:
        return runner.play(game)


def stopped(source, game, time_limit=run_game.TIME_LIMIT):
    try:
        play(source, game, time_limit)
    except run_game.GameStopped as stop:
        return str(stop)
    raise AssertionError("the game should have stopped")


class GameRules(unittest.TestCase):
    def test_constants_match_the_page(self):
        self.assertEqual(EXERCISES, ("plain", "path"))
        self.assertEqual((kit.BLOCKS, kit.MAX_READS, kit.TREE_LEVELS), (16, 6, 5))
        self.assertEqual(run_game.TIME_LIMIT, 4.0)

    def test_shared_fixture(self):
        cases = json.loads((ROOT / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
        for case in cases:
            self.assertEqual(fixture_view(case), case["view"], case["name"])

    def test_paths_run_from_the_root_to_a_leaf(self):
        for leaf in range(16):
            self.assertEqual(kit.path_buckets(leaf), path_of(leaf))
        self.assertEqual(kit.path_buckets(0), [0, 1, 3, 7, 15])
        self.assertEqual(kit.path_buckets(15), [0, 2, 6, 14, 30])

    def test_plain_shows_the_location_of_each_read(self):
        for bit, expected in ((0, [0, 0, 4, 4]), (1, [15, 15, 7, 7])):
            game = ORAMGame("plain", bit=bit)
            view = game.challenge({"left": [0, 4], "right": [15, 7]})
            self.assertEqual(view["mode"], "plain")
            self.assertEqual([event["operation"] for event in view["events"]], ["read", "write"] * 2)
            self.assertEqual([event["bucket_ids"] for event in view["events"]], [[value] for value in expected])

    def test_path_reads_the_old_leaf_and_then_moves_the_block(self):
        # Block 3 starts on leaf 9, block 5 on leaf 2. After each read the block gets the next draw.
        leaves = [0] * 16
        leaves[3], leaves[5] = 9, 2
        game = ORAMGame("path", randbelow=Draws(1, leaves, later=[12, 6, 1]))
        view = game.challenge({"left": [5, 5, 5], "right": [3, 3, 5]})
        reads = [event["bucket_ids"] for event in view["events"][0::2]]
        writes = [event["bucket_ids"] for event in view["events"][1::2]]
        self.assertEqual(view["mode"], "path")
        self.assertEqual(reads, [path_of(9), path_of(12), path_of(2)])
        self.assertEqual(writes, reads)
        self.assertEqual([event["operation"] for event in view["events"]], ["read", "write"] * 3)

    def test_path_left_world_uses_the_left_schedule(self):
        leaves = list(range(16))
        game = ORAMGame("path", randbelow=Draws(0, leaves, later=[4]))
        view = game.challenge({"left": [7, 7], "right": [1, 2]})
        self.assertEqual([event["bucket_ids"] for event in view["events"][0::2]], [path_of(7), path_of(4)])

    def test_fresh_bit_and_vault_in_every_game(self):
        games = [create_game("path") for _ in range(60)]
        self.assertEqual({game._bit for game in games}, {0, 1})  # fails with chance 2^-59
        self.assertEqual(len({tuple(game._position) for game in games}), 60)
        for game in games:
            self.assertEqual(len(game._position), 16)
            self.assertTrue(all(0 <= leaf < 16 for leaf in game._position))

    def test_draws_are_one_bit_then_leaves(self):
        draws = Draws(1)
        game = ORAMGame("path", randbelow=draws)
        game.challenge({"left": [0, 1], "right": [2, 3]})
        self.assertEqual(draws.asked, [2] + [16] * 16 + [16, 16])

    def test_each_rule_in_the_page_order(self):
        cases = [
            (None, kit.NOT_RECORD), ([0], kit.NOT_RECORD), ("left", kit.NOT_RECORD), (7, kit.NOT_RECORD),
            (True, kit.NOT_RECORD),
            ({}, kit.ONLY_KEYS), ({"left": [0]}, kit.ONLY_KEYS), ({"left": [0], "right": [1], "x": 1}, kit.ONLY_KEYS),
            (b"\x00\x01", kit.ONLY_KEYS), ({"Left": [0], "right": [1]}, kit.ONLY_KEYS),
            ({"left": [], "right": [1]}, "left must contain 1 through 6 block ids."),
            ({"left": [0] * 7, "right": [1] * 7}, "left must contain 1 through 6 block ids."),
            ({"left": b"\x00", "right": [1]}, "left must contain 1 through 6 block ids."),
            ({"left": [0], "right": "1"}, "right must contain 1 through 6 block ids."),
            ({"left": [16], "right": [1]}, "left block ids must be integers from 0 through 15."),
            ({"left": [-1], "right": [1]}, "left block ids must be integers from 0 through 15."),
            ({"left": [1.5], "right": [1]}, "left block ids must be integers from 0 through 15."),
            ({"left": [True], "right": [1]}, "left block ids must be integers from 0 through 15."),
            ({"left": ["1"], "right": [1]}, "left block ids must be integers from 0 through 15."),
            ({"left": [None], "right": [1]}, "left block ids must be integers from 0 through 15."),
            ({"left": [1e300], "right": [1]}, "left block ids must be integers from 0 through 15."),
            ({"left": [16], "right": []}, "left block ids must be integers from 0 through 15."),
            ({"left": [0], "right": [99]}, "right block ids must be integers from 0 through 15."),
            ({"left": [0], "right": [1, 2]}, "left and right schedules must have equal length."),
            ({"left": [0, 0], "right": [0, 0]}, "left and right schedules must be distinct."),
            ({"left": [3], "right": [3.0]}, "left and right schedules must be distinct."),
        ]
        for argument, message in cases:
            for mode in EXERCISES:
                game = ORAMGame(mode, bit=1)
                with self.assertRaises(GameError) as caught:
                    game.challenge(argument)
                self.assertEqual(str(caught.exception), message, repr(argument))
                with self.assertRaises(GameError) as again:  # the first broken rule ends the game
                    game.challenge({"left": [0], "right": [1]})
                self.assertEqual(str(again.exception), message)
                with self.assertRaises(GameError):
                    game.finish(1)

    def test_whole_numbers_are_block_ids_as_on_the_page(self):
        game = ORAMGame("plain", bit=1)
        view = game.challenge({"left": [0.0, 1], "right": [15.0, 0]})
        self.assertEqual(view["events"][0]["bucket_ids"], [15])
        self.assertIs(type(view["events"][0]["bucket_ids"][0]), int)
        for limit in ({"left": [0] * 6, "right": [15] * 6}, {"left": [0], "right": [15]}):
            self.assertEqual(len(ORAMGame("path").challenge(limit)["events"]), 2 * len(limit["left"]))

    def test_one_call_per_game(self):
        game = ORAMGame("plain", bit=0)
        game.challenge({"left": [0], "right": [1]})
        with self.assertRaisesRegex(GameError, "one challenge call"):
            game.challenge({"left": [0], "right": [1]})
        with self.assertRaisesRegex(GameError, "one challenge call"):
            game.finish(0)

    def test_a_refused_call_still_uses_the_one_call(self):
        game = ORAMGame("plain", bit=0)
        with self.assertRaises(GameError):
            game.challenge({"left": [0], "right": [0]})
        game._failure = None  # even if the failure were forgotten, the one call is used
        with self.assertRaisesRegex(GameError, "one challenge call"):
            game.challenge({"left": [0], "right": [1]})

    def test_answers_and_outcome_words(self):
        for answer in (True, False, 2, -1, "1", None, 1.0, [1]):
            game = ORAMGame("plain", bit=1)
            with self.assertRaises(GameError) as caught:
                game.finish(answer)
            self.assertEqual(str(caught.exception), kit.ANSWER)
        won = ORAMGame("plain", bit=1).finish(1)
        self.assertEqual((won.won, won.title, won.bit, won.guess), (True, "Correct hidden schedule", 1, 1))
        self.assertEqual(won.detail, "You guessed 1. The game ran schedule 1, the right schedule.")
        lost = ORAMGame("path", bit=0).finish(1)
        self.assertEqual((lost.won, lost.title), (False, "Incorrect hidden schedule"))
        self.assertEqual(lost.detail, "You guessed 1. The game ran schedule 0, the left schedule.")
        game = ORAMGame("plain", bit=1)
        game.finish(1)
        with self.assertRaisesRegex(GameError, "already closed"):
            game.finish(1)
        with self.assertRaisesRegex(GameError, "already closed"):
            game.challenge({"left": [0], "right": [1]})

    def test_no_call_is_allowed(self):
        self.assertTrue(ORAMGame("path", bit=0).finish(0).won)


class Runner(unittest.TestCase):
    def test_worked_programs_and_starter(self):
        for bit in (0, 1):
            self.assertTrue(play(SOLUTION, ORAMGame("plain", bit=bit)).won)
        self.assertIn("# TODO", STARTER)
        self.assertEqual(play(STARTER, ORAMGame("plain", bit=1)).guess, 0)

    def test_the_direct_address_idea_fails_on_path_oram(self):
        # Block 15 on leaf 3 (left half) in the right world: the guess is 0 and loses.
        leaves = [0] * 16
        leaves[15] = 3
        outcome = play(SOLUTION, ORAMGame("path", randbelow=Draws(1, leaves)))
        self.assertEqual((outcome.guess, outcome.won), (0, False))
        outcome = play(PATH_SOLUTION, ORAMGame("path", randbelow=Draws(1, leaves)))
        self.assertEqual((outcome.guess, outcome.won), (0, False))
        leaves[0] = 12
        outcome = play(PATH_SOLUTION, ORAMGame("path", randbelow=Draws(0, leaves)))
        self.assertEqual((outcome.guess, outcome.won), (1, False))

    def test_path_programs_stay_at_one_half(self):
        # The leaf of the first read is uniform in both worlds, so each program
        # guesses alike in both. 4000 games: 3.8 standard deviations is 0.03.
        source = Seeded("oram-vault/path")

        def guess_by_leaf(view):
            return 1 if view["events"][0]["bucket_ids"][-1] >= 23 else 0

        def guess_by_repeat(view):
            reads = [tuple(event["bucket_ids"]) for event in view["events"][0::2]]
            return 0 if len(set(reads)) < len(reads) else 1

        def constant_guess(view):
            return 0

        for schedules, guess in (({"left": [0], "right": [15]}, guess_by_leaf),
                                 ({"left": [0] * 6, "right": [0, 1, 2, 3, 4, 5]}, guess_by_repeat),
                                 ({"left": [0], "right": [15]}, constant_guess)):
            wins = 0
            for _ in range(4000):
                game = ORAMGame("path", randbelow=source)
                wins += game.finish(guess(game.challenge(schedules))).won
            self.assertLess(abs(wins / 4000 - 0.5), 0.03, guess.__name__)

    def test_the_program_gets_only_challenge(self):
        for body, message in [
            ("return oracle._bit", "The oracle has no method '_bit'. This game offers: challenge."),
            ("return oracle.bit", "The oracle has no method 'bit'. This game offers: challenge."),
            ("return oracle.finish(1)", "The oracle has no method 'finish'. This game offers: challenge."),
            ("oracle._position = [0] * 16\nreturn 1", "The oracle is read-only."),
        ]:
            self.assertTrue(stopped(program(body), ORAMGame("path", bit=1)).endswith(message))

    def test_the_game_is_not_in_the_program_process(self):
        search = program(
            "import gc, sys\n"
            "for value in gc.get_objects():\n"
            "    if type(value).__name__ == 'ORAMGame' or (isinstance(value, dict) and isinstance(value.get('_bit'), int) and isinstance(value.get('_position'), list)):\n"
            "        raise RuntimeError('found the game')\n"
            "frame = sys._getframe()\n"
            "while frame is not None:\n"
            "    if any(type(v).__name__ == 'ORAMGame' for v in frame.f_locals.values()):\n"
            "        raise RuntimeError('found the game')\n"
            "    frame = frame.f_back\n"
            "return 1"
        )
        self.assertTrue(play(search, ORAMGame("path", bit=1)).won)
        # The same search finds a game that does live in the program's process.
        planted = search.replace("import gc, sys\n", "import gc, sys\n    from labkit.game import ORAMGame\n    planted = ORAMGame('path')\n", 1)
        self.assertIn("found the game", stopped(planted, ORAMGame("path", bit=1)))

    def test_page_conversions(self):
        check = "view = oracle.challenge({})\nreturn 1 if view['events'][0]['bucket_ids'] == [15] else 0"
        for argument in ('{"left": (0,), "right": (15,)}', '{"left": [0.0], "right": [15.0]}',
                         'type("D", (dict,), {})(left=[0], right=[15])'):
            self.assertTrue(play(program(check.format(argument)), ORAMGame("plain", bit=1)).won, argument)
        self.assertTrue(play(program("return True"), ORAMGame("plain", bit=1)).won)
        self.assertTrue(play(program("return False"), ORAMGame("plain", bit=0)).won)

    def test_refusals_end_the_game_even_when_caught(self):
        cases = [
            ("try:\n    oracle.challenge({'left': [0], 'right': [0]})\nexcept Exception:\n    pass\n"
             "oracle.challenge({'left': [0], 'right': [15]})\nreturn 1", "must be distinct"),
            ("oracle.challenge({'left': [0], 'right': [1]})\ntry:\n    oracle.challenge({'left': [0], 'right': [1]})\n"
             "except Exception:\n    pass\nreturn 1", kit.ONE_CALL),
            ("try:\n    oracle.challenge([0], [15])\nexcept Exception:\n    pass\nreturn 1", kit.NOT_RECORD),
            ("try:\n    oracle.challenge()\nexcept Exception:\n    pass\nreturn 1", kit.NOT_RECORD),
            ("oracle.challenge({'left': [0], 'right': [15], 'bit': 1})\nreturn 1", kit.ONLY_KEYS),
            ("try:\n    oracle.challenge({'left': [2 ** 60], 'right': [1]})\nexcept Exception:\n    pass\nreturn 1", "is too large to send"),
            ("oracle.challenge({'left': [float('nan')], 'right': [1]})\nreturn 1", "must be finite"),
            ("oracle.challenge({1: [0], 'right': [1]})\nreturn 1", "Dictionary keys must be plain strings"),
            ("return 1.0", "adversary(oracle) must return the number 0 or 1."),
            ("return 2", "adversary(oracle) must return the number 0 or 1."),
            ("return '1'", "adversary(oracle) must return the number 0 or 1."),
            ("pass", "finished without returning anything"),
            ("raise ValueError('student test failure')", "Line 2: ValueError: student test failure"),
            ("raise SystemExit(0)", "SystemExit"),
        ]
        for bit in (0, 1):
            for body, message in cases:
                self.assertIn(message, stopped(program(body), ORAMGame("plain", bit=bit)), body)

    def test_async_programs_must_await(self):
        awaited = "async def adversary(oracle) -> int:\n    view = await oracle.challenge({'left': [0], 'right': [15]})\n    return 1 if view['events'][0]['bucket_ids'] == [15] else 0\n"
        self.assertTrue(play(awaited, ORAMGame("plain", bit=1)).won)
        forgot = "async def adversary(oracle) -> int:\n    oracle.challenge({'left': [0], 'right': [15]})\n    return 1\n"
        self.assertIn("Await every oracle.challenge call", stopped(forgot, ORAMGame("plain", bit=1)))

    def test_time_limit(self):
        self.assertIn("took longer than 0.5 seconds", stopped(program("while True:\n    pass"), ORAMGame("plain"), time_limit=0.5))

    def test_summary_counts_both_worlds(self):
        outcomes = [ORAMGame("plain", bit=bit).finish(guess) for bit, guess in ((1, 1), (1, 1), (0, 0), (0, 1))]
        lines = run_game.summary("plain", outcomes)
        self.assertEqual(lines[0], "plain: 3/4 wins, success rate 75.00%")
        self.assertTrue(lines[1].startswith("signed advantage 2 x success - 1 = +0.5000"))
        self.assertIn("bit 1: 2 games, guess 0 in 0, guess 1 in 2", lines)
        self.assertIn("bit 0: 2 games, guess 0 in 1, guess 1 in 1", lines)
        self.assertIn("signed conditional gap P(guess 1 | bit 1) - P(guess 1 | bit 0) = +0.5000", lines)

    def test_run_game_as_a_command(self):
        def command(*arguments):
            return subprocess.run(
                [sys.executable, str(ROOT / "run_game.py"), *arguments],
                capture_output=True, text=True, cwd=tempfile.gettempdir(), timeout=120,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            )

        # Every program that the usage text and the README name is in the kit.
        for text in (run_game.__doc__, (ROOT / "README.md").read_text(encoding="utf-8")):
            named = re.findall(r"run_game\.py ((?:starters|solutions)/\w+\.py)", text)
            self.assertTrue(named)
            for name in named:
                self.assertTrue((ROOT / name).is_file(), name)

        solution = str(ROOT / "solutions" / "plain_address.py")
        result = command(solution, "--mode", "plain", "--trials", "12")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("plain: 12/12 wins, success rate 100.00%", result.stdout)
        self.assertEqual(result.stdout.count("WIN "), 12)
        repaired = command(solution, "--trials", "30")
        self.assertEqual(repaired.returncode, 0, repaired.stderr)
        self.assertIn("path: ", repaired.stdout)
        self.assertIn("signed conditional gap P(guess 1 | bit 1) - P(guess 1 | bit 0) = +0.0000", repaired.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text(program("return oracle._bit"), encoding="utf-8")
            refused = command(str(cheat), "--trials", "3")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1 stopped: Line 2: AttributeError: The oracle has no method '_bit'", refused.stdout)
        self.assertIn("never counted as a loss", refused.stdout)
        self.assertNotEqual(command(solution, "--trials", "0").returncode, 0)


if __name__ == "__main__":
    unittest.main()
