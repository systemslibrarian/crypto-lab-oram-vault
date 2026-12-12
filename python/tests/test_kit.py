import json
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from labkit.game import GameError, ORAMGame, fixture_view  # noqa: E402
from solutions.path_baseline import adversary as path_baseline  # noqa: E402
from solutions.plain_address import adversary as plain_address  # noqa: E402


class SeededBelow:
    def __init__(self, seed):
        self.random = random.Random(seed)

    def __call__(self, upper):
        return self.random.randrange(upper)


class KitTests(unittest.TestCase):
    def test_shared_browser_python_fixtures(self):
        cases = json.loads((ROOT / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
        for case in cases:
            self.assertEqual(fixture_view(case), case["view"], case["name"])

    def test_contract_types_budget_and_sticky_failure(self):
        malformed = ORAMGame("plain", bit=0)
        with self.assertRaisesRegex(GameError, "left and right"):
            malformed.challenge({"left": [0]})
        with self.assertRaisesRegex(GameError, "left and right"):
            malformed.challenge({"left": [0], "right": [1]})
        repeated = ORAMGame("plain", bit=0)
        repeated.challenge({"left": [0], "right": [1]})
        with self.assertRaisesRegex(GameError, "one challenge"):
            repeated.challenge({"left": [0], "right": [1]})
        for answer in (True, False, -1, 2, "0", None):
            invalid = ORAMGame("plain", bit=0)
            with self.assertRaisesRegex(GameError, "integer 0 or 1"):
                invalid.finish(answer)

    def test_direct_address_solution_is_exact(self):
        for bit in (0, 1):
            for _ in range(20):
                game = ORAMGame("plain", bit=bit)
                self.assertTrue(game.finish(plain_address(game)))

    def test_path_baseline_tracks_one_half(self):
        source = SeededBelow("oram-vault/path-baseline")
        trials = 4000
        wins = 0
        for _ in range(trials):
            game = ORAMGame("path", randbelow=source)
            wins += int(game.finish(path_baseline(game)))
        self.assertLess(abs(wins / trials - 0.5), 0.03)


if __name__ == "__main__":
    unittest.main()
