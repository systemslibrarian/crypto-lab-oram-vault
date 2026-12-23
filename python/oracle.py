"""The two exercises of the page, for the take-home kit.

    plain  the page's "Encrypted storage without ORAM"
    path   the page's "Path ORAM"
"""

from labkit.game import EXERCISES, GameError, ORAMGame, Outcome, fixture_view


def create_game(exercise="path", randbelow=None, bit=None):
    """Create one fresh game with a new secret bit (and a new vault for path)."""
    return ORAMGame(exercise, randbelow=randbelow, bit=bit)


def finish(game, answer):
    """Score one answer; the result has won, title and detail."""
    return game.finish(answer)


__all__ = ["EXERCISES", "GameError", "Outcome", "create_game", "finish", "fixture_view"]
