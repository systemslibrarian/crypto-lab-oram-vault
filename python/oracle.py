"""Public constructor and shared fixture adapter."""

from labkit.game import ORAMGame, fixture_view


def create_game(mode="path", randbelow=None, bit=None):
    """Create one fresh direct-address or Path ORAM distinguishing game."""
    return ORAMGame(mode, randbelow=randbelow, bit=bit)


__all__ = ["create_game", "fixture_view"]
