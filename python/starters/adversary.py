def adversary(oracle) -> int:
    view = oracle.challenge({"left": [0], "right": [15]})
    # TODO: study only the server-visible read/write events.
    _ = view["events"]
    return 0
