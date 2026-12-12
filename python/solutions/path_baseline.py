def adversary(oracle) -> int:
    oracle.challenge({"left": [0], "right": [15]})
    return 0
