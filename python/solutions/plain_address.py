def adversary(oracle) -> int:
    view = oracle.challenge({"left": [0], "right": [15]})
    return 1 if view["events"][0]["bucket_ids"][0] == 15 else 0
