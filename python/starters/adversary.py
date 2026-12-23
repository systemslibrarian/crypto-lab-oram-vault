def adversary(oracle) -> int:
    view = oracle.challenge({"left": [0], "right": [15]})
    # view["events"] is a list of dicts such as
    # {"operation": "read", "bucket_ids": [...]}.
    print(view["events"])
    # TODO: return 0 if you think the left schedule
    # ran, or 1 if you think the right schedule ran.
    return 0
