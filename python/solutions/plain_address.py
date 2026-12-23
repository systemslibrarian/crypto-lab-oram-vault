def adversary(oracle) -> int:
    # Read block 0 (left) or block 15 (right).
    view = oracle.challenge({"left": [0], "right": [15]})
    # Without ORAM, the first read event shows the
    # location of the block that was read: 0 or 15.
    first_read = view["events"][0]["bucket_ids"]
    return 1 if first_read == [15] else 0
