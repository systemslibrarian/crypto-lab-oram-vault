def adversary(oracle) -> int:
    view = oracle.challenge({"left": [0], "right": [15]})
    # The first read now touches 5 buckets: the path
    # from the root (bucket 0) to a leaf (15 to 30).
    leaf = view["events"][0]["bucket_ids"][-1]
    # Block 15 is at the right end of plain storage.
    # Is its leaf in the right half of the tree?
    return 1 if leaf >= 23 else 0
