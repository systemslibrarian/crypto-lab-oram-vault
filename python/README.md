# ORAM Vault Challenge kit

This dependency-free Python 3.11+ kit mirrors the browser's direct-address and
Path ORAM distinguishing experiments.

```bash
python run_game.py solutions/plain_address.py --mode plain --trials 100
python run_game.py solutions/path_baseline.py --mode path --trials 1000
python -m unittest discover -s tests
```

Write `def adversary(oracle) -> int:`. Call `oracle.challenge({"left": [...],
"right": [...]})` exactly once and return the hidden schedule as the exact
integer `0` or `1`. The schedules must be distinct, have the same length, and
contain one through six block ids from 0 through 15.

The direct-address view has one read and one write event carrying the logical
address for every request, so the included solution succeeds exactly. The Path
view has two five-bucket events for every request. Its fresh position map and
post-access remapping make the old leaf for each access uniform; fixed
equal-length schedules therefore have the same server-path distribution. The
included constant-bit program is a negative control with success probability
one half, not a Path ORAM attack.

The native kit models exactly the server-visible experiment and remapping
semantics; the browser's authoritative Path mode runs the lab's existing
encrypted ORAM in an isolated worker. Neither version exposes keys, contents,
the hidden bit, position map, stash, or random state. The helpers `hex`,
`bytes`, `xor`, `blocks`, `concat`, `equal`, and `complement` are in scope.
