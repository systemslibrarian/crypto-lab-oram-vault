# ORAM Vault Challenge contract

Tier A: the win condition is a distinguishing attack, and a broken trace
condition could silently let an incorrect attack win.

## Objective and checker

`def adversary(oracle) -> int:` returns `0` or `1`. A fair hidden bit selects
the public `left` or `right` read schedule supplied by the student. A game is
won exactly when the returned bit equals the hidden bit. The page's Python
runner turns `True` and `False` into `1` and `0`, as for every distinguishing
game; every other value (other integers, floats, strings, `None`, lists) ends
the batch as an error.

Exercise `plain` ("Encrypted storage without ORAM") is the attack: the first
read event shows the location of the first block read, so the worked program
with schedules `[0]` and `[15]` wins every game (success 1, signed advantage 1).
Its control, the same program with the comparison removed (a constant guess),
succeeds with probability 1/2.

Exercise `path` ("Path ORAM") is the fixed version. For any two schedules of
the same length, the server view is one path per read, to a leaf that is
uniform and independent of everything shown before: every block starts on an
independent uniform leaf, and each read moves the block to a new uniform leaf.
The view therefore has the same distribution in both worlds, and every program
that decides from the view succeeds with probability exactly 1/2 (signed
advantage 0). The worked program tries the direct-address idea on Path ORAM (it
guesses from the leaf of the first read) and has expected success 1/2. The
`plain` worked program has the same expectation because the first bucket
of every path is the root, bucket 0. A measured batch can differ from 1/2.

The panel reports the measured success rate, the Wilson 95% interval, and
`2p - 1` with the transformed interval.

## Oracle

`oracle.challenge({"left": list[int], "right": list[int]})` may be called
once. The checks run in this order, each with its own message:

1. the argument is a dict (`oracle.challenge expects one dict ...`);
2. its keys are exactly `left` and `right`;
3. `left`, then `right`, is a list of 1 to 6 entries;
4. every entry of `left`, then of `right`, is a whole number from 0 to 15
   (a whole float such as `15.0` counts, as `Number.isSafeInteger` decides);
5. the lists have equal length;
6. the lists are not equal.

The return value is `{"mode": str, "events": list[dict]}`. Each event contains
only `operation` (`"read"` or `"write"`) and `bucket_ids`. Without ORAM, a block
read gives a read and a write of `[x]`. With Path ORAM, it gives a read and a
write of the same five buckets, root to leaf. Keys, plaintext, ciphertext,
position map, stash, the selected schedule, the hidden bit and random state
never cross the bridge.

The first broken rule (a malformed or repeated call, a wrong answer) ends the
game, also when the program catches the error. A student exception, a wrong
return value, a runtime-load failure and the 4-second time limit are separate
named errors.

## Sampling and state

Every game draws a new fair bit with `crypto.getRandomValues`. Path mode
initializes a fresh `N=16`, height-four, `Z=4` vault with the lab's own code
(`src/challenge/path-trace.ts`), including fresh keys, encrypted contents,
position map and remapping randomness. Setup traffic is discarded before the
events are collected. The Challenge's Path implementation runs in a dedicated
module Worker for every game, so initialization cannot replace the lesson
page's singleton server vault.

## Python kit

`python/` holds the same game (`labkit/game.py`) with the same checks, order
and messages. Its Path mode draws the leaves as the lab's code does. As on the
page, `run_game.py` runs the student program in a separate Python process that
receives an oracle with `challenge` and nothing else; the game and its secret
bit stay in the parent process. It converts values as the page's runner does
(tuples are lists, `True` is 1) and stops a game after 4 seconds.
`src/python-kit.test.ts` checks that the kit's starter, worked programs, limits
and messages equal the page's, and runs the kit's tests when Python 3.10 or
newer is installed.

## Sources and scope

- CL266, doi:10.1145/3177872: Path ORAM access and remapping.
- CL18631, doi:10.1145/233551.233553: the definition of an oblivious machine
  (in the abstract: the sequence in which it accesses memory locations is
  equivalent for any two inputs with the same running time).
- CL4503, doi:10.1007/978-3-319-96881-0_18: lower-bound model conditions.
- CL4519, doi:10.1007/978-3-319-61204-1_32: malicious multi-client and integrity split.
- CL4533, doi:10.3233/jcs-171030: group access-control setting.

The full texts could not be opened during the review of 2026-12-23 (the
publisher pages and the preprint servers were not reachable); the titles,
authors, years and the Goldreich–Ostrovsky abstract were checked through
OpenAlex. Section numbers are therefore not given here.

The experiment does not test timing, termination, ciphertext linkability,
finite-stash failure, malicious-server freshness/completeness, multi-client
integrity or any production deployment. No theorem for a finite `Z=5` stash is
transferred to this unbounded-stash `Z=4` teaching construction.
