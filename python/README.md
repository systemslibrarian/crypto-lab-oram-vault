# ORAM Vault Challenge: the Python kit

This kit runs the page's Challenge on your own computer. It needs Python 3.10
or newer and nothing else.

## Start here

Run only your own or trusted Python files. The native kit runs them with your
local account’s permissions, including access to files and the network
available to that account.


```bash
python run_game.py starters/adversary.py --mode plain --trials 10
```

Open `starters/adversary.py`, change the line after `# TODO`, and run it again.
`python` may be called `python3` on your computer. Run every command inside
this folder.

## The game

You play the storage server. A *read schedule* is a list of block ids that the
client reads in order, such as `[0, 4]`. Your program chooses two schedules,
`left` and `right`. The game draws a secret bit `b` and runs the left schedule
if `b = 0` and the right schedule if `b = 1`. Your program sees only the
storage traffic and guesses `b`.

Write one function:

```python
def adversary(oracle) -> int:
    view = oracle.challenge({"left": [0], "right": [15]})
    ...
    return 0  # or 1
```

- Call `oracle.challenge` once per game, with a dict that has exactly the keys
  `"left"` and `"right"`.
- Each schedule is a list of 1 to 6 block ids. Every block id is a whole
  number from 0 to 15. The two lists have the same length and are not equal.
- `view["mode"]` is `"plain"` or `"path"`. `view["events"]` is a list of
  dicts, one read and then one write for every block read. Each dict has
  `"operation"` (`"read"` or `"write"`) and `"bucket_ids"` (a list of numbers).
- Return `0` (you think the left schedule ran) or `1` (the right one).
  `True` and `False` count as 1 and 0, as on the page.
- You never see the secret bit, the keys, the block contents, the position map
  or the stash.

## The two constructions

| `--mode` | Name on the page | What one block read shows |
| --- | --- | --- |
| `plain` | Encrypted storage without ORAM | A read and a write of location `x` for block `x`: `"bucket_ids": [x]`. |
| `path` (default) | Path ORAM | A read and a write of one path of 5 buckets, from the root (bucket 0) to a leaf (buckets 15 to 30). |

Path ORAM here has 16 blocks and a tree of 31 buckets with 4 slots each
(`N = 16`, `Z = 4`). Every block starts on a random leaf. A read of a block
reads the path to its leaf, writes that path back, and moves the block to a
new random leaf. The page runs the lab's own Path ORAM code for every game;
this kit draws the same leaves in the same way.

## Rules that end the batch

As on the page, the first broken rule ends the game and the whole batch, even
when your program catches the error, and it is never counted as a loss:
a second call to `challenge`, a wrong schedule, a wrong return value, an error
in your program, or more than 4 seconds for one game.

## Results

`run_game.py` prints the page's numbers for a batch: the success rate (the
share of games with a right guess), the signed advantage `2 x success - 1`
with its 95% Wilson interval, and how often you guessed 0 and 1 in each world.
A sample is not a proof: compare it with your own calculation.

```bash
python run_game.py solutions/plain_address.py --mode plain --trials 100
python run_game.py solutions/path_leaf_guess.py --mode path --trials 1000
```

## What is in the kit

- `starters/adversary.py`: the page's starter, with one `# TODO`.
- `solutions/plain_address.py`: the page's worked program for storage without
  ORAM. It wins every game.
- `solutions/path_leaf_guess.py`: the page's worked program for Path ORAM: the
  same idea, tried on Path ORAM. It wins about half of the games.
- `run_game.py`: plays fresh games. The runner holds the game state and exposes the
  classroom oracle to a separate Python process. The selected file keeps your local
  account’s file and network permissions. Run only your own or trusted Python files.
- `oracle.py` and `labkit/game.py`: the game, with the page's rules and words.
- `labkit/helpers.py`: the page's helpers `hex`, `xor`, `blocks`, `concat`,
  `equal`, `complement` and `fill` (this game does not need them).
- `fixtures/vectors.json`: fixed examples that the page's tests and this kit's
  tests both reproduce.
- `tests/test_kit.py`: the kit's tests. Run them with
  `python -m unittest discover -s tests`.
