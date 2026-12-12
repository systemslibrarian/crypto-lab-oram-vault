# ORAM Vault Challenge contract

Tier A: the win condition is a distinguishing attack, and a broken trace
condition could silently let an incorrect attack win.

## Objective and checker

`def adversary(oracle) -> int:` returns the exact integer `0` or `1`. A fair
hidden bit selects the public `left` or `right` logical-read schedule supplied
by the student. A trial succeeds exactly when the returned bit equals the
hidden bit. Booleans, strings, other integers and all other shapes fail closed.

The direct-address exercise is a positive control: its first physical address
reveals whether `[0]` or `[15]` ran, so the reference attack succeeds with
probability 1 and distinguishing advantage 1. Path ORAM is the security
experiment: for fixed equal-length schedules its old leaf is uniform for each
access, so the constant-bit negative control succeeds with probability 1/2 and
has signed advantage 0. The panel reports the measured success fraction, the
Wilson 95% interval, and `2p - 1` with the transformed interval.

## Oracle

`oracle.challenge({"left": list[int], "right": list[int]})` may be called
once. The record must have exactly those keys. Each list contains one through
six block ids in `0..15`; the lists are distinct and have equal length. The
return value is `{"mode": str, "events": list[dict]}`. Each event contains
only `operation` (`"read"` or `"write"`) and `bucket_ids` (a list of physical
bucket integers). Direct mode emits one read and one write carrying the logical
address. Path mode emits one five-bucket read and one five-bucket write per
logical read. Keys, plaintext, ciphertext, position map, stash, selected
schedule, hidden bit and random state never cross the bridge.

A malformed or repeated query permanently fails that game. Student exception,
wrong return shape, runtime-load failure and timeout are separate named errors.

## Sampling and state

Every independent trial samples a new fair bit and a new isolated game realm.
Path mode initializes a fresh `N=16`, height-four, `Z=4` vault, including fresh
keys, encrypted contents, position map and remapping randomness. Setup traffic
is discarded before student-visible events are collected. Each access uses the
old position-map leaf for its read and write, then retains the fresh remap for a
later access to that block. The one-query game keeps no allowed cross-trial
state. A new Run gets a new immutable run id and fresh games even when code and
trial count are unchanged.

The Challenge's Path implementation runs in a dedicated module Worker. That
worker imports the existing authoritative ORAM code in its own JavaScript realm,
so initialization cannot replace the lesson page's singleton server vault.

## Sources and scope

- CL266, doi:10.1145/3177872, §§2–3: Path ORAM access and remapping invariant.
- CL18631, doi:10.1145/233551.233553, §§2.3 and 6: ORAM definition and model.
- CL4503, doi:10.1007/978-3-319-96881-0_18, §§1–2: lower-bound model conditions.
- CL4519, doi:10.1007/978-3-319-61204-1_32, §§2–3: malicious multi-client and integrity split.
- CL4533, doi:10.3233/jcs-171030, §§2–4: group access-control setting.

The five-source cap is exhausted. The experiment does not test timing,
termination, ciphertext linkability, finite-stash failure, malicious-server
freshness/completeness, multi-client integrity or any production deployment.
No theorem for a finite `Z=5` stash is transferred to this unbounded-stash
`Z=4` teaching construction.
