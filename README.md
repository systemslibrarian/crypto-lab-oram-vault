# crypto-lab-oram-vault

## What It Is

**Browser-based ORAM lab** implementing Path ORAM from Stefanov et al. "Path ORAM: An Extremely Simple Oblivious RAM Protocol" (CCS 2013, JACM 2018) and a bounded hierarchical-ORAM teaching adaptation grounded in Alibi §2.5/Figure 2 and Goodrich–Mitzenmacher §5/Figure 2.

Its Python Challenge lets students play the storage server: they choose two
read schedules of the same length and guess, from the storage traffic alone,
which one ran. Without ORAM their program wins every game; against the lab's
real Path ORAM, run in an isolated Worker, no program does better than a coin
toss. A dependency-free take-home kit plays the same game.

A fully interactive browser demo of Path ORAM — an Oblivious RAM construction that hides which logical block a client accesses from a storage server in the protocol's stated model. Encryption hides data contents; Path ORAM randomizes and rewrites a full tree path so physical storage locations do not reveal the logical address. Related ORAM research includes secure-processor prototypes, SGX memory/file systems, and oblivious databases, but those systems do not all use Path ORAM.

The demo separates client and server APIs: the server module stores fixed-size encrypted blobs and receives whole-path read/write requests, never logical block IDs, the position map, or stash contents. This is an explanatory module boundary inside one browser page, not process or cryptographic isolation. Blocks use AES-256-GCM through Web Crypto; within the demo's encryption module, a private per-key counter gives every supported block encryption a distinct 96-bit nonce, and random leaf assignments use `crypto.getRandomValues`.

The hierarchical extension executes the generic scan/probe/delete/reinsert/rebuild schedule with a one-block cache and levels of logical capacity 2, 4, 8 and 16. Each hashed level gets a fresh secret HMAC-SHA-256 placement key on rebuild; after a hit, later levels receive unique dummy labels. Its bucket table is deliberately overprovisioned so a level containing at most `c` real blocks has `c` buckets of `c` slots each. That eliminates data-dependent build failure for this fixed `N=16` lesson, but costs 341 server slots and transient `O(N)` client rebuild memory. It is not the papers' asymptotically efficient oblivious hash table or a transferred security proof. It has no cuckoo stash or combined stash, so it neither reproduces nor claims to repair the combined-stash vulnerability studied later in Alibi.

**Parameters:** both routes use N=16 logical blocks and 32-byte data. Path ORAM uses Z=4, L=4 and 124 encrypted server slots. The bounded hierarchy uses five levels (cache plus capacities 2/4/8/16), 341 encrypted server slots, four placement keys and fixed 31-slot reads plus 31-slot rewrites before scheduled rebuild traffic. Both use 12-byte AES-GCM nonces.

Enter a block ID using decimal digits. A fractional or out-of-range entry is refused before any vault access. The Path ORAM text editor accepts one line of up to 32 UTF-8 bytes. An overlong or multiline entry stays visible and is refused before touching a block. The editor shows blank text as `""` and the literal text `(empty)` as `"(empty)"` so the two inputs remain distinguishable.

Tree initialization clears the previous tree, position map, stash and counts. Access controls become available after all classroom blocks have been written. The tree traffic totals count buckets, including 16 provisioning paths and 16 sample-block writes during setup. Each path reads and writes five buckets. If setup fails, initialize again to start a fresh vault.

## When to Use It

- Understanding why encryption hides contents but not access patterns
- Comparing the restricted 1996 Goldreich–Ostrovsky lower bound with the general online Ω(log N) lower bound proved by Larsen–Nielsen (2018)
- Evaluating ORAM for healthcare record systems, SGX enclaves, cloud storage
- Visualizing how the Path ORAM tree + stash + position map work together
- Comparing Path ORAM's fixed per-access tree traffic with hierarchical lookup traffic and binary-carry rebuild spikes
- Comparing ORAM cost vs. alternatives (PIR, TEE, differential privacy)
- Seeing why two clients who do not trust each other cannot simply share a single-client ORAM's key and position map
- Separating authorization, confidentiality, access-pattern privacy, tamper resistance, accountable integrity, freshness and concurrency as distinct properties with distinct failures
- Do NOT use for production — use a maintained library (PathORAM C++, Go equivalents); this is educational and runs in a browser.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-oram-vault](https://systemslibrarian.github.io/crypto-lab-oram-vault/)**

The demo presents eight exhibits: the access-pattern attack and side-channel threat model — with a one-click replay that runs the same Monday/Tuesday/Friday logical accesses through a live ORAM, removing record identity from the path trace while leaving the timing burst visible; an interactive binary tree contrasting the server's encrypted view with the client's view; a step-by-step READ/WRITE trace; a side-by-side adversary/client log; a costs/when-to-use panel; an executable Path-versus-hierarchy comparison; a distrustful-client experiment; and the Python Challenge. The tree includes a live block → leaf position map and an eviction-legality explanation. The comparison sends the same eight-operation workload through both constructions, verifies all 16 final blocks against a separate reference map, displays traffic from the actual server logs, and runs a skipped-dummy-probe counterexample. The seventh exhibit shares one encrypted store between three mutually distrustful clients with different rights, and runs four scenarios from live protocol state: the honest baseline, the executable failure of naively sharing single-client ORAM state, a client-plus-server collusion attack on obliviousness, and twelve protocol/property controls. Privacy claims are scoped to logical-address hiding against a semi-honest storage server and link to the residual-leakage caveats; the multi-client exhibit states its own, narrower model on the page.

## What Can Go Wrong

- **Stash capacity and occupancy are separate.** A Path ORAM implementation with a provisioned stash can fail if the persistent stash remaining after write-back exceeds that capacity. The probability depends on bucket size and stash capacity. This demo enforces no stash capacity. Its peak measures transient occupancy after loading the path and before eviction. Position-map recursion addresses a separate storage cost.
- **Timing and termination leakage** remains. This browser code is not constant-time and does not schedule or pad application operations.
- **Count position-map entries and bits separately.** Each of the N blocks has an L-bit leaf label, so the packed map takes NL bits (64 bits in this toy). JavaScript objects may take more space. Path ORAM §3.3 expresses this as O(N) blocks when the block size is at least on the order of log N bits. Recursion stores the map in smaller ORAM instances.
- **The bounded hierarchy trades away asymptotic efficiency.** Its 341 slots are about 21.31N, and a rebuild decrypts up to all 16 real blocks into trusted memory. The cited constructions require efficient oblivious hashing/sorting machinery that this table intentionally does not reproduce.
- **The module boundary is informational, not isolation.** Client and server code share one page; a malicious same-origin script can inspect client state.
- **No path freshness/completeness proof.** AES-GCM now rejects malformed or modified individual blobs, and missing target blocks fail closed, but a malicious server can still replay or omit valid data. Path ORAM §6.4 describes a Merkle-tree extension for integrity with freshness; Onion ORAM describes a malicious-server construction. Ring ORAM is a different bandwidth-optimized construction, not a malicious-security layer for this demo.
- **Side-channels in the browser.** Cache timing, allocation and garbage collection can leak information. A deployment must separately engineer the client, scheduling, padding and hardware for its side-channel threat model.
- **Client–server collusion changes the security model.** [Maliciously Secure Multi-Client ORAM §§2.2–2.3](https://www.dominique-schroeder.de/publications/2017_Maliciously_Secure_Multi-Client_ORAM.pdf#page=5), Theorem 1, requires linear server work in its malicious-client model. The theorem counts average physical addresses touched per read and write as the database grows and allows sublinear communication. The exhibit's five-of-thirty-one bucket count is a measurement for its fixed path configuration.
- **The multi-client store detects and attributes unauthorised changes after storage.** An unauthorised write can land on the server. Honest readers reject it and `blame` names the writer in this classroom demonstration. [Maffei et al. §2.1](https://www.dominique-schroeder.de/publications/2017_Maliciously_Secure_Multi-Client_ORAM.pdf#page=5) call detection *tamper resistance* and reserve *integrity* for preventing unauthorised writes. A protocol can let the server verify authorisation without revealing the entry index by using a zero-knowledge proof. This exhibit omits that server-side check.
- **The multi-client store refuses concurrency rather than supporting it.** Two overlapping accesses race on the shared leaf map and the path write-back; the lesson serialises accesses, refuses an overlapping one with a stated reason, and exhibits the lost update that appears when the refusal is lifted. Linearizability is not claimed.

## Real-World Usage

- Introduced by Stefanov, van Dijk, Shi, Fletcher, Ren, Yu, and Devadas at CCS 2013; extended JACM 2018.
- Ascend and PHANTOM are ORAM-backed secure-processor research prototypes; neither is Intel SGX.
- ZeroTrace evaluated Path ORAM and Circuit ORAM on Intel SGX, while OBLIVIATE adapted ORAM for SGX file access.
- Obladi is related oblivious-OLTP work but builds on Ring ORAM, not Path ORAM.
- Goldreich–Ostrovsky's 1996 Ω(log N) lower bound applied to statistically secure balls-in-bins ORAMs; Larsen–Nielsen proved the general online computational bound in 2018. OptORAMa supplied the first asymptotically optimal general ORAM in 2020.
- The 16-line pseudocode makes Path ORAM the simplest practical ORAM construction.
- Four neighbouring labs (linked under Related Demos): Oblivious Shelf — 2-server IT-PIR hides a single query index instead of access patterns. Patron Shield — IT-PIR applied to library catalog privacy. PSI Gate — private set intersection for contact discovery. Silent Tally — Shamir-based MPC secure sum.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-oram-vault
cd crypto-lab-oram-vault
npm install
npm run dev
```

## Eight Exhibits

1. **Why Encryption Alone Isn't Enough** — the access-pattern attack, side-channel threat model, what ORAM prevents, and a one-click replay showing independent random paths while the access-count/timing cluster remains visible
2. **Tree Visualization** — interactive binary tree showing equal-size encrypted blobs in the server view and real block IDs from the client's retained write-back record in the client view. The eviction explainer shows the actual bucket and the deepest eligible bucket. When a deeper eligible bucket is full, the block can occupy a shallower shared bucket or remain in the stash.
3. **Access Walkthrough** — step-by-step trace of a single READ or WRITE: position-map lookup, re-randomization, path read, stash update, greedy eviction, write-back. Initialize block 5 with `HELLO, PATH ORAM!`, write `UPDATED PATH ORAM`, then read the block to check the new value.
4. **Adversary vs. Client** — side-by-side log of what the server observes (uniform random paths) vs. what the client actually did (specific block accesses)
5. **Costs and When to Use** — bandwidth overhead table, use-case guide, research-system distinctions, cross-links to related labs
6. **Path vs. Hierarchy** — one workload executed by both implementations; current-run output verification, fixed all-level probes, fresh HMAC-key rebuilds, measured binary-carry spikes, client/server-state comparison and an executable skipped-probe depth leak. Traffic rows exclude initialization and the final check, which rereads all 16 blocks in each vault.
7. **Distrustful Clients** — three clients with different rights over one encrypted store; the honest baseline with every release and every refusal derived from live protocol state, the executable failure of sharing single-client ORAM state, a client-plus-server collusion attack on obliviousness with a measured rate, and twelve negative controls including stale state, wrong client, wrong entry, replay, rollback, tampering and a concurrent write
8. **Challenge** — write `def adversary(oracle) -> int:` in Python, choose two different read schedules of the same length, and guess which one ran: first on encrypted storage without ORAM (the first read shows the block id, so a program wins every game), then on the isolated Path ORAM (the model predicts success probability 1/2, with variation in finite batches)

The Path-based exhibits share one server tree. When an exhibit replaces that tree, the Tree, Walkthrough and live sample panels retire any views of the old tree and ask you to initialize again. Switching tabs alone preserves the current tree.

### Challenge: guess which read schedule ran

The program receives `oracle.challenge`, which it may call once with two
different schedules of the same length (1 to 6 block ids from 0 to 15). A fresh
secret bit picks one; the program sees only the read and write events with
their bucket ids, and returns 0 (left) or 1 (right). A game is won when the
guess equals the bit. Without ORAM each event names the block's location, and
the worked program wins every game. Its constant-guess control has a win
probability of one half in each game. In the Path ORAM classroom model the
two schedules give the same distribution of displayed paths, so the worked
program also has a win probability of one half. A finite batch can finish
above or below that expectation. Each game may take 4 seconds. A broken rule
ends the batch as an error. Details and the
reasoning are in `docs/challenge-contract.md`.

The Challenge uses a separate module Worker and cannot replace that shared
lesson tree. Download `oram-vault-python-kit.zip` from the panel for the same
game in Python: `run_game.py` runs a program in a separate process with an
oracle that offers only `challenge`, with the page's rules, messages and time
limit. Run only your own or trusted Python files. The native kit runs them
with your local account’s permissions, including access to files and the
network available to that account. From a source checkout, the kit lives in `python/` and runs with
`python3 python/run_game.py ...` or `python3 -m unittest discover -s python/tests`
(npm test runs these too).

## Protocol Implementation

Implements the core access shape of Algorithm 1 from the 2018 JACM paper, with added runtime validation, serialized client operations, authenticated-block failure handling, and generation checks for the demo's singleton server:

```
Access(op, a, data*):
  1. x ← position[a]
  2. position[a] ← uniform random leaf
  3. Read path P(x) from server
  4. Decrypt all blocks → add real blocks to stash
  5. if READ: data ← stash[a]
     if WRITE: stash[a] ← data*
  6. Greedy eviction: write back path P(x) with fresh-nonce encryption
  7. Return data
```

Every access reads AND writes a full path. The position map is re-randomized
before the old path is read and written back. Block re-encryption through the
demo module uses a private per-key nonce prefix and monotonic counter, so its
supported 2³² encryptions under one generated key cannot reuse a GCM nonce. The
same-origin-code limitation above still applies: this module rule is not misuse
resistance against code that can reach client state.

The comparison creates a fresh Path ORAM vault. This replaces any shared Path ORAM vault from the other exhibits, whose active views are cleared when replacement succeeds. The hierarchy has its own store.

The bounded hierarchical route follows this finite schedule:

```
Access(op, a, data*):
  1. Scan the one-block cache for a
  2. For every hashed level i:
       probe HMAC(key_i, a) if not found
       otherwise probe HMAC(key_i, unique-dummy(access, i))
       read and freshly rewrite the complete selected bucket
  3. Remove the authenticated target; apply READ or WRITE
  4. Reinsert at level 0
  5. Carry through occupied levels; extract and clear each complete level
  6. Build the first empty level (or the bottom) under a fresh placement key
```

The storage observer's hierarchy API contains only `{phase, operation, level,
bucket, slotCount}`. The learner trace separately exposes probe kind, hit level
and logical id as an omniscient explanatory view; those fields are not passed to
the server. Rebuild timing follows the public access counter, and the client
refuses before its 32-bit dummy-label counter could wrap. The executable
`skip-after-hit` control returns the same plaintext but reads only one slot on a
cache hit instead of the fixed 31, demonstrating why correct output alone does
not establish obliviousness.

Primary construction sources:

- [Falk, Noble and Ostrovsky, *Alibi*, EUROCRYPT 2021, §2.5 and Figure 2](https://web.cs.ucla.edu/~rafail/PUBLIC/248.pdf)
- [Goodrich and Mitzenmacher, *Privacy-Preserving Access of Outsourced Data via Oblivious RAM Simulation*, arXiv:1007.1259v2 (2 May 2011), §5 and Figure 2](https://arxiv.org/abs/1007.1259)
- [Goldreich and Ostrovsky, *Software Protection and Simulation on Oblivious RAMs*, JACM 1996](https://doi.org/10.1145/233551.233553)

## Multi-Client Sharing (Exhibit 7)

Exhibit 7 is a separate store. It does not change Path ORAM, the hierarchy, or
any pinned result above; it instantiates its own `MultiClientStore` with the same
geometry (N=16, Z=4, L=4, 31 buckets) so the single-client singleton is untouched.

**Construction implemented:** the S-GORAM shape of GORAM — A-GORAM (§4) with
predicate encryption replaced by broadcast encryption (§5) — with the
tamper-resistance mechanism PIR-MCORAM specifies (ePrint 2017/329 §3), evaluated
in the GORAM attacker model (§2.3). The pre-implementation design decision
record, including every alternative considered and rejected and why, is
[`docs/multi-client-design.md`](docs/multi-client-design.md).

**What is cryptographically enforced, not merely hidden from the UI:**

- **Read rights** — each entry has its own data key `k_j`. The envelope carries
  one fixed-size wrap slot per registered client, holding `k_j` under that
  client's key when `ACM(i,j) ∈ {R, RW}` and indistinguishable random bytes
  otherwise. A client without a real wrap fails AES-256-GCM authentication. This
  is a trivial instantiation of broadcast encryption, not Gentry–Waters.
- **Write rights** — the owner issues an ECDSA P-256 capability over
  `(client, entry)`. A writer bumps the entry version and signs
  `(index, version, ciphertext digest)`. Every parse verifies the capability
  under the owner's key, the writer signature under that client's key, and that
  the capability names that writer and that entry.
- **Accountability** — an append-only, client-signed upload log is kept as a hash
  chain on the server; `blame` walks it to the last consistent version and names
  the signer of the upload that broke the entry. Direct catch-up reveals the
  requested starting sequence and how many signed path records the client missed;
  this synchronization channel is not oblivious.
- **Returning-client rollback detection** — per-entry monotonic versions and
  client-local watermarks. A rolled-back envelope with entirely genuine
  signatures is refused only when that client has already seen a newer version.
  The signed upload log authenticates path history but is not a global,
  owner-signed per-entry version head.
- **Synchronisation** — accesses are serialised; an overlapping access is refused
  with a named error rather than silently racing.

**Actors and trust boundaries.** The owner is honest by assumption and holds the
access-control matrix, all master key material and the capability signing key.
Clients are mutually distrustful and may be malicious; each
holds only its own capability. The server is untrusted for confidentiality and
honest-but-curious for the accountability claim. There is deliberately **no
coordinator or key service** — adding one would be the proxy-based construction
of ePrint 2017/329 §5, which this lesson rejects because a trusted sequencer
would hold the access-control matrix and know every logical index.

**Collusion, in three directions.** Client ↔ client is assumed possible, so
secrecy and attribution are claimed only outside the union of corrupted clients'
rights. Client ↔ server is assumed *not* to happen (GORAM §2.3, *"not to collude
with clients"*) — and exhibit 7 removes that assumption and executes the
resulting break. Server → client lying by omission, replay or reordering is
assumed possible; signatures, the remembered log digest and local version
watermarks detect some tampering and rollback for returning clients, while
integrity and global freshness are not claimed.

**Not claimed:** integrity in ePrint 2017/329 §2.1's sense (which requires a
server-side access-control check this construction removes); obliviousness
against malicious clients (ruled out at this access cost by that paper's §2.2
Theorem 1); anonymity (the signature-based mechanism is substituted for a
chameleon hash, and the textbook discrete-log chameleon hash is not key-exposure
free); concurrency or linearizability; revocation of knowledge already released
(key rotation stops future reads and retracts nothing); first-contact or global
freshness, freshness against a server that withholds state, or protection after
a client loses its local memory; and any theorem from any of the cited papers.

Primary multi-client sources, with the sections read:

- [Maffei, Malavolta, Reinert and Schröder, *GORAM — Group ORAM for Privacy and Access Control in Outsourced Personal Records*, IACR ePrint 2015/224 (25 August 2015), §2.1–2.3, §3.1–3.2, §4–§5](https://eprint.iacr.org/2015/224)
- [Maffei, Malavolta, Reinert and Schröder, *Maliciously Secure Multi-Client ORAM*, ACNS 2017, IACR ePrint 2017/329, §2.1–2.3, §3, §4, §5, §6](https://eprint.iacr.org/2017/329)
- [Chow, Fech, Lai and Malavolta, *Multi-client Oblivious RAM with Poly-logarithmic Communication*, ASIACRYPT 2020, IACR ePrint 2020/1551, §5.1–5.3 and Figure 3](https://eprint.iacr.org/2020/1551)
- [Backes, Herzberg, Kate and Pryvalov, *Anonymous RAM*, ESORICS 2016, IACR ePrint 2016/678, §3.1–3.2](https://eprint.iacr.org/2016/678)
- [Chow and Lai, *Multi-Client Oblivious RAM*, Encyclopedia of Cryptography, Security and Privacy, Springer 2025, pp. 1592–1594](https://doi.org/10.1007/978-3-030-71522-9_1550) — full entry, including its coalition-based obliviousness definition and warning that mutually distrustful clients must jointly maintain the database structure. The bounded lesson demonstrates why its cheaper selected adaptation does not meet that full definition.

## Primary Sources

The visible Further reading section, Challenge cards and this list are generated
from the same pinned reading data, `src/reading.json`. After a change to it or to
`src/related.json`, run `npm run reading:write`; the build runs `npm run reading:check`.

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Path ORAM tree and walkthrough, Challenge, Security caveats.** Emil Stefanov, Marten van Dijk, Elaine Shi, T.-H. Hubert Chan, Christopher Fletcher, Ling Ren, Xiangyao Yu and Srinivas Devadas, “Path ORAM: An Extremely Simple Oblivious RAM Protocol,” Journal of the ACM, vol. 65, no. 4, 2018, pp. 1–26. [doi:10.1145/3177872](https://doi.org/10.1145/3177872). Path ORAM tree and walkthrough: Sections 2–3 give the position map, path read/write procedure and remapping invariant implemented by the tree exhibits. Challenge: Read how one access reads the path to the block’s leaf and then moves the block to a new random leaf. This is why, in the Path ORAM game, the paths do not depend on which blocks you read. Security caveats: Theorem 1 is for a stated bucket size and finite-stash setting; it must not be transferred to this unbounded-stash bucket-size-four demonstration.
- **Access-pattern problem, Path versus hierarchy, Challenge.** Oded Goldreich and Rafail Ostrovsky, “Software protection and simulation on oblivious RAMs,” Journal of the ACM, vol. 43, no. 3, 1996, pp. 431–473. [doi:10.1145/233551.233553](https://doi.org/10.1145/233551.233553). Access-pattern problem: Sections 2.3 and 6 define the access-pattern hiding problem and its model rather than treating content encryption as sufficient. Path versus hierarchy: The hierarchical construction supplies the historical baseline for probing and rebuilding levels. Challenge: Its abstract defines an oblivious machine: the sequence in which it accesses memory locations is equivalent for any two inputs with the same running time. This is why both of your schedules must have the same length.
- **Access-pattern problem.** Kasper Green Larsen and Jesper Buus Nielsen, “Yes, There is an Oblivious RAM Lower Bound!,” Lecture Notes in Computer Science, 2018, pp. 523–542. [doi:10.1007/978-3-319-96881-0_18](https://doi.org/10.1007/978-3-319-96881-0_18). Access-pattern problem: Sections 1–2 state the online passive-server model and the client-memory and word-size conditions behind the lower bound.
- **Distrustful clients, Security caveats.** Matteo Maffei, Giulio Malavolta, Manuel Reinert and Dominique Schröder, “Maliciously Secure Multi-Client ORAM,” Lecture Notes in Computer Science, 2017, pp. 645–664. [doi:10.1007/978-3-319-61204-1_32](https://doi.org/10.1007/978-3-319-61204-1_32). Distrustful clients: Sections 2–3 separate access-pattern privacy from integrity in the malicious multi-client setting. Security caveats: The malicious-server definition shows why ordinary Path ORAM alone does not provide freshness or completeness.
- **Distrustful clients.** Matteo Maffei, Giulio Malavolta, Manuel Reinert and Dominique Schröder, “Group ORAM for privacy and access control in outsourced personal records,” Journal of Computer Security, vol. 27, no. 1, 2019, pp. 1–47. [doi:10.3233/jcs-171030](https://doi.org/10.3233/jcs-171030). Distrustful clients: Sections 2–4 define group access control and the stronger outsourced-records setting that the lab’s toy controls do not claim to realize.
- **Path versus hierarchy.** Brett Hemenway Falk, Daniel Noble and Rafail Ostrovsky, “Alibi: A Flaw in Cuckoo-Hashing Based Hierarchical ORAM Schemes and a Solution,” Advances in Cryptology – EUROCRYPT 2021, Lecture Notes in Computer Science, 2021, pp. 338–369. [doi:10.1007/978-3-030-77883-5_12](https://doi.org/10.1007/978-3-030-77883-5_12). Path versus hierarchy: Identifies a flaw in cuckoo-hashing-based hierarchical ORAM schemes and gives a solution; the Path versus hierarchy exhibit adapts this paper’s generic hierarchy and states that, having no cuckoo or combined stash, it does not reproduce the combined-stash attack.
- **Distrustful clients.** Michael Backes, Amir Herzberg, Aniket Kate and Ivan Pryvalov, “Anonymous RAM,” Computer Security – ESORICS 2016, Lecture Notes in Computer Science, 2016, pp. 344–362. [doi:10.1007/978-3-319-45744-4_17](https://doi.org/10.1007/978-3-319-45744-4_17). Distrustful clients: Its section on seemingly natural but flawed approaches (section 3.1 in the full version, IACR ePrint 2016/678) is the source the Distrustful clients exhibit cites for why the shared-key deployment in its naive-sharing scenario fails.
- **Challenge.** Pingchuan Ma, Zhibo Liu, Yuanyuan Yuan and Shuai Wang, “NeuralD: Detecting Indistinguishability Violations of Oblivious RAM With Neural Distinguishers,” IEEE Transactions on Information Forensics and Security, vol. 17, 2022, pp. 982–997. [doi:10.1109/tifs.2022.3155274](https://doi.org/10.1109/tifs.2022.3155274). Challenge: Trains a neural distinguisher to decide whether a pair of ORAM inputs violates the stated obliviousness guarantee, a test for defects in ORAM implementations and designs; the Challenge asks the same question by hand, with two read schedules and a program that guesses from the traffic which one ran.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Oblivious Shelf](https://systemslibrarian.github.io/crypto-lab-oblivious-shelf/)
- [Patron Shield](https://systemslibrarian.github.io/crypto-lab-patron-shield/)
- [PSI Gate](https://systemslibrarian.github.io/crypto-lab-psi-gate/)
- [Silent Tally](https://systemslibrarian.github.io/crypto-lab-silent-tally/)

<!-- END GENERATED RELATED DEMOS -->

## Testing

The protocol modules ship with a Vitest suite (`npm test`) that asserts both the
**correctness** and the **security properties** the demo claims — not just that the
code runs:

- **Encryption** — AES-256-GCM round-trips; a fresh 96-bit nonce per module
  encryption call (no reuse); dummy blocks are byte-shaped like real blocks yet decrypt to `null`;
  tampered ciphertext and wrong-key blocks are rejected by the GCM tag.
- **Correctness and boundaries** — every block is physically present exactly once
  after initialization; read-after-write, last-write-wins, a 200-step reference
  workload, serialized concurrent calls, copied return values, fixed-size server
  payloads, atomic path writes, and fail-closed missing/tampered blocks.
- **Obliviousness** — every access is exactly one full path read + one full path
  write; the server log holds only `{bucketId, operation, timestamp}` (never block
  ids); a READ and a WRITE produce the same API-operation and byte-length footprint; the accessed
  block is re-randomized to a fresh leaf each access; repeatedly hitting one block
  gives a sample of path visits. The χ² threshold (df=15) assumes independent
  uniform visits and checks only their counts. Matching counts cannot establish
  independence or whether a storage observer can link a path to a logical block.
  The nominal 5% level applies to one test with a sample size fixed in advance.
  Repeatedly checking the cumulative result and stopping at rejection can raise
  the overall false-alarm rate.
- **Observed transient stash occupancy** — the high-water mark is sampled after
  a path is loaded and before greedy write-back, then checked against an explicit
  test ceiling across a 1000-access workload. The live demo labels this as the
  "Transient Pre-eviction Peak." It is not the paper's persistent post-write-back
  stash occupancy or an overflow test: this in-memory lesson enforces no finite
  stash capacity. The result is empirical evidence for the configured `Z=4` toy,
  not the paper's proved exponential tail bound, which is established for `Z=5`.
- **Bounded hierarchy** — exact table geometry, an RFC 4231 HMAC vector, all-block
  recovery, reference-map workloads, serialization and input boundaries, every-level
  real/dummy probing, binary-carry rebuild cadence, event-derived traffic, and a
  server view with no logical labels or hit state.
- **Construction comparison and negative control** — the same workload executes in
  both implementations, every final block is checked against a separate map, Path
  and hierarchy traffic are derived from their event logs, and stopping after a
  cache hit is shown to leak one-slot versus 31-slot lookup depth while preserving
  the returned value.
- **Multi-client authorization and secrecy** — a client with no wrap slot fails GCM
  authentication rather than being refused by a flag; a capability issued to a
  different client or for a different entry is rejected; the fixed-size envelope
  is byte-identical in length whatever a client's rights are; the signed upload
  log is a hash chain whose head every client re-derives, including its own last
  record; an overlapping access is refused by name.
- **Multi-client integrity boundary, freshness and revocation** — the Figure 3
  experiment of ePrint 2020/1551 §5.2 with its preconditions asserted and a
  concrete adversary win, which is why Definition 16 integrity is not claimed;
  tampered ciphertext rejected; an unauthorised write landing, being
  rejected on read, and `blame` naming the writer; a rollback under entirely
  genuine signatures refused by a returning client, accepted by a first-contact
  reader, and returned once the freshness check is switched off, which pins both
  the protection and its local-memory boundary; a
  concurrent write refused, and the update lost when the refusal is lifted; key
  rotation stopping future reads while retracting nothing.
- **Naive sharing, executed on the existing Path ORAM** — one client decrypts
  another's plaintext during its own legitimate accesses; the shipped integrity
  check fires on honest data; and a bounded series of genuine remaps reports
  when two independent position-map copies actually diverge. A remap can select
  the current leaf, so neither the page nor the tests claim that one write must
  change the numeric leaf. **Nor is the exposure a certainty of any single
  read**: whether a clinician entry sits on a path billing legitimately reads
  is chance, measured at 4 empty runs in 500 for one sweep of billing's eight
  entries, so the reader sweeps three times (0 empty in 500, minimum 1 foreign
  block) and the page prints "nothing on this run" if it ever still sees none.
  What is structural is the consequence once a block IS on the path: one shared
  key means the reader decrypts it.
- **Multi-client server transcript** — authorized reads and writes plus ordinary
  authorization refusals produce the identical ORAM data-event sequence and slot
  counts across entries and clients; malformed, stale, tampered and concurrent
  requests fail closed outside this padding claim. The full transcript is not
  fixed: log catch-up exposes variable signed-record counts and requested starting
  sequences. No data event carries an entry index or a client identity; and the leaf alone, once a
  corrupted client decrypts the shared leaf map, narrows sixteen entries to a
  handful that always contains the accessed one — reported as a reduction, which
  is what the measurement supports, not as an identification.
- **UI smoke** — `main.ts` boots under happy-dom with every wired control resolving,
  tab switching works, a Path READ renders the tree, the comparison and
  skipped-probe controls run end-to-end, and a multi-client baseline run verifies
  against its retained mirror.
- **Challenge** — every schedule rule with its own message and order, the
  one-call limit, the end of a game at the first broken rule, a fresh crypto
  bit per game, the worked program winning both worlds while its control and
  Path ORAM stay at one half, the real Path ORAM trace (one read and one write of
  the same root-to-leaf path per block read, no setup traffic), and every result
  text. `src/python-kit.test.ts` checks that the take-home kit ships the page's
  starter, worked programs, limits and messages, and runs the kit's own tests
  (game rules, the separate-process runner, the time limit and `run_game.py`)
  when Python 3.10 or newer is installed.

```bash
npm run typecheck   # tsc --noEmit over src + tests
npm test            # vitest run (144 tests, including the Python kit's 25 when python3 is installed)
npm run test:mutation # clean baseline, then all 39 mutations caught (17 Challenge, 12 hierarchy, 10 multi-client)
npm run test:a11y   # Playwright: 57 claim, Challenge, reading, border and axe tests
npm run test:workflow
npm run test:coverage
```

CI (`.github/workflows/deploy.yml`) runs clean-install, audit, type-check, unit,
workflow-policy and build gates on Node 22/24/26, then browser claim/accessibility
tests. Only the no-checkout deploy job receives Pages/OIDC authority, and both
artifact packaging and deployment require the `main` ref even on manual runs.

## Stack

Vite · TypeScript strict · Vanilla CSS · Web Crypto API · Vitest · GitHub Pages

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
