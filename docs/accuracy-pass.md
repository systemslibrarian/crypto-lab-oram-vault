# Literature accuracy pass

Checked 12 December 2026 against the five sources listed in
`challenge-contract.md` and the corresponding Crypto Papers library copies.
All DOI metadata was verified against Crossref on the same date.

## No-change findings

- The page already scopes Path ORAM to a semi-honest storage server and states
  that access count and timing remain visible. That matches CL266 §§2–3 and the
  model boundary in CL18631.
- The page distinguishes the 1996 restricted lower bound from the 2018 online
  computational lower bound and states the relevant model conditions. This
  matches CL18631 and CL4503 §§1–2.
- The page labels its stash high-water number as transient pre-eviction
  occupancy, states that the demo enforces no stash capacity, and does not
  transfer the Path ORAM theorem's `Z=5` finite-stash bound to its `Z=4` toy.
  This matches the theorem conditions in CL266.
- The multi-client exhibit says that ordinary single-client Path ORAM does not
  supply malicious-server freshness/completeness and separates privacy,
  authorization, tamper resistance and integrity. That matches the distinctions
  in CL4519 and CL4533.
- The Challenge exposes exactly the equal-length physical access-pattern view
  addressed by CL266 and CL18631. Its direct-address control is explicitly not
  ORAM, and the Path reference program is a chance-baseline negative control,
  not a claimed attack.

No wording discrepancy requiring a code change was found. No vector, KAT,
verdict, headline measurement or cryptographic implementation change is
proposed. Papers covering stronger multi-client guarantees remain scope notes;
they do not authorize a new exhibit in this rollout.
