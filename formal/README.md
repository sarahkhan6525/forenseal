# Formal verification of Forenseal (Tamarin)

This folder holds a symbolic model of the Forenseal custody protocol for the
[Tamarin prover](https://tamarin-prover.com) and machine-checked proofs of its
security properties.

```bash
bash formal/run_proofs.sh      # about 1-3 minutes
```

Checked with **Tamarin 1.8.0** (git f172d7f) and **Maude 3.1**. Proof outputs are in `results/`.

## Results

### The Forenseal model (`forenseal.spthy`): all 9 lemmas verified, in 50 s

| Lemma | What it proves, in plain words | Result | Steps |
|---|---|---|---|
| `exec_intake_sealed` | An intake can be sealed and accepted by a court (the model is not vacuous) | verified | 7 |
| `exec_handover_sealed` | A two-person handover can be sealed and accepted | verified | 6 |
| `exec_sealed_despite_one_compromised_attestor` | Sealing still works while one attestor is compromised | verified | 7 |
| **P1** `P1_threshold_unforgeability` | Every record a court accepts under period *p* was approved by **at least two attestors never compromised in *p*** (t − f = 2) | **verified** | 68 |
| **P2** `P2_handover_consent` | Every accepted handover was **signed by both the sender and the receiver**, unless one of their personal keys was stolen | **verified** | 228 |
| **P3** `P3_fork_freedom` | **No two different next steps** for the same custody state (item, previous record) can both be accepted | **verified** | 396 |
| **P4a** `P4a_partials_need_compromise` | The adversary can sign for an attestor of period *p* only after breaking into that attestor in *p* | **verified** | 6 |
| **P4b** `P4b_erasure` | After an attestor erases its share at a key change, a later break-in cannot obtain that share | **verified** | 2 |
| **P4c** `P4c_isolation_across_periods` | Breaking into a different attestor in another key period does not help forge records of period *p* | **verified** | 46 |

### Sanity checks: weakened variants (`variants/`), every expected attack found

Each variant removes one protection. Tamarin must then **find an attack**
(an `exists-trace` lemma is *verified* = an attack trace exists). This shows the
proofs above depend on exactly these protections and are not vacuous.

| Variant | Protection removed | Attack found | Steps |
|---|---|---|---|
| `v1_two_compromised` | Threat model widened to **two** compromised attestors (f = 2 > what 3-of-4 tolerates) | two different handovers of the same item both sealed (fork); and a record sealed with fewer than two honest approvals | 12; 9 |
| `v2_no_vote_lock` | Attestors may approve **two different next steps** for one custody state | two different handovers of the same item both sealed (fork) | 12 |
| `v3_no_sender_check` | Attestors do not check the **sender's** signature on a handover | a handover accepted that the sender never signed | 4 |

## Threat model

* The **coordinator, the network and all messages** between parties are controlled by the
  adversary (Dolev-Yao): it can read, drop, reorder, replay and inject anything.
* The adversary may **break into one attestor in each key period** (f = 1 for the
  3-of-4 committee; `2t − n ≥ f + 1` gives fork-freedom). It then holds that attestor's
  share and can partially sign anything for it.
* The adversary may **reveal any handler's personal key** (P2 then excludes the victims).
* At a **key change** attestors erase their old shares; a break-in after erasure gets nothing.

## How the model maps to the code

| Model | Code | Abstraction |
|---|---|---|
| `Register_Handler`, `!Pk` | handler certificates sealed by the committee (`coordinator.py` register, `attestor.py` handler table) | the handler-key directory is authentic |
| `sign`/`verify` (builtin `signing`) | ML-DSA-65 handler signatures with FIPS 204 context strings (`pqsig.py`, browser `lib/keys.ts`) | ideal (EUF-CMA) signatures |
| `Handler_Intake`, `Handler_Send`, `Handler_Receive` | intake, sign-and-release, verify-and-accept in the web app | the receiver's file check is not modelled (it is a local fingerprint comparison) |
| `Attestor_Approve_Intake/Transfer` | `Attestor.check` → `rules.check_consents`, `rules.check_event_against_state` | the model checks consents and the fork key; holder, sequence number and digest checks are omitted (they only add refusals) |
| restriction `VoteLock` | `Attestor._vote` (locked once signed) | votes are modelled as locked immediately (the code allows replacing an *unsigned* vote, which cannot produce a seal) |
| `!Partial`, `Combine_*`, `!Seal` | threshold ML-DSA-44 signing via the Go signers (`signer/main.go`, KarpelesLab `mldsatss`) and `Committee.seal` | ideal threshold-signature functionality, justified by unforgeability with fewer than t = 3 shares |
| `Compromise_Attestor`, `Adversary_Partial_Signature` | stolen key share | at most one per period |
| `Destroy_Share`, restriction `ErasureIsFinal` | `Attestor._switch_period` → signer `/destroy` | erasure is assumed to be effective |
| `Court_Verify_*` | `verify.py` checks every seal against the committee key of its period, reached from the genesis file | the court trusts the committee key of each period |

## What is not covered (state these in the paper)

* **Computational soundness.** ML-DSA, threshold ML-DSA and SLH-DSA are idealised; their
  security (EUF-CMA, threshold unforgeability) is assumed, not proved here.
* **Fixed committee size.** The model is the 3-of-4 committee used by Forenseal; other
  (t, n) follow from the same argument (`2t − n ≥ f + 1`) but are not machine-checked.
* **Fork-freedom across key periods.** P3 is proved within a key period. Across a key
  change it additionally relies on the handover certificate's closing Merkle root, which
  the court verifier checks (`verify.py`, check P4) and the end-to-end tests exercise; this
  root check is not part of the Tamarin model.
* **Key setup.** Shares come from a trusted dealer at the start of each period.
* **Archive anchors (P5), timestamps / back-dating, liveness and human operator approval**
  are not modelled; operator approval only adds refusals, so it cannot break P1-P4.

## Files

| File | Purpose |
|---|---|
| `forenseal.spthy` | the model and the lemmas |
| `make_variants.py` | builds the three weakened variants with their attack lemmas |
| `variants/*.spthy` | generated variants |
| `run_proofs.sh` | proves everything |
| `results/*-summary.txt`, `results/*-proved.spthy` | Tamarin's summaries and the theories with complete proofs |
