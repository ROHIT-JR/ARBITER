# Threat model and scope

ARBITER makes **statistical claims relative to an explicit model**. This page is that model. Anything not listed under "in scope" is not covered by the detector's guarantees.

## Parties and protocol

- **Signer (Alice)** holds a private signing key.  The default `protocol="prf"`
  mode deterministically selects (via SHAKE-256) a Pauli eigenstate for each
  signature round, preserving the original demonstration protocol.  The
  `protocol="qds"` mode instead follows QDS's two stages: Alice distributes a
  BB84 quantum public key for each message bit by teleportation; Bob randomly
  measures X or Z and stores the one state that outcome eliminates.  Later,
  Alice reveals the classical private-key labels for the message bit and Bob's
  signature statistic is the number of revealed labels equal to his stored
  eliminations.  Bob therefore has partial classical knowledge, not a copy of
  the private key.
- **Verifier (Bob)** issues a fresh 256-bit session nonce from the QRNG. He randomly chooses a type for each round, keeping the choice secret until measurement:
  - **Signature round**: Alice teleports her key-selected eigenstate. Bob applies the Pauli correction `X^m2 Z^m1` and measures projectively in that eigenstate's basis.
  - **Freshness round**: the same procedure, but the eigenstate comes from *today's nonce*.
  - **CHSH round**: Alice and Bob measure their halves of a Bell pair in random CHSH settings.
- **Legitimate channel**: Bell pairs with Werner visibility `v` (default 0.92). The induced teleportation channel is depolarizing with the same `v`, and the ideal CHSH value is `S = 2√2·v ≈ 2.60`.

## Adversaries (in scope)

Each attack is a replacement of the per-round quantum state. It hits a fraction `θ` of rounds, independently from round to round (the individual/collective-attack model):

| Attack | Adversary's capability | What it does to the rounds | Fingerprint |
|---|---|---|---|
| **Forgery** | Has legitimate network access and knows the public nonce, but not the key | In `prf` mode signature rounds carry a key-independent state, so a Pauli guess mismatches with probability ½. In `qds` mode this is a forged messaging reveal; it collides with Bob's uniformly distributed eliminated BB84 label with probability ¼. | Signature errors → ½ (`prf`) or ¼ (`qds`). Freshness and CHSH normal |
| **Impersonation** | Holds neither the key nor any of Alice's registered Bell halves | Correction bits and CHSH reports are uncorrelated with Bob's qubit | Everything → ½, S → 0 |
| **Replay** | Recorded a past session (states in quantum memory with storage visibility 0.85) and re-injects it under today's challenge | Signature rounds are valid but slightly decohered. Freshness rounds encode the *old* nonce. CHSH reports come from old settings | Freshness errors → ½, small rise in signature errors, S → 0 |
| **Channel manipulation** | Intercept-resend on Bob's half of the Bell pair in a random Pauli basis | Visibility drops to `v/3` on attacked rounds (measure-resend = depolarizing ⅓, see `test_measure_resend_is_depolarizing_one_third`) | Signature and freshness errors rise *together*; S drops in proportion |

In QDS mode channel manipulation happens during the distribution phase, before
Bob records eliminated states.  Its signature likelihood is therefore derived
from the attacked teleported density matrix and the USE rule, rather than from
a hand-set mismatch probability.  Forgery is a messaging-phase attack: it
changes the revealed classical labels but not the earlier quantum distribution.

A verbatim resubmission of an old transcript (a classical replay) is caught separately by the nonce registry.

### Two modelling decisions worth knowing

1. **Impersonation is all-or-nothing (θ = 1).** An impersonator holds none of the signer's entanglement, so they produce the whole session or none of it. There's also a deeper reason. A *partial* substitution of `I/2` on a fraction θ of rounds is observationally identical to intercept-resend on 1.5·θ of the rounds, because both are depolarizing. With these observables no detector could tell the two apart. ARBITER reports any such partial depolarization as channel manipulation.
2. **The forger has a legitimate channel.** This covers the canonical QDS forger: a dishonest recipient or insider who holds an authenticated link but not the signing key. An outsider without a link is an impersonator.

## Guarantees

- **False-alarm rate ≤ α** for both detectors under the legitimate model. For the unified GLRT this holds by exact Monte-Carlo calibration conditional on the observed round counts. For the sequential test it holds by Ville's inequality, even though it looks at the data after every round. Both are checked empirically in `test_false_alarm_rates_are_controlled`.
- **Optimality is relative to the model.** For any single alternative `(h, θ)`, the likelihood-ratio test is the most powerful level-α test (Neyman–Pearson). The union alternative is composite, so we use the generalized LRT, which is the standard, asymptotically optimal choice. It is not claimed to be uniformly most powerful.
- **Measurement optimality is partial, and we quantify it.** For forgery, the PS's projective Pauli measurement reaches the quantum Chernoff bound exactly (efficiency 1.00). For attacks that ARBITER sees mostly through CHSH rounds, the fixed CHSH settings reach 49–70% of the quantum exponent (see the `/bounds` endpoint and `examples/attack_sweep.py`). Closing that gap is listed as future work below.

## Out of scope (named, not ignored)

| Attack | Why out of scope | Standard countermeasure |
|---|---|---|
| Photon-number splitting | Applies to weak-coherent-pulse sources, not an entanglement-based simulation | Decoy states |
| Detector blinding / control (Lydersen et al. 2010) | Hardware attack that can extract the full key without raising the error rate | MDI architectures |
| Trojan horse, timing and power side channels | Physical layer | Optical isolation, constant-time hardware |
| Fully coherent attacks, asymptotic regime | Still an open research frontier | De Finetti reductions |
| Adaptive, round-correlated attacks | Break the i.i.d. per-round assumption behind the likelihoods | Future work: robust / minimax tests |
| Miscalibrated `v` | The detector assumes the legitimate visibility is known | Periodic recalibration. `arbiter.noise` derives `v` from hardware figures. Per-session estimation (`v_min`/`v_max`) exists but is not usable in v0.1.0: it rejects most honest sessions |

## Future work that follows directly from this model

- Optimize the CHSH-round measurement: the SDP in `arbiter.quantum.info.optimal_povm` gives the target.
- Fixing per-session estimation of `v` as a nuisance parameter, which currently over-rejects honest sessions.
- Extending the trapped-ion error budget ([ion-trap-noise-model.md](ion-trap-noise-model.md)) to coherent and correlated errors.
