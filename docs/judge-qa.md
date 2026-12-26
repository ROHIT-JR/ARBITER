# ARBITER: Judge Q&A Cheat Sheet

**22 questions covering physics, statistics, security, blockchain, business, and reality checks.**

---

## Physics

### Q: Why QDS instead of classical PQC?
**A:** QDS is a *complement* to PQC. ML-DSA signs the audit ledger; QDS detects forgery *as it happens*. Together they defend the entire system.
- **Code:** `src/arbiter/qds_simulation/protocol.py`
- **Reference:** Zeng & Keitel (2002); Wallden et al. (2015)

### Q: Why is CHSH measured?
**A:** CHSH tests entanglement. Classical channels cannot exceed CHSH = 2; honest Bell pairs achieve ~2.60 at visibility 0.92. A low score flags channel compromise.
- **Code:** `src/arbiter/detection/chsh.py`

### Q: Why is impersonation all-or-nothing?
**A:** Partial impersonation produces the same observable depolarization as channel noise—no detector can tell them apart. ARBITER treats partial impersonation as channel manipulation.
- **Code:** `src/arbiter/qds_simulation/model.py`
- **Reference:** docs/threat-model.md:34–37

---

## Statistics

### Q: Why one test instead of four thresholds?
**A:** Four independent thresholds risk missing combined signals. ARBITER's *GLRT* asks: "Which attack hypothesis best explains all observations *jointly*?" The likelihood-ratio test is Neyman–Pearson optimal against each fixed attack; the combined test over all attacks is not claimed to be uniformly most powerful.
- **Code:** `src/arbiter/detection/unified.py`

### Q: What does θ (attack strength) mean?
**A:** Fraction of rounds attacked. θ = 1 (every round), θ = 0.1 (10%). ARBITER searches over θ to find the maximum-likelihood explanation.
- **Code:** `src/arbiter/detection/unified.py`

### Q: Is ARBITER "optimal" in absolute terms?
**A:** No. Neyman–Pearson optimal *within its threat model* (i.i.d. attacks, known visibility). Explicitly does not defend against detector-blinding, PNS, Trojan-horse, side-channel.
- **Reference:** docs/threat-model.md

### Q: Why use e-values for sequential testing?
**A:** E-values allow checking evidence after every round without inflating false-alarm rate. Under Ville's inequality, stopping when E ≥ 1/α maintains α-level guarantees.
- **Code:** `src/arbiter/detection/sequential.py`

---

## Security & Attacks

### Q: What is the threat model?
**A:** 
| Attack (θ = 1, visibility 0.92) | Sig Error | Fresh Error | CHSH S |
|--------|-----------|-------------|------|
| Legitimate | 4% | 4% | 2.60 |
| Forgery | 50% | 4% | 2.60 |
| Impersonation | 50% | 50% | 0 |
| Replay | 11% | 50% | 0 |
| Channel | 35% | 35% | 0.87 |

Each attack has a unique fingerprint.
- **Code:** `src/arbiter/qds_simulation/model.py`

### Q: What attacks are out of scope?
**A:** Detector blinding, PNS, Trojan-horse, side-channel. These are named in the threat model with explanations.
- **Reference:** docs/threat-model.md:1–23

---

## Audit & Trust

### Q: Why dual-sign with ML-DSA and Merkle-Lamport?
**A:** ML-DSA-65 (NIST PQ) + Merkle-Lamport (hash-based, QR). Hedges against undiscovered vulnerabilities in either scheme.
- **Reference:** NIST FIPS 204; Merkle (1979)

### Q: Is the ledger a blockchain?
**A:** No. Local (one place), signed (crypto keys), not distributed/peer-verified. Tamper-evident but not tamper-tolerant.

---

## Business & Deployment

### Q: How would Egreen Quanta use this?
**A:** Deploy detector at Bob's station. The trapped-ion noise model turns device figures into the visibility the detector needs. If the link drifts, it must be recalibrated: v0.1 assumes the visibility is known.
- **Code:** `src/arbiter/noise/trapped_ion.py`

### Q: Can it run on other hardware?
**A:** Yes. Only the noise model changes. The repository ships three trapped-ion presets and synthetic sample files inspired by IonQ and Quantinuum figures. Nothing has been calibrated on a vendor device.

---

## Reality Check

### Q: Is this tested on real hardware?
**A:** Not yet. All results come from simulation: a density-matrix model cross-checked against Qiskit Aer circuits. Circuits are hardware-ready but not executed. The README says so under "Honest scope".
- **Reference:** README.md ("Simulation only")

### Q: How do I verify the numbers?
**A:** Every number is traceable. Run: `python examples/attack_sweep.py --sessions 200`

### Q: Why should judges care if it is simulated?
**A:** (1) Theory is rigorous, (2) Implementation is complete, (3) Hardware path is clear, (4) Results are reproducible.

---

## Comparison

### Q: How is this different from standard QKD?
**A:** QKD detects/corrects errors. ARBITER names the attack and measures its strength.

### Q: Why not machine learning?
**A:** ML needs training data, hyperparameter tuning. For security: (1) Generalization (v=0.92 vs. v=0.88?), (2) Auditability (judges cannot inspect neural network), (3) Optimality (statistical test has Neyman–Pearson guarantees; ML does not).

---

## Roadmap

### Q: What would you build next?
**A:** (1) A first real hardware run, (2) detection that tolerates visibility drift, (3) detection of attacks that start mid-session. Ledger key rotation and hybrid-certificate support are already in v0.1.

### Q: What does "v0.1" mean?
**A:** ARBITER is a v0.1 prototype. v1.0 includes real hardware calibration.
- **Roadmap:** README.md

---

## Open Questions

### Q: What if visibility is unknown?
**A:** Today it must be calibrated first. A per-session estimation mode exists in the code, but it currently rejects most honest sessions, so we do not use it or claim it.
- **Roadmap:** README.md

### Q: Is "optimal" overclaiming?
**A:** Neyman–Pearson optimal *within the threat model*. Honest-scope is explicit.
- **Reference:** README.md

