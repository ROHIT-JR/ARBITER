# ARBITER Pitch Deck Outline

**12 slides | F0rg3d (SIH26-A0H-T043) | Smart India Hackathon 2026, PS 26141**

> **Timing:** the slide times below add up to 6:55. Cut about two minutes before a 5-minute slot.

---

## Slide 1: Title (0:30)
**ARBITER** — Unified attack attribution for Quantum Digital Signatures  
F0rg3d | SIH26-A0H-T043 | Egreen Quanta

---

## Slide 2: Problem (0:35)
How do you know a quantum digital signature is not forged?  
Typical approach: four separate hand-set thresholds. They detect attacks but usually cannot name them.  
**Why it matters:** PS 26141 requires threat detection; Egreen Quanta needs fast, auditable detection.

---

## Slide 3: Our Idea (0:30)
**Unified GLRT, not four thresholds.**  
One generalized likelihood-ratio test over all five hypotheses.  
Output: (1) Attack name (2) Attack strength θ  
Likelihood-ratio based: Neyman–Pearson optimal against each fixed attack in the model.

---

## Slide 4: How It Works (0:40)
1. Each round uses ONE shared Bell pair
2. Alice teleports signature via TWO classical bits
3. Bob measures in ONE of THREE hidden round types: signature (50%), freshness (25%), CHSH (25%)
4. A sequential test updates its evidence after each round
5. When e-value ≥ 1/α: alarm. The joint test then names the attack
6. Verdict logged to dual-signed, tamper-evident ledger

---

## Slide 5: Fingerprints (0:30)
Each attack hits a unique pattern:  
Legitimate: 4% sig, 4% fresh, S ≈ 2.60  
Forgery: 50% sig, 4% fresh, S ≈ 2.60  
Impersonation: 50% sig, 50% fresh, S ≈ 0  
Replay: 11% sig, 50% fresh, S ≈ 0  
Channel: 35% sig, 35% fresh, S ≈ 0.87  
**GLRT looks at all three at once.**

---

## Slide 6: Results (0:40)
**100% of full-strength attacks detected and correctly named**  
**0.7% false alarms** over 1,000 honest sessions (α = 1%)  
**Weak attacks (10% of rounds):** forgery, replay and channel manipulation named correctly in 78–95% of sessions

200 sessions, 1200 rounds per session, visibility = 0.92  
Reproducible: `python examples/attack_sweep.py --sessions 200`; false-alarm figure from `python examples/compare_baseline.py --sessions 1000 --seed 26141`

---

## Slide 7: Speed (0:35)
**Median alarm times:**
- Impersonation: 6 rounds
- Forgery: 13 rounds
- Channel: 13 rounds
- Replay: 18 rounds

E-values (Ville's inequality) enable anytime-valid stopping.  
For comparison, the fixed-length test uses all 1,200 rounds.

---

## Slide 8: Optimality (0:35)
**The forgery measurement reaches the quantum limit**  
Efficiency = achieved exponent / quantum Chernoff exponent

- Forgery: 1.00 ← Optimal
- Impersonation: 0.68 (room for improvement)
- Replay: 0.49 (room for improvement)
- Channel: 0.70 (room for improvement)

---

## Slide 9: Hardware (0:35)
**Designed for trapped-ion links.**  
Error budget → Bell visibility: 0.999 (state of the art), 0.981 (prototype), 0.802 (conservative). The 0.92 used in the results is our default assumption.

- MS gate: 99–99.99% fidelity
- T₂: 50 ms to 10 s
- Heating error: 0.005–0.1% per link
- SPAM: 0.02–0.3%

Published-figure presets, not yet calibrated on a device.  
Circuits run on the Aer simulator; no hardware run yet.

---

## Slide 10: Trust (0:35)
**Dual-signed audit ledger** (tamper-evident, local, not a blockchain)

- ML-DSA-65 (NIST post-quantum, general-purpose)
- Merkle-Lamport (hash-based, quantum-resistant)

Hash chain ensures tampering is detectable.

---

## Slide 11: Deployment (0:35)
**For Egreen Quanta:**
- Calibration: Bell visibility, from device figures
- Service: FastAPI + React dashboard
- Audit: dual-signed ledger
- License: Apache-2.0 open source

**Roadmap:** v0.2 (drift tolerance, adaptive attacks), v0.3 (coherent errors), v1.0 (real hardware)

---

## Slide 12: Honest Scope (0:35)
**Out of scope:**
- Real hardware results (simulation only)
- Detector blinding, PNS, Trojan-horse, side-channel

**Why:** Auditable science. Explicit about limitations.  
**Next:** Calibration on real trapped-ion hardware data.

