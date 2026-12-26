ARBITER simulates teleportation-based quantum digital signatures and uses one statistical test to detect and name forgery, impersonation, replay and channel manipulation. It is research software and has been tested in simulation only.

## Highlights

- One calibrated likelihood-ratio detector that rejects attacked sessions and names the attack, plus a sequential test that raises the alarm early
- Density-matrix model cross-checked against Qiskit Aer circuits
- Finite-size security bounds and a comparison with fixed-threshold detection
- Tamper-evident audit ledger, signed with ML-DSA-65 and a hash-based scheme, with key rotation
- Trapped-ion noise model with a calibration file format
- PKI quantum-risk scoring, including certificate chains, TLS scanning and CBOM export
- API, dashboard and an offline demo

## Install

```bash
pip install arbiter-qds
arbiter demo
```

With Docker:

```bash
docker run -p 8000:8000 -v arbiter-data:/data \
  -e ARBITER_KEY_PASSPHRASE="choose-a-passphrase-and-keep-it" \
  ghcr.io/rohit-jr/arbiter:0.1.0
```

Then open http://localhost:8000.

## Limits

- No result here comes from quantum hardware.
- The detector's guarantees hold for the attack model in the [threat model](https://github.com/ROHIT-JR/ARBITER/blob/main/docs/threat-model.md), with a known channel visibility.

The [changelog](https://github.com/ROHIT-JR/ARBITER/blob/main/CHANGELOG.md) has the full list of changes and known issues.
