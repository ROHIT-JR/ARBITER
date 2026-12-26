# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - Unreleased

### Added

**Protocol simulation**
- Teleportation-QDS session simulator with two backends, `analytic` (density-matrix Born rule) and `qiskit` (Aer circuits with `if_test` Pauli correction), cross-checked in tests.
- `qds` protocol mode that models quantum-public-key distribution and unambiguous state elimination (#20).
- Three-party QDS module with symmetrisation, repudiation and recipient-forgery simulations (#21). It is a standalone module: the detector, API and dashboard do not use it yet.
- Simulated visibility drift and periodic attacks, for testing the detectors.

**Detection**
- Unified multi-hypothesis GLRT detector with exact per-session Monte-Carlo calibration and maximum-likelihood attack attribution.
- Anytime-valid sequential e-process that reports separate alarm and attribution times.
- CHSH channel-integrity pre-check, a nonce registry and a quantum freshness test.
- Temporal tests for bursts and periodic interference, sharing the overall false-alarm budget (#27).
- Per-session visibility estimate and confidence interval in each verdict, and an experimental unknown-visibility mode (#24). See Known issues.
- Helstrom and quantum-Chernoff bounds, with measurement efficiency.
- Finite-size security bounds for forgery, repudiation and robustness, with minimum signature length (#22).
- Fixed-threshold baseline detector and a head-to-head comparison (#11).
- Cached threshold calibration and batched Qiskit circuits (#10).

**Audit ledger**
- SHA3-512 hash-chained audit ledger, dual-signed with ML-DSA-65 and Merkle-Lamport.
- Key rotation with cross-signed epochs, and encrypted key storage (#30). The API now requires `ARBITER_KEY_PASSPHRASE`.
- Interface for external timestamp anchoring (#29). The OpenTimestamps and RFC 3161 classes are stubs that contact no service.

**Noise model**
- Trapped-ion noise model (`arbiter.noise`) that maps hardware figures to channel parameters, with presets.
- T₁ relaxation, gate over-rotation and crosstalk as average fidelity losses (#28).
- Calibration file format, JSON Schema, Python importer and synthetic samples (#40).

**PKI risk scoring**
- X.509 parsing, Shor resource estimates and Mosca's inequality.
- Certificate-chain and signature-algorithm scoring (#35).
- Hybrid and composite post-quantum certificates, and unknown key OIDs (#36).
- TLS endpoint scanner, on the command line and as an opt-in, SSRF-guarded API route (#34).
- CycloneDX 1.6 CBOM export from Python (#37).
- Registry for key metadata supplied as JSON, including SSH and code-signing keys (#38). It does not parse key files.

**Service, dashboard and packaging**
- FastAPI service with SQLite storage (#14), background jobs, API keys and rate limiting (#16).
- React dashboard with a live accuracy view (#12) and ledger tamper demo (#13).
- `arbiter demo`, a one-command offline demo with a pre-flight check (#17).
- Docker image, Compose file, release workflow and MkDocs site (#33).
- Demo notebook, attack-sweep example, plain-language explainer (#18), judge Q&A and pitch deck (#19).
- CI: lint, tests on Python 3.10–3.13 and Windows, property tests with a 90% core coverage gate (#32), notebook execution, frontend unit and end-to-end tests (#31), and a Docker build that checks `/health`.

### Fixed
- `arbiter demo` and `arbiter demo --check` crashed on a fresh install because no ledger passphrase was set. The demo now stores its throwaway keys without one.
- SQLite connections were never closed explicitly, so `arbiter demo --check` could not remove its temporary data on Windows.
- The trapped-ion visibility counted T₁ relaxation, over-rotation and crosstalk twice. The `prototype` preset is now 0.981 instead of 0.968, and `conservative` is 0.802 instead of 0.750.
- The Docker container stopped at startup because Compose passed no ledger passphrase, and its health check used a package that is not installed. Compose now asks for `ARBITER_KEY_PASSPHRASE`.
- The calibration JSON Schema was missing from the wheel.

### Known issues
- **Release blocker:** unknown-visibility mode (`v_min`/`v_max` on `UnifiedDetector`, `Arbiter` and `POST /sessions`) rejects most honest sessions. The honest-session model has the wrong sign for one CHSH setting, which also biases the reported visibility estimate. The default mode, with a known visibility, is not affected. Three expected-failure tests in `tests/test_visibility.py` track it.
- Nothing has been run on quantum hardware (#15).
