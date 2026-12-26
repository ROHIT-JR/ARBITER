# API Reference

ARBITER's FastAPI service runs simulated QDS sessions, returns the detector's verdict and exposes the audit ledger. The running server's `/docs` page is generated from the code and is the authoritative reference.

## Running the server

```bash
export ARBITER_KEY_PASSPHRASE="choose-a-passphrase-and-keep-it"
uvicorn arbiter.api.server:app --port 8000
```

The passphrase encrypts the ledger signing keys, and the server refuses to start without it. Paths are served from the root, for example `http://localhost:8000/health`. The dashboard uses the same routes under `/api`.

Set `ARBITER_API_KEYS` to require an `X-API-Key` header on the routes marked "protected". Those routes are also rate limited. See the [security policy](https://github.com/ROHIT-JR/ARBITER/blob/main/SECURITY.md).

## Sessions and verdicts

| Endpoint | Purpose |
|---|---|
| `POST /sessions` (protected) | Simulate a session, verify it and write the verdict to the ledger |
| `POST /sessions/{id}/resubmit` | Replay a stored transcript verbatim; the nonce registry rejects it |
| `GET /sessions?limit=` | List stored sessions |
| `GET /sessions/{id}` | One stored session with its latest verdict |
| `POST /jobs` (protected) | Queue a `session` or `compare` run; returns a `job_id` |
| `GET /jobs/{id}` (protected) | Job status and result |

`POST /sessions` accepts:

| Field | Default | Notes |
|---|---|---|
| `hypothesis` | `legitimate` | `legitimate`, `forgery`, `impersonation`, `replay` or `channel_manipulation` |
| `theta` | `1.0` | Fraction of rounds attacked; impersonation is always 1 |
| `n_rounds` | `1200` | 40 to 20,000; use `/jobs` for Qiskit sessions above 5,000 |
| `backend` | `analytic` | `analytic` or `qiskit` |
| `protocol` | `prf` | `prf` or `qds` |
| `seed` | none | Makes the session reproducible |
| `trajectory` | `false` | Include the per-round sequential evidence |
| `periodic_attack_every` | none | Attack every k-th round, to exercise the temporal tests |
| `drift` | none | Simulated visibility drift |
| `v_min`, `v_max` | none | Unknown-visibility mode. **Not usable in v0.1.0:** it rejects most honest sessions |

```bash
curl -X POST http://localhost:8000/sessions \
  -H "Content-Type: application/json" \
  -d '{"hypothesis": "forgery", "theta": 1.0, "seed": 7}'
```

The response contains `decision` (`ACCEPT` or `REJECT`), `attribution`, `reasons` and the result of each detection layer under `layers`.

## Model and limits

| Endpoint | Purpose |
|---|---|
| `GET /health` | Status, version, ledger size and noise preset |
| `GET /model?theta=` | Outcome probabilities for each hypothesis |
| `GET /bounds?theta=&epsilon=` | Helstrom and quantum-Chernoff limits against the achieved exponents |
| `GET /security?epsilon=&visibility=` | Finite-size forgery, repudiation and robustness bounds, and minimum signature length |
| `GET /compare?theta=&sessions=&seed=` (protected) | Unified detector against fixed thresholds |
| `GET /noise/presets` | Trapped-ion presets and the channel parameters they give |

## Audit ledger

| Endpoint | Purpose |
|---|---|
| `GET /ledger?limit=` | Genesis hash and the most recent entries |
| `GET /ledger/{index}` | One full entry |
| `GET /ledger/verify` | Verify the hash chain and both signatures |
| `POST /ledger/rotate` (protected) | Rotate the signing keys |

`GET /demo/scenarios`, `POST /ledger/{index}/tamper` and `POST /ledger/restore` support the offline demo. The last two work only when `ARBITER_DEMO_MODE=1`.

## PKI risk

| Endpoint | Purpose |
|---|---|
| `POST /pki/assess` | Score PEM certificates and chains |
| `POST /pki/assess-key` | Score one key by algorithm and size |
| `POST /pki/scan` | Scan TLS endpoints; off unless `ARBITER_PKI_SCAN=1` and an allowlist are set |

See [PKI risk scoring](pki-risk-scoring.md) for the model and [Architecture](architecture.md) for how the layers fit together.
