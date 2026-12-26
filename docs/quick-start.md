# Quick Start

## 1. Installation

```bash
pip install arbiter-qds
```

## 2. Run the Demo

```bash
arbiter demo
```

## 3. Run the API Server

```bash
export ARBITER_KEY_PASSPHRASE="choose-a-passphrase-and-keep-it"
uvicorn arbiter.api.server:app
```

Open your browser to `http://localhost:8000`:
- **Dashboard:** Interactive simulation interface
- **/docs:** Swagger UI with all API endpoints
- **/health:** Server health check

## 4. Docker Deployment

```bash
export ARBITER_KEY_PASSPHRASE="choose-a-passphrase-and-keep-it"
docker compose up
```

Visit `http://localhost:8000` for the interactive dashboard.

## 5. Python API

```python
from arbiter.noise import PRESETS
from arbiter.pipeline import Arbiter
from arbiter.qds_simulation import Hypothesis, SessionConfig, simulate_session

params = PRESETS["prototype"].channel_params()
config = SessionConfig(n_rounds=1200, params=params)
transcript = simulate_session(Hypothesis.REPLAY, theta=1.0, config=config, seed=7)

verdict = Arbiter(params).verify(transcript)

print(f"Decision: {verdict.decision}")
print(f"Attribution: {verdict.attribution.value}")
print(verdict.reasons)
```

## 6. Run Tests

```bash
git clone https://github.com/ROHIT-JR/ARBITER.git && cd ARBITER
pip install -e ".[dev]"
pytest                 # full suite, about 5 minutes
pytest -m "not slow"   # skips the statistical and circuit tests
```

## Next Steps

- [Architecture](architecture.md) - System components and design
- [Threat Model](threat-model.md) - Attack scenarios in detail
- [API Reference](api-reference.md) - Full endpoint documentation
