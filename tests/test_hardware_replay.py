"""Device runs: circuits, raw-shot files, offline replay and the IBM adapter.

Nothing here needs an account. Runs made in these tests are simulated and are
written only to temporary folders; real runs live in ``data/hardware``.
"""

import copy
import json
from pathlib import Path

import numpy as np
import pytest
from qiskit import transpile
from qiskit_aer import AerSimulator

from arbiter.backends import HARDWARE, SIMULATOR, HardwareRun, load_run, plan_run, save_record
from arbiter.backends.hardware import check_no_secrets, draft_record, fill_record
from arbiter.detection import UnifiedDetector
from arbiter.qds_simulation import CELLS, ChannelParams, Hypothesis, SessionConfig, cell_probabilities, simulate_session
from arbiter.qds_simulation.circuits import build_circuit

DATA = Path(__file__).resolve().parents[1] / "data" / "hardware"
REAL_RUNS = sorted(p for p in DATA.glob("*.json") if not p.name.startswith("pending_"))
METADATA = {"provenance": SIMULATOR, "device": "aer", "date": "2026-01-01", "job_id": "test", "measurement": "deferred"}


def run_on_aer(plan, deferred=True, seed=5, **metadata):
    sim = AerSimulator()
    circuits = transpile(plan.circuits(deferred), sim, num_processes=1)
    result = sim.run(circuits, shots=plan.shots, memory=True, seed_simulator=seed).result()
    memories = [result.get_memory(i) for i in range(len(circuits))]
    return fill_record(draft_record(plan, METADATA | metadata), memories)


def z_scores(transcript, h, params, protocol="prf"):
    n, k = transcript.counts()
    p = cell_probabilities(h, 1.0, params, protocol)
    return (k - n * p) / np.sqrt(np.maximum(n * p * (1 - p), 1e-12))


@pytest.fixture(scope="module")
def record():
    return run_on_aer(plan_run(SessionConfig(n_rounds=600), min_shots=200, calibration_shots=1000))


# --- deferred-measurement circuits -----------------------------------------


@pytest.mark.slow
@pytest.mark.parametrize("h", list(Hypothesis))
def test_deferred_circuits_match_density_matrix_model(h):
    config = SessionConfig(n_rounds=12000)
    t = simulate_session(h, 1.0, config, seed=11, backend="qiskit-deferred")
    assert t.backend == "qiskit-deferred"
    z = z_scores(t, h, config.params)
    assert np.all(np.abs(z) < 4.5), z


@pytest.mark.slow
@pytest.mark.parametrize("h", [Hypothesis.LEGITIMATE, Hypothesis.CHANNEL_MANIPULATION])
def test_deferred_use_circuits_match_density_matrix_model(h):
    config = SessionConfig(n_rounds=12000, protocol="qds")
    z = z_scores(simulate_session(h, 1.0, config, seed=11, backend="qiskit-deferred"), h, config.params, "qds")
    assert np.all(np.abs(z) < 4.5), z


@pytest.mark.slow
@pytest.mark.parametrize("deferred", [True, False])
@pytest.mark.parametrize("h", list(Hypothesis))
def test_device_circuits_match_noiseless_link_model(h, deferred):
    """What a device receives: no link noise, and storage noise as sampled Paulis."""
    plan = plan_run(SessionConfig(n_rounds=12000), [(h, 1.0)], calibration_shots=1)
    t = HardwareRun(run_on_aer(plan, deferred)).transcripts[0]
    z = z_scores(t, h, ChannelParams(visibility=1.0))
    assert np.all(np.abs(z) < 4.5), z


def test_deferred_circuits_have_only_terminal_measurements():
    for spec in dict.fromkeys(plan_run(SessionConfig(n_rounds=300)).specs):
        circuit = build_circuit(spec, deferred=True)
        measured = set()
        for inst in circuit.data:
            assert inst.operation.name not in ("if_else", "reset")
            assert not measured & set(inst.qubits), "gate after a measurement"
            if inst.operation.name == "measure":
                measured |= set(inst.qubits)


# --- separate teleportation visibility --------------------------------------


def test_teleport_visibility_moves_only_teleportation_cells():
    base = ChannelParams(visibility=0.95)
    split = ChannelParams(visibility=0.95, teleport_visibility=0.90)
    for h in Hypothesis:
        same = ChannelParams(visibility=0.90)
        assert np.allclose(cell_probabilities(h, 1, split)[:2], cell_probabilities(h, 1, same)[:2])
        assert np.allclose(cell_probabilities(h, 1, split)[2:], cell_probabilities(h, 1, base)[2:])
    with pytest.raises(ValueError, match="teleport_visibility"):
        UnifiedDetector(split, v_min=0.9, v_max=0.95)


def test_false_alarm_rate_with_separate_visibilities():
    params = ChannelParams(visibility=0.99, teleport_visibility=0.96)
    detector = UnifiedDetector(params, alpha=0.01)
    rejected = sum(
        detector.evaluate(simulate_session(config=SessionConfig(params=params), seed=s)).rejected for s in range(300)
    )
    assert rejected <= 10  # Binomial(300, 0.01) exceeds 10 with probability below 0.001


# --- saved runs --------------------------------------------------------------


def test_replay_reproduces_the_run_and_attributes_every_scenario(record, tmp_path):
    path = save_record(record, tmp_path / "run.json")
    first, again = HardwareRun(record), load_run(path)
    assert not again.is_hardware
    assert first.params == again.params
    assert again.params.visibility == pytest.approx(1, abs=0.06)
    detector = UnifiedDetector(again.params)
    for a, b in zip(first.transcripts, again.transcripts, strict=True):
        assert a.digest() == b.digest()
        assert b.backend == SIMULATOR
        assert len(b.cells) == 600 and set(b.cells) == set(range(len(CELLS)))
        assert detector.evaluate(b).attribution is b.truth
    assert {t.truth for t in again.transcripts} == set(Hypothesis)


def test_partial_attacks_mark_only_attacked_rounds():
    plan = plan_run(SessionConfig(n_rounds=400), [(Hypothesis.FORGERY, 0.3)], calibration_shots=1)
    t = HardwareRun(run_on_aer(plan)).transcripts[0]
    assert 0.2 < t.attacked.mean() < 0.4
    assert not t.outcomes[~t.attacked & (t.cells < 2)].any()  # honest rounds are perfect on ideal hardware


def test_simulated_data_cannot_be_saved_as_hardware(record, tmp_path):
    with pytest.raises(ValueError, match="real device data only"):
        save_record(record, tmp_path / "data" / "hardware" / "run.json")
    with pytest.raises(ValueError, match="provenance"):
        draft_record(plan_run(SessionConfig(n_rounds=20)), METADATA | {"provenance": "device"})


def test_credentials_are_never_saved(record, tmp_path, monkeypatch):
    fake_account = "0123456789abcdef" * 2
    for leak in ("crn:v1:bluemix:public:quantum-computing", f"a/{fake_account}"):
        with pytest.raises(ValueError, match="credential"):
            save_record(record | {"note": leak}, tmp_path / "x.json")
    with pytest.raises(ValueError, match="credential"):
        save_record(record | {"instance": "mine"}, tmp_path / "x.json")
    monkeypatch.setenv("QISKIT_IBM_TOKEN", "not-a-real-token")
    with pytest.raises(ValueError, match="credential"):
        save_record(record | {"note": "not-a-real-token"}, tmp_path / "x.json")
    assert not (tmp_path / "x.json").exists()


@pytest.mark.parametrize("damage", ["shots", "rounds", "missing", "version", "calibration"])
def test_damaged_files_are_rejected(record, damage):
    bad = copy.deepcopy(record)
    circuits = bad["sessions"][0]["circuits"]
    if damage == "shots":
        circuits[0]["shots"][0] = "0 0 01"
        circuits[0]["counts"] = {"9": 1}
    elif damage == "rounds":
        circuits[0]["rounds"][0] = circuits[1]["rounds"][0]
    elif damage == "missing":
        circuits.pop()
    elif damage == "version":
        bad["schema_version"] = 99
    else:
        bad["calibration"] = bad["calibration"][:4]
    with pytest.raises(ValueError):
        HardwareRun(bad)


def test_unsupported_plans_are_rejected():
    with pytest.raises(ValueError, match="prf"):
        plan_run(SessionConfig(protocol="qds"))
    with pytest.raises(ValueError, match="positive"):
        plan_run(sessions=0)


# --- real data ---------------------------------------------------------------

# Scenarios a committed run could not identify, by file name. Each entry must
# also be reported in the README.
KNOWN_MISSES: dict[str, set[Hypothesis]] = {}


@pytest.mark.skipif(not REAL_RUNS, reason="no real device run has been committed yet")
@pytest.mark.parametrize("path", REAL_RUNS, ids=lambda p: p.stem)
def test_committed_device_runs_are_attributed_correctly(path):
    check_no_secrets(path.read_text(encoding="utf-8"))
    run = load_run(path)
    assert run.record["provenance"] == HARDWARE
    assert run.record["device"] and run.record["job_id"] and run.record["date"]
    full_strength = [t for t in run.transcripts if t.truth is Hypothesis.LEGITIMATE or t.theta == 1.0]
    assert {t.truth for t in full_strength} == set(Hypothesis)
    detector = UnifiedDetector(run.params)
    missed = {t.truth for t in full_strength if detector.evaluate(t).attribution is not t.truth}
    assert missed == KNOWN_MISSES.get(path.name, set())


# --- IBM adapter, without an account ------------------------------------------


@pytest.fixture
def ibm():
    pytest.importorskip("qiskit_ibm_runtime")
    from arbiter.backends import ibm

    return ibm


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["dynamic", "deferred"])
def test_rehearsal_attributes_every_scenario_on_a_noisy_device(ibm, mode):
    plan = plan_run(seed=1)
    backend, sampler = ibm.noisy_simulator(seed=2)
    record = ibm.collect(*ibm.submit(plan, backend, mode, sampler=sampler))
    run = HardwareRun(json.loads(json.dumps(record)))
    assert record["provenance"] == SIMULATOR and record["measurement"] == mode
    assert all(c["depth"] > 0 and c["qubits"] for c in record["calibration"])
    # Teleportation uses more gates than CHSH, which one visibility cannot describe.
    assert run.params.teleport_visibility < run.params.visibility
    detector = UnifiedDetector(run.params)
    assert [detector.evaluate(t).attribution for t in run.transcripts] == [t.truth for t in run.transcripts]


@pytest.mark.slow
def test_adapter_runs_through_ibms_own_sampler(ibm):
    from qiskit_ibm_runtime.fake_provider import FakeManilaV2

    plan = plan_run(SessionConfig(n_rounds=40), [(Hypothesis.LEGITIMATE, 0.0)], min_shots=20, calibration_shots=20)
    job, draft = ibm.submit(plan, FakeManilaV2(), "deferred")
    run = HardwareRun(ibm.collect(job, draft))
    assert not run.is_hardware
    assert len(run.transcripts[0].outcomes) == 40


def test_mode_follows_what_the_device_supports(ibm):
    from qiskit_ibm_runtime.fake_provider import FakeFez, FakeManilaV2

    assert ibm.resolve_mode(FakeFez()) == "dynamic"
    assert ibm.resolve_mode(FakeFez(), "deferred") == "deferred"
    if "if_else" not in FakeManilaV2().target.operation_names:
        assert ibm.resolve_mode(FakeManilaV2()) == "deferred"
        with pytest.raises(ValueError, match="if_test"):
            ibm.resolve_mode(FakeManilaV2(), "dynamic")
    with pytest.raises(ValueError, match="mode"):
        ibm.resolve_mode(FakeFez(), "fast")


def test_hardware_backend_runs_one_session(ibm, monkeypatch):
    submitted = []

    def fake_submit(plan, backend, *args, **kwargs):
        submitted.append(plan)
        return None, plan

    monkeypatch.setattr(ibm, "connect", lambda device=None: None)
    monkeypatch.setattr(ibm, "submit", fake_submit)
    monkeypatch.setattr(ibm, "collect", lambda job, plan: run_on_aer(plan, provenance=HARDWARE))
    t = simulate_session(Hypothesis.REPLAY, config=SessionConfig(n_rounds=60), seed=3, backend="hardware")
    assert len(submitted) == 1
    assert t.backend == "hardware" and t.truth is Hypothesis.REPLAY and len(t.cells) == 60
    # The schedule is the one every other backend plays for this seed.
    assert t.nonce == simulate_session(Hypothesis.REPLAY, config=SessionConfig(n_rounds=60), seed=3).nonce
