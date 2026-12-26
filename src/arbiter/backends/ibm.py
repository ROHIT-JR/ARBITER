"""IBM Quantum adapter (``pip install -e ".[hardware]"``).

Credentials are read by ``qiskit-ibm-runtime`` itself, from ``QISKIT_IBM_TOKEN``
(and optionally ``QISKIT_IBM_INSTANCE``) or from the account saved with
``QiskitRuntimeService.save_account``. ARBITER never reads, prints or stores
them, except to check that they are absent from the files it writes.
"""

from __future__ import annotations

from datetime import datetime, timezone

from arbiter.backends.hardware import (
    HARDWARE,
    SIMULATOR,
    HardwareRun,
    RunPlan,
    draft_record,
    fill_record,
    plan_run,
    record_circuits,
)
from arbiter.qds_simulation.circuits import build_circuit
from arbiter.qds_simulation.model import Hypothesis
from arbiter.qds_simulation.protocol import SessionConfig, Transcript

MODES = ("auto", "dynamic", "deferred")


def _runtime():
    try:
        import qiskit_ibm_runtime
    except ImportError as exc:
        raise RuntimeError('IBM hardware needs Python 3.11+ and: pip install -e ".[hardware]"') from exc
    return qiskit_ibm_runtime


def connect(device: str | None = None):
    """The named device, or the least busy one the account can use."""
    service = _runtime().QiskitRuntimeService()
    if device:
        return service.backend(device)
    return service.least_busy(operational=True, simulator=False, min_num_qubits=4)


def provenance(backend) -> str:
    """``"hardware"`` only for a real IBM device; everything else is a simulator."""
    real = isinstance(backend, _runtime().IBMBackend) and not backend.configuration().simulator
    return HARDWARE if real else SIMULATOR


def resolve_mode(backend, mode: str = "auto") -> str:
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    supported = "if_else" in backend.target.operation_names
    if mode == "dynamic" and not supported:
        raise ValueError(f"{backend.name} does not support if_test; use the deferred mode")
    if mode == "auto":
        return "dynamic" if supported else "deferred"
    return mode


def submit(plan: RunPlan, backend, mode: str = "auto", max_seconds: int = 300, sampler=None):
    """Transpile and submit the whole plan as one job. Returns ``(job, draft)``.

    ``max_seconds`` is IBM's own limit on the job's quantum time, so a mistake
    cannot use up the monthly allowance. ``sampler`` replaces IBM's sampler in
    rehearsals; see :func:`noisy_simulator`.
    """
    from qiskit.transpiler import generate_preset_pass_manager

    runtime = _runtime()
    mode = resolve_mode(backend, mode)
    unique = list(dict.fromkeys(plan.specs))
    passes = generate_preset_pass_manager(optimization_level=3, backend=backend, seed_transpiler=plan.seed)
    transpiled = passes.run([build_circuit(spec, mode == "deferred") for spec in unique], num_processes=1)
    isa = dict(zip(unique, transpiled, strict=True))
    where = provenance(backend)

    if sampler is None:
        sampler = runtime.Sampler(mode=backend)
        sampler.options.max_execution_time = max_seconds
    elif where == HARDWARE:
        raise ValueError("a real device must be sampled with IBM's own sampler")
    job = sampler.run([isa[spec] for spec in plan.specs], shots=plan.shots)

    draft = draft_record(
        plan,
        {
            "provenance": where,
            "device": backend.name,
            "date": datetime.now(timezone.utc).date().isoformat(),
            "job_id": job.job_id(),
            "measurement": mode,
            "optimization_level": 3,
            "qiskit_ibm_runtime": runtime.__version__,
        },
    )
    for entry, spec in zip(record_circuits(draft), plan.specs, strict=True):
        circuit = isa[spec]
        entry["depth"] = circuit.depth()
        entry["two_qubit_gates"] = circuit.num_nonlocal_gates()
        entry["qubits"] = sorted(
            {
                circuit.find_bit(q).index
                for inst in circuit.data
                for q in inst.qubits
                if inst.operation.name == "measure"
            }
        )
    return job, draft


def noisy_simulator(seed: int = 0):
    """A simulated IBM device for rehearsals: ``(backend, sampler)``.

    Uses the noise snapshot IBM ships with its client. The output is simulated
    data and is always labelled so.
    """
    from qiskit.primitives import BackendSamplerV2
    from qiskit_aer import AerSimulator
    from qiskit_ibm_runtime.fake_provider import FakeFez

    backend = FakeFez()
    # One Aer batch for all circuits, which gives each its own random stream.
    # IBM's local testing mode reuses one seed per circuit and is far slower.
    return backend, BackendSamplerV2(backend=AerSimulator.from_backend(backend), options={"seed_simulator": seed})


def fetch_job(job_id: str):
    return _runtime().QiskitRuntimeService().job(job_id)


def collect(job, draft: dict) -> dict:
    """Wait for the job and complete its record."""
    # The transpiled circuits keep these register names; order as in circuits.py.
    registers = {"chsh": ("ab", "scratch"), "teleport": ("out", "scratch", "bell")}
    memories = []
    for entry, pub in zip(record_circuits(draft), job.result(), strict=True):
        columns = [getattr(pub.data, name).get_bitstrings() for name in registers[entry["spec"]["kind"]]]
        memories.append([" ".join(shot) for shot in zip(*columns, strict=True)])
    return fill_record(draft, memories)


def run_session(
    hypothesis: Hypothesis,
    theta: float,
    config: SessionConfig,
    message: str,
    signer_key: bytes,
    seed: int | None,
) -> Transcript:
    """``simulate_session(..., backend="hardware")``: one session as one job.

    The device is whichever is least busy. To calibrate, save or resume, use
    :func:`plan_run`, :func:`submit` and :func:`collect` as
    ``examples/hardware_run.py`` does.
    """
    import secrets

    plan = plan_run(
        config,
        [(hypothesis, theta)],
        seed=secrets.randbits(31) if seed is None else seed,
        min_shots=1,
        calibration_shots=1,
        message=message,
        signer_key=signer_key,
    )
    return HardwareRun(collect(*submit(plan, connect()))).transcripts[0]
