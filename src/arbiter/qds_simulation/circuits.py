"""Qiskit circuits realising every round type under every hypothesis.

These are the "physical" counterpart of :mod:`arbiter.qds_simulation.model`:
Bell-pair distribution, (attacked) channel, Bell measurement, classically
controlled Pauli correction, and projective verification measurement. The
test suite checks their sampled statistics against the density-matrix model.

Qubits: q0 = signer's input, q1 = signer's Bell half, q2 = verifier's Bell half.

Every builder takes ``deferred=True`` to produce the deferred-measurement form:
controlled-X/Z gates replace the classically controlled corrections, and an
attacker's mid-circuit measurement becomes a CNOT onto an ancilla (q3). All
measurements are then terminal, so the circuit runs on devices without
feed-forward. By the principle of deferred measurement the outcome statistics
are identical. Barriers keep the transpiler from merging gates that belong to
different parties or stages.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from qiskit import ClassicalRegister, QuantumCircuit, QuantumRegister
from qiskit_aer.noise import depolarizing_error

from arbiter.quantum.states import PauliLabel


@dataclass(frozen=True)
class TeleportSpec:
    """Everything that determines one teleportation-round circuit."""

    sent: PauliLabel  # eigenstate the (claimed) signer feeds in
    verify: PauliLabel  # eigenstate the verifier expects
    visibility: float  # legitimate link visibility
    pre_noise: float = 0.0  # depolarizing prob on the input (replay storage)
    intercept_basis: str | None = None  # Eve's measure-resend basis on q2
    impersonated: bool = False  # corrections come from Eve, not a Bell measurement
    storage_pauli: str | None = None  # sampled Pauli error on the input (pre_noise on real devices)


@dataclass(frozen=True)
class UseSpec:
    """Teleport one BB84 public-key state then perform a USE measurement.

    ``elimination_basis`` is the random X/Z basis selected by the recipient.
    The raw outcome ``s`` eliminates ``|basis, 1-s>``; conversion to that
    label lives in the protocol layer so the circuit remains a physical
    measurement primitive.
    """

    sent: PauliLabel
    elimination_basis: str
    visibility: float
    intercept_basis: str | None = None


@dataclass(frozen=True)
class ChshSpec:
    a: int
    b: int
    visibility: float
    intercept_basis: str | None = None
    signer_uncorrelated: bool = False  # impersonation / replayed outcomes


def _prepare(qc: QuantumCircuit, q, label: PauliLabel) -> None:
    if label.bit:
        qc.x(q)
    if label.basis in ("X", "Y"):
        qc.h(q)
    if label.basis == "Y":
        qc.s(q)


def _rotate_to_z(qc: QuantumCircuit, q, basis: str) -> None:
    """Rotate so that a Z measurement measures ``basis``."""
    if basis == "Y":
        qc.sdg(q)
    if basis in ("X", "Y"):
        qc.h(q)


def _rotate_from_z(qc: QuantumCircuit, q, basis: str) -> None:
    if basis in ("X", "Y"):
        qc.h(q)
    if basis == "Y":
        qc.s(q)


def _distribute_bell_pair(qc, q1, q2, visibility: float, intercept_basis, scratch, ancilla=None) -> None:
    qc.h(q1)
    qc.cx(q1, q2)
    if visibility < 1:
        qc.append(depolarizing_error(1 - visibility, 1), [q2])
    if intercept_basis is not None:
        # Measure-resend: measuring collapses q2 onto an eigenstate of the
        # chosen basis, which is then forwarded to the verifier.
        _rotate_to_z(qc, q2, intercept_basis)
        if ancilla is None:
            qc.measure(q2, scratch)
        else:
            qc.cx(q2, ancilla)  # coherent copy; measured at the end of the circuit
        _rotate_from_z(qc, q2, intercept_basis)


def _correct(qc: QuantumCircuit, q2, bell, controls=None) -> None:
    """Pauli correction X^m2 then Z^m1, by feed-forward or by (z, x) control qubits."""
    if controls is None:
        with qc.if_test((bell[1], 1)):
            qc.x(q2)
        with qc.if_test((bell[0], 1)):
            qc.z(q2)
    else:
        qc.cx(controls[1], q2)
        qc.cz(controls[0], q2)


def teleport_circuit(spec: TeleportSpec, deferred: bool = False) -> QuantumCircuit:
    q = QuantumRegister(4 if deferred and (spec.intercept_basis or spec.impersonated) else 3, "q")
    bell = ClassicalRegister(2, "bell")
    scratch = ClassicalRegister(1, "scratch")
    out = ClassicalRegister(1, "out")
    qc = QuantumCircuit(q, bell, scratch, out)

    ancilla = q[3] if deferred and spec.intercept_basis else None
    _distribute_bell_pair(qc, q[1], q[2], spec.visibility, spec.intercept_basis, scratch[0], ancilla)
    if deferred:
        qc.barrier()

    controls = (q[0], q[1])
    if spec.impersonated and deferred:
        controls = (q[0], q[3])
        qc.h(q[0])
        qc.h(q[3])
    elif spec.impersonated:
        # Eve never touches the signer's half q1; she sends random correction
        # bits (drawn here from a fresh |+> qubit).
        for k in range(2):
            qc.h(q[0])
            qc.measure(q[0], bell[k])
            qc.reset(q[0])
    else:
        _prepare(qc, q[0], spec.sent)
        if spec.pre_noise > 0:
            qc.append(depolarizing_error(spec.pre_noise, 1), [q[0]])
        if spec.storage_pauli is not None:
            getattr(qc, spec.storage_pauli.lower())(q[0])
        qc.cx(q[0], q[1])
        qc.h(q[0])
        if not deferred:
            qc.measure(q[0], bell[0])
            qc.measure(q[1], bell[1])

    if deferred:
        qc.barrier()
    _correct(qc, q[2], bell, controls if deferred else None)

    _rotate_to_z(qc, q[2], spec.verify.basis)
    qc.measure(q[2], out[0])
    if deferred:
        qc.measure(controls[0], bell[0])
        qc.measure(controls[1], bell[1])
        if ancilla is not None:
            qc.measure(ancilla, scratch[0])
    return qc


def use_circuit(spec: UseSpec, deferred: bool = False) -> QuantumCircuit:
    """Circuit for BB84 unambiguous state elimination after teleportation."""
    if spec.elimination_basis not in ("X", "Z"):
        raise ValueError("USE requires an X or Z measurement basis")
    q = QuantumRegister(4 if deferred and spec.intercept_basis else 3, "q")
    bell = ClassicalRegister(2, "bell")
    scratch = ClassicalRegister(1, "scratch")
    out = ClassicalRegister(1, "out")
    qc = QuantumCircuit(q, bell, scratch, out)

    ancilla = q[3] if deferred and spec.intercept_basis else None
    _distribute_bell_pair(qc, q[1], q[2], spec.visibility, spec.intercept_basis, scratch[0], ancilla)
    if deferred:
        qc.barrier()
    _prepare(qc, q[0], spec.sent)
    qc.cx(q[0], q[1])
    qc.h(q[0])
    if deferred:
        qc.barrier()
    else:
        qc.measure(q[0], bell[0])
        qc.measure(q[1], bell[1])
    _correct(qc, q[2], bell, (q[0], q[1]) if deferred else None)
    _rotate_to_z(qc, q[2], spec.elimination_basis)
    qc.measure(q[2], out[0])
    if deferred:
        qc.measure(q[0], bell[0])
        qc.measure(q[1], bell[1])
        if ancilla is not None:
            qc.measure(ancilla, scratch[0])
    return qc


def chsh_circuit(spec: ChshSpec, deferred: bool = False) -> QuantumCircuit:
    """Alice measures A_a in {Z, X}; Bob measures B_b in {(Z+X)/sqrt2, (Z-X)/sqrt2}."""
    q = QuantumRegister(4 if deferred and spec.intercept_basis else 3, "q")
    scratch = ClassicalRegister(1, "scratch")
    ab = ClassicalRegister(2, "ab")
    qc = QuantumCircuit(q, scratch, ab)

    ancilla = q[3] if deferred and spec.intercept_basis else None
    _distribute_bell_pair(qc, q[1], q[2], spec.visibility, spec.intercept_basis, scratch[0], ancilla)
    if deferred:
        qc.barrier()

    alice = q[1]
    if spec.signer_uncorrelated:
        alice = q[0]
        qc.h(alice)  # reported outcome is a fair coin, unrelated to q2
    elif spec.a == 1:
        qc.h(alice)
    qc.ry(-np.pi / 4 if spec.b == 0 else np.pi / 4, q[2])
    qc.measure(alice, ab[0])
    qc.measure(q[2], ab[1])
    if ancilla is not None:
        qc.measure(ancilla, scratch[0])
    return qc


def build_circuit(spec: TeleportSpec | UseSpec | ChshSpec, deferred: bool = False) -> QuantumCircuit:
    """Circuit for any round specification."""
    if isinstance(spec, ChshSpec):
        return chsh_circuit(spec, deferred)
    if isinstance(spec, UseSpec):
        return use_circuit(spec, deferred)
    return teleport_circuit(spec, deferred)
