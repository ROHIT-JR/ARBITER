"""Plan, store and replay device runs.

One run is one job: calibration circuits followed by the circuits of every
session. Device noise replaces the modelled noise, so the circuits are built at
visibility 1 and the device's own visibility is estimated from the calibration.

Two visibilities are measured, because CHSH rounds and teleportation rounds use
different gates and readouts:

* ``visibility = S / (2 sqrt 2)`` from the four CHSH settings;
* ``teleport_visibility = 1 - 2 * mismatch`` from the six honest teleports.

A replay attacker's storage noise is not a property of the device, so it stays
simulated: the depolarizing channel is applied as sampled Pauli errors.

The saved JSON holds raw shots. Outcomes, verdicts and calibration values are
recomputed from them on every load, so the file cannot disagree with itself.
"""

from __future__ import annotations

import json
import math
import os
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

import numpy as np

from arbiter.qds_simulation.circuits import ChshSpec, TeleportSpec, build_circuit
from arbiter.qds_simulation.model import CHSH_SETTINGS, ChannelParams, Hypothesis
from arbiter.qds_simulation.protocol import (
    SessionConfig,
    Transcript,
    _group_specs,
    _plan_session,
    decode_shot,
)
from arbiter.quantum.states import ALL_LABELS, PauliLabel

SCHEMA_VERSION = 1
HARDWARE = "hardware"
SIMULATOR = "simulator"
DATA_DIR = Path("data") / "hardware"

DEFAULT_MESSAGE = "transfer 100 units to account 42"
DEFAULT_KEY = b"arbiter-demo-signing-key"

# IBM Cloud CRNs and account ids (a/<32 hex>), and labelled credentials.
_SECRET = re.compile(
    r"crn:v\d|\ba/[0-9a-f]{32}\b|\"[^\"]*(?:token|api_?key|password|instance)[^\"]*\"\s*:", re.IGNORECASE
)


@dataclass
class PlannedSession:
    transcript: Transcript  # outcomes not filled in yet
    groups: list[tuple[ChshSpec | TeleportSpec, list[int]]]


@dataclass
class RunPlan:
    config: SessionConfig
    sessions: list[PlannedSession]
    calibration: list[ChshSpec | TeleportSpec]  # repeated until calibration_shots is reached
    shots: int  # same for every circuit: IBM's sampler no longer allows per-circuit shots
    seed: int

    @property
    def specs(self) -> list[ChshSpec | TeleportSpec]:
        """Every circuit of the job, in submission order."""
        return self.calibration + [spec for s in self.sessions for spec, _ in s.groups]

    def circuits(self, deferred: bool) -> list:
        return [build_circuit(spec, deferred) for spec in self.specs]


def _hardware_groups(
    transcript, rtypes, settings, labels, rng, params: ChannelParams
) -> list[tuple[ChshSpec | TeleportSpec, list[int]]]:
    """Group rounds by circuit, with no modelled link noise and sampled storage errors."""
    ideal = ChannelParams(visibility=1.0, storage_visibility=params.storage_visibility)
    groups = _group_specs(transcript.truth, rtypes, settings, labels, transcript.attacked, ideal, rng)
    out: dict[Any, list[int]] = {}
    for spec, rounds in groups.items():
        p = getattr(spec, "pre_noise", 0.0)
        if p == 0:
            out.setdefault(spec, []).extend(rounds)
            continue
        # Depolarizing with probability p is a uniformly random Pauli, identity included.
        for i in rounds:
            pauli = ("X", "Y", "Z")[int(rng.integers(3))] if rng.random() < 0.75 * p else None
            out.setdefault(replace(spec, pre_noise=0.0, storage_pauli=pauli), []).append(i)
    return [(spec, sorted(rounds)) for spec, rounds in out.items()]


def plan_run(
    config: SessionConfig | None = None,
    scenarios: Sequence[tuple[Hypothesis, float]] = tuple((h, 1.0) for h in Hypothesis),
    sessions: int = 1,
    seed: int = 0,
    min_shots: int = 500,
    calibration_shots: int = 4000,
    message: str = DEFAULT_MESSAGE,
    signer_key: bytes = DEFAULT_KEY,
) -> RunPlan:
    """Plan ``sessions`` sessions of every ``(hypothesis, theta)`` scenario."""
    config = config or SessionConfig()
    if config.protocol != "prf" or config.drift is not None:
        raise ValueError("hardware runs support the prf protocol without simulated drift")
    if sessions < 1 or min_shots < 1 or calibration_shots < 1:
        raise ValueError("sessions, min_shots and calibration_shots must be positive")
    planned = []
    for s in range(sessions):
        for h, theta in scenarios:
            transcript, rtypes, settings, labels, rng = _plan_session(h, theta, config, message, signer_key, seed + s)
            planned.append(
                PlannedSession(transcript, _hardware_groups(transcript, rtypes, settings, labels, rng, config.params))
            )
    shots = max(min_shots, *(len(rounds) for p in planned for _, rounds in p.groups))
    block: list[ChshSpec | TeleportSpec] = [ChshSpec(a, b, 1.0) for a, b in CHSH_SETTINGS]
    block += [TeleportSpec(label, label, 1.0) for label in ALL_LABELS]
    return RunPlan(config, planned, block * math.ceil(calibration_shots / shots), shots, seed)


# --- records ---------------------------------------------------------------


def _spec_to_json(spec: ChshSpec | TeleportSpec) -> dict:
    d = {k: v for k, v in asdict(spec).items() if k not in ("visibility", "pre_noise")}
    return {"kind": "chsh" if isinstance(spec, ChshSpec) else "teleport", **d}


def _spec_from_json(d: dict) -> ChshSpec | TeleportSpec:
    d = dict(d)
    kind = d.pop("kind")
    if kind == "chsh":
        return ChshSpec(visibility=1.0, **d)
    if kind != "teleport":
        raise ValueError(f"unknown circuit kind {kind!r}")
    d["sent"], d["verify"] = PauliLabel(**d["sent"]), PauliLabel(**d["verify"])
    return TeleportSpec(visibility=1.0, **d)


def draft_record(plan: RunPlan, metadata: dict) -> dict:
    """The record of a submitted job, complete except for the measured shots.

    ``metadata`` must contain ``provenance``, ``device``, ``date``, ``job_id``
    and ``measurement`` (``"dynamic"`` or ``"deferred"``).
    """
    missing = {"provenance", "device", "date", "job_id", "measurement"} - metadata.keys()
    if missing:
        raise ValueError(f"metadata lacks {sorted(missing)}")
    if metadata["provenance"] not in (HARDWARE, SIMULATOR):
        raise ValueError(f"unknown provenance {metadata['provenance']!r}")
    return {
        "schema_version": SCHEMA_VERSION,
        **metadata,
        "shots_per_circuit": plan.shots,
        "seed": plan.seed,
        "config": {
            "n_rounds": plan.config.n_rounds,
            "round_mix": list(plan.config.round_mix),
            "storage_visibility": plan.config.params.storage_visibility,
        },
        "calibration": [{"spec": _spec_to_json(spec)} for spec in plan.calibration],
        "sessions": [
            {
                "hypothesis": p.transcript.truth.value,
                "theta": p.transcript.theta,
                "session_id": p.transcript.session_id,
                "message": p.transcript.message,
                "nonce": p.transcript.nonce,
                "cells": "".join(map(str, p.transcript.cells)),
                "attacked": "".join(str(int(a)) for a in p.transcript.attacked),
                "circuits": [{"spec": _spec_to_json(spec), "rounds": rounds} for spec, rounds in p.groups],
            }
            for p in plan.sessions
        ],
    }


def record_circuits(record: dict) -> list[dict]:
    """The record's circuit entries, in submission order."""
    return record["calibration"] + [c for s in record["sessions"] for c in s["circuits"]]


def fill_record(record: dict, memories: Sequence[Sequence[str]]) -> dict:
    """Add measured shots to a draft. ``memories[i][j]`` is shot j of circuit i,
    written like Aer's memory: registers in reverse order, space separated."""
    entries = record_circuits(record)
    if len(memories) != len(entries):
        raise ValueError(f"expected results for {len(entries)} circuits, got {len(memories)}")
    for entry, memory in zip(entries, memories, strict=True):
        if len(memory) != record["shots_per_circuit"]:
            raise ValueError(f"expected {record['shots_per_circuit']} shots per circuit, got {len(memory)}")
        entry["counts"] = dict(sorted(Counter(memory).items()))
        if "rounds" in entry:
            entry["shots"] = list(memory[: len(entry["rounds"])])  # shot j belongs to round rounds[j]
    HardwareRun(record)  # validate before anyone saves it
    return record


def check_no_secrets(text: str) -> None:
    """Refuse text that contains an IBM credential or account identifier."""
    token = os.environ.get("QISKIT_IBM_TOKEN")
    if _SECRET.search(text) or (token and token in text):
        raise ValueError("record contains something that looks like an IBM credential or account id; not saving it")


def save_record(record: dict, path: str | Path) -> Path:
    """Write a record. Simulator output is refused inside ``data/hardware``."""
    path = Path(path)
    if record["provenance"] != HARDWARE and path.resolve().parts[-3:-1] == DATA_DIR.parts:
        raise ValueError(f"{DATA_DIR.as_posix()} is for real device data only; this record came from a simulator")
    text = json.dumps(record, indent=None, separators=(",", ":")) + "\n"
    check_no_secrets(text)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


class HardwareRun:
    """A completed run, rebuilt from its raw shots."""

    def __init__(self, record: dict):
        if record.get("schema_version") != SCHEMA_VERSION:
            raise ValueError(f"unsupported schema version {record.get('schema_version')!r}")
        if record.get("provenance") not in (HARDWARE, SIMULATOR):
            raise ValueError(f"unknown provenance {record.get('provenance')!r}")
        self.record = record
        self.is_hardware = record["provenance"] == HARDWARE
        self.params = self._calibrate()
        self.transcripts = [self._transcript(s) for s in record["sessions"]]

    def _calibrate(self) -> ChannelParams:
        n = {"chsh": Counter(), "teleport": Counter()}
        k = {"chsh": Counter(), "teleport": Counter()}
        for entry in self.record["calibration"]:
            spec = _spec_from_json(entry["spec"])
            kind = entry["spec"]["kind"]
            key = (spec.a, spec.b) if kind == "chsh" else spec.verify
            for shot, count in entry["counts"].items():
                n[kind][key] += count
                k[kind][key] += count * decode_shot(spec, shot)
        if len(n["chsh"]) != 4 or len(n["teleport"]) != 6:
            raise ValueError("calibration must cover all four CHSH settings and all six labels")
        # Averaging per-setting rates gives S = sum(1 - 2 p); the half-count
        # keeps a clean calibration from claiming a mismatch rate of exactly 0.
        s = sum(1 - 2 * k["chsh"][c] / n["chsh"][c] for c in n["chsh"])
        mismatch = (sum(k["teleport"].values()) + 0.5) / (sum(n["teleport"].values()) + 1)
        return ChannelParams(
            visibility=float(np.clip(s / (2 * np.sqrt(2)), 0, 1)),
            storage_visibility=self.record["config"]["storage_visibility"],
            teleport_visibility=float(np.clip(1 - 2 * mismatch, 0, 1)),
        )

    def _transcript(self, s: dict) -> Transcript:
        cells = np.array([int(c) for c in s["cells"]], dtype=np.int64)
        outcomes = np.full(len(cells), -1, dtype=np.int8)
        for entry in s["circuits"]:
            spec = _spec_from_json(entry["spec"])
            if len(entry["shots"]) != len(entry["rounds"]) or Counter(entry["shots"]) - Counter(entry["counts"]):
                raise ValueError("a circuit's shots disagree with its rounds or counts")
            allowed = {2 + CHSH_SETTINGS.index((spec.a, spec.b))} if isinstance(spec, ChshSpec) else {0, 1}
            for i, shot in zip(entry["rounds"], entry["shots"], strict=True):
                if outcomes[i] != -1 or int(cells[i]) not in allowed:
                    raise ValueError(f"round {i} is assigned to the wrong circuit or to more than one")
                outcomes[i] = decode_shot(spec, shot)
        if np.any(outcomes == -1):
            raise ValueError("some rounds have no measured shot")
        return Transcript(
            session_id=s["session_id"],
            message=s["message"],
            nonce=s["nonce"],
            cells=cells,
            outcomes=outcomes,
            truth=Hypothesis(s["hypothesis"]),
            theta=s["theta"],
            attacked=np.array([c == "1" for c in s["attacked"]]),
            backend=self.record["provenance"],
        )


def load_run(path: str | Path) -> HardwareRun:
    return HardwareRun(json.loads(Path(path).read_text(encoding="utf-8")))
