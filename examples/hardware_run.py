"""All five scenarios on a real IBM Quantum device, or replayed from a saved run.

    python examples/hardware_run.py --rehearse                  # simulated device, no account
    python examples/hardware_run.py --submit                    # real device, uses quantum time
    python examples/hardware_run.py --resume data/hardware/pending_<job>.json
    python examples/hardware_run.py --replay-from data/hardware/<file>.json

See docs/hardware-run.md for the account setup.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

import numpy as np

from arbiter.backends import HardwareRun, load_run, plan_run, save_record
from arbiter.backends.hardware import DATA_DIR, check_no_secrets
from arbiter.detection import SequentialDetector, UnifiedDetector
from arbiter.qds_simulation import Hypothesis, SessionConfig


def report(run: HardwareRun, alpha: float) -> None:
    """Print the attack_sweep.py table for a run."""
    r = run.record
    kind = "REAL DEVICE DATA" if run.is_hardware else "SIMULATED DATA - not a hardware result"
    print(f"{kind}: {r['device']}, {r['date']}, job {r['job_id']}, {r['measurement']} circuits")
    print(
        f"calibration: CHSH visibility {run.params.visibility:.4f} "
        f"(S = {2 * np.sqrt(2) * run.params.visibility:.3f}), "
        f"teleportation visibility {run.params.teleport_visibility:.4f}\n"
    )
    unified = UnifiedDetector(run.params, alpha)
    sequential = SequentialDetector(run.params, alpha)
    labels = [h.value for h in Hypothesis]
    print(
        f"{'true / attributed':24s}{'sessions':>9s}"
        + "".join(f"{lab[:12]:>13s}" for lab in labels)
        + f"{'alarm@':>9s}{'attrib@':>9s}"
    )
    missed = []
    for h in Hypothesis:
        transcripts = [t for t in run.transcripts if t.truth is h]
        if not transcripts:
            continue
        got = Counter(unified.evaluate(t).attribution.value for t in transcripts)
        seq = [q for q in map(sequential.evaluate, transcripts) if q.rejected]
        med = lambda xs: f"{np.median(xs):9.0f}" if xs else f"{'-':>9s}"  # noqa: E731
        print(
            f"{h.value:24s}{len(transcripts):9d}"
            + "".join(f"{got[lab] / len(transcripts):13.2f}" for lab in labels)
            + med([q.stopped_at for q in seq])
            + med([q.attributed_at for q in seq])
        )
        if got[h.value] < len(transcripts):
            missed.append(h.value)
    if missed:
        print(f"\nNot identified in every session: {', '.join(missed)}. Report this in the README.")


def finish(job, draft: dict, pending: Path, out_dir: Path) -> Path:
    from arbiter.backends import ibm

    record = ibm.collect(job, draft)
    path = save_record(record, out_dir / f"{record['date']}_{record['device']}_{record['job_id'][:8]}.json")
    pending.unlink(missing_ok=True)
    return path


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    action = ap.add_mutually_exclusive_group(required=True)
    action.add_argument("--submit", action="store_true", help="run on a real device")
    action.add_argument("--resume", type=Path, help="fetch the job of a pending_*.json file")
    action.add_argument("--replay-from", type=Path, help="evaluate a saved run; needs no account")
    action.add_argument("--rehearse", action="store_true", help="run on a simulated noisy device")
    ap.add_argument("--device", help="IBM device name (default: least busy)")
    ap.add_argument("--mode", default="auto", choices=["auto", "dynamic", "deferred"])
    ap.add_argument("--rounds", type=int, default=1200)
    ap.add_argument("--sessions", type=int, default=1, help="sessions per scenario")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--max-seconds", type=int, default=300, help="limit on the job's quantum time")
    ap.add_argument("--alpha", type=float, default=0.01)
    ap.add_argument("--out-dir", type=Path, default=DATA_DIR)
    args = ap.parse_args()

    if args.replay_from:
        report(load_run(args.replay_from), args.alpha)
        return

    from arbiter.backends import ibm

    if args.resume:
        draft = json.loads(args.resume.read_text(encoding="utf-8"))
        path = finish(ibm.fetch_job(draft["job_id"]), draft, args.resume, args.out_dir)
    else:
        plan = plan_run(SessionConfig(n_rounds=args.rounds), sessions=args.sessions, seed=args.seed)
        if args.rehearse:
            backend, sampler = ibm.noisy_simulator(args.seed)
            job, draft = ibm.submit(plan, backend, args.mode, sampler=sampler)
            report(HardwareRun(ibm.collect(job, draft)), args.alpha)
            return
        backend = ibm.connect(args.device)
        if ibm.provenance(backend) != "hardware":
            raise SystemExit(f"{backend.name} is not a real device; use --rehearse for simulations")
        # 250 us is IBM's usual delay between shots; the real figure is device-specific.
        estimate = len(plan.specs) * plan.shots * 250e-6
        print(f"{backend.name}: {len(plan.specs)} circuits x {plan.shots} shots, roughly {estimate:.0f} s quantum time")
        job, draft = ibm.submit(plan, backend, args.mode, args.max_seconds)
        pending = args.out_dir / f"pending_{draft['job_id']}.json"
        text = json.dumps(draft)
        check_no_secrets(text)
        pending.parent.mkdir(parents=True, exist_ok=True)
        pending.write_text(text, encoding="utf-8")
        print(f"submitted job {draft['job_id']}. If this stops, continue with:\n  --resume {pending}", flush=True)
        path = finish(job, draft, pending, args.out_dir)
    print(f"saved {path}\n")
    report(load_run(path), args.alpha)


if __name__ == "__main__":
    main()
