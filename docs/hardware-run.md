# Running on a real IBM Quantum device

No device run has been made yet. This page is how to make the first one.

## Steps

You need Python 3.11 or newer and an IBM Quantum account. The free Open Plan
gives 10 minutes of quantum time per 28 days; the default run should use well
under one minute, and IBM stops the job at `--max-seconds` (300) regardless.

1. Install the extra and rehearse on a simulated device:

    ```bash
    pip install -e ".[dev,hardware]"
    python examples/hardware_run.py --rehearse
    ```

2. Create an API key on the [IBM Quantum dashboard](https://quantum.cloud.ibm.com/)
   and save it once. It is stored in your home folder, outside this repository:

    ```bash
    python -c "from getpass import getpass; from qiskit_ibm_runtime import QiskitRuntimeService as S; S.save_account(token=getpass('API key: '))"
    ```

    `QISKIT_IBM_TOKEN` also works. Never put the key in a file in this repository.

3. Submit. Add `--device <name>` to choose the device instead of the least busy one:

    ```bash
    python examples/hardware_run.py --submit
    ```

    The queue can take hours. If the script stops, run it again with the
    `--resume data/hardware/pending_<job>.json` line it printed. Do not submit
    twice.

4. Read the table. Then commit the new `data/hardware/<date>_<device>_<job>.json`,
   add a "Results on real hardware" section to the README with the device and
   date, and update the README's "Simulation only" statement. If an attack was
   not identified, say so there: the replay test will fail for that file until
   the expected result is recorded in the test.

## What the run does

Everything goes in one job, so all five scenarios wait in the queue once and see
the same device calibration. By default that is one 1200-round session per
scenario plus a calibration block. Attacks are circuit operations, as in the
`qiskit` backend. The circuits add no modelled link noise: the device supplies it.
One thing stays simulated, a replay attacker's imperfect storage
(`storage_visibility`), which is applied as randomly drawn Pauli gates.

**Two circuit forms.** With `--mode auto` the circuits use feed-forward
(`if_test`) if the device supports it, and otherwise the deferred-measurement
form, where controlled-X/Z gates replace the classically controlled corrections.
Both match the density-matrix model on Aer (every cell |z| < 4.5).

**Two visibilities.** The calibration measures the CHSH visibility `S / (2√2)`
and, separately, the teleportation visibility `1 - 2 × mismatch`. Teleportation
rounds use more gates, so their error rate is higher than the CHSH value
predicts. In rehearsals on IBM's noise snapshot of `ibm_fez` (simulated), a
detector calibrated from CHSH alone rejected 7 of 8 honest sessions; with both
values it rejected none of the 8. The detector itself is unchanged: only
`ChannelParams.teleport_visibility` is new, and it defaults to the old behaviour.

## File format

Each file holds the raw shots, and everything else is recomputed from them on load.

| field | meaning |
|---|---|
| `provenance` | `hardware` only when the job ran on a real IBM device; otherwise `simulator` |
| `device`, `date`, `job_id` | where and when (UTC) |
| `measurement` | `dynamic` or `deferred` |
| `calibration[]` | circuits and full counts behind the two visibilities |
| `sessions[]` | each session's scenario, round schedule and circuits |
| `circuits[].counts`, `.shots`, `.rounds` | all counts, the shots used in order, and the round each shot fills |
| `circuits[].depth`, `.two_qubit_gates`, `.qubits` | the transpiled circuit |

Saving fails if the text contains your token, an IBM resource name (CRN) or an
account ID. The job ID is kept; it identifies the job but gives no access to it.
