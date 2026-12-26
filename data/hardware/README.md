# Real device runs

This folder holds only data measured on real quantum devices, one JSON file per
job, written by `python examples/hardware_run.py --submit`. **There are none yet.**

Simulated data does not belong here: `save_record` refuses to write it, and
`tests/test_hardware_replay.py` rejects any file not marked as hardware. The
same test replays every file here through the detector, with no account needed.
The format and the steps for a run are in
[docs/hardware-run.md](../../docs/hardware-run.md).
