# Approval record (re-run version)

During the study, every campaign required an explicit, recorded approval before any key was generated or anything was measured.
The orchestration scripts (`15_Experiments/e8_run.py`, `e9_run.py`, `e10_run.py`, `e11_run.py`) enforce this by refusing to run unless the
corresponding row below is marked APPROVED. The original research log is not published. This minimal file marks the campaigns as
approved **for replication**, so that the published protocols can be re-run unchanged.

| # | Campaign | Status | Note |
|---|---|---|---|
| A3 | E8 (`e8_run.py`) | APPROVED | replication |
| A5b | E9 (`e9_run.py`) | APPROVED | replication |
| A5c | E9 stage 9 only (`e9_run.py --only-stage 9`) | APPROVED | replication |
| A7 | E10 (`e10_run.py`) | APPROVED | replication |
| A10 | E11 (`e11_run.py`) | APPROVED | replication |
