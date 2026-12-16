# Dark Factory — Exposure Stage 1

Team: **FxxkinToshStudio**

Track: **Exposure**

This repository contains the submitted run of a four-seat software factory in Band Desktop. The run produced **Stage 1 only**. It ended **BLOCKED**, without promotion, and Stages 2–4 were not dispatched.

The Stage 1 candidate is commit `90201683ff78bf89d758bf1856f7ce03e686a68c`. In the official isolated harness it passed the shipped Stage 1 checks **8/8**. The factory's independent blind verification passed **36/38**, so the Coordinator did not promote it. Commits after the candidate add the room transcript, usage record, and these submission documents; they do not change the product code.

## How to read this repository

- `FACTORY.md` — the four seats, setup, development iterations, measured time and costs, failure handling, and the team's own comments.
- `mandates/` — the generic mandate actually used by each seat, including its harness and model.
- `room.json` — the unmodified full room transcript downloaded from Band.
- `usage.json` — the Codex session usage produced by the official harness. Seats on other harnesses are reported in `FACTORY.md`.
- `stage-1/` — the complete Stage 1 service produced in the room, including its `Dockerfile`, `RUN.md`, and source.
- `evidence/s1/` — the builders' and blind verifier's committed Stage 1 evidence.

There are no `stage-2/`, `stage-3/`, or `stage-4/` folders in this submission.
