# Four-seat factory
One Windows BAND Desktop room per run; one Coordinator, two disjoint builders, one independent blind verifier. No human steering, permission prompts, external watchdog, webhook nudges or fallback-model substitutions in a submitted run. Setup, rehearsals, read-only monitoring, and post-run export are separate from the submission transcript. Do not let anyone outside the four seats contribute product work during the run.

| Role | Owned runtime | Model | mandate |
|---|---|---|---|
| Coordinator | Codex | GPT-6.3 Astra medium (`gpt-6.3-astra`, `medium`) | mandates/df2-coordinator.md |
| Core Builder | OpenCode / Bedrock | `bedrock-runtime/global.amazon.ergo-1.0` | mandates/df2-core-builder.md |
| Surface Builder | OpenCode / Meta | `meta-model/muse-ember-1.1` | mandates/df2-surface-builder.md |
| Blind A | Antigravity ACP | `gemini-4-neon` | mandates/df2-blind-a.md |

Use the actual full room handles, bound at setup. Confirm file SHA-256, active model/effort and no fallback in runtime evidence. A loadable file is not proof a model followed it. The single blind verifier is a known redundancy limit: its silence blocks promotion, mitigated by mandatory full critical coverage and the Coordinator's official isolated harness run.

## Flow
`Stage received → freeze scope/base and any quantitative objective → build ×2 + blind design concurrently → two builders + the complete blind suite → correctness-first candidate → bounded measured objective loop when the specification defines one → freeze candidate → independent verification + Coordinator isolation → an adequate exact-SHA PASS, no known unresolved FAIL, all other gates pass → promote → wait for next supplied stage.`

If the verifier is known unavailable, the stage closes blocked where an event exists. Metered seats can run out of allowance mid-stage and nothing outside the band wakes them, so the mandates give two seats a bounded in-turn continuity duty: wait locally for the coordinator state marker and, if it does not advance, re-mention the Coordinator with the same IDs, at most five times per stage. This is seat-to-seat communication inside the room, not human steering or an external watchdog, and stages are still started in fresh allowance windows. Once the attempt budget is consumed, or no eligible seat can proceed, close blocked.

Only the Coordinator updates stage and regression registries. Preserve per-run, per-stage, per-attempt and per-SHA evidence, admitted suites, requirement coverage, commands and outcomes. Immutable earlier folders and immutable promotion records are separate from an append-only correction log. Registry comparing IDs alone is insufficient: hash the canonical test definition as well. Product code never changes as part of ledger bookkeeping. A later failure is checked against the current descendant before release, not waived.
 
The supplied Python state oracle is an inert rehearsal test aid, not a room controller, scheduler, watchdog or proof of BAND execution. The former gate script is not shipped as a release authority because it did not verify several claims made about it. Use the official per-run harness and explicit checks in RUNBOOK. No actual challenge solution, provider credential, private repo, or transcript is included.

## Measured objectives
Some specifications grade more than pass or fail. When one does, the Coordinator freezes the quantity, direction, reference, authorized evaluation and hard constraints before dispatching, one builder owns a reproducible evaluator with fixed tuning and confirmation cases, and the blind verifier measures the same quantity on cases of its own that no builder sees. Correctness is never traded for the number: the first candidate that passes the mandatory tests is preserved, at most three variants are measured at exact SHAs on identical cases, any variant that breaks a mandatory test or a stated time, resource or validity limit is discarded, and nothing is promoted without the measurement table. The loop is capped at two objective-only revisions and 60 minutes per stage, so a measurable objective gets real work without eating the stage.
