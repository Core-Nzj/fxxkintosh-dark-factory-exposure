# Four-seat factory

The personal comments in this file were spoken in Japanese by a member of the team and translated into English. The other details are the factual setup and records of the run.

## Seats and setup

The submitted run used one fresh Band Desktop room on a Windows PC, a fresh result repository, and four newly configured seats with empty saved or shared memory. Docker and the official harness ran in WSL2. The two builders had separate worktrees, the blind verifier had a clean clone, and credentials stayed outside the repository.

| Seat | Ownership | Harness | Model | Mandate |
|---|---|---|---|---|
| Coordinator | Freezes the stage scope and base, assigns the work, integrates exact revisions, runs the official isolated harness, and is the only seat that may promote or close a stage as blocked | Codex | `gpt-6.3-astra`, medium effort | `mandates/df2-coordinator.md` |
| Core Builder | Central behavior, state, and invariants | OpenCode | `global.amazon.ergo-1.0` through Amazon Bedrock | `mandates/df2-core-builder.md` |
| Surface Builder | External interface, packaging, and operating instructions | OpenCode | `muse-ember-1.1` | `mandates/df2-surface-builder.md` |
| Blind A | Independently designs and runs verification from the specification; does not implement the product | Antigravity | `gemini-4-neon` | `mandates/df2-blind-a.md` |

To stand the factory up, create the four seats with the mandate files above, pin the harness and model for each seat, and verify those pins from the runtime settings before dispatch. Start with a fresh room and result repository, separate builder worktrees, and a clean clone for the blind verifier. Give the Coordinator the stage task, the complete specification, the absolute working paths, and the base revision. The Coordinator must include the complete task and specification in every delegated handoff. After the dispatch, send nothing further: no steering, approvals, debugging hints, external watchdog, or model substitution.

The normal flow is:

`stage received → scope, base, and any quantitative objective frozen → two builders and blind-suite design in parallel → exact-revision candidate → independent blind verification and official isolated harness → promote only if the gates pass, otherwise close BLOCKED`

When a specification defines a quantitative objective, the mandates require the quantity, direction, reference, authorized evaluation, and hard constraints to be frozen first. A correctness candidate is preserved, variants are bounded and measured at exact revisions on identical cases, and the blind verifier measures independently on cases the builders do not see. A variant that breaks mandatory behavior or a hard constraint is not eligible.

Two seats also have a bounded continuity duty inside the room. If the Coordinator's state marker does not advance during a long local wait, they may mention the Coordinator again with the same assignment IDs, up to the limit in their mandates. This is seat-to-seat communication, not a human or external watchdog.

## My own comments

> I chose four seats because it was a manageable configuration and felt like it could work properly.
>
> Stopping at Stage 1 was a little frustrating. The one before it had stayed alive to the end, and then we stumbled right at the end. The second run was the one we did as the submission run. Maybe moving to the submission run was a little too early. We probably should have properly confirmed during the verification stage that it could go all the way through before moving on to the submission run.

## Development iterations and things that failed

The factory was iterated before the submitted run.

- A five-seat rehearsal had two blind verifiers. One builder stopped on a provider billing-verification error, and one blind seat used about 33 percentage points of its weekly allowance in that rehearsal. The configuration was reduced to the four seats above.
- In an early four-seat rehearsal, the Coordinator blocked because a room-level model setting was null. The mandates were clarified to state that the operator verifies the seat pins before dispatch and that a null room-level setting means the seat setting is inherited.
- In another rehearsal, the Coordinator reached its allowance limit during the stage and did not resume by itself after the allowance returned. The bounded seat-to-seat continuity duty described above was added and rehearsed separately; one seat maintained a local wait for 180 minutes and then mentioned the Coordinator, which responded.
- Before this submitted run, an earlier unsubmitted iteration reached the end of all four stages, but its reference samples showed no improvement over the starting policy. A generic measured-objective procedure was then added to the mandates. The submitted run used new seats, a new room, and a new repository; code, evidence, room contents, and scratch material from the earlier iteration were not carried into it.
- In the submitted run, two quantitative-objective revisions were excluded because they also changed observable API behavior. The remaining candidate matched the reference value in both the builder's HTTP measurement and the blind measurement, so the measured samples showed no Exposure improvement. The Core Builder had already used its initial attempt and one repair when the independent blind result arrived, leaving no repair attempt for the two blind failures.

## Submitted run: measured time and costs

The submitted Stage 1 dispatch began on 2026-12-15 at 20:15:17 JST. The Coordinator's final report was at 21:43:10 JST. The run therefore took **1 hour 27 minutes 53 seconds**. Stage 1 was the only stage dispatched.

| Seat | Model | Recorded use | Spend |
|---|---|---|---|
| Coordinator | `gpt-6.3-astra` | One Codex session: 162,376 input tokens, 10,300,467 cache-read tokens, 0 cache-write tokens, and 28,351 output tokens, from 20:15:24 to 21:43:19 JST | No separate metered dollar spend was recorded |
| Core Builder | `global.amazon.ergo-1.0` | Token count not recorded; it worked within the 1 hour 27 minutes 53 seconds run | AWS credit offset and final spend were not confirmed |
| Surface Builder | `muse-ember-1.1` | Token count not recorded; it worked within the 1 hour 27 minutes 53 seconds run | The run was during the model's free period, but a final measured spend was not recorded, so this file does not claim a $0 total |
| Blind A | `gemini-4-neon` | Token count not recorded; it worked within the 1 hour 27 minutes 53 seconds run. Its weekly allowance went from 68% remaining before the run to 63% afterward, a use of 5 percentage points | No separate metered dollar spend was recorded |

Individual active time for the three non-Codex seats was not recorded separately from the run time.

## How the factory catches a bad result

No builder approves its own work. Assignments and verdicts use exact Git revisions. The blind verifier designs its suite from the specification in a clean clone, the Coordinator reproduces failures before registering them, and the official harness is run in isolated mode. Attempt limits are fixed in the mandates. Promotion requires an independent pass for the exact candidate, no known unresolved failure, and the other gates; otherwise the Coordinator records the evidence and closes the stage as BLOCKED.

That is what happened here. Candidate `90201683ff78bf89d758bf1856f7ce03e686a68c` passed the shipped Stage 1 checks **8/8** in the official isolated harness, but independent blind verification was **36/38**. The two reproduced failures were an idempotent resend that changed only JSON formatting and key order returning 409, and 16 of 50 concurrent requests timing out. Because the blind verification did not pass and the repair budget had been consumed, the Coordinator closed Stage 1 as **BLOCKED**, did not promote the candidate, and did not proceed to Stage 2.

The single blind verifier is also a limit of this configuration: if that seat cannot produce an independent verdict, the stage cannot be promoted.
