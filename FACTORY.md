# The BAND factory

Dark Factory ran three owned Codex seats in one BAND Desktop room. All three used GPT-6.2-Sol with high reasoning effort.

| Seat | BAND handle | Responsibility |
|---|---|---|
| Coordinator | df2-coordinator | Delivers the current specification, routes review findings and closes the stage with an exact revision and evidence. |
| Implementer | df2-implementer | Builds a standalone stage, runs local checks and hands off a committed revision. |
| Reviewer | df2-reviewer | Checks the same revision independently against the specification and runs the isolated organizer harness. |

## Reproduce the setup

Install BAND Desktop, Codex CLI, Git and Docker. On Windows, enable Docker Desktop integration for the Ubuntu WSL2 distribution. Set up Python, the official harness and Chromium in that distribution as described in the kickoff kit. Link the three files in [mandates/](mandates/) as owner instructions for the respective seats. Set each seat's working directory to the same clean Git repository. The Coordinator used workspace write. The Implementer and Reviewer had host tool access for native Git, Docker and WSL. The seats used no BAND library skills and started without saved memory. A Toy rehearsal checked routing and the local tooling.

Create one fresh private room, add the three seats and assign only the current stage to the Coordinator. The Coordinator sends the whole task in direct mentions, splitting long specifications into numbered messages. Every seat yields after its handoff. The next direct mention wakes the receiving seat. The Implementer hands off an exact commit. The Reviewer checks the committed files and the Coordinator accepts the stage or routes a specific finding back. Only after the Coordinator ends a stage does the operator dispatch the next stage. Earlier folders freeze when the following specification is opened.

## How review changed the delivery

The first Stage 1 candidate returned a readiness response the harness rejected. Independent review also found that the snapshot import did not establish its provenance. The Implementer changed both behaviors, added regression coverage and handed the revision back. The Reviewer confirmed the repair through an isolated harness run and separate readiness and state-transfer checks.

The model provider interrupted the Stage 1 repair. The room log records a stop and start of the same Implementer session. BAND resumed the existing conversation and queued work after access returned. There was no second Stage 1 dispatch or operator code change.

The Stage 2 harness initially failed while asking a Docker credential helper to resolve metadata for a public image. The seats retained both original reports and then ran the same isolated checks with a temporary Docker client configuration for anonymous access to public images on the same builder. The permanently configured client remained intact. The resulting isolated report claimed Stage 2. Intermediary failures and review decisions are recorded in the full room export.

Stage 3 exposed a planning slowdown that the shipped suite did not cover. On a constrained Docker container, a plan for 300 deployments initially took 3.101 seconds. Reusing the dependency search fixed deployments with identical inventories. The Reviewer then found a valid fleet with different installed versions that still took 3.361 seconds. The second repair validates whether a previously computed upgrade bundle applies to each deployment and falls back to a complete search when it does not. Independent checks on the accepted revision measured 0.287 seconds on the varied fleet and 0.696 seconds on the larger fixture with 135,150 exposures. BAND's room records a second stop and start of the existing Implementer session after the provider interrupted the Stage 3 repair. The queued handoff resumed in the same conversation.

The Stage 4 reviewer found correct historical summaries that could exceed the one-second request limit during concurrent reads. The team repaired equivalent histories, distinct unrelated histories, and cases where affected package versions actually differed. The accepted version passed the independent workload with 300 affected versions and 600 amendment thresholds. The three historical reads that had failed took 0.046, 0.055 and 0.048 seconds. Fifty distinct cold queries across five cutoffs peaked at 0.562 seconds. The reviewer also passed 26 offline Docker tests, 28,600 history comparisons, Chromium checks and authenticated Stage 3 migration. High-churn fleets and full-capacity concurrent reads mixed with writes were outside the timing runs.

After the laptop shutdown, a Codex update left the existing seats pointing at a removed executable path. The operator restored that path in BAND and resumed the same sessions. The BAND log records seven Stop/Resume pairs across Stages 1, 3 and 4. The operator switched Codex accounts after hitting usage limits and resumed the existing assignments. The log contains one written dispatch per stage. The recovery actions left the application code and agent instructions as they were.

## Results and measured cost

| Stage | Accepted revision | Shipped checks for this stage |
|---|---|---|
| 1 | 9978fa2 | 8/8 |
| 2 | e7c9151 | 12/12 |
| 3 | 582d386 | 6/6 |
| 4 | d94b3f6 | 6/6 |

The final isolated harness claimed Stage 4 and passed all 32 shipped checks. See [the final report](reports/stage-4.json) and [the independent timing log](reports/stage-4-timing.txt). The shipped harness covers a portion of the judging suite.

The elapsed time from the first to the last seat text message was 16 hours, 41 minutes and 13 seconds, including the overnight shutdown and provider interruptions. The usage collector measured three GPT-6.2-Sol sessions with 5,237,215 uncached input tokens, 273,735,572 cached reads and 433,181 output tokens. The kickoff kit prices this usage at an estimated USD 42.18. It is a model-price estimate. Band displays its own estimate, and subscription billing may differ.

The public timing reports and usage export use a placeholder for the local workspace path. Measurements and usage totals come from the original reports.
