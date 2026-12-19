# Exposure

Dark Factory built an HTTP service and operations dashboard for tracking software advisories and planning upgrades. The work took place in one BAND room, with one dispatch and independent review for each stage.

| Deliverable | What it adds |
|---|---|
| [Stage 1](stage-1/RUN.md) | Deployment inventory, advisory tracking, exposure deadlines and daily patch plans |
| [Stage 2](stage-2/RUN.md) | Four package ecosystems, grouped upgrade slots, freezes, yanks and the operations dashboard |
| [Stage 3](stage-3/RUN.md) | Dependency-aware plans, exposure paths and historical reads |
| [Stage 4](stage-4/RUN.md) | Advisory revisions and withdrawals, late scans, historical knowledge and accepted risk |

Follow each stage’s RUN.md to build that version in Docker. See [FACTORY.md](FACTORY.md) for the factory setup and review decisions, [room.json](room.json) for the full room export and [usage.json](usage.json) for measured model usage.

The final application revision is `d94b3f6566ac66b47422d0fa03002a5148dabaae`. The [isolated report](reports/stage-4.json) records 32 of 32 shipped checks passing and a Stage 4 claim. Each earlier folder remains at its accepted tree.
