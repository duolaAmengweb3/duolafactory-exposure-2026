# DuolaFactory — Factory Architecture, Design Tradeoffs, Defect Recovery & Measured Spend

## 1. Three-Seat Heterogeneous Factory Topology

`DuolaFactory` is a reusable three-seat Band Desktop software factory that pairs **cross-provider model diversity** (`Codex` `gpt-6.3-astra` + `Antigravity` `gemini-4-carbon` / `gemini-4-carbon-high`) with **strict role separation** between specification decomposition, code construction, and black-box isolated verification:

| Seat (`senderName`) | Band Handle & Participant ID | Harness, Model & Effort | Approval & Sandbox Mode | Git Identity | Core Ownership |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Planner** | `@hxu92521/factory-planner`<br>`2343a190-3198-41d0-a846-f6d6342dc4de` | `Codex`<br>`gpt-6.3-astra`<br>`Effort: high` | `approval_policy = never`<br>`danger-full-access` | `DuolaFactory Planner <planner@duolafactory.local>` | Verifies room roster, opens only the active stage spec, decomposes requirements into numbered clauses, delegates verbatim task + full spec in-room to `Builder` and `Checker`, audits pre-commit and post-commit diffs, freezes verified stage Git tree hashes before opening the next stage |
| **Builder** | `@hxu92521/factory-builder`<br>`e83e8abb-83b1-4263-9ddb-38d2e6eae910` | `Codex`<br>`gpt-6.3-astra`<br>`Effort: high` | `approval_policy = never`<br>`danger-full-access` | `DuolaFactory Builder <builder@duolafactory.local>` | Copies the previous frozen stage directory forward, implements only the active `stage-N/` service (`Dockerfile`, `RUN.md`, source, unit/policy/browser tests), preserves earlier stage folders byte-for-byte, and commits append-only revisions without running the event harness |
| **Checker** | `@hxu92521/factory-checker`<br>`e6cdd114-30fd-4c3d-bad5-c010d14d9bac` | `Antigravity` (`agy acp`)<br>ACP Model: `gemini-4-carbon` (`Effort: high`)<br>Executed ID: `gemini-4-carbon-high` (`264/264` model turns) | `approval_policy = approve-all`<br>`--dangerously-skip-permissions` | `DuolaFactory Checker <checker@duolafactory.local>` | Sole owner of the container and harness execution queue; writes an independent black-box verification suite in parallel while `Builder` codes, runs serialized `--mode isolated` container checks, upgrade migrations, crash-restart tests, multi-seed baseline simulations, and Playwright browser checks against the exact committed hash |

### Autonomy & In-Room Collaboration Trail (`room.json`)

- **Single Human Dispatch, Zero Intervention**: Across all `2,556` unchanged full-session events in `room.json` (room `8a07e808-669f-454c-b352-0bbb68bd1e75`, SHA-256 `4ac101dccbfb7959b2a78cfaf87c5cf929aef23d0c16c979d23404445a508faf`), there is **exactly 1 human text message** — the initial kickoff dispatch at `2026-12-14T17:05:35.552Z`. Zero follow-up human messages, approvals, hints, runtime edits, or repository edits occurred before `Planner`'s final completion report at `2026-12-14T18:54:52.297Z`.
- **Reciprocal `@[[participant-id]]` Collaboration Matrix** (`44` agent text messages across all `6/6` directed seat-to-seat edges):

| Sender → Recipient | Planner | Builder | Checker |
| :--- | :---: | :---: | :---: |
| **Planner** | — | 18 | 19 |
| **Builder** | 6 | — | 6 |
| **Checker** | 5 | 5 | — |

---

## 2. Design Choices & Why We Made Them

1. **Cross-Family Adversarial Checking (`gpt-6.3-astra` Builds vs. `gemini-4-carbon-high` Breaks)**
   On graded tracks where shipped checks represent only `3%–9%` of the judging suite, having the same model family both write code and write verification tests risks correlated misreadings of subtle specification clauses (precedence rules, boundary intervals, graph corner cases). Pairing `Codex` (`gpt-6.3-astra`) on implementation with `Antigravity` (`gemini-4-carbon-high`) on independent black-box testing directly produced our highest-value defect catch in Stage 3.
2. **Parallel Independent Test Authoring + Single-Queue Container Serialization**
   Wall-clock time is the tie-breaker, yet concurrent Docker builds and harness runs contend for CPU/memory and trigger false `1.0s` request timeouts. Our mandates overlap *thinking and coding* (`Checker` authors its clause-by-clause adversarial test script while `Builder` implements the service) while strictly serializing *heavy execution* (`Checker` alone runs `harness run` and isolated container benchmarks one at a time; `Builder` runs lightweight local unit tests only).
3. **Verbatim In-Room Handoffs & Cryptographic Tree-Hash Stage Freezes**
   `Planner` never opens `stage-(N+1).md` or `world_(N+1).py` until `Checker` posts an isolated PASS on `stage-N`'s full 40-character commit hash. At freeze time, `Planner` records `git rev-parse HEAD:stage-N`, and both `Planner` and `Checker` assert zero tree-hash drift across all frozen folders on every subsequent commit. Long specs are delivered verbatim inside numbered `@handle` room messages rather than via external file pointers.
4. **Zero Practice-Memory Bleed & Self-Contained Mandates**
   Before the graded run, we isolated both `Codex` seats inside a dedicated `CODEX_HOME` (`~/.codex-duolafactory` with `memories = false`, `chronicle = false`, `apps = false`, zero `AGENTS.md`, zero external MCP servers, and an empty `sessions/` directory), configured `Checker`'s ACP wrapper with `--include-default-customizations=false`, and set `band agent skills none` on all three seats. Every standing rule resides inside `mandates/planner.md`, `mandates/builder.md`, and `mandates/checker.md` with zero track-specific vocabulary.
5. **Generic Baseline Simulation & Real-Browser State Verification**
   Without naming any domain terms, `mandates/builder.md` and `mandates/checker.md` require benchmarking optimization outputs against the specification's baseline policy across multiple fresh seeds, testing cross-stage state transfer and `SIGKILL` persistence, and verifying responsive desktop (`1280x800`) and mobile (`375x667`) browser views with zero external requests or console errors.

---

## 3. What We Tried That Failed During Factory Development

Before sealing the `Exposure` room, we ran two end-to-end 4-stage rehearsals on `toy` (`ToyPractice` and `ToyPracticeV2`) and fixed four real infrastructure failure modes:

1. **Uncached Base Images & CPU Platform Pinning in Isolated Builds**
   In `ToyPractice` v1, `Builder` initially chose uncached `golang:1.26-alpine` / `node:24-alpine` images and `FROM --platform=linux/amd64`, causing BuildKit TLS failures behind a local proxy CA and x86 emulation overhead on Apple Silicon ARM64. *Fix*: Updated `mandates/builder.md` to forbid `--platform` pinning and prefer locally available multi-architecture base images with minimal/stdlib runtimes (`FROM python:3.12-slim`, zero build-time network pulls).
2. **macOS Colima VirtioFS Bind-Mount Boundaries (`/tmp` and Non-ASCII Host Paths)**
   Placing `harness run --out` under `/tmp` caused container `/out/*.counts.json` writes to vanish because Colima only shares `$HOME`. Furthermore, during `Exposure` Stage 1, Colima VirtioFS stalled when `exposure`'s `SIGKILL` control mount attached a host path containing non-ASCII characters. *Fix*: Enforced `<WORKSPACE>/band-work/...` check paths in `mandates/checker.md`; during Stage 1, `Checker` autonomously diagnosed the VirtioFS hang and wrote an out-of-repo `--internal` Docker-copy driver (`band-work/checker-stage1/run_isolated_docker_cp.py`) that executes the unmodified `df-harness-runner` image with `2 vCPU / 3 GiB`, outbound blocked, and `SIGKILL` control restarts while leaving both `starfield-buildathon-2026/` and `band-work/result/` completely untouched. Post-run, cloning `band-work/result` to an ASCII path under `$HOME` passed the unmodified `python -m harness run --track exposure --all --mode isolated` (`32/32`) directly.
3. **Host macOS Idle Sleep Inflating Room Wall-Clock Delivery Time**
   In `ToyPracticeV2`, ~35 minutes of active compute stretched to `2h 19m` wall-clock because macOS entered idle sleep mid-run. *Fix*: Bound `caffeinate -i` directly to our automated headless Playwright room video recorder, enabling the overnight `Exposure` run to execute continuously in `1h 48m 00s` with zero sleep pauses.
4. **Mid-Run Runtime Model Drift**
   In `ToyPractice` v1, switching `Checker`'s ACP model setting after kickoff created a discrepancy between the committed mandate and room logs. *Fix*: Verified in `ToyPracticeV2` that dormant `default-<room_id>` bindings automatically inherit `default` runtime templates (`gpt-6.3-astra`/`never` and `gemini-4-carbon`/`approve-all`) on first `@mention` with zero outside touches.

---

## 4. How the Factory Catches & Recovers From Bad Results (Graded Run Evidence)

### Primary Catch — Stage 3 Hidden Dependency-Solver Timeout (`d38e391` → `867d86f`)

In Stage 3, shipped checks cover only **8%** (`6` Stage 3 sample tests, `26` cumulative) of the full grading suite.

1. **Candidate Passed 100% of Shipped Checks**: At `2026-12-14T17:55:17Z` (announced in-room at `17:55:26Z`), `Builder` committed Stage 3 candidate `d38e391538ddeae37178946514b29ec6ab9a2046`. Official cumulative isolated checks passed **`26/26`** (`8/8` Stage 1 + `12/12` Stage 2 + `6/6` Stage 3).
2. **Adversarial Check Caught a `1.501s > 1.0s` Timeout**: While running its independent 17-item Stage 3 verification suite inside the `2 vCPU / 3 GiB` isolated container, `Checker` tested a **10-package intra-ecosystem dependency chain** where the final downstream package had no compatible release. Because `Builder`'s solver kept backtracking across equivalent upstream version combinations before discovering the dead-end leaf, `POST /plans` took **`1.501s`** (`2.022s` in local stress reproduction) — breaching the specification's strict `1.0s` per-request limit, which scores `0` on any broken held quarter.
3. **In-Room Rejection With Minimal Reproduction**: At `18:15:59Z`, `Checker` formally rejected `d38e391` (`Stage 3 FAIL (failure 1/3)`) in the room with exact timing and root-cause evidence.
4. **Append-Only Fix (`1.501s` Isolated Timeout → `1ms` Isolated Retest)**: At `18:18:30Z` (announced in-room at `18:18:38Z`), `Builder` committed `867d86fb2b0e33abedca26c019c60919452b4444`, updating `stage-3/dependencies.py` and `stage-3/test_chains.py` to prune infeasible downstream dependency chains ahead of search and collapse equivalent version branches. Local 10-package latency dropped from **`2.022s` to `0.412ms`**, and isolated `2 vCPU` container latency dropped from **`1.501s` to `1ms`** (verified at `1ms` even on a 25-package dead-end chain and a 15-package unique-tail solvable chain in Stage 4). `Checker` verified `867d86f` at `18:30:17Z`, `Planner` froze Stage 3 at `18:31:34Z` prior to reading `stage-4.md` (`18:31:39Z`), and posted the status recap at `18:33:23Z`.

### Secondary Catch — Stage 1 Pre-Commit `/health` Readiness Contract (`17:11:58Z`)

During Stage 1, `Planner` audited `Builder`'s working tree while checks were being prepared (`17:11:58Z`) and caught `stage-1/service.py` returning `200 {"ok": true}` on `GET /health` instead of `200 {"status": "ok"}` expected by `harness/cli.py`. `Builder` fixed the payload prior to committing `d4fd69bc6a18f2ace89f0c7c15c867705b204f1c`, avoiding a startup failure on the first Stage 1 check.

---

## 5. Stage Progression, Immutable Tree Hashes & Held-Out Simulator Benchmarks

All four stage directories remained completely immutable once frozen (`git rev-parse <freeze_commit>:stage-N == git rev-parse HEAD:stage-N`):

| Stage | Frozen Commit SHA-1 | Frozen / Next-Spec Gate (UTC) | Immutable Git Tree SHA-1 (`HEAD:stage-N`) | Isolated Shipped Checks | Independent `Checker` Checks |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Stage 1** | `d4fd69bc6a18f2ace89f0c7c15c867705b204f1c` | `17:30:43Z`<br>*(next spec `17:30:48Z`)* | `2f6ac2cf51aedf3581db541e1d74631ff2ad0bc7` | **8/8** (`claimed: 1`, Stage 2 probe failed as expected) | **22/22** PASS |
| **Stage 2** | `4f335528a7448642b78878f15563118b2bc300d3` | `17:47:33Z`<br>*(next spec `17:47:41Z`; recap `17:50:09Z`)* | `1bc66ed15208f02ef538c4bffc5f7ae847b20b21` | **20/20** (`8+12`, `claimed: 2`, Stage 1 upgrade + Stage 3 probe failed) | **22/22** PASS (incl. desktop/mobile `/dashboard`) |
| **Stage 3** | `867d86fb2b0e33abedca26c019c60919452b4444`<br>*(after `d38e391` rejection)* | `18:31:34Z`<br>*(next spec `18:31:39Z`; recap `18:33:23Z`)* | `1ec9969a925b22c1ad1500f619c52d158fed18f4` | **26/26** (`8+12+6`, `claimed: 3`, Stage 2 upgrade + Stage 4 probe failed) | **17/17** PASS (`1ms` 10-pkg isolated chain) |
| **Stage 4** | `950ed25e489a57d6d66fc9d81e8fd591b77f36e0` | `18:54:52Z`<br>*(`Checker` PASS `18:54:08Z`)* | `44b621af5862264bc94c1b96fc59a0f14ff26556` | **32/32** (`8+12+6+6`, `claimed: 4`, Stage 3 upgrade) | **23/23** PASS (chained migrations, `SIGKILL`, UI, `world_4`) |

### Stage 4 Held-Out `world_4` Simulator Benchmarks (`Checker` Independent Audit)

Evaluated against a reference build of the Stage 4 starting policy using `world_4` and `held.quarter_score` inside the `2 vCPU / 3 GiB` container (`102 MiB` peak RAM at 180-day max volume, `0.024s` max latency across 50 concurrent requests):

| Trial / Profile | Horizon & Volume | Starting Policy Loss | `stage-4/` Service Loss | `held.quarter_score` (Loss Reduction) | Max Request Latency | `world_4.audit` Discrepancies |
| :--- | :--- | ---: | ---: | ---: | ---: | :---: |
| `seed-104` (`standard`) | 90 days · `10,613` calls | `169,766,909` | `71,683,594` | **57.8** (`-57.8%`) | `0.0962s` | `0` |
| `seed-204` (`shared`) | 90 days · `10,387` calls | `292,830,621` | `65,695,350` | **77.6** (`-77.6%`) | `0.0845s` | `0` |
| `seed-304` (`staggered`) | 90 days · `11,959` calls | `270,797,856` | `78,910,839` | **70.9** (`-70.9%`) | `0.0282s` | `0` |
| `seed-404` (`interrupted`) | 90 days · `12,606` calls (failed upgrades + 4d outages) | `496,268,136` | `210,679,099` | **57.5** (`-57.5%`) | `0.0393s` | `0` |
| `seed-904` (max-volume stress) | 180 days · 300 deployments · `27,999` calls | — | `395,471,144` | — | `0.1103s` | `0` |

---

## 6. Measured Time, Token Usage & Cost Accounting

- **Timing**:
  - Human kickoff dispatch: `2026-12-14T17:05:35.552Z`
  - First seat room message (`Planner`): `2026-12-14T17:06:51.825Z`
  - Final seat completion summary (`Planner`): `2026-12-14T18:54:52.297Z`
  - **Official Seat Delivery Span**: **`1h 48m 00.47s`** (`6,480.47s`; total dispatch-to-completion wall-clock `1h 49m 16.75s`, continuous with zero sleep pauses).
- **Codex Seats (`Planner` session `01a27584-971e-7222-8666-fecb74a0111b` + `Builder` session `01a27585-9366-7100-9b6f-4dc7071d0991`, committed in `usage.json`)**:
  - Model: `gpt-6.3-astra` (`Effort: high`), `2` sessions (`2026-12-14T17:05:59.530Z` → `2026-12-14T18:54:54.878Z`)
  - Non-cached input tokens: `659,024`
  - Cached input tokens (`cache_read`): `51,159,040`
  - Output tokens: `140,276`
  - Reference API valuation: **`~$31.35`** (`$5.27` input + `$20.46` cache-read + `$5.61` output, valued at `harness/usage.py`'s published `gpt-6.2-astra` tier of `$8.00 / $0.40 / $40.00` per 1M tokens because `gpt-6.3-astra` has no separate row in `harness/usage.py`; executed under Codex subscription authentication).
- **Antigravity ACP Seat (`Checker`, non-Claude/Codex harness disclosure per Participant Guide)**:
  - Band `provider_session_id`: `7d4370ea-9f98-4563-907c-e3dcf7219407` (`264` model responses + `1` context-compaction checkpoint record = `265` accounting rows, `2026-12-14T17:07:04Z` → `2026-12-14T18:53:24Z`)
  - Configured Band ACP Model ID: `gemini-4-carbon` (`Effort: high`)
  - Observed Execution Model ID in `transcript.jsonl`: `gemini-4-carbon-high` (`264/264` model responses; `1` `CHECKPOINT` entry carries `model: null`)
  - Host Hardware & Provider: Local `agy acp` client on Apple Silicon Mac (Colima Docker daemon configured with 6 CPUs / 14 GiB RAM; service containers capped at `2 vCPU / 3 GiB`), hosted Gemini inference under subscription authentication (no separate per-token API invoice; exact token consumption disclosed below)
  - Non-cached input tokens: `2,343,450`
  - Cached input tokens (`cache_read`): `61,822,240`
  - Output tokens: `353,661`

---

## 7. Standing Up `DuolaFactory` on Any Other Track or Problem

Another team can deploy this exact factory on a completely different specification without changing a single rule in `mandates/`:

1. **Prerequisites**: Install Band Desktop (`v0.6.3+`), Docker, `ffmpeg`, and Python 3.12+ with `playwright` Chromium (`python -m playwright install chromium`).
2. **Copy Generic Mandates & Substitute Handles**: Copy `mandates/planner.md`, `mandates/builder.md`, and `mandates/checker.md` into `<WORKSPACE>/mandates/` and `<RESULT_REPO>/mandates/`. Replace `@hxu92521/factory-planner`, `@hxu92521/factory-builder`, and `@hxu92521/factory-checker` with your own Band handles (`@<your-org>/factory-*`), and update the `Harness:` / `Model:` header lines if substituting models.
3. **Create Isolated Seat Wrappers & Register Three Persistent Band Seats**:
   - Create an empty isolated `CODEX_HOME` (`memories = false`, `chronicle = false`, no `AGENTS.md`, no external MCP servers, empty `sessions/`) for `Planner` and `Builder`, and pass `--include-default-customizations=false` (or equivalent clean profile) for `Checker`.
   - Wrap each seat's binary with distinct `GIT_AUTHOR_NAME` / `GIT_AUTHOR_EMAIL` / `GIT_COMMITTER_NAME` / `GIT_COMMITTER_EMAIL` values (`Planner`, `Builder`, `Checker`).
   - Configure non-interactive unattended execution (`approval_policy = never` + `danger-full-access` on Codex; `approve-all` + `--dangerously-skip-permissions` on ACP) and disable external library skills (`band agent skills --session <seat> none`).
4. **Initialize Result Repo, Invite Seats & Send One Dispatch**:
   - Initialize `<RESULT_REPO>` (`git init -b main`), commit only `mandates/*.md`, create a fresh Band room containing your human account plus `Planner`, `Builder`, and `Checker`, start room video capture (plus `caffeinate -i` on macOS), and send **one** lead prompt to `Planner` naming `<WORKSPACE>`, the harness directory, `<RESULT_REPO>`, and the ordered specification paths (`stage-1.md` … `stage-N.md`).
   - Do not send any follow-up message until `Planner` posts the final completion report; then export the unchanged full-session `room.json`, generate `usage.json`, write `README.md` and `FACTORY.md`, and verify a fresh clone with `harness check` and `harness run --all --mode isolated`.
