# DuolaFactory — `exposure` Four-Stage Autonomous Dark-Factory Submission

- **Team**: `DuolaFactory` (Band owner `@hxu92521`)
- **Track**: `exposure`
- **Completed Stages**: `stage-1/`, `stage-2/`, `stage-3/`, `stage-4/` (all four contiguous stages completed, verified in `--mode isolated` no-network containers with `32/32` cumulative shipped checks passing, `0` skips/errors, and `0` human messages after the single initial room dispatch)
- **Band Room**: `Exposure` (`8a07e808-669f-454c-b352-0bbb68bd1e75`)
- **Unattended Delivery Time**: `1h 48m 00s` first-to-last seat message (`2026-12-14T17:06:51.825Z` → `2026-12-14T18:54:52.297Z`; `1h 49m 17s` from initial dispatch `2026-12-14T17:05:35.552Z`)

---

## Repository Layout

| Path | Description |
| :--- | :--- |
| `README.md` | Team overview, completed stages, standalone Docker & UI usage, and official harness verification commands |
| `FACTORY.md` | Three-seat heterogeneous factory design, seat setup & reproduction guide, practice failures & fixes, real Stage 3 hidden-defect catch, and exact token/time accounting |
| `mandates/` | Generic seat mandates (`planner.md`, `builder.md`, `checker.md`) matching the room seats (`Planner`, `Builder`, `Checker`) |
| `room.json` | Unchanged Band console full-session download (`scope: "full"`, `2,556` events, SHA-256 `4ac101dc...`) |
| `usage.json` | Codex token usage (`Planner` + `Builder`, `gpt-6.3-astra`) collected from the isolated `~/.codex-duolafactory` session store; Antigravity `Checker` usage is reported in `FACTORY.md` |
| `stage-1/` | Durable SQLite WAL fleet, feed, scan, exposure deadline & risk-weighted daily patch planner (`d4fd69bc6a18f2ace89f0c7c15c867705b204f1c`, tree `2f6ac2cf51aedf3581db541e1d74631ff2ad0bc7`) |
| `stage-2/` | Four-ecosystem version ordering & equivalence (`plain`, `wren`, `heron`, `crane`), shared-slot upgrades, Stage 1 state transfer, and self-hosted responsive `/dashboard` (`4f335528a7448642b78878f15563118b2bc300d3`, tree `1bc66ed15208f02ef538c4bffc5f7ae847b20b21`) |
| `stage-3/` | Simultaneous intra-ecosystem dependency planning with dead-end chain pruning, top-level `via` attribution, `as_of` historical reads, and Stage 2 migration (`867d86fb2b0e33abedca26c019c60919452b4444`, tree `1ec9969a925b22c1ad1500f619c52d158fed18f4`) |
| `stage-4/` | Advisory amendments & withdrawals, 14-day late scan timeline reconstruction, bitemporal `(as_of, known)` reads, risk acceptances, failed-upgrade resilience, and Stage 3 migration (`950ed25e489a57d6d66fc9d81e8fd591b77f36e0`, tree `44b621af5862264bc94c1b96fc59a0f14ff26556`) |

---

## How to Verify With the Official Harness

From a checkout of `starfield-buildathon-2026/` with its Python 3.12+ `.venv` activated and Docker running:

```sh
# 1. Offline gates (Gates 1, 2, repository layout, mandate vocabulary & credential scan)
python -m harness check /path/to/exposure-repo --track exposure

# 2. Isolated no-network container verification across all four stages (2 vCPU, 3 GiB, outbound blocked)
python -m harness run --track exposure --repo /path/to/exposure-repo --all --mode isolated
```

*(Note on macOS Colima hosts: place the clone and `--out` path on an ASCII path under `$HOME`, such as `~/Library/Caches/exposure-check`, because Colima VirtioFS bind mounts can stall when host paths contain non-ASCII characters.)*

---

## Running Each Stage Standalone & Using the Operations Dashboard

Every `stage-N/` folder is a complete, zero-external-dependency Python 3.12 standard-library HTTP service running as unprivileged UID `10001` on a native multi-architecture `python:3.12-slim` image. Follow `stage-N/RUN.md` directly inside any stage directory:

```sh
cd stage-4
docker build -t exposure-stage-4 . && \
  docker run -d --name exposure-stage-4 -e PORT=8080 -p 127.0.0.1:8080:8080 -v exposure-stage-4-data:/state exposure-stage-4
curl -fsS http://127.0.0.1:8080/health
```

- **Operations Dashboard (`stage-2/` through `stage-4/`)**: Open `http://127.0.0.1:8080/dashboard` in a desktop or mobile browser, enter the `ops` bearer token configured via `POST /_test/reset`, and click **Open**. The UI renders fleet-wide counters, ecosystem filtering, `exploited` / `overdue` / `open` status badges, active risk-acceptance expiry notes (`stage-4/`), error banners on invalid tokens, and in-place **Refresh** using strictly self-hosted assets with zero external network requests.
