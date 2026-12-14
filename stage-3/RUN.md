# Exposure service

From this directory, build and start the service with Docker.

```sh
docker build -t exposure-stage-3 . && docker run -d --name exposure-stage-3 -e PORT=8080 -p 127.0.0.1:8080:8080 -v exposure-stage-3-data:/state exposure-stage-3
curl -fsS http://127.0.0.1:8080/health
```

The Python standard library is the only dependency. The image runs as UID 10001, uses the native image architecture and needs no outbound network. Change both the container port and `PORT` together if needed. The named volume keeps the SQLite database across container replacement. Restarting the same container also works without a volume.

## Operations dashboard

Open [the dashboard](http://127.0.0.1:8080/dashboard) in a browser. Enter the ops token from the reset and choose **Open**. The counters cover the whole fleet. The ecosystem menu filters the first 50 matching open exposures in API order. **Refresh** keeps the token and filter. Editing the token clears the view. The page uses only local resources and keeps the token in page memory.

## Upgrading a Stage 2 fleet

With other writers paused, fetch the JSON from `GET /_test/export` on Stage 2, then send it unchanged to `POST /_test/import` on Stage 3. For example, with Stage 2 on port 8081 and Stage 3 on 8080, the following command replaces the destination state and checks for HTTP 204.

```sh
python3 -c 'from urllib.request import urlopen, Request
data = urlopen("http://127.0.0.1:8081/_test/export").read()
request = Request("http://127.0.0.1:8080/_test/import", data, {"Content-Type": "application/json"})
assert urlopen(request).status == 204'
```

The import retains each package’s ecosystem and initializes existing releases with no dependencies. Repeating an earlier write with the original caller, path, body and key returns the exact old response. The `legacy2.json` regression fixture contains synthetic requests and an actual export from Stage 2 commit `4f335528a7448642b78878f15563118b2bc300d3`. The `legacy.json` fixture exercises Stage 1 compatibility.

## History and dependencies

Use `GET /summary?as_of=7`, `GET /exposures?as_of=7&limit=50` or `GET /deployments/d1?as_of=7` with the appropriate bearer token. A read includes all accepted changes through the specified day. On a new reset, day zero is the first readable day. On a Stage 2 import, the earliest readable day is the imported high-water day. A native Stage 3 export retains its original history boundary, including through subsequent imports.

A release may declare up to ten same-ecosystem requirements. Each exposure's `via` lists the top-level packages that reach it through the installed graph, even if a version violates a range. Planned changes are simultaneous. The solver checks requirements both from and on upgraded packages and searches for supporting upgrades when a single move would break a requirement. It skips unrelated pre-existing violations. It never installs an absent package.

## Local development

Use Python 3.12 or newer from this directory. Run one server per database file.

```sh
python3 -B -m unittest discover -v
PORT=8080 STATE_FILE=exposure.sqlite3 python3 -B server.py
```

For optional browser verification, use a development environment with Playwright and its Chromium browser installed. Run `python3 -B browser_check.py` or append an output directory for screenshots. The script starts a disposable loopback HTTP server. The server image itself needs no browser libraries.

Run `python3 -B test_policy.py` to print the suggested policy and candidate losses for identical synthetic 90-day quarters. Each starts from the same generated reports with two upgrade slots per day. Seeds 0–9 and 3300–3309 are reported separately. Each quarter uses all four ecosystems, client dependencies, yanked versions and deployment freezes. The fixtures assume immediate execution and no outside changes during the quarter. The reference policy repeats the oldest legal release walk and falls back to minimum-size simultaneous changes. The script enumerates alternatives on small fixtures, checks dependency satisfaction, eligibility, release spellings, budget, uniqueness and unfilled slots each day and prints total losses and maximum planning times.

Run `python3 -B volume.py` for an optional in-process timing check with an in-memory SQLite journal. It creates 20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories and 54,000 scans. It checks the resulting summary, fills 1,000 upgrade slots and verifies state transfer. This measures the local service without Docker or HTTP overhead.

Initialize an empty fleet with `POST /_test/reset`. Supply the teams, deployments and caller tokens described in the stage contract. Send `Authorization: Bearer <token>` for application calls and a unique `Idempotency-Key` for each new write. The unauthenticated test routes can extract tokens or replace all data. Keep this service on an isolated test network.

## Persistence and behavior

A single lock orders operations. Each completed authorized write with a usable key records its request and original response in a SQLite WAL transaction with full synchronization before the HTTP response. Recovery replays the journal and reuses recorded plan decisions. Reset and import replace the entire journal atomically. Export wraps the ordered records in base64 with a SHA-256 integrity check. Treat the document as sensitive. The checksum detects corruption and does not authenticate the producer.

The inventory comes exclusively from supplied reports. The planner ranks potential upgrades by immediate reduction in total weight, accounting for newly opened exposures, then groups preferred non-plain targets for slot sharing. It tries alternatives in descending order of benefit when the preferred target is infeasible. Supporting changes reuse funded targets when possible. This is a same-day heuristic. It does not optimize future days or all combinations of shared targets. The dependency search can take longer on densely constrained release graphs with many interchangeable versions. Plans never change reported inventory.
