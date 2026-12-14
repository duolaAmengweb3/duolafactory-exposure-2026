# Exposure service

From this directory, build and start the service with Docker.

```sh
docker build -t exposure-stage-4 . && docker run -d --name exposure-stage-4 -e PORT=8080 -p 127.0.0.1:8080:8080 -v exposure-stage-4-data:/state exposure-stage-4
curl -fsS http://127.0.0.1:8080/health
```

The Python standard library is the only dependency. The image runs as UID 10001, uses the native image architecture and needs no outbound network. Change both the container port and `PORT` together if needed. The named volume keeps the SQLite database across container replacement. Restarting the same container also works without a volume.

## Operations dashboard

Open [the dashboard](http://127.0.0.1:8080/dashboard) in a browser. Enter the ops token from the reset and choose **Open**. The counters cover the whole fleet. An acceptance note under an advisory shows the last day its risk is waived. It stays in the open and exploited counts where applicable. The ecosystem menu filters the first 50 matching open exposures in API order. **Refresh** keeps the token and filter. Editing the token clears the view. The page uses only local resources and keeps the token in page memory.

## Upgrading a Stage 3 fleet

With other writers paused, fetch the JSON from `GET /_test/export` on Stage 3, then send it unchanged to `POST /_test/import` on Stage 4. For example, with Stage 3 on port 8081 and Stage 4 on 8080, the following command replaces the destination state and checks for HTTP 204.

```sh
python3 -c 'from urllib.request import urlopen, Request
data = urlopen("http://127.0.0.1:8081/_test/export").read()
request = Request("http://127.0.0.1:8080/_test/import", data, {"Content-Type": "application/json"})
assert urlopen(request).status == 204'
```

The import retains inventory, dependency definitions, historical changes and exact responses, including refusals. The imported advisories start active and unamended, with no acceptances. The `legacy3.json` fixture contains an export from Stage 3 commit `867d86fb2b0e33abedca26c019c60919452b4444` with a Stage 2 prefix. The other fixtures exercise the older formats separately.

## Corrected history and accepted risk

Use `GET /summary?as_of=7`, `GET /exposures?as_of=7&limit=50` or `GET /deployments/d1?as_of=7` with the appropriate bearer token. A read includes all corrections that apply through the end of day 7. A scan may arrive up to 14 days late. The latest effective scan determines inventory, with acceptance order breaking same-day ties. Late reports rebuild the affected deployment's timeline and preserve its earlier views. An exploit flag can specify an earlier effective day with `since`.

To see what was known at the end of day 10 about day 7, use `GET /summary?as_of=7&known=10` or the same query on `/exposures`. The cutoff precedes the first accepted write dated after day 10. A Stage 3 import retains its prior history boundary for `as_of` and sets the earliest allowed scan and `known` day to the imported high-water day. Native exports preserve both boundaries. A reset clears them.

The feed can post changes to `/advisories/{id}/amendments` and end coverage with `/advisories/{id}/withdrawal`. Severity on the day read determines each deadline from the continuous opening date. Ops and owning teams can post `deployment_id`, `advisory_id`, `day` and `until` to `/acceptances`. Within the inclusive interval, the pair has zero weight and cannot be overdue, including after a reopening. Plans omit accepted exposures from the list of required fixes. A failed upgrade leaves inventory unchanged until a scan reports a change.

## Dependencies

A release may declare up to ten same-ecosystem requirements. Each exposure's `via` lists the top-level packages that reach it through the installed graph, even if a version violates a range. Planned changes are simultaneous. The solver checks requirements both from and on upgraded packages and searches for supporting upgrades when a single move would break a requirement. It skips unrelated pre-existing violations. It never installs an absent package.

## Local development

Use Python 3.12 or newer from this directory. Run one server per database file.

```sh
python3 -B -m unittest discover -v
PORT=8080 STATE_FILE=exposure.sqlite3 python3 -B server.py
```

For optional browser verification, use a development environment with Playwright and its Chromium browser installed. Run `python3 -B browser_check.py` or append an output directory for screenshots. The script starts a disposable loopback HTTP server. The server image itself needs no browser libraries.

Run `python3 -B test_policy.py` to print the suggested policy and candidate losses for identical synthetic 90-day quarters. Each starts from the same generated reports with two upgrade slots per day. Seeds 0–9 and 4400–4409 are reported separately. Each quarter uses all four ecosystems, client dependencies, yanked versions, deployment freezes and expiring acceptances. A deterministic failure schedule skips all upgrades on selected deployment days for both policies. The reference policy repeats the oldest legal release walk and falls back to minimum-size simultaneous changes. The script enumerates alternatives on small fixtures, checks dependency satisfaction, eligibility, release spellings, budget, uniqueness and unfilled slots each day and prints total losses and maximum planning times.

Run `python3 -B volume.py` for an optional in-process timing check with an in-memory SQLite journal. It creates 20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories and 54,000 scans. It checks the resulting summary, fills 1,000 upgrade slots, inserts 300 late corrections and verifies both historical views after transfer. This measures the local service without Docker or HTTP overhead.

Initialize an empty fleet with `POST /_test/reset`. Supply the teams, deployments and caller tokens described in the stage contract. Send `Authorization: Bearer <token>` for application calls and a unique `Idempotency-Key` for each new write. The unauthenticated test routes can extract tokens or replace all data. Keep this service on an isolated test network.

## Persistence and behavior

A single lock orders operations. Each completed authorized write with a usable key records its request and original response in a SQLite WAL transaction with full synchronization before the HTTP response. Recovery replays the journal and reuses recorded plan decisions. Reset and import replace the entire journal atomically. Export wraps the ordered records in base64 with a SHA-256 integrity check. Treat the document as sensitive. The checksum detects corruption and does not authenticate the producer.

The inventory comes exclusively from supplied reports. The planner scores candidate versions of each package by the immediate weight reduction, including newly opened and accepted exposures, then groups preferred non-plain targets for slot sharing. It tries alternatives in descending order of benefit when the preferred target is infeasible. Supporting changes reuse funded targets when possible. This is a same-day heuristic. It does not optimize future days or all combinations of shared targets. The dependency search can take longer on densely constrained release graphs with many interchangeable versions. Plans never change reported inventory.
