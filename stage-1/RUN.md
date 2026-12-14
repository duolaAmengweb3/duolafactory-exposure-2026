# Exposure service

From this directory, build and start the service with Docker.

```sh
docker build -t exposure-stage-1 . && docker run -d --name exposure-stage-1 -e PORT=8080 -p 127.0.0.1:8080:8080 -v exposure-stage-1-data:/state exposure-stage-1
curl -fsS http://127.0.0.1:8080/health
```

The Python standard library is the only dependency. The image runs as UID 10001, uses the native image architecture and needs no outbound network. Change both the container port and `PORT` together if needed. The named volume keeps the SQLite database across container replacement. Restarting the same container also works without a volume.

## Local development

Use Python 3.12 or newer from this directory. Run one server per database file.

```sh
python3 -B -m unittest discover -v
PORT=8080 STATE_FILE=exposure.sqlite3 python3 -B server.py
```

Run `python3 -B test_policy.py` to print the suggested policy and candidate losses for identical synthetic 90-day quarters. Each starts from the same generated reports with two upgrade slots per day. Seeds 0–9 and 1000–1009 are reported separately. These fixtures assume immediate execution and no outside changes during the quarter.

Run `python3 -B volume.py` for an optional in-process timing check with an in-memory SQLite journal. It creates 20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories and 54,000 scans. It checks the resulting summary, fills 1,000 upgrade slots and verifies state transfer. This measures the local service without Docker or HTTP overhead.

Initialize an empty fleet with `POST /_test/reset`. Supply the teams, deployments and caller tokens described in the stage contract. Send `Authorization: Bearer <token>` for application calls and a unique `Idempotency-Key` for each new write. The unauthenticated test routes can extract tokens or replace all data. Keep this service on an isolated test network.

## Persistence and behavior

A single lock orders operations. Each completed authorized write with a usable key records its request and original response in a SQLite WAL transaction with full synchronization before the HTTP response. Recovery replays the journal and reuses recorded plan decisions. Reset and import replace the entire journal atomically. Export wraps the ordered records in base64 with a SHA-256 integrity check. Treat the document as sensitive. The checksum detects corruption and does not authenticate the producer.

The inventory comes exclusively from supplied reports. Plans maximize the immediate reduction in total weight for each eligible package, including any newly opened exposures. Equal gains favor more closures and then the newest release for that package. The service fills remaining slots whenever a legal move can close an exposure, even with zero or negative net benefit. Plans never change reported inventory. The policy makes no assumption about future reports or releases.
