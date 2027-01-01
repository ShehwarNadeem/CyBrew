# Architecture

[CyBrew](../README.md) is a local application with separate user accounts by Muhammad Shehwar Nadeem. Python provides the shared engine and both entry points. The UI uses browser APIs, local CSS, and SVG. The runtime requires only Python's standard library.

```mermaid
flowchart LR
  FILES[Local reports] --> READERS[Report readers]
  HEADERS[Saved headers] --> READERS
  READERS --> BATCH[Normalized batch]
  BATCH --> DB[(Local SQLite)]
  CLI[Terminal] <--> DB
  GUI[Browser] <--> HTTP[Loopback server]
  HTTP <--> DB
  DB --> SNAP[Workspace snapshot]
  SNAP --> OUT[HTML / CSV / JSON]
```

## Modules

| Module | Responsibility |
| --- | --- |
| [accounts.py](../cybrew/accounts.py) | Account registration, password verification and process-local sessions |
| [cli.py](../cybrew/cli.py) | Argument parsing, terminal output, file access, streaming checksums, and exit codes |
| [server.py](../cybrew/server.py) | Per-process browser session, static resources, input bounds, and JSON requests |
| [ingest.py](../cybrew/ingest.py) | Detect input formats, normalize records, and review saved headers |
| [store.py](../cybrew/store.py) | SQLite schema, workspace selection, deduplication, transactional imports, and snapshots |
| [reports.py](../cybrew/reports.py) | Shared count definitions and portable exports |
| [vapt.py](../cybrew/vapt.py) | Offline policy grading, saved evidence comparison and retest history |
| [checks.py](../cybrew/checks.py) | Read-only system protection checks and local evidence reviews |
| [malware.py](../cybrew/malware.py) | Antivirus adapters and explicit VirusTotal hash requests |
| [scoring.py](../cybrew/scoring.py) | CVSS v3.1 base calculation, source ratings and analyst overrides |
| [planning.py](../cybrew/planning.py) | Versioned plans, tree validation and appearance preferences |
| [siem.py](../cybrew/siem.py) | Event source adapters, token-scoped ingestion, alerts and dedicated HTTPS collector |
| [sample.py](../cybrew/sample.py) | Deterministic fictional Atlas Lab data relative to the first run date |
| [web/](../cybrew/web/) | Browser UI, charts, filters, asset relationships, local Web Crypto checksums, and vendored licenses |

## Persistence and identity

The `workspaces` table stores names. `assets` stores observations by workspace, asset label, and source. A workspace snapshot merges source rows with the same asset name. `findings` stores the latest record per workspace and stable ID. `changes` stores time-stamped status transitions. `imports` logs the number of unique asset labels, observed records, and new IDs for each file.

A reader creates a `Batch` without writing to disk. Saving the batch records observations and inserts new findings in Open status. A match updates the observation fields and last-seen time while preserving the existing status, note, and first-seen timestamp. Multi-file CLI import commits only after all files succeed. See [format contracts](FORMATS.md) for mapping details.

The browser computes charts from status history and paginates findings locally. Refresh after CLI changes. Plan and map writes check their document version. Avoid concurrent edits to a finding. The visible SIEM page polls the local process every ten seconds. Events live separately from the findings snapshot.

Schema 4 adds lab completions and timestamped retests scoped to each workspace. Retest records and status changes commit together.

Schema 3 adds the saved report library and recent workspace selection per account. Guests use separate in-memory connections.

Schema 2 adds `ratings`, `documents`, `agents` and `events` without altering existing finding rows. Analyst ratings take precedence at read time. The [event API](SIEM.md) accepts authenticated agent submissions separately from the browser endpoints.

## Local interface

The server accepts POST requests under `/api/` from the bundled UI. This API is private to the app and may change. For integrations use the event API, CLI `--json` and JSON exports. The UI sends selected bytes directly to the local process. It never submits a server-side file path.

The portable builder packages Python modules, the root license, and web assets into a Python zip application. It excludes databases, example reports, screenshots, virtual environments, and development tools.
