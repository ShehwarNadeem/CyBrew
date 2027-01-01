# Architecture

[CyBrew](../README.md) is a single-user application by Muhammad Shehwar Nadeem. Python provides the shared engine and both entry points. The UI uses browser APIs, local CSS, and SVG. The runtime requires only Python's standard library.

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
| [cli.py](../cybrew/cli.py) | Argument parsing, terminal output, file access, streaming checksums, and exit codes |
| [server.py](../cybrew/server.py) | Per-process browser session, static resources, input bounds, and JSON requests |
| [ingest.py](../cybrew/ingest.py) | Detect input formats, normalize records, and review saved headers |
| [store.py](../cybrew/store.py) | SQLite schema, workspace selection, deduplication, transactional imports, and snapshots |
| [reports.py](../cybrew/reports.py) | Shared count definitions and portable exports |
| [sample.py](../cybrew/sample.py) | Deterministic fictional Atlas Lab data relative to the first run date |
| [web/](../cybrew/web/) | Browser UI, charts, filters, asset relationships, local Web Crypto checksums, and vendored licenses |

## Persistence and identity

The `workspaces` table stores names. `assets` stores observations by workspace, asset label, and source. A workspace snapshot merges source rows with the same asset name. `findings` stores the latest record per workspace and stable ID. `changes` stores time-stamped status transitions. `imports` logs the number of unique asset labels, observed records, and new IDs for each file.

A reader creates a `Batch` without writing to disk. Saving the batch records observations and inserts new findings in Open status. A match updates the observation fields and last-seen time while preserving the existing status, note, and first-seen timestamp. Multi-file CLI import commits only after all files succeed. See [format contracts](FORMATS.md) for mapping details.

The browser requests a workspace snapshot after a successful edit. It computes charts from status history and paginates tables locally. Refresh after CLI changes. There is no background sync or real-time conflict detection. Avoid editing the same finding in several sessions at once.

## Local interface

The server accepts POST requests under `/api/` from the bundled UI. The operations are `state`, `create`, `import`, `headers`, `update`, and `export`. The API is private to the app and may change. For integrations use CLI `--json` and JSON exports. The UI sends report bytes directly to the local process. It never submits a server-side file path.

The portable builder packages Python modules, the root license, and web assets into a Python zip application. It excludes databases, example reports, screenshots, virtual environments, and development tools.
