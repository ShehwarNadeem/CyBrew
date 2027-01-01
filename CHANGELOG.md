# Release notes

## 0.1.0 · First public release

- Added a shared SQLite workspace for a local browser GUI and a Python CLI.
- Added six import families, a fictional training workspace, and example reports.
- Added active severity trends, an asset relationship map, filters, analyst notes, and status history.
- Added saved-header review, SHA-256 and SHA-512 file checks, and HTML, JSON, and CSV exports.
- Added a portable Python zip application and Windows source launcher.

### Known limits

This version targets a single analyst. It reads bounded subsets of report formats, keeps the latest observation per identity, and does not automatically resolve or reopen findings. The GUI loads a workspace into memory and requires a running local process. The portable application needs Python. See [data handling](SECURITY.md) before importing sensitive reports.
