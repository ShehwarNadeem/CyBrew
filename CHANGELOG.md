# Release notes

## 0.5.0 · Account settings

- Add a photo or choose from eight illustrated avatars. Edit your display name, email, role and organization.
- Change passwords and prepare a one-time offline recovery code from the GUI or CLI. Passwords now accept 8–256 characters.
- Read the [account guide](docs/GUIDE.md#profile-and-password) before you need to reset a forgotten password.

## 0.4.1 · Sidebar

Simplified the creator credit and added a GitHub icon that opens the CyBrew repository in a new tab. The version remains available in About CyBrew.

## 0.4.0 · VAPT Lab

- Practice 16 decisions across four fictional policy exercises, with feedback and workspace progress.
- Compare a follow-up report with existing findings without importing it.
- Record retests and export the history in HTML and JSON. See the [walkthrough](docs/WORKFLOWS.md#vapt-lab).

## 0.3.0 · Local accounts

- Create accounts, sign in or use a temporary guest session. Select your initials to sign out.
- Return to your last workspace and download previous HTML, CSV and JSON exports from Reports.
- Use `--user NAME` or `--guest` before CLI commands. [Link an older database](docs/GUIDE.md#accounts) with `signup NAME --adopt-existing` before registering in the GUI.

## 0.2.2 · Visual refresh

New CyBrew monogram, two-tone Phosphor icons, Manrope headings, Geist body text and Geist Mono for technical values.

## 0.2.1 · Light theme fix

Fixed the low-contrast file picker in Scan center and File integrity.

## 0.2.0 · Defensive monitoring and review

- Added [Scan center](docs/WORKFLOWS.md), local malware inspection, explicit VirusTotal file-hash lookups, and a CVSS 3.1 base calculator with source restoration.
- Added [event agents and SIEM](docs/SIEM.md) with per-agent credentials, verified HTTPS for remote delivery, event filters, repeat alert grouping, review, and promotion.
- Added a workspace mind map, assessment plan, and JSON exports for each.
- Added a system-aware appearance selector, reduced-motion logo animation, and Space Grotesk typography.
- Updated the portable build and CLI. Existing workspaces upgrade automatically to schema 2. Back up the data directory before upgrading. Reimport older SARIF and Greenbone reports to populate retained numeric scores.

The agent is a foreground, bounded collector. VirusTotal lookups require a key. Support for saved evidence and retest documentation does not include live penetration testing.

## 0.1.0 · First public release

- Added a shared SQLite workspace for a local browser GUI and a Python CLI.
- Added six import families, a fictional training workspace, and example reports.
- Added active severity trends, an asset relationship map, filters, analyst notes, and status history.
- Added saved-header review, SHA-256 and SHA-512 file checks, and HTML, JSON, and CSV exports.
- Added a portable Python zip application and Windows source launcher.

### Known limits

This version targets a single analyst. It reads bounded subsets of report formats, keeps the latest observation per identity, and does not automatically resolve or reopen findings. The GUI loads a workspace into memory and requires a running local process. The portable application needs Python. See [data handling](SECURITY.md) before importing sensitive reports.
