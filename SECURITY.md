# Security and privacy

## Report a problem in CyBrew

Use [GitHub's private vulnerability reporting form](https://github.com/ShehwarNadeem/CyBrew/security/advisories/new) for a suspected security issue in CyBrew itself. Include the version, operating system, affected component, and observed impact. Supply a minimal fictional example when useful. Do not attach real scan data, customer information, private keys, cookies, credentials, or active session links.

Use [public issues](https://github.com/ShehwarNadeem/CyBrew/issues) for general bugs and feature requests. Check the latest release first. This project is in early development and has no guaranteed support schedule.

## What stays on disk

The default data directory is `%USERPROFILE%\.cybrew` on Windows and `$HOME/.cybrew` on Linux and macOS. Set `CYBREW_HOME` before launching either interface to use a different directory. Choose a private location outside shared, synced, or version-controlled folders.

- The SQLite file `cybrew.sqlite3` holds workspaces, asset names, source names, summary details, import file names, derived fields, analyst notes, and timestamps.
- Imported files are parsed in memory. CyBrew does not copy them into its database. **Text extracted from a report can still contain sensitive information.** Review file names, titles, paths, rule messages, and remediation text before importing.
- Raw response header values and checksum inputs are not retained in the database. Local files selected in the GUI for checksums stay in that browser tab.
- Database content and reports are **unencrypted** by CyBrew. Rely on appropriate OS account permissions and storage protection. Workspace names organize projects within one file and do not enforce access control.
- Reports cover the entire selected workspace. Inspect notes, inventory, and file names before sharing. Treat imported content as untrusted, including recommendations from a source tool. A JSON export includes import history. HTML and CSV include analyst notes.

## Local browser session

The GUI serves bundled assets on `127.0.0.1`. It uses a random per-process session link, a request token, Host and Origin checks, and a fixed static-file list. The browser stores session state for the tab. The process serves one local user and has no network login or multi-user permissions.

Do not expose it through a proxy, forward its port, or paste its terminal output into a public issue. Stop the process to invalidate the link. Anyone controlling your OS account or browser may also access your data. Use the CLI on hosts without a suitable private browser session.

## Backup and removal

1. Stop CyBrew and close other processes using the database.
2. Copy the entire data directory to protected storage. Include SQLite sidecar files if present. Retain source reports separately if required.
3. To verify a backup, copy it into a new local directory and launch `cybrew workspaces` with `CYBREW_HOME` pointed at that copy. Select a workspace and verify its totals.
4. Uninstalling the package leaves data and exported reports in place. Remove them separately only after checking the exact paths and your retention obligations.

CyBrew is for authorized defensive work. It consumes saved evidence and does not initiate network scans or validate attacks.
