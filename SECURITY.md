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

The GUI serves bundled assets on `127.0.0.1`. It uses a random per-process session link, a request token, Host and Origin checks, and a fixed static-file list. The browser stores session state for the tab. A separate random session credential is required for workbench requests. Sign out before leaving a shared machine. Browser sessions expire after an hour without a workbench request. Background session checks and SIEM polling do not extend this period.

Local accounts separate workspaces in the application. The registry `accounts.sqlite3` stores usernames, random directory IDs and salted PBKDF2-HMAC-SHA256 verifiers with 600,000 iterations. Each account has a database under `accounts/<id>/`, except a claimed pre-upgrade database at the root. Signed-in exports are also stored there in full. Profile fields and the chosen thumbnail are stored in the registry and excluded from workspace reports. Anyone with access to the account files can view profile information. Email is unverified and grants no recovery access. Offline recovery requires a pre-generated random one-time code. CyBrew stores its SHA-256 digest. A password change or reset replaces the password salt, invalidates browser sessions and clears the code. Already running CLI processes and agent credentials have separate lifetimes. The GUI limits failed sign-ins, registrations and recovery attempts per running process. Use distinct OS accounts for mutually untrusted users. Anyone with file access can read or alter local data. Protect the entire directory, including backups. Guest sessions use SQLite in memory. Browser history, downloaded files and OS-level traces can persist.

Do not expose it through a proxy, forward its port, or paste its terminal output into a public issue. Stop the process to invalidate the link. Anyone controlling your OS account or browser may also access your data. Use the CLI on hosts without a suitable private browser session.

## Optional connections and sensitive data

- **Malware scanner** sends the selected bytes to the local CyBrew process. It invokes installed antivirus providers without executing the selected file. CyBrew does not store the sample. Providers may have their own logging or cloud policies. Do not treat an absent detection or an unknown hash as a safety guarantee.
- **VirusTotal** receives your key and SHA-256 only after an explicit lookup. A digest can identify a file. The external report link also shares that digest. A one-time key is cleared from the input at lookup and is not written to SQLite. Environment keys remain available to the process. Do not share keys or use them outside their terms.
- **Agents** send selected log fields to the configured collector. Treat tokens like passwords and review logs for sensitive material. A token allows event submission for one agent only. Revoke lost credentials promptly. The separate HTTPS collector is intended for trusted, access-controlled environments. See [the SIEM guide](docs/SIEM.md) for requirements and limits.
- **Retention** includes up to 5,000 events per workspace. Agent names, credential digests, event messages, CVSS vectors, personal notes and planning documents are stored locally. Revoking an agent stops writes and does not erase existing data. Promoting an event adds a summary to standard finding reports.

## Backup and removal

1. Stop CyBrew and close other processes using the database.
2. Copy the entire data directory to protected storage. Include SQLite sidecar files if present. Retain source reports separately if required.
3. To verify a backup, copy it into a new local directory and launch `cybrew workspaces` with `CYBREW_HOME` pointed at that copy. Select a workspace and verify its totals.
4. Uninstalling the package leaves data and exported reports in place. Remove them separately only after checking the exact paths and your retention obligations.

CyBrew is for authorized defensive work. It consumes saved evidence and does not initiate network scans or validate attacks.
