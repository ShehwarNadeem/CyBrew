# CyBrew user guide

[Back to the project](../README.md) · [Report formats](FORMATS.md) · [Privacy](../SECURITY.md)

## Installation

For version 0.2, see [Scan center, scoring, file inspection and planning](WORKFLOWS.md) and [SIEM agent setup](SIEM.md). Before upgrading, [back up the entire data directory](../SECURITY.md#backup-and-removal). The first launch adds tables for scores, documents and agent events. Use one version at a time.

CyBrew requires Python 3.10 or newer with the standard SQLite module. The GUI uses a local web browser with JavaScript, session storage, and modern SVG support. Use the CLI on headless hosts.

| System | Check Python | Start the portable application | Start from the repository |
| --- | --- | --- | --- |
| Windows | `py -3 --version` | `py -3 CyBrew.pyz gui` | `py -3 -m cybrew gui` or `CyBrew.cmd` |
| Kali or other Linux | `python3 --version` | `python3 CyBrew.pyz gui` | `python3 -m cybrew gui` |
| macOS | `python3 --version` | `python3 CyBrew.pyz gui` | `python3 -m cybrew gui` |

Get the [portable application and checksums](https://github.com/ShehwarNadeem/CyBrew/releases/latest) or [download the source](https://github.com/ShehwarNadeem/CyBrew/archive/refs/heads/main.zip). Extract the source ZIP before using it. The examples are in the source distribution. Running from source or the portable file requires no package installation.

For a permanent `cybrew` command, open a terminal in the source folder. A virtual environment keeps the install separate from system Python, including on Kali. Building from source with pip can require an internet connection for build tools. You can install the release wheel instead by substituting its file path for the final dot.

```powershell
# Windows PowerShell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\cybrew.exe --help
```

```sh
# Linux and macOS
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
cybrew --help
```

In the commands below, substitute `python3 -m cybrew`, `py -3 -m cybrew`, the path to your installed executable, or the portable command for `cybrew` as needed. Put global options before the subcommand.

## Accounts

Choose **Create an account** in the local browser or run `cybrew signup analyst`. Use a 3–32 character username with English letters, numbers, underscores, dots or hyphens. Sign-in ignores username capitalization. Choose a unique password of 8–256 characters and store it safely. Accounts are local to the data directory. Set up a recovery code while you can sign in.

For an upgrade, stop previous CyBrew processes and [back up the entire data folder](../SECURITY.md). From your own OS account, choose one command below and replace NAME with a **new** username. This claims the original database in place once. Other local accounts remain separate. If you have already created a blank account, choose a different username to adopt the older data. Existing downloads stay where you saved them.

```sh
py -3 CyBrew.pyz signup NAME --adopt-existing
python3 CyBrew.pyz signup NAME --adopt-existing
cybrew signup NAME --adopt-existing
```

Select the profile picture or initials in the header to sign out. Each signed-in HTML, CSV or JSON export also saves an exact copy under **Reports → Saved reports**, across all your workspaces. Earlier snapshots retain the notes and findings as they were at export. Refresh after CLI exports. Copies accumulate over time, so monitor disk space.

**Continue as guest** creates a temporary in-memory session. Download reports before ending it through the G button. Sign-out, server shutdown or an hour without a workbench request ends the session. Closing a tab alone may leave a session active until expiry. Downloaded files remain on disk.

The CLI prompts for your username and password per command. Use `cybrew --user analyst overview` to specify the account or `cybrew --guest demo` to work temporarily. Each guest command starts fresh. For multi-step workflows sign in to the same account each time. The GUI presents its own sign-in screen. Agents authenticate with their enrollment token.

## Profile and password

Open **Account settings** from the top bar. On **Profile**, edit the display name, email address, role and organization. Select one of eight avatars, use initials, or upload a JPEG, PNG or WebP up to 5 MiB. CyBrew center-crops it to a 192 × 192 PNG thumbnail in the browser. Preview the result and select **Save profile**. Your original sign-in username stays the same. Role is a descriptive field and grants no permissions. Email is optional and unverified.

![CyBrew profile settings with eight local avatar choices](profile.png)

**Before you lose access**, open **Security**, enter the current password in **Offline recovery** and select **Generate recovery code**. Store the code in a private place outside CyBrew. It is shown once. Replacing it invalidates the previous one.

- To change a known password, enter the current password and the new one twice under **Change password**.
- To reset a forgotten password, select **Forgot password?** at sign-in. Enter your username, the previously saved code and the new password twice. CyBrew has no email reset service. Without the password or a saved recovery code, in-app recovery is unavailable.
- Both operations end existing browser sessions and invalidate the recovery code. Sign back in and prepare a new code. Your workspaces and saved reports remain linked to the same account.

The CLI also supports these commands. Substitute your username for NAME. Passwords and recovery codes are entered at hidden prompts. Generate a code only in a private terminal because the new code is printed.

```sh
cybrew passwd NAME --recovery
cybrew passwd NAME
cybrew passwd NAME --reset
```

## A first review in the GUI

1. Run `cybrew gui`. After sign-in the tab opens to the last selected workspace or the last workspace with an import, or **Atlas Lab** on a fresh installation. Atlas Lab contains 60 fictional findings across 12 assets. You can edit its sample findings. It does not accept your reports.
2. Choose the workspace selector beneath the logo. Create **Training** or choose **My workspace**. A workspace is an organizational boundary inside one database. Anyone able to read that database can read every workspace.
3. Select **Import report**. Confirm the destination, choose [zap.json](../examples/zap.json), and import it. Import [inventory.xml](../examples/inventory.xml) next. Both describe `portal.example.test`.
4. Open **Asset map**. The left side lists evidence sources, the center identifies the asset, and the right side shows up to 12 findings. Select **Show findings** for the entire list, including resolved records.
5. Open the CSP finding. Check the source and location, set **In progress**, add a note, and save. Search the workspace with **Ctrl+K** or **Cmd+K**. Press **Escape** to close a dialog.
6. Reimport the ZAP file. In **Import history**, the new row shows two records and zero new findings. The decision and note remain.
7. After confirming a fix independently, mark the item **Resolved**. Open **Reports** to download the full workspace as HTML, JSON or CSV. Filters do not limit exports. Review the file before sharing.
8. Stop the local process with **Ctrl+C** in its terminal. Closing the tab alone leaves the process running.

### Reading the dashboard

**Active** combines Open and In progress. The severity ring, Critical card, and priority table include active records only. **Resolved** and **Accepted** are inactive. The sidebar badge counts every finding, including inactive ones. Inventory-only assets have no findings. Info can include observations such as WAF matches.

The chart reconstructs daily status counts from local import and update times in UTC. The range selector changes chart history, not the totals. The small graphs cover 30 days and compare today's count with seven days earlier. The latest severity is used throughout each finding's history. These are review statistics, not an assurance score.

A repeat import refreshes the last observation and its metadata. It neither reopens a resolved item nor closes an item missing from a later file. Review such changes manually. Notes can be replaced. Status history is retained, but old versions of notes are not.

## CLI reference

Use `cybrew COMMAND --help` for command-specific options. The [defensive workflows](WORKFLOWS.md) and [agent guide](SIEM.md) include complete examples.

| Command | Purpose |
| --- | --- |
| `cybrew scan KIND [FILE] --asset NAME` | Review system settings or a website, application, or network evidence file. |
| `cybrew malware FILE [--virustotal]` | Check a local file. The flag explicitly requests a VirusTotal digest lookup. Read the verdict field even when the command succeeds. |
| `cybrew cvss VECTOR [--finding ID]` | Calculate or apply a score. Use `cvss --clear --finding ID` to restore the source. |
| `cybrew enroll NAME` and `cybrew revoke ID` | Create a one-time agent credential or stop accepting it. |
| `cybrew collector` and `cybrew agent URL` | Start a dedicated listener or send selected logs. Supply `--file FILE` or `--system` to the agent. |
| `cybrew events` and `cybrew review ID [--promote]` | List events, acknowledge them or create a finding. |
| `cybrew plan` and `cybrew mindmap` | Print the workspace documents saved in the GUI. |
| `cybrew --version` | Print the installed version. |
| `cybrew gui [--no-browser] [--port 8765]` | Run the loopback GUI. The default port is assigned automatically. |
| `cybrew workspaces [--create NAME]` | List workspaces or create one. Atlas Lab is reserved for demo data. |
| `cybrew demo` | Initialize the sample once and show its totals. |
| `cybrew overview` | Print asset, severity, and status counts. |
| `cybrew import FILE [FILE ...]` | Read one or more reports. If a file fails, the whole batch rolls back. |
| `cybrew findings` | List findings in severity order, newest observations first within a severity. |
| `cybrew show ID` | Show the full record, advice, note, and status history. |
| `cybrew update ID [--status STATUS] [--note TEXT]` | Change the status or replace the note. An empty note clears it. |
| `cybrew assets` | List assets, sources, active counts, and inventory details. |
| `cybrew map [ASSET]` | Show the source and finding IDs linked to each matching asset. |
| `cybrew history` | Show import times, file names, raw counts, and new findings. |
| `cybrew headers FILE --asset NAME` | Check a saved header block and store review items. |
| `cybrew hash FILE [--algorithm sha256] [--expect HEX]` | Compute a checksum, optionally verifying it. SHA-512 is also available. |
| `cybrew report -o FILE [--force]` | Export by extension. Existing files are preserved unless `--force` is supplied. |

Choose `-w NAME` or `--workspace NAME` to change the workspace. For example, `cybrew -w "Atlas Lab" overview` selects the demo. `--json` prints machine-readable command results to stdout. Errors go to stderr. Exit codes are 0 for success, 1 for a checksum mismatch, and 2 for a usage, input, or storage error.

### Walkthrough with the included reports

```sh
cybrew workspaces --create Training
cybrew -w Training import examples/zap.json examples/inventory.xml
cybrew -w Training findings --severity Medium --status Active
cybrew -w Training show ce4b4c527a32
cybrew -w Training update ce4b4c527a32 --status "In progress" --note "Review with web team"
cybrew -w Training --json findings --asset portal.example.test --query policy
cybrew -w Training headers examples/headers.txt --asset portal.example.test
cybrew -w Training report -o team-review.html
cybrew -w Training report -o team-review.csv
cybrew -w Training report -o team-review.json
```

The ID shown belongs to the bundled ZAP example. For other files, copy an ID from `findings`. Filters combine with AND. Severity accepts Critical, High, Medium, Low, and Info. Status accepts Open, In progress, Resolved, Accepted, or the Active filter. The query searches the ID, title, asset, source, rule, note, and location.

### File integrity

Run `cybrew hash FILE --algorithm sha512` for a large file. To compare against a trusted SHA-256 digest, use `cybrew hash FILE --expect HEX` and replace `HEX` with its 64 hexadecimal characters. The browser tool holds the file in memory and accepts up to 100 MiB. The CLI streams larger files. Neither stores a copy or digest in the workspace. A matching checksum means the bytes match the supplied digest. Check the source of that digest separately.

### Outputs

- **HTML** includes counts, finding details, remediation, notes, and inventory. Open it and choose Print → Save as PDF where supported.
- **CSV** includes one row per finding. Assets without findings are omitted. Formula-leading cells receive a leading apostrophe. Import untrusted exports as text in spreadsheet software.
- **JSON** includes findings, status history, assets, and import history. It is a snapshot for integration. Use the database itself for backup and recovery.

## Troubleshooting

| Symptom | What to try |
| --- | --- |
| No browser opens | Run `cybrew gui --no-browser` and open the full link printed in the terminal on that machine. Treat the link as private. |
| Session unavailable | The process may have restarted. Use its newest link and enable session storage. |
| Port in use | Omit `--port` or choose another available local port. |
| CLI and GUI appear different | Confirm both use the same OS user, `CYBREW_HOME`, and workspace. Click Refresh after CLI changes. |
| Import rejected | Use uncompressed UTF-8 below the 10 MiB report limit. Compare the shape with the [examples](../examples/). |
| SQLite error | Check the directory is writable and local. Avoid simultaneous writers and network drives. |

For storage paths, backup, and incident reporting see [SECURITY.md](../SECURITY.md).
