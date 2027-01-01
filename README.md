# CyBrew

**A security workbench for defensive checks, event monitoring and remediation.**

Created and maintained by **[Muhammad Shehwar Nadeem](https://github.com/ShehwarNadeem)**.

[![Tests](https://github.com/ShehwarNadeem/CyBrew/actions/workflows/tests.yml/badge.svg)](https://github.com/ShehwarNadeem/CyBrew/actions/workflows/tests.yml)
[![MIT license](https://img.shields.io/badge/license-MIT-48ddbb)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B-468ede)](https://www.python.org/downloads/)

CyBrew brings local checks, saved reports and agent events into one place. Score findings, organize evidence, and export the results. The browser interface and CLI share a local SQLite database for each account. Core features use only Python's standard library. Local malware checks require a supported antivirus engine. Optional VirusTotal reports require a permitted API key.

![CyBrew dashboard showing the fictional Atlas Lab workspace](docs/overview.png)

## Run in under a minute

Use **Python 3.10 or later** with SQLite and a modern browser on Windows, macOS, Kali, or another Linux distribution. The CLI also works without a desktop.

[Download the portable CyBrew.pyz](https://github.com/ShehwarNadeem/CyBrew/releases/latest/download/CyBrew.pyz) and run one of these commands in its folder.

```powershell
# Windows
py -3 CyBrew.pyz gui
py -3 CyBrew.pyz --help
```

```sh
# Kali, Linux, or macOS
python3 CyBrew.pyz gui
python3 CyBrew.pyz --help
```

### From source

```sh
git clone https://github.com/ShehwarNadeem/CyBrew.git
cd CyBrew
python3 -m cybrew gui
```

On Windows, use `py -3 -m cybrew gui` or double-click [CyBrew.cmd](CyBrew.cmd). To install the `cybrew` command in a virtual environment, see the [installation guide](docs/GUIDE.md#installation).

The GUI opens a local browser tab. Keep its terminal open while working. Press **Ctrl+C** there to stop it.

## Accounts and temporary sessions

Choose **Create an account**, **Sign in**, or **Continue as guest**. Signed-in users can return to their workspaces and download previous exports under **Reports → Saved reports**. Select your profile picture or initials in the top bar to edit your profile, change your password, prepare a recovery code or sign out. [Set up offline recovery](docs/GUIDE.md#profile-and-password). Guest data stays in memory and disappears when the session ends. Download anything you want to keep.

**Upgrading from 0.2.x?** Back up the data folder first. From the source folder on Windows, run `py -3 -m cybrew signup NAME --adopt-existing` with your chosen username **before** creating an account in the GUI. This links the existing database to one new local account. [Account guide and portable commands](docs/GUIDE.md#accounts).

## What you can do

| Workflow | What CyBrew provides |
| --- | --- |
| [VAPT Lab](docs/WORKFLOWS.md#vapt-lab) | Practice policy decisions, compare saved reports, record retest evidence and track reopened findings. |
| Scan center | Check this computer's protection settings or review saved website headers, HAR files, application manifests, and firewall decisions. |
| Malware scanner | Inspect local bytes using Windows AMSI or ClamAV. Opt in to a VirusTotal SHA-256 lookup without uploading the file. |
| SIEM events | Enroll agents, collect selected logs, flag repeated alerts, and promote events to findings. |
| Score severity | Calculate CVSS v3.1 Base, save the vector, and keep the source rating available. |
| Plan investigations | Create editable OSINT mind maps and document assessment scope, approvals, evidence and retests. |
| Bring reports together | Read ZAP, SARIF, Trivy, and Greenbone findings. Group ModSecurity rule matches and add Nmap host inventory. |
| Review the backlog | Filter by asset, severity, source, and status. Search by title, rule, or ID. Retain notes and status across repeat imports. |
| Connect evidence | Explore a source → asset → finding map, then open a finding to inspect its history. |
| Check local files | Review saved HTTP response headers and verify SHA-256 or SHA-512 checksums against trusted values. |
| Report results | Generate a printable HTML report, a spreadsheet-ready CSV, or a JSON snapshot. |

CyBrew focuses on local defensive checks and evidence review. It does not probe remote targets, perform penetration tests, operate a live firewall, or execute exploits. The [workflow guide](docs/WORKFLOWS.md) describes the inputs and limits of each check.

![CyBrew OSINT planning workspace in light mode](docs/mind-map.png)

## Try a complete review

The first GUI session opens **Atlas Lab**, an isolated fictional workspace. Choose **My workspace** or create a workspace from the sidebar before working with your own data. Import dialogs show the destination explicitly. The CLI defaults to **My workspace**.

Sign in with the same username at each prompt. From a source checkout, try the fictional [example files](examples/). On Windows replace `python3` with `py -3`.

```sh
python3 -m cybrew workspaces --create Training
python3 -m cybrew -w Training import examples/zap.json examples/inventory.xml
python3 -m cybrew -w Training findings --status Active
python3 -m cybrew -w Training map portal.example.test
python3 -m cybrew -w Training report -o review.html
```

Expect two findings and one shared asset. Repeat the import to see zero new findings. Open `review.html` locally or use the browser's print dialog to save a PDF.

Use **Rate** beside a finding to assign a CVSS vector. Select the appearance icon in the top bar to follow your system or switch between light and dark themes.

## Documentation

- [Installation, GUI walkthrough, CLI reference and troubleshooting](docs/GUIDE.md)
- [Scan center, malware review, CVSS and investigation planning](docs/WORKFLOWS.md)
- [SIEM agent setup, event API, TLS and retention](docs/SIEM.md)
- [Input formats, evidence handling and severity mapping](docs/FORMATS.md)
- [Architecture and development plan](docs/ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md)
- [Privacy and security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Release notes](CHANGELOG.md)

## Credits and license

**Muhammad Shehwar Nadeem** created CyBrew and leads the project. Copyright © 2027 Muhammad Shehwar Nadeem. CyBrew's original code and documentation are available under the [MIT License](LICENSE).

The UI includes eight illustrated Personas avatars by Draftbit via DiceBear (CC BY 4.0). It bundles Manrope, Geist, Geist Mono and Phosphor Icons for offline use. See [acknowledgments and licenses](AUTHORS.md). CyBrew is an independent project.
