# CyBrew

**A local security workbench for reviewing reports and tracking fixes.**

Created and maintained by **[Muhammad Shehwar Nadeem](https://github.com/ShehwarNadeem)**.

[![Tests](https://github.com/ShehwarNadeem/CyBrew/actions/workflows/tests.yml/badge.svg)](https://github.com/ShehwarNadeem/CyBrew/actions/workflows/tests.yml)
[![MIT license](https://img.shields.io/badge/license-MIT-48ddbb)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B-468ede)](https://www.python.org/downloads/)

CyBrew brings existing security evidence into one place. Import a saved report, see which assets it affects, record a decision, and export the results. The browser GUI and terminal CLI share the same SQLite database. No account, cloud service, running scanner, or third-party Python runtime package is required.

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

## What you can do

| Workflow | What CyBrew provides |
| --- | --- |
| Bring reports together | Read ZAP, SARIF, Trivy, and Greenbone findings. Group ModSecurity rule matches and add Nmap host inventory. |
| Review the backlog | Filter by asset, severity, source, and status. Search by title, rule, or ID. Retain notes and status across repeat imports. |
| Connect evidence | Explore a source → asset → finding map, then open a finding to inspect its history. |
| Check local files | Review saved HTTP response headers and verify SHA-256 or SHA-512 checksums against trusted values. |
| Report results | Generate a printable HTML report, a spreadsheet-ready CSV, or a JSON snapshot. |

CyBrew reads files you supply. It does not run scanners, send probes, operate a live firewall, test credentials, or execute exploits. The [format reference](docs/FORMATS.md) describes the supported subsets and limitations.

## Try a complete review

The first GUI session opens **Atlas Lab**, an isolated fictional workspace. Choose **My workspace** or create a workspace from the sidebar before working with your own data. Import dialogs show the destination explicitly. The CLI defaults to **My workspace**.

From a source checkout, try the fictional [example files](examples/). On Windows replace `python3` with `py -3`.

```sh
python3 -m cybrew workspaces --create Training
python3 -m cybrew -w Training import examples/zap.json examples/inventory.xml
python3 -m cybrew -w Training findings --status Active
python3 -m cybrew -w Training map portal.example.test
python3 -m cybrew -w Training report -o review.html
```

Expect two findings and one shared asset. Repeat the import to see zero new findings. Open `review.html` locally or use the browser's print dialog to save a PDF.

![CyBrew linking three sources to an asset and its findings](docs/asset-map.png)

## Documentation

- [Installation, GUI walkthrough, CLI reference and troubleshooting](docs/GUIDE.md)
- [Input formats, evidence handling and severity mapping](docs/FORMATS.md)
- [Architecture and development plan](docs/ARCHITECTURE.md) · [Roadmap](docs/ROADMAP.md)
- [Privacy and security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Release notes](CHANGELOG.md)

## Credits and license

**Muhammad Shehwar Nadeem** created CyBrew and leads the project. Copyright © 2027 Muhammad Shehwar Nadeem. CyBrew's original code and documentation are available under the [MIT License](LICENSE).

The UI bundles [Inter](cybrew/web/Inter-LICENSE.txt) and [Lucide icons](cybrew/web/Lucide-LICENSE.txt) under their respective licenses. See [acknowledgments](AUTHORS.md) for attribution. CyBrew is an independent project.
