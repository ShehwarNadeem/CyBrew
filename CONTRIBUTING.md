# Contributing to CyBrew

CyBrew is created and maintained by [Muhammad Shehwar Nadeem](https://github.com/ShehwarNadeem). Start with the [roadmap](docs/ROADMAP.md) and [architecture](docs/ARCHITECTURE.md).

## Development

Use a source checkout with Python 3.10 or newer. These commands use `python` for your selected interpreter. No third-party packages are needed to run the application or standard test suite.

```sh
python -m cybrew gui
python -m unittest discover -s tests -v
python tools/portable.py
python dist/CyBrew.pyz --version
```

For the optional browser test, install Playwright in a development virtual environment. These setup commands download packages and a browser. The smoke test starts the portable app in a temporary directory and checks its GUI without using personal workspaces.

```sh
python -m pip install playwright
python -m playwright install chromium
python tools/browser_check.py
```

To build a wheel, install `build` and run `python -m build --wheel`. The GitHub test matrix runs the standard tests, portable demo, and installation checks on Windows, macOS, and Ubuntu. Additional jobs test the CLI and local server inside a [Kali Rolling container](https://www.kali.org/docs/containers/official-kalilinux-docker-images/) and exercise the portable GUI in Chromium on Ubuntu.

## Adding an importer

1. Describe the report type and its license. Use a small fictional fixture with reserved domains or documentation addresses.
2. Parse local input into a `Batch` in [ingest.py](cybrew/ingest.py). Do not run scanners or external commands, follow links, look up targets, or record secrets.
3. Define asset identity, severity conversion, location, and deduplication behavior. Document supported and omitted fields in [FORMATS.md](docs/FORMATS.md).
4. Test valid, malformed, repeated, and incomplete inputs. Include a check for sensitive fields that must be dropped. Verify a GUI import and CLI export.
5. Update relevant docs and release notes. Keep the runtime dependency-free where practical and preserve license notices.

Use a focused branch and explain the change, user impact, and test results in your pull request. Submit original work you can distribute under the project's MIT license. For suspected vulnerabilities, use [private reporting](SECURITY.md).
