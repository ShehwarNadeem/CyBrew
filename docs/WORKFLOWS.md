# Defensive workflows in CyBrew

[User guide](GUIDE.md) · [Event agents](SIEM.md) · [Privacy](../SECURITY.md)

Choose **My workspace** or create a project in the sidebar. Atlas Lab is fictional. The scan form shows the destination it will write to. The CLI commands here use the installed `cybrew` command from the source folder. Substitute `python -m cybrew` or `python CyBrew.pyz` if needed.

## VAPT Lab

Choose **Security → VAPT Lab**. The lab supports vulnerability assessment and penetration testing (VAPT) education and follow-up review. It works offline on fictional examples and saved reports. It never connects to a target.

![CyBrew VAPT Lab practice view](vapt.png)

1. **Practice** with four fictional policies covering roles, tenant isolation, logging privacy and release approval. Decide whether each example meets the policy. Check decisions for a score and per-row feedback. A perfect score records completion in the current workspace. Practice never creates findings.
2. **Compare report** reads a supported saved report without importing it. The baseline is all findings from the same source in the workspace, including resolved ones. Identity uses asset, rule and location. Results show new and repeated entries, findings absent on included assets, and findings whose assets are outside this report. Coverage, naming or rule changes can explain a difference. Confirm evidence independently. The browser displays up to 50 entries per group. The CLI returns all matches.
3. **Retest findings** opens an existing finding. Review the evidence and reference a redacted record such as a build ID and review note. Fixed marks it resolved. Persists marks it open. Inconclusive preserves status. Each submission appends a dated entry with the prior and resulting status. Keep secrets out of the text. These are reviewer decisions, with no automated proof of remediation.
4. **Reports** includes retest history in new HTML and JSON exports. CSV retains its existing columns. Previously saved exports remain unchanged.

Try these from a checkout. The first two commands are independent guest exercises. Use the same signed-in account for the rest. Replace NAME and FINDING_ID with your username and a finding ID from the list.

```sh
cybrew --guest lab roles
cybrew --guest lab roles deny allow allow deny
cybrew --user NAME workspaces --create Training
cybrew --user NAME -w Training import examples/zap.json
cybrew --user NAME -w Training compare examples/zap.json
cybrew --user NAME -w Training findings
cybrew --user NAME -w Training retest FINDING_ID inconclusive --evidence "QA-31 needs further review"
cybrew --user NAME -w Training report -o training.html
```

CLI evidence may appear in terminal history. Use the GUI for sensitive project references.

## Scan center

![Scan center with four local checks](scan-center.png)

| Check | Input and scope |
| --- | --- |
| Website | Supply an HTTPS HTML response header block or a saved HAR and hostname. For HAR, CyBrew reads the last matching successful HTTP 200 HTML response. It checks five [header controls](FORMATS.md#saved-response-headers). Redact private data before loading a HAR. |
| Application | Select an npm package manifest, package-lock v2/v3, or CycloneDX JSON. CyBrew counts dependency entries, missing version information, unrestricted versions and missing integrity metadata on resolved entries. CycloneDX checks cover top-level components. This does not compare libraries to a vulnerability feed or run code. |
| System | Run read-only checks on the computer hosting CyBrew. Windows checks Defender antivirus, real-time protection and firewall profiles. Linux reads three kernel protection settings. macOS checks the application firewall and System Integrity Protection. Unknown means the check could not be read. The computer label is for your inventory only. |
| Network | Select a text firewall log. CyBrew counts the first recognized action keyword on each line and shows allowed, blocked and unclassified totals. Comments beginning with # are skipped. No network destinations are queried. Treat counts as an approximation. |

```sh
cybrew scan website examples/website.har --asset portal.example.test
cybrew scan application examples/application.json --asset demo-app
cybrew scan system --asset Workstation
cybrew scan network examples/firewall.txt --asset Office
```

Each check saves an asset and review items. Input files are limited to 10 MiB of UTF-8. Recheck observations manually after changes. Prior findings stay in the workspace until you update their status. For evidence produced by other authorized assessments, use **Import report** and the [six format readers](FORMATS.md).

## Rate a finding

Select **Rate** in a finding row or open **CVSS calculator**. Choose the finding, check all eight metrics against the evidence and select **Apply score**. Use **Restore source** to remove your vector. Standalone calculations change no finding. The calculator implements [FIRST CVSS v3.1 Base](https://www.first.org/cvss/v3.1/specification-document). Temporal, environmental and v4 scores are outside its scope.

```sh
cybrew cvss CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
cybrew cvss CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H --finding FINDING_ID
cybrew cvss --clear --finding FINDING_ID
```

The example vector yields 9.8. Use your own evidence to select values. A zero base score is shown as None in the calculator and Info in the list. CyBrew retains available numeric SARIF security-severity and Greenbone values as **source scores**. Imported ratings are not assumed to have a CVSS vector. Old 0.1 imports need reimporting to recover numeric values. Analyst ratings take precedence over repeat imports. JSON, CSV and HTML reports include saved scores.

## Malware scanner

1. Select a local file between one byte and 25 MiB. Click **Scan file**. The browser sends it to the CyBrew process on the same computer. The CLI uses `cybrew malware FILE`.
2. On Windows, CyBrew asks the installed [AMSI provider](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-amsiscanbuffer) to inspect an in-memory buffer. On all platforms, CyBrew also uses [ClamAV](https://docs.clamav.net/manual/Usage/Scanning.html) if `clamscan` is on PATH. Install ClamAV and maintain current signatures on Linux and macOS if you want local verdicts. A SHA-256 digest alone is not a scan.
3. **Detected** means a provider flagged the input. **No detection** means an available provider returned no match. It does not guarantee safety. **Blocked by policy**, **Inconclusive**, and **Unavailable** are distinct states. Do not run suspicious files to verify them.
4. Optionally, enter a one-time VirusTotal API key after the scan, or set `CYBREW_VT_KEY` in the process environment before launch. Click **Lookup on VirusTotal**. From the CLI use `cybrew malware FILE --virustotal` with the environment key configured.

The lookup requests an [existing file report](https://docs.virustotal.com/reference/file-info) by SHA-256. The GUI displays the last analysis date, engine totals and reported detections. No report means the hash was unknown. A missing report is not a clean verdict. CyBrew never uploads the sample to VirusTotal. The optional browser link also shares the hash. See [VirusTotal's API plan restrictions](https://docs.virustotal.com/reference/public-vs-premium-api) before use. A local endpoint protection provider can have its own cloud policies.

## OSINT planning and assessment review

![Editable mind map in the light theme](mind-map.png)

**OSINT mind map** starts with a template per workspace. Select a node to edit its title, state, parent and source notes. Save before selecting **Add child**. Reparent a branch using the parent selector. Delete a leaf only after confirming. The map supports up to 100 nodes and ten levels. Use the zoom buttons, scroll to explore, and export JSON before replacing a map via import. Source notes are plain text. The map does not fetch or investigate targets.

**Assessment plan** records the agreed scope, owner, review dates, evidence references and sign-off checklist. Use **Export draft** for a JSON copy or **Save plan** for the current workspace. It supports planning and documenting VAPT engagements. It does not perform penetration tests. Use `cybrew plan` and `cybrew mindmap` to read saved documents. Workspace report downloads exclude these documents and raw SIEM events.

**Appearance** in the top bar follows the system by default. Choose Light or Dark to override it across workspaces. The logo respects reduced-motion preferences.
