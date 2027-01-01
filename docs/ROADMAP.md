# CyBrew development plan

Created and maintained by [Muhammad Shehwar Nadeem](https://github.com/ShehwarNadeem).

## 0.1 · Establish the workbench

1. Normalize saved reports in one offline engine. Keep provenance, stable identities, and analyst decisions in a local SQLite database.
2. Expose the same data through a scriptable CLI and a local browser interface. Support Windows, macOS, Kali, and other Linux distributions.
3. Link sources, assets, and findings in an interactive map. Add status changes, notes, report exports, response header checks, and file integrity verification.
4. Check the package, interfaces, and data boundaries with fictional fixtures. Publish installation instructions, examples, and contribution guidance.

## Next milestones

- **0.2 · Evidence quality** — Preview imported fields, compare two imports, flag regressions, and let analysts merge asset aliases. Add more passive WAF log and dependency report formats based on redacted fixtures.
- **0.3 · Case management** — Add custom investigation links, assignees, review dates, and project-level redaction policies for sharing reports.
- **0.4 · Distribution** — Evaluate signed desktop installers and test them on clean machines including Kali. Keep the CLI usable on headless systems.

These are goals, not release dates. CyBrew focuses on defensive analysis of local evidence. Changes that introduce active probing, credential attacks, exploitation, or automatic uploads fall outside this roadmap.
