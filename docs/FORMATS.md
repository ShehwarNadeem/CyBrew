# Supported evidence formats

CyBrew reads local evidence you are authorized to review. It identifies formats from their content, ignores unrelated fields, and makes no requests to assets or references inside a report. These are selected fields from common formats, not complete implementations of their schemas.

## Input contracts

| Family | Expected data | Interpretation |
| --- | --- | --- |
| [ZAP traditional JSON](https://www.zaproxy.org/docs/desktop/addons/report-generation/report-traditional-json/) · [example](../examples/zap.json) | `site[]`, site host or name, `alerts[]`, risk code and alert title | One observation per instance. Uses method, URI path, and parameter name. URI queries and fragments, full requests, and response bodies are omitted. Codes 3, 2, 1, and 0 map to High, Medium, Low, and Info. |
| [SARIF 2.1](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support) · [example](../examples/code.sarif) | `runs[]`, `tool.driver`, rules and results with plain text | Uses the first physical location, its URI path and start line. Rule-level numeric `security-severity` takes precedence over the result level. Error, warning, note, and none map to High, Medium, Low, and Info. No source files are read. |
| [Trivy JSON](https://trivy.dev/docs/latest/configuration/reporting/) · [example](../examples/trivy.json) | `Results[]` including `Vulnerabilities[]` or failed `Misconfigurations[]` | Uses the artifact or target, package, advisory or check ID, title, severity, and fix guidance. Skips secret values, license results, and passing configuration checks. Unknown severity falls back to Info. |
| [Greenbone / OpenVAS XML](https://docs.greenbone.net/API/) · [example](../examples/greenbone.xml) | Report with `results/result` entries, host, name, numeric severity, port and optional NVT | Reads the test ID, host text, location, and solution. Nested reports and XML namespaces are supported. Encoded report attachments are outside this subset. |
| [Nmap XML](https://nmap.org/book/output-formats-xml-output.html) · [example](../examples/inventory.xml) | `nmaprun` with host elements | Stores the first hostname or address and a summary of open service names. Skips down hosts and ignores scripts. This contributes inventory only. |
| [ModSecurity](https://github.com/owasp-modsecurity/ModSecurity) JSON · [example](../examples/modsecurity.jsonl) | One v3-style `transaction` object or one JSON object per line with `messages[].details.ruleId` | Uses the server address or Host value, rule ID, and message title. Repeated matches for the same rule and asset group into an Info record. The import count includes each matching message. |

For numeric scores, CyBrew uses Critical at 9 or higher, High at 7, Medium at 4, Low above 0, and Info for zero or recognized negative log values. These are display categories, not a recalculation of a scanner's score.

## Saved response headers

[Example header block](../examples/headers.txt) · [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)

Supply one HTTPS HTML response header block and an asset name. An initial HTTP status line is optional. Blank lines terminate parsing. The last occurrence of a repeated header wins. The following five checks produce review suggestions.

1. Presence of an enforced Content-Security-Policy value.
2. A positive max-age in Strict-Transport-Security.
3. The nosniff value in X-Content-Type-Options.
4. An explicit restrictive Referrer-Policy from the supported set.
5. A frame-ancestors directive or an X-Frame-Options value of DENY or SAMEORIGIN.

These checks do not parse full policy semantics, infer redirects, or decide whether a page should allow framing. Different requirements may apply to non-HTML responses. Raw header values are discarded. Omit cookies, tokens, and other sensitive values before pasting.

## Identity and limits

Within each workspace, a finding is keyed by source, asset label, rule, and normalized location. Its visible ID is the first 12 hexadecimal characters of a SHA-256 digest of that tuple. Changing those fields may create a new finding. Matching asset labels link sources. Names and IP addresses are not automatically reconciled. The same host across ports or schemes may be grouped. Distinct scanners can describe the same issue separately.

Reports must be uncompressed UTF-8, up to 10 MiB per file. Custom XML document types and entities are rejected. The standard empty Nmap declaration is accepted. Files are bounded to approximately 20,000 combined assets and observations and 16 million characters of normalized data. Individual titles and labels are shortened to 300 characters, locations to 500, service summaries to 600, and guidance to 1,500. Header blocks are limited to 64 KiB and notes to 2,000 characters.

Check counts against the original file. Some variants can yield zero supported findings. Check the source tool before interpreting missing or grouped observations. Retain originals separately according to your own policy.
