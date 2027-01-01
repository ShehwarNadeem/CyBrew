# CyBrew SIEM and agent guide

CyBrew 0.2 includes a small, open-source event collector. Enroll a device, submit selected system or application events, and review alerts from the **SIEM events** page. Agents only send data. The collector cannot run commands on them.

## Try the complete workflow on one computer

1. Launch `cybrew gui --port 8877`. In a source checkout, use `python -m cybrew` in place of `cybrew`. For the portable application, use `python CyBrew.pyz`. Choose **My workspace** or create a workspace. Atlas Lab does not accept real events.
2. Select **SIEM events → Enroll agent**. Choose a unique name such as `Training-01`. Copy the one-time token privately and close the dialog. A token is tied to a single device name and workspace. CyBrew stores only a digest. Do not paste it into chat, a script, or a public issue.
3. In a second terminal, supply the token to the agent using an environment variable. The examples below use a hidden prompt and the fictional [events.jsonl](../examples/events.jsonl) in the source checkout.

### PowerShell

```powershell
$private = Read-Host "Agent token" -AsSecureString
$env:CYBREW_AGENT_TOKEN = [System.Net.NetworkCredential]::new("", $private).Password
py -3 -m cybrew agent http://127.0.0.1:8877 --file examples/events.jsonl
Remove-Item Env:CYBREW_AGENT_TOKEN
```

### Bash

```sh
read -rs -p 'Agent token: ' CYBREW_AGENT_TOKEN
export CYBREW_AGENT_TOKEN
python3 -m cybrew agent http://127.0.0.1:8877 --file examples/events.jsonl
unset CYBREW_AGENT_TOKEN
```

4. Expect three accepted events. Send the same file again with the same token to see three duplicates. The page polls every ten seconds while visible. Click Refresh to update immediately.
5. Filter by severity, device, message, source, or review state. Open an event to acknowledge it or **Create finding**. Promotion copies the event summary into your findings and reports. Raw event history stays separate from standard report exports. **Export page** downloads the current event page.
6. Click **Revoke** to stop future writes from that token. Previously received events remain. Issue a new token under a different agent name when rotating devices.

The GUI accepts events while the corresponding account or guest session is active. For ongoing collection use the separate collector with `cybrew --user NAME collector` and the options below.

For CLI enrollment use `cybrew -w Training enroll Laptop`. Its output contains the token, so use a private terminal. Use `cybrew -w Training events --pending`, `cybrew -w Training review 42 --promote`, or `cybrew -w Training revoke AGENT_ID` with identifiers from your workspace. The workspace must exist before enrollment.

## Collect real logs

Review the scope, the content of the log source, and the receiving workspace before enabling real collection. Logs can contain private data. The agent is a foreground process and requires explicit startup.

```sh
cybrew agent http://127.0.0.1:8877 --system
cybrew agent http://127.0.0.1:8877 --system --follow --interval 30
cybrew agent http://127.0.0.1:8877 --file selected-events.jsonl --follow
```

| Input | What the agent reads |
| --- | --- |
| Windows | Metadata for up to 30 recent System and 30 Defender Operational events via wevtutil. Includes provider, event ID, time and category. Defender event IDs 1116 and 1117 are highlighted for review. |
| Linux and Kali | Up to 50 recent journal entries through journalctl. Uses timestamp, priority, source and the first 800 characters of each message. Requires a readable systemd journal. |
| macOS | Up to 50 recent unified log errors and faults from the last minute through the system log command. The message is limited to 800 characters. |
| Selected JSONL file | Reads from the beginning. Follow mode waits for complete newline-terminated records and checks for rotation and truncation. Use at most 8,192 bytes per line. |

Only select data authorized for forwarding. The agent sends a normalized set of fields. Sensitive values inside messages are not redacted automatically. The environment token is a credential. Use an appropriate local secret manager for longer deployments.

## Dedicated collector and HTTPS

The local GUI supports `POST /v1/events` on its loopback port. A separate collector can stay running while the GUI is closed. Run it under the same OS account with the same `CYBREW_HOME` as the GUI. Use different ports for the two processes.

```sh
cybrew collector --port 8877
```

For other machines, bind the **collector only** to an approved private interface using a certificate and matching key. Replace these documentation-only addresses and paths with your own. Use a certificate valid for the collector name and restrict access to trusted agents.

```sh
cybrew collector --bind 192.0.2.10 --port 9443 --cert server-chain.pem --key server-key.pem
cybrew agent https://collector.example.test:9443 --ca organization-ca.pem --file selected-events.jsonl --follow
```

The dedicated server exposes only event submission. Remote clients require verified HTTPS. Omit `--ca` if the system trust store already contains the issuer. Certificate errors stop delivery. There is no insecure bypass. Protect the server key with OS permissions. Do not expose the GUI, publish the collector on the public internet, or run collection as an administrator merely to expand visibility.

## Event API

Use an HTTP POST to `/v1/events` with a JSON body, `Content-Type: application/json`, and `Authorization: Bearer TOKEN` using the agent's actual token. This is a machine endpoint and rejects browser Origin headers. The server chooses the workspace and agent from the token.

```json
{
  "events": [
    {
      "id": "backup-100",
      "time": "2027-01-01T10:15:00Z",
      "source": "Backup",
      "severity": "Medium",
      "message": "Fictional backup job delayed"
    }
  ]
}
```

- Provide a non-empty `message`. Use Critical, High, Medium, Low, or Info. The defaults are Info and source Agent. Include a timezone if supplying `time`. Received time is the fallback.
- Supply a stable unique `id` per event. The collector uses a digest of normalized fields when no ID is supplied. Identical messages without distinct times or IDs can collapse together. IDs, source names, and messages are limited to 128, 80, and 1,000 characters respectively.
- Send 1–100 events per request and at most 256 KiB. The Python agent batches up to 25 at a time. A successful response contains `accepted` and `duplicates`. Invalid batches are rejected atomically.
- HTTP 400 means the payload was invalid, 401 indicates missing or revoked credentials, 413 indicates a size issue, and 503 indicates storage pressure.
- The newest 5,000 events per workspace are retained. The page flags groups of at least three unreviewed High or Critical events received from the same agent and source in ten minutes. Severity is based on input or OS log level. A flagged group requires analyst review.

### Operational limits

This is a lightweight collector for controlled environments. It has no durable forwarding spool, automatic service installation, guaranteed delivery, or immutable log storage. Busy native streams can outpace polling. A failed send stops the foreground agent. Restore connectivity and restart it. File replay deduplicates only while earlier IDs are retained. Use a dedicated log retention system if you require lossless auditing.
