# AEGIS architecture

This document describes the components, the data that moves between them, and the reasoning
behind the design. For build steps see [setup-guide.md](setup-guide.md).

## 1. Components

| Component | Host | Responsibility |
|-----------|------|----------------|
| hMailServer | Windows victim | Receives mail over SMTP; hands attachments to ClamAV as its external virus scanner |
| ClamAV | Windows victim | Signature scan of attachments; writes detections to `C:\ClamAV\clamscan.log` |
| Avast | Windows victim | Secondary endpoint protection (Web Shield, File Shield) |
| Sysmon | Windows victim | Process creation (EID 1) and file creation (EID 11) telemetry, SHA256 hashing |
| Wazuh agent (ID 001) | Windows victim | Forwards ClamAV, hMailServer, Sysmon and Windows event channels to the manager |
| Wazuh manager | Ubuntu | Decodes logs, evaluates custom rules, runs integrations and active response |
| `custom-gemini` | Ubuntu | VirusTotal enrichment, Gemini triage, verdict log |
| `custom-discord` | Ubuntu | Out-of-band alerting to a Discord channel |
| `soar-relay.sh` | Ubuntu | Active response: turns an alert into a containment order |
| `soar-http` service | Ubuntu | Serves the current order over HTTP on port 8080 |
| SOAR-Watcher | Windows victim | Polls for orders and enforces them (isolate or kill process) |
| Duplicati | Windows victim | Encrypted incremental backups for disaster recovery |

## 2. Data flow

```
Email -> hMailServer -> ClamAV -> clamscan.log -> Wazuh agent -> manager
       decoder clamscan-windows -> rule 100070 (L12)
            |-> custom-discord  -> Discord alert #1
            |-> custom-gemini   -> VirusTotal + Gemini -> gemini-verdicts.json
                                          |
              manager re-ingests the JSON (localfile, log_format json)
                                          |
                           rule 100050 / 100060 (L12) -> Discord alert #2
                                          |
        rules 100050 / 100060 / 100070 -> soar-relay.sh -> /var/soar/orders/current.json
                                          |
                    HTTP :8080 <- SOAR-Watcher polls every 5 s -> enforce
```

Behavioural and spoofing paths enter the same pipeline at different points:

- **Sysmon EID 1** -> rule 100100 (L14) -> `custom-gemini` -> verdict -> rule 100060 -> `soar-relay.sh` (KILL_PROCESS).
- **hMailServer SMTP log** -> decoder `spoof-detect` -> rule 100110 (L12) -> Discord (and AI triage).

## 3. Message formats

### Verdict record (`/var/ossec/logs/gemini-verdicts.json`)
One JSON object per line, appended by `custom-gemini` and re-ingested by Wazuh:

```json
{
  "integration": "custom-gemini",
  "timestamp": "2026-12-19T10:00:00+00:00",
  "ai_action": "ISOLATE_ENDPOINT",
  "confidence": "HIGH",
  "analysis": "Confirmed antivirus signature on an inbound attachment ...",
  "process_id": "",
  "process_name": "",
  "sha256": "",
  "vt_malicious": "",
  "srcip": "192.168.213.130",
  "agent": "Win1124H2",
  "agent_id": "001",
  "source_rule": "100070"
}
```
`ai_action` is one of `ISOLATE_ENDPOINT`, `KILL_PROCESS`, `IGNORE`. Rules 100050 and 100060
match on this field.

### Containment order (`/var/soar/orders/current.json`)
Written by `soar-relay.sh`:

```json
{"order_id":"1766138400123456789","action":"ISOLATE","srcip":"192.168.213.130",
 "process_id":"","rule":"100070","timeout":300,"ts":"2026-12-19 18:00:00"}
```

| Field | Meaning |
|-------|---------|
| `order_id` | Nanosecond timestamp; the watcher ignores an order it has already processed |
| `action` | `ISOLATE` (rules 100050, 100070) or `KILL_PROCESS` (rule 100060) |
| `srcip` | Attacker IP to block outbound; defaults to the lab attacker if the alert has none |
| `process_id` | PID for `KILL_PROCESS` |
| `rule` | Rule that triggered the order |
| `timeout` | Seconds before an isolation auto-clears (300) |

## 4. Containment behaviour

**Isolate** creates two Windows Firewall rules and removes them after the timeout:

| Rule name | Direction | Effect |
|-----------|-----------|--------|
| `WAZUH-ISOLATE-BLOCK-ALL-IN` | inbound | Blocks all inbound traffic (severs the attacker) |
| `WAZUH-ISOLATE-BLOCK-ATTACKER-OUT` | outbound | Blocks outbound traffic to the attacker IP only |

Outbound traffic to the Wazuh manager is intentionally left alone, so the endpoint stays
managed, keeps reporting, and can still fetch the next order. A firewall *block* rule overrides
an *allow* rule, which is why "block all outbound, then allow the manager" does not work.

**Kill process** validates the PID, refuses to act on the watcher itself or on a protected process
name (`system`, `idle`, `wininit`, `csrss`, `services`, `lsass`, `winlogon`, `smss`, `svchost`,
`wazuh-agent`, `ossec-agent`), then calls `Stop-Process` on that single PID.

## 5. Gemini triage

`custom-gemini` is invoked by `wazuh-integratord` for alerts at level 12 or above. It:

1. Skips alerts from rules 100050/100060 (loop guard).
2. Extracts a SHA256 from the Sysmon `hashes` field and queries VirusTotal (v3 `files/{sha256}`) when a key is configured.
3. Sends a compacted alert plus the VirusTotal result to Gemini with a Tier-3 SOC-analyst prompt that defines the three actions and the graduated-response policy.
4. Applies a mandatory override: any confirmed antivirus signature, including EICAR, must return `ISOLATE_ENDPOINT`.
5. Parses the JSON verdict (with a keyword fallback) and appends it to the verdict log.
6. **Fails safe:** on a 429, network error, empty response or parse failure it logs the problem and writes an `IGNORE` verdict.

Debug output goes to `/var/ossec/logs/gemini-integration.log`, a file Wazuh does not ingest, to
avoid feedback loops.

## 6. Why order-dispatch and polling

The first design used Wazuh's native Windows active response (`<location>defined-agent</location>`
with `isolate.cmd` and `isolate.ps1`). In testing, responses queued unreliably behind agent
synchronisation traffic, and several failure modes (file locks, stdin handling, add/delete
lifecycle) had to be worked around. The final design keeps the *decision* in Wazuh but moves
*delivery* to a simple pull model:

- The manager writes a small declarative order.
- The endpoint pulls it on a fixed interval and enforces it locally.
- Delivery does not depend on the agent control channel, so isolating the endpoint cannot strand a response.

The original scripts remain in `agent-windows/legacy/` as documentation of that approach.

## 7. Trust and safety boundaries

| Concern | Current mitigation | Gap |
|---------|--------------------|-----|
| AI unavailable | Fail-safe `IGNORE`; rule 100070 still isolates on AV signatures | Behavioural kills need the AI |
| AI over-reach | Graduated response; protected-process list; 300 s auto-clear | No human approval step |
| Alert noise | Level-2 suppression rules | Rules are tuned to this lab |
| Order channel | Host-only network | Plain HTTP, unauthenticated, no integrity protection |
| Secrets | Kept out of the repo; `soar-secrets.json` is `root:wazuh` `640` | Gemini key and webhook live in `ossec.conf` |
