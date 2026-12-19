# AEGIS — Agentic Email Guarding & Isolation System

A semi-autonomous **Security Operations Centre (SOC)** that defends against **email phishing**.
AEGIS combines the **Wazuh** SIEM with a **Google Gemini** LLM acting as a Tier-3 SOC analyst,
enriches alerts with **VirusTotal** threat intelligence, alerts out-of-band to **Discord**, and
carries out **automated containment** (network isolation or process termination) through a
custom order-dispatch layer.

Slides with demo: https://canva.link/v7d4lkjdm2435wq

> **Detect → enrich → AI decision → automated containment → auto-recover.**
> Built as a three-VM lab; the attack scenario is a phishing email delivering a malicious
> Office document (Follina, CVE-2022-30190) or a malware attachment.

*Lab project. Everything here is designed for an isolated, host-only virtual network. Do not
point the attack scripts at systems you do not own.*

---

## Table of contents
1. [Why this project](#why-this-project)
2. [Architecture](#architecture)
3. [Lab environment](#lab-environment)
4. [Security layers](#security-layers)
5. [How it works: the three test cases](#how-it-works-the-three-test-cases)
6. [Detection rules](#detection-rules)
7. [Repository structure](#repository-structure)
8. [Getting started](#getting-started)
9. [Running the demo](#running-the-demo)
10. [Design decisions](#design-decisions)
11. [Lessons learned](#lessons-learned)
12. [Limitations and future work](#limitations-and-future-work)
13. [Credits](#credits)

---

## Why this project
Phishing is the most common way ransomware gets in. The scenario is inspired by the Toppan Next
Tech (TNT) ransomware incident, where the entry vector was a malicious email. Traditional
antivirus only catches *known* signatures, and a human analyst is often too slow once a payload is
executed. AEGIS explores a layered answer:

- **Known threats** are caught by a signature scanner (ClamAV) on the mail server.
- **Unknown / fileless threats** are caught by a behavioural rule on Sysmon data, with no signature needed.
- An **LLM analyst** reviews each high-severity alert, checks threat intelligence, and chooses a
  proportionate response.
- **Automated containment** enforces the decision on the endpoint and clears itself afterwards.
- **Backups** (Duplicati) remain as the last line of defence if everything else fails.

## Architecture

```mermaid
flowchart LR
    K["Kali attacker<br/>swaks + EICAR / macro doc"] -->|"SMTP 25"| H["hMailServer<br/>(Windows victim)"]
    H -->|"external scanner"| C["ClamAV<br/>clamscan.log"]
    C --> A["Wazuh Agent 001"]
    S["Sysmon<br/>EID 1 / EID 11"] --> A
    H -->|"SMTP log"| A
    A -->|"TCP 1514"| M["Wazuh Manager<br/>decoders + rules"]
    M -->|"level 12+"| D["custom-discord<br/>Discord alerts"]
    M -->|"level 12+"| G["custom-gemini<br/>VirusTotal + Gemini"]
    G -->|"verdict JSON"| V["gemini-verdicts.json"]
    V -->|"re-ingested as a log source"| M
    M -->|"rules 100050 / 100060 / 100070"| R["soar-relay.sh"]
    R -->|"order JSON"| O["HTTP :8080<br/>/var/soar/orders"]
    W["SOAR-Watcher<br/>(Windows, polls every 5 s)"] -->|"GET current.json"| O
    W -->|"isolate / kill PID"| E["Windows endpoint"]
```

A process diagram image can also be placed at `docs/aegis_flow_diagram.png`.

## Lab environment
Three VMs on a host-only network (`192.168.213.0/24`):

| Role | OS | IP | Key components |
|------|----|----|----------------|
| **Attacker** | Kali Linux | 192.168.213.130 | `swaks` (sends phishing email), EICAR test file |
| **Victim endpoint** | Windows 11 | 192.168.213.132 | hMailServer, ClamAV, Avast, Sysmon, Duplicati, Wazuh Agent (ID 001), SOAR-Watcher |
| **SOC / Manager** | Ubuntu Server 24.04 | 192.168.213.133 | Wazuh Manager, custom rules/decoders, `custom-gemini`, `custom-discord`, `soar-relay`, SOAR HTTP order endpoint |

- Internal mail domain: `tnt-internal.local`; victim mailbox: `finance@tnt-internal.local`.
- Agent auto-enrolment is **disabled** so the agent only ever uses one static key (prevents
  duplicate-registration flapping, see [Lessons learned](#lessons-learned)).

## Security layers

| Layer | Tool | Role |
|-------|------|------|
| Primary security tool | **ClamAV** | Server-side scan of every inbound attachment via hMailServer |
| Secondary security tool | **Avast Antivirus** | Endpoint Web Shield + File Shield (real-time URL and download blocking) |
| Enhancement: incident response | **AI-integrated Wazuh** (Gemini + VirusTotal + Discord + SOAR) | Detection, AI triage, alerting, automated containment |
| Enhancement: resilience | **Duplicati** | Scheduled encrypted incremental backups (ransomware recovery) |
| Enhancement: unknown threats | **Sysmon behavioural rule** | Catches Office-spawns-interpreter (Follina technique) with no signature |

## How it works: the three test cases

### Test Case 1: signature path (phishing to autonomous AI isolation)
1. Kali sends an email with an EICAR attachment (`test_invoice.exe`) to `finance@tnt-internal.local`.
2. hMailServer passes the attachment to **ClamAV**; the detection is written to `C:\ClamAV\clamscan.log`.
3. The **Wazuh agent** forwards the log to the manager; decoder `clamscan-windows` extracts the file and signature.
4. **Rule 100070** (level 12, MITRE T1566.001) fires.
5. The level-12 alert triggers two integrations:
   - `custom-discord` posts **Discord alert #1** (detection).
   - `custom-gemini` extracts the SHA256 (when present), looks it up on **VirusTotal**, and sends the enriched alert to **Gemini**, which returns `ISOLATE_ENDPOINT`. The verdict is appended to `gemini-verdicts.json`.
6. The manager **re-ingests** that file; **rule 100050** fires and posts **Discord alert #2** (AI verdict and reasoning).
7. Rules 100050/100070 trigger the server-side active response `soar-relay.sh`, which writes a containment **order** to `/var/soar/orders/current.json` (served over HTTP on port 8080).
8. The **SOAR-Watcher** on the victim polls that endpoint every 5 seconds, applies two Windows Firewall rules (**block all inbound** and **block outbound to the attacker IP only**), and **auto-clears after 300 s**. The management channel to the Wazuh manager is deliberately left open.

Because rule 100070 itself also triggers containment, a ClamAV detection is isolated even if the
Gemini API is down or rate-limited.

### Test Case 2: behavioural path (unknown threat, Follina to kill process)
1. A macro-enabled Word document is opened on the victim; `WINWORD.EXE` spawns `powershell.exe`. This is the Follina technique. It is fileless, so ClamAV raises nothing.
2. **Sysmon** logs the process creation (Event ID 1) with parent/child images and SHA256.
3. **Rule 100100** (level 14, MITRE T1203/T1218) fires: an Office parent spawned a script interpreter.
4. `custom-gemini` enriches with VirusTotal (clean, 0 detections) and Gemini applies **graduated response**, returning `KILL_PROCESS` with the offending PID.
5. **Rule 100060** fires, alerts Discord, and `soar-relay.sh` writes a `KILL_PROCESS` order.
6. The SOAR-Watcher runs `Stop-Process` on that single PID, behind a protected-process guard.

> Follina is patched on current Windows 11, so the classic exploit will not auto-detonate. AEGIS
> detects the **technique** (an Office process launching an interpreter), which works whatever the
> patch level. A macro-enabled document is used to reproduce the same process chain reliably.

### Test Case 3: sender spoofing
1. Kali sends an email forging an internal sender (`hr@tnt-internal.local`) from the external host `192.168.213.130`.
2. The hMailServer SMTP log is forwarded by the agent; decoder `spoof-detect` extracts the source IP and sender domain.
3. **Rule 100110** (level 12, MITRE T1566) fires on the internal-domain-from-external-host mismatch.

## Detection rules
Defined in [`manager/rules/local_rules.xml`](manager/rules/local_rules.xml):

| Rule ID | Level | Fires on | Purpose / MITRE |
|---------|-------|----------|-----------------|
| 100070 | 12 | ClamAV signature (`clamscan-windows` decoder) | AV detection, T1566.001 |
| 100100 | 14 | Sysmon EID 1: Office parent spawns an interpreter | Behavioural / Follina, T1203 + T1218 |
| 100110 | 12 | `spoof-detect`: internal domain from external IP | Sender spoofing, T1566 |
| 100050 | 12 | JSON verdict `ai_action = ISOLATE_ENDPOINT` | AI-ordered isolation |
| 100060 | 12 | JSON verdict `ai_action = KILL_PROCESS` | AI-ordered process kill |
| 100300 to 100305 | 2 | Known-benign Sysmon noise (svchost, PSScriptPolicyTest, sdbinst, trusted-location installers, default EID 11 rule) | Noise suppression: protects AI quota and prevents false-positive containment |

Decoders (`clamscan-windows`, `spoof-detect`) are in [`manager/decoders/local_decoder.xml`](manager/decoders/local_decoder.xml).

## Repository structure
```
AEGIS/
├── README.md
├── .gitignore
├── attacker-kali/
│   └── send-phishing.sh            # swaks commands for test cases 1-3
├── manager/                        # Ubuntu Wazuh Manager
│   ├── ossec.conf                  # full config, secrets masked
│   ├── decoders/local_decoder.xml
│   ├── rules/local_rules.xml
│   ├── integrations/
│   │   ├── custom-gemini           # VirusTotal enrichment + Gemini triage + verdict log
│   │   └── custom-discord          # colour-coded Discord embeds
│   ├── soar-relay.sh               # server-side active response: alert -> order JSON
│   ├── soar-http.service           # systemd unit serving the order endpoint
│   └── soar-secrets.example.json   # placeholder for the VirusTotal key
├── agent-windows/                  # Windows 11 victim
│   ├── soar-watcher.ps1            # polls orders, enforces isolate / kill
│   ├── register-watcher-task.ps1   # registers the SYSTEM startup scheduled task
│   ├── SOAR-Watcher-task.xml       # exported task definition (reference)
│   ├── ossec.conf                  # agent config: log sources, enrolment disabled
│   ├── sysmon/sysmonconfig.xml
│   └── legacy/                     # original native active-response scripts (superseded)
└── docs/
    ├── architecture.md
    ├── setup-guide.md
    └── screenshots/
```

## Getting started
The full build order and commands are in [`docs/setup-guide.md`](docs/setup-guide.md). In short:

1. Install the Wazuh manager (Ubuntu) and agent (Windows); disable agent auto-enrolment.
2. Install Sysmon with `sysmonconfig.xml`; add the Sysmon, ClamAV and hMailServer log sources to the agent.
3. Install ClamAV and wire it as hMailServer's external virus scanner.
4. Add the decoders and rules; validate with `wazuh-analysisd -t`; restart the manager.
5. Add `custom-gemini` and `custom-discord` as level-12 integrations; put the VirusTotal key in `soar-secrets.json`.
6. Deploy `soar-relay.sh` and the `soar-http` service; add the `<command>` / `<active-response>` blocks.
7. Deploy `soar-watcher.ps1` and register the `SOAR-Watcher` task with `register-watcher-task.ps1`.
8. Install Avast and Duplicati.

### Secrets
Three secrets are required and **none are stored in this repository**:

| Secret | Where it goes |
|--------|---------------|
| Gemini API key | `<api_key>` in the `custom-gemini` `<integration>` block of the manager `ossec.conf` |
| Discord webhook URL | `<hook_url>` in the `custom-discord` `<integration>` block of the manager `ossec.conf` |
| VirusTotal API key | `/var/ossec/etc/soar-secrets.json` (copy `manager/soar-secrets.example.json`, `chmod 640`, `root:wazuh`) |

The committed `ossec.conf` files contain placeholders (`YOUR_GEMINI_API_KEY`,
`YOUR_DISCORD_WEBHOOK_URL`). Replace them on your own machines only.

## Running the demo
On the Kali VM:

```bash
./attacker-kali/send-phishing.sh tc1   # EICAR attachment -> ClamAV -> AI isolation
./attacker-kali/send-phishing.sh tc3   # spoofed internal sender -> rule 100110
DOCM=/path/to/macro.docm ./attacker-kali/send-phishing.sh tc2   # Follina-style behaviour -> kill process
```

The macro-enabled document used for test case 2 is intentionally **not** included in the repo.
Any document whose macro launches `powershell.exe` from `WINWORD.EXE` reproduces the process chain.

Watch the results in: the Wazuh dashboard, the two Discord alerts, `/var/ossec/logs/ar-relay.log`
on the manager, and `C:\wazuh-isolate.log` on the victim.

## Design decisions
- **Agentic SOC:** an LLM makes real containment decisions (isolate / kill / ignore), not just alerts.
- **Graduated response:** Gemini picks `KILL_PROCESS` for a single suspicious process and `ISOLATE_ENDPOINT` for confirmed or spreading compromise.
- **Unknown-threat coverage:** rule 100100 catches Office-to-interpreter behaviour even when VirusTotal reports 0 detections.
- **Fail-safe autonomy:** if the AI is unreachable, rate-limited, or returns an unparseable answer, `custom-gemini` logs the error and returns `IGNORE`. Signature detection and alerting keep working, and rule 100070 still triggers isolation on its own.
- **Noise suppression at the SIEM layer:** benign Sysmon noise is down-ranked to level 2 by rules, instead of narrowing what the AI inspects. This saves API quota and avoids false-positive containment without blinding the AI to unknown activity.
- **Loop guard:** rules 100050 and 100060 are the integration's own output and are excluded from AI re-analysis.
- **Order-dispatch and polling instead of native active response:** `soar-relay.sh` writes a declarative order, and the endpoint pulls it. This replaced Wazuh's native Windows active response, which queued commands unreliably. It also survives isolation, because the management channel is deliberately preserved.
- **Safety rails:** the watcher refuses to kill protected system processes (and itself), and isolation never blocks the path to the manager.

## Lessons learned
Hard-won debugging notes from building the original native active-response approach:

1. **Log file-lock deadlock.** The agent monitors `active-responses.log`. A response script writing to the same file can die silently on the first write. Log to a separate, unmonitored file (`C:\wazuh-isolate.log`) and run the `netsh` commands before any logging.
2. **Isolation must not cut the manager link.** A Windows Firewall block rule overrides an allow rule, so "block all outbound, allow manager" fails. Block inbound and block outbound only to the attacker IP.
3. **Windows active responses must be `.cmd` or `.exe`.** Use a thin `.cmd` wrapper around PowerShell.
4. **Read piped stdin with `[Console]::In.ReadToEnd()`**, not `$input`, which can deadlock on the inherited pipe handle.
5. **Handle the `add` / `delete` lifecycle**, or isolations never clear.
6. **IP-bind the agent key and disable auto-enrolment** to avoid duplicate-registration flapping, which makes the manager queue responses instead of dispatching them.
7. **`<location>local</location>` means the manager**, not the reporting agent. Use `defined-agent` to run on an endpoint.
8. **The `agents_disconnection_time` grace window (default 10 m)** hides a stopped agent. Check `ss -tnp | grep :1514` for the live connection state.
9. **Manager-side and agent-side active-response logs are different files.** Watch the right machine.
10. **Scope the Gemini integration** (level 12+) and suppress benign noise, or routine OS activity drains the free-tier quota.
11. **Gemini recognises EICAR as a harmless test** and returns `IGNORE`. The prompt carries an explicit override so any confirmed AV signature is treated as `ISOLATE_ENDPOINT`.
12. **Follina is patched on modern Windows.** Detect the technique, not the exploit.
13. **Verify script edits saved.** An open editor or `Get-Content -Wait` can lock the file so a rewrite silently fails.
14. **Debug in order:** rule fired (`wazuh-logtest`) → agent genuinely connected → manager dispatched → script works manually → `netsh` commands succeed. Change one thing at a time.

Several of these (1 to 5) motivated the move to the order-dispatch design. The superseded scripts are kept in [`agent-windows/legacy/`](agent-windows/legacy/) for reference.

## Limitations and future work
This is a lab proof of concept, not production software.

- **Unauthenticated order channel.** `/var/soar/orders` is served over plain HTTP on `0.0.0.0:8080` by `python -m http.server` running as root, and the watcher trusts whatever it receives. Anyone who can reach the endpoint can read orders, and a machine-in-the-middle could forge one. *Next step:* HMAC-signed orders or mutual TLS, and an authenticated API in place of `http.server`.
- **Single-slot order file.** `current.json` holds one order at a time, so near-simultaneous alerts overwrite each other within a poll window. *Next step:* an order queue.
- **Isolation timer is in memory.** If the watcher restarts while the endpoint is isolated, the firewall rules are not cleared automatically. *Next step:* persist isolation state to disk and clear on startup.
- **Silent error handling.** The watcher swallows polling exceptions and only logs actions. *Next step:* log failures with rate limiting.
- **Single endpoint.** One agent and one order channel. *Next step:* per-agent orders.
- **LLM judgement is non-deterministic.** Prompt overrides and fail-safe behaviour reduce risk, but a human-in-the-loop approval step (for example Discord buttons) would be sensible before real deployment.
- **Environment-specific rules.** Rule 100110 hard-codes the attacker IP and mail domain, and the lab relaxes hMailServer authentication.

## Credits
- Author: Teng Hang, *Nanyang Polytechnic Digital Forensics and Cybersecurity Year 3 project.*
- Built with [Wazuh](https://wazuh.com), [Google Gemini](https://ai.google.dev), [VirusTotal](https://www.virustotal.com), [ClamAV](https://www.clamav.net), [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon), [hMailServer](https://www.hmailserver.com), [Duplicati](https://duplicati.com), [Discord webhooks](https://discord.com/developers/docs/resources/webhook) and [swaks](https://jetmore.org/john/code/swaks/).
- EICAR is the standard harmless antivirus test string from [eicar.org](https://www.eicar.org).
