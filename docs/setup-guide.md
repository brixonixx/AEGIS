# AEGIS setup guide

Build order for a reproducible lab. Each step ends with a check; confirm it before moving on.
Commands run on the machine named in the heading.

Run the manager commands from a clone of this repository (`git clone` it onto each VM, or copy the folders across).

Lab addresses used throughout: manager `192.168.213.133`, Windows victim `192.168.213.132`,
Kali attacker `192.168.213.130`. Adjust them if your network differs (and update the hard-coded
values listed in [Customising](#customising)).

---

## 1. Wazuh manager (Ubuntu 24.04)
Install the Wazuh manager, indexer and dashboard following the official Wazuh documentation for your version.

**Check:** `sudo systemctl status wazuh-manager` is `active (running)`.

## 2. Wazuh agent (Windows 11)
1. Install the Wazuh agent and register it with the manager. Note its ID (`001`).
2. Bind the key to the agent's IP rather than `any`, and disable auto-enrolment so only one static key is ever used. In the agent `ossec.conf`:

```xml
<enrollment>
  <enabled>no</enabled>
  <manager_address>MANAGER_IP</manager_address>
</enrollment>
```

**Check (manager):** `sudo /var/ossec/bin/agent_control -l` shows agent 001 as `Active`, and
`sudo ss -tnp | grep :1514` shows a single connection from the victim.

## 3. Sysmon (Windows)
```powershell
# From a folder containing Sysmon64.exe and the repo's sysmonconfig.xml
.\Sysmon64.exe -accepteula -i sysmonconfig.xml
```
The config logs all process creations (EID 1, SHA256 hashes) and file creations only under
`\Downloads\`, `\AppData\Local\Temp\` and `\Content.Outlook\`. Filtering of noise happens in Wazuh rules, so the
AI still sees unknown activity.

**Check:** Event Viewer shows `Microsoft-Windows-Sysmon/Operational` events.

## 4. Agent log sources (Windows)
Add these `<localfile>` entries to the agent `ossec.conf` (see `agent-windows/ossec.conf`), then restart the agent:

```xml
<localfile><location>Microsoft-Windows-Sysmon/Operational</location><log_format>eventchannel</log_format></localfile>
<localfile><location>C:\ClamAV\clamscan.log</location><log_format>syslog</log_format></localfile>
<localfile><location>C:\Program Files (x86)\hMailServer\Logs\hmailserver_*.log</location><log_format>syslog</log_format></localfile>
```
Also keep the Application, Security and System eventchannel entries.

```powershell
Restart-Service -Name WazuhSvc
```

## 5. hMailServer and ClamAV (Windows)
1. Install hMailServer; create the domain `tnt-internal.local` and mailbox `finance@tnt-internal.local`. For the lab, relax SMTP authentication so Kali can deliver mail (external-to-local and local-to-local auth off). **Never do this on a real mail server.**
2. Install ClamAV into `C:\ClamAV\` and update signatures with `freshclam`.
3. In hMailServer, enable the external virus scanner with a command like:

```
C:\ClamAV\clamscan.exe -i --no-summary --phishing-sigs=yes --log=C:\ClamAV\clamscan.log "%FILE%"
```
Set the detection return value to the exit code ClamAV uses for an infection (`1`) and enable "delete the email" or "block" as you prefer.

**Check:** send a test mail with the EICAR string attached; `C:\ClamAV\clamscan.log` gains a line ending in `FOUND`.

## 6. Decoders and rules (manager)
```bash
sudo cp /var/ossec/etc/decoders/local_decoder.xml /var/ossec/etc/decoders/local_decoder.xml.bak
sudo cp /var/ossec/etc/rules/local_rules.xml     /var/ossec/etc/rules/local_rules.xml.bak

sudo cp manager/decoders/local_decoder.xml /var/ossec/etc/decoders/local_decoder.xml
sudo cp manager/rules/local_rules.xml      /var/ossec/etc/rules/local_rules.xml
sudo chown root:wazuh /var/ossec/etc/decoders/local_decoder.xml /var/ossec/etc/rules/local_rules.xml
sudo chmod 660 /var/ossec/etc/decoders/local_decoder.xml /var/ossec/etc/rules/local_rules.xml

sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager
```

**Check:** feed a sample log to `sudo /var/ossec/bin/wazuh-logtest` and confirm rule 100070 fires:

```
C:\hMailServer\Data\attach\invoice.exe: Win.Test.EICAR_HDB-1 FOUND
```

## 7. Integrations (manager)
```bash
sudo cp manager/integrations/custom-gemini manager/integrations/custom-discord /var/ossec/integrations/
sudo chown root:wazuh /var/ossec/integrations/custom-gemini /var/ossec/integrations/custom-discord
sudo chmod 750        /var/ossec/integrations/custom-gemini /var/ossec/integrations/custom-discord
```

Create the VirusTotal secrets file (never commit this):

```bash
sudo cp manager/soar-secrets.example.json /var/ossec/etc/soar-secrets.json
sudo nano /var/ossec/etc/soar-secrets.json      # paste your VirusTotal key
sudo chown root:wazuh /var/ossec/etc/soar-secrets.json
sudo chmod 640        /var/ossec/etc/soar-secrets.json
```

Add the integration blocks to `/var/ossec/etc/ossec.conf` (see `manager/ossec.conf`) with your own key and webhook:

```xml
<integration>
  <name>custom-gemini</name>
  <level>12</level>
  <api_key>YOUR_GEMINI_API_KEY</api_key>
  <alert_format>json</alert_format>
</integration>

<integration>
  <name>custom-discord</name>
  <hook_url>YOUR_DISCORD_WEBHOOK_URL</hook_url>
  <level>12</level>
  <alert_format>json</alert_format>
</integration>
```

Re-ingest the verdict log (inside the trailing `<ossec_config>` block):

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/ossec/logs/gemini-verdicts.json</location>
</localfile>
```

Create the verdict file so Wazuh can start monitoring it, then restart:

```bash
sudo touch /var/ossec/logs/gemini-verdicts.json
sudo systemctl restart wazuh-manager
```

Before demoing, confirm your Gemini quota with a direct call (use your own key in an environment variable; do not paste it into shared terminals):

```bash
curl -s -H 'Content-Type: application/json' \
  -d '{"contents":[{"parts":[{"text":"ping"}]}]}' \
  "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent?key=$GEMINI_API_KEY"
```

**Check:** trigger a level-12 alert, then read `/var/ossec/logs/gemini-integration.log` and
`/var/ossec/logs/discord-integration.log`. A Discord message should arrive and a line should be appended to
`gemini-verdicts.json`. If the log shows a permission error writing the verdict file, adjust its ownership.

## 8. SOAR relay and order endpoint (manager)
```bash
sudo mkdir -p /var/soar/orders
sudo chmod 755 /var/soar /var/soar/orders
echo '{}' | sudo tee /var/soar/orders/current.json > /dev/null
sudo chmod 644 /var/soar/orders/current.json

sudo cp manager/soar-relay.sh /var/ossec/active-response/bin/soar-relay.sh
sudo chown root:wazuh /var/ossec/active-response/bin/soar-relay.sh
sudo chmod 750        /var/ossec/active-response/bin/soar-relay.sh

sudo cp manager/soar-http.service /etc/systemd/system/soar-http.service
sudo systemctl daemon-reload
sudo systemctl enable --now soar-http
```

Add the active-response blocks to the manager `ossec.conf`:

```xml
<command>
  <name>soar-relay</name>
  <executable>soar-relay.sh</executable>
  <timeout_allowed>no</timeout_allowed>
</command>

<active-response>
  <command>soar-relay</command>
  <location>server</location>
  <rules_id>100050,100060,100070</rules_id>
</active-response>
```
Restart the manager. If `ufw` is active, allow only the victim to reach the endpoint:

```bash
sudo ufw allow from 192.168.213.132 to any port 8080 proto tcp
```

**Check (Windows):** `Invoke-RestMethod http://192.168.213.133:8080/current.json` returns JSON.

> This endpoint is unauthenticated plain HTTP. Keep it on an isolated lab network.
> See the limitations in the README.

## 9. SOAR-Watcher (Windows)
Run in an elevated PowerShell:

```powershell
mkdir C:\SOAR -Force
copy .\agent-windows\soar-watcher.ps1 C:\SOAR\soar-watcher.ps1
.\agent-windows\register-watcher-task.ps1
```
Edit `$Endpoint` at the top of `soar-watcher.ps1` if your manager IP differs.

After any edit to the script, confirm it saved (for example `Select-String -Path C:\SOAR\soar-watcher.ps1 -Pattern 'Endpoint'`) before testing.

**Check:** `Get-ScheduledTask SOAR-Watcher` shows `Running`, and `C:\wazuh-isolate.log` contains `WATCHER started`.

## 10. Avast and Duplicati (Windows)
- Install Avast and keep Web Shield and File Shield on.
- Install Duplicati; schedule encrypted incremental backups of critical directories. Store the encryption passphrase outside the VM and **do not commit Duplicati configuration** (it holds credentials).

---

## Testing each stage
From Kali (`./attacker-kali/send-phishing.sh tc1`, `tc3`, and `tc2` with a macro document):

| Test | Expect |
|------|--------|
| TC1: EICAR attachment | `clamscan.log` line, rule 100070, two Discord alerts, `ISOLATE` order in `ar-relay.log`, firewall rules on the victim, auto-clear after 300 s |
| TC2: macro document | Sysmon EID 1 `WINWORD.EXE` -> `powershell.exe`, rule 100100, `KILL_PROCESS` verdict with PID, rule 100060, the process terminated |
| TC3: spoofed sender | Rule 100110 with the internal domain and source IP `192.168.213.130` |

Verify the isolation rules on the victim:

```powershell
netsh advfirewall firewall show rule name="WAZUH-ISOLATE-BLOCK-ALL-IN"
netsh advfirewall firewall show rule name="WAZUH-ISOLATE-BLOCK-ATTACKER-OUT"
```

## Troubleshooting order
When containment does not happen, check one link at a time rather than changing several things:

1. Did the rule fire? (`wazuh-logtest`, `/var/ossec/logs/alerts/alerts.json`)
2. Did the integration run? (`gemini-integration.log`, `gemini-verdicts.json`)
3. Did the relay write an order? (`/var/ossec/logs/ar-relay.log`, `/var/soar/orders/current.json`)
4. Can the victim reach the endpoint? (`Invoke-RestMethod ...:8080/current.json`)
5. Is the watcher running and logging? (`C:\wazuh-isolate.log`)
6. Did the firewall commands succeed? (`netsh advfirewall firewall show rule ...`)

## Customising
These values are specific to the lab and appear in the repo:

| Value | Where |
|-------|-------|
| `192.168.213.130` (attacker) | `soar-relay.sh` (`ATTACKER_DEFAULT`), rule 100110 `<srcip>` |
| `tnt-internal.local` (mail domain) | rule 100110 |
| `192.168.213.133:8080` (order endpoint) | `soar-watcher.ps1` (`$Endpoint`) |
| `gemini-3.5-flash-lite` (model) | `custom-gemini` (`GEMINI_MODEL`) |
