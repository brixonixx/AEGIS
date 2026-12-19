# =====================================================================
# isolate.ps1 - Wazuh active response: endpoint network isolation
# =====================================================================
# Design notes (each maps to a hard-won failure mode):
#  * Reads stdin via [Console]::In.ReadToEnd() - $input can deadlock on
#    the inherited pipe handle while the parent agent is running.
#  * Logs to C:\wazuh-isolate.log, NOT active-responses.log, which the
#    agent holds open as a localfile (file-lock deadlock).
#  * netsh runs BEFORE any logging, so containment happens even if
#    logging fails.
#  * Blocks ALL INBOUND (severs the attacker) and outbound ONLY to the
#    attacker IP. Does NOT block all outbound - that would cut the agent
#    off from the manager, and a block rule overrides an allow rule.
#  * Handles both 'add' and 'delete' so isolation auto-clears on timeout.
# =====================================================================

$ErrorActionPreference = "Continue"

$LogFile  = "C:\wazuh-isolate.log"
$RuleIn   = "WAZUH-ISOLATE-BLOCK-ALL-IN"
$RuleOut  = "WAZUH-ISOLATE-BLOCK-ATTACKER-OUT"

# ---------- read the alert piped in by wazuh-execd ----------
$raw = [Console]::In.ReadToEnd()

$command = ""
$srcip   = ""

try {
    $json    = $raw | ConvertFrom-Json
    $command = $json.command
    $alert   = $json.parameters.alert
    if ($alert.data.srcip) { $srcip = [string]$alert.data.srcip }
    elseif ($alert.srcip)  { $srcip = [string]$alert.srcip }
} catch { }

# Fallback if JSON parsing failed for any reason
if ([string]::IsNullOrWhiteSpace($command)) {
    if ($raw -match '"command"\s*:\s*"(\w+)"') { $command = $matches[1] }
}

# ---------- CONTAINMENT FIRST ----------
if ($command -eq "add") {

    netsh advfirewall firewall add rule name="$RuleIn" `
          dir=in action=block enable=yes profile=any | Out-Null

    if ($srcip -match '^\d{1,3}(\.\d{1,3}){3}$') {
        netsh advfirewall firewall add rule name="$RuleOut" `
              dir=out action=block remoteip=$srcip enable=yes profile=any | Out-Null
    }
}
elseif ($command -eq "delete") {

    netsh advfirewall firewall delete rule name="$RuleIn"  | Out-Null
    netsh advfirewall firewall delete rule name="$RuleOut" | Out-Null
}

# ---------- logging last, to a file the agent does not monitor ----------
$ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$note = if ($srcip) { "attacker=$srcip" } else { "no srcip in alert - inbound block only" }
Add-Content -Path $LogFile -Value "$ts ISOLATE command=$command $note"