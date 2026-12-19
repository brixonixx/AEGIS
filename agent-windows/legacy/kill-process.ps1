# =====================================================================
# kill-process.ps1 - Wazuh active response: surgical process termination
# The graduated alternative to full isolation (rule 100060).
# =====================================================================

$ErrorActionPreference = "Continue"
$LogFile = "C:\wazuh-killproc.log"

# Never terminate these, whatever the AI says.
$Protected = @("system","idle","wininit","csrss","services","lsass",
               "winlogon","smss","svchost","wazuh-agent","ossec-agent")

$raw = [Console]::In.ReadToEnd()

$command   = ""
$targetPid = ""
$procName  = ""

try {
    $json      = $raw | ConvertFrom-Json
    $command   = $json.command
    $alert     = $json.parameters.alert
    if ($alert.data.process_id) { $targetPid = [string]$alert.data.process_id }
} catch { }

if ([string]::IsNullOrWhiteSpace($command)) {
    if ($raw -match '"command"\s*:\s*"(\w+)"') { $command = $matches[1] }
}

$result = "no action"

if ($command -eq "add" -and $targetPid -match '^\d+$') {

    $proc = Get-Process -Id ([int]$targetPid) -ErrorAction SilentlyContinue

    if ($null -eq $proc) {
        $result = "PID $targetPid not running"
    }
    elseif ($Protected -contains $proc.ProcessName.ToLower()) {
        $result = "REFUSED - $($proc.ProcessName) is protected"
    }
    else {
        $procName = $proc.ProcessName
        Stop-Process -Id ([int]$targetPid) -Force -ErrorAction SilentlyContinue
        $result = "terminated $procName (PID $targetPid)"
    }
}
elseif ($command -eq "delete") {
    $result = "delete phase - process termination is not reversible"
}

$ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
Add-Content -Path $LogFile -Value "$ts KILLPROC command=$command pid=$targetPid $result"