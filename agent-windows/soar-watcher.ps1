$Endpoint  = "http://192.168.213.133:8080/current.json"
$StateFile = "C:\SOAR\last-order.txt"
$LogFile   = "C:\wazuh-isolate.log"
$RuleIn    = "WAZUH-ISOLATE-BLOCK-ALL-IN"
$RuleOut   = "WAZUH-ISOLATE-BLOCK-ATTACKER-OUT"
$PollSecs  = 5
$Protected = @("system","idle","wininit","csrss","services","lsass","winlogon","smss","svchost","wazuh-agent","ossec-agent")
New-Item -ItemType Directory -Force -Path C:\SOAR | Out-Null
if (-not (Test-Path $StateFile)) { Set-Content $StateFile "none" }
function Write-Log($msg) { Add-Content -Path $LogFile -Value ("{0} {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg) }
function Invoke-Isolate($srcip) {
    netsh advfirewall firewall delete rule name="$RuleIn"  2>$null | Out-Null
    netsh advfirewall firewall delete rule name="$RuleOut" 2>$null | Out-Null
    netsh advfirewall firewall add rule name="$RuleIn" dir=in action=block enable=yes profile=any | Out-Null
    if ($srcip -match '^\d{1,3}(\.\d{1,3}){3}$') {
        netsh advfirewall firewall add rule name="$RuleOut" dir=out action=block remoteip=$srcip enable=yes profile=any | Out-Null
    }
}
function Clear-Isolate {
    netsh advfirewall firewall delete rule name="$RuleIn"  2>$null | Out-Null
    netsh advfirewall firewall delete rule name="$RuleOut" 2>$null | Out-Null
}
function Invoke-KillProcess($targetPid) {
    if ($targetPid -notmatch '^\d+$') { return "no valid PID in order" }
    if ([int]$targetPid -eq $PID) { return "REFUSED - watcher self-protection" }
    $proc = Get-Process -Id ([int]$targetPid) -ErrorAction SilentlyContinue
    if ($null -eq $proc) { return "PID $targetPid not running" }
    if ($Protected -contains $proc.ProcessName.ToLower()) { return "REFUSED - $($proc.ProcessName) is protected" }
    $name = $proc.ProcessName
    Stop-Process -Id ([int]$targetPid) -Force -ErrorAction SilentlyContinue
    return "terminated $name (PID $targetPid)"
}
Write-Log "WATCHER started, polling $Endpoint every ${PollSecs}s"
$isolatedAt = $null; $isolTimeout = 300
while ($true) {
    try {
        $order = Invoke-RestMethod -Uri $Endpoint -TimeoutSec 5
        $last  = Get-Content $StateFile -ErrorAction SilentlyContinue
        if ($order.order_id -and $order.order_id -ne $last) {
            switch ($order.action) {
                "ISOLATE" {
                    Invoke-Isolate $order.srcip; Set-Content $StateFile $order.order_id; $isolatedAt = Get-Date
                    if ($order.timeout) { $isolTimeout = [int]$order.timeout }
                    Write-Log ("ISOLATE command=add rule={0} attacker={1} order={2}" -f $order.rule, $order.srcip, $order.order_id)
                }
                "KILL_PROCESS" {
                    $result = Invoke-KillProcess $order.process_id; Set-Content $StateFile $order.order_id
                    Write-Log ("KILLPROC rule={0} pid={1} {2} order={3}" -f $order.rule, $order.process_id, $result, $order.order_id)
                }
                default { Set-Content $StateFile $order.order_id }
            }
        }
    } catch { }
    if ($isolatedAt -and ((Get-Date) - $isolatedAt).TotalSeconds -ge $isolTimeout) {
        Clear-Isolate; Write-Log "ISOLATE command=delete auto-clear after ${isolTimeout}s"; $isolatedAt = $null
    }
    Start-Sleep -Seconds $PollSecs
}
