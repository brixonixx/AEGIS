#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Registers the AEGIS SOAR-Watcher as an always-on scheduled task (SYSTEM, at startup).

.DESCRIPTION
  Run once on the Windows victim after copying soar-watcher.ps1 to C:\SOAR\.
  Equivalent to the exported SOAR-Watcher-task.xml, but built with cmdlets so it
  does not depend on XML encoding. Safe to re-run (-Force replaces the task).
#>
$ScriptPath = "C:\SOAR\soar-watcher.ps1"
$TaskName   = "SOAR-Watcher"

if (-not (Test-Path $ScriptPath)) {
    throw "Watcher script not found at $ScriptPath - copy soar-watcher.ps1 there first."
}

$action    = New-ScheduledTaskAction -Execute "PowerShell.exe" `
             -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$ScriptPath`""
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet `
             -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
             -ExecutionTimeLimit ([TimeSpan]::Zero) `
             -MultipleInstances IgnoreNew `
             -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Force | Out-Null

Start-ScheduledTask -TaskName $TaskName
Write-Host "Registered and started scheduled task '$TaskName'."
Get-ScheduledTask -TaskName $TaskName | Select-Object TaskName, State
