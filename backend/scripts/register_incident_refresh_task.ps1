# Register (or remove) the weekly Windows scheduled task that refreshes the Taiwan incident timeline (ADR-031).
#   Register:  powershell -ExecutionPolicy Bypass -File backend\scripts\register_incident_refresh_task.ps1
#   Remove:    powershell -ExecutionPolicy Bypass -File backend\scripts\register_incident_refresh_task.ps1 -Unregister
# Runs as the current user, only while logged on (no password is stored). Missed runs start when available.
param(
    [switch]$Unregister,
    [string]$Day = "Sunday",
    [string]$At = "10:00"
)
$ErrorActionPreference = "Stop"
$TaskName = "CyberShield-IncidentTimelineRefresh"

if ($Unregister) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Output "removed $TaskName"
    return
}

$backend = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$uv = (Get-Command uv -ErrorAction Stop).Source
$cmd = "& '$uv' run python scripts/incident_refresh_job.py"
$action = New-ScheduledTaskAction -Execute "powershell.exe" `
    -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -Command `"$cmd`"" `
    -WorkingDirectory $backend
$trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek $Day -At $At
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RunOnlyIfNetworkAvailable `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 30) `
    -MultipleInstances IgnoreNew
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal `
    -Description "CyberShield AI: weekly single-page refresh of the ipas-quiz Taiwan incident timeline (operator consent; ADR-031). Log: backend\logs\incident_refresh.log" `
    -Force | Out-Null
Write-Output "registered $TaskName ($Day $At) in $backend"
