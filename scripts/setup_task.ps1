# Optional: register a daily Windows scheduled task for asset collection.
# Run with:  powershell -ExecutionPolicy Bypass -File setup_task.ps1

$TaskName = 'AuthorizedSRCWorkflow'
$ProjectDir = Split-Path -Parent $PSScriptRoot
$Action = New-ScheduledTaskAction -Execute 'python' -Argument "`"$ProjectDir\monitor.py`" collect --live" -WorkingDirectory $ProjectDir
$Trigger = New-ScheduledTaskTrigger -Daily -At '09:00'
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Description 'Authorized SRC Workflow daily asset collection' -Force
Write-Output "Scheduled task registered: $TaskName"
