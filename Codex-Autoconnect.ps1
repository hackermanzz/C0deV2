# Install the signed-in user's Docker Desktop connector, or remove its registration.
[CmdletBinding()]
param([switch]$Remove)

$ErrorActionPreference = 'Stop'
$user = [Security.Principal.WindowsIdentity]::GetCurrent()
$name = "Code Visualizer - Codex ($($user.User.Value))"
$folder = Join-Path $env:LOCALAPPDATA 'CodeVisualizer\CodexConnector'
$entry = Join-Path $folder 'watch_codex.py'
$task = Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue
if ($task -and !$task.Actions[0].Arguments.Contains('"' + $entry + '"')) {
    throw "A different task already uses the connector's name."
}

if ($Remove) {
    if ($task) {
        Stop-ScheduledTask -InputObject $task
        Unregister-ScheduledTask -InputObject $task -Confirm:$false
    }
    Write-Output "Automatic Codex connection is disabled."
    return
}

$python = (Get-Command pythonw.exe -CommandType Application).Source
$docker = (Get-Command docker.exe -CommandType Application).Source
$arguments = '-B -E -s "{0}" "{1}" "{2}"' -f $entry, $PSScriptRoot, $docker
$action = New-ScheduledTaskAction -Execute $python -Argument $arguments -WorkingDirectory $folder
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user.Name
$principal = New-ScheduledTaskPrincipal -UserId $user.Name -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

# Run an installed copy so checkout edits never change what starts at sign-in.
New-Item -ItemType Directory -Force -Path $folder | Out-Null
if ($task) { Stop-ScheduledTask -InputObject $task }
foreach ($file in 'watch_codex.py', 'connect_codex.py', 'review_protocol.py') {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $folder -Force
}
Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Connect this Code Visualizer project to the signed-in Codex CLI when its Docker Desktop broker runs.' -Force | Out-Null
Start-ScheduledTask -TaskName $name
Write-Output "Automatic Codex connection is enabled for $PSScriptRoot."
