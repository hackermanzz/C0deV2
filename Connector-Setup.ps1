# Install the signed-in user's workstation connector behind Studio's Connect buttons, or remove it.
# Double-click Install-Connector.cmd instead of running this directly.
[CmdletBinding()]
param([switch]$Remove)

$ErrorActionPreference = 'Stop'
$user = [Security.Principal.WindowsIdentity]::GetCurrent()
$name = "Code Visualizer - Connector ($($user.User.Value))"
$folder = Join-Path $env:LOCALAPPDATA 'CodeVisualizer\Connector'
$entry = Join-Path $folder 'connector_host.py'
$task = Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue
if ($task -and !$task.Actions[0].Arguments.Contains('"' + $entry + '"')) {
    throw "A different task already uses the connector's name."
}

# The Codex-only task this connector replaces.
$legacyName = "Code Visualizer - Codex ($($user.User.Value))"
$legacyEntry = Join-Path $env:LOCALAPPDATA 'CodeVisualizer\CodexConnector\watch_codex.py'
$legacy = Get-ScheduledTask -TaskName $legacyName -TaskPath '\' -ErrorAction SilentlyContinue
if ($legacy -and $legacy.Actions[0].Arguments.Contains('"' + $legacyEntry + '"')) {
    Stop-ScheduledTask -InputObject $legacy
    Unregister-ScheduledTask -InputObject $legacy -Confirm:$false
    Write-Output "Replaced the earlier automatic Codex connection."
}

if ($Remove) {
    if ($task) {
        Stop-ScheduledTask -InputObject $task
        Unregister-ScheduledTask -InputObject $task -Confirm:$false
    }
    Write-Output "The Code Visualizer connector is removed. Your ChatGPT and Claude sign-ins are unchanged."
    return
}

$pythonCommand = Get-Command pythonw.exe -CommandType Application -ErrorAction SilentlyContinue
if (!$pythonCommand) { throw "Install Python 3.11 or later from python.org (with 'Add to PATH'), then run this again." }
$dockerCommand = Get-Command docker.exe -CommandType Application -ErrorAction SilentlyContinue
if (!$dockerCommand) { throw "Install Docker Desktop, then run this again." }
$python = $pythonCommand.Source
$docker = $dockerCommand.Source

$arguments = '-B -E -s "{0}" "{1}" "{2}" "{3}"' -f $entry, $PSScriptRoot, $docker, $folder
$action = New-ScheduledTaskAction -Execute $python -Argument $arguments -WorkingDirectory $folder
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user.Name
$principal = New-ScheduledTaskPrincipal -UserId $user.Name -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

# Run an installed copy so checkout edits never change what starts at sign-in.
New-Item -ItemType Directory -Force -Path $folder | Out-Null
if ($task) { Stop-ScheduledTask -InputObject $task }
$files = 'connector_host.py', 'connector_protocol.py', 'connect_codex.py', 'connect_claude.py', 'review_protocol.py',
         'triage_protocol.py', 'triage_tools.py', 'summary_protocol.py', 'confirm_protocol.py'
foreach ($file in $files) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $folder -Force
}
Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Lets Code Visualizer Studio connect ChatGPT (Codex) and Claude (Claude Code) for this project when you press Connect.' -Force | Out-Null
Start-ScheduledTask -TaskName $name
Write-Output "The Code Visualizer connector is installed for $PSScriptRoot."
Write-Output "Go back to Studio and choose Connect next to ChatGPT or Claude."
