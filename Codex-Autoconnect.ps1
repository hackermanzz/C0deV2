# Replaced by the workstation connector, which also serves Claude. Kept so older instructions still work.
[CmdletBinding()]
param([switch]$Remove)

& (Join-Path $PSScriptRoot 'Connector-Setup.ps1') -Remove:$Remove
