#requires -Version 7.5
# A passive Windows UI test with one active addressed tunnel. Protocol
# labels are tested only as edits to an isolated settings file. Clear the
# test label before sampling. The test never operates a VPN client.
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Python,
    [Parameter(Mandatory)][string]$Output
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Scenario.ps1"
. "$PSScriptRoot/Vpn-Reference.ps1"
$private=[IO.Path]::GetFullPath("$PSScriptRoot/../.private")+'\'
$dest=[IO.Path]::GetFullPath($Output,(Get-Location).Path)
if (!$dest.StartsWith($private,[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $dest)) {
    throw 'Select a new private evidence directory within .private.'
}
function Get-TunnelReference {
    $items=@(Get-ActiveTunnelReference)
    if ($items.Count -ne 1) {throw 'BLOCKED. This scenario needs one active addressed tunnel.'}
    $item=$items[0]
    $digest=[Security.Cryptography.SHA256]::HashData([Text.Encoding]::ASCII.GetBytes($item.Identifier))
    [ordered]@{
        at=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        guidDigest=[Convert]::ToHexString($digest)
        ifIndex=$item.Index
        type=$item.Family
    }
}
$observations=[ordered]@{before=Get-TunnelReference}
$sha=(Get-FileHash -LiteralPath $Executable).Hash
foreach ($scenario in 'tunnel_select','tunnel_label','tunnel_reset','tunnel_observe','tunnel_reload') {
    if ((Get-FileHash -LiteralPath $Executable).Hash -ne $sha){throw 'Executable changed.'}
    if ($scenario -eq 'tunnel_observe') {
        $observations.sampling=Get-TunnelReference
        if ($observations.before.guidDigest -ne $observations.sampling.guidDigest) {throw 'BLOCKED. Adapter changed.'}
    }
    Invoke-NexoraScenario -Executable $Executable -Output $dest -Scenario $scenario -LocalPassive
    if ($scenario -eq 'tunnel_observe') {$observations.after=Get-TunnelReference}
    $observations | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$dest/windows-reference.json" -Encoding utf8NoBOM
    & $Python "$PSScriptRoot/../validation/tunnel.py" $dest $scenario
    if ($LASTEXITCODE) {throw 'The observed scope or settings did not match the reference.'}
}

