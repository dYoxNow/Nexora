#requires -Version 7.4
# Local-only GUI run on a workstation with a single active physical Ethernet
# named Ethernet. Never changes the host network, starts PktMon or sends probes.
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Python,
    [Parameter(Mandatory)][string]$Output,
    [ValidateSet('Unspecified','Reported')][string]$VpnContext='Unspecified'
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Scenario.ps1"
$private=[IO.Path]::GetFullPath("$PSScriptRoot/../.private")+'\'
$dest=[IO.Path]::GetFullPath($Output,(Get-Location).Path)
if(!$dest.StartsWith($private,[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $dest)){
    throw "Select a new private evidence directory within .private."
}
function Get-EthernetReference {
    $physical=@(Get-NetAdapter -Physical -ErrorAction Stop)
    $up=@($physical | Where-Object {$_.Status -eq 'Up'})
    if($up.Count -ne 1 -or $up[0].Name -cne 'Ethernet' -or !$up[0].HardwareInterface){
        throw "The fixed test scenario requires one active physical adapter named Ethernet."
    }
    $guid=([guid]$up[0].InterfaceGuid).ToString('D').ToLowerInvariant()
    $hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::ASCII.GetBytes($guid)))
    [ordered]@{
        at=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        physical=$physical.Count
        up=$up.Count
        guidDigest=$hash
        ifIndex=$up[0].ifIndex
    }
}
$metrics=[ordered]@{vpnContext=$VpnContext;before=Get-EthernetReference}
$sha=(Get-FileHash -LiteralPath $Executable).Hash
foreach($scenario in @('passive_select','passive_observe','passive_reopen')){
    if((Get-FileHash -LiteralPath $Executable).Hash -ne $sha){throw 'Executable changed.'}
    Invoke-NexoraScenario -Executable $Executable -Output $dest -Scenario $scenario -LocalPassive
    if($scenario -eq 'passive_observe'){$metrics.after=Get-EthernetReference}
}
$metrics|ConvertTo-Json -Depth 4|Set-Content -LiteralPath "$dest/windows-reference.json" -Encoding utf8NoBOM
& $Python "$PSScriptRoot/../validation/selector.py" $dest
if($LASTEXITCODE){throw 'Local selector evidence could not be verified.'}
