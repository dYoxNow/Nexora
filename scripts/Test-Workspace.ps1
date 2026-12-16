#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Output,
    [Parameter(Mandatory)][string]$Python,
    [string[]]$Cases=@('welcome','basic','newproj','connections','blank','reference','target','bulk','inventory','csv',
        'map','map_inside','map_details','map_drag','map_exports',
        'audits','checklists','security','health','timeline','proof_flow','assignment','kanban',
        'round','risk_followup','differences','net_details','reports','revisions','edition_exports',
        'zoom_keys','licenses','licenses_en')
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Scenario.ps1"
$exe=(Resolve-Path -LiteralPath $Executable).Path
if(Test-Path -LiteralPath $Output){throw 'Use a new folder for the synthetic projects.'}
$root=(New-Item -ItemType Directory -Path $Output).FullName
$checks=Join-Path $PSScriptRoot '../validation'
$summary=[ordered]@{exe=(Get-FileHash -LiteralPath $exe).Hash;passed=@();failed=@()}
function Test-NexoraData([string]$Reader,[string]$Mode) {
    & $Python "$checks/$Reader.py" $folder $Mode
    if($LASTEXITCODE){throw "Independent validation of $Reader/$Mode failed."}
}
foreach($case in $Cases){
    if($case -notmatch '^[a-zA-Z0-9_]+$'){throw 'Invalid scenario name.'}
    $folder=Join-Path $root $case
    $argsUI=@{Executable=$exe;Output=$folder}
    try {
        Invoke-NexoraScenario @argsUI -Scenario $case
        if($case -in 'assignment','kanban'){
            Invoke-NexoraScenario @argsUI -Scenario "verify_$case"
        }
        if($case -in 'assignment','kanban','proof_flow','round','risk_followup','differences','net_details'){
            Test-NexoraData audits $case
        }
        if($case -in 'inventory','csv','bulk'){Test-NexoraData portable $case}
        if($case -eq 'inventory'){
            Invoke-NexoraScenario @argsUI -Scenario restore
            Test-NexoraData portable restore
        }
        if($case -in 'map_inside','map_details','map_drag','map_exports'){
            Test-NexoraData maps $case.Substring(4)
        }
        if($case -eq 'revisions'){
            Test-NexoraData library revisions
            Invoke-NexoraScenario @argsUI -Scenario verify_revisions
            Test-NexoraData library reopen
        }
        if($case -eq 'edition_exports'){Test-NexoraData library exports}
        if($case -eq 'zoom_keys'){
            Copy-Item -LiteralPath "$folder/Machine/settings.json" -Destination "$folder/checked.json"
            Invoke-NexoraScenario @argsUI -Scenario verify_zoom
            & $Python "$checks/zoom.py" $folder
            if($LASTEXITCODE){throw 'Zoom persistence or geometry failed.'}
        }
        $summary.passed+=$case
    }catch{
        $summary.failed+=$case
        Write-Output "FAIL $case $($_.Exception.Message)"
    }
    $summary|ConvertTo-Json -Depth 4|Set-Content -LiteralPath "$root/summary.json" -Encoding utf8NoBOM
}
if($summary.failed.Count){throw ("Failed "+($summary.failed -join ', '))}
Write-Output ("PASS " + $summary.exe)
