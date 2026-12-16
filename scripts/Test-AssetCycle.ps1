#requires -Version 7.4
# All inputs are derived from a new copy of the bundled solar plant demo.
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Python,
    [Parameter(Mandatory)][string]$Output
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Scenario.ps1"
if(Test-Path -LiteralPath $Output){throw 'Use a new validation directory.'}
$base=(New-Item -ItemType Directory -Path $Output).FullName
$dir=Join-Path $base 'Interface'
function Invoke-AssetStage([string]$Scenario) {
    Invoke-NexoraScenario -Executable $Executable -Output $dir -Scenario $Scenario
    $project=@(Get-ChildItem -LiteralPath "$dir/Files" -Filter '*.nexora' -File -Recurse|Where-Object {$_.Directory.Name -in 'Projekt','Project'})
    if($project.Count -ne 1){throw 'Unexpected number of application project files.'}
    Copy-Item -LiteralPath $project[0].FullName -Destination "$base/$Scenario.nexora"
}
Invoke-AssetStage asset_new
$csv=@(Get-ChildItem -LiteralPath (Join-Path $dir Outputs) -File -Filter '*.csv')
if($csv.Count -ne 1){throw 'Expected one CSV'}
$items=@(Import-Csv -LiteralPath $csv[0].FullName -Delimiter ';' -Encoding utf8)
if($items.Count -ne 1 -or $items[0].name -ne 'Przekaźnik lokalny DEMO' -or $items[0].revision -ne '2'){throw 'Expected one DEMO PLC in revision two.'}
$fixture=$items[0]
$inputs=Join-Path $dir Inputs
if(!(Test-Path -LiteralPath $inputs)){New-Item -ItemType Directory -Path $inputs|Out-Null}
[pscustomobject]@{uuid=$fixture.uuid;vendor='Źródło serwisowe DEMO';model='OBS-430';serial='000042';at='2026-12-16T08:30:00Z';firmware='FW-003'}|Export-Csv -LiteralPath (Join-Path $inputs 'Serwis-DEMO.csv') -Encoding utf8BOM -Delimiter ';' -NoClobber
Invoke-AssetStage asset_observe
# Re-use the older export from revision two, as returned by the field team.
$fixture.vendor='Wersja z przeglądu DEMO'
$fixture.model='PLC-043'
$fixture.TOR_PROJEKTU='0019'
$fixture.firmware='FW-003'
$fixture|Export-Csv -LiteralPath (Join-Path $inputs 'Arkusz-DEMO.csv') -Encoding utf8BOM -Delimiter ';' -NoClobber
foreach($task in 'asset_keep','asset_branch','asset_repeat','asset_newdecision','asset_duplicate','asset_restore','asset_reopen'){
    Invoke-AssetStage $task
}
& $Python "$PSScriptRoot/../validation/asset_cycle.py" $base
if($LASTEXITCODE){throw 'The asset cycle, decisions, evidence or exports differ.'}
