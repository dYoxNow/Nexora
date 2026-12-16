#requires -Version 7.4
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Python,
    [Parameter(Mandatory)][string]$Output,
    [string]$PassiveOutput
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Scenario.ps1"
$validator=(Resolve-Path "$PSScriptRoot/../validation/profiles.py").Path
$sha=(Get-FileHash -LiteralPath $Executable).Hash
foreach($folder in @($Output,$PassiveOutput)){
    if(!$folder){continue}
    if(Test-Path -LiteralPath $folder){throw "Use a fresh output directory."}
}
if($PassiveOutput){
    $private=[IO.Path]::GetFullPath("$PSScriptRoot/../.private")+'\'
    $candidate=[IO.Path]::GetFullPath($PassiveOutput,(Get-Location).Path)
    if(!$candidate.StartsWith($private,[StringComparison]::OrdinalIgnoreCase)){throw "Local test evidence must stay inside the ignored .private folder."}
}
function Test-AuditEvidence([string]$Directory){
    if((Get-FileHash -LiteralPath $Executable).Hash -ne $sha){throw 'Executable changed.'}
    & $Python $validator $Directory
    if($LASTEXITCODE){throw "Failed to verify project."}
}
$null=New-Item -ItemType Directory -Path $Output
foreach($v in @('quick','full','accept','ot','custom')){
    $dir=Join-Path $Output $v
    Invoke-NexoraScenario -Executable $Executable -Output $dir -Scenario "profile_$v"
    Invoke-NexoraScenario -Executable $Executable -Output $dir -Scenario verify_profile
    Test-AuditEvidence $dir
}
if($PassiveOutput){
    $null=New-Item -ItemType Directory -Path $PassiveOutput
    foreach($start in @('passive_cancel','passive_close')){
        $dir=Join-Path $PassiveOutput $start
        foreach($scenario in @($start,'passive_resume','passive_tables','passive_check')){
            Invoke-NexoraScenario -Executable $Executable -Output $dir -Scenario $scenario -LocalPassive
            Test-AuditEvidence $dir
        }
    }
}
