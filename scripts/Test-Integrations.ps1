#requires -Version 7.4
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Python,
    [Parameter(Mandatory)][string]$Output
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Scenario.ps1"
$private=[IO.Path]::GetFullPath("$PSScriptRoot/../.private")+'\'
$candidate=[IO.Path]::GetFullPath($Output,(Get-Location).Path)
if(!$candidate.StartsWith($private,[StringComparison]::OrdinalIgnoreCase)){throw "Local interface labels must stay in the private evidence directory."}
if(Test-Path -LiteralPath $Output){throw "Choose a new test directory."}
foreach($scenario in @('configure_offline','recheck_offline','disabled_offline')){
    Invoke-NexoraScenario -Executable $Executable -Output $Output -Scenario $scenario
    & $Python "$PSScriptRoot/../validation/integrations.py" $Output
    if($LASTEXITCODE){throw "Cannot confirm the local HTTPS profile or its separation from the portable project."}
}
