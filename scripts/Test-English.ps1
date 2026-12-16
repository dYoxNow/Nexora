#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Output,
    [Parameter(Mandatory)][string]$Python
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Scenario.ps1"
foreach($scenario in @('site_en','site_en_again')){
    Invoke-NexoraScenario -Executable $Executable -Output $Output -Scenario $scenario
}
& $Python "$PSScriptRoot/../validation/english.py" $Output
if($LASTEXITCODE){throw 'English workflow verification failed.'}
