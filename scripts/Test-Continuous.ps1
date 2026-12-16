#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Output,
    [Parameter(Mandatory)][string]$Python
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Scenario.ps1"
$exe=(Resolve-Path -LiteralPath $Executable).Path
$dir=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
if(Test-Path -LiteralPath $dir){throw 'Use a new DEMO folder.'}
$scenario=(Resolve-Path "$PSScriptRoot/../validation/ui/continuous.json").Path
$check=(Resolve-Path "$PSScriptRoot/../validation/continuous.py").Path
$before=(Get-FileHash -LiteralPath $exe).Hash
$monitor={
    param($child)
    & $Python $check observe $dir
    if($LASTEXITCODE){throw 'Could not observe DEMO revisions.'}
}
Invoke-Nexora -Executable $exe -Arguments '--verify-ui',$scenario,'--out',$dir -AfterStart $monitor
Invoke-NexoraScenario -Executable $exe -Output $dir -Scenario continuous_reopen
& $Python $check verify $dir
if($LASTEXITCODE -or (Get-FileHash -LiteralPath $exe).Hash -ne $before){throw 'DEMO autosave regression.'}
Write-Output "PASS $before"
