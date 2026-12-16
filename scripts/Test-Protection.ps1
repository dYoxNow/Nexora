#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Output,
    [Parameter(Mandatory)][string]$Python
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Scenario.ps1"
if(Test-Path -LiteralPath $Output){throw 'Use a new local directory.'}
$out=(New-Item -ItemType Directory -Path $Output).FullName
$exe=(Resolve-Path -LiteralPath $Executable).Path
$checks=Join-Path $PSScriptRoot '../validation'
& $Python "$checks/transport.py" $exe "$out/transport"
if($LASTEXITCODE){throw 'TLS transport test failed.'}
foreach($case in 'passwords','passwords_en'){
    Invoke-NexoraScenario -Executable $exe -Output "$out/fields" -Scenario $case
}
& $Python "$checks/privacy.py" $exe "$out/fields"
if($LASTEXITCODE){throw 'Password fields or binary inspection failed.'}
foreach($case in 'protected','relock'){
    Invoke-NexoraScenario -Executable $exe -Output "$out/session" -Scenario $case
}
& $Python "$checks/storage.py" "$out/session" protected
if($LASTEXITCODE){throw 'Encrypted project re-open failed.'}
Write-Output ("PASS "+(Get-FileHash -LiteralPath $exe).Hash)
