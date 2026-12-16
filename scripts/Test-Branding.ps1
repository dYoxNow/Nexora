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
$out=(New-Item -ItemType Directory -Path $Output).FullName
foreach($format in 'png','jpeg'){
    $dir=Join-Path $out $format
    Invoke-NexoraScenario -Executable $exe -Output $dir -Scenario demo_home
    $inputDir=New-Item -ItemType Directory -Path (Join-Path $dir 'Inputs')
    & "$PSScriptRoot/New-EvidenceFixture.ps1" -Destination $inputDir.FullName -Format $format
    foreach($part in 'brand_add','brand_clear'){
        Invoke-NexoraScenario -Executable $exe -Output $dir -Scenario $part
        & $Python "$PSScriptRoot/../validation/branding.py" $dir $part
        if($LASTEXITCODE){throw "Verification failed in $format $part."}
    }
}
Write-Output "PASS $((Get-FileHash -LiteralPath $exe).Hash)"
