#requires -Version 7.4
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Python,
    [Parameter(Mandatory)][string]$Output,
    [string]$InputPath
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Scenario.ps1"
if(Test-Path -LiteralPath $Output){throw 'Use a new validation directory.'}
$dir=(New-Item -ItemType Directory -Path $Output).FullName
if(!$InputPath){
    $InputPath=Join-Path $dir 'Fixture'
    $oldValue=$env:OT_VALIDATION
    try{
        $env:OT_VALIDATION=$InputPath
        & cargo test --manifest-path "$PSScriptRoot/../Cargo.toml" --release --test operations --locked executable_observation_corpus
        if($LASTEXITCODE){throw 'Fixture generation failed.'}
    }finally{$env:OT_VALIDATION=$oldValue}
}
$destination=Join-Path $dir 'Interface'
$argsUI=@{Executable=$Executable;Output=$destination}
Invoke-NexoraScenario @argsUI -Scenario fresh
$inputs=(New-Item -ItemType Directory -Path "$destination/Inputs").FullName
Copy-Item -LiteralPath "$InputPath/Operations-DEMO.nexora" -Destination $inputs
Invoke-NexoraScenario @argsUI -Scenario operations_run
$before=(Get-FileHash -LiteralPath "$inputs/Operations-DEMO.nexora").Hash
Invoke-NexoraScenario @argsUI -Scenario operations_reopen
if($before -ne (Get-FileHash -LiteralPath "$inputs/Operations-DEMO.nexora").Hash){throw 'Reopening has changed the observations.'}
& $Python "$PSScriptRoot/../validation/operations.py" $InputPath $dir
if($LASTEXITCODE){throw 'Observation, export or document validation failed.'}
