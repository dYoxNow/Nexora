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
        & cargo test --manifest-path "$PSScriptRoot/../Cargo.toml" --release --test workflow --locked report_resumption_after_restart
        if($LASTEXITCODE){throw 'Fixture generation failed.'}
    }finally{$env:OT_VALIDATION=$oldValue}
}
foreach($sample in 'Earlier','Interrupt'){
    $destination=Join-Path $dir $sample
    $argsUI=@{Executable=$Executable;Output=$destination}
    Invoke-NexoraScenario @argsUI -Scenario fresh
    $inputs=(New-Item -ItemType Directory -Path "$destination/Inputs").FullName
    Copy-Item -LiteralPath "$InputPath/$sample-DEMO.nexora" -Destination $inputs
    if($sample -eq 'Earlier'){
        Invoke-NexoraScenario @argsUI -Scenario resume_earlier
        Invoke-NexoraScenario @argsUI -Scenario verify_profile
    }else{
        Invoke-NexoraScenario @argsUI -Scenario report_interrupt
        Copy-Item -LiteralPath "$inputs/Interrupt-DEMO.nexora" -Destination "$destination/interrupted.nexora"
        Invoke-NexoraScenario @argsUI -Scenario report_resume
        Invoke-NexoraScenario @argsUI -Scenario verify_resumed
    }
}
& $Python "$PSScriptRoot/../validation/replay.py" $InputPath "$dir/Earlier" "$dir/Interrupt"
if($LASTEXITCODE){throw 'Saved snapshots, archived documents or automatic exports differ.'}
