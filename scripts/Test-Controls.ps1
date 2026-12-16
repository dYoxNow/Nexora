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
        & cargo test --manifest-path "$PSScriptRoot/../Cargo.toml" --release --test controls --locked profiles_for_offline_verification
        if($LASTEXITCODE){throw 'Fixture generation failed.'}
    }finally{$env:OT_VALIDATION=$oldValue}
}
foreach($entry in @(@('edge.rsc','fixtures/config.rsc'),@('replies.json','validation/controls.json'))){
    $a=(Get-FileHash -LiteralPath (Join-Path $InputPath $entry[0])).Hash
    $b=(Get-FileHash -LiteralPath (Join-Path "$PSScriptRoot/.." $entry[1])).Hash
    if($a -ne $b){throw 'Responses or export differ from the committed fixture.'}
}
$reports=Join-Path $dir 'Analysis'
$process=Invoke-Nexora -Executable $Executable -Arguments '--verify-controls',$InputPath,'--out',$reports -Measure
$info=[ordered]@{
    exe=(Get-FileHash -LiteralPath $Executable).Hash
    source=(Get-FileHash -LiteralPath (Join-Path $InputPath 'Input-DEMO.nexora')).Hash
    requests=0
    process=$process
}
$info|ConvertTo-Json -Depth 4|Set-Content -LiteralPath "$dir/analysis-process.json" -Encoding utf8NoBOM
& $Python "$PSScriptRoot/../validation/controls.py" $reports
if($LASTEXITCODE){throw 'The observed policy decisions, embedded data or reports differ.'}
$ui=Join-Path $dir 'Interface'
Invoke-NexoraScenario -Executable $Executable -Output $ui -Scenario fresh
$inputDir=New-Item -ItemType Directory -Path "$ui/Inputs"
Copy-Item -LiteralPath "$reports/Controls-DEMO.nexora" -Destination $inputDir.FullName
Invoke-NexoraScenario -Executable $Executable -Output $ui -Scenario controls_review
Invoke-NexoraScenario -Executable $Executable -Output $ui -Scenario controls_reopen
& $Python "$PSScriptRoot/../validation/controls_ui.py" $dir
if($LASTEXITCODE){throw 'The recorded GUI and independent data checks differ.'}
