#requires -Version 7.4
# Every input is synthetic and included in a new copy of the isolated test profile.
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
        & cargo test --manifest-path "$PSScriptRoot/../Cargo.toml" --release --test config --locked offline_configuration_files
        if($LASTEXITCODE){throw 'Fixture generation failed.'}
    }finally{$env:OT_VALIDATION=$oldValue}
}
$destination=Join-Path $dir 'Interface'
$argsUI=@{Executable=$Executable;Output=$destination}
Invoke-NexoraScenario @argsUI -Scenario fresh
$inputs=Join-Path $destination Inputs
Copy-Item -LiteralPath $InputPath -Destination $inputs -Recurse
$testProject=Join-Path $inputs 'Vendors-DEMO.nexora'
foreach($stage in 'routeros','teltonika','wago','moxa','fortinet','cisco','mo_csv','wa_xml','wa_json','ports','clock','again','find','audit','reopen'){
    Invoke-NexoraScenario @argsUI -Scenario "vendor_$stage"
    Copy-Item -LiteralPath $testProject -Destination "$dir/$stage.nexora"
}
& $Python "$PSScriptRoot/../validation/vendors.py" $InputPath $dir
if($LASTEXITCODE){throw 'Configuration, origin or PDF validation failed.'}
