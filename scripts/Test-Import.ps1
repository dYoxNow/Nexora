#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Output,
    [Parameter(Mandatory)][string]$Python,
    [string[]]$Cases=@('xml_drop','xml_reject','xml_group','watch','watch_active','pc_scope','pc_import','select_column','spreadsheet_import')
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Scenario.ps1"
$exe=(Resolve-Path -LiteralPath $Executable).Path
if(Test-Path -LiteralPath $Output){throw 'Use a new folder for the synthetic projects.'}
$root=(New-Item -ItemType Directory -Path $Output).FullName
$repo=Split-Path $PSScriptRoot
$checks=Join-Path $repo 'validation'
$fixtures=Join-Path $repo 'fixtures'
$summary=[ordered]@{exe=(Get-FileHash -LiteralPath $exe).Hash;passed=@();failed=@()}
if($Cases -match '^pc_'){
    $oldValue=$env:OT_VALIDATION
    try {
        $env:OT_VALIDATION=Join-Path $root 'capture'
        cargo test --manifest-path "$repo/Cargo.toml" --release --test capture --locked
        if($LASTEXITCODE){throw 'Could not produce offline capture fixtures.'}
    } finally { $env:OT_VALIDATION=$oldValue }
}
foreach($case in $Cases){
    if($case -notmatch '^[a-zA-Z0-9_]+$'){throw 'Invalid scenario name.'}
    $folder=Join-Path $root $case
    $argsUI=@{Executable=$exe;Output=$folder}
    try {
        if($case -eq 'watch_active'){
            & "$PSScriptRoot/Test-Watch.ps1" -Exe $exe -Output $folder
            & $Python "$checks/ingestion.py" $folder $case
        }else{
            Invoke-NexoraScenario @argsUI -Scenario blank
            $inputs=(New-Item -ItemType Directory -Path "$folder/Inputs").FullName
            if($case -in 'xml_drop','xml_group','xml_reject','watch'){
                Copy-Item -LiteralPath "$fixtures/report.xml","$fixtures/xml/ignored.xml","$fixtures/xml/interrupted.xml" -Destination $inputs
                if($case -in 'xml_reject','watch'){
                    Copy-Item -LiteralPath "$fixtures/xml/blocked.xml","$fixtures/xml/corrupt.xml" -Destination $inputs
                }
                if($case -ne 'xml_reject'){
                    Copy-Item -LiteralPath "$fixtures/report.xml" -Destination "$inputs/duplicate.xml"
                }
                Get-ChildItem -LiteralPath $inputs -File|ForEach-Object {$_.LastWriteTimeUtc=[datetime]::UtcNow.AddMinutes(-2)}
                Invoke-NexoraScenario @argsUI -Scenario $case
                if($case -eq 'xml_drop'){Invoke-NexoraScenario @argsUI -Scenario xml_drop}
                else{Invoke-NexoraScenario @argsUI -Scenario verify_xml}
                & $Python "$checks/ingestion.py" $folder $case
            }else{
                $file=switch($case){
                    'pc_scope' {"$root/capture/sections.pcapng"}
                    'pc_import' {"$root/capture/metadata.pcap"}
                    'select_column' {"$fixtures/columns.csv"}
                    'spreadsheet_import' {
                        $round=Join-Path $root 'round'
                        Invoke-NexoraScenario -Executable $exe -Output $round -Scenario round | Out-Host
                        (Get-ChildItem -LiteralPath "$round/Outputs" -Filter '*.xlsx').FullName
                    }
                    default {throw 'Unknown input type.'}
                }
                Copy-Item -LiteralPath $file -Destination $inputs
                Invoke-NexoraScenario @argsUI -Scenario $case
                Invoke-NexoraScenario @argsUI -Scenario "verify_$case"
                & $Python "$checks/imports.py" $folder $case
            }
        }
        if($LASTEXITCODE){throw "Independent validation of $case failed."}
        $summary.passed+=$case
    }catch{
        $summary.failed+=$case
        Write-Output "FAIL $case $($_.Exception.Message)"
    }
    $summary|ConvertTo-Json -Depth 4|Set-Content -LiteralPath "$root/summary.json" -Encoding utf8NoBOM
}
if($summary.failed.Count){throw ("Failed "+($summary.failed -join ', '))}
Write-Output ("PASS " + $summary.exe)
