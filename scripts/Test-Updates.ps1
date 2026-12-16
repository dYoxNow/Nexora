#requires -Version 7.4
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Python,
    [Parameter(Mandatory)][string]$Output,
    [switch]$VerifyPublisher
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Scenario.ps1"
if(Test-Path -LiteralPath $Output){throw 'Use a new validation directory.'}
$dir=(New-Item -ItemType Directory -Path $Output).FullName
$generator="$PSScriptRoot/../validation/updates.py"
$wire=Join-Path $dir 'Wire'
& $Python $generator generate $wire
if($LASTEXITCODE){throw 'Cannot prepare the published DEMO inputs.'}
if($VerifyPublisher){
    $seed=Join-Path $dir 'public-fixture-33.bin'
    $sample=(Resolve-Path "$PSScriptRoot/../fixtures/update.json").Path
    $dest=Join-Path $dir 'published.nexora-pack'
    # Known test vector. This is not a real signing credential or a trusted release key.
    [IO.File]::WriteAllBytes($seed,[byte[]](@(33)*32))
    & cargo run --release --locked --manifest-path "$PSScriptRoot/../Cargo.toml" --example sign-pack -- $sample $seed $dest
    if($LASTEXITCODE){throw 'Publisher failed.'}
    & $Python $generator signature $dest $sample
    if($LASTEXITCODE){throw 'Independent signature check failed.'}
}
$ui=Join-Path $dir 'UI'
Invoke-NexoraScenario -Executable $Executable -Output $ui -Scenario fresh
$inputDir=New-Item -ItemType Directory -Path "$ui/Inputs"
$current=Join-Path $inputDir.FullName 'update.nexora-pack'
$prior=$null
$stages=[ordered]@{
        'update_trust' = 'valid'
        'update_use' = ''
        'update_en' = ''
        'update_tamper' = 'modified'
        'update_replay' = 'valid'
        'update_signature' = 'broken'
        'update_weak' = 'weak'
        'update_schema' = 'unsupported'
        'update_field' = 'forbidden'
        'update_substitution' = 'switched'
        'update_older' = 'older'
        'update_future' = 'future'
        'update_upgrade' = 'upgrade'
        'update_rollback' = 'upgrade'
        'update_remove' = 'upgrade'
        'update_final' = ''
}
foreach($entry in $stages.GetEnumerator()){
    if($entry.Value){
        if($prior -and $prior -ne (Get-FileHash -LiteralPath $current).Hash){throw 'The staging file was replaced.'}
        $source=Join-Path $wire ($entry.Value+'.nexora-pack')
        if($entry.Value -eq 'valid' -and $VerifyPublisher){$source=$dest}
        $prior=(Get-FileHash -LiteralPath $source).Hash
        Copy-Item -LiteralPath $source -Destination $current
        if($prior -ne (Get-FileHash -LiteralPath $current).Hash){throw 'Input copy mismatch.'}
    }
    Invoke-NexoraScenario -Executable $Executable -Output $ui -Scenario $entry.Key
    & $Python $generator verify $ui $entry.Key
    if($LASTEXITCODE){throw "Independent verification failed for $($entry.Key)"}
}
