#requires -Version 7.4
# Only project-owned DEMO. No registry writes, connections or hardware access tests.
[CmdletBinding()]
param(
 [Parameter(Mandatory)][string]$Executable,
 [Parameter(Mandatory)][string]$Output,
 [Parameter(Mandatory)][string]$Python,
 [string]$RepeatFrom,
 [switch]$VerifyJpeg
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Scenario.ps1"
$root=Split-Path $PSScriptRoot
$Python=(Resolve-Path -LiteralPath $Python).Path
$Executable=(Resolve-Path -LiteralPath $Executable).Path
if(Test-Path -LiteralPath $Output){throw 'Use a new empty run location.'}
$out=(New-Item -ItemType Directory -Path $Output).FullName
function Test-IndependentReader([string]$Reader,[string]$Mode,[string[]]$Folders){
    & $Python "$root/validation/$Reader.py" $Mode @Folders
    if($LASTEXITCODE){throw "Independent $Reader/$Mode failed"}
}
function Test-WindowCase([string]$Location,[string]$Case) {
    Invoke-NexoraScenario -Executable $Executable -Output $Location -Scenario $Case
}
function Test-SecuredProject([string]$Tag,[string]$Mime,[bool]$Promote){
    $dir=Join-Path $out $Tag
    Test-WindowCase $dir demo_home
    $inputs=New-Item -ItemType Directory -Path "$dir/Inputs"
    & "$PSScriptRoot/New-EvidenceFixture.ps1" -Destination $inputs.FullName -Format $Mime
    foreach($case in @('rotate','protected_audit','verify_protected_audit')){Test-WindowCase $dir $case}
    Test-IndependentReader preferences protected $dir
    if($Promote){
        Test-WindowCase $dir attach_plain
        Test-IndependentReader evidence added $dir
        Test-WindowCase $dir attach
        Test-IndependentReader evidence promoted $dir
        Test-WindowCase $dir attach
        Test-IndependentReader evidence duplicate $dir
    }else{
        Test-WindowCase $dir attach
        Test-IndependentReader evidence protected $dir
    }
    Test-WindowCase $dir deny_proof
    Test-IndependentReader evidence denied $dir
    Test-WindowCase $dir save_proof
    Test-IndependentReader evidence approved $dir
}

if($RepeatFrom){
    $source=(Resolve-Path -LiteralPath $RepeatFrom).Path
    if(!(Test-Path -LiteralPath "$source/.isolation")){throw 'Use an isolated run only.'}
    Write-Output 'Diagnostic replay from an earlier receipt. Does not count as a single-artifact pass.'
}else{
    $globalDir=Join-Path $out 'Global'
    Test-WindowCase $globalDir global_plan
    Test-WindowCase $globalDir verify_global_plan
    Test-IndependentReader preferences global $globalDir
    if($VerifyJpeg){Test-SecuredProject 'JPEG' 'jpeg' $false}
    Test-SecuredProject 'Source' 'png' $true
    $source=Join-Path $out 'Source'
    Test-WindowCase $source secure_packages
}
Test-IndependentReader packages export $source
$manifest=Get-ChildItem -LiteralPath $source -Directory -Filter 'Restart-*'|ForEach-Object{
    Get-ChildItem -LiteralPath $_.FullName -Filter 'package-inspection.json' -File
}|Sort-Object LastWriteTime -Descending|Select-Object -First 1
$list=Get-Content -LiteralPath $manifest.FullName -Raw|ConvertFrom-Json
foreach($mode in @('full','selected')){
    $dir=Join-Path $out $mode
    Test-WindowCase $dir fresh
    $inputs=New-Item -ItemType Directory -Path "$dir/Inputs"
    $file=Get-Item -LiteralPath (Join-Path $manifest.DirectoryName "Outputs/$($list.$mode.file)")
    if((Get-FileHash -LiteralPath $file.FullName).Hash -ne $list.$mode.sha){throw 'Source changed.'}
    Copy-Item -LiteralPath $file.FullName -Destination $inputs.FullName
    $case=if($mode -eq 'full'){'package_open'}else{'package_part'}
    Test-WindowCase $dir $case
    Test-IndependentReader packages $mode @($source,$dir)
}
foreach($entry in ([ordered]@{
  package_dispute='keep';package_new_revision='revision';package_undo='undo';package_apply='apply';package_duplicate='duplicate'
}).GetEnumerator()){
    Test-WindowCase $dir $entry.Key
    Test-IndependentReader packages $entry.Value $dir
}
Test-WindowCase $dir verify_package
Test-IndependentReader packages duplicate $dir
$original=@(Get-ChildItem -LiteralPath $dir -File -Recurse -Filter '*.nexora'|Get-FileHash|Sort-Object Path|ForEach-Object {$_.Hash})
Test-IndependentReader packages break-copy @($source,$dir)
Test-WindowCase $dir package_bad_batch
Test-IndependentReader packages damage $dir
$after=@(Get-ChildItem -LiteralPath $dir -File -Recurse -Filter '*.nexora'|Get-FileHash|Sort-Object Path|ForEach-Object {$_.Hash})
if(Compare-Object $original $after){throw 'Changed files after rejected batch.'}
$damaged=Join-Path $out 'Damaged'
Test-WindowCase $damaged fresh
Test-IndependentReader packages break-copy @($source,$damaged)
Test-WindowCase $damaged package_damage
if(@(Get-ChildItem -LiteralPath $damaged -File -Recurse -Filter '*.nexora').Count -ne 0){throw 'Unexpected new project after authentication error.'}
Write-Output "PASS $((Get-FileHash -LiteralPath $Executable).Hash)"

