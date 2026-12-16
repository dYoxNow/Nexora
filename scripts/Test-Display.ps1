#requires -Version 7.4
# Each process runs on its own synthetic copy of the bundled solar farm.
[CmdletBinding()]
param(
 [Parameter(Mandatory)][string]$Executable,
 [Parameter(Mandatory)][string]$Output,
 [Parameter(Mandatory)][string]$Python,
 [switch]$MatrixOnly,
 [string[]]$Sizes=@('100','125','150','175','200','225','250','250_narrow')
)
. "$PSScriptRoot/Invoke-Scenario.ps1"
$ErrorActionPreference='Stop'
if(Test-Path -LiteralPath $Output){throw 'Use a new empty run location.'}
$out=(New-Item -ItemType Directory -Path $Output).FullName
$fail=[Collections.Generic.List[string]]::new()
foreach($size in $Sizes) {
    if($size -notmatch '^(100|125|150|175|200|225|250|250_narrow)$'){throw 'Invalid test.'}
    $name="dpi$size"
    $folder=Join-Path $out $name
    try{
        Invoke-NexoraScenario -Executable $Executable -Output $folder -Scenario $name
        & $Python "$PSScriptRoot/../validation/display.py" $folder
        if($LASTEXITCODE){throw 'Screen or database validation failed.'}
    }catch{
        $fail.Add($name)
        Write-Output "FAIL $name $($_.Exception.Message)"
    }
}
if(!$MatrixOnly){
    $zoom=Join-Path $out 'Zoom'
    Invoke-NexoraScenario -Executable $Executable -Output $zoom -Scenario 'zoom_keys'
    Copy-Item -LiteralPath "$zoom/Machine/settings.json" -Destination "$zoom/checked.json"
    Invoke-NexoraScenario -Executable $Executable -Output $zoom -Scenario 'verify_zoom'
    & $Python "$PSScriptRoot/../validation/zoom.py" $zoom
    if($LASTEXITCODE){throw 'Zoom persistence or geometry failed.'}
    & "$PSScriptRoot/Test-Accessibility.ps1" -Executable $Executable -Output (Join-Path $out 'AccessKit')
}
if($fail.Count){throw ("Failed "+($fail -join ', '))}
Write-Output ("PASS " + (Get-FileHash -LiteralPath $Executable).Hash)
