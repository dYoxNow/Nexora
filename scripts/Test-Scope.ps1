#requires -Version 7.4
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Python,
    [Parameter(Mandatory)][string]$Output
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Scenario.ps1"
if(Test-Path -LiteralPath $Output){throw 'Use a new validation directory.'}
$dir=(New-Item -ItemType Directory -Path $Output).FullName
$sample=(Resolve-Path "$PSScriptRoot/../validation/scope.json").Path
$reports=Join-Path $dir Replay
$process=Invoke-Nexora -Executable $Executable -Arguments '--verify-scope',$sample,'--out',$reports -Measure
$info=[ordered]@{
    exe=(Get-FileHash -LiteralPath $Executable).Hash
    input=(Get-FileHash -LiteralPath $sample).Hash
    process=$process
}
$info|ConvertTo-Json -Depth 4|Set-Content -LiteralPath "$dir/process.json" -Encoding utf8NoBOM
$ui=Join-Path $dir Interface
Invoke-NexoraScenario -Executable $Executable -Output $ui -Scenario fresh
$inputDir=New-Item -ItemType Directory -Path "$ui/Inputs"
Copy-Item -LiteralPath "$reports/Scope-DEMO.nexora" -Destination $inputDir.FullName
Invoke-NexoraScenario -Executable $Executable -Output $ui -Scenario scope_tables
Invoke-NexoraScenario -Executable $Executable -Output $ui -Scenario scope_reopen
& $Python "$PSScriptRoot/../validation/scope.py" $dir
if($LASTEXITCODE){throw 'Scope or report verification failed.'}
