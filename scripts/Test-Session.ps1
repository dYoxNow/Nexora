#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Output,
    [Parameter(Mandatory)][string]$Python,
    [ValidateSet('draft','migration','print')][string[]]$Cases=@('draft','migration'),
    [string]$LegacyDemo
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Scenario.ps1"
$exe=(Resolve-Path -LiteralPath $Executable).Path
if(Test-Path -LiteralPath $Output){throw 'Use a fresh directory.'}
$root=(New-Item -ItemType Directory -Path $Output).FullName
$checks=Join-Path $PSScriptRoot '../validation'
$hash=(Get-FileHash -LiteralPath $exe).Hash
function Invoke-SessionCheck {
    & $Python "$checks/session.py" @args
    if($LASTEXITCODE){throw 'Independent encrypted project check failed.'}
}
foreach($case in $Cases){
    switch($case){
        'draft' {
            $folder=Join-Path $root 'protected'
            foreach($item in 'secure','draft'){
                Invoke-NexoraScenario -Executable $exe -Output $folder -Scenario $item
            }
            $inputs=New-Item -ItemType Directory -Path "$folder/Inputs"
            & "$PSScriptRoot/New-EvidenceFixture.ps1" -Destination $inputs.FullName
            Invoke-NexoraScenario -Executable $exe -Output $folder -Scenario secure_file
            Invoke-SessionCheck draft $folder
        }
        'migration' {
            $seed=Join-Path $root 'seed'
            Invoke-NexoraScenario -Executable $exe -Output $seed -Scenario protected
            $formats=@('0','1')
            if($LegacyDemo){$formats+='original'}
            foreach($format in $formats){
                $folder=Join-Path $root "schema-$format"
                Invoke-NexoraScenario -Executable $exe -Output $folder -Scenario fresh
                if($format -eq 'original'){
                    $inputs=New-Item -ItemType Directory -Path "$folder/Inputs"
                    Copy-Item -LiteralPath $LegacyDemo -Destination "$inputs/DEMO-migration.nexora"
                }else{
                    Invoke-SessionCheck $format $seed $folder
                }
                $inputFile=Join-Path $folder 'Inputs/DEMO-migration.nexora'
                $before=(Get-FileHash -LiteralPath $inputFile).Hash
                Invoke-NexoraScenario -Executable $exe -Output $folder -Scenario migrate
                if($before -ne (Get-FileHash -LiteralPath $inputFile).Hash){throw 'Migration changed the original.'}
                Invoke-SessionCheck migration $folder
            }
        }
        'print' {
            $folder=Join-Path $root 'printing'
            Invoke-NexoraScenario -Executable $exe -Output $folder -Scenario print
            & $Python "$checks/session_print.py" $folder
            if($LASTEXITCODE){throw 'DEMO virtual print validation failed.'}
        }
    }
    if($hash -ne (Get-FileHash -LiteralPath $exe).Hash){throw 'Executable changed.'}
}
Write-Output ("PASS " + $hash)
