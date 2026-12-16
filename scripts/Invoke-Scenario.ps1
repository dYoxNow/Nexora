#requires -Version 7.4
# Executes one committed release-window scenario. Writes a small provenance record.
. "$PSScriptRoot/Invoke-Nexora.ps1"
function Invoke-NexoraScenario {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Executable,
        [Parameter(Mandatory)][string]$Output,
        [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9_-]+$')][string]$Scenario,
        [int]$TimeoutSeconds=180,
        [switch]$LocalPassive
    )
    $ErrorActionPreference="Stop"
    $scriptPath=(Resolve-Path -LiteralPath "$PSScriptRoot/../validation/ui/$Scenario.json").Path
    $inputDoc=Get-Content -LiteralPath $scriptPath -Raw|ConvertFrom-Json -AsHashtable
    if($inputDoc['passive'] -and !$LocalPassive){throw 'Use the dedicated local passive runner.'}
    $restart=[bool]$inputDoc['restart']
    if($restart -ne (Test-Path -LiteralPath $Output)){throw "Unexpected output folder state before $Scenario"}
    $seen=if($restart){@(Get-ChildItem -LiteralPath $Output -Directory -Filter 'Restart-*'|ForEach-Object {$_.Name})}else{@()}
    $binary=(Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash
    $callback=$null
    if($Scenario -eq 'passive_close'){
        if(!$LocalPassive -or !$inputDoc['passive'] -or $restart){throw "Only a new passive test process can receive the close event."}
        if(!("Nexora.Validation.OwnedDialog" -as [type])){Add-Type -Path "$PSScriptRoot/../validation/OwnedDialog.cs"}
        $marker=Join-Path $Output 'sampling.png'
        $callback={
            param($child)
            $clock=[Diagnostics.Stopwatch]::StartNew()
            while(!(Test-Path -LiteralPath $marker)){
                if($child.HasExited -or $clock.Elapsed.TotalSeconds -gt 40){throw 'Sampling not reached.'}
                Start-Sleep -Milliseconds 50
            }
            if(![Nexora.Validation.OwnedDialog]::RequestClose($child)){throw "Unable to deliver the WM_CLOSE message to the isolated process."}
        }.GetNewClosure()
    }
    $started=[DateTimeOffset]::UtcNow
    $metric=Invoke-Nexora -Executable $Executable -Arguments '--verify-ui',$scriptPath,'--out',$Output -TimeoutSeconds $TimeoutSeconds -AfterStart $callback -Measure
    $folder=$Output
    if($restart){
        $added=@(Get-ChildItem -LiteralPath $Output -Directory -Filter 'Restart-*'|Where-Object {$_.Name -notin $seen})
        if($added.Count -ne 1){throw "Missing restart folder for $Scenario"}
        $folder=$added[0].FullName
    }
    $resultPath=Join-Path $folder 'result.json'
    $result=Get-Content -LiteralPath $resultPath -Raw|ConvertFrom-Json -AsHashtable
    $shots=@(Get-ChildItem -LiteralPath $folder -Filter *.png -File|Sort-Object Name|ForEach-Object{
        [ordered]@{name=$_.Name;sha256=(Get-FileHash -LiteralPath $_.FullName).Hash}
    })
    $ok=(!$result.error -and $result.actions.Count -eq $inputDoc.steps.Count)
    $info=[ordered]@{
        scenario=$Scenario;script=(Get-FileHash -LiteralPath $scriptPath).Hash
        exe=$binary;started=$started.ToString("o");renderer=$result.renderer;restart=$restart
        log=(Get-FileHash -LiteralPath $resultPath).Hash;expected=$inputDoc.steps.Count;actions=$result.actions.Count
        screens=$shots;ok=$ok;process=$metric
        native_close=($null -ne $callback)
    }
    $info|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $folder 'receipt.json') -NoNewline -Encoding utf8NoBOM
    if(!$ok){throw "$Scenario failed after $($info.actions) events. $($result.error)"}
    Write-Output ("PASS {0} ({1} actions, {2} screenshots)" -f $Scenario,$info.actions,$shots.Count)
}

