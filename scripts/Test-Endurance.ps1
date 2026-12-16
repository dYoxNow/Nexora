#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Output,
    [ValidateRange(1,240)][int]$Cycles = 72,
    [ValidateRange(1,300)][int]$IdleSeconds = 100
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Nexora.ps1"
$exe=(Resolve-Path -LiteralPath $Executable).Path
if(Test-Path -LiteralPath $Output){throw 'Use a new local directory.'}
$out=(New-Item -Path $Output -ItemType Directory).FullName
$steps=[Collections.Generic.List[object]]::new()
$steps.Add(@{click='Otwórz przykład'})
$steps.Add(@{shot='start';quiet=$true})
for ($i=1; $i -le $Cycles; $i++) {
    foreach ($page in 'Mapa','Inwentaryzacja','Audyty','Raporty','Pulpit') {
        $steps.Add(@{click=$page;quiet=$true})
        $steps.Add(@{ms=220;quiet=$true})
    }
    $steps.Add(@{expect='Rozpocznij audyt';quiet=$true})
    $steps.Add(@{key='Ctrl+S'})
    $steps.Add(@{shot=('cycle-{0:000}' -f $i);quiet=$true})
    $steps.Add(@{idle_ms=($IdleSeconds*1000);quiet=$true})
}
$steps.Add(@{click='Raporty'})
$steps.Add(@{expect='Utwórz raport';quiet=$true})
$steps.Add(@{shot='end';quiet=$true})
$script=Join-Path $out 'trial.json'
@{size=@(1366,724);steps=$steps;lang='pl';theme='light';timeout=360;integrated=$true} |
    ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $script -Encoding utf8NoBOM
$folder=Join-Path $out 'UI'
$sha=(Get-FileHash -LiteralPath $exe).Hash
$started=[DateTimeOffset]::UtcNow
$poll={
    param($child)
    $clock=[Diagnostics.Stopwatch]::StartNew()
    do {
        $child.Refresh()
        if ($child.HasExited) {break}
        if ($clock.Elapsed.TotalSeconds -gt (120 + $Cycles*($IdleSeconds+40))) {throw 'Endurance timeout.'}
        $screens=@(Get-ChildItem -LiteralPath $folder -Filter 'cycle-*.png' -ErrorAction SilentlyContinue).Count
        [ordered]@{
            elapsed=$clock.Elapsed.TotalMilliseconds;cycles=$screens;private=$child.PrivateMemorySize64
            ws=$child.WorkingSet64;handles=$child.HandleCount;cpu=$child.TotalProcessorTime.TotalMilliseconds
        } | ConvertTo-Json -Compress | Add-Content -LiteralPath "$out/samples.jsonl" -Encoding utf8NoBOM
    } until ($child.WaitForExit(15000))
}.GetNewClosure()
$measure=Invoke-Nexora -Executable $exe -Arguments '--verify-ui',$script,'--out',$folder -AfterStart $poll -Measure
$log=Get-Content -LiteralPath "$folder/result.json" -Raw | ConvertFrom-Json
if($log.error -or $log.actions.Count -ne $steps.Count){throw "Endurance incomplete. $($log.error)"}
if($log.elapsed_ms -lt 1000*$Cycles*$IdleSeconds -or $sha -ne (Get-FileHash -LiteralPath $exe).Hash){throw 'Incorrect duration or binary.'}
$data=@(Get-Content -LiteralPath "$out/samples.jsonl" | ForEach-Object {$_ | ConvertFrom-Json})
$report=[ordered]@{
    exe=$sha;started=$started.ToString('o');cycles=$Cycles;idle_seconds=$IdleSeconds;actions=$log.actions.Count
    elapsed=$log.elapsed_ms;frames=$log.frames;measure=$measure;samples=$data.Count
    max_handles=($data | Measure-Object handles -Maximum).Maximum
    peak_ws=$log.peak_working_set;max_private=($data | Measure-Object private -Maximum).Maximum
    multihour=($log.elapsed_ms -ge 7200000)
}
$report | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$out/endurance.json" -Encoding utf8NoBOM
$report | ConvertTo-Json -Depth 4
