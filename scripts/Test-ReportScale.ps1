#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Output,
    [int[]]$Sizes=@(0,1,10000)
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Nexora.ps1"
$exe=(Resolve-Path -LiteralPath $Executable).Path
$out=[IO.Path]::GetFullPath($Output,(Get-Location).Path)
if((Test-Path -LiteralPath $out) -or $out.StartsWith('\\')){throw 'Use a new local directory.'}
$null=New-Item -ItemType Directory -Path $out
$sum=(Get-FileHash -LiteralPath $exe).Hash
foreach($n in $Sizes) {
    if($n -lt 0 -or $n -gt 10000){throw 'Use 0 to 10000.'}
    $d=Join-Path $out "$n"
    try {
        $measure=Invoke-Nexora -Executable $exe -Arguments '--verify-report-size',"$n",'--out',$d -Measure -TimeoutSeconds 5400
    }catch{
        if(Test-Path (Join-Path $d 'error.txt')){Get-Content -LiteralPath (Join-Path $d 'error.txt')}
        throw
    }
    $r=Get-Content -LiteralPath (Join-Path $d 'editions.json') -Raw|ConvertFrom-Json
    if($r.assets -ne $n -or $r.editions.Count -ne 18){throw 'Missing template or wrong number of assets.'}
    foreach($e in $r.editions){
        if($e.rendered_pages -ne $e.pages -or $e.pages -lt 1){throw "Missing preview for $($e.kind)"}
        $file=Join-Path $d "$($e.kind)/document.pdf"
        if($e.sha256 -ne (Get-FileHash -LiteralPath $file).Hash){throw 'Edition mismatch.'}
    }
    if($sum -ne (Get-FileHash -LiteralPath $exe).Hash){throw 'Executable changed.'}
    $item=[ordered]@{
        assets=$n; pages=($r.editions|Measure-Object -Property pages -Sum).Sum
        peakWorkingSet=$r.process.peak_working_set; executable=$sum; duration=$measure
    }
    $item|ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $d 'measure.json') -Encoding utf8NoBOM
    Write-Output "Validated $n assets, $($item.pages) rendered pages, $([Math]::Round($measure.WallMs/1000,1)) seconds."
}
