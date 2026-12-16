#requires -Version 7.4
[CmdletBinding()]
param([string]$Exe,[string]$Output)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Nexora.ps1"
$base=(Resolve-Path -LiteralPath "$PSScriptRoot/..").Path
$dir=[IO.Path]::GetFullPath($Output,(Get-Location).Path)
$exePath=(Resolve-Path -LiteralPath $Exe).Path
if(Test-Path -LiteralPath $dir){throw 'Use a new empty QA directory.'}
Invoke-Nexora -Executable $exePath -Arguments '--verify-ui',"$base/validation/ui/blank.json",'--out',$dir
if((Get-Content -LiteralPath "$dir/result.json" -Raw|ConvertFrom-Json).error){throw 'Starter failed'}
$inputs=(New-Item -ItemType Directory -Path "$dir/Inputs").FullName
Copy-Item -LiteralPath "$base/fixtures/xml/ignored.xml" -Destination $inputs
$partial=Join-Path $inputs 'writing.xml'
$invalid=Join-Path $inputs 'prefix.xml'
[IO.File]::WriteAllText("$inputs/stable.xml",'<nmaprun start="1700000890"><host><status state="up"/><address addrtype="ipv4" addr="192.0.2.198"/></host><runstats><finished time="1700000895" exit="success"/></runstats></nmaprun>')
$spec=[Diagnostics.ProcessStartInfo]::new($exePath)
$spec.UseShellExecute=$false
$spec.CreateNoWindow=$true
$spec.WindowStyle='Hidden'
foreach($arg in @('--verify-ui',"$base/validation/ui/watch_active.json",'--out',$dir)){$spec.ArgumentList.Add($arg)}
$locked=[IO.File]::Open("$inputs/ignored.xml",'Open','Read','None')
$report=[IO.File]::ReadAllBytes("$base/fixtures/report.xml")
$proc=$null
try {
    # Two prefixes of complete reports, with zero and one closed hosts.
    $boundary=[Text.Encoding]::UTF8.GetByteCount(([Text.Encoding]::UTF8.GetString($report)).Split('<host><status')[0])
    [IO.File]::WriteAllBytes($partial,$report[0..($boundary+8)])
    [IO.File]::WriteAllBytes($invalid,$report[0..102])
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $proc=[Diagnostics.Process]::Start($spec)
    while(!$proc.HasExited -and $timer.Elapsed.TotalSeconds -lt 35 -and !(Test-Path -Path "$dir/Restart-*/waiting.png")){
        Start-Sleep -Milliseconds 50
    }
    if(!(Test-Path -Path "$dir/Restart-*/waiting.png")){throw 'First round not observed'}
    $waitMs=$timer.ElapsedMilliseconds
    $locked.Dispose()
    # Finish both files without renaming them. One is an exact duplicate.
    foreach($path in $partial,$invalid){
        $stream=[IO.File]::Open($path,'Append','Write','Read')
        try{$stream.Write($report,[int]$stream.Length,$report.Length-[int]$stream.Length);$stream.Flush($true)}finally{$stream.Dispose()}
        if((Get-FileHash -LiteralPath $path).Hash -ne (Get-FileHash -LiteralPath "$base/fixtures/report.xml").Hash){throw 'Fixture mismatch'}
    }
    if(!$proc.WaitForExit(90000) -or $proc.ExitCode -ne 0){throw 'Probe failed'}
    $result=Get-Content -Path "$dir/Restart-*/result.json" -Raw|ConvertFrom-Json
    if($result.error){throw $result.error}
    [pscustomobject]@{FirstMs=$waitMs;TotalMs=$result.elapsed_ms;Actions=$result.actions.Count}
}finally{
    $locked.Dispose()
    if($null -ne $proc){
        if(!$proc.HasExited){$proc.Kill();$proc.WaitForExit()}
        $proc.Dispose()
    }
}
