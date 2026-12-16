#requires -Version 7.4
# Only the DEMO process started here can be terminated at its own SQLite commit.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Output,
    [Parameter(Mandatory)][string]$Python
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/Invoke-Nexora.ps1"
$exe = (Resolve-Path -LiteralPath $Executable).Path
$out = [IO.Path]::GetFullPath($Output, (Get-Location).Path)
if (Test-Path -LiteralPath $out) { throw 'Use a new storage test folder' }
$null = New-Item -ItemType Directory -Path $out

function Stop-SyntheticCommit([Diagnostics.Process]$Process, [string]$TestFolder) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $ready = Join-Path $TestFolder 'before-commit'
    while (![IO.File]::Exists($ready) -and !$Process.HasExited -and $timer.Elapsed.TotalSeconds -lt 55) {
        [Threading.Thread]::Sleep(12)
    }
    if ($Process.HasExited -or ![IO.File]::Exists($ready)) { throw 'Did not reach commit' }
    $journal = Join-Path $TestFolder 'Test awarii.nexora-journal'
    if (![IO.File]::Exists($journal) -or [IO.FileInfo]::new($journal).Length -lt 512) {
        throw 'Did not produce a rollback journal'
    }
    $Process.Kill()
    if (!$Process.WaitForExit(10000)) { throw 'Process still running' }
    return $journal
}

$summary = [ordered]@{
    sha256 = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
    utc = [datetime]::UtcNow.ToString('o')
    os = [System.Environment]::OSVersion.Version.ToString()
    process_kills = 0
}
$phrase = [Security.Cryptography.RandomNumberGenerator]::GetBytes(64)
try {
    $alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_'
    for ($i=0; $i -lt $phrase.Length; $i++) {
        $phrase[$i] = [byte]$alphabet[$phrase[$i] -band 63]
    }
    foreach ($case in 'capacity','lock','integrity') {
        $folder = Join-Path $out $case
        Invoke-Nexora -Executable $exe -Arguments '--verify-storage',$case,'--out',$folder -InputBytes $phrase
        $summary[$case] = Get-Content -LiteralPath (Join-Path $folder 'result.json') -Raw | ConvertFrom-Json
    }
    foreach ($case in 'write','write-secure') {
        $folder = Join-Path $out $case
        $spec = [Diagnostics.ProcessStartInfo]::new($exe)
        $spec.UseShellExecute = $false
        $spec.CreateNoWindow = $true
        $spec.WindowStyle = [Diagnostics.ProcessWindowStyle]::Hidden
        $spec.RedirectStandardInput = $case -eq 'write-secure'
        foreach ($part in '--verify-storage',$case,'--out',$folder) { $spec.ArgumentList.Add($part) }
        $proc = [Diagnostics.Process]::Start($spec)
        try {
            if ($spec.RedirectStandardInput) {
                $proc.StandardInput.BaseStream.Write($phrase,0,$phrase.Length)
                $proc.StandardInput.Close()
            }
            $journal = Stop-SyntheticCommit -Process $proc -TestFolder $folder
            $summary.process_kills += 1
        } finally {
            if (!$proc.HasExited) { $proc.Kill(); $proc.WaitForExit() }
            $proc.Dispose()
        }
        $reopened = Join-Path $out "reopen-$case"
        $before = (Get-FileHash -LiteralPath $journal -Algorithm SHA256).Hash
        $sending = @{}
        if ($case -eq 'write-secure') { $sending.InputBytes = $phrase }
        Invoke-Nexora -Executable $exe -Arguments '--verify-recovery',$folder,'--out',$reopened @sending
        if ((Get-FileHash -LiteralPath $journal -Algorithm SHA256).Hash -ne $before) {
            throw 'Source journal altered'
        }
        $summary[$case] = Get-Content -LiteralPath (Join-Path $reopened 'result.json') -Raw | ConvertFrom-Json
    }
    $summary | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $out 'storage.json') -Encoding utf8NoBOM
    $validator = (Resolve-Path -LiteralPath "$PSScriptRoot/../validation/storage.py").Path
    Invoke-Nexora -Executable $Python -Arguments $validator,$out -InputBytes $phrase
    $summary.independent = Get-Content -LiteralPath (Join-Path $out 'independent.json') -Raw | ConvertFrom-Json
    $summary | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath (Join-Path $out 'storage.json') -Encoding utf8NoBOM
    $summary | ConvertTo-Json -Depth 7
} finally {
    [Array]::Clear($phrase,0,$phrase.Length)
}
