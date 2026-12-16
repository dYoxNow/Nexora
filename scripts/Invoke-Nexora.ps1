#requires -Version 7.4
# GUI executables do not block an interactive PowerShell session by default.
# Use ArgumentList so that a Unicode output directory is passed as one value.
Set-StrictMode -Version Latest
function Invoke-Nexora {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Executable,
        [Parameter(Mandatory)][string[]]$Arguments,
        [int]$TimeoutSeconds=180,
        [string]$Directory=(Get-Location).Path,
        [scriptblock]$AfterStart,
        [byte[]]$InputBytes,
        [switch]$Measure
    )
    $spec=[Diagnostics.ProcessStartInfo]::new((Resolve-Path -LiteralPath $Executable -ErrorAction Stop).Path)
    $spec.UseShellExecute=$false
    $spec.CreateNoWindow=$true
    $spec.RedirectStandardInput=($null -ne $InputBytes)
    $spec.WindowStyle=[Diagnostics.ProcessWindowStyle]::Hidden
    $spec.WorkingDirectory=(Resolve-Path -LiteralPath $Directory -ErrorAction Stop).Path
    foreach($part in $Arguments){$spec.ArgumentList.Add($part)}
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $proc=[Diagnostics.Process]::Start($spec)
    try{
        if($spec.RedirectStandardInput){
            try { $proc.StandardInput.BaseStream.Write($InputBytes,0,$InputBytes.Length) }
            finally { $proc.StandardInput.Close() }
        }
        if($AfterStart){
            try{ & $AfterStart $proc }
            catch{
                if(!$proc.HasExited){$proc.Kill();$proc.WaitForExit()}
                throw
            }
        }
        if(!$proc.WaitForExit($TimeoutSeconds*1000)){
            $proc.Kill()
            $proc.WaitForExit()
            throw "Timed out after $TimeoutSeconds s running $($Arguments[0])"
        }
        $timer.Stop()
        if($proc.ExitCode -ne 0){throw "Nexora $($Arguments[0]) failed with code $($proc.ExitCode)"}
        if($Measure){
            [pscustomobject]@{WallMs=$timer.Elapsed.TotalMilliseconds;CpuMs=$proc.TotalProcessorTime.TotalMilliseconds;Exit=$proc.ExitCode}
        }
    }finally{$proc.Dispose()}
}
