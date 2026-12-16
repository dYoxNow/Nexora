#requires -Version 7.4
# Writes an explicit deny ACE only to a newly-created disposable child of
# this test. Never changes the ACL of a pre-existing directory or project.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$Output,
    [ValidateSet('retry','redirect','restore')][string]$Action='retry'
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Nexora.ps1"
$exe=(Resolve-Path -LiteralPath $Executable).Path
$out=[IO.Path]::GetFullPath($Output,(Get-Location).Path)
if(Test-Path -LiteralPath $out){throw 'Use a new local output location'}
$tests=Join-Path $PSScriptRoot '../validation/ui'
$starter=(Resolve-Path -LiteralPath (Join-Path $tests 'fresh.json')).Path
Invoke-Nexora -Executable $exe -Arguments '--verify-ui',$starter,'--out',$out
$folder=Join-Path $out 'Files'
if(Test-Path -LiteralPath $folder){throw 'Expected an unused destination'}
$testFolder=New-Item -ItemType Directory -Path $folder -ErrorAction Stop
if($testFolder.LinkType -or $testFolder.Parent.FullName -ne $out){throw 'Unexpected directory type'}
$script=(Resolve-Path -LiteralPath (Join-Path $tests "access_$Action.json")).Path
$original=Get-Acl -LiteralPath $folder
$modified=Get-Acl -LiteralPath $folder
$who=[Security.Principal.WindowsIdentity]::GetCurrent().User
$ace=[Security.AccessControl.FileSystemAccessRule]::new(
    $who,[Security.AccessControl.FileSystemRights]'CreateDirectories,CreateFiles',
    [Security.AccessControl.AccessControlType]::Deny)
$modified.AddAccessRule($ace)
$proc=$null
$restored=$false
$start=[Diagnostics.ProcessStartInfo]::new($exe)
$start.UseShellExecute=$false
$start.CreateNoWindow=$true
$start.WindowStyle=[Diagnostics.ProcessWindowStyle]::Hidden
foreach($part in @('--verify-ui',$script,'--out',$out)){ $start.ArgumentList.Add($part) }
try{
    Set-Acl -LiteralPath $folder -AclObject $modified
    $denied=$false
    try{
        $null=[IO.Directory]::CreateDirectory((Join-Path $folder 'permission-check'))
    }catch [System.UnauthorizedAccessException]{
        $denied=$true
    }catch{
        $denied=$_.Exception.GetBaseException() -is [UnauthorizedAccessException]
        if(!$denied){throw}
    }
    if(!$denied){throw 'Access was not denied'}
    $proc=[Diagnostics.Process]::Start($start)
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $observed=$false
    while(!$proc.HasExited -and $clock.Elapsed.TotalSeconds -lt 28){
        if(!$observed){
            $observed=[bool](Get-ChildItem -Path "$out/Restart-*/denied.png" -File -ErrorAction SilentlyContinue)
            if($observed -and $Action -eq 'retry'){
                Set-Acl -LiteralPath $folder -AclObject $original
                $restored=$true
            }
        }
        [Threading.Thread]::Sleep(34)
    }
    if(!$proc.HasExited){throw "Window did not close in the $Action scenario"}
    if($proc.ExitCode -ne 0 -or !$observed){throw 'No evidence of access failure'}
}finally{
    try{
        if(!$restored){Set-Acl -LiteralPath $folder -AclObject $original}
    }finally{
        if($null -ne $proc){
            if(!$proc.HasExited){$proc.Kill();$proc.WaitForExit()}
            $proc.Dispose()
        }
    }
}
if($original.Sddl -ne (Get-Acl -LiteralPath $folder).Sddl){throw 'ACL verification failed'}
if($Action -eq 'restore'){
    $next=(Resolve-Path -LiteralPath (Join-Path $tests 'access_reopen.json')).Path
    Invoke-Nexora -Executable $exe -Arguments '--verify-ui',$next,'--out',$out -TimeoutSeconds 30
}
$run=Get-ChildItem -LiteralPath $out -Directory -Filter 'Restart-*'|Sort-Object LastWriteTime -Descending|Select-Object -First 1
$result=Get-Content -LiteralPath (Join-Path $run.FullName 'result.json') -Raw|ConvertFrom-Json
if($result.error){throw $result.error}
$data=[ordered]@{
    mode=$Action
    sha256=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
    access_denied=$denied
    error_seen=$observed
    acl_restored=$true
    elapsed_ms=$result.elapsed_ms
}
$data | ConvertTo-Json |Set-Content -LiteralPath (Join-Path $out 'access.json') -Encoding utf8NoBOM
$data | ConvertTo-Json
