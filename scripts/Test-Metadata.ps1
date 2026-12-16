#requires -Version 7.4
# A closed local test. Do not fetch, install or run any scanner. Do not
# register the synthetic fixture in Windows. Only Nexora.exe is invoked.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$LlvmRoot,
    [Parameter(Mandatory)][string]$Output
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Invoke-Nexora.ps1"
$exe=(Resolve-Path -LiteralPath $Executable).Path
$out=[IO.Path]::GetFullPath($Output,(Get-Location).Path)
if(Test-Path -LiteralPath $out){throw 'Requires a fresh folder'}
$null=New-Item -ItemType Directory -Path $out
$llvm=(Resolve-Path -LiteralPath "$LlvmRoot/bin").Path
$compiler=Join-Path $llvm 'clang.exe'
$rc=Join-Path $llvm 'llvm-rc.exe'
$lld=Join-Path (& rustc --print sysroot) 'lib/rustlib/x86_64-pc-windows-msvc/bin/rust-lld.exe'
$fixture=(Resolve-Path -LiteralPath "$PSScriptRoot/../validation").Path
foreach($name in 'metadata','unrelated','bare','malformed','truncated','missing','denied'){
    $null=New-Item -ItemType Directory -Path (Join-Path $out $name)
}
& $compiler '--target=x86_64-pc-windows-msvc' '-c' "$fixture/metadata-test.c" '-o' "$out/sample.obj"
if($LASTEXITCODE){throw 'Fixture compilation failed'}
& $rc '/no-preprocess' '/fo' "$out/test.res" "$fixture/metadata-test.rc"
if($LASTEXITCODE){throw 'Fixture resource failed'}
$link=@('-flavor','link','/subsystem:console','/entry:version_resource_test','/nodefaultlib','/Brepro','/machine:x64',"$out/sample.obj")
& $lld @link "/out:$out/metadata/nmap.exe" "$out/test.res"
if($LASTEXITCODE){throw 'PE link failed'}
& $lld @link "/out:$out/bare/nmap.exe"
if($LASTEXITCODE){throw 'PE link failed'}
Copy-Item -LiteralPath "$out/metadata/nmap.exe" -Destination "$out/denied/nmap.exe"
Copy-Item -LiteralPath $exe -Destination "$out/unrelated/nmap.exe"
$bytes=[IO.File]::ReadAllBytes("$out/metadata/nmap.exe")
[IO.File]::WriteAllBytes("$out/truncated/nmap.exe",[byte[]]$bytes[0..287])
$bytes[60]=250
[IO.File]::WriteAllBytes("$out/malformed/nmap.exe",$bytes)
$version=[Diagnostics.FileVersionInfo]::GetVersionInfo("$out/metadata/nmap.exe")
if($version.FileVersion -ne '0.0.7.42' -or $version.OriginalFilename -ne 'nmap.exe'){throw 'Invalid QA resource'}
$summary=[ordered]@{sha256=(Get-FileHash -LiteralPath $exe).Hash;fileversion=$version.FileVersion}
foreach($case in @('metadata','unrelated','bare','malformed','truncated','missing','denied')){
    $dir=Join-Path $out $case
    $candidate=Join-Path $dir "nmap.exe"
    $review=Join-Path $dir "result"
    $before=if($case -ne 'missing'){(Get-FileHash -LiteralPath $candidate).Hash}
    $acl=$null
    try{
        if($case -eq 'denied'){
            $acl=Get-Acl -LiteralPath $candidate
            $modified=Get-Acl -LiteralPath $candidate
            $who=[Security.Principal.WindowsIdentity]::GetCurrent().User
            $ace=[Security.AccessControl.FileSystemAccessRule]::new(
                $who,[Security.AccessControl.FileSystemRights]::ReadData,[Security.AccessControl.AccessControlType]::Deny)
            $modified.AddAccessRule($ace)
            Set-Acl -LiteralPath $candidate -AclObject $modified
            $blocked=$false
            try{$null=[IO.File]::ReadAllBytes($candidate)}catch{$blocked=$_.Exception.GetBaseException() -is [UnauthorizedAccessException]}
            if(!$blocked){throw 'The synthetic file was readable'}
        }
        Invoke-Nexora -Executable $exe -Arguments '--verify-file-id',$candidate,'--out',$review
    }finally{
        if($null -ne $acl){Set-Acl -LiteralPath $candidate -AclObject $acl}
    }
    if($case -ne 'missing' -and (Get-FileHash -LiteralPath $candidate).Hash -ne $before){throw 'File changed'}
    $r=Get-Content -LiteralPath "$review/metadata.json" -Raw |ConvertFrom-Json
    $direct=switch($case){'metadata'{'Detected'} 'missing'{'Missing'} default{'Unverified'}}
    $registered=if($case -eq 'bare'){'Detected'}else{$direct}
    if($r.selected.state -ne $direct -or $r.with_registration.state -ne $registered -or
       $r.selected.stale -or $r.with_registration.stale -ne ($case -eq 'missing') -or
       ($case -eq 'metadata' -and $r.selected.version -ne $version.FileVersion)){
        throw "Unexpected metadata result in $case"
    }
    $summary[$case]=$r
}
$summary|ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$out/metadata-tests.json" -Encoding utf8NoBOM
$summary.Keys
