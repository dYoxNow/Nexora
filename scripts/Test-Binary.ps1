#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$LlvmRoot,
    [Parameter(Mandatory)][ValidateSet('glow','dx12')][string]$Backend,
    [Parameter(Mandatory)][string]$LinkMap,
    [Parameter(Mandatory)][string]$Output,
    [string]$Licenses,
    [string]$ExpectedSha256
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Resolve-Packages.ps1"
. "$PSScriptRoot/Invoke-Nexora.ps1"
$file=Get-Item -LiteralPath $Exe
$hash=Get-Sha256File $file.FullName
if($ExpectedSha256 -and $hash -ne $ExpectedSha256){throw 'Executable digest mismatch'}
if(Test-Path -LiteralPath $Output){throw 'Use a new check directory'}
$check=(New-Item -ItemType Directory -Path $Output -Force).FullName
$meta=& (Join-Path $LlvmRoot 'bin/llvm-readobj.exe') --file-headers --sections --coff-imports $file.FullName
if($LASTEXITCODE){throw 'Unable to inspect PE headers'}
$metaText=$meta -join [char]10
foreach($requirement in 'IMAGE_FILE_MACHINE_AMD64','IMAGE_SUBSYSTEM_WINDOWS_GUI','IMAGE_DLL_CHARACTERISTICS_HIGH_ENTROPY_VA',
    'IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE','IMAGE_DLL_CHARACTERISTICS_NX_COMPAT',
    'Name: .rsrc ','Name: .reloc ','Name: .tls ','Name: .pdata '){
    if(!$metaText.Contains($requirement)){throw "Missing PE property $requirement"}
}
if($metaText.Contains('Name: .debug_')){throw 'Unexpected debug data'}
$imports=@(foreach($line in $meta){
    if($line -match '^\s+Name: (\S+\.dll)\s*$'){$Matches[1].ToLowerInvariant()}
})
$allowed=@(
    'kernel32','shell32','user32','ntdll','bcryptprimitives','ole32','gdi32',
    'comdlg32','combase','advapi32','version','imm32','dwmapi','uxtheme',
    'bcrypt','uiautomationcore','oleaut32','crypt32','api-ms-win-core-synch-l1-2-0',
    'iphlpapi','ws2_32'
)
if($Backend -eq 'glow'){$allowed+='opengl32'}else{$allowed+=@('setupapi','dxgi')}
foreach($api in 'private','stdio','locale','runtime','heap','string','math','environment','time','utility'){
    $allowed+="api-ms-win-crt-$api-l1-1-0"
}
foreach($dll in $imports) {
    if($dll.Substring(0,$dll.Length-4) -notin $allowed){throw "Review DLL $dll before distribution"}
}
foreach($dll in 'kernel32.dll','user32.dll','api-ms-win-crt-private-l1-1-0.dll',$(if($Backend -eq 'dx12'){'dxgi.dll'}else{'opengl32.dll'})){
    if($dll -notin $imports){throw "Missing expected DLL $dll"}
}
$info=$file.VersionInfo
if($info.ProductName -ne 'Nexora' -or ($info.FileVersion -notmatch '^\d+\.\d+\.\d+(-rc\.\d+)?$') -or !$info.IsPreRelease){throw 'Unrecognised candidate file version'}
# Check for build and local account paths as both UTF-8/ASCII and UTF-16LE.
$bytes=[IO.File]::ReadAllBytes($file.FullName)
$text=[Text.Encoding]::Latin1.GetString($bytes)
foreach($dir in @($env:USERPROFILE,$env:CARGO_HOME,$env:RUSTUP_HOME,$env:CARGO_TARGET_DIR,$LlvmRoot,$PWD.Path)){
    if(!$dir -or ![IO.Path]::IsPathFullyQualified($dir)){continue}
    foreach($part in @($dir,$dir.Replace('\','/'))){
        foreach($enc in @([Text.Encoding]::UTF8,[Text.Encoding]::Unicode)){
            $marker=[Text.Encoding]::Latin1.GetString($enc.GetBytes($part))
            if($text.Contains($marker,[StringComparison]::OrdinalIgnoreCase)){throw 'Build path in executable'}
        }
    }
}
$bytes=$null
$text=$null
$manifest=Join-Path $check 'manifest.xml'
& mt.exe -nologo "-inputresource:$($file.FullName);#1" "-out:$manifest"
if($LASTEXITCODE){throw 'Missing Windows manifest'}
$xml=Get-Content -LiteralPath $manifest -Raw
foreach($need in 'asInvoker','PerMonitorV2','longPathAware','Microsoft.Windows.Common-Controls','amd64'){
    if(!$xml.Contains($need)){throw "Missing manifest flag $need"}
}
$reviewed=@(Get-Content 'licensing/mingw-runtime.json' -Raw | ConvertFrom-Json |ForEach-Object{[IO.Path]::GetFileNameWithoutExtension($_.path)})
$objects=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$parts=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach($line in [IO.File]::ReadLines((Resolve-Path -LiteralPath $LinkMap))){
    if($line.Contains('.rcgu.')){continue}
    if($line.Contains('libvcruntime:') -or $line.Contains('libcmt:')){throw 'Static Microsoft runtime object in portable build'}
    if(!$line.EndsWith('.o') -and !$line.EndsWith('.obj')){continue}
    $name=$line.Substring($line.LastIndexOf(' ')+1)
    if(!$objects.Add($name)){continue}
    if($name -cmatch '^lib(mingw32|mingwex|ucrt):lib64_lib\1(_extra)?_a-([A-Za-z0-9_\-]+)\.o$'){
        if ($Matches[3] -cnotin $reviewed){throw "Additional runtime object must be examined $name"}
        [void]$parts.Add($Matches[3])
    }elseif($name -eq 'crt2.o'){
        [void]$parts.Add('crtexe')
    }elseif($name -cnotmatch '^(runtime\.obj|libclang_rt\.builtins-x86_64:chkstk\.S\.obj|liblibsqlite3_sys-[a-f0-9]+:[a-f0-9]+-sqlite3\.o)$'){
        throw "Unexpected native object $name"
    }
}
# The map lists symbols. The crtbegin and crtend boundary objects carry no named symbols.
foreach($part in $reviewed) {
    if($part -cnotin @('crtbegin','crtend') -and !$parts.Contains($part)){throw "Missing runtime object $part"}
}
if(!$objects.Contains('runtime.obj') -or !$objects.Contains('libclang_rt.builtins-x86_64:chkstk.S.obj') -or
    @($objects | Where-Object {$_ -cmatch '^liblibsqlite3_sys-[a-f0-9]+:[a-f0-9]+-sqlite3\.o$'}).Count -ne 1){
    throw 'Link map lacks the runtime descriptor, stack probe or unique SQLite object'
}
$rtPath=Join-Path $check 'Próba wykonania 例'
Invoke-Nexora -Executable $file.FullName -Arguments '--verify-runtime','--out',$rtPath -Directory $check
$test=Get-Content (Join-Path $rtPath 'runtime.json') -Raw|ConvertFrom-Json
if($test.version -ne $info.FileVersion -or $test.threads -ne 50 -or $test.caught -ne 50 -or $test.destructors -ne 100 -or $test.sqlite -ne '3.55.0'){throw 'Runtime self-test mismatch'}
$fromExe=Join-Path $check 'Embedded'
Invoke-Nexora -Executable $file.FullName -Arguments '--verify-licenses','--out',$fromExe -Directory $check
$sbom=Get-Content -LiteralPath (Join-Path $fromExe 'SBOM.cdx.json') -Raw|ConvertFrom-Json -AsHashtable
if($sbom.metadata.component.version -ne $test.version -or $sbom.metadata.component.properties[1].value -ne $Backend){throw 'SBOM target mismatch'}
$count=0
foreach($part in Get-ChildItem -LiteralPath $fromExe -File -Recurse){
    $rel=[IO.Path]::GetRelativePath($fromExe,$part.FullName)
    $digest=Get-Sha256File $part.FullName
    if($Licenses -and (Get-Sha256File (Join-Path $Licenses $rel)) -ne $digest){throw "Notice digest mismatch for $rel"}
    if($rel.StartsWith('LICENSES\') -and $part.BaseName -ne $digest){throw 'License text digest mismatch'}
    $count++
}
if($Licenses -and @(Get-ChildItem -LiteralPath $Licenses -File -Recurse).Count -ne $count){throw 'Notice file count mismatch'}
$signature=(Get-AuthenticodeSignature -LiteralPath $file.FullName).Status.ToString()
if($signature -notin @('Valid','NotSigned')){throw 'Invalid executable signature'}
if((Get-Sha256File $file.FullName) -ne $hash){throw 'Executable changed during validation'}
$record=[ordered]@{
    name=$file.Name;renderer=$Backend;sha256=$hash;version=$info.FileVersion;bytes=$file.Length
    signature=$signature;pe='Windows x64 GUI';protections=@('ASLR','High entropy VA','NX')
    entry='mainCRTStartup';elevation='asInvoker';dpi='PerMonitorV2';longPaths=$true
    nativeObjects=@($objects|Sort-Object);runtimeModules=@($parts|Sort-Object)
    staticImports=@($imports|Sort-Object);sbomComponents=$sbom.components.Count;noticeFiles=$count
    runtime=$test;matchingNotices=[bool]$Licenses
}
$record|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $check 'binary.json') -Encoding utf8NoBOM
[pscustomobject]@{Sha256=$hash;Renderer=$Backend;Bytes=$file.Length;NativeObjects=$objects.Count;DllImports=$imports.Count;NoticeFiles=$count;Signature=$signature}
