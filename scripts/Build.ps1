#requires -Version 7.4
# Run in a Windows x64 Visual Studio developer shell. See docs/BUILD.md.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$LlvmRoot,
    [ValidateSet('glow','dx12')][string]$Backend='glow',
    [string]$TargetDir,
    [string]$Output,
    [switch]$VerifySources,
    [switch]$Offline,
    [string]$SigningThumbprint,
    [uri]$TimestampServer
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=(Resolve-Path "$PSScriptRoot/..").Path
. "$PSScriptRoot/Resolve-Packages.ps1"
$target='x86_64-pc-windows-msvc'
$tools=(Resolve-Path -LiteralPath $LlvmRoot).Path.TrimEnd('\','/')
$archive="$tools.zip"
$llvmDigest='3a8a99a53ba23f48e8f9c41214e3170a97aeb1b0b7d9dd2eb4e2c514669a2797'
if((Split-Path $tools -Leaf) -ne 'llvm-mingw-20261215-ucrt-x86_64' -or (Get-Sha256File $archive) -ne $llvmDigest){throw 'Use the verified LLVM-MinGW UCRT archive and directory (20261215)'}
if(($SigningThumbprint -or $TimestampServer) -and ($SigningThumbprint -notmatch '^[A-Fa-f0-9]{40}$' -or !$TimestampServer -or !$TimestampServer.IsAbsoluteUri -or $TimestampServer.Scheme -ne 'https')){throw 'Specify a certificate thumbprint from the current user store and an HTTPS RFC3161 server'}
if(!$TargetDir){$TargetDir=Join-Path $root 'target' 'portable'}
if(!$Output){$Output=Join-Path $root '.work' 'portable' "$Backend-$([DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ'))"}
$destination=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
if(Test-Path -LiteralPath $destination){throw "Specify a new output directory $destination"}
$targetPath=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TargetDir)
$sysroot=rustc --print sysroot
if($LASTEXITCODE){throw 'Missing rustc'}
$lld=Join-Path $sysroot "lib/rustlib/$target/bin/rust-lld.exe"
if(!(Test-Path -LiteralPath $lld)){throw 'Missing rust-lld for the MSVC target'}
$listing=@($env:LIB.Split(';')|Where-Object {$_ -match '[\\/]um[\\/]x64[\\/]?$' -and (Test-Path -LiteralPath (Join-Path $_ 'kernel32.lib')) -and (Test-Path -LiteralPath (Join-Path $_ 'iphlpapi.lib'))})
if(!$listing.Count){throw 'Windows SDK x64 import library path required in LIB'}
$um=(Resolve-Path -LiteralPath $listing[0]).Path
$null=Get-Command mt.exe -CommandType Application
$envKeys=@('CARGO_HOME','CARGO_TARGET_DIR','CARGO_ENCODED_RUSTFLAGS','CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER',
    'CC_x86_64_pc_windows_msvc','CFLAGS_x86_64_pc_windows_msvc','NEXORA_LLVM_MINGW','NEXORA_SDK_UM','CARGO_NET_OFFLINE')
$saved=@{}
foreach($key in $envKeys){$saved[$key]=[Environment]::GetEnvironmentVariable($key)}
Push-Location -LiteralPath $root
try {
    if($Offline){$env:CARGO_NET_OFFLINE='true'}
    if(!$env:CARGO_HOME){$env:CARGO_HOME=Join-Path $HOME '.cargo'}
    $env:CARGO_TARGET_DIR=$targetPath
    $env:NEXORA_LLVM_MINGW=$tools
    $env:NEXORA_SDK_UM=$um
    $env:CC_x86_64_pc_windows_msvc=Join-Path $tools 'bin/x86_64-w64-mingw32-clang.exe'
    $env:CFLAGS_x86_64_pc_windows_msvc='--target=x86_64-w64-mingw32 -fstack-protector-strong -ffunction-sections -fdata-sections -g0 -DNDEBUG'
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER=$lld
    $env:CARGO_ENCODED_RUSTFLAGS=('-C','target-feature=-crt-static','-C','link-arg=/Brepro',
        "--remap-path-prefix=$env:CARGO_HOME=/registry","--remap-path-prefix=$env:CARGO_TARGET_DIR=/build",
        "--remap-path-prefix=$env:USERPROFILE=/user","--remap-path-prefix=$root=/project",
        "--remap-path-prefix=$tools=/llvm" -join [char]31)
    $prefix=(Split-Path -Leaf $tools)+'/'
    $source=[IO.Compression.ZipFile]::OpenRead($archive)
    $verified=0
    try {
        foreach($file in $source.Entries){
            if($file.Name -eq ''){continue}
            if(!$file.FullName.StartsWith($prefix,[StringComparison]::Ordinal)){throw 'Invalid tool path'}
            $name=$file.FullName.Substring($prefix.Length)
            if(!$VerifySources -and $name -notmatch '^(bin/(.*\.dll|clang.*exe|llvm-(readobj|strip|rc)\.exe|x86_64-w64-mingw32-clang\.exe)|x86_64-w64-mingw32/lib/(lib(mingw32|mingwex|moldname|ucrt)\.a|crt(2|begin|end)\.o)|lib/clang/23/lib/windows/libclang_rt\.builtins-x86_64\.a)$'){continue}
            $local=Join-Path $tools $name
            $stream=$file.Open()
            try {
                $sum=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream))
            }finally{$stream.Dispose()}
            if((Get-Sha256File $local) -ne $sum){throw "Toolchain content mismatch $name"}
            $verified++
        }
    } finally {$source.Dispose()}
    if($verified -lt 14){throw 'Incomplete native toolchain'}
    [void][IO.Directory]::CreateDirectory($destination)
    $licenses=Join-Path $destination 'Legal'
    $collected=& "$PSScriptRoot/Collect-Licenses.ps1" -Backend $Backend -VerifySources:$VerifySources -Output $licenses
    $buildLog=Join-Path $destination 'compiler.jsonl'
    $cargoArgs=@('build','--release','--locked','--target',$target,'--no-default-features','--features',$Backend,'--bin','Nexora','--message-format=json-render-diagnostics')
    cargo @cargoArgs > $buildLog
    if($LASTEXITCODE){throw "Cargo build failed ($LASTEXITCODE)"}
    $exe=$null
    $map=$null
    $messages=Get-Content -LiteralPath $buildLog |ForEach-Object{ConvertFrom-Json $_ -AsHashtable -Depth 40}
    $id=($messages |Where-Object { $_.reason -eq 'compiler-artifact' -and $_.target.name -ceq 'Nexora' -and $_.executable } |Select-Object -Last 1).package_id
    foreach($m in $messages){
        if($m.reason -eq 'build-finished' -or $m.package_id -ne $id){continue}
        if($m.reason -eq 'build-script-executed'){$map=Join-Path $m.out_dir 'Nexora.link.map'}
        if($m.reason -eq 'compiler-artifact' -and $m.target.name -ceq 'Nexora' -and $m.executable){$exe=$m.executable}
    }
    if(!$exe -or !$map -or !(Test-Path -LiteralPath $map)){throw 'Missing MSVC executable or provenance map'}
    $mapCopy=Join-Path $destination 'Nexora.link.map'
    Copy-Item -LiteralPath $map -Destination $mapCopy
    $binary=Join-Path $destination 'Nexora.exe'
    & "$tools/bin/llvm-strip.exe" --strip-debug -o $binary $exe
    if($LASTEXITCODE){throw 'Failed to remove debug sections'}
    if($SigningThumbprint){
        & signtool.exe sign /sha1 $SigningThumbprint /fd SHA256 /td SHA256 /tr $TimestampServer.AbsoluteUri $binary
        if($LASTEXITCODE){throw 'Authenticode signing failed'}
        & signtool.exe verify /pa /all $binary
        if($LASTEXITCODE){throw 'Authenticode signature verification failed'}
    }
    $binaryInfo=& "$PSScriptRoot/Test-Binary.ps1" -Exe $binary -Backend $Backend -LlvmRoot $tools -LinkMap $mapCopy -Licenses $licenses -Output (Join-Path $destination 'Test')
    [ordered]@{
        target=$target;backend=$Backend;sha256=$binaryInfo.Sha256;version=(Get-Item $binary).VersionInfo.FileVersion
        rustc=rustc -V;cargo=cargo -V;sdk=([string]$env:WindowsSDKVersion).TrimEnd('\','/');sdkTools=(Get-Command mt.exe -CommandType Application).Version.ToString()
        sourceChecks=[bool]$VerifySources;llvmMinGW=$llvmDigest;toolFiles=$verified;disclosures=$collected
        signature=$binaryInfo.Signature;cargoArgs=$cargoArgs
    }|ConvertTo-Json -Depth 10|Set-Content -LiteralPath (Join-Path $destination 'build.json') -Encoding utf8NoBOM
    [pscustomobject]@{Executable=$binary;Renderer=$Backend;Sha256=$binaryInfo.Sha256;VerifiedSources=[bool]$VerifySources;Bytes=$binaryInfo.Bytes}
} finally {
    foreach($key in $envKeys){[Environment]::SetEnvironmentVariable($key,$saved[$key])}
    Pop-Location
}
