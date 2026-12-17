#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Build,
    [Parameter(Mandatory)][string]$Output
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. "$PSScriptRoot/resolve-packages.ps1"
$buildDir=(Resolve-Path -LiteralPath $Build).Path
$out=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
if(Test-Path -LiteralPath $out){throw 'Use a new output directory for the portable package.'}

$record=Get-Content -LiteralPath "$buildDir/build.json" -Raw | ConvertFrom-Json
$legal=Join-Path $buildDir 'Legal'
$files=[ordered]@{
    'nexora-scan.exe'              = Join-Path $buildDir 'nexora-scan.exe'
    'SBOM.cdx.json'           = Join-Path $legal 'SBOM.cdx.json'
    'THIRD_PARTY_NOTICES.txt' = Join-Path $legal 'THIRD_PARTY_NOTICES.txt'
    'LICENSE'                 = Join-Path $PSScriptRoot '../LICENSE'
    'readme.md'               = Join-Path $PSScriptRoot '../readme.md'
    'docs/instrukcja.md'   = Join-Path $PSScriptRoot '../docs/instrukcja.md'
}
$expected=@{
    'nexora-scan.exe'=$record.sha256
    'SBOM.cdx.json'=$record.disclosures.SBOM
    'THIRD_PARTY_NOTICES.txt'=$record.disclosures.Notices
}
$licenses=@(Get-ChildItem -LiteralPath "$legal/LICENSES" -File -Filter '*.txt' | Sort-Object Name)
if(!$licenses.Count -or $licenses.Count -ne $record.disclosures.Texts){throw 'Incomplete license set.'}
foreach($license in $licenses){
    $name="LICENSES/$($license.Name)"
    $files[$name]=$license.FullName
    $expected[$name]=$license.BaseName
}
foreach($name in $files.Keys){
    $file=Get-Item -LiteralPath $files[$name]
    if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){
        throw "Expected a regular file for $name"
    }
    if($expected.ContainsKey($name) -and (Get-Sha256File $file.FullName) -ne $expected[$name]){
        throw "Build checksum mismatch for $name"
    }
}

[void][IO.Directory]::CreateDirectory($out)
$exe=Join-Path $out 'nexora-scan.exe'
$zip=Join-Path $out 'nexora-scan-portable.zip'
$sums=Join-Path $out 'SHA256SUMS.txt'
[IO.File]::Copy($files['nexora-scan.exe'],$exe)
$files['nexora-scan.exe']=$exe
$archive=[IO.Compression.ZipFile]::Open($zip,[IO.Compression.ZipArchiveMode]::Create)
try {
    foreach($name in $files.Keys){
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,$files[$name],$name)
    }
} finally {
    $archive.Dispose()
}

$lines=@("$(Get-Sha256File $zip)  nexora-scan-portable.zip","$($record.sha256.ToLowerInvariant())  nexora-scan.exe")
[IO.File]::WriteAllLines($sums,$lines,[Text.Encoding]::ASCII)
$written=[IO.File]::ReadAllLines($sums)
if($written.Count -ne 2 -or $written[0] -cne "$(Get-Sha256File $zip)  nexora-scan-portable.zip" -or
    $written[1] -cne "$(Get-Sha256File $exe)  nexora-scan.exe"){
    throw 'Portable package failed SHA-256 verification.'
}
[pscustomobject]@{Executable=$exe;Archive=$zip;Checksums=$sums}
