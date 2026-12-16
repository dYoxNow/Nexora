#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Build,
    [Parameter(Mandatory)][string]$Output
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. "$PSScriptRoot/Resolve-Packages.ps1"
$buildDir=(Resolve-Path -LiteralPath $Build).Path
$out=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
if(Test-Path -LiteralPath $out){throw 'Use a new output directory for the portable package.'}

# Read only the files supplied by Build.ps1. Its logs and test outputs stay local.
$record=Get-Content -LiteralPath "$buildDir/build.json" -Raw | ConvertFrom-Json
$legal=Join-Path $buildDir 'Legal'
$files=[ordered]@{
    'Nexora.exe'              = Join-Path $buildDir 'Nexora.exe'
    'SBOM.cdx.json'           = Join-Path $legal 'SBOM.cdx.json'
    'THIRD_PARTY_NOTICES.txt' = Join-Path $legal 'THIRD_PARTY_NOTICES.txt'
    'README.md'               = Join-Path $PSScriptRoot '../README.md'
    'docs/INSTRUKCJA_PL.md'   = Join-Path $PSScriptRoot '../docs/INSTRUKCJA_PL.md'
}
$expected=@{
    'Nexora.exe'=$record.sha256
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
$exe=Join-Path $out 'Nexora.exe'
$zip=Join-Path $out 'Nexora-Portable.zip'
$sums=Join-Path $out 'SHA256SUMS.txt'
[IO.File]::Copy($files['Nexora.exe'],$exe)
$files['Nexora.exe']=$exe
$archive=[IO.Compression.ZipFile]::Open($zip,[IO.Compression.ZipArchiveMode]::Create)
try {
    foreach($name in $files.Keys){
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,$files[$name],$name)
    }
} finally {
    $archive.Dispose()
}

$lines=@("$(Get-Sha256File $zip)  Nexora-Portable.zip","$($record.sha256.ToLowerInvariant())  Nexora.exe")
[IO.File]::WriteAllLines($sums,$lines,[Text.Encoding]::ASCII)
$written=[IO.File]::ReadAllLines($sums)
if($written.Count -ne 2 -or $written[0] -cne "$(Get-Sha256File $zip)  Nexora-Portable.zip" -or
    $written[1] -cne "$(Get-Sha256File $exe)  Nexora.exe"){
    throw 'Portable package failed SHA-256 verification.'
}
[pscustomobject]@{Executable=$exe;Archive=$zip;Checksums=$sums}
