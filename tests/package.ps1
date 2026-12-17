#requires -Version 7.4
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$package=Join-Path $PSScriptRoot '../scripts/package.ps1'
$temp=[IO.Directory]::CreateTempSubdirectory('nexora-scan-')
$build=Join-Path $temp.FullName 'Źródła 例'
$out=Join-Path $temp.FullName 'Portable 1'

function Assert-PackageRejected([string]$Destination,[string]$ExpectedError){
    try {
        & $package -Build $build -Output $Destination
    } catch {
        if($_.Exception.Message -notlike $ExpectedError){throw}
        return
    }
    throw "Accepted an invalid package. Expected $ExpectedError"
}

try {
    [void][IO.Directory]::CreateDirectory("$build/Legal/LICENSES")
    [IO.File]::WriteAllText("$build/nexora-scan.exe",'synthetic executable')
    [IO.File]::WriteAllText("$build/Legal/SBOM.cdx.json",'{}')
    [IO.File]::WriteAllText("$build/Legal/THIRD_PARTY_NOTICES.txt",'notices')
    [IO.File]::WriteAllText("$build/compiler.jsonl",'local log')
    [IO.File]::WriteAllText("$build/Legal/DEMO.pdf",'unrelated document')
    $digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]](1,2,3))).ToLowerInvariant()
    $license="LICENSES/$digest.txt"
    [IO.File]::WriteAllBytes("$build/Legal/$license",[byte[]](1,2,3))
    $expected=@{
        'nexora-scan.exe'="$build/nexora-scan.exe"
        'SBOM.cdx.json'="$build/Legal/SBOM.cdx.json"
        'THIRD_PARTY_NOTICES.txt'="$build/Legal/THIRD_PARTY_NOTICES.txt"
        'LICENSE'="$PSScriptRoot/../LICENSE"
        'readme.md'="$PSScriptRoot/../readme.md"
        'docs/instrukcja.md'="$PSScriptRoot/../docs/instrukcja.md"
        $license="$build/Legal/$license"
    }
    @{
        sha256=(Get-FileHash -LiteralPath $expected['nexora-scan.exe']).Hash.ToLowerInvariant()
        disclosures=@{
            Texts=1
            SBOM=(Get-FileHash -LiteralPath $expected['SBOM.cdx.json']).Hash
            Notices=(Get-FileHash -LiteralPath $expected['THIRD_PARTY_NOTICES.txt']).Hash
        }
    } | ConvertTo-Json | Set-Content -LiteralPath "$build/build.json"

    $result=& $package -Build $build -Output $out
    $zip=[IO.Compression.ZipFile]::OpenRead($result.Archive)
    try {
        if(Compare-Object @($expected.Keys) @($zip.Entries.FullName) -CaseSensitive){
            throw 'Unexpected ZIP contents.'
        }
        foreach($entry in $zip.Entries){
            $stream=$entry.Open()
            try {
                $hash=(Get-FileHash -InputStream $stream).Hash
                if($hash -ne (Get-FileHash -LiteralPath $expected[$entry.FullName]).Hash){
                    throw "Mismatched ZIP entry $($entry.FullName)"
                }
            } finally { $stream.Dispose() }
        }
    } finally { $zip.Dispose() }
    $lines=Get-Content -LiteralPath "$out/SHA256SUMS.txt"
    if($lines.Count -ne 2){throw 'Expected two checksums.'}
    foreach($name in 'nexora-scan.exe','nexora-scan-portable.zip'){
        $hash=(Get-FileHash -LiteralPath "$out/$name").Hash.ToLowerInvariant()
        if($lines -cnotcontains "$hash  $name"){throw "Invalid checksum for $name"}
    }
    Assert-PackageRejected $out 'Use a new output directory*'
    $other=Join-Path $temp.FullName 'Rejected'
    [IO.File]::AppendAllText("$build/Legal/SBOM.cdx.json",'changed')
    Assert-PackageRejected $other 'Build checksum mismatch for SBOM.cdx.json'
    [IO.File]::WriteAllText("$build/Legal/SBOM.cdx.json",'{}')
    [IO.File]::AppendAllText("$build/Legal/$license",'changed')
    Assert-PackageRejected $other 'Build checksum mismatch for LICENSES/*'
    [IO.File]::WriteAllBytes("$build/Legal/$license",[byte[]](1,2,3))
    [IO.File]::AppendAllText("$build/nexora-scan.exe",'changed')
    Assert-PackageRejected $other 'Build checksum mismatch for nexora-scan.exe'
    if(Test-Path -LiteralPath $other){throw 'Invalid inputs left an output directory.'}
    'Portable package checks passed.'
} finally {
    $temp.Delete($true)
}
