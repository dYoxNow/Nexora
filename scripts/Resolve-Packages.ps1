#requires -Version 7.4
# Returns the resolved target graph for one executable. Dev dependencies
# and libraries specific to other operating systems stay out of the SBOM.
Set-StrictMode -Version Latest
function Get-Sha256Utf8([string]$Text) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Text))).ToLowerInvariant()
}
function Get-Sha256File([string]$File) {
    (Get-FileHash -LiteralPath $File -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
}
function Get-ResolvedPackages {
    param([Parameter(Mandatory)][ValidateSet('glow','dx12')][string]$Backend)
    $target = 'x86_64-pc-windows-msvc'
    $argsCargo = @('--locked','--no-default-features','--features',$Backend)
    $raw = cargo metadata @argsCargo --format-version 1 --filter-platform $target
    if ($LASTEXITCODE) {throw 'cargo metadata failed'}
    $meta = $raw | ConvertFrom-Json -AsHashtable -Depth 60
    $trees = @{}
    foreach ($edges in 'normal,build','normal,no-proc-macro') {
        $items = cargo tree @argsCargo --target $target --prefix none --edges $edges --format '{p}'
        if ($LASTEXITCODE) {throw "cargo tree failed for $edges"}
        $tree = @{}
        foreach ($s in $items) {
            if ($s -notmatch '^(\S+) v(\S+)') {throw "Unknown cargo tree item $s"}
            $tree["$($Matches[1])@$($Matches[2])"]=$true
        }
        $trees[$edges]=$tree
    }
    $checksums = @{}
    $lockBody = [IO.File]::ReadAllText((Resolve-Path -LiteralPath 'Cargo.lock')).Replace([string][char]13,'')
    foreach ($part in ($lockBody -split '(?m)^\[\[package\]\]\s*\n')) {
        if ($part -match '^name = "([^"]+)"\nversion = "([^"]+)"\nsource = "registry\+https://github.com/rust-lang/crates.io-index"\nchecksum = "([a-f0-9]{64})"') {
            $checksums["$($Matches[1])@$($Matches[2])"]=$Matches[3]
        }
    }
    $ids=@{}
    $packages=@{}
    $graph=@{}
    foreach ($p in $meta.packages) {
        $key="$($p.name)@$($p.version)"
        if (!$trees['normal,build'].ContainsKey($key)) {continue}
        if ($packages.ContainsKey($key)) {throw "Ambiguous package $key"}
        if ($p.id -ne $meta.resolve.root -and ($p.source -ne 'registry+https://github.com/rust-lang/crates.io-index' -or !$checksums.ContainsKey($key))) {
            throw "Unauthorised source or missing checksum for $key"
        }
        $ids[$p.id]=$key
        $packages[$key]=$p
    }
    if ($packages.Count -ne $trees['normal,build'].Count) {throw 'Mismatch between cargo tree and cargo metadata'}
    foreach ($node in $meta.resolve.nodes) {
        if (!$ids.ContainsKey($node.id)) {continue}
        $d = foreach ($dep in $node.deps) {
            if ($ids.ContainsKey($dep.pkg) -and @($dep.dep_kinds | Where-Object { $_.kind -ne 'dev' }).Count -gt 0) { $ids[$dep.pkg] }
        }
        $graph[$ids[$node.id]]=@($d|Sort-Object -Unique)
    }
    [pscustomobject]@{
        Packages=$packages; Dependencies=$graph; Root=$ids[$meta.resolve.root]
        Checksums=$checksums; Runtime=$trees['normal,no-proc-macro']
        LockHash=Get-Sha256Utf8 $lockBody
    }
}
function Test-CrateSource {
    param([Parameter(Mandatory)]$Package,[Parameter(Mandatory)][string]$Digest,[switch]$VerifySources)
    $dir=Split-Path -Parent $Package.manifest_path
    $index=Split-Path -Parent $dir
    $registry=Split-Path -Parent (Split-Path -Parent $index)
    $name=Split-Path -Leaf $dir
    $file=Join-Path $registry 'cache' (Split-Path -Leaf $index) "$name.crate"
    if ((Get-Sha256File $file) -ne $Digest) {throw "Crate does not match Cargo.lock $name"}
    if (!$VerifySources) {return}
    $read = [IO.File]::OpenRead($file)
    $gzip=[IO.Compression.GZipStream]::new($read,[IO.Compression.CompressionMode]::Decompress)
    $tar=[System.Formats.Tar.TarReader]::new($gzip)
    try {
        $n=0
        while ($null -ne ($entry=$tar.GetNextEntry())) {
            if ($entry.EntryType -eq [System.Formats.Tar.TarEntryType]::Directory) {continue}
            if (!$entry.Name.StartsWith("$name/",[StringComparison]::Ordinal) -or $entry.Name -match '(?:\.\.(?:/|$)|\\|:)') {throw "Unexpected archive member in $name"}
            $member=Join-Path $index $entry.Name
            if ($entry.EntryType -notin @([System.Formats.Tar.TarEntryType]::RegularFile,[System.Formats.Tar.TarEntryType]::V7RegularFile)) {throw "Unexpected archive type in $name"}
            if ($null -eq $entry.DataStream) {$sha=Get-Sha256Utf8 ''} else {$sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($entry.DataStream))}
            if ((Get-Sha256File $member) -ne $sha) {throw "Different cached source $($entry.Name)"}
            $n++
        }
        if ($n -lt 2) {throw "Missing sources for $name"}
    } finally {$tar.Dispose();$gzip.Dispose();$read.Dispose()}
}

