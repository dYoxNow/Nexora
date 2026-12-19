#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('glow','dx12')][string]$Backend,
    [switch]$VerifySources,
    [switch]$WriteAssets,
    [string]$Output
)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/resolve-packages.ps1"
$target='x86_64-pc-windows-msvc'
$utf8=[Text.UTF8Encoding]::new($false,$true)
$lf=[string][char]10
$data=Get-ResolvedPackages $Backend
$upstream=Get-Content 'licensing/origins.json' -Raw | ConvertFrom-Json -AsHashtable
$entries=[Collections.Generic.List[object]]::new()
$blobs=[ordered]@{}
$direct=[Collections.Generic.List[string]]::new()
$additional=@{}
function Get-OrderedStrings([string[]]$Values){
    [Array]::Sort($Values,[StringComparer]::Ordinal)
    $Values
}
function Read-Plain([string]$Path) {
    $utf8.GetString([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Path)))
}
function Add-Text([string]$Name,[string]$Text,[string]$Source) {
    if($Text.Length -lt 12 -or $Text.Contains([char]0)) {throw "Invalid acknowledgement $Name"}
    $digest=Get-Sha256Utf8 $Text
    if(!$blobs.Contains($digest)) {$blobs[$digest]=$Text}
    [ordered]@{name=$Name;sha=$digest;url=$Source}
}
function Add-Upstream([string]$Folder) {
    $names=@($upstream.Keys|Where-Object {$_.StartsWith("$Folder/",[StringComparison]::Ordinal)})
    if(!$names.Count){throw "Missing external notice $Folder"}
    foreach($name in (Get-OrderedStrings $names)) {
        $item=$upstream[$name]
        $path="licensing/upstream/$name"
        if((Get-Sha256File $path) -ne $item.sha256 -or $item.url -notmatch '^https://raw\.githubusercontent\.com/[^/]+/[^/]+/(?:[0-9a-f]{40}|llvmorg-23\.1\.8)/'){
            throw "Check provenance and digest for $name"
        }
        Add-Text $name (Read-Plain $path) $item.url
    }
}
function Add-Entry {
    param([string]$Name,[string]$Version,[string]$Mode,[string]$License,
          [string]$Url,[string]$Hash,[string]$Origin,[object[]]$Texts,[string]$Note='')
    if(!$Texts.Count -or !$License -or $Hash -notmatch '^[0-9a-f]{64}$' -or $Url -notlike 'https://*') {throw "Incomplete attribution for $Name"}
    $key="$Name@$Version"
    if($Mode -in 'native','resource') {$direct.Add($key)}
    $entries.Add([ordered]@{id=$key;name=$Name;version=$Version;mode=$Mode;license=$License;source=$Url;digest=$Hash;origin=$Origin;note=$Note;texts=$Texts})
}
function Get-CrateTexts([string]$Name,[string]$Root,[string]$Url) {
    $local=@([IO.Directory]::GetFiles($Root)|ForEach-Object{[IO.Path]::GetFileName($_)} |
        Where-Object{$_ -match '^(COPYING|LICEN[CS]E|NOTICE|UNLICEN|COPYRIGHT|AUTHORS|PATENTS)' -and !($Name -eq 'self_cell' -and $_ -match 'GPL')})
    switch -Regex ($Name) {
        '^accesskit(_consumer|_windows|_winit)?$' {Add-Upstream 'accesskit'}
        '^(eframe|emath|egui|epaint|ecolor|egui_glow|egui-wgpu|egui-winit)$' {Add-Upstream 'egui'}
        '^(clipboard-win|etherparse|profiling)$' {Add-Upstream $Name}
        '^(gl_generator|khronos_api)$' {Add-Upstream 'gl-rs'}
        '^khronos_api$' {
            $text=((Get-Content (Join-Path $Root 'api/xml/gl.xml') -First 16 |Select-Object -Skip 3) -join $lf)
            Add-Text 'OpenGL Registry (gl.xml, glx.xml, wgl.xml)' $text $Url
        }
        '^regex-syntax$' {$local+='src/unicode_tables/LICENSE-UNICODE'}
        '^tracing-core$' {$local+='src/spin/LICENSE'}
        '^ring$' {
            $local+=@('third_party/fiat/LICENSE','src/polyfill/once_cell/LICENSE-APACHE','src/polyfill/once_cell/LICENSE-MIT')
            $lines=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach($file in [IO.Directory]::EnumerateFiles($Root,'*',[IO.SearchOption]::AllDirectories)){
                if ([IO.Path]::GetExtension($file) -notmatch '^\.(c|cc|h|rs|S|asm|pl|inl)$'){continue}
                foreach($line in ([IO.File]::ReadLines($file)|Select-Object -First 36)){
                    if ($line -match '^\s*(?://|/\*|\*|#|;|@)+\s*(Copyright\b.*)') {
                        [void]$lines.Add($Matches[1].Trim())
                    }
                }
            }
            Add-Text 'Source header acknowledgements' ((Get-OrderedStrings @($lines)) -join $lf) $Url
        }
    }
    if ($local.Count) {
        foreach ($file in (Get-OrderedStrings $local)) {Add-Text $file (Read-Plain (Join-Path $Root $file)) $Url}
    }
}
foreach($key in (Get-OrderedStrings @($data.Packages.Keys))){
    if ($key -eq $data.Root) {continue}
    $p=$data.Packages[$key]
    Test-CrateSource $p $data.Checksums[$key] -VerifySources:$VerifySources
    $dir=Split-Path -Parent $p.manifest_path
    $url="https://crates.io/crates/$($p.name)/$($p.version)"
    $role=if($data.Runtime.ContainsKey($key)){'linked'}else{'build'}
    $expr=$p.license -replace '\s*/\s*',' OR '
    $note=''
    if ($p.name -eq 'self_cell') {$note="Selected Apache-2.0 from $expr";$expr='Apache-2.0'}
    if ($expr -notmatch '^[\w\-(). ]+$' -or $expr -match 'GPL|MPL|EPL|LGPL|AGPL|LicenseRef'){throw "Review license $expr for $key"}
    $texts=@(Get-CrateTexts $p.name $dir $url)
    if (!$texts.Count) {throw "No license text for $key"}
    Add-Entry $p.name $p.version $role $expr $url $data.Checksums[$key] 'crates.io archive' $texts $note
    if($p.name -eq 'libsqlite3-sys') {
        $file=Join-Path $dir 'sqlite3/sqlite3.c'
        $lines=Get-Content $file -First 42
        if($lines[2] -notmatch 'version (\d+\.\d+\.\d+)' -or $lines[34] -notmatch 'author disclaims copyright'){throw 'Review amalgamation'}
        $version=[regex]::Match($lines[2],'version (\d+\.\d+\.\d+)').Groups[1].Value
        $dedication=Add-Text 'sqlite3.c (sqliteInt.h)' ($lines[32..39] -join $lf) $url
        Add-Entry 'SQLite' $version 'native' 'LicenseRef-Public-Domain' 'https://www.sqlite.org/copyright.html' (Get-Sha256File $file) 'sqlite3.c' @($dedication) "Bundled by $key"
        $additional[$key]=@("SQLite@$version")
    }
}

$mdiUrl='https://registry.npmjs.org/@mdi/svg/-/svg-7.4.47.tgz'
$mdiCredits=@"
Material Design Icons 7.4.47 by Pictogrammers
Converted from SVG to 48 x 48 alpha masks for Nexora Scan by scripts/build-devices.ps1.
Austin Andrews: server, server-network, switch, wall
Google: printer
Jeff Anders: integrated-circuit-chip
Michael Richins: dots-horizontal-circle-outline, router-network-wireless
Roberto Graham: cctv
SarinManS: desktop-tower-monitor
sergiocarlotto: router
Simran: access-point, lan
"@
# Here-strings inherit the checkout's line endings. Keep the embedded credits reproducible.
$mdiCredits=$mdiCredits.ReplaceLineEndings($lf)
$mdiText=Add-Text 'Material Design Icons' ($mdiCredits+$lf+$lf+(Read-Plain 'assets/mdi-license.txt')+$lf+(Read-Plain 'LICENSE')) $mdiUrl
Add-Entry 'Material Design Icons' '7.4.47' 'resource' 'Apache-2.0' $mdiUrl (Get-Sha256File 'assets/devices.alpha') 'devices.alpha' @($mdiText) '13 device icons rasterized from @mdi/svg'
$fontBase='https://raw.githubusercontent.com/google/fonts/15e8fc68b03a0214ace8b52ca0153e1b597345ec/ofl/lato'
if((Get-Sha256File 'assets/ofl.txt') -ne '74ba064d03f1f1c4a952da936c3eb71866c34404916734de3cae73b34357e59e'){throw 'Verify Lato license'}
$fontText=Add-Text 'ofl.txt' (Read-Plain 'assets/ofl.txt') "$fontBase/OFL.txt"
$fonts=[ordered]@{
    'Lato-Bold'='8a0aace75d33794eece4b28187bfc1df0bbd2888b5d8a56e01788c8d65d16be1'
    'Lato-Regular'='d636e4683231f931eda222d588e944d082bfd3bdba02f928bee461c0f185b251'
}
foreach($name in $fonts.Keys) {
    if((Get-Sha256File "assets/$($name.ToLowerInvariant()).ttf") -ne $fonts[$name]){throw "Modified font $name"}
    Add-Entry $name '2.015' 'resource' 'OFL-1.1' "$fontBase/$name.ttf" $fonts[$name] "$($name.ToLowerInvariant()).ttf" @($fontText) 'Original, unmodified font'
}
$mono='https://raw.githubusercontent.com/JetBrains/JetBrainsMono/v2.304'
$monoHash='a0bf60ef0f83c5ed4d7a75d45838548b1f6873372dfac88f71804491898d138f'
if ((Get-Sha256File 'assets/jetbrainsmono-regular.ttf') -ne $monoHash -or
    (Get-Sha256File 'assets/jetbrainsmono-ofl.txt') -ne '30f0c136e3c88e422d0791acd97238870f9054a9729bc34cf2ff0d4ed8cac4ad') {throw 'Verify JetBrains Mono font and license'}
$monoText=Add-Text 'jetbrainsmono-ofl.txt' (Read-Plain 'assets/jetbrainsmono-ofl.txt') "$mono/OFL.txt"
Add-Entry 'JetBrainsMono-Regular' '2.304' 'resource' 'OFL-1.1' "$mono/fonts/ttf/JetBrainsMono-Regular.ttf" $monoHash 'jetbrainsmono-regular.ttf' @($monoText) 'Original, unmodified font'
$assignments='https://deb.debian.org/debian/pool/main/i/ieee-data/ieee-data_20260625.tar.xz'
$notice=Add-Text 'IEEE-assignments.txt' "Public IEEE Registration Authority listings for MA-L, MA-M and MA-S. The redistribution notice in ieee-data, debian/copyright, records that IEEE does not restrict distribution of the public listing. IEEE recommends regular updates from the original registry. Only assignment prefixes and organization names are included." $assignments
Add-Entry 'IEEE-RA' '20260625' 'resource' 'LicenseRef-IEEE-Public-Listing' $assignments (Get-Sha256File 'assets/oui.bin') 'oui.bin' @($notice) 'Generated offline with build-oui.ps1 from ieee-data 20260625'
$unifont='unifont-15.0.06.ttf.zlib'
$original='9282b6eff54eeca2e7f58c9a40a91049bd219f3e6a45fbee8eba013379b9af3a'
if((Get-Sha256File "assets/$unifont") -ne '135af96ac5d9892cd3ec94dd7bbfa61a88fbd02e4587f81b7a4e4f2d339b81d9' -or
   (Get-Sha256File 'assets/unifont-ofl-1.1.txt') -ne '869692af094c57fb7258c57fe26820c759319603321d0ffeb278de3651763ded'){throw 'Verify Unifont resource and license'}
$stream=[IO.File]::OpenRead((Resolve-Path -LiteralPath "assets/$unifont"))
try{
    $decoded=[IO.Compression.ZLibStream]::new($stream,[IO.Compression.CompressionMode]::Decompress)
    try{
        if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($decoded)) -ne $original){throw 'Verify Unifont TrueType hash'}
    }finally{$decoded.Dispose()}
}finally{$stream.Dispose()}
$credit='Copyright © 1998-2023 Roman Czyborra, Paul Hardy, Qianqian Fang, Andrew Miller, Johnnie Weaver, David Corbett, Nils Moskopp, Rebecca Bettencourt, Minseo Lee, et al.'
$ofl=Add-Text 'unifont-ofl-1.1.txt' ($credit+$lf+$lf+(Read-Plain 'assets/unifont-ofl-1.1.txt')) 'https://www.unifoundry.com/OFL-1.1.txt'
Add-Entry 'Unifont' '15.0.06' 'resource' 'OFL-1.1' 'https://www.unifoundry.com/pub/unifont/unifont-15.0.06/font-builds/unifont-15.0.06.ttf' $original $unifont @($ofl) 'Unmodified compiled font. SIL OFL option selected. Stored as a zlib stream.'
$sysroot=rustc --print sysroot
if($LASTEXITCODE -or (rustc -Vv) -notcontains 'commit-hash: 20ddd01716a87c0fcf06ae4752d85a4abc15bcdf'){throw 'Verify new Rust toolchain before distribution'}
$stdArchive="https://static.rust-lang.org/dist/2026-11-27/rust-std-1.100.1-$target.tar.xz"
$stdHash='d0c5ef973943cc926f5d57716ffbaec82f94f30557da4607a668ba9b09b922a6'
$manifest=(Read-Plain "$sysroot/lib/rustlib/multirust-channel-manifest.toml").Replace([string][char]13,'')
if(!$manifest.Contains(('xz_url = "{0}"{1}xz_hash = "{2}"' -f $stdArchive,$lf,$stdHash))){throw 'Unexpected Rust standard library'}
$libraryInfo="$sysroot/share/doc/rust/COPYRIGHT-library.html"
if((Get-Sha256File $libraryInfo) -ne '626556344c12679d7cab2c1aa2ce80de01937b62c2c88c62f0650a469be18799'){throw 'Check Rust license file'}
$libText=[Net.WebUtility]::HtmlDecode(((Read-Plain $libraryInfo) -replace '<[^>]*>',''))
$rustBase='https://github.com/rust-lang/rust/blob/20ddd01716a87c0fcf06ae4752d85a4abc15bcdf'
$rustTexts=@(Add-Upstream 'rust')
$rustTexts+=Add-Text 'COPYRIGHT-library (plain text, all supported platforms)' $libText "$rustBase/COPYRIGHT"
foreach($term in 'BSD-2-Clause','ISC','LLVM-exception','NCSA','Unicode-3.0') {
    $rustTexts+=Add-Text "licenses/$term.txt" (Read-Plain "$sysroot/share/doc/rust/licenses/$term.txt") "$rustBase/LICENSES/$term.txt"
}
Add-Entry 'rust-std' '1.100.1' 'native' 'MIT OR Apache-2.0' $stdArchive $stdHash 'rustup x86_64-pc-windows-msvc distribution archive' $rustTexts 'Library includes third-party notices for other targets. See COPYRIGHT-library for individual terms and exceptions.'
$toolchain='https://github.com/mstorsjo/llvm-mingw/releases/download/20261215/llvm-mingw-20261215-ucrt-x86_64.zip'
$archiveHash='3a8a99a53ba23f48e8f9c41214e3170a97aeb1b0b7d9dd2eb4e2c514669a2797'
$mingwRev='6bbf64ca2c67b4571e8bd46024f6cdfe2f9c4875'
$crt=@(Add-Upstream 'mingw-w64')
$crt+=Add-Text 'MinGW-w64 runtime source list' ((Read-Plain 'licensing/mingw-runtime.json').Replace([string][char]13,'')) "https://github.com/mingw-w64/mingw-w64/tree/$mingwRev/mingw-w64-crt"
Add-Entry 'MinGW-w64' $mingwRev 'native' 'ZPL-2.1 AND LicenseRef-Public-Domain' $toolchain $archiveHash 'LLVM-MinGW distribution archive' $crt 'Selected startup and runtime objects only. Windows UCRT and OS libraries are provided by Windows.'
Add-Entry 'compiler-rt' '23.1.8' 'native' 'Apache-2.0 WITH LLVM-exception' 'https://github.com/llvm/llvm-project/tree/llvmorg-23.1.8/compiler-rt' '6e704ccb52db1994fe4d8df72cfb7c6664556002156b6f16c459a9b4a92f2061' 'libclang_rt.builtins-x86_64.a' @(Add-Upstream 'llvm') 'Selected x64 builtins only'

$refs=@{}
$components=[Collections.Generic.List[object]]::new()
$deps=[Collections.Generic.List[object]]::new()
$lock=$data.LockHash
$rootName=$data.Packages[$data.Root].name
$rootVersion=$data.Packages[$data.Root].version
$rootRef="pkg:generic/$rootName@$rootVersion"
$refs[$data.Root]=$rootRef
foreach ($entry in $entries) {
    $id=$entry.id
    $cargo=$entry.mode -in 'build','linked'
    $purl=if($cargo){"pkg:cargo/$id"}else{"pkg:generic/$id"}
    if($refs.ContainsKey($id)){throw "Duplicate component $id"}
    $refs[$id]=$purl
    $scope=if($entry.mode -eq 'build'){'excluded'}else{'required'}
    $kind=if($entry.mode -eq 'resource'){'file'}else{'library'}
    $components.Add([ordered]@{
        type=$kind;'bom-ref'=$purl;name=$entry.name;version=$entry.version;purl=$purl;scope=$scope
        licenses=@(@{expression=$entry.license})
        hashes=@([ordered]@{alg='SHA-256';content=$entry.digest})
        externalReferences=@([ordered]@{type='distribution';url=$entry.source})
        properties=@(
            [ordered]@{name='nexora-scan:role';value=$entry.mode}
            [ordered]@{name='nexora-scan:digest-input';value=$entry.origin}
        )
    })
}
foreach($id in (Get-OrderedStrings @($refs.Keys))) {
    $children=@()
    if($id -eq $data.Root){$children+=@($direct)}
    if($data.Dependencies.ContainsKey($id)){$children+=@($data.Dependencies[$id])}
    if($additional.ContainsKey($id)){$children+=@($additional[$id])}
    $list=@(foreach($child in (Get-OrderedStrings $children)){
        if(!$refs.ContainsKey($child)){throw "Missing dependency $child"}
        $refs[$child]
    })
    $deps.Add([ordered]@{ref=$refs[$id];dependsOn=$list})
}
$sbom=[ordered]@{
    '$schema'='http://cyclonedx.org/schema/bom-1.6.schema.json'
    bomFormat='CycloneDX';specVersion='1.6';version=1
    metadata=[ordered]@{
        component=[ordered]@{
            type='application';name='Nexora Scan';version=$rootVersion;'bom-ref'=$rootRef;purl=$rootRef
            properties=@(
                [ordered]@{name='nexora-scan:target';value=$target}
                [ordered]@{name='nexora-scan:renderer';value=$Backend}
                [ordered]@{name='nexora-scan:lock-sha256-lf';value=$lock}
            )
        }
    }
    components=$components;dependencies=$deps
} | ConvertTo-Json -Compress -Depth 20
$notice=[Text.StringBuilder]::new()
foreach($line in @(
    "Nexora Scan Portable $rootVersion | $target | $Backend"
    'THIRD_PARTY_NOTICES'
    "Cargo.lock SHA-256 (LF) $lock"
    ''
    'Third-party rights remain with their authors. See each component below.'
    'linked = normal Rust dependency closure. build = build-only or proc macro.'
    'native = native code or runtime. resource = original embedded resource.'
    'The list is conservative. The linker can discard code from listed libraries.'
    'Windows APIs, OS DLLs and device drivers are provided by the system.'
    'The SBOM records the input whose SHA-256 digest is shown for each component.'
    'The identical texts below are available offline in Settings and LICENSES/.'
    ''
)) {[void]$notice.Append($line+$lf)}
foreach($entry in $entries) {
    [void]$notice.Append("$($entry.name) $($entry.version)  [$($entry.mode)]  $($entry.license)$lf$($entry.source)$lf$($entry.origin)  SHA-256 $($entry.digest)$lf")
    if($entry.note){[void]$notice.Append($entry.note+$lf)}
    foreach($part in $entry.texts) {
        [void]$notice.Append("  $($part.name)  LICENSES/$($part.sha).txt$lf")
        if($part.url -ne $entry.source){[void]$notice.Append("    $($part.url)$lf")}
    }
    [void]$notice.Append($lf)
}
$content=[ordered]@{version=1;app=$rootVersion;backend=$Backend;lock=$lock;components=$entries;texts=$blobs;notices=$notice.ToString();sbom=$sbom}
$raw=$utf8.GetBytes(($content|ConvertTo-Json -Depth 20 -Compress))
$asset=Join-Path $PWD 'assets' 'legal' "$Backend.zlib"
if($WriteAssets) {
    $outStream=[IO.MemoryStream]::new()
    $zlib=[IO.Compression.ZLibStream]::new($outStream,[IO.Compression.CompressionLevel]::SmallestSize,$true)
    try {$zlib.Write($raw,0,$raw.Length)}finally{$zlib.Dispose()}
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $asset))
    $builtBytes=$outStream.ToArray()
    $outStream.Dispose()
    if(!(Test-Path -LiteralPath $asset) -or (Get-Sha256File $asset) -ne [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($builtBytes))){
        [IO.File]::WriteAllBytes($asset,$builtBytes)
    }
}
$stream=[IO.File]::OpenRead($asset)
$reader=[IO.Compression.ZLibStream]::new($stream,[IO.Compression.CompressionMode]::Decompress)
try{
    $stored=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($reader))
}finally{$reader.Dispose();$stream.Dispose()}
if($stored -ne [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($raw))){throw "Stale legal asset $Backend"}
if($Output) {
    $dest=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
    if(Test-Path -LiteralPath $dest){throw 'Use a new notices directory'}
    [void][IO.Directory]::CreateDirectory((Join-Path $dest 'LICENSES'))
    [IO.File]::WriteAllText((Join-Path $dest 'SBOM.cdx.json'),$sbom,$utf8)
    [IO.File]::WriteAllText((Join-Path $dest 'THIRD_PARTY_NOTICES.txt'),$content.notices,$utf8)
    foreach($key in $blobs.Keys){[IO.File]::WriteAllText((Join-Path $dest 'LICENSES' "$key.txt"),$blobs[$key],$utf8)}
}
[pscustomobject]@{
    Renderer=$Backend;Components=$entries.Count;Texts=$blobs.Count;RawBytes=$raw.Length
    AssetBytes=(Get-Item $asset).Length;Sha256=Get-Sha256File $asset
    SBOM=Get-Sha256Utf8 $sbom;Notices=Get-Sha256Utf8 $content.notices
}
