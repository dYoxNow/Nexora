# Rebuild from local IEEE RA CSV files only.
#Requires -Version 7.4
param([Parameter(Mandatory)][string]$InputDirectory,
      [string]$Output = (Join-Path $PSScriptRoot '../assets/oui.bin'))
$ErrorActionPreference = 'Stop'
$owners = [Collections.Generic.SortedDictionary[string,string]]::new([StringComparer]::Ordinal)
foreach ($file in 'oui.csv', 'mam.csv', 'oui36.csv') {
    $registry,$size = switch ($file) {
        'oui.csv'   {'MA-L',6}
        'mam.csv'   {'MA-M',7}
        'oui36.csv' {'MA-S',9}
    }
    $rows = Import-Csv -Encoding utf8 -LiteralPath (Join-Path $InputDirectory $file)
    if (!$rows) { throw "Empty registry $file" }
    foreach ($row in $rows) {
        $key = $row.Assignment.Trim().ToUpperInvariant()
        $name = ($row.'Organization Name'.Trim() -replace '\s+',' ')
        if ($row.Registry -ne $registry -or $key.Length -ne $size -or $key -notmatch '^[A-F0-9]+$') {
            throw "Malformed $registry entry $key"
        }
        if ($owners.ContainsKey($key) -and $owners[$key] -cne $name -or $name -in @('Private','IEEE Registration Authority')) {
            # Explicitly mask any less specific assignment.
            $name = ''
        }
        $owners[$key] = $name
    }
}
$stream = [IO.MemoryStream]::new()
$zlib = [IO.Compression.ZLibStream]::new($stream,[IO.Compression.CompressionLevel]::SmallestSize,$true)
$writer = [IO.StreamWriter]::new($zlib,[Text.UTF8Encoding]::new($false))
try {
    $writer.NewLine = [string][char]10
    foreach ($pair in $owners.GetEnumerator()) { $writer.WriteLine($pair.Key + [char]9 + $pair.Value) }
} finally { $writer.Dispose() }
[IO.File]::WriteAllBytes($Output,$stream.ToArray())
$stream.Dispose()
Write-Output "$($owners.Count) prefixes"
