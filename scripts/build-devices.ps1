#requires -Version 7.4
# Source https://registry.npmjs.org/@mdi/svg/-/svg-7.4.47.tgz
param([Parameter(Mandatory)][string]$Archive)
$ErrorActionPreference='Stop'
if((Get-FileHash -LiteralPath $Archive).Hash -ne 'DE92E5DC9CE46C392AB5C53AA7190B19F82B40CB48872A083F788C7E13E91FEF'){throw 'Unexpected @mdi/svg package'}
Add-Type -AssemblyName PresentationCore
$names='switch','router','router-network-wireless','desktop-tower-monitor','server-network','server','wall','access-point','cctv','integrated-circuit-chip','printer','lan','dots-horizontal-circle-outline'
$atlas=[Collections.Generic.List[byte]]::new()
foreach($name in $names){
    [xml]$svg=tar -xOf $Archive "package/svg/$name.svg"
    $shape=[Windows.Media.Geometry]::Parse("F1 "+$svg.svg.path.d)
    $drawing=[Windows.Media.DrawingVisual]::new()
    $ctx=$drawing.RenderOpen()
    $ctx.DrawGeometry([Windows.Media.Brushes]::White,$null,$shape)
    $ctx.Close()
    $image=[Windows.Media.Imaging.RenderTargetBitmap]::new(48,48,192,192,[Windows.Media.PixelFormats]::Pbgra32)
    $image.Render($drawing)
    $pixels=[byte[]]::new(48*48*4)
    $image.CopyPixels($pixels,48*4,0)
    if(-not ($pixels -contains 255)){throw "Empty icon $name"}
    for($i=3;$i -lt $pixels.Length;$i+=4){$atlas.Add($pixels[$i])}
}
[IO.File]::WriteAllBytes("$PSScriptRoot/../assets/devices.alpha",$atlas.ToArray())
tar -xOf $Archive package/LICENSE | Set-Content -Encoding utf8 "$PSScriptRoot/../assets/mdi-license.txt"
