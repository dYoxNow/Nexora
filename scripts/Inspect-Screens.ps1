param(
 [Parameter(Mandatory)][string]$Source,
 [Parameter(Mandatory)][string]$Output,
 [string]$Screens="",
 [int]$Columns=2,
 [int]$Width=720,
 [int[]]$Exclude=@()
)
# Review copies of Nexora's own screenshots. Source files are never modified.
$ErrorActionPreference="Stop"
Add-Type -AssemblyName System.Drawing
$items=@(if($Screens){
    foreach($name in $Screens.Split(' ',[StringSplitOptions]::RemoveEmptyEntries)){
        Get-Item -LiteralPath (Join-Path $Source "$name.png")
    }
}else{ Get-ChildItem -LiteralPath $Source -Filter *.png -File|Sort-Object Name })
if(!$items.Count){throw "No screenshots"}
$first=[Drawing.Image]::FromFile($items[0].FullName)
$height=[int]($Width*$first.Height/$first.Width)
$first.Dispose()
$sheet=[Drawing.Bitmap]::new($Columns*($Width+4),([int][Math]::Ceiling($items.Count/$Columns))*($height+25))
$g=[Drawing.Graphics]::FromImage($sheet)
$font=[Drawing.Font]::new('Segoe UI',11,[Drawing.FontStyle]::Bold)
try{
 $g.Clear([Drawing.Color]::FromArgb(20,32,55))
 $g.InterpolationMode=[Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
 for($i=0;$i -lt $items.Count;$i++){
    $im=[Drawing.Image]::FromFile($items[$i].FullName)
    $k=[Math]::Min(($height/$im.Height),($Width/$im.Width))
    $x=($i%$Columns)*($Width+4)+2
    $y=[int][Math]::Floor($i/$Columns)*($height+25)
    $g.DrawString($items[$i].BaseName,$font,[Drawing.Brushes]::White,$x,$y+1)
    $g.DrawImage($im,$x,$y+22,[int]($im.Width*$k),[int]($im.Height*$k))
    for($r=0;$r -lt $Exclude.Count;$r+=4){
        $g.FillRectangle([Drawing.Brushes]::MidnightBlue,[int]($x+$Exclude[$r]*$k),[int]($y+22+$Exclude[$r+1]*$k),[int][Math]::Ceiling($Exclude[$r+2]*$k),[int][Math]::Ceiling($Exclude[$r+3]*$k))
    }
    $im.Dispose()
 }
 $sheet.Save($Output,[Drawing.Imaging.ImageFormat]::Png)
}finally{$g.Dispose();$sheet.Dispose();$font.Dispose()}
