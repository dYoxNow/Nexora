# Deliberately generated local test patterns. No EXIF or user data.
param(
 [Parameter(Mandatory)][string]$Destination,
 [ValidateSet('png','jpeg','damaged')][string]$Format='png'
)
$ErrorActionPreference="Stop"
Add-Type -AssemblyName System.Drawing
$target=Get-Item -LiteralPath $Destination
if(!$target.PSIsContainer -or $target.Name -ne 'Inputs'){throw 'Choose the fresh Inputs folder of a test scenario.'}
$name=if($Format -eq 'jpeg'){'Znacznik DEMO ąü.jpg'}else{'Znacznik DEMO ąü.png'}
$file=[IO.File]::Open((Join-Path $target.FullName $name),[IO.FileMode]::CreateNew)
try{
 if($Format -eq 'damaged'){$file.Write([byte[]](137,80,78,71,13,10,26,10,0,0));return}
 $pattern=[Drawing.Bitmap]::new(192,64)
 $g=[Drawing.Graphics]::FromImage($pattern)
 $font=[Drawing.Font]::new('Segoe UI',20,[Drawing.FontStyle]::Bold)
 try{
  $g.Clear([Drawing.Color]::FromArgb(245,248,255))
  $g.FillRectangle([Drawing.Brushes]::MidnightBlue,0,0,64,64)
  foreach($i in 0..2){$g.FillRectangle([Drawing.Brushes]::White,12+$i*15,32-$i*9,10,18+$i*9)}
  $g.DrawString('DEMO',$font,[Drawing.Brushes]::MidnightBlue,75,12)
  $mime=if($Format -eq 'png'){[Drawing.Imaging.ImageFormat]::Png}else{[Drawing.Imaging.ImageFormat]::Jpeg}
  $pattern.Save($file,$mime)
 }finally{$g.Dispose();$pattern.Dispose();$font.Dispose()}
}finally{$file.Dispose()}

